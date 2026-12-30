// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Rendering functions for call flow ladder diagrams.
//!
//! Contains both the direct buffer-painting path (used by the TUI) and
//! the Paragraph-based rendering path (used for non-interactive output).

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Wrap,
};

use crate::sip::SipMessage;
use crate::sip::dialog::SipDialog;
use crate::sip::dialog_store::DialogStore;

use crate::text::truncate_columns;
use crate::tui::ColorMode;
use crate::tui::SdpDisplayMode;
use crate::tui::Theme;
use crate::tui::TimestampMode;

use super::FlowDisplayOptions;
use super::arrows::{format_arrow_left, format_arrow_right, format_arrow_with_shaft, label_fits};
use super::prepare::{delta_style, format_message_label, format_sdp_codecs, message_style};
use super::{
    ENDPOINT_COL_WIDTH, FormattedMessage, MIN_ARROW_WIDTH, Participant, SelectionState,
    TS_COL_WIDTH,
};

/// Background applied across the full width of the current (selected) message
/// row — a subtle highlight that marks the cursor without shifting content.
const SELECTION_BG: Color = Color::Rgb(40, 40, 60);

/// The highlight of the selected row: the [`SELECTION_BG`] band, or reverse
/// video under NO_COLOR, where no color may be painted. The band is a fixed
/// dark color; painted under NO_COLOR it hid the terminal's own dark text on
/// a light terminal.
fn selection_style(theme: &Theme) -> Style {
    if theme.sngrep {
        return crate::tui::sngrep_mode::flow_selection();
    }
    if theme.no_color {
        Style::default().add_modifier(Modifier::REVERSED)
    } else {
        Style::default().bg(SELECTION_BG)
    }
}

/// Column span available for each ladder arrow at a given terminal width.
///
/// Subtracts the timestamp and both endpoint columns (plus fixed inter-column
/// padding) from `term_width`, floored at `MIN_ARROW_WIDTH`. Single source of
/// truth for the arrow sizing shared by all the line builders.
fn arrow_width_for(term_width: usize) -> usize {
    term_width
        .saturating_sub(TS_COL_WIDTH + ENDPOINT_COL_WIDTH * 2 + 15)
        .max(MIN_ARROW_WIDTH)
}

/// Append the "Correlated Legs" section for `correlated` to `lines`.
///
/// No-op when `correlated` is empty; otherwise emits a blank spacer, a bold
/// " Correlated Legs:" header, and one `↔ Call-ID: … (METHOD)` row per leg,
/// all in the theme accent color.
fn push_correlated_legs(lines: &mut Vec<Line<'static>>, correlated: &[&SipDialog], theme: &Theme) {
    if correlated.is_empty() {
        return;
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " Correlated Legs:",
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    )));
    for leg in correlated {
        lines.push(Line::from(Span::styled(
            format!(
                "   \u{2194} Call-ID: {} ({})",
                truncate_columns(&leg.call_id, 40),
                leg.method
            ),
            Style::default().fg(theme.accent),
        )));
    }
}

/// Build the ladder header row: the left endpoint label ending at
/// `left_pipe_col` and the right label ending at `right_pipe_col`, styled with
/// the theme header color. Shared by both `format_ladder` variants.
fn ladder_header(
    left_label: &str,
    right_label: &str,
    left_pipe_col: usize,
    right_pipe_col: usize,
    theme: &Theme,
) -> Line<'static> {
    let mut header = String::new();
    header.push_str(&format!(
        "{:>width$}",
        left_label,
        width = left_pipe_col + left_label.len() / 2
    ));
    let gap = right_pipe_col.saturating_sub(header.len() + right_label.len() / 2);
    header.push_str(&" ".repeat(gap));
    header.push_str(right_label);
    Line::from(Span::styled(
        header,
        Style::default()
            .fg(theme.header)
            .add_modifier(Modifier::BOLD),
    ))
}

/// Build a ladder pipe row: `prefix`, padding to `left_pipe_col`, a `│`, more
/// padding to `right_pipe_col`, and a closing `│`. Shared by both
/// `format_ladder` variants.
fn ladder_pipe(prefix: &str, left_pipe_col: usize, right_pipe_col: usize) -> String {
    let mut s = String::new();
    s.push_str(prefix);
    let mut col = prefix.chars().count();
    while col < left_pipe_col {
        s.push(' ');
        col += 1;
    }
    s.push('\u{2502}');
    col += 1;
    while col < right_pipe_col {
        s.push(' ');
        col += 1;
    }
    s.push('\u{2502}');
    s
}

// ── Paragraph-based rendering (legacy path) ────────────────────────

/// Build the formatted lines for a call flow ladder diagram.
///
/// Convenience wrapper over `build_call_flow_lines_with_width` at a fixed
/// 120-column terminal width.
///
/// # Arguments
/// * `store` — dialog store to look `call_id` up in.
/// * `call_id` — Call-ID of the dialog to render.
/// * `theme` — color theme for the ladder styling.
///
/// # Returns
/// `None` if the dialog is not found or has no messages.
/// `Some((msg_count, lines))` on success, where `msg_count` can be
/// used as a cache invalidation key.
pub fn build_call_flow_lines(
    store: &DialogStore,
    call_id: &str,
    theme: &Theme,
) -> Option<(usize, Vec<Line<'static>>)> {
    build_call_flow_lines_with_width(store, call_id, 120, theme)
}

/// Build call flow lines with a specific terminal width for arrow sizing.
///
/// The arrow span is `term_width` minus the timestamp and endpoint columns,
/// floored at `MIN_ARROW_WIDTH`. Appends a "Correlated Legs" section when
/// the store knows other dialogs correlated with this one.
///
/// # Arguments
/// * `store` — dialog store to look `call_id` up in.
/// * `call_id` — Call-ID of the dialog to render.
/// * `term_width` — terminal width in columns, used to size the arrows.
/// * `theme` — color theme for the ladder styling.
///
/// # Returns
/// `None` if the dialog is not found or has no messages; otherwise
/// `Some((msg_count, lines))` with `msg_count` usable as a cache key.
pub fn build_call_flow_lines_with_width(
    store: &DialogStore,
    call_id: &str,
    term_width: usize,
    theme: &Theme,
) -> Option<(usize, Vec<Line<'static>>)> {
    let dialog = store.get(call_id)?;
    if dialog.messages.is_empty() {
        return None;
    }

    let arrow_width = arrow_width_for(term_width);

    let msg_count = dialog.messages.len();
    let mut lines = format_ladder(&dialog.messages, dialog.timing.pdd_ms(), arrow_width, theme);

    // Show correlated dialogs (multi-leg)
    let correlated = store.find_correlated(call_id);
    push_correlated_legs(&mut lines, &correlated, theme);

    Some((msg_count, lines))
}

/// Build call flow lines with display options (SDP mode, timestamp mode, color mode, etc.).
///
/// Same shape as `build_call_flow_lines_with_width` but rendering through
/// `format_ladder_with_options`, so all `FlowDisplayOptions` display modes
/// apply. Appends the "Correlated Legs" section when present.
///
/// # Arguments
/// * `store` — dialog store to look `call_id` up in.
/// * `call_id` — Call-ID of the dialog to render.
/// * `term_width` — terminal width in columns, used to size the arrows.
/// * `opts` — full display options (SDP/timestamp/color modes, theme, ...).
///
/// # Returns
/// `None` if the dialog is not found or has no messages; otherwise
/// `Some((msg_count, lines))` with `msg_count` usable as a cache key.
pub fn build_call_flow_lines_with_options(
    store: &DialogStore,
    call_id: &str,
    term_width: usize,
    opts: &FlowDisplayOptions<'_>,
) -> Option<(usize, Vec<Line<'static>>)> {
    let dialog = store.get(call_id)?;
    if dialog.messages.is_empty() {
        return None;
    }
    let aw = arrow_width_for(term_width);
    let mc = dialog.messages.len();
    let ft = dialog.messages[0].timestamp;
    let mut lines =
        format_ladder_with_options(&dialog.messages, ft, dialog.timing.pdd_ms(), aw, opts);
    let correlated = store.find_correlated(call_id);
    push_correlated_legs(&mut lines, &correlated, opts.theme);
    Some((mc, lines))
}

/// Build extended (multi-leg) flow lines merging correlated dialogs.
///
/// Collects the dialog's messages plus every correlated leg's, sorts them by
/// timestamp, and renders one merged ladder under an "Extended Flow" header.
/// RTP bars and selection are disabled in this merged view (the row indices
/// would not match the single-dialog selection).
///
/// # Arguments
/// * `store` — dialog store; supplies the dialog and its correlated legs.
/// * `call_id` — Call-ID of the primary dialog.
/// * `term_width` — terminal width in columns, used to size the arrows.
/// * `opts` — display options; cloned with `show_rtp`/`selected_msg` off.
///
/// # Returns
/// `None` if the dialog is not found or has no messages; otherwise
/// `Some((merged_msg_count, lines))`.
pub fn build_extended_flow_lines(
    store: &DialogStore,
    call_id: &str,
    term_width: usize,
    opts: &FlowDisplayOptions<'_>,
) -> Option<(usize, Vec<Line<'static>>)> {
    let dialog = store.get(call_id)?;
    if dialog.messages.is_empty() {
        return None;
    }
    let mut all: Vec<&SipMessage> = dialog.messages.iter().collect();
    let correlated = store.find_correlated(call_id);
    for leg in &correlated {
        all.extend(leg.messages.iter());
    }
    all.sort_by_key(|m| m.timestamp);
    let owned: Vec<SipMessage> = all.into_iter().cloned().collect();
    if owned.is_empty() {
        return None;
    }
    let aw = arrow_width_for(term_width);
    let mc = owned.len();
    let ft = owned[0].timestamp;
    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                " Extended flow: {} + {}",
                truncate_columns(call_id, 40),
                crate::tui::count_noun(correlated.len(), "correlated leg", "correlated legs")
            ),
            Style::default()
                .fg(opts.theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    let ext_opts = FlowDisplayOptions {
        show_rtp: false,
        selected_msg: None,
        ..opts.clone()
    };
    lines.extend(format_ladder_with_options(&owned, ft, None, aw, &ext_opts));
    Some((mc, lines))
}

/// Render the call flow ladder diagram for a dialog identified by Call-ID.
///
/// Thin wrapper: builds the lines via `build_call_flow_lines_with_width` at
/// the area's width and hands them to `render_call_flow_lines`.
///
/// # Arguments
/// * `frame` — frame to draw into.
/// * `area` — target region; its width sizes the arrows.
/// * `store` — dialog store to look `call_id` up in.
/// * `call_id` — Call-ID of the dialog to render.
/// * `scroll_offset` — number of lines scrolled off the top.
/// * `theme` — color theme for the ladder styling.
///
/// # Side effects
/// Draws the ladder (or a fallback message) into `frame` over `area`.
pub fn render_call_flow(
    frame: &mut Frame,
    area: Rect,
    store: &DialogStore,
    call_id: &str,
    scroll_offset: usize,
    theme: &Theme,
) {
    let term_width = area.width as usize;
    render_call_flow_lines(frame, area, scroll_offset, theme, || {
        build_call_flow_lines_with_width(store, call_id, term_width, theme)
    });
}

/// What the ladder pane says when its call is gone: what happened, then what
/// to do. It said "Dialog not found or empty.", which named neither.
pub const CALL_GONE_NOTICE: &str =
    "This call is no longer in memory (cleared or evicted). Esc returns to the list.";

/// What the ladder pane says when the participants do not fit: the two ways
/// to make room, rather than only the fact that there is none.
pub const TOO_NARROW_NOTICE: &str =
    "Too narrow for the ladder: widen the window or press R to hide the detail pane";

/// Render call flow from pre-built lines or a builder closure.
///
/// # Arguments
/// * `frame` — frame to draw into.
/// * `area` — target region for the paragraph.
/// * `scroll_offset` — vertical paragraph scroll in lines.
/// * `theme` — theme for the fallback message styling.
/// * `build` — closure producing `(msg_count, lines)`; `None` means the
///   dialog is missing or empty.
///
/// # Side effects
/// Draws a wrapping, scrolled `Paragraph` of the built lines into `frame`;
/// when `build` returns `None`, draws [`CALL_GONE_NOTICE`] instead.
pub fn render_call_flow_lines(
    frame: &mut Frame,
    area: Rect,
    scroll_offset: usize,
    theme: &Theme,
    build: impl FnOnce() -> Option<(usize, Vec<Line<'static>>)>,
) {
    let lines = match build() {
        Some((_count, lines)) => lines,
        None => {
            let para = Paragraph::new(CALL_GONE_NOTICE)
                .wrap(Wrap { trim: true })
                .style(Style::default().fg(theme.bad));
            frame.render_widget(para, area);
            return;
        }
    };

    let para = Paragraph::new(lines)
        .scroll((scroll_offset as u16, 0))
        .wrap(Wrap { trim: false });

    frame.render_widget(para, area);
}

// ── Direct buffer painting (TUI path) ───────────────────────────────

/// Build an RTP-in-flow channel bar: center `label` within `width` columns and
/// fill both sides with the double rail `═` (U+2550) so a live media stream
/// reads as a continuous channel between the two endpoints — visually distinct
/// from the single-line (`─`) SIP signaling arrows. The double rail looks like
/// an elongated `=`, evoking a sustained two-way pipe rather than a one-shot
/// message.
///
/// `label` is the bare text (e.g. ` RTP · PCMU `); the rails are owned
/// here, not baked into the label, so the bar is always centered regardless of
/// label width. If the label is as wide as or wider than `width` it is truncated
/// to `width` columns (rails dropped) so it never overflows past the right pipe
/// and never falls back to left-alignment. Width is counted in characters, not
/// bytes, so multi-byte glyphs like `·` (U+00B7) don't skew the centering.
pub(crate) fn rtp_channel_bar(label: &str, width: usize) -> String {
    let lw = label.chars().count();
    if lw >= width {
        return label.chars().take(width).collect();
    }
    let pad = width - lw;
    let left = pad / 2;
    let right = pad - left;
    let mut s = String::with_capacity(label.len() + (pad * 3));
    for _ in 0..left {
        s.push('\u{2550}');
    }
    s.push_str(label);
    for _ in 0..right {
        s.push('\u{2550}');
    }
    s
}

/// Navigation state for the call flow direct renderer.
pub struct FlowNavigation {
    /// Logical ladder rows scrolled off the top of the viewport.
    pub scroll_offset: usize,
    /// Marked row for the mark/delta badge (Δ to the selected row), if any.
    pub mark_index: Option<usize>,
    /// Index of the currently selected row in the messages slice.
    pub selected_index: usize,
    /// `raw_index` of every row whose message carries an operator note,
    /// sorted. The ladder marks those rows; empty marks none.
    pub noted: Vec<usize>,
}

/// Render a call flow ladder diagram by painting directly into the terminal buffer.
///
/// Instead of building `Line`/`Span` objects and rendering via `Paragraph`,
/// this writes characters at exact `(x, y)` coordinates in the buffer,
/// guaranteeing perfect column alignment regardless of character widths.
///
/// Geometry: row 0 holds participant labels, row 1 the pipe tops; rows 2
/// through `height - 3` are the scrollable message window; the last two
/// rows are the pinned footer (pipes + labels). Participant pipes are
/// spread evenly across the width after the timestamp column, and the
/// area's last column is reserved for the ladder scrollbar. Annotations
/// (PDD, SDP badge, fold label) are clipped at the area's right edge so
/// nothing bleeds under a split detail pane.
///
/// # Arguments
/// * `frame` — frame whose buffer is painted directly.
/// * `area` — target region; also the clip bounds for annotations.
/// * `participants` — swimlane endpoints, one pipe per entry.
/// * `messages` — prepared rows to draw (arrows, RTP bars, spacers).
/// * `nav` — scroll offset, selection index and optional mark.
/// * `theme` — color theme for pipes, labels and fallback text.
///
/// # Side effects
/// Writes directly into the frame's buffer: labels, pipes, arrows, RTP
/// bars, annotations, the mark/delta badge, and a full-row background
/// highlight on the selected row. Degenerate geometry (< 30x5, no
/// participants, or a sub-10-column pipe gap) paints a short notice and
/// returns without drawing the ladder.
pub fn render_call_flow_direct(
    frame: &mut Frame,
    area: Rect,
    participants: &[Participant],
    messages: &[FormattedMessage],
    nav: &FlowNavigation,
    theme: &Theme,
) {
    let buf = frame.buffer_mut();
    let width = area.width;
    let height = area.height;

    if width < 30 || height < 5 {
        crate::tui::render::set_string_clipped(
            buf,
            area,
            area.x,
            area.y,
            "Terminal too small",
            Style::default().fg(theme.muted),
        );
        return;
    }

    let n = participants.len();
    if n == 0 {
        crate::tui::render::set_string_clipped(
            buf,
            area,
            area.x,
            area.y,
            "No participants",
            Style::default().fg(theme.muted),
        );
        return;
    }

    let ts_width = TS_COL_WIDTH as u16;
    let pipe_positions = pipe_positions(area, n, ts_width);

    // Verify minimum arrow width between adjacent pipes
    if min_pipe_gap(&pipe_positions) < 10 {
        // Wrapped, not clipped: this is the case where the pane is narrow,
        // so a one-row notice would lose its own remedy off the edge.
        ratatui::widgets::Widget::render(
            Paragraph::new(TOO_NARROW_NOTICE)
                .wrap(Wrap { trim: true })
                .style(Style::default().fg(theme.bad)),
            area,
            buf,
        );
        return;
    }

    // sngrep draws the column names and their lines in the default color.
    let label_style = if theme.sngrep {
        Style::default()
    } else {
        Style::default()
            .fg(theme.header)
            .add_modifier(Modifier::BOLD)
    };
    let ladder = Ladder {
        area,
        pipes: pipe_positions,
        ts_width,
        pipe_style: if theme.sngrep {
            Style::default()
        } else {
            Style::default().fg(theme.muted)
        },
        theme,
        noted: &nav.noted,
    };

    // Row 0: Labels above each pipe. Each label is confined to its own
    // non-overlapping cell so packed multi-leg columns can never overwrite
    // each other into garbage like "172.16.98172.16.98.101:5060". The
    // area's last column is reserved: the ladder scrollbar renders there.
    let area_right = area.x + area.width;
    let label_cells = participant_label_cells(&ladder.pipes, area.x, area_right.saturating_sub(1));
    draw_participant_labels(
        buf,
        area.y,
        participants,
        &ladder.pipes,
        &label_cells,
        22,
        label_style,
    );

    // Row 1: Pipes
    ladder.draw_pipes(buf, area.y + 1, "\u{2502}", ladder.pipe_style); // │

    draw_mark_badge(buf, area, messages, nav, theme);

    // Message rows: we expand each FormattedMessage into 1 + extra_lines rows
    // Scrollable area starts at row 2, ends 2 rows before bottom (footer pipe + labels)
    let mut window = RowWindow {
        row: 2,
        logical_row: 0,
        max_row: (height as usize).saturating_sub(2), // leave room for footer
        scroll_offset: nav.scroll_offset,
    };
    for msg in messages {
        if window.draw_message(buf, &ladder, msg).is_break() {
            break;
        }
    }

    // Pinned footer: pipe line + abbreviated labels at bottom rows
    let footer_pipe_y = area.y + height.saturating_sub(2);
    let footer_label_y = area.y + height.saturating_sub(1);
    if height >= 4 {
        ladder.draw_pipes(buf, footer_pipe_y, "\u{2502}", ladder.pipe_style); // │

        // Footer labels — same non-overlapping cells as the header row.
        draw_participant_labels(
            buf,
            footer_label_y,
            participants,
            &ladder.pipes,
            &label_cells,
            20,
            label_style,
        );
    }
}

/// Pipe column for each of `n` participants: spread evenly across the width
/// after the timestamp column, or the single column after it when there is
/// one participant.
fn pipe_positions(area: Rect, n: usize, ts_width: u16) -> Vec<u16> {
    if n <= 1 {
        return vec![area.x + ts_width];
    }
    let usable = area.width.saturating_sub(ts_width + 2);
    (0..n)
        .map(|i| area.x + ts_width + (i as u16 * usable / (n as u16 - 1)))
        .collect()
}

/// The narrowest gap between adjacent pipes, in columns; `u16::MAX` when
/// there is a single pipe and so no gap to draw an arrow in.
fn min_pipe_gap(pipes: &[u16]) -> u16 {
    if pipes.len() < 2 {
        return u16::MAX;
    }
    pipes
        .windows(2)
        .map(|w| w[1].saturating_sub(w[0]))
        .min()
        .unwrap_or(0)
}

/// The style of the mark-to-selection delta badge: bold accent text on a
/// dark background, or bold alone under NO_COLOR. The background is a fixed
/// color, not a theme slot, so the NO_COLOR theme cannot blank it.
fn mark_badge_style(theme: &Theme) -> Style {
    if theme.no_color {
        return Style::default().add_modifier(Modifier::BOLD);
    }
    Style::default()
        .fg(theme.accent)
        .bg(Color::Rgb(40, 35, 20))
        .add_modifier(Modifier::BOLD)
}

/// Mark + Delta badge (Feature 1): the time from the marked row to the
/// selected one, in the top-right corner of the pipe row.
fn draw_mark_badge(
    buf: &mut ratatui::buffer::Buffer,
    area: Rect,
    messages: &[FormattedMessage],
    nav: &FlowNavigation,
    theme: &Theme,
) {
    use unicode_width::UnicodeWidthStr;
    let selected_index = nav.selected_index;
    let Some(mi) = nav.mark_index else {
        return;
    };
    if mi == selected_index || mi >= messages.len() || selected_index >= messages.len() {
        return;
    }
    let mark_ts = messages[mi].raw_timestamp;
    let sel_ts = messages[selected_index].raw_timestamp;
    let delta_ms = sel_ts.signed_duration_since(mark_ts).num_milliseconds();
    let badge = if delta_ms.abs() >= 1000 {
        format!("\u{0394} {:+.3}s", delta_ms as f64 / 1000.0)
    } else {
        format!("\u{0394} {:+}ms", delta_ms)
    };
    // Display width, not byte length: the leading `Δ` (U+0394) is 2 bytes
    // but occupies a single column, so byte length would shove the badge
    // one column left of its flush-right position.
    let badge_len = UnicodeWidthStr::width(badge.as_str()) as u16;
    let badge_x = (area.x + area.width).saturating_sub(badge_len + 1);
    let badge_style = mark_badge_style(theme);
    // Render on row 1 (pipe row) at the far right — avoids overlapping endpoint labels
    crate::tui::render::set_string_clipped(buf, area, badge_x, area.y + 1, &badge, badge_style);
}

/// The ladder's geometry and the inputs every row shares.
struct Ladder<'a> {
    /// The area the ladder paints into; also the clip bounds.
    area: Rect,
    /// Pipe column per participant.
    pipes: Vec<u16>,
    /// Width of the timestamp column.
    ts_width: u16,
    /// Style of the participant pipes.
    pipe_style: Style,
    /// Color theme.
    theme: &'a Theme,
    /// `raw_index` of every row whose message carries an operator note,
    /// sorted.
    noted: &'a [usize],
}

impl Ladder<'_> {
    /// Paint `glyph` at every pipe column on row `y`.
    fn draw_pipes(&self, buf: &mut ratatui::buffer::Buffer, y: u16, glyph: &str, style: Style) {
        for &px in &self.pipes {
            crate::tui::render::set_string_clipped(buf, self.area, px, y, glyph, style);
        }
    }

    /// Spacer rows: only render pipes and optional gap timestamp.
    fn draw_spacer_row(&self, buf: &mut ratatui::buffer::Buffer, msg: &FormattedMessage, y: u16) {
        let spacer_style = Style::default()
            .fg(self.theme.muted)
            .add_modifier(Modifier::DIM);
        // Timestamp (gap label on first spacer, blank otherwise)
        if !msg.timestamp.trim().is_empty() {
            crate::tui::render::set_string_clipped(
                buf,
                self.area,
                self.area.x,
                y,
                &msg.timestamp,
                spacer_style,
            );
        }
        // Dotted pipes at all column positions
        self.draw_pipes(buf, y, "\u{250A}", spacer_style); // ┊
    }

    /// Paint one message's main row at `y`: timestamp, pipes, the arrow or
    /// RTP bar, the annotations, the note marker and the selection
    /// highlight.
    fn draw_message_row(&self, buf: &mut ratatui::buffer::Buffer, msg: &FormattedMessage, y: u16) {
        let area = self.area;
        // Timestamp column. The current row is shown by a full-row
        // background highlight applied after all content is drawn (see
        // below) — never a leading marker glyph, which would shift the
        // whole row's content right by one column as the cursor moves.
        if !msg.timestamp.is_empty() {
            // sngrep: the current arrow's time bold, no dimming elsewhere.
            let ts_style = match msg.selection_state {
                SelectionState::Selected if self.theme.sngrep => {
                    msg.timestamp_style.add_modifier(Modifier::BOLD)
                }
                _ if self.theme.sngrep => msg.timestamp_style,
                SelectionState::Selected | SelectionState::Related => msg.timestamp_style,
                SelectionState::Normal => msg.timestamp_style.add_modifier(Modifier::DIM),
            };
            crate::tui::render::set_string_clipped(buf, area, area.x, y, &msg.timestamp, ts_style);
        }

        // Pipes at ALL positions
        self.draw_pipes(buf, y, "\u{2502}", self.pipe_style); // │

        // A captured stream is an arrow between its own columns; only the
        // SDP-derived bar spans the ladder.
        if msg.is_rtp_bar && !msg.is_rtp_stream {
            self.draw_rtp_bar(buf, msg, y);
        } else {
            self.draw_arrow(buf, msg, y);
        }

        self.draw_annotations(buf, msg, y);

        // An operator note on this message: a marker in the column every
        // timestamp mode leaves blank, just left of the first pipe, so no
        // content moves.
        if !msg.is_rtp_bar
            && msg
                .raw_index
                .is_some_and(|r| self.noted.binary_search(&r).is_ok())
        {
            crate::tui::render::set_string_clipped(
                buf,
                area,
                area.x + self.ts_width - 1,
                y,
                crate::annotate::tui::MARKER,
                Style::default()
                    .fg(self.theme.accent)
                    .add_modifier(Modifier::BOLD),
            );
        }

        // Full-row highlight for the current message: patch a background
        // across the whole row (content keeps its own fg). This marks the
        // cursor without shifting any content horizontally.
        // sngrep mode highlights the arrow alone (see `draw_arrow`), not the row.
        if msg.selection_state == SelectionState::Selected && !self.theme.sngrep {
            let row = Rect::new(area.x, y, area.width, 1).intersection(buf.area);
            buf.set_style(row, selection_style(self.theme));
            if !self.theme.no_color && !self.theme.sngrep {
                // Each character keeps its hue but must read on the band
                // (WCAG AA): the default text color is dark on a light
                // terminal. Runs of one color are computed once.
                let mut last = None;
                for x in row.left()..row.right() {
                    let Some(cell) = buf.cell_mut((x, y)) else {
                        continue;
                    };
                    let shown = match last {
                        Some((fg, shown)) if fg == cell.fg => shown,
                        _ => crate::tui::theme::legible_on(cell.fg, SELECTION_BG),
                    };
                    last = Some((cell.fg, shown));
                    cell.fg = shown;
                }
            }
        }
    }

    /// RTP bar: render as a full-width label between the pipes.
    fn draw_rtp_bar(&self, buf: &mut ratatui::buffer::Buffer, msg: &FormattedMessage, y: u16) {
        let left_pipe = self.pipes.first().copied().unwrap_or(self.ts_width);
        let right_pipe = self.pipes.last().copied().unwrap_or(self.area.right());
        let bar_x = left_pipe + 1;
        let bar_width = right_pipe.saturating_sub(left_pipe).saturating_sub(1) as usize;
        let padded = rtp_channel_bar(&msg.label, bar_width);
        let bar_style = match msg.selection_state {
            SelectionState::Selected => msg
                .style
                .patch(selection_style(self.theme))
                .add_modifier(Modifier::BOLD),
            _ => msg.style,
        };
        crate::tui::render::set_string_clipped(buf, self.area, bar_x, y, &padded, bar_style);
    }

    /// Arrow between source and destination pipes, or a self-message loop
    /// when both are the same pipe.
    fn draw_arrow(&self, buf: &mut ratatui::buffer::Buffer, msg: &FormattedMessage, y: u16) {
        // Clamp src_col and dst_col to valid range
        let last = self.pipes.len().saturating_sub(1);
        let src_x = self.pipes[msg.src_col.min(last)];
        let dst_x = self.pipes[msg.dst_col.min(last)];
        let label = arrow_label(msg);
        if src_x == dst_x {
            // ONE endpoint: the message leaves and arrives at the same
            // pipe. There is no span between columns to draw an arrow
            // in, and the old code simply skipped the row — so a PBX
            // talking to itself (every message
            // `100.127.26.27:5060 -> 100.127.26.27:5060`) rendered a
            // pipe and nothing else. The detail pane does not use
            // endpoints, so it showed the whole message beside an empty
            // ladder, which reads as a broken tool rather than as a
            // one-sided capture.
            //
            // Drawn the way a sequence diagram shows a self-message: a
            // loop glyph against the pipe, then the label.
            let style = match msg.selection_state {
                SelectionState::Selected => msg
                    .style
                    .patch(selection_style(self.theme))
                    .add_modifier(Modifier::BOLD),
                _ => msg.style,
            };
            let start = src_x.saturating_add(1);
            let room = self.area.right().saturating_sub(start) as usize;
            if room > 2 {
                // A stream row drops whole fields rather than cutting one.
                let text = if msg.is_rtp_stream {
                    std::iter::once(&label)
                        .chain(&msg.label_fallbacks)
                        .map(|l| format!("\u{21ba} {l}"))
                        .find(|t| t.chars().count() <= room)
                        .unwrap_or_else(|| "\u{21ba}".to_string())
                } else {
                    format!("\u{21ba} {label}")
                };
                crate::tui::render::set_string_clipped(
                    buf,
                    self.area,
                    start,
                    y,
                    truncate_columns(&text, room),
                    style,
                );
            }
            return;
        }
        let shaft = if msg.is_rtp_stream {
            '\u{2550}' // ═ media
        } else if msg.is_response {
            '\u{254C}' // ╌
        } else {
            '\u{2500}' // ─
        };
        // A stream row too long for its gap drops whole fields, as its
        // fallbacks list them, and draws the bare arrow when none fits: a
        // number cut short reads as another number.
        let shown = if msg.is_rtp_stream {
            std::iter::once(&label)
                .chain(&msg.label_fallbacks)
                .find(|l| label_fits(l, src_x, dst_x))
                .map(String::as_str)
        } else {
            Some(label.as_str())
        };
        let (arrow_str, arrow_x) = format_arrow_with_shaft(shown, src_x, dst_x, shaft);
        // sngrep mode: the current arrow (label and shaft) highlighted, the
        // others in their own color, never dimmed.
        let arrow_style = match msg.selection_state {
            SelectionState::Selected if self.theme.sngrep => {
                msg.style.patch(selection_style(self.theme))
            }
            _ if self.theme.sngrep => msg.style,
            SelectionState::Selected => msg
                .style
                .patch(selection_style(self.theme))
                .add_modifier(Modifier::BOLD),
            SelectionState::Related => msg.style,
            SelectionState::Normal => msg.style.add_modifier(Modifier::DIM),
        };
        crate::tui::render::set_string_clipped(buf, self.area, arrow_x, y, &arrow_str, arrow_style);
    }

    /// A line written between an arrow's two pipes (`SdpDisplayMode::Sngrep`:
    /// the arrow's title and its media lines): the pipes, then `text` with
    /// its middle on the middle of the gap, never over the left pipe; for a
    /// message to its own column, five columns right of the pipe. In the
    /// arrow's style, highlighted with it.
    fn draw_media_line(
        &self,
        buf: &mut ratatui::buffer::Buffer,
        msg: &FormattedMessage,
        y: u16,
        text: &str,
        style: Style,
    ) {
        self.draw_pipes(buf, y, "\u{2502}", self.pipe_style);
        let (left, right) = self.arrow_ends(msg);
        let width = u16::try_from(text.chars().count()).unwrap_or(u16::MAX);
        let x = if left == right {
            left.saturating_add(5)
        } else {
            let middle = left + (right - left) / 2;
            middle.saturating_sub(width / 2).max(left + 1)
        };
        let style = match msg.selection_state {
            SelectionState::Selected => style.patch(selection_style(self.theme)),
            _ => style,
        };
        crate::tui::render::set_string_clipped(buf, self.area, x, y, text, style);
    }

    /// The x of the left and the right pipe a message runs between.
    fn arrow_ends(&self, msg: &FormattedMessage) -> (u16, u16) {
        let last = self.pipes.len().saturating_sub(1);
        let a = self.pipes[msg.src_col.min(last)];
        let b = self.pipes[msg.dst_col.min(last)];
        (a.min(b), a.max(b))
    }

    /// The arrow row of sngrep mode: a shaft between the two pipes with one
    /// blank column on each side, its head (`>` or `<`) at the destination
    /// end, three heads (`>>>` / `<<<`) for a retransmission. A message to
    /// its own column is a hook right of the pipe: `─┐` on the row above,
    /// `<┘` on this one (`<┘<` for a retransmission).
    fn draw_sngrep_arrow(
        &self,
        buf: &mut ratatui::buffer::Buffer,
        msg: &FormattedMessage,
        y: u16,
        above_ok: bool,
    ) {
        self.draw_pipes(buf, y, "\u{2502}", self.pipe_style);
        let style = match msg.selection_state {
            SelectionState::Selected => msg.style.patch(selection_style(self.theme)),
            _ => msg.style,
        };
        let put = |buf: &mut ratatui::buffer::Buffer, x: u16, y: u16, s: &str| {
            crate::tui::render::set_string_clipped(buf, self.area, x, y, s, style);
        };
        let (left, right) = self.arrow_ends(msg);
        let heads = if msg.is_retransmission { 3 } else { 1 };
        if left == right {
            // A retransmission adds a second head after the hook.
            let hook = if heads > 1 { "<\u{2518}<" } else { "<\u{2518}" };
            put(buf, left + 1, y, hook);
            if above_ok {
                put(buf, left + 1, y - 1, "\u{2500}\u{2510}");
            }
            return;
        }
        // Columns strictly between the pipes, less one blank on each side.
        let start = left + 2;
        let end = right.saturating_sub(1);
        if end <= start {
            return;
        }
        let len = usize::from(end - start);
        let heads = heads.min(len);
        let last = self.pipes.len().saturating_sub(1);
        let rightward = self.pipes[msg.src_col.min(last)] < self.pipes[msg.dst_col.min(last)];
        let head = if rightward { '>' } else { '<' };
        let shaft: String = (0..len)
            .map(|i| {
                let at_head = if rightward {
                    i >= len - heads
                } else {
                    i < heads
                };
                if at_head { head } else { '\u{2500}' }
            })
            .collect();
        put(buf, start, y, &shaft);
    }

    /// sngrep's times: the absolute time (bold on the current message) at
    /// `y`, the delta to the previous message cyan on the row above.
    fn draw_sngrep_times(
        &self,
        buf: &mut ratatui::buffer::Buffer,
        msg: &FormattedMessage,
        y: u16,
        above_ok: bool,
    ) {
        let ts_style = if msg.selection_state == SelectionState::Selected {
            msg.timestamp_style.add_modifier(Modifier::BOLD)
        } else {
            msg.timestamp_style
        };
        crate::tui::render::set_string_clipped(
            buf,
            self.area,
            self.area.x,
            y,
            &msg.timestamp,
            ts_style,
        );
        if above_ok && let Some(delta) = &msg.sngrep_delta {
            crate::tui::render::set_string_clipped(
                buf,
                self.area,
                self.area.x,
                y - 1,
                delta,
                crate::tui::sngrep_mode::tone(self.theme, Style::default().fg(Color::Cyan)),
            );
        }
    }

    /// Annotations after the rightmost pipe: PDD, SDP delta badge, fold
    /// label. Clipped to the ladder area: anything written past it lands
    /// under the split detail pane (rendered later), so it would either
    /// vanish or corrupt that pane.
    fn draw_annotations(&self, buf: &mut ratatui::buffer::Buffer, msg: &FormattedMessage, y: u16) {
        let area = self.area;
        let theme = self.theme;
        let right_edge = area.x + area.width;
        let mut annotation_x = {
            let rightmost = self.pipes.last().copied().unwrap_or(0);
            rightmost + 1
        };
        let draw_annotation =
            |buf: &mut ratatui::buffer::Buffer, x: u16, s: &str, style: Style| -> u16 {
                if x >= right_edge {
                    return 0;
                }
                let avail = (right_edge - x) as usize;
                let clipped: String = s.chars().take(avail).collect();
                crate::tui::render::set_string_clipped(buf, area, x, y, &clipped, style);
                clipped.chars().count() as u16
            };
        // PDD annotation
        if let Some(ref pdd) = msg.pdd_note {
            let w = draw_annotation(buf, annotation_x, pdd, Style::default().fg(theme.accent));
            annotation_x += w + 1;
        }

        // SDP delta badge (Feature 4)
        if let Some(ref badge) = msg.sdp_badge {
            let badge_str = format!(" [{badge}]");
            let badge_style = Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD);
            let w = draw_annotation(buf, annotation_x, &badge_str, badge_style);
            annotation_x += w;
        }

        // The signaling-diagnosis tag is NOT drawn here. It rides on the
        // arrow label instead — see `arrow_label`: this zone has about one
        // usable column at 80 wide, so an evidence tag placed here would be
        // clipped away and the reader would never know a message had been
        // cited.

        // Fold label (Feature 3)
        if let Some(ref fl) = msg.fold_label {
            let fold_str = format!(" {fl}");
            let fold_style = Style::default()
                .fg(theme.muted)
                .add_modifier(Modifier::ITALIC);
            draw_annotation(buf, annotation_x, &fold_str, fold_style);
        }
    }
}

/// The text drawn on a message's arrow (or beside its self-message loop):
/// the label, a retransmission fold header's count, and any evidence tag.
fn arrow_label(msg: &FormattedMessage) -> String {
    // Retx fold headers carry their count ON the arrow: the
    // annotation zone right of the ladder may be covered by
    // the split detail pane, and a hidden fold reads as data
    // loss. (Auth fold headers already say so in the label.)
    let mut label = match &msg.fold_label {
        Some(fl) if msg.folded_count > 0 && fl.starts_with("(+") => {
            format!("{} (+{} retx)", msg.label, msg.folded_count)
        }
        _ => msg.label.clone(),
    };
    // Evidence tags ride on the arrow for the same reason the retx
    // count above does. The annotation zone right of the ladder
    // starts one column left of the rightmost pipe, so at 80
    // columns there is room for a single character before the
    // clip — a tag drawn there is invisible in practice, and an
    // invisible "this is the message your problem came from" is
    // worse than none, because the reader trusts the ladder to be
    // showing them everything.
    if let Some(ref note) = msg.diagnosis_note {
        label.push_str(&format!(" [{note}]"));
    }
    label
}

/// Which buffer rows the scrolled message window has filled.
struct RowWindow {
    /// The next buffer row to paint, relative to the area's top.
    row: usize,
    /// Logical rows (main rows plus extra lines) passed so far.
    logical_row: usize,
    /// The first row of the footer; painting stops before it.
    max_row: usize,
    /// Logical rows scrolled off the top.
    scroll_offset: usize,
}

impl RowWindow {
    /// Paint the visible rows of one message: its main row and its extra
    /// lines. `Break` once the window is full.
    fn draw_message(
        &mut self,
        buf: &mut ratatui::buffer::Buffer,
        ladder: &Ladder<'_>,
        msg: &FormattedMessage,
    ) -> std::ops::ControlFlow<()> {
        if msg.sngrep_split {
            return self.draw_sngrep_message(buf, ladder, msg);
        }
        let msg_rows = 1 + msg.extra_lines.len();

        // Skip if entirely before the scroll window
        if self.logical_row + msg_rows <= self.scroll_offset {
            self.logical_row += msg_rows;
            return std::ops::ControlFlow::Continue(());
        }

        // Render the main arrow row (may be partially scrolled). A main row
        // scrolled off advances logical but not visual.
        if self.logical_row >= self.scroll_offset && self.row < self.max_row {
            let y = ladder.area.y + self.row as u16;
            if msg.is_spacer {
                ladder.draw_spacer_row(buf, msg, y);
                self.row += 1;
                self.logical_row += msg_rows;
                return self.full();
            }
            ladder.draw_message_row(buf, msg, y);
            self.row += 1;
        }

        // Render extra lines (SDP, RTP markers)
        for (ei, (text, style)) in msg.extra_lines.iter().enumerate() {
            let extra_logical = self.logical_row + 1 + ei;
            if extra_logical >= self.scroll_offset && self.row < self.max_row {
                let y = ladder.area.y + self.row as u16;
                if msg.extra_centered {
                    ladder.draw_media_line(buf, msg, y, text, *style);
                } else {
                    crate::tui::render::set_string_clipped(
                        buf,
                        ladder.area,
                        ladder.area.x,
                        y,
                        text,
                        *style,
                    );
                }
                self.row += 1;
            }
        }

        self.logical_row += msg_rows;
        self.full()
    }

    /// sngrep mode: the label
    /// centered on the first row, the media lines under it, then the arrow
    /// on a row of its own; the time on the row above the arrow, the delta
    /// on the row above that.
    fn draw_sngrep_message(
        &mut self,
        buf: &mut ratatui::buffer::Buffer,
        ladder: &Ladder<'_>,
        msg: &FormattedMessage,
    ) -> std::ops::ControlFlow<()> {
        let n = msg.ladder_rows();
        let title = arrow_label(msg);
        for k in 0..n {
            if self.logical_row + k < self.scroll_offset || self.row >= self.max_row {
                continue;
            }
            let y = ladder.area.y + self.row as u16;
            // Row 2 is the first one under the participant header.
            let above_ok = self.row > 2;
            if k == n - 1 {
                ladder.draw_sngrep_arrow(buf, msg, y, above_ok);
            } else if k == 0 {
                ladder.draw_media_line(buf, msg, y, &title, msg.style);
                ladder.draw_annotations(buf, msg, y);
            } else {
                let (text, style) = &msg.extra_lines[k - 1];
                if msg.extra_centered {
                    ladder.draw_media_line(buf, msg, y, text, *style);
                } else {
                    ladder.draw_pipes(buf, y, "\u{2502}", ladder.pipe_style);
                    crate::tui::render::set_string_clipped(
                        buf,
                        ladder.area,
                        ladder.area.x,
                        y,
                        text,
                        *style,
                    );
                }
            }
            if k == n - 2 {
                ladder.draw_sngrep_times(buf, msg, y, above_ok);
            }
            self.row += 1;
        }
        self.logical_row += n;
        self.full()
    }

    /// `Break` once every row above the footer is painted.
    fn full(&self) -> std::ops::ControlFlow<()> {
        if self.row >= self.max_row {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    }
}

/// The horizontal cell each participant label may occupy: half-open column
/// ranges bounded by the midpoints between neighboring pipes. The midpoint
/// column itself belongs to neither cell, so adjacent labels always keep at
/// least one blank column between them — at any terminal width.
fn participant_label_cells(pipes: &[u16], area_x: u16, area_right: u16) -> Vec<(u16, u16)> {
    let n = pipes.len();
    (0..n)
        .map(|i| {
            let left = if i == 0 {
                area_x
            } else {
                (pipes[i - 1] + pipes[i]) / 2 + 1
            };
            let right = if i == n - 1 {
                area_right
            } else {
                (pipes[i] + pipes[i + 1]) / 2
            };
            (left, right.max(left))
        })
        .collect()
}

/// Paint one participant label per pipe, each truncated (with ellipsis) to
/// its own cell so labels can never collide. Anchoring preserves the classic
/// ladder look: the first label left-aligned on its pipe, the last
/// right-aligned ending on its pipe, middle labels centered on theirs —
/// then clamped into the cell.
///
/// # Arguments
/// * `buf` — buffer to paint into.
/// * `y` — buffer row for the labels (header or footer).
/// * `participants` — one label per pipe.
/// * `pipes` — pipe column per participant, parallel to `participants`.
/// * `cells` — allowed column range per label (from
///   `participant_label_cells`).
/// * `max_label` — additional per-label truncation cap in characters.
/// * `style` — style applied to every label.
///
/// # Side effects
/// Writes the truncated labels into `buf` at row `y`; zero-width cells and
/// empty labels are skipped.
fn draw_participant_labels(
    buf: &mut ratatui::buffer::Buffer,
    y: u16,
    participants: &[Participant],
    pipes: &[u16],
    cells: &[(u16, u16)],
    max_label: usize,
    style: Style,
) {
    // No area is passed here, so the buffer itself is the honest bound.
    // Copied before the mutable borrow.
    let area = buf.area;
    let n = participants.len();
    for (i, p) in participants.iter().enumerate() {
        let (cell_l, cell_r) = cells[i];
        let cell_w = cell_r.saturating_sub(cell_l) as usize;
        if cell_w == 0 {
            continue;
        }
        let lbl = truncate_columns(&p.label, cell_w.min(max_label));
        let lbl_len = lbl.chars().count() as u16;
        if lbl_len == 0 {
            continue;
        }
        let pipe_x = pipes[i];
        let desired = if i == 0 {
            pipe_x
        } else if i == n - 1 {
            (pipe_x + 1).saturating_sub(lbl_len)
        } else {
            pipe_x.saturating_sub(lbl_len / 2)
        };
        // lbl_len <= cell_w, so cell_r - lbl_len >= cell_l: clamp is sound.
        let lbl_x = desired.clamp(cell_l, cell_r - lbl_len);
        crate::tui::render::set_string_clipped(buf, area, lbl_x, y, &lbl, style);
    }
}

/// Render call flow with a fallback "not found" message using direct buffer painting.
///
/// This is the TUI entry point that replaces the Paragraph-based
/// `render_call_flow_lines`. `prepared` is the cached
/// (participants, messages) pair from `prepare_messages`; `None` paints
/// [`CALL_GONE_NOTICE`] into the frame instead of a ladder.
pub fn render_call_flow_direct_or_empty(
    frame: &mut Frame,
    area: Rect,
    prepared: Option<&(Vec<Participant>, Vec<FormattedMessage>)>,
    nav: &FlowNavigation,
    theme: &Theme,
) {
    match prepared {
        Some((participants, msgs)) => {
            render_call_flow_direct(frame, area, participants, msgs, nav, theme);
        }
        None => {
            frame.render_widget(
                Paragraph::new(CALL_GONE_NOTICE)
                    .wrap(Wrap { trim: true })
                    .style(Style::default().fg(theme.bad)),
                area,
            );
        }
    }
}

/// Parameters for the message detail panel (right side of the split view).
pub struct MessageDetailView<'a> {
    /// Call-ID of the dialog holding the message to detail.
    pub call_id: &'a str,
    /// Index of the message to detail (raw index into the dialog).
    pub selected_msg: usize,
    /// Active transaction filter, if the ladder is narrowed to one
    /// transaction. When set, the `[N/M]` header counts the selected
    /// message's position WITHIN that transaction and the transaction's
    /// message count — not the whole dialog (which made the counter look
    /// stuck on a filtered page). `None` = whole-dialog counts.
    pub transaction_filter: Option<&'a (u32, String)>,
    /// Vertical scroll offset in display rows (clamped during render).
    pub scroll_offset: u16,
    /// Highlights the border when the detail pane holds keyboard focus
    /// (Tab toggles it).
    pub focused: bool,
    /// Header-name display form (as captured / expanded / compact).
    pub header_form: crate::tui::header_form::HeaderFormMode,
    /// Wrap long lines at the pane width; when off, lines truncate and
    /// `hscroll` shifts the view horizontally.
    pub wrap: bool,
    /// Horizontal scroll offset (display columns); ignored while `wrap`
    /// is on.
    pub hscroll: u16,
    /// Color theme for the border, title, and SIP highlighting.
    pub theme: &'a Theme,
}

/// What one detail-pane render actually used — visual geometry plus the
/// clamped scroll offsets. The event loop persists the clamps via
/// `RenderFeedback` so stale offsets self-correct on the next frame,
/// and tests assert the scrollbar/scroll math on it directly.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DetailMetrics {
    /// Visual rows of the whole message at the rendered width — WRAPPED
    /// rows when wrapping is on, logical lines otherwise.
    pub total_rows: usize,
    /// Widest line in display columns (pre-wrap).
    pub max_width: usize,
    /// Vertical scroll after clamping to `total_rows - viewport`.
    pub scroll: u16,
    /// Horizontal scroll after clamping (always 0 while wrapping).
    pub hscroll: u16,
    /// Horizontal headroom this geometry leaves: `max_width - pane width`,
    /// and `0` when the widest line already fits the pane. Measured
    /// whether or not wrapping is on — it describes what h-scrolling
    /// *would* have to work with, so the wrapped frame that precedes a `w`
    /// press already carries the answer.
    ///
    /// Reported back so the *controller* can answer "←/→ can't move this"
    /// with a reason instead of silence. Only the render knows the pane
    /// width, so before this existed the controller had no way to tell a
    /// press that scrolled from a press that was clamped to nothing — and
    /// the clamped press said nothing at all (#188).
    pub max_hscroll: u16,
}

/// The detail pane's title: `[pos/count]` and the message's label, the same
/// label the ladder draws.
fn detail_title(pos: usize, count: usize, msg: &crate::sip::SipMessage) -> String {
    format!(" [{pos}/{count}] {} ", msg.label())
}

/// Render the message detail panel (right side of the split view).
///
/// Draws a bordered pane titled `[pos/count] <label>` (see `detail_title`) holding the
/// syntax-highlighted raw SIP message, wrapped or h-scrollable per
/// `view.wrap`, with vertical/horizontal scrollbars when content overflows.
///
/// # Arguments
/// * `frame` — frame to draw into.
/// * `area` — target region including the border.
/// * `store` — dialog store to look the message up in.
/// * `view` — all panel parameters (selection, scrolls, wrap, focus, theme).
///
/// # Returns
/// The `DetailMetrics` this render actually used — total display rows,
/// widest line, and both scroll offsets after clamping — so the caller can
/// persist the clamps and drive scroll keys. Zeroed (`default`) when the
/// dialog or message is missing or the inner area is empty.
///
/// # Side effects
/// Draws the block, content paragraph and any scrollbars into `frame`;
/// paints a fallback notice when the dialog or message is missing.
pub fn render_message_detail(
    frame: &mut Frame,
    area: Rect,
    store: &DialogStore,
    view: &MessageDetailView,
) -> DetailMetrics {
    let MessageDetailView {
        call_id,
        selected_msg,
        transaction_filter: _, // read via `view.transaction_filter` below
        scroll_offset,
        focused,
        header_form,
        wrap,
        hscroll,
        theme,
    } = *view;
    let dialog = match store.get(call_id) {
        Some(d) => d,
        None => {
            let para = Paragraph::new("Dialog not found.").style(Style::default().fg(theme.muted));
            frame.render_widget(para, area);
            return DetailMetrics::default();
        }
    };

    let msg = match dialog.messages.get(selected_msg) {
        Some(m) => m,
        None => {
            let para =
                Paragraph::new("No message selected.").style(Style::default().fg(theme.muted));
            frame.render_widget(para, area);
            return DetailMetrics::default();
        }
    };

    // Header counts follow the ladder: a transaction filter narrows the
    // visible rows, so the counter must count within the transaction, not
    // the whole dialog (else it starts high and barely moves — looking
    // stuck). Unfiltered keeps whole-dialog counts.
    let (pos, count) = match view.transaction_filter {
        Some(key) => {
            let filtered: Vec<usize> = dialog
                .messages
                .iter()
                .enumerate()
                .filter(|(_, m)| crate::tui::call_flow::transaction_key(m).as_ref() == Some(key))
                .map(|(i, _)| i)
                .collect();
            let pos = filtered
                .iter()
                .position(|&i| i == selected_msg)
                .map_or(selected_msg + 1, |p| p + 1);
            (pos, filtered.len().max(1))
        }
        None => (selected_msg + 1, dialog.messages.len()),
    };
    let title = detail_title(pos, count, msg);

    // A focused pane gets a bright, bold border so the user can see which side
    // the arrow keys are driving.
    let border_style = if focused {
        Style::default()
            .fg(theme.selected)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.border)
    };
    // sngrep mode: one blue line left of the raw text, no box, no title, the
    // text in its own colors.
    let block = if theme.sngrep {
        Block::default()
            .borders(Borders::LEFT)
            .border_style(crate::tui::sngrep_mode::tone(
                theme,
                Style::default().fg(Color::Blue),
            ))
    } else {
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .style(border_style)
    };

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let raw_bytes = String::from_utf8_lossy(&msg.raw);
    let raw_text = crate::tui::header_form::reformat_headers(&raw_bytes, header_form);
    let lines = highlight_sip_detail(&raw_text, theme);
    // Widest logical line in display columns — drives the h-scroll clamp
    // and its scrollbar in unwrapped mode.
    let max_width = lines.iter().map(Line::width).max().unwrap_or(0);

    if inner.width == 0 || inner.height == 0 {
        return DetailMetrics {
            total_rows: lines.len(),
            max_width,
            scroll: 0,
            hscroll: 0,
            // A zero-sized pane shows nothing, so nothing can be scrolled
            // into view — the same "no room to move" the controller reports.
            max_hscroll: 0,
        };
    }

    // Wrapping happens HERE, not in the Paragraph: the scrollbar and the
    // scroll clamp must count the same rows that render. Comparing
    // logical lines against a wrapped viewport hid the scrollbar and
    // pinned the scroll to 0 whenever long headers wrapped.
    let display = if wrap {
        wrap_styled_lines(lines, inner.width)
    } else {
        lines
    };
    let total_rows = display.len();

    // Clamp both scrolls so the End key (which sets a large value) and
    // any stale offset never scroll the content entirely out of view.
    let viewport = inner.height as usize;
    let max_scroll = total_rows.saturating_sub(viewport);
    let eff_scroll = (scroll_offset as usize).min(max_scroll) as u16;
    // Headroom is a property of the content and the pane, not of the wrap
    // mode, so it is measured even while wrapping: the frame drawn BEFORE
    // the operator presses `w` is then already able to answer "will ←/→
    // move anything once wrapping is off?". Measuring it as 0 whenever
    // wrapping was on made the first press after `w` — the exact sequence
    // in the field report — decide from a reading that described the
    // wrapped pane rather than the unwrapped one (#188).
    let max_hscroll = max_width.saturating_sub(inner.width as usize);
    // Wrapping has no horizontal offset to apply, however wide the content.
    let eff_hscroll = if wrap {
        0
    } else {
        (hscroll as usize).min(max_hscroll) as u16
    };

    let para = Paragraph::new(display).scroll((eff_scroll, eff_hscroll));
    frame.render_widget(para, inner);

    // Vertical scrollbar on the right border when the message overflows.
    if total_rows > viewport {
        let mut sb_state = ScrollbarState::new(total_rows)
            .viewport_content_length(viewport)
            .position(eff_scroll as usize);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .thumb_style(Style::default().fg(theme.selected))
            .track_style(Style::default().fg(theme.muted));
        frame.render_stateful_widget(scrollbar, area, &mut sb_state);
    }

    // Horizontal scrollbar on the bottom border when unwrapped lines are
    // wider than the pane. Wrapped lines never overflow horizontally, so
    // the wrap check is explicit now that `max_hscroll` no longer folds it in.
    if !wrap && max_hscroll > 0 {
        let mut sb_state = ScrollbarState::new(max_width)
            .viewport_content_length(inner.width as usize)
            .position(eff_hscroll as usize);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::HorizontalBottom)
            .begin_symbol(None)
            .end_symbol(None)
            .thumb_style(Style::default().fg(theme.selected))
            .track_style(Style::default().fg(theme.muted));
        frame.render_stateful_widget(scrollbar, area, &mut sb_state);
    }

    DetailMetrics {
        total_rows,
        max_width,
        scroll: eff_scroll,
        hscroll: eff_hscroll,
        // Saturating rather than truncating: a line wider than 65535
        // columns must still report "there is room to the right", and a
        // wrapping cast would report the opposite.
        max_hscroll: u16::try_from(max_hscroll).unwrap_or(u16::MAX),
    }
}

/// Split styled lines at `width` display columns — character wrapping,
/// display-width aware. A wide glyph (CJK, emoji) that would straddle the
/// boundary moves wholly to the next row; zero-width characters attach to
/// the current row. Every input line yields at least one output row, so
/// row indices stay meaningful for empty lines.
fn wrap_styled_lines(lines: Vec<Line<'static>>, width: u16) -> Vec<Line<'static>> {
    // One wrap rule for the detail pane and the message compare view.
    lines
        .into_iter()
        .flat_map(|line| crate::tui::render::hard_wrap_line(line, width as usize))
        .collect()
}

/// Total logical rows the ladder occupies. Each message paints `1 + extra_lines`
/// rows; this matches the row accounting in `render_call_flow_direct` and so
/// is the correct content length for the ladder scrollbar.
pub fn ladder_total_rows(messages: &[FormattedMessage]) -> usize {
    messages.iter().map(FormattedMessage::ladder_rows).sum()
}

/// Ladder row (in `ladder_total_rows` units) where the `visible_idx`-th
/// non-spacer entry starts — the geometry needed to keep the keyboard
/// selection inside the viewport regardless of spacers and extra lines.
pub fn ladder_row_of_visible(messages: &[FormattedMessage], visible_idx: usize) -> usize {
    let mut row = 0;
    let mut vis = 0;
    for m in messages {
        if !m.is_spacer {
            if vis == visible_idx {
                return row;
            }
            vis += 1;
        }
        row += m.ladder_rows();
    }
    row
}

/// Number of ladder rows visible at once for a given pane height. The ladder
/// reserves two rows at the top (participant labels + pipes) and two at the
/// bottom (footer), so the scrollable window is `height - 4`.
pub fn ladder_visible_rows(height: u16) -> usize {
    (height as usize).saturating_sub(4)
}

/// Render a vertical scrollbar on the right edge of the ladder pane when the
/// flow is taller than the pane. No-op when everything already fits (or the
/// pane is under 5 rows).
///
/// # Arguments
/// * `frame` — frame to draw into.
/// * `area` — the ladder pane; the scrollbar rides its right edge.
/// * `total_rows` — ladder content length (from `ladder_total_rows`).
/// * `position` — current scroll position in ladder rows.
/// * `theme` — colors for the thumb and track.
///
/// # Side effects
/// Draws the stateful scrollbar widget into `frame` when overflowing.
pub fn render_ladder_scrollbar(
    frame: &mut Frame,
    area: Rect,
    total_rows: usize,
    position: usize,
    theme: &Theme,
) {
    let visible = ladder_visible_rows(area.height);
    if total_rows <= visible || area.height < 5 {
        return;
    }
    let mut sb_state = ScrollbarState::new(total_rows)
        .viewport_content_length(visible)
        .position(position);
    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(None)
        .end_symbol(None)
        .thumb_style(Style::default().fg(theme.selected))
        .track_style(Style::default().fg(theme.muted));
    frame.render_stateful_widget(scrollbar, area, &mut sb_state);
}

/// Highlight a raw SIP message for the detail panel.
///
/// Styles `raw_text` line by line: the first line (request/status line)
/// bold, header lines split at the first `:` into a colored name and plain
/// value, and everything after the first blank line (the body) muted +
/// italic. Returns the styled lines; an empty input yields a single
/// "(empty message)" placeholder line.
fn highlight_sip_detail(raw_text: &str, theme: &Theme) -> Vec<Line<'static>> {
    if theme.sngrep && !raw_text.is_empty() {
        return crate::tui::sngrep_mode::tone_lines(
            theme,
            crate::tui::sngrep_mode::syntax_lines(raw_text),
        );
    }
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut in_body = false;
    let mut is_first = true;

    for raw_line in raw_text.lines() {
        if !in_body && raw_line.trim().is_empty() {
            in_body = true;
            lines.push(Line::from(""));
            continue;
        }

        if in_body {
            lines.push(Line::from(Span::styled(
                raw_line.to_string(),
                Style::default()
                    .fg(theme.muted)
                    .add_modifier(Modifier::ITALIC),
            )));
        } else if is_first {
            lines.push(Line::from(Span::styled(
                raw_line.to_string(),
                Style::default()
                    .fg(theme.foreground)
                    .add_modifier(Modifier::BOLD),
            )));
            is_first = false;
        } else if let Some(colon_pos) = raw_line.find(':') {
            let name = &raw_line[..colon_pos];
            let value = &raw_line[colon_pos..];
            lines.push(Line::from(vec![
                Span::styled(name.to_string(), Style::default().fg(theme.header)),
                Span::styled(value.to_string(), Style::default().fg(theme.foreground)),
            ]));
        } else {
            lines.push(Line::from(Span::styled(
                raw_line.to_string(),
                Style::default().fg(theme.foreground),
            )));
        }
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "(empty message)",
            Style::default().fg(theme.muted),
        )));
    }

    lines
}

// ── Ladder formatting (Paragraph path) ─────────────────────────────

/// Format all messages in a dialog as ladder diagram lines.
///
/// Two-column Paragraph-path ladder: the left pipe is the first message's
/// source, the right pipe its destination, and every arrow points by
/// whether a message's source matches the left address. Emits a header
/// row with both endpoint labels, pipe rows top and bottom, and one arrow
/// line per message (with a PDD annotation on the first 180).
///
/// # Arguments
/// * `messages` — the dialog's messages in capture order.
/// * `pdd_ms` — post-dial delay to annotate on the first 180, if known.
/// * `arrow_width` — column span available for each arrow.
/// * `theme` — color theme for timestamps, pipes and arrows.
///
/// # Returns
/// The styled lines; a single "(no messages)" line when `messages` is
/// empty.
pub fn format_ladder(
    messages: &[SipMessage],
    pdd_ms: Option<i64>,
    arrow_width: usize,
    theme: &Theme,
) -> Vec<Line<'static>> {
    if messages.is_empty() {
        return vec![Line::from("(no messages)")];
    }

    let left_addr = format!("{}:{}", messages[0].src_addr, messages[0].src_port);
    let right_addr = format!("{}:{}", messages[0].dst_addr, messages[0].dst_port);

    let left_pipe_col = TS_COL_WIDTH;
    let right_pipe_col = left_pipe_col + 1 + arrow_width;

    let mut lines: Vec<Line<'static>> = Vec::new();

    let left_label = truncate_columns(&left_addr, 25);
    let right_label = truncate_columns(&right_addr, 25);

    lines.push(ladder_header(
        &left_label,
        &right_label,
        left_pipe_col,
        right_pipe_col,
        theme,
    ));

    lines.push(Line::from(ladder_pipe(
        &" ".repeat(TS_COL_WIDTH),
        left_pipe_col,
        right_pipe_col,
    )));

    let mut pdd_annotated = false;

    for msg in messages {
        let ts_str = msg.timestamp.format("%H:%M:%S%.3f").to_string();
        let label = format_message_label(msg);
        let msg_style = message_style(msg, theme);

        let this_src = format!("{}:{}", msg.src_addr, msg.src_port);
        let is_left_to_right = this_src == left_addr;

        let ts_part = format!("{:<width$}", ts_str, width = TS_COL_WIDTH);

        let is_response = !msg.is_request;
        let arrow_span = arrow_width.saturating_sub(1);
        let arrow_line = if is_left_to_right {
            format_arrow_right(&label, arrow_span, is_response)
        } else {
            format_arrow_left(&label, arrow_span, is_response)
        };

        let mut pdd_note = String::new();
        if !pdd_annotated
            && let Some(pdd) = pdd_ms
            && !msg.is_request
            && msg.status_code == Some(180)
        {
            pdd_note = format!("  PDD: {}ms", pdd);
            pdd_annotated = true;
        }

        lines.push(Line::from(vec![
            Span::styled(ts_part, Style::default().fg(theme.muted)),
            Span::styled("\u{2502}", Style::default().fg(theme.muted)),
            Span::styled(arrow_line, msg_style),
            Span::styled("\u{2502}", Style::default().fg(theme.muted)),
            Span::styled(pdd_note, Style::default().fg(theme.accent)),
        ]));
    }

    lines.push(Line::from(ladder_pipe(
        &" ".repeat(TS_COL_WIDTH),
        left_pipe_col,
        right_pipe_col,
    )));

    lines
}

/// Format ladder with full display options (SDP mode, timestamp mode, color, etc.).
///
/// The options-aware variant of `format_ladder` for the Paragraph path:
/// timestamps follow `opts.ts_mode` (Scaled falls back to delta-prev — no
/// spacer rows here), arrows are colored per `opts.color_mode`, SDP info
/// lines follow `opts.sdp_mode`, the selected message gains a
/// `[SELECTED]` marker, and `show_rtp` draws an "RTP stream active" line
/// when a BYE ends an established call.
///
/// # Arguments
/// * `messages` — the dialog's messages in capture order.
/// * `first_ts` — reference timestamp for the delta timestamp modes.
/// * `pdd_ms` — post-dial delay to annotate on the first 180, if known.
/// * `arrow_width` — column span available for each arrow.
/// * `opts` — full display options.
///
/// # Returns
/// The styled lines; a single "(no messages)" line when `messages` is
/// empty.
fn format_ladder_with_options(
    messages: &[SipMessage],
    first_ts: chrono::DateTime<chrono::Utc>,
    pdd_ms: Option<i64>,
    arrow_width: usize,
    opts: &FlowDisplayOptions<'_>,
) -> Vec<Line<'static>> {
    let sdp_mode = opts.sdp_mode;
    let ts_mode = opts.ts_mode;
    let color_mode = opts.color_mode;
    let show_rtp = opts.show_rtp;
    let selected_msg = opts.selected_msg;
    let theme = opts.theme;
    if messages.is_empty() {
        return vec![Line::from("(no messages)")];
    }

    let left_addr = format!("{}:{}", messages[0].src_addr, messages[0].src_port);
    let right_addr = format!("{}:{}", messages[0].dst_addr, messages[0].dst_port);

    let ts_width = TS_COL_WIDTH;
    let left_pipe_col = ts_width;
    let right_pipe_col = left_pipe_col + 1 + arrow_width;

    let mut lines: Vec<Line<'static>> = Vec::new();
    let left_label = truncate_columns(&left_addr, 25);
    let right_label = truncate_columns(&right_addr, 25);

    lines.push(ladder_header(
        &left_label,
        &right_label,
        left_pipe_col,
        right_pipe_col,
        theme,
    ));

    let ts_prefix = " ".repeat(ts_width);
    lines.push(Line::from(ladder_pipe(
        &ts_prefix,
        left_pipe_col,
        right_pipe_col,
    )));

    let mut pdd_done = false;
    let mut in_call = false;
    let mut prev_ts = first_ts;

    for (mi, msg) in messages.iter().enumerate() {
        let (ts_str, ts_style) = match ts_mode {
            TimestampMode::Absolute => {
                let s = format!(
                    "{:<width$}",
                    msg.timestamp.format("%H:%M:%S%.3f"),
                    width = ts_width
                );
                (s, Style::default().fg(theme.muted))
            }
            TimestampMode::DeltaPrev => {
                let d = msg
                    .timestamp
                    .signed_duration_since(prev_ts)
                    .num_milliseconds();
                let s = format!(
                    "{:>width$}",
                    format!("+{:.3}s", d as f64 / 1000.0),
                    width = ts_width - 1
                ) + " ";
                let sty = delta_style(d, theme);
                prev_ts = msg.timestamp;
                (s, sty)
            }
            TimestampMode::DeltaFirst => {
                let d = msg
                    .timestamp
                    .signed_duration_since(first_ts)
                    .num_milliseconds();
                let s = format!(
                    "{:>width$}",
                    format!("+{:.3}s", d as f64 / 1000.0),
                    width = ts_width - 1
                ) + " ";
                let sty = delta_style(d, theme);
                (s, sty)
            }
            TimestampMode::Scaled => {
                // Scaled mode uses delta-prev formatting in the legacy path
                let d = msg
                    .timestamp
                    .signed_duration_since(prev_ts)
                    .num_milliseconds();
                let s = format!(
                    "{:>width$}",
                    format!("+{:.3}s", d as f64 / 1000.0),
                    width = ts_width - 1
                ) + " ";
                let sty = delta_style(d, theme);
                prev_ts = msg.timestamp;
                (s, sty)
            }
        };
        let label = format_message_label(msg);
        let sngrep_sdp = if sdp_mode == SdpDisplayMode::Sngrep {
            crate::tui::sngrep_mode::sdp_info(&label, &msg.body)
        } else {
            None
        };
        let label = sngrep_sdp
            .as_ref()
            .map_or(label, |(title, _)| title.clone());
        let sty = match color_mode {
            ColorMode::Method => message_style(msg, theme),
            ColorMode::CallId => {
                let ci = msg.call_id().unwrap_or("");
                let i = ci.bytes().fold(0usize, |a, b| a.wrapping_add(b as usize));
                super::prepare::cid_style(i, theme)
            }
            ColorMode::CSeq => {
                let cn = msg.cseq().map(|(n, _)| n).unwrap_or(0);
                super::prepare::cid_style(cn as usize, theme)
            }
        };
        let sel = selected_msg == Some(mi);

        let src = format!("{}:{}", msg.src_addr, msg.src_port);
        let ltr = src == left_addr;
        let is_response = !msg.is_request;
        let as_ = arrow_width.saturating_sub(1);
        let al = if ltr {
            format_arrow_right(&label, as_, is_response)
        } else {
            format_arrow_left(&label, as_, is_response)
        };

        let mut pn = String::new();
        if !pdd_done
            && let Some(p) = pdd_ms
            && !msg.is_request
            && msg.status_code == Some(180)
        {
            pn = format!("  PDD: {p}ms");
            pdd_done = true;
        }

        let mut sp = Vec::new();
        if !ts_str.is_empty() {
            sp.push(Span::styled(ts_str, ts_style));
        }
        sp.push(Span::styled("\u{2502}", Style::default().fg(theme.muted)));
        sp.push(Span::styled(al, sty));
        sp.push(Span::styled("\u{2502}", Style::default().fg(theme.muted)));
        if !pn.is_empty() {
            sp.push(Span::styled(pn, Style::default().fg(theme.accent)));
        }
        if sel {
            sp.push(Span::styled(
                "  [SELECTED]",
                Style::default()
                    .fg(theme.selected)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        lines.push(Line::from(sp));

        if sdp_mode != SdpDisplayMode::None
            && let Some(ss) = msg.sdp()
        {
            let ind = " ".repeat(ts_width + 1);
            match sdp_mode {
                SdpDisplayMode::Summary => {
                    let c = format_sdp_codecs(&ss);
                    if !c.is_empty() {
                        lines.push(Line::from(Span::styled(
                            format!("{ind} Codecs: {c}"),
                            Style::default()
                                .fg(theme.muted)
                                .add_modifier(Modifier::ITALIC),
                        )));
                    }
                }
                SdpDisplayMode::Full => {
                    let bt = String::from_utf8_lossy(&msg.body);
                    for sl in bt.lines() {
                        lines.push(Line::from(Span::styled(
                            format!("{ind}  {sl}"),
                            Style::default()
                                .fg(theme.muted)
                                .add_modifier(Modifier::ITALIC),
                        )));
                    }
                }
                SdpDisplayMode::Sngrep => {
                    for media in sngrep_sdp.iter().flat_map(|(_, m)| m) {
                        lines.push(Line::from(Span::styled(format!("{ind}  {media}"), sty)));
                    }
                }
                SdpDisplayMode::None => {}
            }
        }

        if show_rtp {
            if !msg.is_request && msg.status_code == Some(200) {
                in_call = true;
            }
            if msg.is_request && msg.method.as_ref() == Some(&crate::sip::SipMethod::Bye) && in_call
            {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}\u{2500}\u{2500}\u{2500}\u{2500} RTP stream active \u{2500}\u{2500}\u{2500}\u{2500}",
                        " ".repeat(ts_width + 1)
                    ),
                    Style::default().fg(theme.muted),
                )));
                in_call = false;
            }
        }
    }

    lines.push(Line::from(ladder_pipe(
        &ts_prefix,
        left_pipe_col,
        right_pipe_col,
    )));
    lines
}

// ── Tests ───────────────────────────────────────────────────────────

/// Tests for both render paths: RTP channel bars, ladder building, direct
/// buffer painting, label cells, and the detail-pane scroll geometry.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::parse::TransportProto;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    // ── rtp_channel_bar: double-rail centered media channel ───────────

    /// The `═` double-rail glyph the RTP channel bar is built from.
    const RAIL: char = '\u{2550}'; // ═

    /// The bar fills exactly `width` columns, rails on both ends, label
    /// centered, using `═` — never the SIP arrows' single line.
    #[test]
    fn rtp_bar_centers_with_double_rail() -> Result<(), TestError> {
        let bar = rtp_channel_bar(" RTP \u{00B7} PCMU ", 40);
        // Exactly `width` display columns, rails on both ends, label intact.
        assert_eq!(bar.chars().count(), 40);
        assert_eq!(bar.chars().next(), Some(RAIL), "left rail missing");
        assert_eq!(bar.chars().last(), Some(RAIL), "right rail missing");
        assert!(bar.contains("RTP \u{00B7} PCMU"), "label lost");
        // Centered: left/right rail runs differ by at most one (odd padding).
        let left = bar.chars().take_while(|&c| c == RAIL).count();
        let right = bar.chars().rev().take_while(|&c| c == RAIL).count();
        assert!(
            left.abs_diff(right) <= 1,
            "not centered: {left} left vs {right} right rails"
        );
        // The rail must NOT be the single-line `─` used by SIP arrows.
        assert!(
            !bar.contains('\u{2500}'),
            "used single line, not double rail"
        );
        Ok(())
    }

    /// A label wider than the gap clamps to `width` instead of overflowing.
    #[test]
    fn rtp_bar_truncates_instead_of_overflowing() -> Result<(), TestError> {
        // Label wider than the gap → truncated to width, never left-aligned
        // overflow past the pipe. (This was the original bug.)
        let bar = rtp_channel_bar(" RTP \u{00B7} PCMA, PCMU, G722, opus \u{00B7} active ", 8);
        assert_eq!(bar.chars().count(), 8, "must clamp to width");
        Ok(())
    }

    /// A label exactly as wide as the bar gets no rails.
    #[test]
    fn rtp_bar_exact_width_is_label_only() -> Result<(), TestError> {
        let label = "RTP active"; // 10 chars
        let bar = rtp_channel_bar(label, 10);
        assert_eq!(bar, label, "exact fit should not add rails");
        Ok(())
    }

    /// Empty labels, zero width, special/NUL chars and width 1 all render
    /// without panic or overflow.
    #[test]
    fn rtp_bar_adversarial_inputs() -> Result<(), TestError> {
        // Empty label → pure rail.
        let b = rtp_channel_bar("", 6);
        assert_eq!(b, "\u{2550}".repeat(6));
        // Zero width → empty, no panic.
        assert_eq!(rtp_channel_bar(" RTP ", 0), "");
        // Backslash / special chars in the label survive intact.
        let b = rtp_channel_bar(r" a\b\c ", 20);
        assert!(b.contains(r"a\b\c"), "backslashes mangled: {b}");
        assert_eq!(b.chars().count(), 20);
        // Embedded NUL is carried through without truncating the string.
        let b = rtp_channel_bar(" a\0b ", 10);
        assert!(b.contains('\0'), "NUL dropped");
        assert_eq!(b.chars().count(), 10);
        // Width 1, multi-char label → single truncated char, no panic.
        assert_eq!(rtp_channel_bar("xyz", 1).chars().count(), 1);
        Ok(())
    }

    /// An empty dialog formats to the single "(no messages)" line.
    #[test]
    fn format_ladder_empty_messages() -> Result<(), TestError> {
        let theme = crate::tui::Theme::default();
        let lines = format_ladder(&[], None, 40, &theme);
        assert_eq!(lines.len(), 1);
        Ok(())
    }

    // ── Arrow DIRECTION: requests and responses point opposite ways ────

    /// A request travels A→B (arrowhead ▶ on the right); its response
    /// travels B→A (arrowhead ◀ on the left). Regression guard for the gap
    /// where the ladder direction was never asserted end to end — only the
    /// request/response *src↔dst* swap makes the arrow flip, so this
    /// exercises real A→B / B→A messages, not the glyph helper in isolation.
    #[test]
    fn ladder_request_points_right_response_points_left() -> Result<(), TestError> {
        let theme = crate::tui::Theme::default();
        // req() is A→B, resp() is B→A (src/dst swapped), as on a real wire.
        let msgs = vec![
            req("INVITE", "1 INVITE", "dir-call", base_ts()?)?,
            resp(200, "OK", "1 INVITE", "dir-call", base_ts()?)?,
        ];
        let lines = format_ladder(&msgs, None, 48, &theme);
        let text: Vec<String> = lines.iter().map(line_to_string).collect();
        let invite = text
            .iter()
            .find(|l| l.contains("INVITE"))
            .ok_or("INVITE row")?;
        let ok = text
            .iter()
            .find(|l| l.contains("200"))
            .ok_or("200 OK row")?;

        // Request: rightward only.
        assert!(
            invite.contains('\u{25B6}') && !invite.contains('\u{25C0}'),
            "request must point right (▶), got: {invite:?}"
        );
        // Response: leftward only — the bug the perf.pcap capture *looked* like
        // (it was actually one-directional synthetic data; here the response is
        // genuinely B→A and must reverse).
        assert!(
            ok.contains('\u{25C0}') && !ok.contains('\u{25B6}'),
            "response must point left (◀), got: {ok:?}"
        );
        Ok(())
    }

    /// Faithful rendering: when a (malformed/synthetic) response carries the
    /// SAME src→dst as the request — e.g. a one-directional load corpus —
    /// the arrow follows the actual packet addresses (forward), it is NOT
    /// force-flipped by status code. This documents that arrow direction is
    /// wire-driven.
    #[test]
    fn ladder_arrow_follows_actual_src_dst_not_status() -> Result<(), TestError> {
        let theme = crate::tui::Theme::default();
        // Build a 200 OK that (wrongly) travels A→B, like perf.pcap's responses.
        let raw = build_raw(
            "SIP/2.0 200 OK",
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKfwd",
                "From: \"Alice\" <sip:alice@10.0.0.1>;tag=t1",
                "To: \"Bob\" <sip:bob@10.0.0.2>;tag=t2",
                "Call-ID: fwd-call",
                "CSeq: 1 INVITE",
            ],
            "",
        );
        let fwd_resp = crate::sip::parser::parse_sip(
            &raw,
            base_ts()?,
            ip_a(),
            ip_b(), // A→B, NOT swapped
            5060,
            5060,
            TransportProto::Udp,
        )?;
        let msgs = vec![req("INVITE", "1 INVITE", "fwd-call", base_ts()?)?, fwd_resp];
        let lines = format_ladder(&msgs, None, 48, &theme);
        let text: Vec<String> = lines.iter().map(line_to_string).collect();
        let ok = text
            .iter()
            .find(|l| l.contains("200"))
            .ok_or("200 OK row")?;
        // Same src→dst as the request ⇒ same (rightward) direction. Faithful to
        // the wire, not flipped by the 2xx status.
        assert!(
            ok.contains('\u{25B6}') && !ok.contains('\u{25C0}'),
            "a response that travels A→B on the wire must render forward, got: {ok:?}"
        );
        Ok(())
    }

    /// A parsed single-message dialog yields header + bars + message lines.
    #[test]
    fn format_ladder_produces_lines() -> Result<(), TestError> {
        use crate::sip::parser::parse_sip;
        use std::net::{IpAddr, Ipv4Addr};

        let raw = b"INVITE sip:bob@example.com SIP/2.0\r\n\
                     From: <sip:alice@example.com>;tag=t1\r\n\
                     To: <sip:bob@example.com>\r\n\
                     Call-ID: ladder-test@example.com\r\n\
                     CSeq: 1 INVITE\r\n\
                     Content-Length: 0\r\n\r\n";

        let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2024, 1, 1, 0, 0, 0)
            .single()
            .ok_or("invalid fixture timestamp")?;
        let msg = parse_sip(
            raw,
            ts,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            5060,
            5060,
            TransportProto::Udp,
        )?;

        let theme = crate::tui::Theme::default();
        let lines = format_ladder(&[msg], None, 50, &theme);
        // Should have header + bar + message + closing bar
        assert!(lines.len() >= 4);
        Ok(())
    }

    // ── Shared helpers for the builder/render coverage tests ───────────

    use crate::sip::dialog_store::DialogStore;
    use crate::sip::parser::parse_sip;
    use chrono::{DateTime, TimeDelta, Utc};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::net::{IpAddr, Ipv4Addr};

    /// Fixture endpoint A (10.0.0.1), the request originator.
    fn ip_a() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }
    /// Fixture endpoint B (10.0.0.2), the request target.
    fn ip_b() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    }
    /// Fixed base timestamp all fixture dialogs are built from.
    fn base_ts() -> Result<DateTime<Utc>, TestError> {
        Ok(
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
        )
    }

    /// Assemble raw SIP bytes from `first_line`, `headers` and `body`,
    /// appending a computed Content-Length header.
    fn build_raw(first_line: &str, headers: &[&str], body: &str) -> Vec<u8> {
        let mut s = String::new();
        s.push_str(first_line);
        s.push_str("\r\n");
        for h in headers {
            s.push_str(h);
            s.push_str("\r\n");
        }
        s.push_str(&format!("Content-Length: {}\r\n", body.len()));
        s.push_str("\r\n");
        s.push_str(body);
        s.into_bytes()
    }

    /// A->B request message.
    fn req(
        method: &str,
        cseq: &str,
        call_id: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_raw(
            &format!("{method} sip:bob@10.0.0.2 SIP/2.0"),
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKreq",
                "From: \"Alice\" <sip:alice@10.0.0.1>;tag=t1",
                "To: \"Bob\" <sip:bob@10.0.0.2>",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: {cseq}"),
            ],
            "",
        );
        Ok(parse_sip(
            &raw,
            ts,
            ip_a(),
            ip_b(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// B->A response message.
    fn resp(
        status: u16,
        reason: &str,
        cseq: &str,
        call_id: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_raw(
            &format!("SIP/2.0 {status} {reason}"),
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKreq",
                "From: \"Alice\" <sip:alice@10.0.0.1>;tag=t1",
                "To: \"Bob\" <sip:bob@10.0.0.2>;tag=t2",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: {cseq}"),
            ],
            "",
        );
        Ok(parse_sip(
            &raw,
            ts,
            ip_b(),
            ip_a(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// INVITE A->B carrying an SDP offer.
    fn invite_with_sdp(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let sdp = "v=0\r\n\
                   o=- 1 1 IN IP4 10.0.0.1\r\n\
                   s=-\r\n\
                   c=IN IP4 10.0.0.1\r\n\
                   t=0 0\r\n\
                   m=audio 20000 RTP/AVP 0 8\r\n\
                   a=rtpmap:0 PCMU/8000\r\n\
                   a=rtpmap:8 PCMA/8000\r\n";
        let raw = build_raw(
            "INVITE sip:bob@10.0.0.2 SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKsdp",
                "From: \"Alice\" <sip:alice@10.0.0.1>;tag=t1",
                "To: \"Bob\" <sip:bob@10.0.0.2>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Type: application/sdp",
            ],
            sdp,
        );
        Ok(parse_sip(
            &raw,
            ts,
            ip_a(),
            ip_b(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Baseline `FlowDisplayOptions`: SDP off, absolute timestamps, method
    /// coloring, no RTP, no selection — tests override individual fields.
    fn opts<'a>(theme: &'a Theme) -> FlowDisplayOptions<'a> {
        let resolver: &'static crate::names::NameResolver =
            Box::leak(Box::new(crate::names::NameResolver::new()));
        FlowDisplayOptions {
            sdp_mode: SdpDisplayMode::None,
            ts_mode: TimestampMode::Absolute,
            color_mode: ColorMode::Method,
            show_rtp: false,
            selected_msg: None,
            theme,
            resolver,
            name_mode: crate::names::NameMode::Off,
            rtp_streams: &[],
            fold: true,
        }
    }

    /// Flatten a styled line to its plain text.
    fn line_to_string(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    /// Flatten styled lines to newline-joined plain text.
    fn lines_to_string(lines: &[Line<'_>]) -> String {
        lines
            .iter()
            .map(line_to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Store with a complete INVITE/180/200/ACK/BYE/200 dialog.
    fn store_full_dialog(call_id: &str) -> Result<DialogStore, TestError> {
        let t = base_ts()?;
        let mut store = DialogStore::new(100, false);
        store.process_message(req("INVITE", "1 INVITE", call_id, t)?);
        store.process_message(resp(
            180,
            "Ringing",
            "1 INVITE",
            call_id,
            t + TimeDelta::seconds(1),
        )?);
        store.process_message(resp(
            200,
            "OK",
            "1 INVITE",
            call_id,
            t + TimeDelta::seconds(2),
        )?);
        store.process_message(req(
            "ACK",
            "1 ACK",
            call_id,
            t + TimeDelta::milliseconds(2100),
        )?);
        store.process_message(req("BYE", "2 BYE", call_id, t + TimeDelta::seconds(30))?);
        store.process_message(resp(
            200,
            "OK",
            "2 BYE",
            call_id,
            t + TimeDelta::seconds(30),
        )?);
        Ok(store)
    }

    /// A `TestBackend` terminal of the given size.
    fn terminal(w: u16, h: u16) -> Result<Terminal<TestBackend>, TestError> {
        Ok(Terminal::new(TestBackend::new(w, h))?)
    }

    /// Dump the terminal buffer as newline-separated rows of symbols.
    fn buffer_text(term: &Terminal<TestBackend>) -> Result<String, TestError> {
        let buf = term.backend().buffer();
        let area = buf.area;
        let mut out = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                out.push_str(buf.cell((x, y)).ok_or("cell() returned None")?.symbol());
            }
            out.push('\n');
        }
        Ok(out)
    }

    // ── direct-path selection highlight (R2: no shifting marker) ────────

    /// A minimal INVITE `FormattedMessage` with the given timestamp text,
    /// selection state and columns; all other fields defaulted.
    fn fmt_msg(
        ts: &str,
        state: SelectionState,
        src_col: usize,
        dst_col: usize,
    ) -> Result<FormattedMessage, TestError> {
        Ok(FormattedMessage {
            timestamp: ts.to_string(),
            timestamp_style: Style::default(),
            label: "INVITE".to_string(),
            style: Style::default(),
            src_col,
            dst_col,
            pdd_note: None,
            extra_lines: Vec::new(),
            extra_centered: false,
            selected: matches!(state, SelectionState::Selected),
            call_id: "c@test".to_string(),
            selection_state: state,
            is_response: false,
            raw_timestamp: DateTime::<Utc>::from_timestamp(1_700_000_000, 0)
                .ok_or("from_timestamp() returned None")?,
            folded_count: 0,
            fold_label: None,
            is_spacer: false,
            sdp_badge: None,
            is_retransmission: false,
            is_rtp_bar: false,
            is_rtp_stream: false,
            label_fallbacks: Vec::new(),
            raw_index: None,
            diagnosis_note: None,
            sngrep_split: false,
            sngrep_delta: None,
        })
    }

    /// A dialog with ONE endpoint still shows its messages.
    ///
    /// Reported from a real Asterisk capture: selecting the first INVITE, and
    /// the CANCELs, showed full message detail beside an EMPTY ladder. Four of
    /// that capture's eight dialogs were the PBX talking to ITSELF — every
    /// message `100.127.26.27:5060 -> 100.127.26.27:5060` — which collapses to
    /// a single participant, so `src_x == dst_x` and the arrow branch was
    /// skipped entirely. The pipe glyph still painted, so the pane looked
    /// present and empty rather than obviously broken.
    ///
    /// A PBX looping through itself is ordinary, as is any hairpinned leg
    /// captured on one interface.
    #[test]
    fn a_single_endpoint_dialog_still_paints_its_messages() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts = vec![Participant {
            addr: "100.127.26.27:5060".into(),
            label: "100.127.26.27:5060".into(),
        }];
        // Every message leaves and arrives at the same column, as the capture does.
        let msgs = vec![fmt_msg("11:58:49.000", SelectionState::Selected, 0, 0)?, {
            let mut m = fmt_msg("11:58:49.100", SelectionState::Normal, 0, 0)?;
            m.label = "CANCEL".into();
            m
        }];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let mut term = terminal(80, 24)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
        })?;
        let buf = term.backend().buffer().clone();
        let text: String = (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");

        assert!(
            text.contains("INVITE"),
            "a self-addressed INVITE must still appear in the ladder; got:\n{text}"
        );
        assert!(
            text.contains("CANCEL"),
            "a self-addressed CANCEL must still appear in the ladder; got:\n{text}"
        );
        Ok(())
    }

    /// Paint a two-column ladder of `msgs` (the first selected) at 120x12.
    fn paint_two(
        msgs: &[FormattedMessage],
        theme: &Theme,
    ) -> Result<ratatui::buffer::Buffer, TestError> {
        let parts: Vec<Participant> = ["10.99.0.1:5060", "10.99.0.2:5060"]
            .iter()
            .map(|a| Participant {
                addr: (*a).into(),
                label: (*a).into(),
            })
            .collect();
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let mut term = terminal(120, 12)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, msgs, &nav, theme);
        })?;
        Ok(term.backend().buffer().clone())
    }

    /// The row of `buf` holding `needle`, and the column it starts at.
    fn find_in(buf: &ratatui::buffer::Buffer, needle: &str) -> Option<(u16, u16)> {
        (0..buf.area.height).find_map(|y| {
            let line: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
            line.find(needle)
                .map(|b| (y, line[..b].chars().count() as u16))
        })
    }

    /// sngrep mode draws the call flow as sngrep's window does: the media
    /// lines centered between the arrow's pipes in the arrow's color, the
    /// current arrow and its media lines in reverse video with no band
    /// across the row, its time bold, the pipes and the other arrows in
    /// their own colors, never dimmed.
    #[test]
    fn sngrep_flow_colors_and_highlight_match_sngrep() -> Result<(), TestError> {
        let mut theme = Theme::default();
        crate::tui::sngrep_mode::apply_theme(&mut theme);
        let red = crate::tui::sngrep_mode::arrow_style(true);
        let mut inv = fmt_msg("12:00:00.000", SelectionState::Selected, 0, 1)?;
        inv.label = "INV (192.0.2.26)".into();
        inv.style = red;
        inv.timestamp_style = Style::default();
        inv.extra_lines = vec![("audio 12220 (PCMU)".into(), red)];
        inv.extra_centered = true;
        let mut ok = fmt_msg("12:00:01.000", SelectionState::Normal, 1, 0)?;
        ok.label = "100 Trying".into();
        ok.style = crate::tui::sngrep_mode::arrow_style(false);
        ok.timestamp_style = Style::default();
        let buf = paint_two(&[inv, ok], &theme)?;
        let pipes = pipes_for(2, 120);

        let (ty, tx) = find_in(&buf, "INV (192.0.2.26)").ok_or("no title")?;
        let title = &buf[(tx, ty)];
        assert!(title.modifier.contains(Modifier::REVERSED), "{title:?}");
        assert_eq!(title.fg, Color::Red, "the request's title in red");
        assert_eq!(title.bg, Color::Reset, "no band behind the current arrow");
        assert!(
            buf[(0, ty)].modifier.contains(Modifier::BOLD),
            "current time bold"
        );
        assert_eq!(
            buf[(pipes[0], ty)].fg,
            Color::Reset,
            "pipes in the default color"
        );

        let (my, mx) = find_in(&buf, "audio 12220 (PCMU)").ok_or("no media line")?;
        assert_eq!(my, ty + 1, "the media line is under its arrow");
        let len = "audio 12220 (PCMU)".len() as u16;
        let mid = pipes[0] + (pipes[1] - pipes[0]) / 2;
        assert_eq!(mx, mid - len / 2, "centered between the pipes");
        assert!(
            buf[(mx, my)].modifier.contains(Modifier::REVERSED),
            "the current arrow's media line is reversed too"
        );
        assert_eq!(buf[(mx, my)].fg, Color::Red, "in the arrow's color");
        assert_eq!(
            buf[(pipes[0], my)].symbol(),
            "\u{2502}",
            "pipes run through it"
        );

        let (ry, rx) = find_in(&buf, "100 Trying").ok_or("no 100")?;
        let other = &buf[(rx, ry)];
        assert_eq!(other.fg, Color::Green, "a response in green");
        assert!(!other.modifier.contains(Modifier::DIM), "never dimmed");
        assert!(
            !other.modifier.contains(Modifier::REVERSED),
            "only the current arrow is reversed"
        );
        Ok(())
    }

    /// sipnab's own mode keeps its own ladder: the band across the current
    /// row and the other arrows dimmed.
    #[test]
    fn own_mode_flow_highlight_is_unchanged() -> Result<(), TestError> {
        let theme = Theme::default();
        let sel = fmt_msg("12:00:00.000", SelectionState::Selected, 0, 1)?;
        let mut other = fmt_msg("12:00:01.000", SelectionState::Normal, 1, 0)?;
        other.label = "100 Trying".into();
        let buf = paint_two(&[sel, other], &theme)?;
        let (ty, _) = find_in(&buf, "INVITE").ok_or("no INVITE")?;
        assert_eq!(buf[(0, ty)].bg, SELECTION_BG, "the band spans the row");
        let (ry, rx) = find_in(&buf, "100 Trying").ok_or("no 100")?;
        assert!(
            buf[(rx, ry)].modifier.contains(Modifier::DIM),
            "sipnab's mode dims the other arrows"
        );
        Ok(())
    }

    /// A captured RTP stream's row is an arrow between ITS columns, pointing
    /// at the receiver, with a double-rail shaft that sets media apart from
    /// signaling; not the centered bar across every column (#495).
    #[test]
    fn a_stream_row_is_an_arrow_from_sender_to_receiver() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts: Vec<Participant> = ["10.0.0.1:5060", "10.0.0.2:5060", "10.0.0.40"]
            .iter()
            .map(|a| Participant {
                addr: (*a).into(),
                label: (*a).into(),
            })
            .collect();
        let stream = |src: usize, dst: usize, label: &str| -> Result<FormattedMessage, TestError> {
            let mut m = fmt_msg("12:00:01.000", SelectionState::Normal, src, dst)?;
            m.label = label.into();
            m.is_rtp_bar = true;
            m.is_rtp_stream = true;
            Ok(m)
        };
        let msgs = vec![
            fmt_msg("12:00:00.000", SelectionState::Selected, 0, 1)?,
            stream(0, 2, "RTP (PCMA) 250")?,
            stream(2, 1, "RTP (PCMA) one-way 9")?,
        ];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let mut term = terminal(120, 12)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
        })?;
        let text = buffer_text(&term)?;
        let row = |needle: &str| -> Result<String, TestError> {
            Ok(text
                .lines()
                .find(|l| l.contains(needle))
                .ok_or_else(|| format!("no row with {needle:?}:\n{text}"))?
                .to_string())
        };
        let right = row("RTP (PCMA) 250")?;
        let left = row("RTP (PCMA) one-way 9")?;
        let pipes = pipes_for(3, 120);
        let at = |line: &str, x: u16| line.chars().nth(usize::from(x));
        // 0 -> 2: the shaft starts after pipe 0 and the head sits against
        // pipe 2.
        assert_eq!(at(&right, pipes[2] - 1), Some('\u{25B6}'), "{right}");
        assert_eq!(at(&right, pipes[2]), Some('\u{2502}'), "{right}");
        assert_eq!(at(&right, pipes[0] + 1), Some('\u{2550}'), "{right}");
        assert_eq!(at(&right, pipes[0]), Some('\u{2502}'), "{right}");
        // 2 -> 1: the head is just right of pipe 1, pipe 0 is untouched.
        assert_eq!(at(&left, pipes[1] + 1), Some('\u{25C0}'), "{left}");
        assert_eq!(at(&left, pipes[2] - 1), Some('\u{2550}'), "{left}");
        assert_eq!(at(&left, pipes[0] + 1), Some(' '), "{left}");
        Ok(())
    }

    /// A stream row too long for its gap drops whole fields, never part of
    /// one: the ports first, then the packet count. A number is never cut
    /// (`55068` drawn as `5506...` reads as another port), no ellipsis is
    /// drawn, and the arrowhead always shows the direction. Where the ports
    /// fit, they are drawn (#495).
    #[test]
    fn a_narrow_stream_row_drops_whole_fields_never_part_of_a_number() -> Result<(), TestError> {
        use crate::tui::call_flow::{RtpFlowStream, prepare_messages};
        use std::net::SocketAddr;
        let theme = Theme::default();
        let t0 = base_ts()?;
        let msgs = vec![
            req("INVITE", "1 INVITE", "narrow@test", t0)?,
            resp(
                200,
                "OK",
                "1 INVITE",
                "narrow@test",
                t0 + TimeDelta::seconds(1),
            )?,
        ];
        let stream = |src: SocketAddr, dst: SocketAddr, n: u64| RtpFlowStream {
            key: crate::rtp::stream::StreamKey::new(0, src, dst),
            codec: Some("PCMU".to_string()),
            payload_type: 0,
            first_seen: t0 + TimeDelta::seconds(2),
            packet_count: n,
            health: crate::tui::stream_list::StreamHealth::Good,
        };
        let a = SocketAddr::new(ip_a(), 8014);
        let b = SocketAddr::new(ip_b(), 55068);
        let streams = vec![stream(a, b, 194), stream(b, a, 187)];
        let resolver = crate::names::NameResolver::new();
        let opts = FlowDisplayOptions {
            sdp_mode: SdpDisplayMode::None,
            ts_mode: TimestampMode::Absolute,
            color_mode: ColorMode::Method,
            show_rtp: true,
            selected_msg: None,
            theme: &theme,
            resolver: &resolver,
            name_mode: crate::names::NameMode::Off,
            rtp_streams: &streams,
            fold: true,
        };
        let (parts, rows) =
            prepare_messages(&msgs, t0, None, &opts, &std::collections::HashSet::new());
        let whole = ["194", "187", "8014", "55068"];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let mut saw_ports = false;
        let mut saw_count_without_ports = false;
        for width in 20..=120u16 {
            let mut term = terminal(width, 12)?;
            term.draw(|f| {
                let area = f.area();
                render_call_flow_direct(f, area, &parts, &rows, &nav, &theme);
            })?;
            let text = buffer_text(&term)?;
            if text.contains("too small") || text.contains("too narrow") {
                // No ladder at this size: the notice is all there is.
                continue;
            }
            let stream_rows: Vec<String> = text
                .lines()
                .filter(|l| l.contains('\u{2550}') || l.contains("RTP"))
                .map(|l| l.chars().skip(TS_COL_WIDTH).collect())
                .collect();
            assert_eq!(stream_rows.len(), 2, "width {width}:\n{text}");
            for row in &stream_rows {
                assert!(
                    !row.contains("...") && !row.contains('\u{2026}'),
                    "width {width}: no ellipsis: {row}"
                );
                assert!(
                    row.contains('\u{25B6}') || row.contains('\u{25C0}'),
                    "width {width}: the arrowhead shows the direction: {row}"
                );
                assert!(
                    row.contains('\u{2550}'),
                    "width {width}: a shaft beside the head: {row}"
                );
                for number in row
                    .split(|c: char| !c.is_ascii_digit())
                    .filter(|w| !w.is_empty())
                {
                    assert!(
                        whole.contains(&number),
                        "width {width}: {number:?} is part of a number: {row}"
                    );
                }
            }
            if stream_rows.iter().any(|r| r.contains("8014\u{2192}55068")) {
                saw_ports = true;
            }
            if stream_rows
                .iter()
                .any(|r| r.contains("RTP (PCMU) 194 ") && !r.contains("8014"))
            {
                saw_count_without_ports = true;
            }
        }
        assert!(saw_ports, "the ports are drawn where they fit");
        assert!(
            saw_count_without_ports,
            "a gap too narrow for the ports still shows codec and count"
        );
        Ok(())
    }

    /// Failure: under NO_COLOR the delta badge paints no background color.
    /// It painted a fixed dark RGB background.
    #[test]
    fn the_delta_badge_paints_no_color_under_no_color() {
        let style = mark_badge_style(&Theme::monochrome());
        assert_eq!(style.bg, None, "no background color: {style:?}");
        assert!(
            matches!(style.fg, None | Some(Color::Reset)),
            "no text color: {style:?}"
        );
    }

    /// Success: under NO_COLOR the delta badge is still bold.
    #[test]
    fn the_delta_badge_stays_bold_under_no_color() {
        let style = mark_badge_style(&Theme::monochrome());
        assert!(
            style.add_modifier.contains(Modifier::BOLD),
            "bold: {style:?}"
        );
    }

    /// Edge: with a color theme the badge keeps its accent text on the dark
    /// background, as before.
    #[test]
    fn the_delta_badge_keeps_its_colors_with_the_default_theme() {
        let theme = Theme::default();
        let style = mark_badge_style(&theme);
        assert_eq!(style.bg, Some(Color::Rgb(40, 35, 20)), "background");
        assert_eq!(style.fg, Some(theme.accent), "accent text");
    }

    /// Two participants and two INVITE rows, the first selected, drawn at
    /// 80x24 with `theme`. Returns the buffer.
    fn selected_row_buffer(theme: &Theme) -> Result<ratatui::buffer::Buffer, TestError> {
        let parts = vec![
            Participant {
                addr: "192.0.2.1:5060".into(),
                label: "192.0.2.1:5060".into(),
            },
            Participant {
                addr: "192.0.2.2:5060".into(),
                label: "192.0.2.2:5060".into(),
            },
        ];
        let msgs = vec![
            fmt_msg("12:00:00.000", SelectionState::Selected, 0, 1)?,
            fmt_msg("12:00:00.100", SelectionState::Normal, 1, 0)?,
        ];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let mut term = terminal(80, 24)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, theme);
        })?;
        Ok(term.backend().buffer().clone())
    }

    /// The rows of `buf` that hold `text`.
    fn rows_with(buf: &ratatui::buffer::Buffer, text: &str) -> Vec<u16> {
        (0..buf.area.height)
            .filter(|&y| {
                let row: String = (0..buf.area.width)
                    .filter_map(|x| buf.cell((x, y)).map(ratatui::buffer::Cell::symbol))
                    .collect();
                row.contains(text)
            })
            .collect()
    }

    /// Failure: under NO_COLOR the selected row paints no background color.
    /// It painted a fixed dark RGB band, which hid the terminal's own dark
    /// text on a light terminal.
    #[test]
    fn the_selected_row_paints_no_color_under_no_color() -> Result<(), TestError> {
        let buf = selected_row_buffer(&Theme::monochrome())?;
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let cell = buf.cell((x, y)).ok_or("cell() returned None")?;
                assert_eq!(cell.bg, Color::Reset, "cell ({x}, {y})");
            }
        }
        Ok(())
    }

    /// Success: under NO_COLOR the selected row is marked with reverse
    /// video across its whole width, and no other row is.
    #[test]
    fn the_selected_row_is_reversed_under_no_color() -> Result<(), TestError> {
        let buf = selected_row_buffer(&Theme::monochrome())?;
        let selected = rows_with(&buf, "12:00:00.000");
        assert_eq!(selected.len(), 1, "one selected row");
        for y in 0..buf.area.height {
            for x in [0, buf.area.width - 1] {
                let cell = buf.cell((x, y)).ok_or("cell() returned None")?;
                assert_eq!(
                    cell.modifier.contains(Modifier::REVERSED),
                    selected.contains(&y),
                    "cell ({x}, {y})"
                );
            }
        }
        Ok(())
    }

    /// Success: with the default theme every character on the selected row
    /// meets WCAG AA against the selection band. Its text was the terminal
    /// default, which is dark on a light terminal, on the dark band.
    #[test]
    fn selected_row_text_meets_aa_on_the_selection_band() -> Result<(), TestError> {
        let buf = selected_row_buffer(&Theme::default())?;
        let selected = rows_with(&buf, "12:00:00.000");
        let y = *selected.first().ok_or("no selected row")?;
        for x in 0..buf.area.width {
            let cell = buf.cell((x, y)).ok_or("cell() returned None")?;
            assert_eq!(cell.bg, SELECTION_BG, "cell ({x}, {y})");
            if cell.symbol().trim().is_empty() {
                continue;
            }
            let r = crate::tui::theme::contrast_ratio(cell.fg, SELECTION_BG)
                .ok_or_else(|| format!("cell ({x}, {y}) text {:?} is unmeasured", cell.fg))?;
            assert!(r >= crate::tui::theme::AA_TEXT_CONTRAST, "({x}, {y}) {r}:1");
        }
        Ok(())
    }

    /// Edge: on the selected row a color that already passes on the band is
    /// kept, next to default-colored text that is replaced: each run of one
    /// color is judged on its own.
    #[test]
    fn a_passing_color_on_the_selected_row_is_kept() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts = vec![
            Participant {
                addr: "192.0.2.1:5060".into(),
                label: "192.0.2.1:5060".into(),
            },
            Participant {
                addr: "192.0.2.2:5060".into(),
                label: "192.0.2.2:5060".into(),
            },
        ];
        let mut selected = fmt_msg("12:00:00.000", SelectionState::Selected, 0, 1)?;
        selected.style = Style::default().fg(Color::LightGreen);
        let msgs = vec![selected];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let mut term = terminal(80, 24)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
        })?;
        let buf = term.backend().buffer().clone();
        let y = *rows_with(&buf, "12:00:00.000")
            .first()
            .ok_or("no selected row")?;
        let first = buf.cell((0, y)).ok_or("cell() returned None")?;
        assert_eq!(first.fg, Color::White, "default text is replaced");
        let arrow = (0..buf.area.width)
            .filter_map(|x| buf.cell((x, y)))
            .find(|c| c.symbol() == "\u{2500}")
            .ok_or("no arrow shaft on the selected row")?;
        assert_eq!(arrow.fg, Color::LightGreen, "a passing color is kept");
        Ok(())
    }

    /// Edge: with the default theme the selected row is not reversed; the
    /// band alone marks it, as before.
    #[test]
    fn the_selected_row_is_not_reversed_with_the_default_theme() -> Result<(), TestError> {
        let buf = selected_row_buffer(&Theme::default())?;
        for y in 0..buf.area.height {
            let cell = buf.cell((0, y)).ok_or("cell() returned None")?;
            assert!(!cell.modifier.contains(Modifier::REVERSED), "row {y}");
        }
        Ok(())
    }

    /// The current row is marked by a full-width background highlight, never
    /// a leading glyph: no '▎'/'>' anywhere, and content is NOT shifted
    /// right — the selected row's timestamp still begins in column 0 (SNB UX
    /// fix R2).
    #[test]
    fn direct_render_selection_highlights_row_without_shifting() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts = vec![
            Participant {
                addr: "10.0.0.1:5060".into(),
                label: "10.0.0.1:5060".into(),
            },
            Participant {
                addr: "10.0.0.2:5060".into(),
                label: "10.0.0.2:5060".into(),
            },
        ];
        let msgs = vec![
            fmt_msg("12:00:00.000", SelectionState::Selected, 0, 1)?,
            fmt_msg("12:00:00.100", SelectionState::Normal, 1, 0)?,
        ];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let mut term = terminal(80, 24)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
        })?;
        let buf = term.backend().buffer().clone();

        // No leading marker glyph survived anywhere.
        assert!(
            !buffer_text(&term)?.contains('\u{258E}'),
            "marker '▎' must be gone"
        );

        // Exactly one row carries the selection background, and on that row the
        // selected timestamp starts at column 0 (not shifted to column 1).
        let mut highlit_rows = Vec::new();
        for y in 0..buf.area.height {
            if buf.cell((0, y)).ok_or("cell() returned None")?.style().bg == Some(SELECTION_BG) {
                highlit_rows.push(y);
            }
        }
        assert_eq!(
            highlit_rows.len(),
            1,
            "exactly one highlighted (selected) row"
        );
        let y = highlit_rows[0];
        let row: String = (0..buf.area.width)
            .map(|x| {
                buf.cell((x, y))
                    .map(|c| c.symbol().to_string())
                    .ok_or("cell outside the buffer")
            })
            .collect::<Result<_, _>>()?;
        assert!(
            row.starts_with("12:00:00.000"),
            "ts at col 0, unshifted: {row:?}"
        );
        Ok(())
    }

    /// The timestamp of a row that is neither selected nor related is
    /// dimmed; the selected and related rows keep their timestamp style.
    #[test]
    fn only_unrelated_rows_dim_their_timestamp() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts = vec![
            Participant {
                addr: "10.0.0.1:5060".into(),
                label: "10.0.0.1:5060".into(),
            },
            Participant {
                addr: "10.0.0.2:5060".into(),
                label: "10.0.0.2:5060".into(),
            },
        ];
        let msgs = vec![
            fmt_msg("12:00:00.000", SelectionState::Normal, 0, 1)?,
            fmt_msg("12:00:00.100", SelectionState::Selected, 1, 0)?,
            fmt_msg("12:00:00.200", SelectionState::Related, 0, 1)?,
        ];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 1,
            noted: Vec::new(),
        };
        let mut term = terminal(80, 24)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
        })?;
        let buf = term.backend().buffer().clone();
        let dim = |y: u16| -> Result<bool, TestError> {
            Ok(buf
                .cell((0, y))
                .ok_or_else(|| format!("row {y} has a cell at column 0"))?
                .style()
                .add_modifier
                .contains(Modifier::DIM))
        };
        // Message rows start at row 2.
        assert!(dim(2)?, "the unrelated row's timestamp is dimmed");
        assert!(!dim(3)?, "the selected row's timestamp is not dimmed");
        assert!(!dim(4)?, "a related row's timestamp is not dimmed");
        Ok(())
    }

    /// The mark/delta badge is right-aligned against the ladder's reserved
    /// last column. Its leading glyph is the multibyte `Δ` (U+0394, 1 display
    /// column but 2 bytes); positioning by byte length shoves the whole badge
    /// one column left. The badge "Δ +100ms" is 8 display columns, so on an
    /// 80-column area the `Δ` must sit at column 71 (= width - 9), landing the
    /// badge's last glyph in the penultimate column.
    #[test]
    fn direct_render_delta_badge_right_aligned_with_multibyte_glyph() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts = vec![
            Participant {
                addr: "10.0.0.1:5060".into(),
                label: "10.0.0.1:5060".into(),
            },
            Participant {
                addr: "10.0.0.2:5060".into(),
                label: "10.0.0.2:5060".into(),
            },
        ];
        let mut m0 = fmt_msg("12:00:00.000", SelectionState::Normal, 0, 1)?;
        m0.raw_timestamp = DateTime::<Utc>::from_timestamp_millis(1_700_000_000_000)
            .ok_or("from_timestamp_millis() returned None")?;
        let mut m1 = fmt_msg("12:00:00.100", SelectionState::Selected, 1, 0)?;
        m1.raw_timestamp = DateTime::<Utc>::from_timestamp_millis(1_700_000_000_100)
            .ok_or("from_timestamp_millis() returned None")?;
        let msgs = vec![m0, m1];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: Some(0),
            selected_index: 1,
            noted: Vec::new(),
        };
        let w = 80u16;
        let mut term = terminal(w, 24)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
        })?;
        let buf = term.backend().buffer().clone();

        // The badge lives on the pipe row (area.y + 1 == row 1).
        let mut dcol = None;
        for x in 0..w {
            if buf.cell((x, 1)).ok_or("cell outside the buffer")?.symbol() == "\u{0394}" {
                dcol = Some(x);
                break;
            }
        }
        let dcol = dcol.ok_or("Δ badge must be present on the pipe row")?;
        assert_eq!(
            dcol,
            w - 9,
            "badge must be flush-right (Δ at width-9), got column {dcol}"
        );
        Ok(())
    }

    /// The evidence annotation actually reaches the drawn buffer.
    ///
    /// `prepare` has tests for which messages get a note; this covers the other
    /// half, that the note is drawn. Without it the field could be populated
    /// correctly and never rendered, and every test would still pass — the same
    /// unwired-code trap the JSON surface has a test for.
    #[test]
    fn direct_render_draws_the_diagnosis_note() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts = vec![
            Participant {
                addr: "10.0.0.1:5060".into(),
                label: "10.0.0.1:5060".into(),
            },
            Participant {
                addr: "10.0.0.2:5060".into(),
                label: "10.0.0.2:5060".into(),
            },
        ];
        let mut m0 = fmt_msg("12:00:00.000", SelectionState::Normal, 0, 1)?;
        m0.raw_timestamp = DateTime::<Utc>::from_timestamp_millis(1_700_000_000_000)
            .ok_or("from_timestamp_millis() returned None")?;
        m0.sdp_badge = None;
        m0.diagnosis_note = Some("FAILURE".to_string());
        let msgs = vec![m0];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let w = 80u16;
        let mut term = terminal(w, 24)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
        })?;
        let buf = term.backend().buffer().clone();

        // Search every row: which row the annotation lands on depends on the
        // ladder layout, and pinning the row number here would test the layout
        // rather than the annotation.
        let mut all = String::new();
        for y in 0..8u16 {
            let row: String = (0..w)
                .map(|x| buf.cell((x, y)).map(|c| c.symbol()).unwrap_or(" "))
                .collect();
            all.push_str(&format!("{y}: {row}\n"));
        }
        assert!(
            all.contains("[FAILURE]"),
            "the evidence annotation must be drawn; buffer was:\n{all}"
        );
        Ok(())
    }

    // ── participant label cells (multi-leg header/footer collisions) ────

    /// Pipes exactly as `render_call_flow_direct` computes them.
    fn pipes_for(n: usize, width: u16) -> Vec<u16> {
        let ts = TS_COL_WIDTH as u16;
        if n <= 1 {
            vec![ts]
        } else {
            let usable = width.saturating_sub(ts + 2);
            (0..n)
                .map(|i| ts + (i as u16 * usable / (n as u16 - 1)))
                .collect()
        }
    }

    /// Cells are pairwise disjoint AND keep at least one blank column
    /// between neighbors, for every participant count and width the ladder
    /// can render — the invariant that makes label collisions impossible.
    #[test]
    fn label_cells_disjoint_with_a_separator_at_any_geometry() -> Result<(), TestError> {
        for n in 1..=6usize {
            for width in [30u16, 45, 58, 80, 98, 200] {
                let pipes = pipes_for(n, width);
                let cells = participant_label_cells(&pipes, 0, width);
                assert_eq!(cells.len(), n);
                for (l, r) in &cells {
                    assert!(l <= r, "n={n} w={width}: inverted cell ({l},{r})");
                    assert!(*r <= width, "n={n} w={width}: cell past edge");
                }
                for w in cells.windows(2) {
                    assert!(
                        w[0].1 < w[1].0,
                        "n={n} w={width}: cells {:?} and {:?} touch/overlap",
                        w[0],
                        w[1]
                    );
                }
            }
        }
        Ok(())
    }

    /// Every header/footer token must reconstruct to exactly one participant
    /// label (verbatim or an ellipsis truncation of it) — the shipped defect
    /// rendered "172.16.98172.16.98.101:5060" garbage instead.
    fn assert_labels_reconstruct(row: &str, labels: &[&str]) -> Result<(), TestError> {
        let tokens: Vec<&str> = row.split_whitespace().collect();
        assert_eq!(
            tokens.len(),
            labels.len(),
            "one token per participant, got {tokens:?} for {labels:?}"
        );
        let mut used = vec![false; labels.len()];
        for tok in &tokens {
            let hit = labels.iter().enumerate().find(|(i, l)| {
                !used[*i]
                    && (*l == tok
                        || (tok.ends_with("...")
                            && tok.len() > 3
                            && l.starts_with(&tok[..tok.len() - 3]))
                        || (tok.len() <= 3 && l.starts_with(*tok)))
            });
            match hit {
                Some((i, _)) => used[i] = true,
                None => {
                    return Err(
                        format!("token {tok:?} matches no label of {labels:?} in {row:?}").into(),
                    );
                }
            }
        }
        Ok(())
    }

    /// A ladder too narrow for its participants says so in full, both
    /// remedies included, wrapped inside the pane. It was a one-row clipped
    /// notice with no remedy, and a narrow pane is exactly where a one-row
    /// notice loses its tail.
    #[test]
    fn a_too_narrow_ladder_names_both_remedies_in_full() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts: Vec<Participant> = (1..=7)
            .map(|i| Participant {
                addr: format!("10.0.0.{i}:5060"),
                label: format!("10.0.0.{i}"),
            })
            .collect();
        let msgs = vec![fmt_msg("12:00:00.000", SelectionState::Normal, 0, 1)?];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 0,
            noted: Vec::new(),
        };
        let mut term = terminal(40, 12)?;
        term.draw(|f| {
            let a = f.area();
            render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
        })?;
        let joined = buffer_text(&term)?
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(joined.contains(TOO_NARROW_NOTICE), "{joined}");
        Ok(())
    }

    /// Six packed B2BUA participants with long ip:port and resolved-name
    /// labels: the header and footer rows must never paint colliding
    /// garbage, at the demo width and at much tighter ones.
    #[test]
    fn packed_multileg_labels_never_collide() -> Result<(), TestError> {
        let theme = Theme::default();
        let labels = [
            "172.16.98.1:44285",
            "172.16.98.101:5060",
            "172.16.98.145:40216",
            "b2bua-core.example.co",
            "10.255.255.254:65535",
            "sbc-edge.example.com",
        ];
        for n in [3usize, 4, 6] {
            for width in [58u16, 69, 98] {
                let parts: Vec<Participant> = labels[..n]
                    .iter()
                    .map(|l| Participant {
                        addr: l.to_string(),
                        label: truncate_columns(l, 20),
                    })
                    .collect();
                let msgs = vec![fmt_msg("12:00:00.000", SelectionState::Normal, 0, 1)?];
                let nav = FlowNavigation {
                    scroll_offset: 0,
                    mark_index: None,
                    selected_index: 0,
                    noted: Vec::new(),
                };
                let mut term = terminal(width, 12)?;
                term.draw(|f| {
                    let a = f.area();
                    render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
                })?;
                let text = buffer_text(&term)?;
                let rows: Vec<&str> = text.lines().collect();
                if text.contains("Too narrow for the ladder") {
                    continue; // legitimately refused, nothing painted
                }
                let truncated: Vec<String> = parts.iter().map(|p| p.label.clone()).collect();
                let refs: Vec<&str> = truncated.iter().map(String::as_str).collect();
                assert_labels_reconstruct(rows[0], &refs)?;
                assert_labels_reconstruct(rows[11], &refs)?;
            }
        }
        Ok(())
    }

    /// A single participant keeps its label at the pipe, and adversarial
    /// labels (multibyte, empty) never panic or collide at tiny widths.
    #[test]
    fn label_cells_adversarial_inputs() -> Result<(), TestError> {
        let theme = Theme::default();
        for (label, width) in [
            ("übérlöng-nämé-øn-a-b2büa-lég.example.com", 34u16),
            ("", 40),
            ("x", 30),
            ("no-spaces-very-long-label-overflowing", 31),
        ] {
            let parts = vec![Participant {
                addr: "10.0.0.1:5060".into(),
                label: label.to_string(),
            }];
            let msgs = vec![fmt_msg("12:00:00.000", SelectionState::Normal, 0, 0)?];
            let nav = FlowNavigation {
                scroll_offset: 0,
                mark_index: None,
                selected_index: 0,
                noted: Vec::new(),
            };
            let mut term = terminal(width, 8)?;
            term.draw(|f| {
                let a = f.area();
                render_call_flow_direct(f, a, &parts, &msgs, &nav, &theme);
            })?;
            // Nothing may bleed past the area (set_string would have
            // clipped, but the cells must already bound it).
            let text = buffer_text(&term)?;
            assert!(!text.is_empty());
        }
        Ok(())
    }

    /// Fold info must be visible INSIDE the ladder area: the retx count
    /// rides on the arrow label itself, and no annotation may bleed past the
    /// area's right edge — the split detail pane renders there and covers
    /// anything written into that region (which made folds look like silent
    /// data loss).
    #[test]
    fn fold_count_visible_in_ladder_and_no_bleed_past_area() -> Result<(), TestError> {
        let theme = Theme::default();
        let parts = vec![
            Participant {
                addr: "10.0.0.1:5060".into(),
                label: "10.0.0.1:5060".into(),
            },
            Participant {
                addr: "10.0.0.2:5060".into(),
                label: "10.0.0.2:5060".into(),
            },
        ];
        let mut hdr = fmt_msg("12:00:00.000", SelectionState::Normal, 0, 1)?;
        hdr.folded_count = 2;
        hdr.fold_label = Some("(+2 retx) - press e to expand".to_string());
        let msgs = vec![hdr];
        let nav = FlowNavigation {
            scroll_offset: 0,
            mark_index: None,
            selected_index: 99,
            noted: Vec::new(),
        };
        let mut term = terminal(120, 24)?;
        term.draw(|f| {
            let ladder = Rect::new(0, 0, 60, 24);
            render_call_flow_direct(f, ladder, &parts, &msgs, &nav, &theme);
        })?;
        let buf = term.backend().buffer().clone();
        let mut ladder_text = String::new();
        for y in 0..24u16 {
            for x in 0..60u16 {
                ladder_text.push_str(buf.cell((x, y)).ok_or("cell() returned None")?.symbol());
            }
            ladder_text.push('\n');
        }
        assert!(
            ladder_text.contains("INVITE (+2 retx)"),
            "retx count must ride on the arrow inside the ladder:\n{ladder_text}"
        );
        for y in 0..24u16 {
            for x in 60..120u16 {
                assert_eq!(
                    buf.cell((x, y)).ok_or("cell() returned None")?.symbol(),
                    " ",
                    "annotation bled outside the ladder area at ({x},{y}):\n{ladder_text}"
                );
            }
        }
        Ok(())
    }

    // ── build_call_flow_lines / _with_width ────────────────────────────

    /// A full dialog builds one line per message plus header and bars, and
    /// names every method/status.
    #[test]
    fn build_lines_full_dialog_has_methods_and_status() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("full@test")?;
        let (count, lines) = build_call_flow_lines(&store, "full@test", &theme).ok_or("some")?;
        let stored = store
            .get("full@test")
            .ok_or("get() returned None")?
            .messages
            .len();
        assert_eq!(count, stored);
        // header + top bar + N messages + bottom bar
        assert_eq!(lines.len(), stored + 3);
        let text = lines_to_string(&lines);
        for needle in ["10.0.0.1:5060", "INVITE", "180", "200", "ACK", "BYE"] {
            assert!(text.contains(needle), "missing {needle} in:\n{text}");
        }
        Ok(())
    }

    /// An unknown Call-ID yields `None`.
    #[test]
    fn build_lines_missing_dialog_returns_none() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = DialogStore::new(100, false);
        assert!(build_call_flow_lines(&store, "nope@test", &theme).is_none());
        Ok(())
    }

    /// The PDD annotation lands on the 180 Ringing line.
    #[test]
    fn build_lines_pdd_annotation_on_180() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("pdd@test")?;
        // 120-wide default => PDD annotated against the 180 Ringing.
        let (_c, lines) = build_call_flow_lines(&store, "pdd@test", &theme).ok_or("some")?;
        let text = lines_to_string(&lines);
        assert!(text.contains("PDD:"), "expected PDD annotation in:\n{text}");
        Ok(())
    }

    /// A too-narrow width clamps to `MIN_ARROW_WIDTH` without changing the
    /// logical line count.
    #[test]
    fn build_lines_narrow_width_clamps_arrow() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("narrow@test")?;
        // width 20 forces saturating_sub to 0 -> MIN_ARROW_WIDTH path.
        let narrow = build_call_flow_lines_with_width(&store, "narrow@test", 20, &theme)
            .ok_or("some")?
            .1;
        let wide = build_call_flow_lines_with_width(&store, "narrow@test", 200, &theme)
            .ok_or("some")?
            .1;
        // Same logical line count regardless of width.
        assert_eq!(narrow.len(), wide.len());
        // Narrow header should be shorter than the wide one (smaller arrow span).
        let nh = line_to_string(&narrow[0]).chars().count();
        let wh = line_to_string(&wide[0]).chars().count();
        assert!(nh < wh, "narrow header {nh} should be < wide {wh}");
        Ok(())
    }

    /// A one-message dialog builds header + bar + message + bar.
    #[test]
    fn build_lines_single_message_dialog() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut store = DialogStore::new(100, false);
        store.process_message(req("INVITE", "1 INVITE", "one@test", base_ts()?)?);
        let (count, lines) = build_call_flow_lines(&store, "one@test", &theme).ok_or("some")?;
        assert_eq!(count, 1);
        // header + bar + 1 message + bar
        assert_eq!(lines.len(), 4);
        assert!(lines_to_string(&lines).contains("INVITE"));
        Ok(())
    }

    /// Provisional (100) and error-final (480) responses both render.
    #[test]
    fn build_lines_provisional_then_error_final() -> Result<(), TestError> {
        let theme = Theme::default();
        let t = base_ts()?;
        let mut store = DialogStore::new(100, false);
        store.process_message(req("INVITE", "1 INVITE", "err@test", t)?);
        store.process_message(resp(
            100,
            "Trying",
            "1 INVITE",
            "err@test",
            t + TimeDelta::milliseconds(50),
        )?);
        store.process_message(resp(
            480,
            "Temporarily Unavailable",
            "1 INVITE",
            "err@test",
            t + TimeDelta::seconds(1),
        )?);
        let (count, lines) = build_call_flow_lines(&store, "err@test", &theme).ok_or("some")?;
        assert_eq!(count, 3);
        let text = lines_to_string(&lines);
        assert!(text.contains("100"));
        assert!(text.contains("480"));
        Ok(())
    }

    // ── build_call_flow_lines_with_options ─────────────────────────────

    /// A selected message gains the `[SELECTED]` marker in the options path.
    #[test]
    fn build_lines_with_options_selected_marker() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("opt@test")?;
        let mut o = opts(&theme);
        o.selected_msg = Some(2);
        let (_c, lines) =
            build_call_flow_lines_with_options(&store, "opt@test", 120, &o).ok_or("some")?;
        assert!(lines_to_string(&lines).contains("[SELECTED]"));
        Ok(())
    }

    /// sngrep SDP mode names the arrow `INV (address)` and lists each
    /// media under it, in the ladder and in its text form alike.
    #[test]
    fn sngrep_sdp_mode_in_ladder_and_text() -> Result<(), TestError> {
        let theme = Theme::default();
        let t = base_ts()?;
        let mut store = DialogStore::new(100, false);
        store.process_message(invite_with_sdp("sng@test", t)?);
        let mut o = opts(&theme);
        o.sdp_mode = SdpDisplayMode::Sngrep;
        let (_c, lines) =
            build_call_flow_lines_with_options(&store, "sng@test", 120, &o).ok_or("some")?;
        let text = lines_to_string(&lines);
        assert!(text.contains("INV (10.0.0.1)"), "{text}");
        assert!(text.contains("audio 20000 (PCMU)"), "{text}");

        let dialog = store.get("sng@test").ok_or("dialog")?;
        let (_p, rows) = super::super::prepare::prepare_messages(
            &dialog.messages,
            t,
            None,
            &o,
            &std::collections::HashSet::new(),
        );
        assert_eq!(rows[0].label, "INV (10.0.0.1)", "the sngrep SDP title");
        assert_eq!(
            rows[0].extra_lines[0].0, "audio 20000 (PCMU)",
            "one media line per RTP stream"
        );
        assert!(
            rows[0].extra_centered,
            "sngrep's media lines are centered between the pipes"
        );
        Ok(())
    }

    /// Summary SDP mode lists codecs and `show_rtp` draws the legacy
    /// "RTP stream active" line at the BYE.
    #[test]
    fn build_lines_with_options_sdp_summary_and_rtp() -> Result<(), TestError> {
        let theme = Theme::default();
        let t = base_ts()?;
        let mut store = DialogStore::new(100, false);
        store.process_message(invite_with_sdp("sdp@test", t)?);
        store.process_message(resp(
            200,
            "OK",
            "1 INVITE",
            "sdp@test",
            t + TimeDelta::seconds(1),
        )?);
        store.process_message(req(
            "ACK",
            "1 ACK",
            "sdp@test",
            t + TimeDelta::milliseconds(1100),
        )?);
        store.process_message(req("BYE", "2 BYE", "sdp@test", t + TimeDelta::seconds(10))?);
        let mut o = opts(&theme);
        o.sdp_mode = SdpDisplayMode::Summary;
        o.show_rtp = true;
        let (_c, lines) =
            build_call_flow_lines_with_options(&store, "sdp@test", 120, &o).ok_or("some")?;
        let text = lines_to_string(&lines);
        // SDP summary lists codecs; show_rtp draws an "RTP stream active" bar at BYE.
        assert!(
            text.contains("Codecs:"),
            "expected codec summary in:\n{text}"
        );
        assert!(
            text.contains("RTP stream active"),
            "expected RTP bar in:\n{text}"
        );
        Ok(())
    }

    /// Full SDP mode emits the raw SDP body lines.
    #[test]
    fn build_lines_with_options_sdp_full_emits_body_lines() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut store = DialogStore::new(100, false);
        store.process_message(invite_with_sdp("sdpfull@test", base_ts()?)?);
        let mut o = opts(&theme);
        o.sdp_mode = SdpDisplayMode::Full;
        let (_c, lines) =
            build_call_flow_lines_with_options(&store, "sdpfull@test", 120, &o).ok_or("some")?;
        let text = lines_to_string(&lines);
        assert!(
            text.contains("m=audio 20000"),
            "expected raw SDP body in:\n{text}"
        );
        assert!(text.contains("a=rtpmap:0 PCMU/8000"));
        Ok(())
    }

    /// DeltaPrev mode renders relative "+n.nnns" timestamps.
    #[test]
    fn build_lines_with_options_delta_prev_timestamps() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("delta@test")?;
        let mut o = opts(&theme);
        o.ts_mode = TimestampMode::DeltaPrev;
        let (_c, lines) =
            build_call_flow_lines_with_options(&store, "delta@test", 120, &o).ok_or("some")?;
        // Delta-prev renders "+<n>s" relative timestamps.
        assert!(lines_to_string(&lines).contains("+"));
        Ok(())
    }

    /// The options path also yields `None` for an unknown Call-ID.
    #[test]
    fn build_lines_with_options_missing_dialog_none() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = DialogStore::new(100, false);
        let o = opts(&theme);
        assert!(build_call_flow_lines_with_options(&store, "absent@test", 120, &o).is_none());
        Ok(())
    }

    // ── build_extended_flow_lines ──────────────────────────────────────

    /// The extended view carries the "Extended flow" header even without
    /// correlated legs.
    #[test]
    fn extended_flow_single_leg_header() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("ext@test")?;
        let o = opts(&theme);
        let (count, lines) =
            build_extended_flow_lines(&store, "ext@test", 120, &o).ok_or("some")?;
        assert_eq!(count, 6);
        let text = lines_to_string(&lines);
        assert!(
            text.contains("Extended flow:"),
            "missing header in:\n{text}"
        );
        assert!(text.contains("correlated leg"));
        assert!(text.contains("INVITE"));
        Ok(())
    }

    /// The extended view yields `None` for an unknown Call-ID.
    #[test]
    fn extended_flow_missing_dialog_none() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = DialogStore::new(100, false);
        let o = opts(&theme);
        assert!(build_extended_flow_lines(&store, "gone@test", 120, &o).is_none());
        Ok(())
    }

    // ── render_call_flow / render_call_flow_lines ──────────────────────

    /// `render_call_flow` paints the dialog's methods into the buffer.
    #[test]
    fn render_call_flow_paints_buffer() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("render@test")?;
        let mut term = terminal(100, 30)?;
        let area = Rect::new(0, 0, 100, 30);
        term.draw(|f| render_call_flow(f, area, &store, "render@test", 0, &theme))?;
        let text = buffer_text(&term)?;
        assert!(text.contains("INVITE"), "buffer:\n{text}");
        assert!(text.contains("BYE"));
        assert!(!text.contains("Dialog not found"));
        Ok(())
    }

    /// A missing dialog paints the [`CALL_GONE_NOTICE`] fallback.
    #[test]
    fn render_call_flow_missing_shows_fallback() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = DialogStore::new(100, false);
        let mut term = terminal(80, 10)?;
        let area = Rect::new(0, 0, 80, 10);
        term.draw(|f| render_call_flow(f, area, &store, "missing@test", 0, &theme))?;
        assert!(
            buffer_text(&term)?
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(CALL_GONE_NOTICE)
        );
        Ok(())
    }

    /// A 40-column terminal still renders (wrapped) without panicking.
    #[test]
    fn render_call_flow_narrow_width() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("rnarrow@test")?;
        let mut term = terminal(40, 20)?;
        let area = Rect::new(0, 0, 40, 20);
        term.draw(|f| render_call_flow(f, area, &store, "rnarrow@test", 0, &theme))?;
        // Still renders the wrapped ladder without panicking; some content present.
        let text = buffer_text(&term)?;
        assert!(
            text.contains("INVITE") || text.contains("10.0.0.1"),
            "buffer:\n{text}"
        );
        Ok(())
    }

    /// Scrolling past the header rows brings later messages into view.
    #[test]
    fn render_call_flow_lines_scroll_offset() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("scroll@test")?;
        let mut term = terminal(100, 6)?;
        let area = Rect::new(0, 0, 100, 6);
        // Scroll past the header rows so later messages appear at the top.
        term.draw(|f| {
            render_call_flow_lines(f, area, 4, &theme, || {
                build_call_flow_lines_with_width(&store, "scroll@test", 100, &theme)
            })
        })?;
        let text = buffer_text(&term)?;
        // With offset 4 (header+bar+INVITE+180 scrolled away) the 200/ACK/BYE show.
        assert!(
            text.contains("BYE") || text.contains("ACK") || text.contains("200"),
            "buffer:\n{text}"
        );
        Ok(())
    }

    /// A builder returning `None` paints the fallback message.
    #[test]
    fn render_call_flow_lines_builder_returns_none() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut term = terminal(60, 8)?;
        let area = Rect::new(0, 0, 60, 8);
        term.draw(|f| render_call_flow_lines(f, area, 0, &theme, || None))?;
        assert!(
            buffer_text(&term)?
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(CALL_GONE_NOTICE)
        );
        Ok(())
    }

    // ── scrollbar / focus helpers ──────────────────────────────────────

    /// The viewport is the pane height minus the 4 header/footer rows,
    /// saturating at 0.
    #[test]
    fn ladder_visible_rows_reserves_header_footer() -> Result<(), TestError> {
        // 2 rows for participant labels + pipes, 2 for footer.
        assert_eq!(ladder_visible_rows(30), 26);
        assert_eq!(ladder_visible_rows(4), 0);
        assert_eq!(ladder_visible_rows(0), 0);
        Ok(())
    }

    /// An overflowing message reports its row count and paints the vertical
    /// scrollbar thumb.
    #[test]
    fn message_detail_reports_lines_and_renders_scrollbar() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("detail@test")?;
        // A short pane forces the SIP message to overflow → scrollbar path.
        let mut term = terminal(40, 6)?;
        let area = Rect::new(0, 0, 40, 6);
        let mut lines = DetailMetrics::default();
        term.draw(|f| {
            lines = render_message_detail(
                f,
                area,
                &store,
                &MessageDetailView {
                    call_id: "detail@test",
                    selected_msg: 0,
                    transaction_filter: None,
                    scroll_offset: 0,
                    focused: true,
                    header_form: crate::tui::header_form::HeaderFormMode::AsCaptured,
                    wrap: true,
                    hscroll: 0,
                    theme: &theme,
                },
            );
        })?;
        assert!(
            lines.total_rows > 0,
            "detail panel should report its content line count"
        );
        // The thumb glyph '█' is unique to the scrollbar (the block border uses
        // box-drawing chars), so its presence proves the scrollbar painted.
        let text = buffer_text(&term)?;
        assert!(
            text.contains('\u{2588}'),
            "scrollbar thumb not painted:\n{text}"
        );
        Ok(())
    }

    /// No scrollbar is painted when the whole message fits the pane.
    #[test]
    fn message_detail_no_scrollbar_when_it_fits() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("detail@test")?;
        // A tall pane fits the whole message → no scrollbar.
        let mut term = terminal(60, 40)?;
        let area = Rect::new(0, 0, 60, 40);
        term.draw(|f| {
            render_message_detail(
                f,
                area,
                &store,
                &MessageDetailView {
                    call_id: "detail@test",
                    selected_msg: 0,
                    transaction_filter: None,
                    scroll_offset: 0,
                    focused: false,
                    header_form: crate::tui::header_form::HeaderFormMode::AsCaptured,
                    wrap: true,
                    hscroll: 0,
                    theme: &theme,
                },
            );
        })?;
        let text = buffer_text(&term)?;
        assert!(
            !text.contains('\u{2588}'),
            "scrollbar should be absent when content fits:\n{text}"
        );
        Ok(())
    }

    // ── Detail-pane geometry: wrap accounting, off-by-one boundaries,
    //    horizontal scrolling (field report: long wrapping headers showed
    //    no scrollbar and Up/Down did nothing — logical lines were
    //    compared against a wrapped viewport) ──────────────────────────

    /// Store holding ONE request with the given extra headers and body.
    fn store_with_message(
        call_id: &str,
        extra_headers: &[&str],
        body: &str,
    ) -> Result<DialogStore, TestError> {
        let mut headers: Vec<String> = vec![
            "From: <sip:a@example.com>;tag=t1".into(),
            "To: <sip:b@example.com>".into(),
            format!("Call-ID: {call_id}"),
            "CSeq: 1 INVITE".into(),
        ];
        headers.extend(extra_headers.iter().map(|h| h.to_string()));
        let hdr_refs: Vec<&str> = headers.iter().map(String::as_str).collect();
        let raw = build_raw("INVITE sip:b@example.com SIP/2.0", &hdr_refs, body);
        let msg = parse_sip(
            &raw,
            base_ts()?,
            ip_a(),
            ip_b(),
            5060,
            5060,
            TransportProto::Udp,
        )?;
        let mut store = DialogStore::new(100, false);
        store.process_message(msg);
        Ok(store)
    }

    /// A `MessageDetailView` for message 0 of `call_id` with the given
    /// scroll/wrap/hscroll and a shared default theme.
    fn detail_view(call_id: &str, scroll: u16, wrap: bool, hscroll: u16) -> MessageDetailView<'_> {
        // Shared default theme so the returned view can borrow it 'static.
        static THEME: std::sync::OnceLock<Theme> = std::sync::OnceLock::new();
        MessageDetailView {
            call_id,
            selected_msg: 0,
            transaction_filter: None,
            scroll_offset: scroll,
            focused: true,
            header_form: crate::tui::header_form::HeaderFormMode::AsCaptured,
            wrap,
            hscroll,
            theme: THEME.get_or_init(Theme::default),
        }
    }

    /// The `[N/M]` header counts must be RELATIVE TO THE TRANSACTION FILTER
    /// when one is active. store_full_dialog is INVITE/180/200/ACK (txn 1,
    /// indices 0-3) then BYE/200 (txn 2, indices 4-5). Filtering to the BYE
    /// transaction and selecting its 200 (dialog index 5) must read [2/2],
    /// not [6/6] — the whole-dialog denominator made the counter look stuck
    /// on a filtered page.
    #[test]
    fn detail_header_counts_are_relative_to_the_transaction_filter() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("f@test")?;
        let bye_key = (2u32, "BYE".to_string());

        let header = |sel: usize, filter: Option<&(u32, String)>| -> Result<String, TestError> {
            let mut term = terminal(80, 30)?;
            let area = Rect::new(0, 0, 80, 30);
            term.draw(|f| {
                render_message_detail(
                    f,
                    area,
                    &store,
                    &MessageDetailView {
                        call_id: "f@test",
                        selected_msg: sel,
                        transaction_filter: filter,
                        scroll_offset: 0,
                        focused: false,
                        header_form: crate::tui::header_form::HeaderFormMode::AsCaptured,
                        wrap: true,
                        hscroll: 0,
                        theme: &theme,
                    },
                );
            })?;
            Ok(
                // The title sits on the top border row.
                buffer_text(&term)?.lines().next().unwrap_or("").to_string(),
            )
        };

        // Filtered to the BYE transaction: BYE (idx 4) is 1/2, its 200 (idx 5) is 2/2.
        assert!(
            header(4, Some(&bye_key))?.contains("[1/2]"),
            "BYE should read [1/2] under the BYE filter, got: {}",
            header(4, Some(&bye_key))?
        );
        assert!(
            header(5, Some(&bye_key))?.contains("[2/2]"),
            "BYE's 200 should read [2/2] under the BYE filter, got: {}",
            header(5, Some(&bye_key))?
        );
        // Unfiltered: whole-dialog counts are unchanged.
        assert!(
            header(5, None)?.contains("[6/6]"),
            "unfiltered, the BYE 200 is message 6/6, got: {}",
            header(5, None)?
        );
        Ok(())
    }

    /// Render the detail pane at `w`x`h` and return the metrics plus the
    /// buffer text.
    fn draw_detail(
        w: u16,
        h: u16,
        store: &DialogStore,
        view: &MessageDetailView,
    ) -> Result<(DetailMetrics, String), TestError> {
        let mut term = terminal(w, h)?;
        let area = Rect::new(0, 0, w, h);
        let mut m = DetailMetrics::default();
        term.draw(|f| m = render_message_detail(f, area, store, view))?;
        Ok((m, buffer_text(&term)?))
    }

    /// Bottom border row of the buffer (where the h-scrollbar paints).
    fn bottom_row(text: &str, h: u16) -> String {
        text.lines().nth(h as usize - 1).unwrap_or("").to_string()
    }

    /// Logical (unwrapped) row count of the store's first message, learned
    /// by rendering into a pane far wider than any line.
    fn logical_rows(call_id: &str, store: &DialogStore) -> Result<usize, TestError> {
        let (m, _) = draw_detail(200, 50, store, &detail_view(call_id, 0, true, 0))?;
        assert!(m.total_rows > 0, "sanity: message renders");
        Ok(m.total_rows)
    }

    /// Content exactly filling the pane clamps a stale scroll to 0 and
    /// paints no scrollbar.
    #[test]
    fn detail_exact_fit_has_no_scrollbar_and_clamps_stale_scroll_to_zero() -> Result<(), TestError>
    {
        let store = store_with_message("fit@test", &[], "LASTBODY")?;
        let rows = logical_rows("fit@test", &store)?;
        // Pane inner height == content rows: nothing to scroll.
        let h = rows as u16 + 2;
        let (m, text) = draw_detail(60, h, &store, &detail_view("fit@test", 5, true, 0))?;
        assert_eq!(m.total_rows, rows);
        assert_eq!(m.scroll, 0, "stale offset must clamp to 0 on exact fit");
        assert!(
            !text.contains('\u{2588}'),
            "no scrollbar on exact fit:\n{text}"
        );
        assert!(
            text.contains("LASTBODY"),
            "last row visible unscrolled:\n{text}"
        );
        Ok(())
    }

    /// One row of overflow shows a scrollbar and End clamps to exactly one
    /// row of scroll, revealing the last line.
    #[test]
    fn detail_single_row_overflow_scrolls_exactly_one() -> Result<(), TestError> {
        let store = store_with_message("plus1@test", &[], "LASTBODY")?;
        let rows = logical_rows("plus1@test", &store)?;
        // Pane one row SHORTER than the content: max scroll is exactly 1.
        let h = rows as u16 + 1;
        let (m0, t0) = draw_detail(60, h, &store, &detail_view("plus1@test", 0, true, 0))?;
        assert!(
            t0.contains('\u{2588}'),
            "one-row overflow needs a scrollbar:\n{t0}"
        );
        assert!(
            !t0.contains("LASTBODY"),
            "unscrolled, the last row is just off-screen:\n{t0}"
        );
        let (m1, t1) = draw_detail(60, h, &store, &detail_view("plus1@test", u16::MAX, true, 0))?;
        assert_eq!(m1.scroll, 1, "End must clamp to exactly one row of scroll");
        assert!(
            t1.contains("LASTBODY"),
            "scrolled to bottom, the last row is visible:\n{t1}"
        );
        assert_eq!(m0.total_rows, m1.total_rows);
        Ok(())
    }

    /// Wrapped row accounting counts continuation rows, not logical lines.
    #[test]
    fn wrapped_long_header_counts_visual_rows_not_logical_lines() -> Result<(), TestError> {
        let long = format!("X-A: {}", "a".repeat(95)); // 100 cols
        let store = store_with_message("wrapcount@test", &[&long], "LASTBODY")?;
        let logical = logical_rows("wrapcount@test", &store)?;
        // Inner width 33 — wider than every standard header (≤32 cols),
        // so ONLY the 100-col header wraps: 33+33+33+1 → 4 rows (+3).
        let (m, _) = draw_detail(35, 40, &store, &detail_view("wrapcount@test", 0, true, 0))?;
        assert_eq!(
            m.total_rows,
            logical + 3,
            "wrapped row accounting must count continuation rows"
        );
        Ok(())
    }

    /// Wrap-induced overflow shows the scrollbar and keeps a nonzero scroll
    /// even when the logical line count fits the viewport.
    #[test]
    fn wrapped_overflow_shows_scrollbar_even_when_logical_lines_fit() -> Result<(), TestError> {
        let long = format!("X-A: {}", "a".repeat(60));
        let store = store_with_message("wrapbar@test", &[&long], "LASTBODY")?;
        let logical = logical_rows("wrapbar@test", &store)?;
        // Inner height exactly == LOGICAL rows, but wrapping adds 2 more:
        // the old logical-vs-viewport comparison hid the scrollbar here.
        let h = logical as u16 + 2;
        let (m, text) = draw_detail(26, h, &store, &detail_view("wrapbar@test", 1, true, 0))?;
        assert!(
            text.contains('\u{2588}'),
            "wrapped overflow must show a scrollbar:\n{text}"
        );
        assert_eq!(
            m.scroll, 1,
            "scroll must not clamp to 0 while wrapped rows overflow"
        );
        Ok(())
    }

    /// Under wrapping, End clamps to wrapped-rows-minus-viewport and the
    /// last row is reachable.
    #[test]
    fn wrapped_scroll_reaches_the_last_row() -> Result<(), TestError> {
        let long = format!("X-A: {}", "a".repeat(60));
        let store = store_with_message("wrapbottom@test", &[&long], "LASTBODY")?;
        let logical = logical_rows("wrapbottom@test", &store)?;
        let h = logical as u16 + 2; // viewport == logical rows, content == logical+2
        let (m, text) = draw_detail(
            26,
            h,
            &store,
            &detail_view("wrapbottom@test", u16::MAX, true, 0),
        )?;
        assert_eq!(
            m.scroll as usize,
            m.total_rows - logical,
            "End clamps to total wrapped rows minus viewport"
        );
        assert!(
            text.contains("LASTBODY"),
            "the last row must be reachable under wrapping:\n{text}"
        );
        Ok(())
    }

    /// Unwrapped mode truncates long lines (no continuation rows) and
    /// reports the widest line in display columns.
    #[test]
    fn unwrapped_lines_truncate_and_report_max_width() -> Result<(), TestError> {
        let long = format!("X-A: {}", "a".repeat(60)); // 65 cols
        let store = store_with_message("nowrap@test", &[&long], "LASTBODY")?;
        let logical = logical_rows("nowrap@test", &store)?;
        let (m, text) = draw_detail(26, 40, &store, &detail_view("nowrap@test", 0, false, 0))?;
        assert_eq!(m.total_rows, logical, "no wrap: rows == logical lines");
        assert_eq!(m.max_width, 65, "widest line in display columns");
        // The row after the long header must hold the NEXT line, not a
        // wrapped continuation of 'a's.
        let lines: Vec<&str> = text.lines().collect();
        let long_row = lines
            .iter()
            .position(|l| l.contains("X-A: aaa"))
            .ok_or("long header row rendered")?;
        assert!(
            !lines[long_row + 1].contains("aaaa"),
            "line must truncate, not wrap:\n{text}"
        );
        Ok(())
    }

    /// H-scroll shifts unwrapped content and clamps so the widest line's
    /// tail lands on the last column.
    #[test]
    fn unwrapped_hscroll_shifts_content_and_clamps_at_the_widest_line() -> Result<(), TestError> {
        let long = format!("X-A: {}", "a".repeat(60)); // 65 cols, inner width 24
        let store = store_with_message("hscroll@test", &[&long], "LASTBODY")?;
        let (m, text) = draw_detail(
            26,
            40,
            &store,
            &detail_view("hscroll@test", 0, false, u16::MAX),
        )?;
        assert_eq!(
            m.hscroll as usize,
            65 - 24,
            "h-scroll clamps so the line's tail lands on the last column"
        );
        assert!(
            text.contains("aaaa"),
            "tail of the long line visible at max h-scroll:\n{text}"
        );
        assert!(
            !text.contains("X-A:"),
            "line beginnings scrolled out of view:\n{text}"
        );
        let (m0, t0) = draw_detail(26, 40, &store, &detail_view("hscroll@test", 0, false, 0))?;
        assert_eq!(m0.hscroll, 0);
        assert!(t0.contains("X-A:"), "unscrolled shows line starts:\n{t0}");
        Ok(())
    }

    /// The bottom h-scrollbar appears only for unwrapped horizontal
    /// overflow — never while wrapping or when lines fit.
    #[test]
    fn horizontal_scrollbar_only_for_unwrapped_overflow() -> Result<(), TestError> {
        let long = format!("X-A: {}", "a".repeat(60));
        let store = store_with_message("hbar@test", &[&long], "LASTBODY")?;
        let h = 40u16;
        // Unwrapped + overflowing → thumb on the bottom border row.
        let (_, t_off) = draw_detail(26, h, &store, &detail_view("hbar@test", 0, false, 0))?;
        assert!(
            bottom_row(&t_off, h).contains('\u{2588}'),
            "h-scrollbar expected on bottom border:\n{t_off}"
        );
        // Wrapped → no horizontal overflow by definition.
        let (_, t_on) = draw_detail(26, h, &store, &detail_view("hbar@test", 0, true, 0))?;
        assert!(
            !bottom_row(&t_on, h).contains('\u{2588}'),
            "no h-scrollbar while wrapping:\n{t_on}"
        );
        // Unwrapped but everything fits → no h-scrollbar either.
        let (_, t_wide) = draw_detail(100, h, &store, &detail_view("hbar@test", 0, false, 0))?;
        assert!(
            !bottom_row(&t_wide, h).contains('\u{2588}'),
            "no h-scrollbar when lines fit:\n{t_wide}"
        );
        Ok(())
    }

    /// Wide (CJK) glyphs wrap and h-scroll by display columns, not chars.
    #[test]
    fn multibyte_wide_chars_wrap_and_hscroll_by_display_width() -> Result<(), TestError> {
        // "X-U: " (5 cols) + 30 CJK chars (60 cols) = 65 display columns
        // in only 35 chars — the width-vs-chars distinction under test.
        let cjk = format!("X-U: {}", "好".repeat(30));
        let store = store_with_message("cjk@test", &[&cjk], "LASTBODY")?;
        let logical = logical_rows("cjk@test", &store)?;
        // Inner width 33 — only the CJK line wraps: 5+14 glyphs (33 cols
        // exactly), then 16 glyphs (32 cols) → 2 rows (+1 vs logical).
        let (m, _) = draw_detail(35, 40, &store, &detail_view("cjk@test", 0, true, 0))?;
        assert_eq!(
            m.total_rows,
            logical + 1,
            "wide-char wrapping must count display columns, not chars"
        );
        // Unwrapped: max_width in display columns; hscroll clamps against
        // it (65 - 33 = 32, impossible if widths were counted in chars).
        let (mh, th) = draw_detail(35, 40, &store, &detail_view("cjk@test", 0, false, u16::MAX))?;
        assert_eq!(mh.max_width, 65);
        assert_eq!(mh.hscroll as usize, 65 - 33);
        assert!(th.contains('好'), "CJK tail renders at max h-scroll:\n{th}");
        Ok(())
    }

    /// Degenerate pane sizes (down to 1x1) render without panicking and keep
    /// the clamped scroll within the content.
    #[test]
    fn detail_tiny_panes_never_panic() -> Result<(), TestError> {
        let long = format!("X-A: {}", "a".repeat(60));
        let store = store_with_message("tiny@test", &[&long], "LASTBODY")?;
        for (w, h) in [(2u16, 2u16), (3, 3), (1, 1), (4, 2)] {
            for wrap in [true, false] {
                let (m, _) = draw_detail(
                    w,
                    h,
                    &store,
                    &detail_view("tiny@test", u16::MAX, wrap, u16::MAX),
                )?;
                assert!(
                    (m.scroll as usize) <= m.total_rows,
                    "{w}x{h} wrap={wrap}: clamped scroll within content"
                );
            }
        }
        Ok(())
    }

    /// The ladder scrollbar thumb paints when rows exceed the viewport.
    #[test]
    fn ladder_scrollbar_paints_when_overflowing() -> Result<(), TestError> {
        let theme = Theme::default();
        // viewport rows = 9 - 4 = 5; 20 logical rows overflow it.
        let mut term = terminal(60, 9)?;
        let area = Rect::new(0, 0, 60, 9);
        term.draw(|f| render_ladder_scrollbar(f, area, 20, 0, &theme))?;
        let text = buffer_text(&term)?;
        assert!(
            text.contains('\u{2588}'),
            "ladder scrollbar thumb not painted:\n{text}"
        );
        Ok(())
    }

    /// No ladder scrollbar is painted when the flow fits the pane.
    #[test]
    fn ladder_scrollbar_absent_when_fits() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut term = terminal(60, 30)?;
        let area = Rect::new(0, 0, 60, 30);
        // 3 rows into a 26-row viewport → nothing to scroll.
        term.draw(|f| render_ladder_scrollbar(f, area, 3, 0, &theme))?;
        let text = buffer_text(&term)?;
        assert!(text.trim().is_empty(), "no scrollbar expected:\n{text}");
        Ok(())
    }

    /// Focus only changes border styling: focused and unfocused renders
    /// report identical metrics.
    #[test]
    fn message_detail_focus_highlights_border() -> Result<(), TestError> {
        let theme = Theme::default();
        let store = store_full_dialog("detail@test")?;
        // Render focused vs unfocused; both must paint without panicking and
        // report the same line count (focus only changes styling).
        let area = Rect::new(0, 0, 50, 20);
        let mut a = DetailMetrics::default();
        let mut b = DetailMetrics::default();
        let mut term = terminal(50, 20)?;
        term.draw(|f| {
            a = render_message_detail(
                f,
                area,
                &store,
                &MessageDetailView {
                    call_id: "detail@test",
                    selected_msg: 0,
                    transaction_filter: None,
                    scroll_offset: 0,
                    focused: true,
                    header_form: crate::tui::header_form::HeaderFormMode::AsCaptured,
                    wrap: true,
                    hscroll: 0,
                    theme: &theme,
                },
            )
        })?;
        term.draw(|f| {
            b = render_message_detail(
                f,
                area,
                &store,
                &MessageDetailView {
                    call_id: "detail@test",
                    selected_msg: 0,
                    transaction_filter: None,
                    scroll_offset: 0,
                    focused: false,
                    header_form: crate::tui::header_form::HeaderFormMode::AsCaptured,
                    wrap: true,
                    hscroll: 0,
                    theme: &theme,
                },
            )
        })?;
        assert_eq!(a, b);
        Ok(())
    }
}

/// SDP-LABEL2: the detail pane's title labels a message as the ladder does.
#[cfg(test)]
mod detail_title_tests {
    use super::detail_title;

    type TestError = Box<dyn std::error::Error>;

    #[test]
    fn the_detail_title_marks_a_message_that_carries_sdp() -> Result<(), TestError> {
        let (offer, answer) = crate::test_utils::sdp_offer_and_answer("title-sdp")?;
        assert_eq!(detail_title(1, 2, &offer), " [1/2] INVITE (SDP) ");
        assert_eq!(detail_title(2, 2, &answer), " [2/2] 200 OK (SDP) ");
        Ok(())
    }
}
