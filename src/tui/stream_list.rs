// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! RTP stream list view — color-coded stream table.
//!
//! Displays all tracked RTP streams with columns for SSRC, codec, source,
//! destination, packets, jitter, loss, duration, associated dialog, and
//! health status. Rows are color-coded by quality thresholds.

use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Cell, Row, Table, TableState};

use crate::rtp::stream::RtpStream;
use crate::rtp::stream_store::StreamStore;
use crate::sip::dialog_store::DialogStore;
use crate::sip::dsl::FilterExpr;

// ── Quality thresholds ──────────────────────────────────────────────

// The bands moved to [`crate::rtp::bands::QualityBands`]. Four views banded
// these numbers independently and disagreed — 25 ms jitter rendered Good here
// and Warning on the dashboard, for the same stream in the same session — so
// the boundaries now live in one place that every view reads.

// ── Stream health ───────────────────────────────────────────────────

/// Quality classification for an RTP stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamHealth {
    /// Jitter < 30ms, loss < 1%.
    Good,
    /// Jitter < 50ms, loss < 5%.
    Warning,
    /// Above warning thresholds.
    Bad,
    /// No associated dialog after orphan timeout.
    Orphaned,
}

/// Classify stream health based on jitter and loss metrics.
///
/// Orphaned streams win outright; otherwise the loss percentage
/// ([`RtpStream::loss_percent`] — lost over received plus lost) and the jitter
/// are compared against the SESSION's bands, the worse classification
/// winning. Pure.
///
/// The bands arrive as an argument rather than as a `::default()` built here.
/// A view that constructs its own band set is a view that can disagree with
/// the pane beside it, and the operator's `[quality]` settings would reach
/// only the call sites that remembered to ask.
///
/// The loss arithmetic itself is deliberately NOT here. A `loss_percent` free
/// function used to sit in this file calling itself the single source of truth
/// while two byte-identical copies lived elsewhere; it is now
/// [`RtpStream::loss_percent`], on the type that owns the two counters, where
/// `src/output/` can reach it without a `pub(in crate::tui)` carve-out.
pub fn classify_stream(
    stream: &RtpStream,
    bands: &crate::rtp::bands::QualityBands,
) -> StreamHealth {
    if stream.orphaned() {
        return StreamHealth::Orphaned;
    }
    let loss_pct = stream.loss_percent();
    // Worst of the two dimensions wins: a stream with clean jitter and 6% loss
    // is not a healthy stream.
    use crate::rtp::bands::Band;
    match (bands.jitter(stream.jitter), bands.loss(loss_pct)) {
        (Band::Bad, _) | (_, Band::Bad) => StreamHealth::Bad,
        (Band::Warning, _) | (_, Band::Warning) => StreamHealth::Warning,
        _ => StreamHealth::Good,
    }
}

// ── Sort order ──────────────────────────────────────────────────────

/// What the stream list is sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamSort {
    /// The order the streams began in; no column shows it.
    #[default]
    Arrival,
    /// RTP packets received.
    Packets,
    /// Jitter.
    Jitter,
    /// Share of lost packets.
    Loss,
    /// Time from the first packet to the last.
    Duration,
    /// Health, the worst last; equal health by loss, then by jitter.
    Status,
}

impl StreamSort {
    /// Every order, as `<` and `>` step through them.
    pub const ALL: [Self; 6] = [
        Self::Arrival,
        Self::Packets,
        Self::Jitter,
        Self::Loss,
        Self::Duration,
        Self::Status,
    ];

    /// The header of the column, or `arrival` for the order without one.
    pub fn label(self) -> &'static str {
        match self {
            Self::Arrival => "arrival",
            Self::Packets => "Pkts",
            Self::Jitter => "Jitter",
            Self::Loss => "Loss",
            Self::Duration => "Duration",
            Self::Status => "Status",
        }
    }

    /// How `a` and `b` compare, the smaller or healthier first.
    fn compare(
        self,
        a: &RtpStream,
        b: &RtpStream,
        bands: &crate::rtp::bands::QualityBands,
    ) -> std::cmp::Ordering {
        let loss = || a.loss_percent().total_cmp(&b.loss_percent());
        let jitter = || a.jitter.total_cmp(&b.jitter);
        match self {
            Self::Arrival => std::cmp::Ordering::Equal,
            Self::Packets => a.packet_count.cmp(&b.packet_count),
            Self::Jitter => jitter(),
            Self::Loss => loss(),
            Self::Duration => (a.last_seen - a.first_seen).cmp(&(b.last_seen - b.first_seen)),
            Self::Status => {
                let rank = |s: &RtpStream| match classify_stream(s, bands) {
                    StreamHealth::Good => 0u8,
                    StreamHealth::Orphaned => 1,
                    StreamHealth::Warning => 2,
                    StreamHealth::Bad => 3,
                };
                rank(a).cmp(&rank(b)).then_with(loss).then_with(jitter)
            }
        }
    }
}

/// The mark of a sort direction.
pub(in crate::tui) fn sort_mark(descending: bool) -> char {
    if descending { '\u{25bc}' } else { '\u{25b2}' }
}

/// Put `streams`, which arrive in the order they began, into `order`.
/// Streams that compare equal keep the order they began in.
pub fn sort_streams(
    streams: &mut [&RtpStream],
    order: StreamSort,
    descending: bool,
    bands: &crate::rtp::bands::QualityBands,
) {
    if order == StreamSort::Arrival {
        if descending {
            streams.reverse();
        }
        return;
    }
    crate::sort::sort_by_dyn(streams, &mut |a, b| {
        let ordering = order.compare(a, b, bands);
        if descending {
            ordering.reverse()
        } else {
            ordering
        }
    });
}

// ── Stream list state ───────────────────────────────────────────────

/// Persistent state for the stream list view.
pub struct StreamListState {
    /// ratatui table widget state.
    table_state: TableState,
    /// What the rows are sorted by.
    sort: StreamSort,
    /// Whether the highest value, the worst health or the latest stream
    /// comes first.
    descending: bool,
}

impl StreamListState {
    /// Create a new stream list state.
    pub fn new() -> Self {
        let mut table_state = TableState::default();
        table_state.select(Some(0));
        Self {
            table_state,
            sort: StreamSort::default(),
            descending: false,
        }
    }

    /// What the rows are sorted by, and whether from the highest value down.
    pub fn sort(&self) -> (StreamSort, bool) {
        (self.sort, self.descending)
    }

    /// Sort by the next order of [`StreamSort::ALL`], or by the one before
    /// it, wrapping at either end. A column starts with its highest value or
    /// worst health, the arrival order with the first stream.
    pub fn step_sort(&mut self, forward: bool) {
        let n = StreamSort::ALL.len();
        let at = StreamSort::ALL
            .iter()
            .position(|s| *s == self.sort)
            .unwrap_or(0);
        self.sort = StreamSort::ALL[(at + if forward { 1 } else { n - 1 }) % n];
        self.descending = self.sort != StreamSort::Arrival;
        self.move_to_top();
    }

    /// Reverse the sort direction.
    pub fn reverse_sort(&mut self) {
        self.descending = !self.descending;
        self.move_to_top();
    }

    /// Return the currently selected row index.
    pub fn selected(&self) -> usize {
        self.table_state.selected().unwrap_or(0)
    }

    /// Select row `row`.
    pub fn select(&mut self, row: usize) {
        self.table_state.select(Some(row));
    }

    /// Move selection up by one row.
    pub fn move_up(&mut self) {
        let current = self.selected();
        if current > 0 {
            self.table_state.select(Some(current - 1));
        }
    }

    /// Move selection down by one row, clamped to the last item.
    pub fn move_down(&mut self, item_count: usize) {
        if item_count == 0 {
            return;
        }
        let current = self.selected();
        if current + 1 < item_count {
            self.table_state.select(Some(current + 1));
        }
    }

    /// Move selection to the first row.
    pub fn move_to_top(&mut self) {
        self.table_state.select(Some(0));
    }

    /// Move selection up by a page (20 rows).
    pub fn page_up(&mut self) {
        let current = self.selected();
        self.table_state.select(Some(current.saturating_sub(20)));
    }

    /// Move selection down by a page (20 rows), clamped to the last item.
    pub fn page_down(&mut self, item_count: usize) {
        if item_count == 0 {
            return;
        }
        let current = self.selected();
        self.table_state
            .select(Some((current + 20).min(item_count - 1)));
    }

    /// Move selection to the last row.
    pub fn move_to_bottom(&mut self, item_count: usize) {
        if item_count > 0 {
            self.table_state.select(Some(item_count - 1));
        }
    }
}

impl Default for StreamListState {
    /// Equivalent to `StreamListState::new()`: first row selected.
    fn default() -> Self {
        Self::new()
    }
}

// ── Rendering ───────────────────────────────────────────────────────

/// Display parameters for the stream list view (mirrors
/// `crate::tui::call_list::CallListDisplay`).
pub struct StreamListDisplay<'a> {
    /// Color theme used for all styling.
    pub theme: &'a super::Theme,
    /// Resolver mapping endpoint addresses to user-assigned names.
    pub resolver: &'a crate::names::NameResolver,
    /// How endpoint names are displayed (off / name only / name+address).
    pub name_mode: crate::names::NameMode,
    /// Stream keys in display order, derived once per tick by
    /// `App::sync_caches` — the render must not re-filter the store.
    pub displayed: &'a [crate::rtp::stream::StreamKey],
    /// The session's quality bands, resolved once at startup.
    pub quality_bands: &'a crate::rtp::bands::QualityBands,
    /// Dialogs, so each row can show the media endpoint its call advertised
    /// beside the source the media actually came from. Without this the stream
    /// list is the one surface that cannot show diagnosis evidence, which is
    /// what `DH1` in the backlog is about.
    pub dialogs: &'a DialogStore,
    /// The call `r` narrowed the list to, for the empty-list text; `None`
    /// when it lists every stream.
    pub scope: Option<String>,
}

// Same "derived once per tick" property as the call list (thread-local so
// the parallel test runner cannot cross-talk).
#[cfg(test)]
thread_local! {
    /// Test-only invocation counter for `displayed_streams`, used to assert
    /// the list is derived once per tick rather than once per render.
    pub(crate) static DISPLAYED_STREAMS_CALLS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Case-insensitive substring match over the fields the stream table shows:
/// SSRC (hex, as displayed), codec, source/destination `ip:port`, and the
/// associated dialog Call-ID.
///
/// # Arguments
/// * `stream` - Stream whose displayed fields are tested.
/// * `query_lower` - Search query, already lowercased by the caller.
///
/// # Returns
/// `true` when any displayed field contains the query (or the query is
/// empty). Pure.
pub fn stream_matches_search(stream: &RtpStream, query_lower: &str) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    // Matched as drawn (`0x`-prefixed), so both "aabb" and "0xaabb" find it.
    let ssrc = ssrc_cell(stream.key.ssrc).to_ascii_lowercase();
    if ssrc.contains(query_lower) {
        return true;
    }
    if let Some(c) = &stream.codec
        && c.to_ascii_lowercase().contains(query_lower)
    {
        return true;
    }
    if stream
        .key
        .src
        .to_string()
        .to_ascii_lowercase()
        .contains(query_lower)
        || stream
            .key
            .dst
            .to_string()
            .to_ascii_lowercase()
            .contains(query_lower)
    {
        return true;
    }
    if let Some(cid) = &stream.associated_dialog
        && cid.to_ascii_lowercase().contains(query_lower)
    {
        return true;
    }
    false
}

/// The stream rows the table displays: search-narrowed and — when the SIP
/// display filter is active — restricted through each stream's associated
/// dialog. Streams with no (or a vanished) dialog association are kept: a
/// SIP filter cannot judge them.
///
/// Single source of truth for rendering, navigation clamping and selection
/// resolution, mirroring `call_list::displayed_dialogs`.
///
/// # Arguments
/// * `streams` - Candidate streams in store iteration order.
/// * `dialog_store` - Dialog store for filter evaluation, if available.
/// * `filter` - Active SIP display filter, if any.
/// * `search_query` - Raw (not yet lowercased) search text.
/// * `delay` - One-way-delay evidence for `rtp.mos`. This list judges each
///   stream against its own dialog, so a `rtp.mos` filter here decides which
///   rows appear. Use the same delay as Stream Detail so filtering and the
///   score shown after opening a stream agree.
///
/// # Returns
/// References to the streams that pass both the search and the filter, in
/// input order.
///
/// # Side effects
/// In test builds, increments the `DISPLAYED_STREAMS_CALLS` counter.
pub fn displayed_streams<'a>(
    streams: impl IntoIterator<Item = &'a RtpStream>,
    dialog_store: Option<&DialogStore>,
    filter: Option<&FilterExpr>,
    search_query: &str,
    delay: crate::rtp::quality::MosDelay<'_>,
) -> Vec<&'a RtpStream> {
    #[cfg(test)]
    DISPLAYED_STREAMS_CALLS.with(|c| c.set(c.get() + 1));
    let q = search_query.to_ascii_lowercase();
    streams
        .into_iter()
        .filter(|s| stream_matches_search(s, &q))
        .filter(|s| {
            let (Some(f), Some(ds)) = (filter, dialog_store) else {
                return true;
            };
            let Some(cid) = &s.associated_dialog else {
                return true;
            };
            match ds.get(cid) {
                // Holding a stream IS the capture having observed RTP.
                Some(dialog) => f.matches_dialog(
                    dialog,
                    &[s],
                    crate::rtp::diagnosis::CaptureMedia::Observed,
                    delay,
                ),
                None => true,
            }
        })
        .collect()
}

/// Whether this stream's media came from an address its dialog advertised.
///
/// # Why a flag and not the hint text
///
/// The other four surfaces render `MediaDiagnosis::hints`, which are sentences.
/// A sentence in a table cell is prose where a value belongs, and copying it
/// here is how two surfaces start describing one call differently. The verdict
/// comes from [`crate::rtp::diagnosis::media_origin`] — the same function
/// `diagnose_media` reaches `nat_mismatch` through — so the column and the hint
/// cannot disagree.
///
/// # Why five columns and not the endpoint
///
/// `DH1` proposed showing the advertised-versus-actual endpoint pair. The table
/// already filled its width exactly, so spending 22 columns on the advertised
/// endpoint truncated `Source` and `Destination`: `10.0.0.2:30000` rendered as
/// `10.0.0.2:3000`, a wrong port that reads as a real one. Silently corrupting
/// the addresses to make room for evidence about the addresses is a bad trade,
/// so the list carries the VERDICT and the endpoint stays in the stream detail
/// view, which has the room to print it whole.
///
/// # Why the address decides it
///
/// `media_origin` compares addresses only, never ports, and the reasoning lives
/// there: NAT and RTP proxies rewrite the port on a large share of working
/// calls, so flagging a port difference would mark healthy media as faulty.
fn advertised_cell(
    stream: &RtpStream,
    dialogs: &DialogStore,
    theme: &super::Theme,
) -> (&'static str, Style) {
    use crate::rtp::diagnosis::{CaptureMedia, MediaContext, MediaOrigin, media_origin};

    let plain = Style::default();
    // A stream with no dialog has nothing that could have advertised it.
    let Some(call_id) = stream.associated_dialog.as_deref() else {
        return ("-", plain);
    };
    let Some(dialog) = dialogs.get(call_id) else {
        return ("-", plain);
    };

    // Holding the stream IS the capture having observed RTP -- the same reading
    // `displayed_streams` takes above.
    let media = MediaContext::for_dialog(dialog, CaptureMedia::Observed);
    match media_origin(stream.key.src.ip(), &media) {
        // Not "clean": nothing was advertised, so there is no verdict to give.
        // An empty cell would read as "no problem here".
        MediaOrigin::Unadvertised => ("-", plain),
        MediaOrigin::AsAdvertised => ("ok", plain),
        MediaOrigin::Rewritten => (
            "NAT",
            Style::default().fg(theme.bad).add_modifier(Modifier::BOLD),
        ),
    }
}

/// Render the RTP stream list table into the given area.
///
/// Borderless, with a bold header band whose text color contrasts with it,
/// and a reverse-video highlight.
/// No title line -- status is rendered separately at the top of the screen.
/// Only the visible viewport window is formatted (placeholder rows keep the
/// stateful selection index correct); keys whose streams were evicted from
/// the store drop out silently.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Main-pane area for the table.
/// * `state` - Stream list state; the table's inner offset is updated.
/// * `store` - Stream store snapshot the displayed keys resolve against.
/// * `display` - Theme, name resolution and the pre-derived key order.
///
/// # Side effects
/// Draws to `frame` and mutates `state.table_state` (stateful widget
/// offset/selection bookkeeping) during rendering.
pub fn render_stream_list(
    frame: &mut Frame,
    area: Rect,
    state: &mut StreamListState,
    store: &StreamStore,
    display: &StreamListDisplay,
) {
    let StreamListDisplay {
        theme,
        resolver,
        name_mode,
        displayed,
        quality_bands,
        dialogs,
        ref scope,
    } = *display;
    // The entire area is used for the table (no title line)
    let table_area = area;

    // The header band, with a text color chosen for it (#470): the call
    // list's rule, so the two tables cannot disagree.
    let header_style = super::call_list::header_band_style(theme.header);

    // The sorted column carries the mark of its direction. `Duration` and
    // `Status` have no room for a blank before it.
    let (sort, descending) = state.sort();
    let sortable = |column: StreamSort| {
        if column != sort {
            return Cell::from(column.label());
        }
        let gap = match column {
            StreamSort::Duration | StreamSort::Status => "",
            _ => " ",
        };
        let mark = sort_mark(descending);
        Cell::from(format!("{}{gap}{mark}", column.label()))
    };
    let header = Row::new(vec![
        Cell::from("SSRC"),
        Cell::from("Codec"),
        Cell::from("Source"),
        Cell::from("Destination"),
        sortable(StreamSort::Packets),
        sortable(StreamSort::Jitter),
        sortable(StreamSort::Loss),
        sortable(StreamSort::Duration),
        Cell::from("Dialog"),
        Cell::from("SDP"),
        sortable(StreamSort::Status),
    ])
    .style(header_style)
    .bottom_margin(0);

    // Same displayed list the navigation and selection resolution use,
    // derived once per tick in sync_caches — resolve keys, don't re-filter.
    let total_streams = displayed.len();

    // Viewport windowing: only format visible rows to avoid O(N) formatting
    // at 50K streams. Compute scroll offset from table state.
    let visible_height = table_area.height.saturating_sub(2) as usize; // header + margin
    let selected = state.table_state.selected().unwrap_or(0);
    // Clamp: `selected` may be stale from before the displayed list shrank
    // (narrowed search, evicted streams), and a zero-height viewport would
    // otherwise push the window start past the end of `streams`.
    let scroll_offset = if visible_height > 0 && selected >= visible_height {
        selected - visible_height + 1
    } else {
        0
    }
    .min(total_streams.saturating_sub(1));
    let visible_end = (scroll_offset + visible_height).min(total_streams);
    // Resolve only the visible window's keys (evicted keys drop out).
    let visible_streams: Vec<&RtpStream> = displayed[scroll_offset..visible_end]
        .iter()
        .filter_map(|k| store.get(k))
        .collect();

    // Build placeholder rows for items above the viewport (needed for
    // ratatui's StatefulWidget to keep selection index correct)
    let mut rows: Vec<Row> = Vec::with_capacity(total_streams.min(scroll_offset + visible_height));
    for _ in 0..scroll_offset {
        rows.push(Row::new(vec![Cell::from("")]));
    }

    // Format only the visible rows
    for stream in visible_streams {
        let health = classify_stream(stream, quality_bands);
        let loss_pct = stream.loss_percent();

        let duration = {
            let diff = stream.last_seen.signed_duration_since(stream.first_seen);
            let secs = diff.num_seconds();
            if secs < 60 {
                format!("{}s", secs)
            } else {
                format!("{}m{}s", secs / 60, secs % 60)
            }
        };

        let dialog_id = dialog_cell(stream.associated_dialog.as_deref());

        let status_label = match health {
            StreamHealth::Good => "OK",
            StreamHealth::Warning => "WARN",
            StreamHealth::Bad => "BAD",
            StreamHealth::Orphaned => "ORPHAN",
        };

        let (sdp_media, sdp_style) = advertised_cell(stream, dialogs, theme);

        let row = Row::new(vec![
            Cell::from(Span::raw(ssrc_cell(stream.key.ssrc))),
            Cell::from(Span::raw(stream.codec.as_deref().unwrap_or("?"))),
            Cell::from(Span::raw(resolver.label_socket(stream.key.src, name_mode))),
            Cell::from(Span::raw(resolver.label_socket(stream.key.dst, name_mode))),
            Cell::from(Span::raw(stream.packet_count.to_string())),
            Cell::from(Span::raw(format!("{:.1}ms", stream.jitter))),
            Cell::from(Span::raw(format!("{:.1}%", loss_pct))),
            Cell::from(Span::raw(duration)),
            Cell::from(Span::raw(dialog_id)),
            Cell::from(Span::styled(sdp_media, sdp_style)),
            Cell::from(Span::styled(status_label, health_style(health, theme))),
        ]);

        rows.push(row.style(health_row_style(health, theme)));
    }

    let widths = [
        Constraint::Length(10), // SSRC
        Constraint::Length(8),  // Codec
        Constraint::Length(22), // Source
        Constraint::Length(22), // Destination
        Constraint::Length(8),  // Pkts
        Constraint::Length(9),  // Jitter
        Constraint::Length(7),  // Loss
        Constraint::Length(9),  // Duration
        Constraint::Length(13), // Dialog
        Constraint::Length(5),  // SDP
        Constraint::Length(7),  // Status
    ];

    // No borders, reverse video for selected row
    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1)
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ")
        // Reserve the marker column even with no rows, so the header does not
        // shift two columns left when the list is empty.
        .highlight_spacing(ratatui::widgets::HighlightSpacing::Always);

    frame.render_stateful_widget(table, table_area, &mut state.table_state);

    // An empty list says why it is empty and what to do, rather than showing
    // a bare header that reads as a rendering fault.
    if total_streams == 0 && table_area.height > 1 {
        let msg_area = Rect {
            x: table_area.x,
            y: table_area.y + 1,
            width: table_area.width,
            height: table_area.height - 1,
        };
        frame.render_widget(
            ratatui::widgets::Paragraph::new(empty_hint(scope.as_deref()))
                .style(Style::default().fg(theme.muted)),
            msg_area,
        );
    }
}

/// What the stream list says while it has no rows.
const STREAM_LIST_EMPTY_HINT: &str = "\n  No RTP streams yet.\n\n  A stream appears here once RTP \
     packets are seen.\n  Tab returns to the call list.";

/// What the stream list says while it has no rows: narrowed to `scope` (a
/// Call-ID, or "N calls") by `r` from a call flow, or listing every stream.
pub(in crate::tui) fn empty_hint(scope: Option<&str>) -> String {
    match scope {
        None => STREAM_LIST_EMPTY_HINT.to_string(),
        Some(scope) => format!(
            "\n  No RTP streams for this call ({scope}).\n\n  sipnab links a stream to a \
             call when an SDP it captured names the stream's address and port. A\n  stream \
             can stay unlinked behind NAT on both ends, over ICE or TURN, or\n  on a \
             B2BUA's other leg (x in the call flow shows the other legs).\n\n  a shows \
             every stream. Esc returns to the call flow."
        ),
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Widest Call-ID the Dialog column shows whole: its 13 cells less one of
/// breathing room.
const DIALOG_CELL_COLS: usize = 12;

/// The Dialog cell: the associated Call-ID, or `-` for an orphan. A Call-ID
/// wider than the column is cut to its leading characters plus `…`, so a
/// clipped ID never reads as a complete, different one. Pure.
pub(in crate::tui) fn dialog_cell(call_id: Option<&str>) -> String {
    let Some(id) = call_id else {
        return "-".to_string();
    };
    if id.chars().count() <= DIALOG_CELL_COLS {
        return id.to_string();
    }
    let mut cut: String = id.chars().take(DIALOG_CELL_COLS - 1).collect();
    cut.push('\u{2026}');
    cut
}

/// The SSRC cell: `0x`-prefixed hex, the form RTP tools and Wireshark print,
/// so an SSRC is never mistaken for a decimal. Pure.
fn ssrc_cell(ssrc: u32) -> String {
    format!("0x{ssrc:08X}")
}

/// Return a style for the health status label: good/warning/bad/muted per
/// health, with warning and bad additionally bold. Pure.
pub(in crate::tui) fn health_style(health: StreamHealth, theme: &super::Theme) -> Style {
    match health {
        StreamHealth::Good => Style::default().fg(theme.good),
        StreamHealth::Warning => Style::default()
            .fg(theme.warning)
            .add_modifier(Modifier::BOLD),
        StreamHealth::Bad => Style::default().fg(theme.bad).add_modifier(Modifier::BOLD),
        StreamHealth::Orphaned => Style::default().fg(theme.muted),
    }
}

/// Return a whole-row style for the given stream health (same colors as
/// `health_style` but never bold). Pure.
fn health_row_style(health: StreamHealth, theme: &super::Theme) -> Style {
    match health {
        StreamHealth::Good => Style::default().fg(theme.good),
        StreamHealth::Warning => Style::default().fg(theme.warning),
        StreamHealth::Bad => Style::default().fg(theme.bad),
        StreamHealth::Orphaned => Style::default().fg(theme.muted),
    }
}

/// Unit tests for stream-list navigation, display derivation and health
/// classification.
#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The column labels on the filled header band name their own text color.
    ///
    /// They did not (#470): the band was `bg(theme.header)` with no `fg`, so
    /// the labels took the terminal's default color and read as gray on
    /// bright cyan. The call list had the same defect and was fixed with
    /// `header_foreground`; this table now uses the same rule.
    #[test]
    fn the_header_labels_carry_a_foreground_chosen_for_the_band() -> Result<(), TestError> {
        use ratatui::{Terminal, backend::TestBackend};
        let theme = super::super::Theme::default();
        let store = StreamStore::new(10);
        let resolver = crate::names::NameResolver::new();
        let bands = crate::rtp::bands::QualityBands::default();
        let dialogs = DialogStore::new(10, false);
        let display = StreamListDisplay {
            theme: &theme,
            resolver: &resolver,
            name_mode: crate::names::NameMode::Off,
            displayed: &[],
            quality_bands: &bands,
            dialogs: &dialogs,
            scope: None,
        };
        let mut state = StreamListState::new();
        let mut terminal = Terminal::new(TestBackend::new(120, 6))
            .map_err(|e| format!("create the test terminal: {e}"))?;
        terminal
            .draw(|frame| {
                let area = frame.area();
                render_stream_list(frame, area, &mut state, &store, &display);
            })
            .map_err(|e| format!("draw the frame: {e}"))?;
        let buf = terminal.backend().buffer();
        let want = crate::tui::call_list::header_foreground(theme.header)
            .ok_or("the default theme fills the header band")?;
        let row: String = (0..buf.area.width).map(|x| buf[(x, 0)].symbol()).collect();
        let start = row.find("SSRC").ok_or("the header row names SSRC")?;
        for x in start..start + 4 {
            let cell = &buf[(u16::try_from(x)?, 0)];
            assert_eq!(cell.bg, theme.header, "the label sits on the header band");
            assert_eq!(
                cell.fg, want,
                "header label drawn in {:?} on {:?}; it must be {want:?}",
                cell.fg, cell.bg
            );
        }
        Ok(())
    }

    /// Up/down/top/bottom navigation moves and clamps the selection.
    #[test]
    fn stream_list_state_navigation() {
        let mut state = StreamListState::new();
        assert_eq!(state.selected(), 0);

        state.move_down(10);
        assert_eq!(state.selected(), 1);

        state.move_up();
        assert_eq!(state.selected(), 0);

        state.move_to_bottom(10);
        assert_eq!(state.selected(), 9);

        state.move_to_top();
        assert_eq!(state.selected(), 0);
    }

    /// Page up/down move by 20 rows, clamp to the last row, and no-op on
    /// an empty list.
    #[test]
    fn stream_list_paging_clamps() {
        let mut state = StreamListState::new();
        state.page_down(50);
        assert_eq!(state.selected(), 20);
        state.page_down(25);
        assert_eq!(state.selected(), 24, "clamps to last row");
        state.page_up();
        assert_eq!(state.selected(), 4);
        state.page_down(0); // empty list: no-op
        assert_eq!(state.selected(), 4);
    }

    /// Moving down on an empty list keeps the selection at 0.
    #[test]
    fn stream_list_state_empty() {
        let mut state = StreamListState::new();
        state.move_down(0); // no items
        assert_eq!(state.selected(), 0);
    }

    /// Build a fixture stream 10.0.0.1:`sport` → 10.0.0.2:30000 with the
    /// given SSRC and optional codec / associated-dialog Call-ID.
    fn mk_stream(ssrc: u32, sport: u16, codec: Option<&str>, dialog: Option<&str>) -> RtpStream {
        use crate::rtp::parser::RtpHeader;
        use crate::rtp::stream::StreamKey;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let key = StreamKey {
            ssrc,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), sport),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let hdr = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 0,
            ssrc,
            payload_offset: 12,
        };
        let mut st = RtpStream::new(key, &hdr, chrono::Utc::now());
        st.codec = codec.map(str::to_string);
        st.associated_dialog = dialog.map(str::to_string);
        st
    }

    /// The Dialog cell shows a Call-ID whole when it fits, and marks a cut
    /// one with `…` so a clipped ID never reads as a complete (and different)
    /// Call-ID.
    #[test]
    fn a_long_call_id_is_cut_with_an_ellipsis() {
        assert_eq!(dialog_cell(Some("call-1@test")), "call-1@test");
        assert_eq!(dialog_cell(Some("abcdefghijklmnop")), "abcdefghijk\u{2026}");
        assert_eq!(dialog_cell(None), "-");
    }

    /// The SSRC is drawn `0x`-prefixed, and a search typed the way it is
    /// drawn still finds it.
    #[test]
    fn the_ssrc_reads_as_hex_and_searches_as_drawn() {
        assert_eq!(ssrc_cell(0xAABBCCDD), "0xAABBCCDD");
        let a = mk_stream(0xAABBCCDD, 20000, Some("PCMU"), None);
        assert!(stream_matches_search(&a, "0xaabb"));
        assert!(stream_matches_search(&a, "aabb"));
    }

    /// Every sorted order starts with the worst or highest, reversing it
    /// starts with the best, and equal streams keep the order they began in.
    #[test]
    fn a_sorted_column_starts_with_the_worst_stream() {
        let bands = crate::rtp::bands::QualityBands::default();
        let stream = |ssrc, lost, jitter, seconds| {
            let mut s = mk_stream(ssrc, 20000, None, Some("call@test"));
            s.packet_count = 100 - lost;
            s.lost_packets = lost;
            s.jitter = jitter;
            s.last_seen = s.first_seen + chrono::TimeDelta::seconds(seconds);
            s
        };
        let fine = stream(1, 0, 1.0, 30);
        let lossy = stream(2, 60, 2.0, 10);
        let shaky = stream(3, 0, 80.0, 20);
        let twin = stream(4, 0, 1.0, 30);
        let order = |sort, descending| {
            let mut rows = vec![&fine, &lossy, &shaky, &twin];
            sort_streams(&mut rows, sort, descending, &bands);
            rows.iter().map(|s| s.key.ssrc).collect::<Vec<_>>()
        };
        for (sort, descending, want) in [
            (StreamSort::Arrival, false, [1, 2, 3, 4]),
            (StreamSort::Arrival, true, [4, 3, 2, 1]),
            (StreamSort::Packets, true, [1, 3, 4, 2]),
            (StreamSort::Jitter, true, [3, 2, 1, 4]),
            (StreamSort::Loss, true, [2, 1, 3, 4]),
            (StreamSort::Loss, false, [1, 3, 4, 2]),
            (StreamSort::Duration, true, [1, 4, 3, 2]),
            (StreamSort::Status, true, [2, 3, 1, 4]),
        ] {
            assert_eq!(
                order(sort, descending),
                want,
                "{sort:?}, descending: {descending}"
            );
        }
    }

    /// Search narrows by the fields the table shows (codec, SSRC hex,
    /// dialog); adversarial input must not panic and simply matches
    /// nothing.
    #[test]
    fn displayed_streams_honors_search() {
        let a = mk_stream(0xAABBCCDD, 20000, Some("PCMU"), None);
        let b = mk_stream(0x11223344, 20002, Some("G722"), Some("call-x@test"));
        let all = [&a, &b];

        let by_codec = displayed_streams(
            all,
            None,
            None,
            "g722",
            crate::rtp::quality::MosDelay::unknown(),
        );
        assert_eq!(by_codec.len(), 1);
        assert_eq!(by_codec[0].key.ssrc, 0x11223344);

        let by_ssrc = displayed_streams(
            all,
            None,
            None,
            "aabbccdd",
            crate::rtp::quality::MosDelay::unknown(),
        );
        assert_eq!(by_ssrc.len(), 1, "SSRC hex must be searchable");

        let by_dialog = displayed_streams(
            all,
            None,
            None,
            "call-x",
            crate::rtp::quality::MosDelay::unknown(),
        );
        assert_eq!(by_dialog.len(), 1);

        let none = displayed_streams(
            all,
            None,
            None,
            "no-match",
            crate::rtp::quality::MosDelay::unknown(),
        );
        assert!(none.is_empty());

        // Adversarial: backslashes / quotes / empty never panic.
        for q in ["a\\b", "'\"", ""] {
            let _ = displayed_streams(all, None, None, q, crate::rtp::quality::MosDelay::unknown());
        }
        assert_eq!(
            displayed_streams(
                all,
                None,
                None,
                "",
                crate::rtp::quality::MosDelay::unknown()
            )
            .len(),
            2
        );
    }

    /// A SIP display filter restricts streams via their associated dialog;
    /// unassociated streams and streams whose dialog vanished are kept (a
    /// SIP filter cannot judge them).
    #[test]
    fn displayed_streams_honors_sip_filter() -> Result<(), TestError> {
        use crate::capture::parse::TransportProto;
        use crate::sip::dialog_store::DialogStore;
        use crate::sip::dsl::FilterExpr;
        use crate::sip::parser::parse_sip;
        use std::net::{IpAddr, Ipv4Addr};

        let raw = crate::test_utils::build_sip_message(
            "INVITE sip:2002@example.com SIP/2.0",
            &[
                "From: <sip:1001@example.com>;tag=t1",
                "To: <sip:2002@example.com>",
                "Call-ID: call-x@test",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let msg = parse_sip(
            &raw,
            chrono::Utc::now(),
            lo,
            lo,
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse: {e:?}"))?;
        let mut ds = DialogStore::new(10, false);
        ds.process_message(msg);

        let matching = mk_stream(1, 20000, Some("PCMU"), Some("call-x@test"));
        let other = mk_stream(2, 20002, Some("PCMU"), Some("unknown@test"));
        let orphan = mk_stream(3, 20004, Some("PCMU"), None);
        let all = [&matching, &other, &orphan];

        let f =
            FilterExpr::parse("from.user == '1001'").map_err(|e| format!("parse filter: {e:?}"))?;
        let shown = displayed_streams(
            all,
            Some(&ds),
            Some(&f),
            "",
            crate::rtp::quality::MosDelay::unknown(),
        );
        let ssrcs: Vec<u32> = shown.iter().map(|s| s.key.ssrc).collect();
        assert!(ssrcs.contains(&1), "stream of the matching dialog stays");
        assert!(ssrcs.contains(&3), "unassociated stream stays");
        assert!(
            ssrcs.contains(&2),
            "a stream pointing at a vanished dialog cannot be judged -> kept"
        );

        let f2 =
            FilterExpr::parse("from.user == '9999'").map_err(|e| format!("parse filter: {e:?}"))?;
        let shown = displayed_streams(
            all,
            Some(&ds),
            Some(&f2),
            "",
            crate::rtp::quality::MosDelay::unknown(),
        );
        let ssrcs: Vec<u32> = shown.iter().map(|s| s.key.ssrc).collect();
        assert!(!ssrcs.contains(&1), "dialog fails the filter -> hidden");
        assert!(ssrcs.contains(&3), "unassociated stream still shown");
        Ok(())
    }

    /// A fresh stream with no jitter or loss classifies as Good.
    #[test]
    fn classify_stream_good() {
        use crate::rtp::parser::RtpHeader;
        use crate::rtp::stream::{RtpStream, StreamKey};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let key = StreamKey {
            ssrc: 0x1234,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30000),
            session: 0,
        };
        let hdr = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 0,
            ssrc: 0x1234,
            payload_offset: 12,
        };
        let mut stream = RtpStream::new(key, &hdr, chrono::Utc::now());
        // A dialog claims it, so the orphan arm of `classify_stream` does not
        // apply and the quality bands decide. Before orphan status was derived
        // from `associated_dialog`, a brand-new stream reached this arm by
        // accident: the sweep had not yet had 30 seconds to flag it.
        stream.associated_dialog = Some("classify@example.invalid".to_string());
        assert_eq!(
            classify_stream(&stream, &crate::rtp::bands::QualityBands::default()),
            StreamHealth::Good
        );
    }

    /// A stream no dialog claims classifies as Orphaned, whatever its quality.
    ///
    /// The other half of the same arm, and the one that was unreachable in
    /// practice: a clean unclaimed stream showed as Good for its first 30
    /// seconds of capture time, which on a short capture meant always.
    #[test]
    fn classify_stream_orphaned_without_a_dialog() {
        use crate::rtp::parser::RtpHeader;
        use crate::rtp::stream::{RtpStream, StreamKey};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let key = StreamKey {
            ssrc: 0x5678,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20002),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30002),
            session: 0,
        };
        let hdr = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 0,
            ssrc: 0x5678,
            payload_offset: 12,
        };
        let stream = RtpStream::new(key, &hdr, chrono::Utc::now());
        assert_eq!(
            classify_stream(&stream, &crate::rtp::bands::QualityBands::default()),
            StreamHealth::Orphaned
        );
    }
}
