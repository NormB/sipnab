// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Data preparation for call flow ladder diagrams.
//!
//! Converts raw SIP messages into `FormattedMessage` structs with all
//! display options applied (SDP, timestamp mode, color mode, etc.).

use std::collections::{HashMap, HashSet};

use ratatui::style::{Color, Modifier, Style};

use crate::sip::SipMessage;
use crate::sip::sdp::{self, SdpDirection};

use crate::tui::ColorMode;
use crate::tui::SdpDisplayMode;
use crate::tui::Theme;
use crate::tui::TimestampMode;
use crate::tui::stream_list::{StreamHealth, health_style};

use super::FlowDisplayOptions;
use super::{FormattedMessage, Participant, RtpFlowStream, SelectionState, TS_COL_WIDTH};
use crate::text::truncate_columns;

/// Compute a color-coded style for a delta timestamp based on its magnitude.
///
/// - Green: <100ms (fast / normal)
/// - Yellow: 100ms-1s (moderate delay)
/// - Red: 1s-5s (slow)
/// - Bold red: >5s (very slow / timeout risk)
pub fn delta_style(delta_ms: i64, theme: &Theme) -> Style {
    if delta_ms < 100 {
        Style::default().fg(theme.good)
    } else if delta_ms < 1000 {
        Style::default().fg(theme.warning)
    } else if delta_ms < 5000 {
        Style::default().fg(theme.bad)
    } else {
        Style::default().fg(theme.bad).add_modifier(Modifier::BOLD)
    }
}

/// Prepare formatted messages from a dialog's SIP messages.
///
/// Applies all display modes (SDP, timestamp, color, RTP) and returns
/// a list of `Participant`s and `FormattedMessage`s. Composed of the two
/// split stages: theme-free `layout` (the expensive, cacheable part)
/// followed by `style` (cheap per-frame theming + selection).
///
/// # Arguments
/// * `messages` — the dialog's SIP messages in capture order.
/// * `first_ts` — reference timestamp for delta-first/delta-prev formatting.
/// * `pdd_ms` — post-dial delay to annotate on the first 180, if known.
/// * `opts` — full display options (split internally into layout vs style).
/// * `fold_expanded` — raw indices of fold headers the user has expanded.
///
/// # Returns
/// `(participants, formatted)`: swimlane endpoints in column order and the
/// fully styled ladder rows. Both empty when `messages` is empty.
pub fn prepare_messages(
    messages: &[SipMessage],
    first_ts: chrono::DateTime<chrono::Utc>,
    pdd_ms: Option<i64>,
    opts: &FlowDisplayOptions<'_>,
    fold_expanded: &HashSet<usize>,
) -> (Vec<Participant>, Vec<FormattedMessage>) {
    let (participants, rows) = layout(
        messages,
        first_ts,
        pdd_ms,
        &LayoutOptions::from(opts),
        fold_expanded,
    );
    let styled = style(&rows, &StyleOptions::from(opts));
    (participants, styled)
}

/// Theme-free inputs to `layout` — everything that shapes which rows
/// exist and their text. Anything here changing invalidates a cached
/// layout; anything in `StyleOptions` does not.
#[derive(Debug, Clone)]
pub struct LayoutOptions<'a> {
    /// How SDP bodies are shown below their message row (none/summary/full).
    pub sdp_mode: SdpDisplayMode,
    /// Timestamp column format; `Scaled` also inserts spacer rows.
    pub ts_mode: TimestampMode,
    /// Whether to draw the call's RTP: one row per captured stream, or the
    /// SDP-derived bar when no stream was captured (F6).
    pub show_rtp: bool,
    /// Resolver mapping endpoint addresses to display names.
    pub resolver: &'a crate::names::NameResolver,
    /// How endpoint labels are displayed (raw address vs resolved name).
    pub name_mode: crate::names::NameMode,
    /// The call's RTP streams, one row each when `show_rtp` is on.
    pub rtp_streams: &'a [RtpFlowStream],
    /// Fold retransmissions and auth retries into one row (`[display]
    /// fold`). Off keeps every message its own row.
    pub fold: bool,
}

impl<'a> From<&FlowDisplayOptions<'a>> for LayoutOptions<'a> {
    /// Project the layout-affecting subset out of full display options.
    fn from(o: &FlowDisplayOptions<'a>) -> Self {
        Self {
            sdp_mode: o.sdp_mode,
            ts_mode: o.ts_mode,
            show_rtp: o.show_rtp,
            resolver: o.resolver,
            name_mode: o.name_mode,
            rtp_streams: o.rtp_streams,
            fold: o.fold,
        }
    }
}

/// Presentation-only inputs to `style`: theming, arrow color mode and
/// the current selection. Varying these re-styles a cached layout without
/// recomputing it.
#[derive(Debug, Clone)]
pub struct StyleOptions<'a> {
    /// What drives arrow coloring (method class, Call-ID, or CSeq rotation).
    pub color_mode: ColorMode,
    /// Index of the selected row among visible (non-spacer) rows, if any.
    pub selected_msg: Option<usize>,
    /// Color theme used for all styling decisions.
    pub theme: &'a Theme,
    /// sngrep mode: the raw index of the message Space selected for a
    /// compare. Its time turns cyan and the delta above the cursor's
    /// message becomes the time from it, as sngrep's call flow.
    pub sngrep_marked: Option<usize>,
}

impl<'a> From<&FlowDisplayOptions<'a>> for StyleOptions<'a> {
    /// Project the presentation-only subset out of full display options.
    fn from(o: &FlowDisplayOptions<'a>) -> Self {
        Self {
            color_mode: o.color_mode,
            selected_msg: o.selected_msg,
            theme: o.theme,
            sngrep_marked: None,
        }
    }
}

/// Theme-free semantic class of a SIP message, derived once in `layout`;
/// `class_style` maps it to concrete colors in `style`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageClass {
    /// INVITE / SUBSCRIBE (session-creating).
    SessionRequest,
    /// BYE / CANCEL (teardown).
    TeardownRequest,
    /// ACK / PRACK.
    AckRequest,
    /// REGISTER / OPTIONS.
    RegisterRequest,
    /// Any other request.
    OtherRequest,
    /// 1xx response.
    Provisional,
    /// 2xx response.
    Success,
    /// 3xx response.
    Redirect,
    /// 4xx response.
    ClientError,
    /// 5xx/6xx response.
    ServerError,
    /// Anything else (e.g. an unparseable status).
    Other,
}

/// What a ladder row is, carrying the theme-free style inputs `style`
/// needs to color its arrow under every `ColorMode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowKind {
    /// A real SIP message row.
    Message {
        /// Semantic class for `ColorMode::Method` coloring.
        class: MessageClass,
        /// Precomputed Call-ID byte-sum index into the rotation palette
        /// (`ColorMode::CallId`).
        cid_idx: usize,
        /// Precomputed CSeq-number index into the rotation palette
        /// (`ColorMode::CSeq`).
        cseq_idx: usize,
    },
    /// A synthetic RTP-in-flow channel bar, drawn from SDP when the call's
    /// RTP was not captured.
    RtpBar,
    /// One captured RTP stream: an arrow from the sender's column to the
    /// receiver's, at the time of the stream's first packet (#495), in the
    /// color of the stream's health.
    RtpStream(StreamHealth),
    /// A synthetic time-proportional spacer row (Scaled mode).
    Spacer,
}

/// Theme-free style class of a row's timestamp column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsClass {
    /// Absolute-mode message timestamp (muted).
    Muted,
    /// Absolute-mode RTP-bar timestamp (accent).
    Accent,
    /// Delta-mode timestamp; the magnitude drives `delta_style`.
    Delta(i64),
    /// Spacer row (muted + dim, same as its arrow style).
    SpacerDim,
}

/// One ladder row as produced by `layout`: every string and structural
/// decision made, no colors chosen. The cacheable half of a prepared
/// ladder — see `FormattedMessage` for the field semantics it maps onto.
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutRow {
    /// Formatted timestamp text (padded to the timestamp column width).
    pub timestamp: String,
    /// Theme-free class of the timestamp; mapped to a style by `style`.
    pub ts_class: TsClass,
    /// Arrow label text (e.g. `INVITE (SDP)`, `200 OK`, RTP-bar label).
    pub label: String,
    /// What the row is (message / RTP bar / spacer) plus arrow-color inputs.
    pub kind: RowKind,
    /// Index into the participants array for the source endpoint.
    pub src_col: usize,
    /// Index into the participants array for the destination endpoint.
    pub dst_col: usize,
    /// Optional PDD annotation (e.g. `  PDD: 1234ms`) on the first 180.
    pub pdd_note: Option<String>,
    /// SDP info line texts; styled muted+italic by `style`.
    pub extra_lines: Vec<String>,
    /// The extra lines are sngrep's media lines (`SdpDisplayMode::Sngrep`):
    /// drawn centered between the arrow's pipes, in the arrow's color.
    pub extra_centered: bool,
    /// Call-ID of the source message (empty for spacers).
    pub call_id: String,
    /// Whether the row renders as a response (dashed arrow).
    pub is_response: bool,
    /// Raw timestamp for mark/delta computation and spacer sizing.
    pub raw_timestamp: chrono::DateTime<chrono::Utc>,
    /// Number of folded messages (0 = not a fold header).
    pub folded_count: usize,
    /// Fold annotation (e.g. `(+2 retx) - press e to expand`).
    pub fold_label: Option<String>,
    /// SDP change badge for re-INVITEs (e.g. `+G722`, `HOLD`).
    pub sdp_badge: Option<String>,
    /// Whether the underlying message is a retransmission.
    pub is_retransmission: bool,
    /// Index into the raw message slice (`None` for synthetic rows).
    pub raw_index: Option<usize>,
    /// Signaling-diagnosis annotation when this message is cited as evidence
    /// for a detection — the surface that makes "evidence, not verdicts" visible,
    /// by marking the exact messages a finding was drawn from rather than
    /// asserting the finding somewhere else and leaving the reader to locate them.
    pub diagnosis_note: Option<String>,
    /// Shorter forms of `label`, longest first, for a gap too narrow for it
    /// (see `stream_labels`). Empty for every row except a captured
    /// stream's.
    pub label_fallbacks: Vec<String>,
    /// The stream a captured RTP stream's row draws (`None` for every
    /// other row): Enter on the row opens this stream.
    pub stream_key: Option<crate::rtp::stream::StreamKey>,
}

/// The arrow color rotation used by `ColorMode::CallId` / `ColorMode::CSeq`.
const CID_COLORS: [Color; 6] = [
    Color::Green,
    Color::Blue,
    Color::Yellow,
    Color::Magenta,
    Color::Cyan,
    Color::Red,
];

/// The arrow style for rotation position `idx` in the Call-ID and CSeq
/// color modes. `idx` wraps around the rotation. Under NO_COLOR every
/// position is unstyled: the rotation is fixed colors, not theme slots, so
/// the NO_COLOR theme cannot blank it.
pub(super) fn cid_style(idx: usize, theme: &Theme) -> Style {
    if theme.no_color {
        return Style::default();
    }
    if theme.sngrep {
        return crate::tui::sngrep_mode::rotation_style(idx);
    }
    Style::default().fg(CID_COLORS[idx % CID_COLORS.len()])
}

#[cfg(test)]
thread_local! {
    /// Per-thread call counter for `layout`, test-only: pins the WS4.3c
    /// "laid out at most once per tick, cached across ticks" property
    /// (thread-local so the parallel test runner cannot cross-talk).
    pub(crate) static LAYOUT_CALLS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Lay out a dialog's ladder: participants, row order (folding, RTP bars,
/// Scaled-mode spacers), timestamp/label/SDP texts — everything except
/// colors and selection, which `style` applies. Pure and theme-free, so
/// the result is cacheable across frames.
///
/// Endpoints are discovered in first-appearance order and every endpoint
/// gets its own column, so a message is always attributed to its true
/// participants. The renderer owns the geometry limit: when the columns
/// cannot fit the available width it paints an explicit "Terminal too
/// narrow for ladder" notice instead of drawing a misleading ladder.
///
/// # Arguments
/// * `messages` — the dialog's SIP messages in capture order.
/// * `first_ts` — reference timestamp for delta-first/delta-prev formatting.
/// * `pdd_ms` — post-dial delay to annotate on the first 180, if known.
/// * `opts` — layout-affecting display options (theme-free).
/// * `fold_expanded` — raw indices of fold headers the user has expanded.
///
/// # Returns
/// `(participants, rows)`: swimlane endpoints in column order and the
/// laid-out rows (real messages plus synthetic RTP bars and spacers).
/// Both empty when `messages` is empty.
///
/// # Side effects
/// In test builds only, increments the thread-local `LAYOUT_CALLS` counter
/// used to pin the ladder-cache property. Otherwise pure.
pub fn layout(
    messages: &[SipMessage],
    first_ts: chrono::DateTime<chrono::Utc>,
    pdd_ms: Option<i64>,
    opts: &LayoutOptions<'_>,
    fold_expanded: &HashSet<usize>,
) -> (Vec<Participant>, Vec<LayoutRow>) {
    #[cfg(test)]
    LAYOUT_CALLS.with(|c| c.set(c.get() + 1));
    if messages.is_empty() {
        return (Vec::new(), Vec::new());
    }

    // The call's streams, in first-packet order; none with RTP display off.
    let mut streams: Vec<&RtpFlowStream> = if opts.show_rtp {
        opts.rtp_streams.iter().collect()
    } else {
        Vec::new()
    };
    crate::sort::sort_by_dyn(&mut streams, &mut |a, b| a.first_seen.cmp(&b.first_seen));
    let (endpoints, participants) = discover_participants(messages, &streams, opts);

    let mut clock = LadderClock {
        mode: opts.ts_mode,
        first_ts,
        prev_ts: first_ts,
    };
    let mut pending_pdd = pdd_ms;
    let mut media = MediaBars::default();
    let mut result = Vec::with_capacity(messages.len());
    // Each message's parsed SDP, indexed by message position, retained so the
    // SDP-delta-badge pass below reuses this parse instead of re-parsing every
    // body a second time.
    let mut msg_sdps: Vec<Option<sdp::SdpSession>> = Vec::with_capacity(messages.len());
    let mut pending_streams = streams.iter().peekable();

    for (mi, msg) in messages.iter().enumerate() {
        // Streams whose first packet precedes this message go above it.
        while let Some(s) = pending_streams.next_if(|s| s.first_seen < msg.timestamp) {
            result.push(stream_row(s, &streams, &endpoints, &mut clock));
        }
        // Parse this message's SDP once per iteration — the SDP-info line, the
        // early-media probe, and both codec lookups below all need it, and
        // `SipMessage::sdp()` re-parses the body on every call. The parse is
        // also stashed in `msg_sdps` for the delta-badge pass.
        let msg_sdp = msg.sdp();
        let (timestamp, ts_class) = clock.stamp(msg.timestamp, TsClass::Muted);

        let mut extra_lines = Vec::new();
        let mut label = format_message_label(msg);
        // sngrep's form names the arrow itself and keeps the SIPREC lines
        // out: they would be centered as if they were media.
        let sngrep_sdp = if opts.sdp_mode == SdpDisplayMode::Sngrep {
            crate::tui::sngrep_mode::sdp_info(&label, &msg.body)
        } else {
            None
        };
        let extra_centered = sngrep_sdp.is_some();
        if let Some((title, medias)) = sngrep_sdp {
            label = title;
            extra_lines = medias;
        } else {
            push_sdp_info_lines(&mut extra_lines, msg, msg_sdp.as_ref(), opts.sdp_mode);
            push_siprec_lines(&mut extra_lines, msg);
        }

        // The SDP-derived bar stands in only for a call with no captured
        // stream; captured streams draw their own rows.
        let deferred_rtp_bar = if opts.show_rtp && streams.is_empty() {
            media.observe(msg, msg_sdp.as_ref())
        } else {
            None
        };

        result.push(LayoutRow {
            timestamp,
            ts_class,
            label,
            label_fallbacks: Vec::new(),
            kind: message_kind(msg),
            src_col: column_of(&endpoints, (msg.src_addr, msg.src_port), 0),
            dst_col: column_of(
                &endpoints,
                (msg.dst_addr, msg.dst_port),
                1.min(participants.len().saturating_sub(1)),
            ),
            pdd_note: take_pdd_note(&mut pending_pdd, msg),
            extra_lines,
            extra_centered,
            call_id: msg.call_id().unwrap_or("").to_string(),
            is_response: !msg.is_request,
            raw_timestamp: msg.timestamp,
            folded_count: 0,
            fold_label: None,
            sdp_badge: None,
            is_retransmission: msg.is_retransmission,
            raw_index: Some(mi),
            diagnosis_note: None,
            stream_key: None,
        });

        // Push the deferred RTP bar as a separate selectable entry
        if let Some((rtp_ts, rtp_label)) = deferred_rtp_bar {
            // Format timestamp using the same mode as all other messages
            let (rtp_timestamp, rtp_ts_class) = clock.stamp(rtp_ts, TsClass::Accent);
            result.push(LayoutRow {
                timestamp: rtp_timestamp,
                ts_class: rtp_ts_class,
                label: rtp_label,
                label_fallbacks: Vec::new(),
                kind: RowKind::RtpBar,
                src_col: 0,
                dst_col: 0,
                pdd_note: None,
                extra_lines: vec![],
                extra_centered: false,
                call_id: msg.call_id().unwrap_or("").to_string(),
                is_response: false,
                raw_timestamp: rtp_ts,
                folded_count: 0,
                fold_label: None,
                sdp_badge: None,
                is_retransmission: false,
                raw_index: None,
                diagnosis_note: None,
                stream_key: None,
            });
        }

        // Retain the parse for the delta-badge pass (one entry per message).
        msg_sdps.push(msg_sdp);
    }
    // Streams that start after the last message.
    for s in pending_streams {
        result.push(stream_row(s, &streams, &endpoints, &mut clock));
    }

    apply_sdp_badges(messages, &msg_sdps, &mut result);
    annotate_diagnosis_evidence(messages, &mut result);

    // ── Retransmit folding + Auth collapse (Feature 3) ────────────
    // Folding runs BEFORE spacer insertion so that which rows exist is
    // identical in every timestamp mode; synthetic rows (raw_index == None)
    // are never folded.
    let result = if opts.fold {
        fold_messages(messages, result, fold_expanded)
    } else {
        result
    };

    // ── Time-proportional spacer insertion (Feature 6) ─────────────
    let result = if opts.ts_mode == TimestampMode::Scaled && result.len() >= 2 {
        insert_scaled_spacers(result)
    } else {
        result
    };

    (participants, result)
}

/// Discover all unique endpoints, keyed by (ip, port), in first-appearance
/// order, and the participant (column) each one becomes.
///
/// The raw `(ip, port)` pair remains the matching key; the displayed label
/// may be a resolved name when name resolution is active.
///
/// A stream address whose IP no SIP endpoint has (a media relay's address,
/// say) adds a column after the signaling ones, keyed `(ip, 0)` and labeled
/// with the bare IP, as sngrep does: media matches a column by IP alone (see
/// `media_column`), so the port would name one of possibly many.
fn discover_participants(
    messages: &[SipMessage],
    streams: &[&RtpFlowStream],
    opts: &LayoutOptions<'_>,
) -> (Vec<(std::net::IpAddr, u16)>, Vec<Participant>) {
    let mut endpoints: Vec<(std::net::IpAddr, u16)> = Vec::new();
    for msg in messages {
        for ep in [(msg.src_addr, msg.src_port), (msg.dst_addr, msg.dst_port)] {
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        }
    }
    let signaling = endpoints.len();
    for s in streams {
        for ip in [s.key.src.ip(), s.key.dst.ip()] {
            if !endpoints.iter().any(|e| e.0 == ip) {
                endpoints.push((ip, 0));
            }
        }
    }
    let participants: Vec<Participant> = endpoints
        .iter()
        .enumerate()
        .map(|(i, &(ip, port))| {
            if i >= signaling {
                return Participant {
                    addr: ip.to_string(),
                    label: truncate_columns(&opts.resolver.label_ip(ip, opts.name_mode), 20),
                };
            }
            // Bracketed for IPv6: `2001:db8::1:5060` cannot be read back
            // into an address and a port, and this string is the participant
            // IDENTITY in an exported diagram.
            let addr = crate::net::endpoint_label(ip, port);
            let display = opts.resolver.label(ip, port, opts.name_mode);
            Participant {
                addr,
                label: truncate_columns(&display, 20),
            }
        })
        .collect();
    (endpoints, participants)
}

/// The column of endpoint `ep`, or `fallback` when it is not one of
/// `endpoints`.
///
/// Matched on the address and port themselves, never on a rendered string:
/// the participant label brackets an IPv6 address, so comparing it with an
/// unbracketed `ip:port` found no IPv6 endpoint and drew every IPv6 message
/// from column 0 to column 1, whichever way it went.
fn column_of(
    endpoints: &[(std::net::IpAddr, u16)],
    ep: (std::net::IpAddr, u16),
    fallback: usize,
) -> usize {
    endpoints.iter().position(|e| *e == ep).unwrap_or(fallback)
}

/// The column a stream address is drawn at: the first column with its IP,
/// whatever the port, as sngrep matches media to columns. Every stream IP
/// has one, because `discover_participants` adds a column for each IP no
/// SIP endpoint has; 0 is only a defensive fallback.
fn media_column(endpoints: &[(std::net::IpAddr, u16)], ip: std::net::IpAddr) -> usize {
    endpoints.iter().position(|e| e.0 == ip).unwrap_or(0)
}

/// Whether no stream in `all` runs the other way between the same two
/// sockets as `s`: media that flows in one direction only.
fn is_one_way(s: &RtpFlowStream, all: &[&RtpFlowStream]) -> bool {
    !all.iter()
        .any(|o| o.key.src == s.key.dst && o.key.dst == s.key.src)
}

/// A stream row's label and its shorter forms, longest first.
///
/// The full label is modeled on sngrep's `RTP (g711u) 1234`: the codec (or
/// the payload type when no codec is known), `one-way` when the stream has
/// no reverse, the packet count, and the source and destination ports.
///
/// The renderer draws the first form that fits the gap whole, so a narrow
/// gap drops whole fields in this order: the ports, the count, the codec,
/// then `one-way`. No form holds part of a field: a port cut from `55068` to
/// `5506` reads as another port.
fn stream_labels(s: &RtpFlowStream, one_way: bool) -> (String, Vec<String>) {
    let codec = s
        .codec
        .clone()
        .unwrap_or_else(|| format!("PT {}", s.payload_type));
    let mark = if one_way { " one-way" } else { "" };
    let no_ports = format!("RTP ({codec}){mark} {}", s.packet_count);
    let full = format!(
        "{no_ports} {}\u{2192}{}",
        s.key.src.port(),
        s.key.dst.port()
    );
    let mut fallbacks = vec![no_ports, format!("RTP ({codec}){mark}")];
    if one_way {
        fallbacks.push("RTP one-way".to_string());
    }
    fallbacks.push("RTP".to_string());
    (full, fallbacks)
}

/// The ladder row of stream `s`: an arrow from its sender's column to its
/// receiver's, stamped with its first packet's time. `all` is every stream
/// of the call, for the one-way test.
fn stream_row(
    s: &RtpFlowStream,
    all: &[&RtpFlowStream],
    endpoints: &[(std::net::IpAddr, u16)],
    clock: &mut LadderClock,
) -> LayoutRow {
    let (timestamp, ts_class) = clock.stamp(s.first_seen, TsClass::Accent);
    let (label, label_fallbacks) = stream_labels(s, is_one_way(s, all));
    LayoutRow {
        timestamp,
        ts_class,
        label,
        label_fallbacks,
        kind: RowKind::RtpStream(s.health),
        src_col: media_column(endpoints, s.key.src.ip()),
        dst_col: media_column(endpoints, s.key.dst.ip()),
        pdd_note: None,
        extra_lines: Vec::new(),
        extra_centered: false,
        call_id: String::new(),
        is_response: false,
        raw_timestamp: s.first_seen,
        folded_count: 0,
        fold_label: None,
        sdp_badge: None,
        is_retransmission: false,
        raw_index: None,
        diagnosis_note: None,
        stream_key: Some(s.key.clone()),
    }
}

/// Arrow coloring is applied in style(); here only its theme-free inputs
/// are derived (class + palette indices). Selection is assigned there too,
/// after folding, over visible rows.
fn message_kind(msg: &SipMessage) -> RowKind {
    RowKind::Message {
        class: classify_message(msg),
        cid_idx: msg
            .call_id()
            .unwrap_or("")
            .bytes()
            .fold(0usize, |a, b| a.wrapping_add(b as usize))
            % CID_COLORS.len(),
        cseq_idx: msg.cseq().map(|(n, _)| n).unwrap_or(0) as usize % CID_COLORS.len(),
    }
}

/// The post-dial-delay note for the first 180 response, taken once: later
/// 180s, and every other message, get none.
fn take_pdd_note(pending: &mut Option<i64>, msg: &SipMessage) -> Option<String> {
    if msg.is_request || msg.status_code != Some(180) {
        return None;
    }
    pending.take().map(|p| format!("  PDD: {p}ms"))
}

/// The timestamp column's text for each row, in the ladder's timestamp mode.
struct LadderClock {
    /// The timestamp mode.
    mode: TimestampMode,
    /// The reference for `DeltaFirst`.
    first_ts: chrono::DateTime<chrono::Utc>,
    /// The previous row's time, for `DeltaPrev` and `Scaled`.
    prev_ts: chrono::DateTime<chrono::Utc>,
}

impl LadderClock {
    /// The timestamp text and class for a row at `ts`. `absolute_class` is
    /// the class an absolute time gets; a delta is classed by its size.
    /// `DeltaPrev` and `Scaled` advance the previous-row time to `ts`.
    fn stamp(
        &mut self,
        ts: chrono::DateTime<chrono::Utc>,
        absolute_class: TsClass,
    ) -> (String, TsClass) {
        let since = match self.mode {
            TimestampMode::Absolute => {
                let s = format!(
                    "{:<width$}",
                    ts.format("%H:%M:%S%.3f"),
                    width = TS_COL_WIDTH
                );
                return (s, absolute_class);
            }
            TimestampMode::DeltaFirst => self.first_ts,
            TimestampMode::DeltaPrev | TimestampMode::Scaled => {
                std::mem::replace(&mut self.prev_ts, ts)
            }
        };
        let d = ts.signed_duration_since(since).num_milliseconds();
        let s = format!(
            "{:>width$}",
            format!("+{:.3}s", d as f64 / 1000.0),
            width = TS_COL_WIDTH - 1
        ) + " ";
        (s, TsClass::Delta(d))
    }
}

/// SDP info lines (text only; style() renders them muted+italic)
fn push_sdp_info_lines(
    extra_lines: &mut Vec<String>,
    msg: &SipMessage,
    msg_sdp: Option<&sdp::SdpSession>,
    sdp_mode: SdpDisplayMode,
) {
    let Some(ss) = msg_sdp else {
        return;
    };
    let ind = " ".repeat(TS_COL_WIDTH + 1);
    match sdp_mode {
        SdpDisplayMode::Summary => {
            let c = format_sdp_codecs(ss);
            if !c.is_empty() {
                extra_lines.push(format!("{ind} Codecs: {c}"));
            }
        }
        SdpDisplayMode::Full => {
            let bt = String::from_utf8_lossy(&msg.body);
            for sl in bt.lines() {
                extra_lines.push(format!("{ind}  {sl}"));
            }
        }
        // Drawn by `layout` from `sngrep_mode::sdp_info`.
        SdpDisplayMode::Sngrep | SdpDisplayMode::None => {}
    }
}

/// SIPREC: say who is being recorded, and which m= line each recorded
/// stream was cut from.
///
/// Unconditional rather than behind `sdp_mode`, because this is not SDP
/// and an operator who has turned SDP off has not asked to stop being
/// told a call is being recorded. Rare enough to cost nothing on an
/// ordinary ladder: the lines appear only on a message that carries an
/// `application/rs-metadata+xml` part.
fn push_siprec_lines(extra_lines: &mut Vec<String>, msg: &SipMessage) {
    // The dialog store's rule, so the ladder annotates exactly the messages
    // the store keeps metadata from.
    let Some(md) = crate::sip::siprec::metadata_of(msg) else {
        return;
    };
    let ind = " ".repeat(TS_COL_WIDTH + 1);
    let session = md.session_id.as_deref().unwrap_or("?");
    let mode = md.mode.as_deref().unwrap_or("mode not stated");
    extra_lines.push(format!("{ind} SIPREC: session {session}, {mode}"));
    for p in &md.participants {
        let aor = p.aor.as_deref().unwrap_or("aor not stated");
        match p.name.as_deref() {
            Some(n) => extra_lines.push(format!("{ind}   {aor} ({n})")),
            None => extra_lines.push(format!("{ind}   {aor}")),
        }
    }
    for st in &md.streams {
        // The owner is the participant that SENDS the stream. An
        // unowned one is shown as such rather than silently blank:
        // the association is what the metadata is carried for.
        let owner = st.participant_id.as_deref().map_or_else(
            || "no participant claims it".to_string(),
            |o| {
                md.participants
                    .iter()
                    .find(|p| p.participant_id.as_deref() == Some(o))
                    .and_then(|p| p.aor.clone())
                    .unwrap_or_else(|| o.to_string())
            },
        );
        let label = st.label.as_deref().unwrap_or("?");
        extra_lines.push(format!("{ind}   label {label} -> {owner}"));
    }
}

/// SDP-only media bar state, for a call whose RTP was not captured (a
/// signaling-only capture, or HEP without media). One centered bar per
/// INVITE transaction that carries media — the initial call AND each
/// re-INVITE that (re)establishes it — labeled with the codec the SDP
/// answer negotiated, so a re-INVITE that switches PCMU → G722 shows the new
/// codec. A call with captured streams draws one row per stream instead
/// (see `stream_row`), and none of these bars.
#[derive(Default)]
struct MediaBars {
    /// Whether media is flowing: set by a bar, cleared by a BYE.
    in_call: bool,
    /// Negotiated codec from the most recent INVITE 200 OK answer (single,
    /// preferred), pending display on the ACK bar.
    pending_answer_codec: Option<String>,
    /// The CSeq number of the INVITE transaction whose media bar we last
    /// drew, so each distinct (re-)INVITE draws its own bar but a single
    /// transaction (e.g. early media then its confirming ACK) does not draw
    /// two.
    last_bar_cseq: Option<u32>,
}

impl MediaBars {
    /// Advance over one message; the bar it opens, as its time and label,
    /// when it opens one.
    fn observe(
        &mut self,
        msg: &SipMessage,
        msg_sdp: Option<&sdp::SdpSession>,
    ) -> Option<(chrono::DateTime<chrono::Utc>, String)> {
        let cseq_num = msg.cseq().map(|(n, _)| n);
        let early = self.early_media_bar(msg, msg_sdp, cseq_num);

        // Remember the negotiated (single, preferred) codec from a 200 OK to
        // an INVITE — initial OR re-INVITE — to label the following ACK bar.
        let is_invite_200 = !msg.is_request
            && msg.status_code == Some(200)
            && msg.cseq().is_some_and(|(_, method)| method == "INVITE");
        if is_invite_200 {
            self.pending_answer_codec = msg_sdp.and_then(first_sdp_codec);
        }

        let bar = early.or_else(|| self.ack_bar(msg, cseq_num));
        if msg.is_request
            && msg.method.as_ref() == Some(&crate::sip::SipMethod::Bye)
            && self.in_call
        {
            self.in_call = false;
            self.last_bar_cseq = None;
        }
        bar
    }

    /// Early media: a provisional (1xx) response to the INVITE that
    /// carries SDP means media (ringback / IVR / announcement) flows
    /// BEFORE the 200 OK and ACK. The channel opens here, at the
    /// provisional, and this transaction's confirming ACK won't redraw it.
    fn early_media_bar(
        &mut self,
        msg: &SipMessage,
        msg_sdp: Option<&sdp::SdpSession>,
        cseq_num: Option<u32>,
    ) -> Option<(chrono::DateTime<chrono::Utc>, String)> {
        let is_invite_early_media = !msg.is_request
            && msg.status_code.is_some_and(|s| (100..200).contains(&s))
            && msg.cseq().is_some_and(|(_, method)| method == "INVITE")
            && msg_sdp.is_some()
            && self.last_bar_cseq != cseq_num;
        if !is_invite_early_media {
            return None;
        }
        self.in_call = true;
        let codec = msg_sdp.and_then(first_sdp_codec);
        self.last_bar_cseq = cseq_num;
        Some((msg.timestamp, rtp_flow_label(codec.as_deref())))
    }

    /// The ACK completes an INVITE transaction and (re)opens the media
    /// channel. The label is bare text — the renderer owns the `═` rails
    /// and centers it (render::rtp_channel_bar). Emitted as a separate
    /// deferred FormattedMessage after the ACK so it's independently
    /// selectable. Drawn once per transaction (keyed on CSeq): the first
    /// call always shows a bar; each re-INVITE that carries media shows
    /// another; early media already drew this transaction's bar so its ACK
    /// does not duplicate it.
    fn ack_bar(
        &mut self,
        msg: &SipMessage,
        cseq_num: Option<u32>,
    ) -> Option<(chrono::DateTime<chrono::Utc>, String)> {
        let is_invite_ack =
            msg.is_request && msg.method.as_ref() == Some(&crate::sip::SipMethod::Ack);
        if !is_invite_ack {
            return None;
        }
        let codec = self.pending_answer_codec.clone();
        let already_drawn = self.last_bar_cseq.is_some() && self.last_bar_cseq == cseq_num;
        let mut bar = None;
        if !already_drawn && (!self.in_call || codec.is_some()) {
            self.in_call = true;
            self.last_bar_cseq = cseq_num;
            bar = Some((msg.timestamp, rtp_flow_label(codec.as_deref())));
        }
        self.pending_answer_codec = None;
        bar
    }
}

/// SDP delta badges (Feature 4): mark each message whose SDP changed the
/// codecs or direction of its call's previous SDP. Tracks the previous SDP
/// state per call_id to compute the change badges.
fn apply_sdp_badges(
    messages: &[SipMessage],
    msg_sdps: &[Option<sdp::SdpSession>],
    result: &mut [LayoutRow],
) {
    let mut last_codecs: HashMap<String, Vec<String>> = HashMap::new();
    let mut last_direction: HashMap<String, SdpDirection> = HashMap::new();
    for (ri, msg) in messages.iter().enumerate() {
        let cid = msg.call_id().unwrap_or("").to_string();
        // Reuse the parse from the main loop instead of re-parsing.
        let Some(ss) = msg_sdps[ri].as_ref() else {
            continue;
        };
        let codecs = crate::mermaid::codec_list(ss);
        let dir = ss
            .media
            .first()
            .map(|m| m.direction)
            .unwrap_or(SdpDirection::SendRecv);
        if let Some(prev_codecs) = last_codecs.get(&cid)
            && let Some(prev_dir) = last_direction.get(&cid)
            && let Some(badge) = crate::mermaid::sdp_badge((prev_codecs, *prev_dir), (&codecs, dir))
            && let Some(fm) = result.iter_mut().find(|fm| fm.raw_index == Some(ri))
        {
            fm.sdp_badge = Some(badge);
        }
        last_codecs.insert(cid.clone(), codecs);
        last_direction.insert(cid, dir);
    }
}

/// Signaling-diagnosis evidence annotation.
///
/// Marks the exact messages a detection was drawn from. This is the surface
/// where the spec's "evidence, not verdicts" rule stops being a data-model
/// decision and becomes something a reader sees: the JSON carries indices, the
/// report names the messages, and here the ladder points at them in place.
///
/// Computed from `messages` — the same slice being annotated — rather than
/// from a dialog passed in alongside. The evidence indices are then
/// definitionally consistent with the rows they land on, so a caller that
/// hands in a filtered view gets an annotation of that view instead of
/// indices silently pointing at the wrong rows. `raw_index` is the join, the
/// same one the SDP badge uses; synthetic rows carry `None` and are
/// skipped by construction.
fn annotate_diagnosis_evidence(messages: &[SipMessage], result: &mut [LayoutRow]) {
    let diag = crate::sip::diagnosis::diagnose_signaling(messages);
    for (idx, tag) in diagnosis_tags(&diag) {
        if let Some(fm) = result.iter_mut().find(|fm| fm.raw_index == Some(idx)) {
            add_diagnosis_tag(&mut fm.diagnosis_note, tag);
        }
    }
}

/// Add `tag` to a row's diagnosis note.
///
/// One message can be evidence for more than one detection — a
/// retransmitted INVITE that also ends in failure. Join rather
/// than overwrite, so the last detection to run does not erase
/// what the earlier ones found; a tag already present is not repeated.
fn add_diagnosis_tag(note: &mut Option<String>, tag: &str) {
    match note {
        Some(existing) => {
            if !existing.split(' ').any(|t| t == tag) {
                existing.push(' ');
                existing.push_str(tag);
            }
        }
        None => *note = Some(tag.to_string()),
    }
}

/// Every `(message index, tag)` pair the signaling diagnosis cites as
/// evidence, in detection order.
fn diagnosis_tags(diag: &crate::sip::diagnosis::SignalingDiagnosis) -> Vec<(usize, &'static str)> {
    let mut notes: Vec<(usize, &'static str)> = Vec::new();
    if let Some(f) = &diag.final_failure {
        notes.extend(f.evidence.iter().map(|&i| (i, "FAILURE")));
    }
    if let Some(a) = &diag.auth_loop {
        notes.extend(a.evidence.iter().map(|&i| (i, "AUTH")));
    }
    if let Some(r) = &diag.retransmissions {
        notes.extend(r.evidence.iter().map(|&i| (i, "NO-RSP")));
    }
    if let Some(a) = &diag.ack_missing {
        notes.extend(a.evidence.iter().map(|&i| (i, "NO-ACK")));
    }
    if let Some(a) = &diag.abandoned {
        // The two shapes get different tags: `CANCELED` is a thing that
        // happened, `NO-FINAL` is a thing that was not recorded. A shared
        // tag would put a verdict on the ladder that the capture cannot
        // support.
        let tag = match a.kind {
            crate::sip::diagnosis::AbandonedKind::Canceled => "CANCELED",
            crate::sip::diagnosis::AbandonedKind::NoFinalResponse => "NO-FINAL",
        };
        notes.extend(a.evidence.iter().map(|&i| (i, tag)));
    }
    if let Some(p) = &diag.post_dial_delay {
        notes.extend(p.evidence.iter().map(|&i| (i, "SLOW-PDD")));
    }
    if let Some(r) = &diag.registration_failure {
        notes.extend(r.evidence.iter().map(|&i| (i, "REG")));
    }
    notes
}

/// Insert dim spacer rows between rows in proportion to the time between
/// them (log2 scale, capped at 8 per gap), the first spacer of a gap
/// labeled with the gap.
fn insert_scaled_spacers(result: Vec<LayoutRow>) -> Vec<LayoutRow> {
    let mut scaled = Vec::with_capacity(result.len() * 2);
    let mut drain = result.into_iter();
    let Some(first) = drain.next() else {
        return scaled;
    };
    let mut prev_ts_raw = first.raw_timestamp;
    scaled.push(first);
    for msg in drain {
        let delta_ms = msg
            .raw_timestamp
            .signed_duration_since(prev_ts_raw)
            .num_milliseconds()
            .unsigned_abs();
        // log2 scale, capped at 8 spacer rows
        let gap = if delta_ms > 0 {
            ((delta_ms as f64 / 50.0).ln().max(0.0) / 0.693).min(8.0) as usize
        } else {
            0
        };
        for si in 0..gap {
            scaled.push(spacer_row(si, delta_ms, prev_ts_raw));
        }
        prev_ts_raw = msg.raw_timestamp;
        scaled.push(msg);
    }
    scaled
}

/// Spacer row `si` of a gap of `delta_ms` after a row at `prev_ts_raw`: the
/// first one carries the gap's length, the rest are blank.
fn spacer_row(si: usize, delta_ms: u64, prev_ts_raw: chrono::DateTime<chrono::Utc>) -> LayoutRow {
    let spacer_ts = if si == 0 {
        format!(
            "{:>width$}",
            format!("({:.0}ms)", delta_ms as f64),
            width = TS_COL_WIDTH - 1,
        ) + " "
    } else {
        " ".repeat(TS_COL_WIDTH)
    };
    LayoutRow {
        timestamp: spacer_ts,
        ts_class: TsClass::SpacerDim,
        label: String::new(),
        label_fallbacks: Vec::new(),
        kind: RowKind::Spacer,
        src_col: 0,
        dst_col: 0,
        pdd_note: None,
        extra_lines: Vec::new(),
        extra_centered: false,
        call_id: String::new(),
        is_response: false,
        raw_timestamp: prev_ts_raw,
        folded_count: 0,
        fold_label: None,
        sdp_badge: None,
        is_retransmission: false,
        raw_index: None,
        diagnosis_note: None,
        stream_key: None,
    }
}

/// Style a laid-out ladder: map each `LayoutRow` to a `FormattedMessage`
/// by choosing concrete colors (theme + `ColorMode`) and assigning the
/// selection highlight. Cheap and pure — safe to re-run every frame over a
/// cached layout.
///
/// # Arguments
/// * `rows` — laid-out ladder rows from `layout`.
/// * `opts` — presentation inputs: color mode, selection, theme.
///
/// # Returns
/// One `FormattedMessage` per row, in order. The row at visible (non-spacer)
/// index `opts.selected_msg` is marked `Selected`; non-bar rows sharing its
/// endpoint pair are marked `Related`. An out-of-range selection selects
/// nothing.
pub fn style(rows: &[LayoutRow], opts: &StyleOptions<'_>) -> Vec<FormattedMessage> {
    let theme = opts.theme;
    let spacer_style = Style::default().fg(theme.muted).add_modifier(Modifier::DIM);
    let sdp_line_style = Style::default()
        .fg(theme.muted)
        .add_modifier(Modifier::ITALIC);

    let mut result: Vec<FormattedMessage> = rows
        .iter()
        .map(|row| {
            let timestamp_style = match row.ts_class {
                // sngrep: the time in the default color, a delta cyan.
                TsClass::Muted | TsClass::Accent if theme.sngrep => Style::default(),
                TsClass::Delta(_) if theme.sngrep => {
                    crate::tui::sngrep_mode::tone(theme, Style::default().fg(Color::Cyan))
                }
                TsClass::Muted => Style::default().fg(theme.muted),
                TsClass::Accent => Style::default().fg(theme.accent),
                TsClass::Delta(d) => delta_style(d, theme),
                TsClass::SpacerDim => spacer_style,
            };
            let style = match &row.kind {
                RowKind::Spacer => spacer_style,
                RowKind::RtpStream(health) if !theme.sngrep => health_style(*health, theme),
                RowKind::RtpBar | RowKind::RtpStream(_) => Style::default().fg(theme.accent),
                RowKind::Message {
                    class,
                    cid_idx,
                    cseq_idx,
                } => match opts.color_mode {
                    ColorMode::Method => class_style(*class, theme),
                    ColorMode::CallId => cid_style(*cid_idx, theme),
                    ColorMode::CSeq => cid_style(*cseq_idx, theme),
                },
            };
            FormattedMessage {
                timestamp: row.timestamp.clone(),
                timestamp_style,
                label: row.label.clone(),
                label_fallbacks: row.label_fallbacks.clone(),
                style,
                src_col: row.src_col,
                dst_col: row.dst_col,
                pdd_note: row.pdd_note.clone(),
                extra_lines: row
                    .extra_lines
                    .iter()
                    .map(|l| {
                        let line_style = if row.extra_centered {
                            style
                        } else {
                            sdp_line_style
                        };
                        (l.clone(), line_style)
                    })
                    .collect(),
                extra_centered: row.extra_centered,
                selected: false,
                call_id: row.call_id.clone(),
                selection_state: SelectionState::Normal,
                is_response: row.is_response,
                raw_timestamp: row.raw_timestamp,
                folded_count: row.folded_count,
                fold_label: row.fold_label.clone(),
                is_spacer: row.kind == RowKind::Spacer,
                sdp_badge: row.sdp_badge.clone(),
                is_retransmission: row.is_retransmission,
                is_rtp_bar: matches!(row.kind, RowKind::RtpBar | RowKind::RtpStream(_)),
                is_rtp_stream: matches!(row.kind, RowKind::RtpStream(_)),
                raw_index: row.raw_index,
                diagnosis_note: row.diagnosis_note.clone(),
                sngrep_split: false,
                sngrep_delta: None,
            }
        })
        .collect();

    // sngrep mode: every SIP message is its label row(s) plus an
    // arrow row; the absolute time on the row above the arrow and the delta
    // to the previous message (cyan) on the row above that.
    if theme.sngrep {
        let mut prev: Option<chrono::DateTime<chrono::Utc>> = None;
        for (m, row) in result.iter_mut().zip(rows) {
            if !matches!(row.kind, RowKind::Message { .. }) {
                continue;
            }
            m.sngrep_split = true;
            m.timestamp = format!(
                "{:<width$}",
                row.raw_timestamp.format("%H:%M:%S%.3f"),
                width = TS_COL_WIDTH
            );
            m.timestamp_style = Style::default();
            m.sngrep_delta =
                prev.map(|p| crate::tui::sngrep_mode::delta_text(p, row.raw_timestamp));
            prev = Some(row.raw_timestamp);
        }
    }

    // ── Selection: assign over VISIBLE rows ────────────────────────
    // `selected_msg` is the index the user navigated to among rendered,
    // non-spacer rows (post-fold), so highlighting always matches what the
    // keys move over, in every timestamp mode. Rows sharing the selected
    // message's endpoint pair are marked Related (same leg).
    if let Some(sel) = opts.selected_msg {
        let mut sel_pair: Option<(usize, usize)> = None;
        let mut vis = 0usize;
        for fm in result.iter_mut() {
            if fm.is_spacer {
                continue;
            }
            if vis == sel {
                fm.selected = true;
                fm.selection_state = SelectionState::Selected;
                if !fm.is_rtp_bar {
                    sel_pair = Some((fm.src_col, fm.dst_col));
                }
                break;
            }
            vis += 1;
        }
        if let Some((s, d)) = sel_pair {
            for fm in result.iter_mut() {
                if fm.selected || fm.is_spacer || fm.is_rtp_bar {
                    continue;
                }
                let same_leg =
                    (fm.src_col == s && fm.dst_col == d) || (fm.src_col == d && fm.dst_col == s);
                if same_leg {
                    fm.selection_state = SelectionState::Related;
                }
            }
        }
    }

    // sngrep mode: with a message selected (Space), its time is cyan and the
    // only delta drawn is the one above the cursor's message, from the
    // selected message to it.
    if theme.sngrep
        && let Some(marked) = opts.sngrep_marked
        && let Some(mark_ts) = rows
            .iter()
            .find(|r| r.raw_index == Some(marked) && matches!(r.kind, RowKind::Message { .. }))
            .map(|r| r.raw_timestamp)
    {
        for (m, row) in result.iter_mut().zip(rows) {
            if !m.sngrep_split {
                continue;
            }
            if m.raw_index == Some(marked) {
                m.timestamp_style =
                    crate::tui::sngrep_mode::tone(theme, Style::default().fg(Color::Cyan));
            }
            m.sngrep_delta = (m.selection_state == SelectionState::Selected)
                .then(|| crate::tui::sngrep_mode::delta_text(mark_ts, row.raw_timestamp));
        }
    }

    result
}

/// Fold retransmissions and auth retry sequences in the laid-out row list.
///
/// - **Retransmit folding**: consecutive messages with `is_retransmission == true`
///   are collapsed into the original message with a count badge, unless the fold
///   is expanded.
/// - **Auth collapse**: sequences like `request(N) -> 401/407(N) -> ACK(N) -> request(N+1 with Auth)`
///   are collapsed into a single row, unless expanded.
///
/// Runs before spacer insertion so row visibility is identical in every
/// timestamp mode; synthetic rows (`raw_index == None`) pass through
/// untouched and are never fold headers or members.
///
/// # Arguments
/// * `raw_msgs` — the raw SIP messages, indexed by each row's `raw_index`.
/// * `formatted` — laid-out rows to fold (consumed).
/// * `fold_expanded` — raw indices of fold headers the user has expanded;
///   expanded headers keep their members visible and carry a re-collapse
///   hint in `fold_label`.
///
/// # Returns
/// The folded row list: fold headers gain `folded_count`, `fold_label` and
/// (for auth) a ` (+auth)` label suffix; folded member rows are dropped.
fn fold_messages(
    raw_msgs: &[SipMessage],
    formatted: Vec<LayoutRow>,
    fold_expanded: &HashSet<usize>,
) -> Vec<LayoutRow> {
    if formatted.is_empty() {
        return formatted;
    }

    let mut result: Vec<LayoutRow> = Vec::with_capacity(formatted.len());
    // Own the elements so we can move them selectively
    let mut source: Vec<Option<LayoutRow>> = formatted.into_iter().map(Some).collect();
    let mut i = 0;

    // Indices into `result` of EVERY collapsed auth fold header. A
    // retransmission of one of a fold's hidden members (the authenticated
    // request, typically) is counted in that auth fold, whose label keeps
    // saying "auth retry", and expanding the fold shows it again under its
    // original. Without this the header's count mixed the auth members with
    // the retx and its label claimed them all as retransmissions, so
    // expanding it showed one message fewer than the fold had promised. A
    // set, not the last header alone: a retransmission of an earlier fold's
    // member can arrive after a later fold (two challenged legs).
    let mut auth_headers: HashSet<usize> = HashSet::new();
    // A retransmission folds only into ITS OWN original: the most
    // recent emitted non-retransmission row with the same identity (Call-ID +
    // the CSeq/branch key the dialog store marks retransmissions by). In a
    // multi-leg ladder the last arrow drawn is often another leg's; folding
    // into it hid the retransmission under the wrong arrow. Maps an identity
    // to the index in `result` that a retransmission of it folds into.
    let mut header_by_key: HashMap<(&str, u64), usize> = HashMap::new();

    // Push a row and, if it qualifies as a retx fold header, record its index.
    fn push_row<'m>(
        result: &mut Vec<LayoutRow>,
        header_by_key: &mut HashMap<(&'m str, u64), usize>,
        raw_msgs: &'m [SipMessage],
        row: LayoutRow,
    ) {
        let header_key = row
            .raw_index
            .and_then(|h| raw_msgs.get(h))
            .filter(|m| !m.is_retransmission)
            .and_then(retx_identity);
        if let Some(k) = header_key {
            header_by_key.insert(k, result.len());
        }
        result.push(row);
    }

    while i < source.len() {
        // Synthetic rows (RTP bars) pass through untouched and are never
        // fold headers or fold members.
        let Some(ri) = source[i].as_ref().and_then(|fm| fm.raw_index) else {
            if let Some(fm) = source[i].take() {
                push_row(&mut result, &mut header_by_key, raw_msgs, fm);
            }
            i += 1;
            continue;
        };

        // --- Auth collapse detection (keyed on the header's raw index) ---
        if let Some(fold_len) = detect_auth_sequence(raw_msgs, ri) {
            if fold_expanded.contains(&ri) {
                // Expanded: emit the header with a re-collapse hint; the
                // member rows follow normally on later iterations.
                if let Some(mut fm) = source[i].take() {
                    fm.fold_label = Some("(auth retry expanded - press e to collapse)".to_string());
                    push_row(&mut result, &mut header_by_key, raw_msgs, fm);
                }
                i += 1;
                continue;
            }
            // Take the first message as the fold header
            if let Some(mut fm) = source[i].take() {
                fm.folded_count = fold_len;
                fm.fold_label = Some(format!(
                    "{} msgs folded (auth retry) - press e to expand",
                    fold_len
                ));
                // On-arrow badge, kept short like "(+N retx)": it must fit
                // the pipe gap in the split multi-leg view (the verbose
                // wording lives in fold_label). " (auth retry)" pushed the
                // demo's widest label to 25 chars, an un-satisfiable 30-col
                // gap demand at the 98-col demo geometry.
                fm.label = format!("{} (+auth)", fm.label);
                push_row(&mut result, &mut header_by_key, raw_msgs, fm);
                auth_headers.extend(result.len().checked_sub(1));
            }
            let auth_header_idx = result
                .len()
                .checked_sub(1)
                .filter(|h| auth_headers.contains(h));
            // Drop the member rows: every following row whose raw index is
            // inside the sequence. A later retransmission of a hidden member
            // folds into the auth header.
            let end_raw = ri + fold_len;
            let mut j = i + 1;
            while j < source.len() {
                match source[j].as_ref().and_then(|fm| fm.raw_index) {
                    Some(rj) if rj < end_raw => {
                        if let (Some(idx), Some(k)) =
                            (auth_header_idx, raw_msgs.get(rj).and_then(retx_identity))
                        {
                            header_by_key.insert(k, idx);
                        }
                        source[j].take();
                        j += 1;
                    }
                    _ => break,
                }
            }
            i = j;
            continue;
        }

        // --- Retransmit folding ---
        if raw_msgs.get(ri).is_some_and(|m| m.is_retransmission) {
            // The fold header is the retransmission's own original, the last
            // emitted NON-retransmission row with its identity (kept in
            // `header_by_key` as rows are pushed, so a retx storm folds in one
            // forward pass): a whole retx run belongs to one header, even when
            // earlier retx rows of the run are visible because the fold is
            // expanded (a retx row never becomes a header).
            let own_header = raw_msgs
                .get(ri)
                .and_then(retx_identity)
                .and_then(|k| header_by_key.get(&k).copied());
            match own_header {
                Some(idx) if auth_headers.contains(&idx) => {
                    result[idx].folded_count += 1;
                    let n = result[idx].folded_count;
                    result[idx].fold_label =
                        Some(format!("{n} msgs folded (auth retry) - press e to expand"));
                    source[i].take();
                }
                Some(idx) => {
                    let header_raw = result[idx].raw_index.unwrap_or(usize::MAX);
                    if fold_expanded.contains(&header_raw) {
                        // Expanded: keep the retransmission visible; label
                        // the header so the fold can be re-collapsed.
                        result[idx].fold_label =
                            Some("(retx expanded - press e to collapse)".to_string());
                        if let Some(fm) = source[i].take() {
                            push_row(&mut result, &mut header_by_key, raw_msgs, fm);
                        }
                    } else {
                        result[idx].folded_count += 1;
                        let n = result[idx].folded_count;
                        result[idx].fold_label = Some(format!("(+{n} retx) - press e to expand"));
                        source[i].take();
                    }
                }
                None => {
                    // No previous message to fold into — emit normally.
                    if let Some(fm) = source[i].take() {
                        push_row(&mut result, &mut header_by_key, raw_msgs, fm);
                    }
                }
            }
            i += 1;
            continue;
        }

        // Not folded — emit normally
        if let Some(fm) = source[i].take() {
            push_row(&mut result, &mut header_by_key, raw_msgs, fm);
        }
        i += 1;
    }

    result
}

/// The identity a retransmission shares with its original: the Call-ID plus
/// the dialog store's CSeq/branch key ([`crate::sip::dialog::seen_cseq_key`]).
/// Two legs of one call never share it (each leg has its own Call-ID or its
/// own Via branch), so a retransmission matched by it folds into its own leg.
fn retx_identity(msg: &SipMessage) -> Option<(&str, u64)> {
    let key = crate::sip::dialog::seen_cseq_key(msg)?;
    Some((msg.call_id().unwrap_or_default(), key))
}

/// Detect an auth retry sequence starting at index `start`.
///
/// Pattern: request(CSeq N) -> 401/407(CSeq N) -> ACK(CSeq N) -> request(same method, CSeq N+1)
/// with an Authorization or Proxy-Authorization header.
///
/// Returns the number of messages in the sequence (typically 4), or None if not detected.
fn detect_auth_sequence(messages: &[SipMessage], start: usize) -> Option<usize> {
    if start + 3 >= messages.len() {
        return None;
    }

    let msg0 = &messages[start];
    let msg1 = &messages[start + 1];
    let msg2 = &messages[start + 2];
    let msg3 = &messages[start + 3];

    // msg0: request
    if !msg0.is_request {
        return None;
    }
    let (seq0, method0) = msg0.cseq()?;

    // msg1: 401 or 407 response with same CSeq
    if msg1.is_request {
        return None;
    }
    let status = msg1.status_code?;
    if status != 401 && status != 407 {
        return None;
    }
    let (seq1, _) = msg1.cseq()?;
    if seq1 != seq0 {
        return None;
    }

    // msg2: ACK with same CSeq
    if !msg2.is_request || msg2.method.as_ref() != Some(&crate::sip::SipMethod::Ack) {
        return None;
    }
    let (seq2, _) = msg2.cseq()?;
    if seq2 != seq0 {
        return None;
    }

    // msg3: same method request with CSeq N+1 and Authorization header
    if !msg3.is_request || msg3.method.as_ref().map(|m| m.as_str()) != Some(method0) {
        return None;
    }
    let (seq3, _) = msg3.cseq()?;
    if seq3 != seq0.wrapping_add(1) {
        return None;
    }
    // Must have Authorization or Proxy-Authorization header
    if msg3.header("Authorization").is_none() && msg3.header("Proxy-Authorization").is_none() {
        return None;
    }

    Some(4)
}

/// Build a label string for a message (e.g., "INVITE (SDP)" or "200 OK").
///
/// Appends "(SDP)" when the message body contains SDP.
pub fn format_message_label(msg: &SipMessage) -> String {
    msg.label()
}

/// Derive the theme-free `MessageClass` of a message — the layout-stage
/// half of `message_style`.
pub fn classify_message(msg: &SipMessage) -> MessageClass {
    if msg.is_request {
        let method = msg.method.as_ref().map(|m| m.as_str()).unwrap_or("");
        match method {
            "INVITE" | "SUBSCRIBE" => MessageClass::SessionRequest,
            "BYE" | "CANCEL" => MessageClass::TeardownRequest,
            "ACK" | "PRACK" => MessageClass::AckRequest,
            "REGISTER" | "OPTIONS" => MessageClass::RegisterRequest,
            _ => MessageClass::OtherRequest,
        }
    } else {
        let code = msg.status_code.unwrap_or(0);
        match code {
            100..=199 => MessageClass::Provisional,
            200..=299 => MessageClass::Success,
            300..=399 => MessageClass::Redirect,
            400..=499 => MessageClass::ClientError,
            500..=699 => MessageClass::ServerError,
            _ => MessageClass::Other,
        }
    }
}

/// Map a `MessageClass` to its semantic color — the style-stage half of
/// `message_style`.
///
/// Requests: teal for session-creating (INVITE/SUBSCRIBE), coral for teardown
/// (BYE/CANCEL), gray for acks, blue for registration/options.
/// Responses: amber for provisional, green for success, yellow for redirect,
/// orange for client error, bold red for server error.
pub fn class_style(class: MessageClass, theme: &Theme) -> Style {
    // Six of the colors below are fixed values, not theme slots, so the
    // NO_COLOR theme cannot blank them. Under NO_COLOR no class takes a
    // color; a server error keeps its bold, and every row keeps its label.
    if theme.no_color {
        return match class {
            MessageClass::ServerError => Style::default().add_modifier(Modifier::BOLD),
            _ => Style::default(),
        };
    }
    if theme.sngrep {
        let request = matches!(
            class,
            MessageClass::SessionRequest
                | MessageClass::TeardownRequest
                | MessageClass::AckRequest
                | MessageClass::RegisterRequest
                | MessageClass::OtherRequest
        );
        return crate::tui::sngrep_mode::arrow_style(request);
    }
    match class {
        MessageClass::SessionRequest => Style::default().fg(Color::Rgb(95, 175, 175)), // Teal
        MessageClass::TeardownRequest => Style::default().fg(Color::Rgb(215, 95, 95)), // Coral
        MessageClass::AckRequest => Style::default().fg(theme.muted),                  // Gray
        MessageClass::RegisterRequest => Style::default().fg(Color::Rgb(95, 135, 215)), // Blue
        MessageClass::Provisional => Style::default().fg(Color::Rgb(215, 175, 95)),    // Amber
        MessageClass::Success => Style::default().fg(theme.good),                      // Green
        MessageClass::Redirect => Style::default().fg(theme.warning),                  // Yellow
        MessageClass::ClientError => Style::default().fg(Color::Rgb(215, 135, 0)),     // Orange
        MessageClass::ServerError => Style::default().fg(theme.bad).add_modifier(Modifier::BOLD),
        MessageClass::OtherRequest | MessageClass::Other => Style::default().fg(theme.foreground),
    }
}

/// Choose a style based on message type with semantic colors — see
/// `class_style` for the palette.
pub fn message_style(msg: &SipMessage, theme: &Theme) -> Style {
    class_style(classify_message(msg), theme)
}

/// The bare text for an RTP-in-flow channel bar, e.g. ` RTP · PCMU ` (or ` RTP `
/// when the codec is unknown). The surrounding `═` channel rails are added by the
/// renderer (see `render::rtp_channel_bar`), so this is just the centered label
/// with a space on each side to keep the rails off the text.
fn rtp_flow_label(codec: Option<&str>) -> String {
    match codec {
        Some(c) => format!(" RTP \u{00B7} {c} "),
        None => " RTP ".to_string(),
    }
}

/// Format an SDP session's codecs as a comma-separated display string (e.g.
/// `PCMU, PCMA, opus`). Same extraction rules as `extract_codec_list`:
/// rtpmap encoding names preferred, static payload-type numbers mapped as a
/// fallback, unknown formats passed through. Empty string when the SDP
/// carries no codec.
pub fn format_sdp_codecs(session: &sdp::SdpSession) -> String {
    let mut codecs = Vec::new();
    for media in &session.media {
        for rm in &media.rtpmap {
            codecs.push(rm.encoding.clone());
        }
        if media.rtpmap.is_empty() {
            for f in &media.formats {
                codecs.push(
                    match f.as_str() {
                        "0" => "PCMU",
                        "8" => "PCMA",
                        "9" => "G722",
                        "18" => "G729",
                        "4" => "G723",
                        "3" => "GSM",
                        "101" => "telephone-event",
                        o => o,
                    }
                    .to_string(),
                );
            }
        }
    }
    codecs.join(", ")
}

/// The single negotiated/preferred codec from an SDP body — the first codec of
/// the first media line. For an SDP *answer* this is the codec the call will
/// actually use, so the RTP-in-flow bar prefers it over the full offer list.
/// `None` when the SDP carries no codec.
fn first_sdp_codec(session: &sdp::SdpSession) -> Option<String> {
    crate::mermaid::codec_list(session)
        .into_iter()
        .next()
        .filter(|s| !s.is_empty())
}

/// Tests for the data-preparation stage: layout/style split, folding,
/// RTP bars, SDP badges, selection, and codec extraction.
/// Tests for the colors `class_style` emits under the NO_COLOR theme.
#[cfg(test)]
mod class_style_no_color_tests {
    use super::*;

    const ALL: [MessageClass; 11] = [
        MessageClass::SessionRequest,
        MessageClass::TeardownRequest,
        MessageClass::AckRequest,
        MessageClass::RegisterRequest,
        MessageClass::OtherRequest,
        MessageClass::Provisional,
        MessageClass::Success,
        MessageClass::Redirect,
        MessageClass::ClientError,
        MessageClass::ServerError,
        MessageClass::Other,
    ];

    /// Failure: under NO_COLOR no message class may emit a color. Six of
    /// them carried a fixed RGB value that ignored the theme.
    #[test]
    fn no_class_emits_a_color_under_no_color() {
        let theme = Theme::monochrome();
        for class in ALL {
            let style = class_style(class, &theme);
            assert!(
                matches!(style.fg, None | Some(Color::Reset)),
                "{class:?} emits {:?}",
                style.fg
            );
            assert_eq!(style.bg, None, "{class:?}");
        }
    }

    /// Failure: under NO_COLOR the Call-ID and CSeq color modes emit no
    /// color for any rotation position.
    #[test]
    fn no_rotation_color_is_emitted_under_no_color() {
        let theme = Theme::monochrome();
        for idx in 0..CID_COLORS.len() {
            let style = cid_style(idx, &theme);
            assert_eq!(style.fg, None, "position {idx}: {style:?}");
            assert_eq!(style.bg, None, "position {idx}: {style:?}");
        }
    }

    /// Success: with a color theme each position takes its rotation color.
    #[test]
    fn each_rotation_position_takes_its_color_with_the_default_theme() {
        let theme = Theme::default();
        for (idx, color) in CID_COLORS.iter().enumerate() {
            assert_eq!(cid_style(idx, &theme).fg, Some(*color), "position {idx}");
        }
    }

    /// Edge: a position past the end of the rotation wraps around.
    #[test]
    fn a_rotation_position_past_the_end_wraps() {
        let theme = Theme::default();
        assert_eq!(
            cid_style(CID_COLORS.len() + 1, &theme).fg,
            Some(CID_COLORS[1]),
            "position 7 is position 1"
        );
        assert_eq!(
            cid_style(usize::MAX, &theme).fg,
            Some(CID_COLORS[usize::MAX % CID_COLORS.len()]),
            "the largest position does not overflow"
        );
    }

    /// Edge: a server error is still bold under NO_COLOR, so it is told
    /// apart from other rows without color.
    #[test]
    fn a_server_error_stays_bold_under_no_color() {
        let style = class_style(MessageClass::ServerError, &Theme::monochrome());
        assert!(
            style.add_modifier.contains(Modifier::BOLD),
            "a server error is bold: {style:?}"
        );
    }

    /// Success: the default theme keeps the fixed session-request color.
    #[test]
    fn the_default_theme_keeps_the_session_request_color() {
        let style = class_style(MessageClass::SessionRequest, &Theme::default());
        assert_eq!(
            style.fg,
            Some(Color::Rgb(95, 175, 175)),
            "the session-request teal"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use chrono::{DateTime, TimeDelta, Utc};

    use crate::capture::parse::TransportProto;
    use crate::sip::SipMessage;
    use crate::sip::parser::parse_sip;
    use crate::tui::{ColorMode, SdpDisplayMode, Theme, TimestampMode};

    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    // ── Construction helpers ─────────────────────────────────────────

    /// Fixture endpoint A (10.0.0.1), the request originator.
    fn addr_a() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }
    /// Fixture endpoint B (10.0.0.2), the request target.
    fn addr_b() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    }
    /// Fixed base timestamp all fixture dialogs are built from.
    fn t0() -> DateTime<Utc> {
        chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_718_452_800) // 2024-06-15T12:00:00Z
    }

    /// Assemble raw SIP bytes from `first_line`, `headers` and `body`
    /// (CRLF line endings, blank line before the body).
    fn build_raw(first_line: &str, headers: &[&str], body: &str) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(first_line.as_bytes());
        m.extend_from_slice(b"\r\n");
        for h in headers {
            m.extend_from_slice(h.as_bytes());
            m.extend_from_slice(b"\r\n");
        }
        m.extend_from_slice(b"\r\n");
        m.extend_from_slice(body.as_bytes());
        m
    }

    /// Parse `raw` as an A→B request captured at `ts`.
    fn parse_req(raw: &[u8], ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        Ok(
            parse_sip(raw, ts, addr_a(), addr_b(), 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("parse req: {e:?}"))?,
        )
    }

    /// Parse `raw` as a B→A response captured at `ts`.
    fn parse_resp(raw: &[u8], ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        Ok(
            parse_sip(raw, ts, addr_b(), addr_a(), 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("parse resp: {e:?}"))?,
        )
    }

    /// A→B INVITE with Call-ID `cid` and CSeq `cseq`, no body.
    fn invite(cid: &str, cseq: u32, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        parse_req(
            &build_raw(
                "INVITE sip:bob@10.0.0.2 SIP/2.0",
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:bob@10.0.0.2>",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} INVITE"),
                    "Content-Length: 0",
                ],
                "",
            ),
            ts,
        )
    }

    /// A→B INVITE carrying an SDP offer built from `codecs_line` (the `m=`
    /// line) and `rtpmaps` (`a=rtpmap` attribute lines).
    fn invite_with_sdp(
        cid: &str,
        cseq: u32,
        codecs_line: &str,
        rtpmaps: &[&str],
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let mut sdp = String::from(
            "v=0\r\n\
             o=- 1 1 IN IP4 10.0.0.1\r\n\
             s=-\r\n\
             c=IN IP4 10.0.0.1\r\n\
             t=0 0\r\n",
        );
        sdp.push_str(codecs_line);
        sdp.push_str("\r\n");
        for rm in rtpmaps {
            sdp.push_str(rm);
            sdp.push_str("\r\n");
        }
        parse_req(
            &build_raw(
                "INVITE sip:bob@10.0.0.2 SIP/2.0",
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:bob@10.0.0.2>",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} INVITE"),
                    "Content-Type: application/sdp",
                    &format!("Content-Length: {}", sdp.len()),
                ],
                &sdp,
            ),
            ts,
        )
    }

    /// A→B REGISTER; `auth` adds an `Authorization` header (the retry leg of
    /// an auth sequence).
    fn register(
        cid: &str,
        cseq: u32,
        auth: Option<&str>,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let mut headers = vec![
            "From: <sip:alice@10.0.0.1>;tag=t1".to_string(),
            "To: <sip:alice@10.0.0.1>".to_string(),
            format!("Call-ID: {cid}"),
            format!("CSeq: {cseq} REGISTER"),
            "Content-Length: 0".to_string(),
        ];
        if let Some(a) = auth {
            headers.push(format!("Authorization: {a}"));
        }
        let hdr_refs: Vec<&str> = headers.iter().map(|s| s.as_str()).collect();
        parse_req(
            &build_raw("REGISTER sip:10.0.0.2 SIP/2.0", &hdr_refs, ""),
            ts,
        )
    }

    /// A→B ACK completing an INVITE transaction.
    fn ack(cid: &str, cseq: u32, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        parse_req(
            &build_raw(
                "ACK sip:bob@10.0.0.2 SIP/2.0",
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:bob@10.0.0.2>;tag=t2",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} ACK"),
                    "Content-Length: 0",
                ],
                "",
            ),
            ts,
        )
    }

    /// A→B ACK aimed at the registrar (the ACK leg of a REGISTER auth
    /// sequence).
    fn ack_register(cid: &str, cseq: u32, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        parse_req(
            &build_raw(
                "ACK sip:10.0.0.2 SIP/2.0",
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:alice@10.0.0.1>;tag=t2",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} ACK"),
                    "Content-Length: 0",
                ],
                "",
            ),
            ts,
        )
    }

    /// B→A response with the given status/reason for CSeq `cseq method`.
    fn response(
        cid: &str,
        status: u16,
        reason: &str,
        cseq: u32,
        method: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        parse_resp(
            &build_raw(
                &format!("SIP/2.0 {status} {reason}"),
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:bob@10.0.0.2>;tag=t2",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} {method}"),
                    "Content-Length: 0",
                ],
                "",
            ),
            ts,
        )
    }

    /// A response's status line and the request it answers, for
    /// `response_with_sdp`.
    #[derive(Clone, Copy)]
    struct StatusLine<'a> {
        /// Call-ID.
        cid: &'a str,
        /// Status code.
        status: u16,
        /// Reason phrase.
        reason: &'a str,
        /// CSeq number.
        cseq: u32,
        /// CSeq method.
        method: &'a str,
    }

    /// The media lines of an SDP body, for `response_with_sdp`.
    #[derive(Clone, Copy)]
    struct SdpLines<'a> {
        /// The `m=` line.
        codecs_line: &'a str,
        /// The `a=rtpmap` attribute lines.
        rtpmaps: &'a [&'a str],
    }

    /// A response carrying an SDP answer (e.g. a 183 Session Progress that
    /// signals early media).
    fn response_with_sdp(
        line: &StatusLine<'_>,
        body: &SdpLines<'_>,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let StatusLine {
            cid,
            status,
            reason,
            cseq,
            method,
        } = *line;
        let SdpLines {
            codecs_line,
            rtpmaps,
        } = *body;
        let mut sdp = String::from(
            "v=0\r\n\
             o=- 1 1 IN IP4 10.0.0.2\r\n\
             s=-\r\n\
             c=IN IP4 10.0.0.2\r\n\
             t=0 0\r\n",
        );
        sdp.push_str(codecs_line);
        sdp.push_str("\r\n");
        for rm in rtpmaps {
            sdp.push_str(rm);
            sdp.push_str("\r\n");
        }
        parse_resp(
            &build_raw(
                &format!("SIP/2.0 {status} {reason}"),
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:bob@10.0.0.2>;tag=t2",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} {method}"),
                    "Content-Type: application/sdp",
                    &format!("Content-Length: {}", sdp.len()),
                ],
                &sdp,
            ),
            ts,
        )
    }

    /// A→B BYE ending the dialog.
    fn bye(cid: &str, cseq: u32, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        parse_req(
            &build_raw(
                "BYE sip:bob@10.0.0.2 SIP/2.0",
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:bob@10.0.0.2>;tag=t2",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} BYE"),
                    "Content-Length: 0",
                ],
                "",
            ),
            ts,
        )
    }

    /// Baseline `FlowDisplayOptions`: SDP off, absolute timestamps, method
    /// coloring, no RTP, no selection — tests override individual fields.
    fn opts<'a>(theme: &'a Theme) -> FlowDisplayOptions<'a> {
        // Leak a default resolver so it satisfies the borrow without threading
        // a separate owner through every test caller (test-only).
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

    // ── delta_style ──────────────────────────────────────────────────

    /// Delta magnitudes map to good/warning/bad/bold-bad at the documented
    /// 100ms/1s/5s boundaries; negative deltas count as good.
    #[test]
    fn delta_style_buckets() -> Result<(), TestError> {
        let theme = Theme::default();
        assert_eq!(delta_style(0, &theme).fg, Some(theme.good));
        assert_eq!(delta_style(99, &theme).fg, Some(theme.good));
        assert_eq!(delta_style(100, &theme).fg, Some(theme.warning));
        assert_eq!(delta_style(999, &theme).fg, Some(theme.warning));
        assert_eq!(delta_style(1000, &theme).fg, Some(theme.bad));
        assert_eq!(delta_style(4999, &theme).fg, Some(theme.bad));
        // > 5s → bold red
        let slow = delta_style(5000, &theme);
        assert_eq!(slow.fg, Some(theme.bad));
        assert!(slow.add_modifier.contains(Modifier::BOLD));
        // negative deltas count as fast/good
        assert_eq!(delta_style(-10, &theme).fg, Some(theme.good));
        Ok(())
    }

    // ── Columns ──────────────────────────────────────────────────────

    /// An IPv6 response is drawn from the endpoint that sent it to the one
    /// that receives it, exactly as an IPv4 one is: the arrow's columns are
    /// the participants' columns, whatever the address family.
    #[test]
    fn ipv6_messages_are_drawn_between_their_own_columns() -> Result<(), TestError> {
        let a: IpAddr = "2001:db8::1".parse().map_err(|e| format!("v6: {e:?}"))?;
        let b: IpAddr = "2001:db8::2".parse().map_err(|e| format!("v6: {e:?}"))?;
        let raw = |first: &str, cseq: &str| {
            build_raw(
                first,
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    "Call-ID: v6-columns",
                    cseq,
                    "Content-Length: 0",
                ],
                "",
            )
        };
        let invite = parse_sip(
            &raw("INVITE sip:bob@example.com SIP/2.0", "CSeq: 1 INVITE"),
            t0(),
            a,
            b,
            5060,
            5062,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse invite: {e:?}"))?;
        let ok = parse_sip(
            &raw("SIP/2.0 200 OK", "CSeq: 1 INVITE"),
            t0() + TimeDelta::milliseconds(20),
            b,
            a,
            5062,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse 200: {e:?}"))?;
        let theme = Theme::default();
        let o = opts(&theme);
        let lopts = LayoutOptions::from(&o);
        let (participants, rows) = layout(&[invite, ok], t0(), None, &lopts, &HashSet::new());
        assert_eq!(
            participants
                .iter()
                .map(|p| p.addr.as_str())
                .collect::<Vec<_>>(),
            vec!["[2001:db8::1]:5060", "[2001:db8::2]:5062"]
        );
        assert_eq!((rows[0].src_col, rows[0].dst_col), (0, 1), "INVITE A -> B");
        assert_eq!(
            (rows[1].src_col, rows[1].dst_col),
            (1, 0),
            "the 200 OK goes B -> A, so it must be drawn from column 1 to column 0"
        );
        Ok(())
    }

    /// Two endpoints on one address are two participants: messages between
    /// ports of the same host are drawn between their own columns.
    #[test]
    fn endpoints_sharing_an_address_are_told_apart_by_port() -> Result<(), TestError> {
        let host = addr_a();
        let raw = |first: &str| {
            build_raw(
                first,
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    "Call-ID: same-host",
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                "",
            )
        };
        let invite = parse_sip(
            &raw("INVITE sip:bob@example.com SIP/2.0"),
            t0(),
            host,
            host,
            5060,
            5080,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse invite: {e:?}"))?;
        let ok = parse_sip(
            &raw("SIP/2.0 200 OK"),
            t0() + TimeDelta::milliseconds(20),
            host,
            host,
            5080,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse 200: {e:?}"))?;
        let theme = Theme::default();
        let o = opts(&theme);
        let lopts = LayoutOptions::from(&o);
        let (participants, rows) = layout(&[invite, ok], t0(), None, &lopts, &HashSet::new());
        assert_eq!(participants.len(), 2);
        assert_eq!((rows[0].src_col, rows[0].dst_col), (0, 1));
        assert_eq!((rows[1].src_col, rows[1].dst_col), (1, 0));
        Ok(())
    }

    /// The post-dial delay is annotated on the first 180 and on no later one.
    #[test]
    fn the_pdd_note_rides_on_the_first_180_only() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let lopts = LayoutOptions::from(&o);
        let msgs = vec![
            invite("pdd", 1, t0())?,
            response(
                "pdd",
                180,
                "Ringing",
                1,
                "INVITE",
                t0() + TimeDelta::milliseconds(50),
            )?,
            response(
                "pdd",
                180,
                "Ringing",
                2,
                "INVITE",
                t0() + TimeDelta::milliseconds(90),
            )?,
        ];
        let (_p, rows) = layout(&msgs, t0(), Some(50), &lopts, &HashSet::new());
        let notes: Vec<Option<&str>> = rows.iter().map(|r| r.pdd_note.as_deref()).collect();
        assert_eq!(notes, vec![None, Some("  PDD: 50ms"), None]);
        Ok(())
    }

    /// An ACK takes the codec of the 200 OK it acknowledges and no later
    /// one: once an ACK has used the pending answer codec it is spent, so the
    /// ACK of a re-INVITE that was refused draws no second media bar.
    #[test]
    fn an_ack_does_not_reuse_an_earlier_answers_codec() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.show_rtp = true;
        let msgs = vec![
            invite("spent", 1, t0())?,
            response_with_sdp(
                &StatusLine {
                    cid: "spent",
                    status: 200,
                    reason: "OK",
                    cseq: 1,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: "m=audio 20002 RTP/AVP 0",
                    rtpmaps: &["a=rtpmap:0 PCMU/8000"],
                },
                t0() + TimeDelta::seconds(1),
            )?,
            ack("spent", 1, t0() + TimeDelta::seconds(1))?,
            invite("spent", 2, t0() + TimeDelta::seconds(5))?,
            response(
                "spent",
                491,
                "Request Pending",
                2,
                "INVITE",
                t0() + TimeDelta::seconds(6),
            )?,
            ack("spent", 2, t0() + TimeDelta::seconds(6))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let bars = prepared.iter().filter(|m| m.is_rtp_bar).count();
        assert_eq!(bars, 1, "only the answered INVITE opens media");
        Ok(())
    }

    /// A diagnosis tag joins the tags already on a row, once.
    #[test]
    fn a_diagnosis_tag_is_joined_once() -> Result<(), TestError> {
        let mut note = None;
        add_diagnosis_tag(&mut note, "FAILURE");
        add_diagnosis_tag(&mut note, "NO-RSP");
        add_diagnosis_tag(&mut note, "FAILURE");
        assert_eq!(note.as_deref(), Some("FAILURE NO-RSP"));
        Ok(())
    }

    // ── format_message_label ─────────────────────────────────────────

    /// Requests label as their method, responses as "code reason".
    #[test]
    fn label_request_and_response() -> Result<(), TestError> {
        assert_eq!(format_message_label(&invite("c1", 1, t0())?), "INVITE");
        let r = response("c1", 200, "OK", 1, "INVITE", t0())?;
        assert_eq!(format_message_label(&r), "200 OK");
        let r180 = response("c1", 180, "Ringing", 1, "INVITE", t0())?;
        assert_eq!(format_message_label(&r180), "180 Ringing");
        Ok(())
    }

    /// A message carrying an SDP body gets the " (SDP)" label suffix.
    #[test]
    fn label_appends_sdp_suffix() -> Result<(), TestError> {
        let m = invite_with_sdp(
            "csdp",
            1,
            "m=audio 20000 RTP/AVP 0 8",
            &["a=rtpmap:0 PCMU/8000", "a=rtpmap:8 PCMA/8000"],
            t0(),
        )?;
        assert_eq!(format_message_label(&m), "INVITE (SDP)");
        Ok(())
    }

    // ── prepare_messages: empty ──────────────────────────────────────

    /// An empty message slice yields empty participants and rows.
    #[test]
    fn prepare_empty_returns_empty() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let (parts, msgs) = prepare_messages(&[], t0(), None, &o, &HashSet::new());
        assert!(parts.is_empty());
        assert!(msgs.is_empty());
        Ok(())
    }

    // ── prepare_messages: basic dialog + participants + PDD ───────────

    /// A basic dialog discovers both endpoints and attaches exactly one PDD
    /// note, on the 180 Ringing row.
    #[test]
    fn prepare_basic_dialog_with_pdd() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let msgs = vec![
            invite("c1", 1, t0())?,
            response(
                "c1",
                180,
                "Ringing",
                1,
                "INVITE",
                t0() + TimeDelta::milliseconds(500),
            )?,
            response("c1", 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(1))?,
            ack("c1", 1, t0() + TimeDelta::seconds(1))?,
            bye("c1", 2, t0() + TimeDelta::seconds(30))?,
        ];
        let (parts, prepared) = prepare_messages(&msgs, t0(), Some(500), &o, &HashSet::new());
        // Two endpoints discovered (A↔B).
        assert_eq!(parts.len(), 2);
        assert_eq!(prepared.len(), 5);
        // PDD note attached to the 180 Ringing row.
        let pdd_row = prepared
            .iter()
            .find(|m| m.label == "180 Ringing")
            .ok_or("prepared.iter().find(|m| m.label == \"180 Ringing\") is None")?;
        assert_eq!(pdd_row.pdd_note.as_deref(), Some("  PDD: 500ms"));
        // Only one PDD note total.
        assert_eq!(prepared.iter().filter(|m| m.pdd_note.is_some()).count(), 1);
        Ok(())
    }

    /// A call crossing seven distinct endpoints keeps every message on its
    /// true participant columns. The old 6-endpoint cap silently remapped
    /// messages touching the 7th endpoint onto columns 0/1 — drawn between
    /// the WRONG participants. All endpoints become columns and no row is
    /// dropped; when the geometry cannot fit them the renderer paints its
    /// explicit `TOO_NARROW_NOTICE` instead.
    #[test]
    fn prepare_seven_endpoints_never_misattributes_columns() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        // A proxied chain: hop i goes 10.0.0.i -> 10.0.0.(i+1), i = 1..=6,
        // touching seven distinct endpoints in first-appearance order.
        let msgs: Vec<SipMessage> = (1u8..=6)
            .map(|i| -> Result<_, TestError> {
                let raw = build_raw(
                    "INVITE sip:bob@10.0.0.7 SIP/2.0",
                    &[
                        "From: <sip:alice@10.0.0.1>;tag=t1",
                        "To: <sip:bob@10.0.0.7>",
                        "Call-ID: c7hops",
                        "CSeq: 1 INVITE",
                        "Content-Length: 0",
                    ],
                    "",
                );
                Ok(parse_sip(
                    &raw,
                    t0() + TimeDelta::milliseconds(i64::from(i) * 10),
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)),
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, i + 1)),
                    5060,
                    5060,
                    TransportProto::Udp,
                )
                .map_err(|e| format!("parse hop: {e:?}"))?)
            })
            .collect::<Result<_, _>>()?;
        let (parts, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(parts.len(), 7, "every endpoint gets its own column");
        assert_eq!(prepared.len(), msgs.len(), "no row may be dropped");
        for row in &prepared {
            let ri = row.raw_index.ok_or("no synthetic rows in this fixture")?;
            let m = &msgs[ri];
            assert_eq!(
                parts[row.src_col].addr,
                format!("{}:{}", m.src_addr, m.src_port),
                "row {ri} src column points at the wrong participant"
            );
            assert_eq!(
                parts[row.dst_col].addr,
                format!("{}:{}", m.dst_addr, m.dst_port),
                "row {ri} dst column points at the wrong participant"
            );
        }
        Ok(())
    }

    // ── prepare_messages: SDP summary → extract_codec_list path ───────

    /// Summary SDP mode adds a "Codecs:" extra line naming the offer codecs.
    #[test]
    fn prepare_sdp_summary_lists_codecs() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.sdp_mode = SdpDisplayMode::Summary;
        let msgs = vec![invite_with_sdp(
            "csdp",
            1,
            "m=audio 20000 RTP/AVP 0 8",
            &["a=rtpmap:0 PCMU/8000", "a=rtpmap:8 PCMA/8000"],
            t0(),
        )?];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(prepared.len(), 1);
        let codec_line = prepared[0]
            .extra_lines
            .iter()
            .find(|(s, _)| s.contains("Codecs:"))
            .map(|(s, _)| s.clone())
            .ok_or("codec summary line")?;
        assert!(codec_line.contains("PCMU"), "got: {codec_line}");
        assert!(codec_line.contains("PCMA"), "got: {codec_line}");
        Ok(())
    }

    /// A SIPREC INVITE is annotated in the ladder with who is recorded.
    ///
    /// The ladder is where an operator meets the message, and a
    /// `multipart/mixed` INVITE otherwise looks like any other INVITE with a
    /// body it cannot read. The line names the recording session, the mode, and
    /// each stream's label with the participant that sends it -- the label
    /// because it is the `m=` line the recorded stream was cut from, and the
    /// participant because that is the question being asked of a recording.
    #[test]
    fn prepare_annotates_a_siprec_invite_with_its_recording() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let msgs = vec![siprec_invite("srec-1", 1, t0())?];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(prepared.len(), 1);
        let lines: Vec<String> = prepared[0]
            .extra_lines
            .iter()
            .map(|(s, _)| s.clone())
            .collect();
        let joined = lines.join("\n");
        assert!(
            joined.contains("SIPREC"),
            "the ladder must say the call is being recorded: {joined}"
        );
        assert!(
            joined.contains("4f1c0a2e"),
            "and name the recording session: {joined}"
        );
        assert!(
            joined.contains("complete"),
            "and the mode the SRC declared: {joined}"
        );
        assert!(
            joined.contains("sip:alice@example.invalid"),
            "and who is on it: {joined}"
        );
        assert!(
            joined.contains("label 0"),
            "and which m= line each recorded stream came from: {joined}"
        );
        Ok(())
    }

    /// An ordinary INVITE gets no SIPREC annotation.
    #[test]
    fn prepare_leaves_an_ordinary_invite_unannotated() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let msgs = vec![invite_with_sdp(
            "plain",
            1,
            "m=audio 20000 RTP/AVP 0",
            &[],
            t0(),
        )?];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let joined: String = prepared[0]
            .extra_lines
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !joined.contains("SIPREC"),
            "a call nobody is recording must not be labeled as recorded: {joined}"
        );
        Ok(())
    }

    /// A stream no participant claims says so, rather than rendering blank.
    ///
    /// A blank owner column reads as "not applicable". The honest rendering is
    /// that nobody claimed it, because that is a finding: an SRC that
    /// described a stream and omitted the assoc has told the operator less
    /// than it should have.
    #[test]
    fn a_stream_no_participant_claims_says_so_in_the_ladder() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let meta = "<recording><datamode>complete</datamode>\
<session session_id=\"s\"/>\
<stream stream_id=\"lonely\"><label>7</label></stream></recording>";
        let msgs = vec![siprec_invite_with("nobody", 1, meta, t0())?];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let joined: String = prepared[0]
            .extra_lines
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains("label 7"),
            "the stream is still shown: {joined}"
        );
        assert!(
            joined.contains("no participant claims it"),
            "and its missing owner is stated, not left blank: {joined}"
        );
        Ok(())
    }

    /// A participant the SRC named without an AOR still renders.
    ///
    /// `<participant participant_id="x"/>` with nothing inside is legal and an
    /// SRC that has not yet learned the party's identity sends it. Dropping
    /// the row would under-report how many parties are on the recording.
    #[test]
    fn a_participant_with_no_aor_still_renders() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let meta = "<recording><session session_id=\"s\"/>\
<participant participant_id=\"anon\"></participant></recording>";
        let msgs = vec![siprec_invite_with("anon", 1, meta, t0())?];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let joined: String = prepared[0]
            .extra_lines
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains("aor not stated"),
            "an unnamed party is shown as unnamed, not omitted: {joined}"
        );
        Ok(())
    }

    /// The ladder reads a recording by the dialog store's rule, so a
    /// `Multipart/Mixed` body with an `Application/RS-Metadata+XML` part is
    /// annotated too: media types are case-insensitive
    /// ([RFC 2045 section 5.1](https://www.rfc-editor.org/rfc/rfc2045.html#section-5.1)).
    #[test]
    fn prepare_annotates_a_siprec_invite_whatever_the_case_of_its_types() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let upper = siprec_invite("srec-case", 1, t0())?;
        let raw = String::from_utf8(upper.raw.to_vec())?
            .replace("multipart/mixed", "Multipart/Mixed")
            .replace("application/rs-metadata+xml", "Application/RS-Metadata+XML");
        let msg = parse_req(raw.as_bytes(), t0())?;
        let (_p, prepared) = prepare_messages(&[msg], t0(), None, &o, &HashSet::new());
        let joined: String = prepared[0]
            .extra_lines
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("SIPREC: session 4f1c0a2e"), "{joined}");
        Ok(())
    }

    /// A SIPREC INVITE carrying arbitrary metadata, for the edge cases.
    fn siprec_invite_with(
        cid: &str,
        cseq: u32,
        meta: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let body = format!(
            "--B\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n\r\n\
             --B\r\nContent-Type: application/rs-metadata+xml\r\n\r\n{meta}\r\n--B--\r\n"
        );
        parse_req(
            &build_raw(
                "INVITE sip:srs@10.0.0.9 SIP/2.0",
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:srs@10.0.0.9>",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} INVITE"),
                    "Content-Type: multipart/mixed;boundary=B",
                    &format!("Content-Length: {}", body.len()),
                ],
                &body,
            ),
            ts,
        )
    }

    /// A SIPREC INVITE carrying the multipart body an SRC sends.
    fn siprec_invite(cid: &str, cseq: u32, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let meta = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n",
            "<recording xmlns='urn:ietf:params:xml:ns:recording:1'>\r\n",
            "<datamode>complete</datamode>\r\n",
            "<session session_id=\"4f1c0a2e\"/>\r\n",
            "<participant participant_id=\"9b2d1f00\">\r\n",
            "<nameID aor=\"sip:alice@example.invalid\"><name>Alice</name></nameID>\r\n",
            "</participant>\r\n",
            "<stream stream_id=\"1a2b3c4d\" session_id=\"4f1c0a2e\">\r\n",
            "<label>0</label>\r\n</stream>\r\n",
            "<participantstreamassoc participant_id=\"9b2d1f00\">\r\n",
            "<send>1a2b3c4d</send>\r\n</participantstreamassoc>\r\n",
            "</recording>\r\n",
        );
        let body = format!(
            "--B\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n\r\n\
             --B\r\nContent-Type: application/rs-metadata+xml\r\n\r\n{meta}\r\n--B--\r\n"
        );
        parse_req(
            &build_raw(
                "INVITE sip:srs@10.0.0.9 SIP/2.0",
                &[
                    "From: <sip:alice@10.0.0.1>;tag=t1",
                    "To: <sip:srs@10.0.0.9>",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} INVITE"),
                    "Content-Type: multipart/mixed;boundary=B",
                    &format!("Content-Length: {}", body.len()),
                ],
                &body,
            ),
            ts,
        )
    }

    /// Full SDP mode emits the raw SDP body as indented extra lines.
    #[test]
    fn prepare_sdp_full_emits_body_lines() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.sdp_mode = SdpDisplayMode::Full;
        let msgs = vec![invite_with_sdp(
            "csdp",
            1,
            "m=audio 20000 RTP/AVP 0",
            &["a=rtpmap:0 PCMU/8000"],
            t0(),
        )?];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let joined: String = prepared[0]
            .extra_lines
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("v=0"), "full SDP body missing: {joined}");
        assert!(joined.contains("m=audio"), "media line missing: {joined}");
        Ok(())
    }

    // ── prepare_messages: SDP delta badge (re-INVITE codec change) ────

    /// A re-INVITE that changes codecs gets a badge with +added and -removed
    /// names, independent of the SDP display mode.
    #[test]
    fn prepare_sdp_badge_on_codec_change() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme); // sdp_mode None is fine; badges are independent
        let msgs = vec![
            invite_with_sdp(
                "cbadge",
                1,
                "m=audio 20000 RTP/AVP 0",
                &["a=rtpmap:0 PCMU/8000"],
                t0(),
            )?,
            // re-INVITE adds G722, removes PCMU.
            invite_with_sdp(
                "cbadge",
                2,
                "m=audio 20000 RTP/AVP 9",
                &["a=rtpmap:9 G722/8000"],
                t0() + TimeDelta::seconds(5),
            )?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let badge = prepared[1]
            .sdp_badge
            .as_deref()
            .ok_or("badge on re-INVITE")?;
        assert!(badge.contains("+G722"), "expected codec add: {badge}");
        assert!(badge.contains("PCMU"), "expected codec removal: {badge}");
        Ok(())
    }

    // ── Signaling-diagnosis evidence annotation ──────────────────

    /// The failure response carries the note; the INVITE that provoked it does
    /// not. Only the messages the detection actually cited are marked.
    #[test]
    fn prepare_annotates_the_failure_response_only() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let msgs = vec![
            invite("failnote", 1, t0())?,
            response(
                "failnote",
                503,
                "Service Unavailable",
                1,
                "INVITE",
                t0() + TimeDelta::seconds(1),
            )?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());

        let note_for = |raw: usize| -> Option<String> {
            prepared
                .iter()
                .find(|fm| fm.raw_index == Some(raw))
                .and_then(|fm| fm.diagnosis_note.clone())
        };

        assert_eq!(note_for(1).as_deref(), Some("FAILURE"));
        assert!(
            note_for(0).is_none(),
            "the INVITE was not cited as evidence and must not be marked"
        );
        Ok(())
    }

    /// An auth loop marks each challenge it counted.
    #[test]
    fn prepare_annotates_every_auth_challenge() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let mut msgs = Vec::new();
        for i in 0..3u32 {
            msgs.push(register(
                "authnote",
                i + 1,
                None,
                t0() + TimeDelta::seconds(i as i64 * 2),
            )?);
            msgs.push(response(
                "authnote",
                401,
                "Unauthorized",
                i + 1,
                "REGISTER",
                t0() + TimeDelta::seconds(i as i64 * 2 + 1),
            )?);
        }
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());

        // The three 401s are raw indices 1, 3, 5.
        for raw in [1usize, 3, 5] {
            let note = prepared
                .iter()
                .find(|fm| fm.raw_index == Some(raw))
                .and_then(|fm| fm.diagnosis_note.clone());
            assert_eq!(
                note.as_deref(),
                Some("AUTH"),
                "challenge at raw index {raw} should be marked"
            );
        }
        // The REGISTERs themselves are not the evidence.
        for raw in [0usize, 2, 4] {
            assert!(
                prepared
                    .iter()
                    .find(|fm| fm.raw_index == Some(raw))
                    .and_then(|fm| fm.diagnosis_note.clone())
                    .is_none(),
                "request at raw index {raw} must not be marked"
            );
        }
        Ok(())
    }

    /// A message cited by two detections keeps both tags rather than the last
    /// one written winning.
    #[test]
    fn prepare_joins_notes_when_one_message_is_evidence_twice() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        // Three identical INVITEs (same CSeq and branch) with no response is a
        // no-response storm; a later failure on a different transaction keeps the
        // storm unanswered, and both detections fire on the same dialog.
        //
        // Built here rather than with the `invite` helper because that helper
        // emits no Via header, and retransmission detection needs the top-Via
        // branch to prove two requests are the same transaction — without it the
        // messages are skipped, which is correct and made this test fail first
        // time round.
        let retx = |ts: DateTime<Utc>| -> Result<_, TestError> {
            parse_req(
                &build_raw(
                    "INVITE sip:bob@10.0.0.2 SIP/2.0",
                    &[
                        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKboth",
                        "From: <sip:alice@10.0.0.1>;tag=t1",
                        "To: <sip:bob@10.0.0.2>",
                        "Call-ID: bothnote",
                        "CSeq: 1 INVITE",
                        "Content-Length: 0",
                    ],
                    "",
                ),
                ts,
            )
        };
        let mut msgs = vec![
            retx(t0())?,
            retx(t0() + TimeDelta::seconds(1))?,
            retx(t0() + TimeDelta::seconds(3))?,
        ];
        msgs.push(response(
            "bothnote",
            503,
            "Service Unavailable",
            2,
            "INVITE",
            t0() + TimeDelta::seconds(4),
        )?);
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());

        let notes: Vec<Option<String>> = (0..4)
            .map(|raw| {
                prepared
                    .iter()
                    .find(|fm| fm.raw_index == Some(raw))
                    .and_then(|fm| fm.diagnosis_note.clone())
            })
            .collect();

        // The three INVITEs are the storm evidence.
        for (raw, note) in notes.iter().enumerate().take(3) {
            assert!(
                note.as_deref().is_some_and(|n| n.contains("NO-RSP")),
                "INVITE {raw} should be marked NO-RSP, got {note:?}"
            );
        }
        // The 503 is the failure evidence.
        assert!(
            notes[3].as_deref().is_some_and(|n| n.contains("FAILURE")),
            "the 503 should be marked FAILURE, got {:?}",
            notes[3]
        );
        Ok(())
    }

    /// A clean dialog gets no annotations at all.
    #[test]
    fn prepare_leaves_a_healthy_dialog_unannotated() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let msgs = vec![
            invite("oknote", 1, t0())?,
            response(
                "oknote",
                200,
                "OK",
                1,
                "INVITE",
                t0() + TimeDelta::seconds(1),
            )?,
            ack("oknote", 1, t0() + TimeDelta::seconds(1))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert!(
            prepared.iter().all(|fm| fm.diagnosis_note.is_none()),
            "a successful call must carry no evidence annotations"
        );
        Ok(())
    }

    // ── prepare_messages: RTP bar insertion on ACK ────────────────────

    /// With `show_rtp`, exactly one RTP bar appears, directly after the ACK,
    /// with bare label text (no rail glyphs baked in).
    #[test]
    fn prepare_rtp_bar_inserted_after_ack() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.show_rtp = true;
        let msgs = vec![
            invite("crtp", 1, t0())?,
            response("crtp", 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(1))?,
            ack("crtp", 1, t0() + TimeDelta::seconds(1))?,
            bye("crtp", 2, t0() + TimeDelta::seconds(10))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        // Exactly one RTP bar, and it sits immediately AFTER the ACK row.
        let bar_idxs: Vec<usize> = prepared
            .iter()
            .enumerate()
            .filter(|(_, m)| m.is_rtp_bar)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(bar_idxs.len(), 1, "expected exactly one RTP bar");
        let bar_i = bar_idxs[0];
        assert_eq!(
            prepared[bar_i - 1].label,
            "ACK",
            "RTP bar must directly follow the ACK"
        );
        let bar = &prepared[bar_i];
        assert!(bar.label.contains("RTP"), "RTP label missing");
        // The label is bare text — the renderer owns the channel rails, so no
        // line glyphs are baked into the label.
        assert!(
            !bar.label.contains('\u{2500}') && !bar.label.contains('\u{2550}'),
            "rails must not be baked into the label: {:?}",
            bar.label
        );
        Ok(())
    }

    /// A 183 with SDP (early media) opens the channel at the provisional —
    /// one bar after the 183, none duplicated at the ACK, codec from the 183.
    #[test]
    fn prepare_rtp_bar_early_media_after_provisional() -> Result<(), TestError> {
        // A 183 Session Progress carrying SDP = early media: the channel opens
        // at the 183, BEFORE the 200 OK / ACK, and only one bar is emitted.
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.show_rtp = true;
        let msgs = vec![
            invite("cem", 1, t0())?,
            response_with_sdp(
                &StatusLine {
                    cid: "cem",
                    status: 183,
                    reason: "Session Progress",
                    cseq: 1,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: "m=audio 20000 RTP/AVP 0",
                    rtpmaps: &["a=rtpmap:0 PCMU/8000"],
                },
                t0() + TimeDelta::milliseconds(200),
            )?,
            response("cem", 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(1))?,
            ack("cem", 1, t0() + TimeDelta::seconds(1))?,
            bye("cem", 2, t0() + TimeDelta::seconds(10))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let bar_idxs: Vec<usize> = prepared
            .iter()
            .enumerate()
            .filter(|(_, m)| m.is_rtp_bar)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            bar_idxs.len(),
            1,
            "early media must still emit exactly one bar, not two"
        );
        // The bar follows the 183, not the ACK.
        let prev = &prepared[bar_idxs[0] - 1];
        assert!(
            prev.label.contains("183") || prev.label.contains("Session Progress"),
            "early-media bar should follow the 183, got prev label {:?}",
            prev.label
        );
        // Codec from the 183 SDP is shown.
        assert!(
            prepared[bar_idxs[0]].label.contains("PCMU"),
            "early-media codec missing: {:?}",
            prepared[bar_idxs[0]].label
        );
        Ok(())
    }

    // ── prepare_messages: RTP bar shows the USED codec, not the offer ──

    /// Offer lists three codecs; the answer narrows to one. The RTP-in-flow bar
    /// must show the single negotiated codec (PCMU), not the whole offer list.
    #[test]
    fn prepare_rtp_bar_shows_negotiated_codec_not_offer_list() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.show_rtp = true;
        let msgs = vec![
            invite_with_sdp(
                "cneg",
                1,
                "m=audio 20000 RTP/AVP 0 8 9",
                &[
                    "a=rtpmap:0 PCMU/8000",
                    "a=rtpmap:8 PCMA/8000",
                    "a=rtpmap:9 G722/8000",
                ],
                t0(),
            )?,
            response_with_sdp(
                &StatusLine {
                    cid: "cneg",
                    status: 200,
                    reason: "OK",
                    cseq: 1,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: "m=audio 20002 RTP/AVP 0",
                    rtpmaps: &["a=rtpmap:0 PCMU/8000"],
                },
                t0() + TimeDelta::seconds(1),
            )?,
            ack("cneg", 1, t0() + TimeDelta::seconds(1))?,
            bye("cneg", 2, t0() + TimeDelta::seconds(10))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let bars: Vec<&FormattedMessage> = prepared.iter().filter(|m| m.is_rtp_bar).collect();
        assert_eq!(bars.len(), 1, "expected exactly one media bar");
        let label = &bars[0].label;
        assert!(
            label.contains("PCMU"),
            "should show negotiated PCMU: {label:?}"
        );
        assert!(
            !label.contains("PCMA") && !label.contains("G722"),
            "must not show offered-but-unused codecs: {label:?}"
        );
        Ok(())
    }

    /// A re-INVITE that renegotiates the codec (PCMU → G722) draws a second bar
    /// showing the new codec; subsequent RTP uses it.
    #[test]
    fn prepare_rtp_bar_reinvite_switches_codec() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.show_rtp = true;
        let msgs = vec![
            invite_with_sdp(
                "crei",
                1,
                "m=audio 20000 RTP/AVP 0 8",
                &["a=rtpmap:0 PCMU/8000", "a=rtpmap:8 PCMA/8000"],
                t0(),
            )?,
            response_with_sdp(
                &StatusLine {
                    cid: "crei",
                    status: 200,
                    reason: "OK",
                    cseq: 1,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: "m=audio 20002 RTP/AVP 0",
                    rtpmaps: &["a=rtpmap:0 PCMU/8000"],
                },
                t0() + TimeDelta::seconds(1),
            )?,
            ack("crei", 1, t0() + TimeDelta::seconds(1))?,
            // re-INVITE renegotiates to G722.
            invite_with_sdp(
                "crei",
                2,
                "m=audio 20000 RTP/AVP 9 0",
                &["a=rtpmap:9 G722/8000", "a=rtpmap:0 PCMU/8000"],
                t0() + TimeDelta::seconds(5),
            )?,
            response_with_sdp(
                &StatusLine {
                    cid: "crei",
                    status: 200,
                    reason: "OK",
                    cseq: 2,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: "m=audio 20002 RTP/AVP 9",
                    rtpmaps: &["a=rtpmap:9 G722/8000"],
                },
                t0() + TimeDelta::seconds(6),
            )?,
            ack("crei", 2, t0() + TimeDelta::seconds(6))?,
            bye("crei", 3, t0() + TimeDelta::seconds(20))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let bars: Vec<&FormattedMessage> = prepared.iter().filter(|m| m.is_rtp_bar).collect();
        assert_eq!(bars.len(), 2, "expected a bar per codec segment");
        assert!(
            bars[0].label.contains("PCMU"),
            "first segment is PCMU: {:?}",
            bars[0].label
        );
        assert!(
            bars[1].label.contains("G722"),
            "second segment is G722 after the re-INVITE: {:?}",
            bars[1].label
        );
        Ok(())
    }

    /// A re-INVITE that keeps the same codec (a session refresh — the homepage
    /// hero flow) still re-establishes media, so RTP is shown flowing in BOTH
    /// segments: one bar after the initial ACK, one after the re-INVITE's ACK.
    /// And the label carries no redundant "active".
    #[test]
    fn prepare_rtp_bar_reinvite_same_codec_shows_both_segments() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.show_rtp = true;
        let sdp = ("m=audio 20000 RTP/AVP 8", ["a=rtpmap:8 PCMA/8000"]);
        let msgs = vec![
            invite_with_sdp("crf", 1, sdp.0, &sdp.1, t0())?,
            response_with_sdp(
                &StatusLine {
                    cid: "crf",
                    status: 200,
                    reason: "OK",
                    cseq: 1,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: sdp.0,
                    rtpmaps: &sdp.1,
                },
                t0() + TimeDelta::seconds(1),
            )?,
            ack("crf", 1, t0() + TimeDelta::seconds(1))?,
            invite_with_sdp("crf", 2, sdp.0, &sdp.1, t0() + TimeDelta::seconds(5))?,
            response_with_sdp(
                &StatusLine {
                    cid: "crf",
                    status: 200,
                    reason: "OK",
                    cseq: 2,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: sdp.0,
                    rtpmaps: &sdp.1,
                },
                t0() + TimeDelta::seconds(6),
            )?,
            ack("crf", 2, t0() + TimeDelta::seconds(6))?,
            bye("crf", 3, t0() + TimeDelta::seconds(20))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let bars: Vec<&FormattedMessage> = prepared.iter().filter(|m| m.is_rtp_bar).collect();
        assert_eq!(
            bars.len(),
            2,
            "media must be shown in both segments, not suppressed"
        );
        assert!(
            bars[0].label.contains("PCMA") && bars[1].label.contains("PCMA"),
            "both bars PCMA: {:?} / {:?}",
            bars[0].label,
            bars[1].label
        );
        assert!(
            !bars[0].label.contains("active"),
            "label should drop the redundant 'active': {:?}",
            bars[0].label
        );
        Ok(())
    }

    /// When the answer non-conformantly lists several codecs but RTP actually
    /// carries one, the captured stream's codec is what the ladder shows: the
    /// stream's own row says PCMU, and no SDP-derived bar says PCMA (#495
    /// replaced the single bar, whose codec this test used to pin, with one
    /// row per captured stream).
    #[test]
    fn prepare_captured_stream_codec_wins_over_sdp() -> Result<(), TestError> {
        let theme = Theme::default();
        // Observed RTP is PCMU, from B to A.
        let streams = vec![flow_stream(
            (addr_b(), 20002),
            (addr_a(), 20000),
            Some("PCMU"),
            t0() + TimeDelta::seconds(1),
            400,
        )];
        let mut o = opts(&theme);
        o.show_rtp = true;
        o.rtp_streams = &streams;
        let msgs = vec![
            invite_with_sdp(
                "crtpwin",
                1,
                "m=audio 20000 RTP/AVP 8 0",
                &["a=rtpmap:8 PCMA/8000", "a=rtpmap:0 PCMU/8000"],
                t0(),
            )?,
            // Answer lists PCMA first (would be the SDP-derived pick) then PCMU.
            response_with_sdp(
                &StatusLine {
                    cid: "crtpwin",
                    status: 200,
                    reason: "OK",
                    cseq: 1,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: "m=audio 20002 RTP/AVP 8 0",
                    rtpmaps: &["a=rtpmap:8 PCMA/8000", "a=rtpmap:0 PCMU/8000"],
                },
                t0() + TimeDelta::seconds(1),
            )?,
            ack("crtpwin", 1, t0() + TimeDelta::seconds(1))?,
            bye("crtpwin", 2, t0() + TimeDelta::seconds(10))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let rtp: Vec<&FormattedMessage> = prepared.iter().filter(|m| m.is_rtp_bar).collect();
        assert_eq!(rtp.len(), 1, "one row for the one stream: {rtp:?}");
        assert!(rtp[0].is_rtp_stream, "a stream row, not the SDP bar");
        assert!(
            rtp[0].label.contains("PCMU"),
            "observed RTP PCMU should win over SDP-first PCMA: {:?}",
            rtp[0].label
        );
        assert!(
            !rtp[0].label.contains("PCMA"),
            "must not show SDP-first PCMA when RTP is PCMU: {:?}",
            rtp[0].label
        );
        Ok(())
    }

    // ── RTP stream rows (#495) ────────────────────────────────────────

    /// A captured stream for `rtp_streams`.
    fn flow_stream(
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
        codec: Option<&str>,
        first_seen: DateTime<Utc>,
        packet_count: u64,
    ) -> RtpFlowStream {
        RtpFlowStream {
            key: crate::rtp::stream::StreamKey::new(
                0,
                std::net::SocketAddr::new(src.0, src.1),
                std::net::SocketAddr::new(dst.0, dst.1),
            ),
            codec: codec.map(str::to_string),
            payload_type: 0,
            first_seen,
            packet_count,
            health: StreamHealth::Good,
        }
    }

    /// INVITE, 200 OK and ACK at t0 / t0+1s, BYE at t0+10s, all between A
    /// (column 0) and B (column 1).
    fn answered_call(cid: &str) -> Result<Vec<SipMessage>, TestError> {
        Ok(vec![
            invite(cid, 1, t0())?,
            response(cid, 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(1))?,
            ack(cid, 1, t0() + TimeDelta::seconds(1))?,
            bye(cid, 2, t0() + TimeDelta::seconds(10))?,
        ])
    }

    /// The (label, src_col, dst_col) of every row, in ladder order.
    fn row_summary(rows: &[FormattedMessage]) -> Vec<(String, usize, usize)> {
        rows.iter()
            .map(|m| (m.label.clone(), m.src_col, m.dst_col))
            .collect()
    }

    /// A stream's arrow has the color its row has in the stream list; sngrep
    /// mode keeps one color for all of them.
    #[test]
    fn a_stream_row_takes_the_color_of_its_health() -> Result<(), TestError> {
        let mut theme = Theme::default();
        let mut stream = flow_stream((addr_a(), 20000), (addr_b(), 30000), None, t0(), 1);
        let msgs = answered_call("color")?;
        let mut color = |theme: &Theme, health| {
            stream.health = health;
            let mut o = opts(theme);
            o.show_rtp = true;
            o.rtp_streams = std::slice::from_ref(&stream);
            let (_, rows) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
            rows.iter().find(|m| m.is_rtp_stream)?.style.fg
        };
        for (health, want) in [
            (StreamHealth::Good, theme.good),
            (StreamHealth::Warning, theme.warning),
            (StreamHealth::Bad, theme.bad),
        ] {
            assert_eq!(color(&theme, health), Some(want), "{health:?}");
        }
        theme.sngrep = true;
        assert_eq!(
            color(&theme, StreamHealth::Bad),
            Some(theme.accent),
            "the sngrep look has one color for every stream"
        );
        Ok(())
    }

    /// sngrep's call flow with RTP shown: each stream is its own row at the
    /// time of its first packet, among the SIP messages, an arrow from the
    /// sender's column to the receiver's, labeled `RTP (codec) count`. The
    /// SDP-derived bar is not drawn when streams were captured.
    #[test]
    fn stream_rows_point_from_sender_to_receiver_in_time_order() -> Result<(), TestError> {
        let theme = Theme::default();
        let streams = vec![
            flow_stream(
                (addr_b(), 30000),
                (addr_a(), 20000),
                Some("PCMU"),
                t0() + TimeDelta::milliseconds(2500),
                245,
            ),
            flow_stream(
                (addr_a(), 20000),
                (addr_b(), 30000),
                Some("PCMU"),
                t0() + TimeDelta::milliseconds(1500),
                250,
            ),
        ];
        let mut o = opts(&theme);
        o.show_rtp = true;
        o.rtp_streams = &streams;
        let (participants, prepared) =
            prepare_messages(&answered_call("rows")?, t0(), None, &o, &HashSet::new());
        assert_eq!(participants.len(), 2, "no column added: {participants:?}");
        assert_eq!(
            row_summary(&prepared),
            vec![
                ("INVITE".to_string(), 0, 1),
                ("200 OK".to_string(), 1, 0),
                ("ACK".to_string(), 0, 1),
                ("RTP (PCMU) 250 20000\u{2192}30000".to_string(), 0, 1),
                ("RTP (PCMU) 245 30000\u{2192}20000".to_string(), 1, 0),
                ("BYE".to_string(), 0, 1),
            ]
        );
        let rtp: Vec<&FormattedMessage> = prepared.iter().filter(|m| m.is_rtp_bar).collect();
        assert!(
            rtp.iter().all(|m| m.is_rtp_stream && m.raw_index.is_none()),
            "stream rows are not messages: {rtp:?}"
        );
        assert_eq!(
            rtp[0].raw_timestamp,
            t0() + TimeDelta::milliseconds(1500),
            "a row sits at its stream's first packet"
        );
        Ok(())
    }

    /// Streams that start before the first message or after the last one
    /// still get rows, first and last respectively.
    #[test]
    fn stream_rows_before_the_first_and_after_the_last_message() -> Result<(), TestError> {
        let theme = Theme::default();
        let streams = vec![
            flow_stream(
                (addr_a(), 1),
                (addr_b(), 2),
                Some("PCMA"),
                t0() - TimeDelta::seconds(1),
                5,
            ),
            flow_stream(
                (addr_b(), 2),
                (addr_a(), 1),
                Some("PCMA"),
                t0() + TimeDelta::seconds(20),
                6,
            ),
        ];
        let mut o = opts(&theme);
        o.show_rtp = true;
        o.rtp_streams = &streams;
        let (_p, prepared) =
            prepare_messages(&answered_call("edges")?, t0(), None, &o, &HashSet::new());
        let labels: Vec<&str> = prepared.iter().map(|m| m.label.as_str()).collect();
        assert_eq!(
            labels.first(),
            Some(&"RTP (PCMA) 5 1\u{2192}2"),
            "{labels:?}"
        );
        assert_eq!(
            labels.last(),
            Some(&"RTP (PCMA) 6 2\u{2192}1"),
            "{labels:?}"
        );
        assert_eq!(labels.len(), 6, "{labels:?}");
        Ok(())
    }

    /// A media address that no SIP message uses (a media relay's address)
    /// gets a column of its own, labeled with the bare IP, as sngrep does.
    /// A media address that shares an IP with a signaling column reuses that
    /// column, whatever the port.
    #[test]
    fn a_media_only_address_gets_its_own_column() -> Result<(), TestError> {
        let theme = Theme::default();
        let relay = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 40));
        let streams = vec![
            flow_stream(
                (addr_a(), 6000),
                (relay, 33912),
                Some("PCMA"),
                t0() + TimeDelta::milliseconds(1100),
                250,
            ),
            flow_stream(
                (relay, 36140),
                (addr_b(), 6000),
                Some("PCMA"),
                t0() + TimeDelta::milliseconds(1200),
                250,
            ),
        ];
        let mut o = opts(&theme);
        o.show_rtp = true;
        o.rtp_streams = &streams;
        let (participants, prepared) =
            prepare_messages(&answered_call("relay")?, t0(), None, &o, &HashSet::new());
        let addrs: Vec<&str> = participants.iter().map(|p| p.addr.as_str()).collect();
        assert_eq!(addrs, vec!["10.0.0.1:5060", "10.0.0.2:5060", "10.0.0.40"]);
        assert_eq!(participants[2].label, "10.0.0.40");
        let rtp: Vec<(usize, usize)> = prepared
            .iter()
            .filter(|m| m.is_rtp_stream)
            .map(|m| (m.src_col, m.dst_col))
            .collect();
        assert_eq!(rtp, vec![(0, 2), (2, 1)]);

        // With the RTP display off there is no media column.
        o.show_rtp = false;
        let (participants, _) =
            prepare_messages(&answered_call("relay")?, t0(), None, &o, &HashSet::new());
        assert_eq!(participants.len(), 2, "{participants:?}");
        Ok(())
    }

    /// A stream with no reverse stream (swapped sockets) is marked one-way,
    /// before its packet count so the mark survives a truncated label. A
    /// pair is not marked.
    #[test]
    fn a_stream_without_its_reverse_is_marked_one_way() -> Result<(), TestError> {
        let theme = Theme::default();
        let a = (addr_a(), 20000);
        let b = (addr_b(), 30000);
        let mut o = opts(&theme);
        o.show_rtp = true;

        let lone = vec![flow_stream(
            b,
            a,
            Some("PCMU"),
            t0() + TimeDelta::seconds(2),
            17,
        )];
        o.rtp_streams = &lone;
        let (_p, prepared) =
            prepare_messages(&answered_call("oneway")?, t0(), None, &o, &HashSet::new());
        let row = prepared
            .iter()
            .find(|m| m.is_rtp_stream)
            .ok_or("stream row")?;
        assert_eq!(row.label, "RTP (PCMU) one-way 17 30000\u{2192}20000");

        // Same addresses, other ports: not the reverse of this stream.
        let crossed = vec![
            flow_stream(b, a, Some("PCMU"), t0() + TimeDelta::seconds(2), 17),
            flow_stream(
                (addr_a(), 20002),
                b,
                Some("PCMU"),
                t0() + TimeDelta::seconds(2),
                9,
            ),
        ];
        o.rtp_streams = &crossed;
        let (_p, prepared) =
            prepare_messages(&answered_call("oneway")?, t0(), None, &o, &HashSet::new());
        let marked = prepared
            .iter()
            .filter(|m| m.is_rtp_stream && m.label.contains("one-way"))
            .count();
        assert_eq!(marked, 2, "neither is the other's reverse");

        let pair = vec![
            flow_stream(b, a, Some("PCMU"), t0() + TimeDelta::seconds(2), 17),
            flow_stream(a, b, Some("PCMU"), t0() + TimeDelta::seconds(2), 18),
        ];
        o.rtp_streams = &pair;
        let (_p, prepared) =
            prepare_messages(&answered_call("oneway")?, t0(), None, &o, &HashSet::new());
        assert!(
            prepared.iter().all(|m| !m.label.contains("one-way")),
            "a paired call shows no mark"
        );
        Ok(())
    }

    /// A stream row's shorter labels drop whole fields: the ports, then the
    /// count, then the codec; `one-way` goes last of all.
    #[test]
    fn stream_label_fallbacks_drop_ports_then_count() -> Result<(), TestError> {
        let theme = Theme::default();
        let streams = vec![flow_stream(
            (addr_b(), 55068),
            (addr_a(), 8014),
            Some("PCMU"),
            t0() + TimeDelta::seconds(2),
            187,
        )];
        let mut o = opts(&theme);
        o.show_rtp = true;
        o.rtp_streams = &streams;
        let (_p, prepared) =
            prepare_messages(&answered_call("fb")?, t0(), None, &o, &HashSet::new());
        let row = prepared
            .iter()
            .find(|m| m.is_rtp_stream)
            .ok_or("stream row")?;
        assert_eq!(row.label, "RTP (PCMU) one-way 187 55068\u{2192}8014");
        assert_eq!(
            row.label_fallbacks,
            vec![
                "RTP (PCMU) one-way 187".to_string(),
                "RTP (PCMU) one-way".to_string(),
                "RTP one-way".to_string(),
                "RTP".to_string(),
            ]
        );
        Ok(())
    }

    /// A stream whose codec is unknown names its RTP payload type instead.
    #[test]
    fn a_stream_without_a_codec_names_its_payload_type() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut s = flow_stream(
            (addr_a(), 4000),
            (addr_b(), 4002),
            None,
            t0() + TimeDelta::seconds(2),
            3,
        );
        s.payload_type = 96;
        let streams = vec![s];
        let mut o = opts(&theme);
        o.show_rtp = true;
        o.rtp_streams = &streams;
        let (_p, prepared) =
            prepare_messages(&answered_call("pt")?, t0(), None, &o, &HashSet::new());
        let row = prepared
            .iter()
            .find(|m| m.is_rtp_stream)
            .ok_or("stream row")?;
        assert!(
            row.label.starts_with("RTP (PT 96) one-way 3"),
            "{}",
            row.label
        );
        Ok(())
    }

    // ── Arrow direction: response reverses the request's swimlanes ────

    /// The direct-buffer (TUI) renderer draws each arrow from src_col→dst_col,
    /// so direction is decided here. A request is A→B; its response is B→A, so
    /// the response's (src_col, dst_col) must be the request's reversed. This
    /// is the end-to-end guard the UI tests previously lacked.
    #[test]
    fn prepare_response_reverses_request_columns() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let msgs = vec![
            invite("cdir", 1, t0())?, // request  A→B
            response("cdir", 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(1))?, // response B→A
        ];
        let (parts, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(parts.len(), 2, "two distinct endpoints expected");
        let reqm = prepared.iter().find(|m| !m.is_response).ok_or("request")?;
        let respm = prepared.iter().find(|m| m.is_response).ok_or("response")?;
        assert_ne!(
            reqm.src_col, reqm.dst_col,
            "request must span the two swimlanes"
        );
        assert_eq!(
            (respm.src_col, respm.dst_col),
            (reqm.dst_col, reqm.src_col),
            "response columns must be the reverse of the request — i.e. the arrow points the other way"
        );
        Ok(())
    }

    // ── prepare_messages: scaled spacer insertion ─────────────────────

    /// Scaled mode inserts spacer rows for large inter-message gaps.
    #[test]
    fn prepare_scaled_inserts_spacers() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut o = opts(&theme);
        o.ts_mode = TimestampMode::Scaled;
        // Large gaps between messages → spacer rows inserted.
        let msgs = vec![
            invite("cscale", 1, t0())?,
            response(
                "cscale",
                200,
                "OK",
                1,
                "INVITE",
                t0() + TimeDelta::seconds(5),
            )?,
            bye("cscale", 2, t0() + TimeDelta::seconds(30))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert!(prepared.iter().any(|m| m.is_spacer), "no spacers inserted");
        // More rows than raw messages because of spacers.
        assert!(
            prepared.len() > 3,
            "expected spacer expansion, got {}",
            prepared.len()
        );
        Ok(())
    }

    // ── fold_messages: retransmit folding ─────────────────────────────

    /// A retransmission folds into the prior original (count + label) when
    /// collapsed, and stays visible when the header is expanded.
    #[test]
    fn prepare_folds_retransmissions() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let mut retx = response(
            "cretx",
            200,
            "OK",
            1,
            "INVITE",
            t0() + TimeDelta::seconds(2),
        )?;
        retx.is_retransmission = true;
        let msgs = vec![
            invite("cretx", 1, t0())?,
            response(
                "cretx",
                200,
                "OK",
                1,
                "INVITE",
                t0() + TimeDelta::seconds(1),
            )?,
            retx,
        ];
        // Not expanded → the retransmission folds into the prior 200 OK.
        let (_p, folded) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(folded.len(), 2, "retx should fold away one row");
        let ok = folded
            .iter()
            .find(|m| m.label == "200 OK")
            .ok_or("folded.iter().find(|m| m.label == \"200 OK\") is None")?;
        assert_eq!(ok.folded_count, 1);
        assert!(
            ok.fold_label
                .as_deref()
                .ok_or("ok.fold_label.as_deref() is None")?
                .contains("retx")
        );

        // Expanded at the fold header (the 200 OK, raw index 1) → no folding.
        let mut expanded = HashSet::new();
        expanded.insert(1usize);
        let (_p2, unfolded) = prepare_messages(&msgs, t0(), None, &o, &expanded);
        assert_eq!(unfolded.len(), 3, "expanded retx should remain visible");
        Ok(())
    }

    /// A dialog whose retransmission sits 30s+ after its original, so Scaled
    /// mode inserts spacer rows around it.
    fn retx_msgs_with_gaps(cid: &str) -> Result<Vec<SipMessage>, TestError> {
        let mut retx = response(cid, 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(60))?;
        retx.is_retransmission = true;
        Ok(vec![
            invite(cid, 1, t0())?,
            response(cid, 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(30))?,
            retx,
        ])
    }

    /// Every timestamp mode, for mode-independence sweeps.
    const ALL_TS_MODES: [TimestampMode; 4] = [
        TimestampMode::Absolute,
        TimestampMode::DeltaPrev,
        TimestampMode::DeltaFirst,
        TimestampMode::Scaled,
    ];

    /// Message visibility must never depend on the time-unit display setting:
    /// the fold result (which rows exist) has to be identical in every
    /// TimestampMode, spacers aside.
    #[test]
    fn folding_is_identical_across_all_timestamp_modes() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = retx_msgs_with_gaps("cmode")?;
        for mode in ALL_TS_MODES {
            let mut o = opts(&theme);
            o.ts_mode = mode;
            let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
            let visible: Vec<_> = prepared.iter().filter(|m| !m.is_spacer).collect();
            assert_eq!(
                visible.len(),
                2,
                "{mode:?}: retx must fold to 2 visible rows"
            );
            let header = visible
                .iter()
                .find(|m| m.folded_count > 0)
                .ok_or_else(|| format!("{mode:?}: fold header missing"))?;
            assert_eq!(header.folded_count, 1, "{mode:?}");
            assert!(
                header.fold_label.as_deref().unwrap_or("").contains("retx"),
                "{mode:?}: fold label missing"
            );
        }
        Ok(())
    }

    /// The auth-retry collapse must also be timestamp-mode independent.
    #[test]
    fn auth_collapse_is_identical_across_all_timestamp_modes() -> Result<(), TestError> {
        let theme = Theme::default();
        let cid = "cauthmode";
        let msgs = vec![
            register(cid, 1, None, t0())?,
            response(
                cid,
                401,
                "Unauthorized",
                1,
                "REGISTER",
                t0() + TimeDelta::seconds(30),
            )?,
            ack_register(cid, 1, t0() + TimeDelta::seconds(60))?,
            register(
                cid,
                2,
                Some("Digest username=\"alice\""),
                t0() + TimeDelta::seconds(90),
            )?,
        ];
        for mode in ALL_TS_MODES {
            let mut o = opts(&theme);
            o.ts_mode = mode;
            let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
            let visible: Vec<_> = prepared.iter().filter(|m| !m.is_spacer).collect();
            assert_eq!(
                visible.len(),
                1,
                "{mode:?}: auth sequence must collapse to one row"
            );
            assert_eq!(visible[0].folded_count, 4, "{mode:?}");
        }
        Ok(())
    }

    /// `selected_msg` addresses VISIBLE rows (what the user navigates), not
    /// raw or pre-fold positions. With a fold present, visible row 1 is the
    /// 200 OK that FOLLOWS the folded retransmission; out-of-range selects
    /// nothing.
    #[test]
    fn selection_indexes_visible_rows_in_every_mode() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut retx = invite("csel", 1, t0() + TimeDelta::seconds(30))?;
        retx.is_retransmission = true;
        let msgs = vec![
            invite("csel", 1, t0())?,
            retx,
            response(
                "csel",
                200,
                "OK",
                1,
                "INVITE",
                t0() + TimeDelta::seconds(60),
            )?,
        ];
        for mode in ALL_TS_MODES {
            let mut o = opts(&theme);
            o.ts_mode = mode;
            o.selected_msg = Some(1);
            let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
            let selected: Vec<_> = prepared.iter().filter(|m| m.selected).collect();
            assert_eq!(selected.len(), 1, "{mode:?}: exactly one selected row");
            assert_eq!(
                selected[0].label, "200 OK",
                "{mode:?}: visible row 1 is the 200 OK (row 0 holds the fold)"
            );
        }
        // Out-of-range selection: no panic, nothing selected.
        let mut o = opts(&theme);
        o.selected_msg = Some(99);
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert!(prepared.iter().all(|m| !m.selected));
        Ok(())
    }

    /// Every non-spacer row must carry the index of the raw message it
    /// renders, so the detail pane / Enter / diff open the message the user
    /// actually selected (RTP bars and spacers carry None).
    #[test]
    fn visible_rows_carry_raw_indices() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = retx_msgs_with_gaps("craw")?;
        for mode in ALL_TS_MODES {
            let mut o = opts(&theme);
            o.ts_mode = mode;
            let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
            let raw: Vec<Option<usize>> = prepared
                .iter()
                .filter(|m| !m.is_spacer)
                .map(|m| m.raw_index)
                .collect();
            assert_eq!(
                raw,
                vec![Some(0), Some(1)],
                "{mode:?}: visible rows map to raw messages 0 and 1"
            );
        }
        Ok(())
    }

    /// Expanding a fold must reveal ALL of its retransmissions: a retx run
    /// folds into the first non-retransmission ancestor, never into an
    /// already-revealed retransmission.
    #[test]
    fn expansion_reveals_every_retransmission_in_a_run() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let mk_retx = |secs: i64| -> Result<_, TestError> {
            let mut m = invite("crun", 1, t0() + TimeDelta::seconds(secs))?;
            m.is_retransmission = true;
            Ok(m)
        };
        let msgs = vec![
            invite("crun", 1, t0())?,
            mk_retx(1)?,
            mk_retx(2)?,
            response("crun", 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(3))?,
        ];
        // Collapsed: header shows both retransmissions folded.
        let (_p, folded) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(folded.len(), 2);
        assert_eq!(folded[0].folded_count, 2);
        // Expanded at the header (raw 0): all four rows visible.
        let mut expanded = HashSet::new();
        expanded.insert(0usize);
        let (_p2, shown) = prepare_messages(&msgs, t0(), None, &o, &expanded);
        assert_eq!(
            shown.len(),
            4,
            "both retransmissions must be revealed, got labels: {:?}",
            shown.iter().map(|m| &m.label).collect::<Vec<_>>()
        );
        Ok(())
    }

    /// Expansion is keyed by the fold HEADER's raw index and works in every
    /// timestamp mode; the expanded header is labeled so it can be
    /// re-collapsed.
    #[test]
    fn expansion_keyed_by_header_raw_index_across_modes() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = retx_msgs_with_gaps("cexp")?;
        let mut expanded = HashSet::new();
        expanded.insert(1usize); // raw index of the 200 OK fold header
        for mode in ALL_TS_MODES {
            let mut o = opts(&theme);
            o.ts_mode = mode;
            let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &expanded);
            let visible: Vec<_> = prepared.iter().filter(|m| !m.is_spacer).collect();
            assert_eq!(visible.len(), 3, "{mode:?}: expanded retx must be visible");
            let header = &visible[1];
            assert!(
                header
                    .fold_label
                    .as_deref()
                    .unwrap_or("")
                    .contains("collapse"),
                "{mode:?}: expanded header must offer re-collapse, got {:?}",
                header.fold_label
            );
        }
        Ok(())
    }

    // ── detect_auth_sequence + fold (auth collapse) ───────────────────

    /// The REGISTER/401/ACK/REGISTER+Auth pattern is detected as a 4-message
    /// sequence; missing Authorization or too few messages is no match.
    #[test]
    fn detect_auth_sequence_register_flow() -> Result<(), TestError> {
        let cid = "cauth";
        let msgs = vec![
            register(cid, 1, None, t0())?,
            response(
                cid,
                401,
                "Unauthorized",
                1,
                "REGISTER",
                t0() + TimeDelta::milliseconds(10),
            )?,
            ack_register(cid, 1, t0() + TimeDelta::milliseconds(20))?,
            register(
                cid,
                2,
                Some("Digest username=\"alice\""),
                t0() + TimeDelta::milliseconds(30),
            )?,
        ];
        assert_eq!(detect_auth_sequence(&msgs, 0), Some(4));

        // Without the Authorization header on the retry, it is not an auth seq.
        let no_auth = vec![
            register(cid, 1, None, t0())?,
            response(
                cid,
                401,
                "Unauthorized",
                1,
                "REGISTER",
                t0() + TimeDelta::milliseconds(10),
            )?,
            ack_register(cid, 1, t0() + TimeDelta::milliseconds(20))?,
            register(cid, 2, None, t0() + TimeDelta::milliseconds(30))?,
        ];
        assert_eq!(detect_auth_sequence(&no_auth, 0), None);

        // Too few messages.
        assert_eq!(detect_auth_sequence(&msgs[..3], 0), None);
        Ok(())
    }

    /// The 4-message auth handshake collapses to one "(+auth)" header row,
    /// and expanding at the header shows all four rows again.
    #[test]
    fn prepare_collapses_auth_sequence() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let cid = "cauth2";
        let msgs = vec![
            register(cid, 1, None, t0())?,
            response(
                cid,
                401,
                "Unauthorized",
                1,
                "REGISTER",
                t0() + TimeDelta::milliseconds(10),
            )?,
            ack_register(cid, 1, t0() + TimeDelta::milliseconds(20))?,
            register(
                cid,
                2,
                Some("Digest username=\"alice\""),
                t0() + TimeDelta::milliseconds(30),
            )?,
        ];
        // Collapsed: the 4-message auth handshake folds into one header row.
        let (_p, folded) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(folded.len(), 1, "auth sequence should collapse to one row");
        assert_eq!(folded[0].folded_count, 4);
        assert!(
            folded[0].label.contains("(+auth)"),
            "got: {}",
            folded[0].label
        );
        assert!(
            folded[0]
                .fold_label
                .as_deref()
                .ok_or("the folded row carries a fold label")?
                .contains("auth retry"),
            "missing auth fold label"
        );

        // Expanded at index 0 → all four rows shown.
        let mut expanded = HashSet::new();
        expanded.insert(0usize);
        let (_p2, shown) = prepare_messages(&msgs, t0(), None, &o, &expanded);
        assert_eq!(
            shown.len(),
            4,
            "expanded auth sequence should show all rows"
        );
        Ok(())
    }

    /// A retransmission folds only into its own message, never into the last
    /// arrow drawn when that arrow is another leg's: leg A's INVITE,
    /// leg B's INVITE, then a retransmission of leg A's INVITE folds under
    /// leg A's arrow and leaves leg B's alone.
    #[test]
    fn retx_folds_into_its_own_leg_not_the_last_arrow() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let mut retx = invite("leg-a", 1, t0() + TimeDelta::milliseconds(500))?;
        retx.is_retransmission = true;
        let msgs = vec![
            invite("leg-a", 1, t0())?,
            invite("leg-b", 1, t0() + TimeDelta::milliseconds(10))?,
            retx,
        ];
        let (_p, folded) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(folded.len(), 2, "the retx folds away one row");
        let a = folded
            .iter()
            .find(|m| m.raw_index == Some(0))
            .ok_or("leg A's INVITE row is missing")?;
        let b = folded
            .iter()
            .find(|m| m.raw_index == Some(1))
            .ok_or("leg B's INVITE row is missing")?;
        assert_eq!(a.folded_count, 1, "the retx folds under leg A's INVITE");
        assert_eq!(b.folded_count, 0, "leg B's INVITE gets nothing of leg A");
        Ok(())
    }

    /// A retransmission of the authenticated request, right after the auth
    /// exchange, belongs to the collapsed auth fold: the fold counts
    /// it and still says "auth retry" (it used to claim all five messages as
    /// retransmissions), and expanding the fold accounts for every message:
    /// the four rows plus the retx folded under its original.
    #[test]
    fn auth_fold_keeps_a_following_retx_of_its_member() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let cid = "cauthretx";
        let mut retx = register(
            cid,
            2,
            Some("Digest username=\"alice\""),
            t0() + TimeDelta::milliseconds(40),
        )?;
        retx.is_retransmission = true;
        let msgs = vec![
            register(cid, 1, None, t0())?,
            response(
                cid,
                401,
                "Unauthorized",
                1,
                "REGISTER",
                t0() + TimeDelta::milliseconds(10),
            )?,
            ack_register(cid, 1, t0() + TimeDelta::milliseconds(20))?,
            register(
                cid,
                2,
                Some("Digest username=\"alice\""),
                t0() + TimeDelta::milliseconds(30),
            )?,
            retx,
        ];
        let (_p, folded) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(folded.len(), 1, "collapsed: one row");
        assert_eq!(
            folded[0].folded_count, 5,
            "the fold holds all five messages"
        );
        let fl = folded[0].fold_label.as_deref().unwrap_or("");
        assert!(fl.contains("auth retry"), "auth fold label lost: {fl:?}");

        let mut expanded = HashSet::new();
        expanded.insert(0usize);
        let (_p2, shown) = prepare_messages(&msgs, t0(), None, &o, &expanded);
        let hidden: usize = shown.iter().map(|m| m.folded_count).sum();
        assert_eq!(
            shown.len() + hidden,
            msgs.len(),
            "expanded: every message is a row or counted in a visible fold"
        );
        assert_eq!(shown.len(), 4, "expanded: four rows");
        assert_eq!(
            shown[3].folded_count, 1,
            "the retx folds under its original"
        );

        // Collapsing again is the first picture.
        let (_p3, again) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(again.len(), 1, "collapsed again: one row");
        assert_eq!(
            again[0].folded_count, 5,
            "collapsed again: all five in the fold"
        );
        Ok(())
    }

    /// One auth exchange of `cid` starting `at` ms after `t0()`: REGISTER,
    /// 401, ACK, credentialed REGISTER. Collapsed, it is one auth fold.
    fn auth_exchange(cid: &str, at: i64) -> Result<Vec<SipMessage>, TestError> {
        let ms = TimeDelta::milliseconds;
        Ok(vec![
            register(cid, 1, None, t0() + ms(at))?,
            response(cid, 401, "Unauthorized", 1, "REGISTER", t0() + ms(at + 1))?,
            ack_register(cid, 1, t0() + ms(at + 2))?,
            register(cid, 2, Some("Digest username=\"alice\""), t0() + ms(at + 3))?,
        ])
    }

    /// The credentialed REGISTER of `auth_exchange(cid, _)` again, as a
    /// retransmission `at` ms after `t0()`.
    fn auth_retx(cid: &str, at: i64) -> Result<SipMessage, TestError> {
        let mut retx = register(
            cid,
            2,
            Some("Digest username=\"alice\""),
            t0() + TimeDelta::milliseconds(at),
        )?;
        retx.is_retransmission = true;
        Ok(retx)
    }

    /// Regression (review of the per-leg fold): a retransmission of a member
    /// of an EARLIER auth fold, after a later fold, still joins that earlier
    /// fold and keeps its "auth retry" label.
    #[test]
    fn retx_of_an_earlier_auth_fold_member_stays_in_that_fold() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let mut msgs = auth_exchange("cfold-a", 0)?;
        msgs.extend(auth_exchange("cfold-b", 100)?);
        msgs.push(auth_retx("cfold-a", 500)?);
        let (_p, folded) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let a = folded
            .iter()
            .find(|m| m.raw_index == Some(0))
            .ok_or("fold A header missing")?;
        let fl = a.fold_label.as_deref().unwrap_or("");
        assert!(fl.contains("auth retry"), "fold A label became: {fl:?}");
        assert_eq!(a.folded_count, 5, "fold A counts its retransmission");
        let b = folded
            .iter()
            .find(|m| m.raw_index == Some(4))
            .ok_or("fold B header missing")?;
        assert_eq!(b.folded_count, 4, "fold B gets nothing of leg A");
        Ok(())
    }

    /// Failure side: a retransmission whose original is not in the list
    /// stays its own row and folds into no other leg's arrow.
    #[test]
    fn retx_without_its_original_is_its_own_row() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let mut msgs = auth_exchange("cfold-b", 0)?;
        msgs.push(auth_retx("cfold-a", 500)?);
        let (_p, folded) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(folded.len(), 2, "the auth fold and the lone retransmission");
        assert_eq!(folded[0].folded_count, 4, "fold B is unchanged");
        assert_eq!(
            folded[1].raw_index,
            Some(4),
            "the retransmission is its own row"
        );
        Ok(())
    }

    /// Edge: two retransmissions after the fold both join it; the count is
    /// six and the label still says "auth retry".
    #[test]
    fn two_retx_after_an_auth_fold_both_join_it() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let mut msgs = auth_exchange("cfold-a", 0)?;
        msgs.push(auth_retx("cfold-a", 500)?);
        msgs.push(auth_retx("cfold-a", 1500)?);
        let (_p, folded) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(folded.len(), 1, "one collapsed row");
        assert_eq!(
            folded[0].folded_count, 6,
            "four members and two retransmissions"
        );
        let fl = folded[0].fold_label.as_deref().unwrap_or("");
        assert!(fl.contains("auth retry"), "auth fold label lost: {fl:?}");
        Ok(())
    }

    /// `[display] fold = false`: no fold at all, every message of an
    /// auth retry with a retransmission is its own row.
    #[test]
    fn fold_off_keeps_every_message_its_own_row() -> Result<(), TestError> {
        let theme = Theme::default();
        let o = opts(&theme);
        let cid = "cfoldoff";
        let mut retx = register(
            cid,
            2,
            Some("Digest username=\"alice\""),
            t0() + TimeDelta::milliseconds(40),
        )?;
        retx.is_retransmission = true;
        let msgs = vec![
            register(cid, 1, None, t0())?,
            response(
                cid,
                401,
                "Unauthorized",
                1,
                "REGISTER",
                t0() + TimeDelta::milliseconds(10),
            )?,
            ack_register(cid, 1, t0() + TimeDelta::milliseconds(20))?,
            register(
                cid,
                2,
                Some("Digest username=\"alice\""),
                t0() + TimeDelta::milliseconds(30),
            )?,
            retx,
        ];
        let on = LayoutOptions::from(&o);
        let off = LayoutOptions {
            fold: false,
            ..LayoutOptions::from(&o)
        };
        let raw_rows = |lo: &LayoutOptions<'_>| {
            layout(&msgs, t0(), None, lo, &HashSet::new())
                .1
                .iter()
                .filter(|r| r.raw_index.is_some())
                .count()
        };
        assert_eq!(raw_rows(&on), 1, "fold on: one auth-fold row");
        assert_eq!(raw_rows(&off), 5, "fold off: every message a row");
        Ok(())
    }

    /// sngrep mode, a message selected with Space: its time turns
    /// cyan and the only delta is above the cursor's message, from the
    /// selected one; with nothing selected each message keeps its delta to
    /// the previous one.
    #[test]
    fn sngrep_selected_message_delta_goes_to_the_cursor() -> Result<(), TestError> {
        let theme = Theme {
            sngrep: true,
            ..Theme::default()
        };
        let o = opts(&theme);
        let cid = "csngdelta";
        let msgs = vec![
            invite(cid, 1, t0())?,
            response(
                cid,
                100,
                "Trying",
                1,
                "INVITE",
                t0() + TimeDelta::milliseconds(10),
            )?,
            response(
                cid,
                200,
                "OK",
                1,
                "INVITE",
                t0() + TimeDelta::milliseconds(1500),
            )?,
        ];
        let (_p, rows) = layout(&msgs, t0(), None, &LayoutOptions::from(&o), &HashSet::new());
        let so = |marked| StyleOptions {
            color_mode: ColorMode::Method,
            selected_msg: Some(2),
            theme: &theme,
            sngrep_marked: marked,
        };
        let plain = style(&rows, &so(None));
        assert!(
            plain[1].sngrep_delta.is_some() && plain[2].sngrep_delta.is_some(),
            "unmarked: each later message has its delta to the previous one"
        );

        let marked = style(&rows, &so(Some(0)));
        assert_eq!(
            marked[0].timestamp_style,
            Style::default().fg(Color::Cyan),
            "the marked message's time is cyan"
        );
        assert_eq!(
            marked[1].sngrep_delta, None,
            "marked: only the cursor's message has a delta"
        );
        let d = marked[2]
            .sngrep_delta
            .as_deref()
            .ok_or("delta above the cursor")?;
        assert_eq!(
            d.trim(),
            "+1.500000",
            "from the marked message to the cursor"
        );
        Ok(())
    }

    // ── extract_codec_list: rtpmap and static-PT fallback ─────────────

    /// Codec names come from `a=rtpmap` when present, else from the static
    /// payload-type number table.
    #[test]
    fn extract_codec_list_uses_rtpmap_then_static_fallback() -> Result<(), TestError> {
        // With rtpmap entries → encoding names taken verbatim.
        let with_map = invite_with_sdp(
            "ccodec",
            1,
            "m=audio 20000 RTP/AVP 0 8",
            &["a=rtpmap:0 PCMU/8000", "a=rtpmap:8 PCMA/8000"],
            t0(),
        )?;
        let session = with_map.sdp().ok_or("sdp")?;
        let codecs = crate::mermaid::codec_list(&session);
        assert_eq!(codecs, vec!["PCMU".to_string(), "PCMA".to_string()]);

        // No rtpmap → static payload-type number mapping.
        let no_map = invite_with_sdp("ccodec2", 1, "m=audio 20000 RTP/AVP 0 9 18 101", &[], t0())?;
        let session2 = no_map.sdp().ok_or("sdp2")?;
        let codecs2 = crate::mermaid::codec_list(&session2);
        assert_eq!(
            codecs2,
            vec![
                "PCMU".to_string(),
                "G722".to_string(),
                "G729".to_string(),
                "telephone-event".to_string()
            ]
        );
        Ok(())
    }

    // ── color modes / selection state ─────────────────────────────────

    /// CallId mode marks the selected row and its same-leg peer Related;
    /// CSeq mode with DeltaPrev timestamps renders without panicking.
    #[test]
    fn prepare_color_modes_and_selection() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = vec![
            invite("csel", 1, t0())?,
            response("csel", 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(1))?,
        ];

        // CallId color mode + a selection on row 0.
        let mut o = opts(&theme);
        o.color_mode = ColorMode::CallId;
        o.selected_msg = Some(0);
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert!(prepared[0].selected);
        assert_eq!(prepared[0].selection_state, SelectionState::Selected);
        // Row 1 shares the same endpoint pair → Related.
        assert_eq!(prepared[1].selection_state, SelectionState::Related);

        // CSeq color mode just needs to run without panicking.
        let mut o2 = opts(&theme);
        o2.color_mode = ColorMode::CSeq;
        o2.ts_mode = TimestampMode::DeltaPrev;
        let (_p2, prepared2) = prepare_messages(&msgs, t0(), None, &o2, &HashSet::new());
        assert_eq!(prepared2.len(), 2);
        // DeltaPrev timestamps are right-aligned "+x.xxxs" strings.
        assert!(prepared2[1].timestamp.contains('+'));
        Ok(())
    }

    // ── Style pinning ────────────────────────────────────────────────
    // Characterization net for the layout/style split (WS5f) and the
    // ladder memoization (WS4.3): pins the STYLE outputs, which the
    // text-only snapshot tests cannot see.

    /// The `cid_colors` rotation used for CallId/CSeq arrow coloring.
    /// Mirrored here so a silent change to the table or its indexing
    /// breaks a test rather than shipping unnoticed.
    const CID_COLORS: [Color; 6] = [
        Color::Green,
        Color::Blue,
        Color::Yellow,
        Color::Magenta,
        Color::Cyan,
        Color::Red,
    ];

    /// Absolute-mode timestamps render muted and Method-mode arrows match
    /// `message_style`.
    #[test]
    fn styles_absolute_timestamps_muted_and_method_arrows() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = vec![
            invite("sty1", 1, t0())?,
            response("sty1", 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(1))?,
        ];
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &opts(&theme), &HashSet::new());
        assert_eq!(prepared.len(), 2);
        for (fm, msg) in prepared.iter().zip(&msgs) {
            assert_eq!(
                fm.timestamp_style.fg,
                Some(theme.muted),
                "absolute timestamps render muted"
            );
            assert_eq!(
                fm.style,
                message_style(msg, &theme),
                "Method color mode arrows use message_style"
            );
        }
        Ok(())
    }

    /// DeltaPrev timestamps carry the color of their delta-magnitude bucket.
    #[test]
    fn styles_delta_prev_timestamps_use_delta_buckets() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = vec![
            invite("sty2", 1, t0())?,
            // +50ms → good bucket; +500ms → warning; +2s → bad.
            response(
                "sty2",
                180,
                "Ringing",
                1,
                "INVITE",
                t0() + TimeDelta::milliseconds(50),
            )?,
            response(
                "sty2",
                200,
                "OK",
                1,
                "INVITE",
                t0() + TimeDelta::milliseconds(550),
            )?,
            ack("sty2", 1, t0() + TimeDelta::milliseconds(2550))?,
        ];
        let mut o = opts(&theme);
        o.ts_mode = TimestampMode::DeltaPrev;
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(prepared[1].timestamp_style, delta_style(50, &theme));
        assert_eq!(prepared[2].timestamp_style, delta_style(500, &theme));
        assert_eq!(prepared[3].timestamp_style, delta_style(2000, &theme));
        Ok(())
    }

    /// CallId mode colors every row of a dialog identically, indexed by the
    /// Call-ID byte sum into the rotation palette.
    #[test]
    fn styles_callid_mode_color_is_callid_byte_sum() -> Result<(), TestError> {
        let theme = Theme::default();
        let cid = "sty3@test";
        let msgs = vec![
            invite(cid, 1, t0())?,
            response(cid, 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(1))?,
        ];
        let mut o = opts(&theme);
        o.color_mode = ColorMode::CallId;
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let i = cid.bytes().fold(0usize, |a, b| a.wrapping_add(b as usize)) % CID_COLORS.len();
        for fm in &prepared {
            assert_eq!(
                fm.style.fg,
                Some(CID_COLORS[i]),
                "CallId mode colors every row of a dialog identically by call-id byte sum"
            );
        }
        Ok(())
    }

    /// CSeq mode indexes the rotation palette by the CSeq number.
    #[test]
    fn styles_cseq_mode_color_indexes_by_cseq_number() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = vec![
            invite("sty4", 1, t0())?,
            invite("sty4", 2, t0() + TimeDelta::seconds(1))?,
        ];
        let mut o = opts(&theme);
        o.color_mode = ColorMode::CSeq;
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        assert_eq!(prepared[0].style.fg, Some(CID_COLORS[1]));
        assert_eq!(prepared[1].style.fg, Some(CID_COLORS[2]));
        Ok(())
    }

    /// SDP extra lines render muted + italic in both Summary and Full modes.
    #[test]
    fn styles_sdp_lines_muted_italic_in_summary_and_full() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = vec![invite_with_sdp(
            "sty5",
            1,
            "m=audio 5004 RTP/AVP 0",
            &["a=rtpmap:0 PCMU/8000"],
            t0(),
        )?];
        for mode in [SdpDisplayMode::Summary, SdpDisplayMode::Full] {
            let mut o = opts(&theme);
            o.sdp_mode = mode;
            let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
            assert!(
                !prepared[0].extra_lines.is_empty(),
                "{mode:?} must add SDP info lines"
            );
            for (text, style) in &prepared[0].extra_lines {
                assert_eq!(style.fg, Some(theme.muted), "SDP line muted: {text:?}");
                assert!(
                    style.add_modifier.contains(Modifier::ITALIC),
                    "SDP line italic: {text:?}"
                );
            }
        }
        Ok(())
    }

    /// Edge (sngrep mode): the delta time of an RTP bar row is sngrep's cyan,
    /// and under NO_COLOR it has no color. A SIP message row's time is reset
    /// by the sngrep layout, so only an RTP row reaches this style.
    #[test]
    fn sngrep_rtp_bar_delta_time_is_cyan_or_plain() -> Result<(), TestError> {
        for no_color in [false, true] {
            let mut theme = if no_color {
                Theme::monochrome()
            } else {
                Theme::default()
            };
            crate::tui::sngrep_mode::apply_theme(&mut theme);
            let msgs = vec![
                invite_with_sdp(
                    "sty7",
                    1,
                    "m=audio 5004 RTP/AVP 0",
                    &["a=rtpmap:0 PCMU/8000"],
                    t0(),
                )?,
                response_with_sdp(
                    &StatusLine {
                        cid: "sty7",
                        status: 200,
                        reason: "OK",
                        cseq: 1,
                        method: "INVITE",
                    },
                    &SdpLines {
                        codecs_line: "m=audio 5006 RTP/AVP 0",
                        rtpmaps: &["a=rtpmap:0 PCMU/8000"],
                    },
                    t0() + TimeDelta::seconds(1),
                )?,
                ack("sty7", 1, t0() + TimeDelta::seconds(2))?,
            ];
            let mut o = opts(&theme);
            o.show_rtp = true;
            o.ts_mode = TimestampMode::DeltaPrev;
            let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
            let bar = prepared
                .iter()
                .find(|fm| fm.is_rtp_bar)
                .ok_or("INVITE/200/ACK with media must draw an RTP bar")?;
            let want = if no_color { None } else { Some(Color::Cyan) };
            assert_eq!(
                bar.timestamp_style.fg, want,
                "no_color={no_color}: the RTP bar's delta time"
            );
        }
        Ok(())
    }

    /// An RTP bar row and its absolute-mode timestamp both use the accent
    /// color.
    #[test]
    fn styles_rtp_bar_row_accent() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = vec![
            invite_with_sdp(
                "sty6",
                1,
                "m=audio 5004 RTP/AVP 0",
                &["a=rtpmap:0 PCMU/8000"],
                t0(),
            )?,
            response_with_sdp(
                &StatusLine {
                    cid: "sty6",
                    status: 200,
                    reason: "OK",
                    cseq: 1,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: "m=audio 5006 RTP/AVP 0",
                    rtpmaps: &["a=rtpmap:0 PCMU/8000"],
                },
                t0() + TimeDelta::seconds(1),
            )?,
            ack("sty6", 1, t0() + TimeDelta::seconds(2))?,
        ];
        let mut o = opts(&theme);
        o.show_rtp = true;
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let bar = prepared
            .iter()
            .find(|fm| fm.is_rtp_bar)
            .ok_or("INVITE/200/ACK with media must draw an RTP bar")?;
        assert_eq!(bar.style.fg, Some(theme.accent));
        assert_eq!(
            bar.timestamp_style.fg,
            Some(theme.accent),
            "absolute-mode RTP bar timestamp uses accent, not muted"
        );
        Ok(())
    }

    /// Scaled-mode spacer rows render muted + dim, timestamp included.
    #[test]
    fn styles_scaled_spacers_muted_dim() -> Result<(), TestError> {
        let theme = Theme::default();
        let msgs = vec![
            invite("sty7", 1, t0())?,
            response("sty7", 200, "OK", 1, "INVITE", t0() + TimeDelta::seconds(2))?,
        ];
        let mut o = opts(&theme);
        o.ts_mode = TimestampMode::Scaled;
        let (_p, prepared) = prepare_messages(&msgs, t0(), None, &o, &HashSet::new());
        let spacers: Vec<_> = prepared.iter().filter(|fm| fm.is_spacer).collect();
        assert!(!spacers.is_empty(), "a 2s gap must insert spacer rows");
        for sp in spacers {
            assert_eq!(sp.style.fg, Some(theme.muted));
            assert!(sp.style.add_modifier.contains(Modifier::DIM));
            assert_eq!(sp.timestamp_style, sp.style);
        }
        Ok(())
    }

    // ── WS5f layout/style split ──────────────────────────────────────

    /// `layout()` is theme-free and `style()` is pure over (layout rows,
    /// style inputs): styling ONE cached layout must reproduce the one-shot
    /// `prepare_messages` output exactly — for every timestamp mode, color
    /// mode, theme and selection. This is the contract the WS4.3c ladder
    /// cache stands on: layout computed once, style re-run per frame.
    #[test]
    fn style_over_one_layout_reproduces_prepare_messages() -> Result<(), TestError> {
        // A scenario touching every styled surface: SDP info lines, an RTP
        // bar (INVITE/200/ACK with media), a PDD note on the 180, delta
        // buckets, and a 3s gap for Scaled-mode spacers.
        let msgs = vec![
            invite_with_sdp(
                "split@t",
                1,
                "m=audio 5004 RTP/AVP 0",
                &["a=rtpmap:0 PCMU/8000"],
                t0(),
            )?,
            response(
                "split@t",
                180,
                "Ringing",
                1,
                "INVITE",
                t0() + TimeDelta::milliseconds(80),
            )?,
            response_with_sdp(
                &StatusLine {
                    cid: "split@t",
                    status: 200,
                    reason: "OK",
                    cseq: 1,
                    method: "INVITE",
                },
                &SdpLines {
                    codecs_line: "m=audio 5006 RTP/AVP 0",
                    rtpmaps: &["a=rtpmap:0 PCMU/8000"],
                },
                t0() + TimeDelta::milliseconds(650),
            )?,
            ack("split@t", 1, t0() + TimeDelta::milliseconds(700))?,
            bye("split@t", 2, t0() + TimeDelta::seconds(3))?,
        ];
        let alt = Theme {
            accent: Color::Rgb(1, 2, 3),
            muted: Color::Rgb(4, 5, 6),
            good: Color::Rgb(7, 8, 9),
            warning: Color::Rgb(10, 11, 12),
            bad: Color::Rgb(13, 14, 15),
            foreground: Color::Rgb(16, 17, 18),
            ..Theme::default()
        };
        let themes = [Theme::default(), alt];

        for ts_mode in [
            TimestampMode::Absolute,
            TimestampMode::DeltaPrev,
            TimestampMode::DeltaFirst,
            TimestampMode::Scaled,
        ] {
            // ONE layout per timestamp mode; nothing varied below may
            // require re-layout.
            let base = {
                let mut o = opts(&themes[0]);
                o.ts_mode = ts_mode;
                o.sdp_mode = SdpDisplayMode::Summary;
                o.show_rtp = true;
                o
            };
            let (lp, rows) = layout(
                &msgs,
                t0(),
                Some(80),
                &LayoutOptions::from(&base),
                &HashSet::new(),
            );
            for theme in &themes {
                for color_mode in [ColorMode::Method, ColorMode::CallId, ColorMode::CSeq] {
                    for selected_msg in [None, Some(2)] {
                        let mut o = opts(theme);
                        o.ts_mode = ts_mode;
                        o.sdp_mode = SdpDisplayMode::Summary;
                        o.show_rtp = true;
                        o.color_mode = color_mode;
                        o.selected_msg = selected_msg;
                        let (pp, full) =
                            prepare_messages(&msgs, t0(), Some(80), &o, &HashSet::new());
                        let styled = style(&rows, &StyleOptions::from(&o));
                        assert_eq!(lp, pp, "participants must match (ts={ts_mode:?})");
                        assert_eq!(
                            styled, full,
                            "style(layout) must equal prepare_messages \
                             (ts={ts_mode:?} color={color_mode:?} sel={selected_msg:?})"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    // ── format_sdp_codecs ────────────────────────────────────────────

    /// With `a=rtpmap` present, encoding names are used verbatim.
    #[test]
    fn format_sdp_codecs_prefers_rtpmap_encodings() -> Result<(), TestError> {
        // When a=rtpmap is present, the encoding names are used verbatim.
        let body = b"v=0\r\n\
            m=audio 5004 RTP/AVP 0 8 96\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=rtpmap:96 opus/48000/2\r\n";
        let session = sdp::parse_sdp(body).map_err(|e| format!("valid sdp: {e:?}"))?;
        assert_eq!(format_sdp_codecs(&session), "PCMU, PCMA, opus");
        Ok(())
    }

    /// Without `a=rtpmap`, static payload types map to names and unknown
    /// dynamic types pass through as numbers.
    #[test]
    fn format_sdp_codecs_maps_bare_payload_types_and_passes_through_unknown()
    -> Result<(), TestError> {
        // No a=rtpmap → fall back to static payload-type numbers. This is the
        // branch covering the numeric→name table and the `o => o` pass-through
        // for an unrecognized dynamic type (99).
        let body = b"v=0\r\n\
            m=audio 5004 RTP/AVP 0 8 9 18 4 3 101 99\r\n";
        let session = sdp::parse_sdp(body).map_err(|e| format!("valid sdp: {e:?}"))?;
        assert_eq!(
            format_sdp_codecs(&session),
            "PCMU, PCMA, G722, G729, G723, GSM, telephone-event, 99"
        );
        Ok(())
    }
}
