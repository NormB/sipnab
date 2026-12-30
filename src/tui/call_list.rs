// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Call list view — sortable, filterable dialog table.
//!
//! Displays all tracked SIP dialogs in a table with columns for index,
//! method, from/to users, source/destination addresses, state, message
//! count, duration, and PDD. Rows are color-coded by dialog state, and the
//! State cell carries a `⚠` marker when the dialog has a signaling
//! diagnosis — a final failure, an authentication loop, or an unanswered
//! retransmission.
//!
//! That last sentence used to read "show diagnosis warning indicators" and
//! nothing in this file implemented one. It is true now.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState};

use super::TimestampMode;
use crate::sip::dialog::DialogState;
use crate::sip::dialog_store::DialogStore;
use crate::sip::dsl::FilterExpr;

// ── Sort column ─────────────────────────────────────────────────────

/// Column identifiers for the call list table.
///
/// Each variant corresponds to a visible column. The ordering matches
/// the default column display order and is used for sort cycling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    /// Sort by dialog index (insertion order).
    Index,
    /// Sort by initial SIP method.
    Method,
    /// Sort by From user.
    From,
    /// Sort by To user.
    To,
    /// Sort by source address.
    Source,
    /// Sort by destination address.
    Destination,
    /// Sort by dialog state.
    State,
    /// Sort by message count.
    Messages,
    /// Sort by creation date.
    Date,
    /// Sort by Post-Dial Delay.
    Pdd,
    /// Sort by dialog duration (first to last message).
    Duration,
    /// Sort by the time of the dialog's last message: the dialog updated
    /// last at the bottom (ascending). Not a column of the table, so `<` and
    /// `>` never land on it; `L` toggles it against the number order.
    LastUpdate,
}

impl SortColumn {
    /// The name the status line gives the sort: the column's header label,
    /// or "Last update" for the order that has no column.
    #[must_use]
    pub fn label(self) -> &'static str {
        match ALL_COLUMNS.iter().position(|c| *c == self) {
            Some(0) => "#",
            Some(i) => COLUMN_LABELS[i],
            None => "Last update",
        }
    }
}

/// All columns in display order, used for cycling with `<` and `>`.
pub const ALL_COLUMNS: [SortColumn; 11] = [
    SortColumn::Index,
    SortColumn::Method,
    SortColumn::From,
    SortColumn::To,
    SortColumn::Source,
    SortColumn::Destination,
    SortColumn::State,
    SortColumn::Messages,
    SortColumn::Date,
    SortColumn::Pdd,
    SortColumn::Duration,
];

/// Column display labels matching `ALL_COLUMNS` order.
pub const COLUMN_LABELS: [&str; 11] = [
    "#",
    "Method",
    "From",
    "To",
    "Source",
    "Destination",
    "State",
    "Msgs",
    "Date",
    "PDD",
    "Duration",
];

// ── Call list state ─────────────────────────────────────────────────

/// Persistent state for the call list view.
pub struct CallListState {
    /// ratatui table widget state (tracks selected row).
    table_state: TableState,
    /// Which column to sort by.
    sort_column: SortColumn,
    /// Sort in ascending order.
    sort_ascending: bool,
    /// Set of selected (multi-select) row indices.
    selected_rows: HashSet<String>,
    /// Per-column visibility (indexed by `ALL_COLUMNS` order).
    pub visible_columns: [bool; 11],
    /// Whether the column selector popup is open.
    pub column_selector_open: bool,
    /// Currently highlighted row in the column selector popup.
    pub column_selector_cursor: usize,
    /// Column draw order (indices into `ALL_COLUMNS`); the column
    /// selector's `-` / `+` (sngrep mode) move a column within it.
    pub column_order: [usize; 11],
    /// Whether autoscroll is enabled (new dialogs scroll to bottom).
    pub autoscroll: bool,
    /// `d`: show only the dialogs not over (a call up, a registration
    /// valid, a transaction not completed: a state that is not final; a
    /// REGISTER is judged by `SipDialog::state_at` the capture's clock).
    pub only_open: bool,
}

impl CallListState {
    /// Create a new call list state with the first row selected.
    pub fn new() -> Self {
        let mut table_state = TableState::default();
        table_state.select(Some(0));
        Self {
            table_state,
            sort_column: SortColumn::Index,
            sort_ascending: true,
            selected_rows: HashSet::new(),
            visible_columns: [true; 11],
            column_selector_open: false,
            column_selector_cursor: 0,
            column_order: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            autoscroll: true,
            only_open: false,
        }
    }

    /// Return the currently selected row index.
    pub fn selected(&self) -> usize {
        self.table_state.selected().unwrap_or(0)
    }

    /// The rows on screen, of `total`, in a table `height` lines high, with
    /// the selected row among them.
    ///
    /// The selection and the saved scroll offset may be stale from a frame
    /// rendered before the displayed list shrank (filter/search narrowed,
    /// dialogs evicted); both are clamped, so the window stays in bounds.
    pub(in crate::tui) fn window(&self, height: u16, total: usize) -> std::ops::Range<usize> {
        let rows = usize::from(height.saturating_sub(1)); // the header
        let last = total.saturating_sub(1);
        let selected = self.selected().min(last);
        let offset = self.table_state.offset();
        let start = if selected < offset {
            selected
        } else if selected >= offset + rows {
            selected.saturating_sub(rows.saturating_sub(1))
        } else {
            offset
        }
        .min(last);
        start..(start + rows).min(total)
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

    /// Clamp the selection and the saved scroll offset onto the displayed
    /// list after it shrank (narrowed filter/search, evicted dialogs), so
    /// navigation and the render window always anchor to a real row.
    pub fn clamp_to(&mut self, item_count: usize) {
        let last = item_count.saturating_sub(1);
        if self.selected() > last {
            self.table_state.select(Some(last));
        }
        if self.table_state.offset() > last {
            *self.table_state.offset_mut() = last;
        }
    }

    /// Move selection to the first row.
    pub fn move_to_top(&mut self) {
        self.table_state.select(Some(0));
    }

    /// Move selection to the last row.
    pub fn move_to_bottom(&mut self, item_count: usize) {
        if item_count > 0 {
            self.table_state.select(Some(item_count - 1));
        }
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
        let new = (current + 20).min(item_count - 1);
        self.table_state.select(Some(new));
    }

    /// Toggle multi-selection for the given dialog. Checkmarks are keyed by
    /// Call-ID so they stay on the same call when the list is re-sorted,
    /// re-filtered, or grows while the user works.
    pub fn toggle_selection(&mut self, call_id: &str) {
        if !self.selected_rows.remove(call_id) {
            self.selected_rows.insert(call_id.to_string());
        }
    }

    /// Return the count of multi-selected rows.
    pub fn selected_rows_count(&self) -> usize {
        self.selected_rows.len()
    }

    /// Return the current sort column.
    pub fn sort_column(&self) -> SortColumn {
        self.sort_column
    }

    /// Return whether sort is ascending.
    pub fn sort_ascending(&self) -> bool {
        self.sort_ascending
    }

    /// Set the sort column; toggles direction if already sorting by this column.
    pub fn set_sort(&mut self, column: SortColumn) {
        if self.sort_column == column {
            self.sort_ascending = !self.sort_ascending;
        } else {
            self.sort_column = column;
            self.sort_ascending = true;
        }
    }

    /// `L`: order by the time of each dialog's last message, the dialog
    /// updated last at the bottom; pressed again, back to the number order
    /// (first seen first).
    pub fn toggle_last_update_order(&mut self) {
        self.sort_column = if self.sort_column == SortColumn::LastUpdate {
            SortColumn::Index
        } else {
            SortColumn::LastUpdate
        };
        self.sort_ascending = true;
    }

    /// Reverse the current sort direction.
    pub fn reverse_sort(&mut self) {
        self.sort_ascending = !self.sort_ascending;
    }

    /// Cycle to the next sort column (wrapping at the end).
    pub fn sort_next_column(&mut self) {
        let current_idx = ALL_COLUMNS
            .iter()
            .position(|c| *c == self.sort_column)
            .unwrap_or(0);
        let next_idx = (current_idx + 1) % ALL_COLUMNS.len();
        self.sort_column = ALL_COLUMNS[next_idx];
        self.sort_ascending = true;
    }

    /// Cycle to the previous sort column (wrapping at the beginning).
    pub fn sort_prev_column(&mut self) {
        let current_idx = ALL_COLUMNS
            .iter()
            .position(|c| *c == self.sort_column)
            .unwrap_or(0);
        let prev_idx = if current_idx == 0 {
            ALL_COLUMNS.len() - 1
        } else {
            current_idx - 1
        };
        self.sort_column = ALL_COLUMNS[prev_idx];
        self.sort_ascending = true;
    }

    /// Return the index of the current sort column in `ALL_COLUMNS`.
    pub fn sort_column_index(&self) -> usize {
        ALL_COLUMNS
            .iter()
            .position(|c| *c == self.sort_column)
            .unwrap_or(0)
    }

    /// Toggle visibility of the column at the column selector cursor.
    pub fn toggle_column_visibility(&mut self) {
        if let Some(&col) = self.column_order.get(self.column_selector_cursor) {
            self.visible_columns[col] = !self.visible_columns[col];
        }
    }

    /// Move the column under the selector cursor one place up (`down` =
    /// false) or down in the draw order, the cursor following it (sngrep
    /// `-` / `+` in the column selector). At either end it stays put.
    pub fn move_column(&mut self, down: bool) {
        let at = self.column_selector_cursor;
        let to = if down { at + 1 } else { at.wrapping_sub(1) };
        if at < self.column_order.len() && to < self.column_order.len() {
            self.column_order.swap(at, to);
            self.column_selector_cursor = to;
        }
    }

    /// Move the column selector cursor up.
    pub fn column_selector_up(&mut self) {
        if self.column_selector_cursor > 0 {
            self.column_selector_cursor -= 1;
        }
    }

    /// Move the column selector cursor down.
    pub fn column_selector_down(&mut self) {
        if self.column_selector_cursor + 1 < ALL_COLUMNS.len() {
            self.column_selector_cursor += 1;
        }
    }

    /// Apply column visibility from a config list of column names.
    ///
    /// When `names` is non-empty, only columns whose label appears in
    /// the list are visible; all others are hidden. Unknown names are
    /// silently ignored. When `names` is empty, visibility is unchanged.
    pub fn apply_visible_columns(&mut self, names: &[String]) {
        if names.is_empty() {
            return;
        }
        for (i, label) in COLUMN_LABELS.iter().enumerate() {
            self.visible_columns[i] = names.iter().any(|n| n.eq_ignore_ascii_case(label));
        }
    }

    /// The labels of the currently-visible columns, in `COLUMN_LABELS` order.
    /// Inverse of `apply_visible_columns`; used to persist the column
    /// layout to `[display] visible_columns`.
    ///
    /// # Returns
    ///
    /// One label per visible column; empty when every column is hidden.
    pub fn visible_column_names(&self) -> Vec<String> {
        COLUMN_LABELS
            .iter()
            .enumerate()
            .filter(|(i, _)| self.visible_columns[*i])
            .map(|(_, &label)| label.to_string())
            .collect()
    }

    /// Clear the multi-selected rows list.
    pub fn clear_selections(&mut self) {
        self.selected_rows.clear();
    }

    /// Return the multi-selected row indices.
    pub fn selected_rows(&self) -> &HashSet<String> {
        &self.selected_rows
    }
}

impl Default for CallListState {
    /// Equivalent to `CallListState::new()`.
    fn default() -> Self {
        Self::new()
    }
}

// ── Rendering ───────────────────────────────────────────────────────

/// Display parameters for the call list view.
pub struct CallListDisplay<'a> {
    /// Call-IDs in display order — the tick's cached filter+search+sort
    /// result (`App::sync_caches`), so the render pass derives nothing.
    pub rows: &'a [String],
    /// How the Date column renders timestamps (absolute or delta modes).
    pub timestamp_mode: TimestampMode,
    /// How the From/To columns combine user and host.
    pub from_to_mode: super::FromToMode,
    /// Active color theme.
    pub theme: &'a super::Theme,
    /// IP-to-name resolver for address and host labels.
    pub resolver: &'a crate::names::NameResolver,
    /// Whether/how names are substituted for IPs.
    pub name_mode: crate::names::NameMode,
    /// Reading a pcap file (vs live capture) — selects the empty-state hint.
    pub offline: bool,
    /// Dialogs in the store that the view filter or search hides. Selects the
    /// empty-state hint: an empty list over a full store is a filter, not a
    /// quiet network.
    pub hidden: usize,
    /// A file load is in progress. Selects the empty-state hint: an empty
    /// list during a load is not a file without SIP.
    pub loading: bool,
    /// The capture's clock read with `rows` (`DialogStore::capture_now`),
    /// for the State cell and row color (`SipDialog::state_at`).
    pub capture_now: chrono::DateTime<chrono::Utc>,
    /// What is wrong with the calls on screen, for the `⚠` beside the state.
    pub marks: &'a CallMarks,
}

/// What the call list says while it has no rows, by case: every dialog is
/// hidden by the view filter or search (`hidden > 0`), a file still being
/// read (`loading`), a file that held no SIP (`offline`), or a live capture
/// still waiting. Each names the key that
/// moves the operator on. Pure.
pub(crate) fn empty_list_hint(offline: bool, hidden: usize, loading: bool) -> String {
    if hidden > 0 {
        format!(
            "\n  No dialog matches the view filter or search.\n\n  {} {} hidden. \
             F9 clears the filter and the search.",
            crate::tui::count_noun(hidden, "dialog", "dialogs"),
            if hidden == 1 { "is" } else { "are" }
        )
    } else if loading {
        "\n  Reading the file\u{2026}\n\n  Dialogs appear here as sipnab finds them. The line above \
         counts the packets read.\n  F1 shows help, q quits."
            .to_string()
    } else if offline {
        "\n  No SIP dialogs found.\n\n  The pcap file may not contain SIP traffic.\n  O opens \
         another file, F1 shows help, q quits."
            .to_string()
    } else {
        "\n  No SIP dialogs found.\n\n  Waiting for SIP traffic on the capture source\u{2026}\n  \
         Check the interface and the capture filter on the lines above.\n  F1 shows help, q \
         quits."
            .to_string()
    }
}

/// Return true if `dialog` matches the case-insensitive search query,
/// scanning the same fields the call list displays plus raw message bodies
/// (the Wireshark-style full-text fallback).
///
/// # Arguments
///
/// * `dialog` — the dialog whose fields and raw messages are scanned.
/// * `query_lower` — the search query, already lowercased by the caller.
///
/// # Returns
///
/// `true` when any of Call-ID, method, From/To user, source/destination
/// address, state label, or any raw message body contains the query
/// (ASCII case folding only); an empty query matches everything.
pub fn dialog_matches_search(dialog: &crate::sip::dialog::SipDialog, query_lower: &str) -> bool {
    let q = query_lower;
    contains_ignore_ascii_case(dialog.call_id.as_bytes(), q)
        || contains_ignore_ascii_case(dialog.method.as_str().as_bytes(), q)
        || contains_ignore_ascii_case(dialog.from_user.as_deref().unwrap_or("").as_bytes(), q)
        || contains_ignore_ascii_case(dialog.to_user.as_deref().unwrap_or("").as_bytes(), q)
        || ip_text_contains(dialog.src_addr, q)
        || ip_text_contains(dialog.dst_addr, q)
        || contains_ignore_ascii_case(state_display_str(dialog.state()).as_bytes(), q)
        || dialog
            .messages
            .iter()
            .any(|msg| contains_ignore_ascii_case(&msg.raw, q))
}

/// Whether `addr`'s text, as `Display` writes it, contains `needle`: the
/// answer `addr.to_string().contains(needle)` gives, without the `String`.
///
/// The search runs this twice per dialog on every pass, so it must not
/// allocate. A needle holding a byte that address's text never holds (a
/// letter for IPv4, anything but lowercase hex, `:` and `.` for IPv6)
/// cannot match, and is answered without formatting at all; that covers
/// most text searches. Any other needle is matched against the address
/// written into a stack buffer.
fn ip_text_contains(addr: std::net::IpAddr, needle: &str) -> bool {
    let n = needle.as_bytes();
    if !addr_text_may_contain(addr, n) {
        return false;
    }
    let mut text = AddrText::default();
    if std::fmt::Write::write_fmt(&mut text, format_args!("{addr}")).is_err() {
        // Longer than any address's text, which cannot happen; answered the
        // slow way rather than wrongly.
        return addr.to_string().contains(needle);
    }
    memchr::memmem::find(text.as_bytes(), n).is_some()
}

/// The room [`AddrText`] has: more than the longest text an
/// [`std::net::IpAddr`] displays as (`INET6_ADDRSTRLEN` less its NUL is 45).
const ADDR_TEXT_MAX: usize = 46;

/// Whether every byte of `needle` is one `addr`'s text can hold: digits and
/// `.` for IPv4; digits, lowercase hex, `:` and `.` for IPv6.
///
/// False means the needle cannot occur in the text, so the caller need not
/// write the address out. True decides nothing; the text still has to be
/// compared.
fn addr_text_may_contain(addr: std::net::IpAddr, needle: &[u8]) -> bool {
    match addr {
        std::net::IpAddr::V4(_) => needle.iter().all(|b| b.is_ascii_digit() || *b == b'.'),
        std::net::IpAddr::V6(_) => needle
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b) || *b == b':' || *b == b'.'),
    }
}

/// An address's text, written on the stack. A write past the end is an
/// error, not a truncation.
struct AddrText {
    buf: [u8; ADDR_TEXT_MAX],
    len: usize,
}

impl Default for AddrText {
    fn default() -> Self {
        Self {
            buf: [0; ADDR_TEXT_MAX],
            len: 0,
        }
    }
}

impl AddrText {
    /// The bytes written so far.
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl std::fmt::Write for AddrText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(std::fmt::Error)?;
        self.buf
            .get_mut(self.len..end)
            .ok_or(std::fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Allocation-free ASCII-case-insensitive substring test — the search hot
/// path. Replaces per-field/per-message `to_ascii_lowercase().contains()`
/// (which copied every stored message body per pass): memchr finds
/// candidate positions of the needle's first byte in either case, then the
/// window is compared with `eq_ignore_ascii_case`. Semantics match the old
/// code: ASCII folding only, non-ASCII bytes verbatim. (Raw bodies are now
/// scanned as bytes rather than through `from_utf8_lossy`; invalid UTF-8
/// sequences no longer turn into U+FFFD before matching.)
fn contains_ignore_ascii_case(haystack: &[u8], needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if haystack.len() < n.len() {
        return false;
    }
    // Candidate first-byte positions must leave room for the whole needle.
    let search_end = haystack.len() - n.len() + 1;
    let lo = n[0].to_ascii_lowercase();
    let up = n[0].to_ascii_uppercase();
    let hit = |pos: usize| haystack[pos..pos + n.len()].eq_ignore_ascii_case(n);
    if lo == up {
        memchr::memchr_iter(lo, &haystack[..search_end]).any(hit)
    } else {
        memchr::memchr2_iter(lo, up, &haystack[..search_end]).any(hit)
    }
}

// Per-thread call counter for `displayed_dialogs`, test-only: pins the
// WS4.3 "derived once per frame" property (thread-local so the parallel
// test runner cannot cross-talk).
#[cfg(test)]
thread_local! {
    /// Test-only per-thread counter of `displayed_dialogs` invocations,
    /// incremented on every call; asserted by frame-derivation tests.
    pub(crate) static DISPLAYED_DIALOGS_CALLS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Build the dialog list in the exact order the call list displays it:
/// filtered by `filter`, then by `search_query`, then sorted by the active
/// column/direction.
///
/// This is the single source of truth shared by the renderer and by the
/// save/clear actions, so that multi-select row indices always map to the
/// same dialogs the user sees on screen.
///
/// # Arguments
///
/// * `store` — dialog store to draw candidates from, in insertion order.
/// * `filter` — optional display-filter expression; `None` keeps all.
/// * `search_query` — full-text search narrowing; empty means no narrowing.
/// * `sort_column` — column driving the final ordering.
/// * `sort_ascending` — sort direction.
///
/// # Returns
///
/// Borrowed dialog references in exact display order; empty when nothing
/// passes the filter and search.
///
/// # Side effects
///
/// In test builds only, increments the thread-local
/// `DISPLAYED_DIALOGS_CALLS` counter.
pub fn displayed_dialogs<'a>(
    store: &'a DialogStore,
    filter: Option<&FilterExpr>,
    after: Option<chrono::DateTime<chrono::Utc>>,
    before: Option<chrono::DateTime<chrono::Utc>>,
    search_query: &str,
    sort_column: SortColumn,
    sort_ascending: bool,
) -> Vec<&'a crate::sip::dialog::SipDialog> {
    displayed_dialogs_open(
        store,
        &DisplayQuery {
            filter,
            after,
            before,
            search_query,
            sort_column,
            sort_ascending,
            only_open: false,
            capture_now: None,
        },
    )
}

/// What the call list shows: the inputs of [`displayed_dialogs_open`].
#[derive(Debug, Clone, Copy)]
pub struct DisplayQuery<'q> {
    /// Optional display-filter expression; `None` keeps all.
    pub filter: Option<&'q FilterExpr>,
    /// Lower bound of the half-open time window on `created_at`.
    pub after: Option<chrono::DateTime<chrono::Utc>>,
    /// Upper bound of the half-open time window on `created_at`.
    pub before: Option<chrono::DateTime<chrono::Utc>>,
    /// Full-text search narrowing; empty means no narrowing.
    pub search_query: &'q str,
    /// Column driving the final ordering.
    pub sort_column: SortColumn,
    /// Sort direction.
    pub sort_ascending: bool,
    /// The call list's `d`: keep only the dialogs whose state is not final.
    pub only_open: bool,
    /// The capture's clock when the caller already read it
    /// ([`DialogStore::capture_now`], a scan of every dialog); `None` reads
    /// it here, and only when `only_open` needs it.
    pub capture_now: Option<chrono::DateTime<chrono::Utc>>,
}

/// [`displayed_dialogs`] for a whole [`DisplayQuery`], `only_open` (the call
/// list's `d`) included.
pub fn displayed_dialogs_open<'a>(
    store: &'a DialogStore,
    q: &DisplayQuery<'_>,
) -> Vec<&'a crate::sip::dialog::SipDialog> {
    #[cfg(test)]
    DISPLAYED_DIALOGS_CALLS.with(|c| c.set(c.get() + 1));
    let DisplayQuery {
        filter,
        after,
        before,
        search_query,
        sort_column,
        sort_ascending,
        only_open,
        capture_now,
    } = *q;
    // The capture's clock, read at most once and only for `d`: a REGISTER
    // whose interval ran out or whose challenge was never answered is over
    // (`SipDialog::state_at`).
    let now = if only_open {
        capture_now.unwrap_or_else(|| store.capture_now())
    } else {
        chrono::DateTime::<chrono::Utc>::MIN_UTC
    };
    let mut dialogs: Vec<_> = store
        .iter()
        // Half-open `[after, before)` through the one shared rule, so the TUI's
        // time filter agrees at the boundary with REST `/v1/dialogs` and the
        // MCP `search_by_time` tool. An open bound admits everything on that
        // side.
        .filter(|d| crate::cursor::in_time_window(d.created_at, after, before))
        .filter(|d| !only_open || !d.state_at(now).is_final())
        // This list is built from dialogs alone; with no stream data it cannot
        // testify that a call carried no media, so `rtp.*` compares as unknown
        // and no delay evidence could change an answer.
        .filter(|d| match filter {
            Some(f) => f.matches_dialog(
                d,
                &[],
                crate::rtp::diagnosis::CaptureMedia::Absent,
                crate::rtp::quality::MosDelay::unknown(),
            ),
            None => true,
        })
        .collect();
    if !search_query.is_empty() {
        let q = search_query.to_ascii_lowercase();
        dialogs.retain(|d| dialog_matches_search(d, &q));
    }
    sort_dialogs(&mut dialogs, sort_column, sort_ascending);
    dialogs
}

/// Render the call list table into the given area.
///
/// The text color to draw on a filled header band, or `None` when the band
/// is not filled at all.
///
/// `Color::Reset` means "the terminal's own background", so there is nothing
/// to contrast against and nothing should be emitted — that is the NO_COLOR
/// theme, where drawing a foreground would defeat the point.
///
/// For a real color, the answer is whichever of black and white has the
/// higher WCAG 2 contrast ratio against it, computed from the relative
/// luminance of the color's sRGB value. The named ANSI colors are mapped to
/// their conventional sRGB values rather than guessed. On the default cyan
/// band that is black, at about 7.2:1; white would be about 2.9:1 (#470).
pub(crate) fn header_foreground(bg: Color) -> Option<Color> {
    use crate::tui::theme::{relative_luminance, srgb};
    let rgb = match bg {
        Color::Reset => return None,
        // An indexed color has no portable RGB here. White-on-dark is the
        // safer default for the 16-255 range, which is mostly mid-to-dark.
        Color::Indexed(_) => return Some(Color::White),
        other => srgb(other)?,
    };
    let l = relative_luminance(rgb);
    // Contrast against black is (l + 0.05) / 0.05 and against white is
    // 1.05 / (l + 0.05); pick the larger.
    let on_black = (l + 0.05) / 0.05;
    let on_white = 1.05 / (l + 0.05);
    Some(if on_black >= on_white {
        Color::Black
    } else {
        Color::White
    })
}

/// The style of a table's header band: bold, on `header`, with the text color
/// [`header_foreground`] picks for it, or bold alone when `header` is
/// `Color::Reset` (the NO_COLOR theme). Every table header uses this, so the
/// band and its text cannot disagree between tables.
pub(crate) fn header_band_style(header: Color) -> Style {
    match header_foreground(header) {
        Some(fg) => Style::default()
            .bg(header)
            .fg(fg)
            .add_modifier(Modifier::BOLD),
        None => Style::default().add_modifier(Modifier::BOLD),
    }
}

/// The rendered width of a laid-out column, or `None` when it is not laid out.
pub(crate) fn laid_out_width(widths: &[Option<Constraint>; 11], i: usize) -> Option<usize> {
    match widths.get(i) {
        Some(Some(Constraint::Length(w))) => Some(*w as usize),
        _ => None,
    }
}

/// Shorten `s` to `width` by removing from the MIDDLE, keeping both ends.
///
/// ratatui truncates a cell from the right, which for an address destroys the
/// host octet — the one part that differs between two legs of the same call.
/// At the demo geometry the address columns are 11 cells and an IPv4 literal
/// needs 15, so `203.0.113.145` and `203.0.113.101` both rendered as
/// `203.0.113`: two different hosts, one string.
///
/// The tail is favored on an odd budget for the same reason — the end is what
/// disambiguates. A value that already fits is returned untouched, and an
/// unknown width never mangles anything.
pub(crate) fn elide_middle(s: &str, width: Option<usize>) -> String {
    let Some(width) = width else {
        return s.to_string();
    };
    let len = s.chars().count();
    if len <= width {
        return s.to_string();
    }
    if width <= 1 {
        return s.chars().take(width).collect();
    }
    // One cell goes to the ellipsis; the tail gets the larger half.
    let keep = width - 1;
    let head = keep / 2;
    let tail = keep - head;
    let head_s: String = s.chars().take(head).collect();
    let tail_s: String = s.chars().skip(len - tail).collect();
    format!("{head_s}\u{2026}{tail_s}")
}

/// Borderless, bold-on-cyan header, reverse-video
/// selected row, full-width layout. No title line -- status is rendered
/// separately at the top of the screen. When the displayed list is
/// empty, an empty header plus an offline/live-specific hint is drawn
/// instead.
///
/// # Arguments
///
/// * `frame` — ratatui frame to draw into.
/// * `area` — screen rectangle the table occupies.
/// * `state` — mutable list state (selection, scroll offset, sort,
///   multi-select, column visibility).
/// * `store` — dialog store used to resolve the cached row ids to
///   dialogs for the visible window only.
/// * `display` — per-frame display parameters, including the tick's
///   cached display-ordered row ids.
///
/// # Side effects
///
/// Draws widgets into `frame`. Mutates `state.table_state`: the
/// selection is clamped onto the current row count and the scroll
/// offset is recomputed to keep the selection visible (both are
/// temporarily rebased to the visible slice during the stateful render
/// and then restored to absolute values).
pub fn render_call_list(
    frame: &mut Frame,
    area: Rect,
    state: &mut CallListState,
    store: &DialogStore,
    display: &CallListDisplay<'_>,
) {
    let timestamp_mode = display.timestamp_mode;
    let theme = display.theme;
    // The entire area is used for the table (no title line)
    let table_area = area;

    // Bold, on the header color, with a foreground CHOSEN AGAINST IT.
    //
    // This used to set a background and no foreground, so the labels inherited
    // whatever the terminal's default text color was — light gray on most —
    // and the header band rendered as near-illegible gray-on-cyan. It is
    // visible in every demo recording on the homepage.
    //
    // The foreground cannot be hardcoded. `theme.header` is user-configurable
    // and is `Color::Reset` in the NO_COLOR theme, where emitting any color
    // at all would be wrong; a fixed black would also vanish against a dark
    // custom header. So it is derived from the background: no background means
    // no foreground either (bold alone carries it), and a real color gets
    // black or white by luminance.
    let header_style = header_band_style(theme.header);

    // Dynamic column widths for this terminal width. A column too narrow to
    // say anything comes back as `None` — not laid out at all — so it costs
    // neither a header cell nor the spacing cell that would have followed it.
    // That is the whole difference between hiding a column and drawing it
    // zero cells wide, which is a header over nothing that still eats a
    // border.
    let all_widths = compute_column_widths(table_area.width);

    // Determine which column indices are drawn: the user's choice AND the
    // width's. Note this deliberately does not touch `state.visible_columns`
    // — the user's choice is persisted to their sipnabrc, and a column
    // dropped because the terminal is narrow must come back when it grows.
    let vis_indices: Vec<usize> = state
        .column_order
        .iter()
        .copied()
        .filter(|&i| state.visible_columns[i] && all_widths[i].is_some())
        .collect();

    // Build header cells with sort indicator on the active sort column
    let sort_col_idx = state.sort_column_index();
    let sort_indicator = if state.sort_ascending() {
        " \u{25b2}"
    } else {
        " \u{25bc}"
    };
    // Header labels are COLUMN_LABELS with two exceptions. The index column is
    // padded (" # " vs "#") so its lone glyph isn't cramped against the
    // checkbox in the first cell. The timing column is headed by what its
    // cells show in the current timestamp mode: "Date" is only the column's
    // persisted name, which `visible_columns` configs refer to, and no mode
    // shows a date. Derive from COLUMN_LABELS so the two lists can't drift
    // apart.
    let mut base_labels = COLUMN_LABELS;
    base_labels[0] = " # ";
    if let Some(timing) = ALL_COLUMNS.iter().position(|c| *c == SortColumn::Date) {
        base_labels[timing] = timestamp_mode.call_list_column_label();
    }
    let header_cells: Vec<Cell> = vis_indices
        .iter()
        .map(|&i| {
            if i == sort_col_idx && ALL_COLUMNS.get(i) == Some(&state.sort_column()) {
                Cell::from(format!("{}{}", base_labels[i].trim(), sort_indicator))
            } else {
                Cell::from(base_labels[i])
            }
        })
        .collect();

    let header = Row::new(header_cells).style(header_style).bottom_margin(0);

    // `vis_indices` was already filtered to the laid-out columns, so every
    // lookup here is `Some`.
    let widths: Vec<Constraint> = vis_indices.iter().filter_map(|&i| all_widths[i]).collect();

    // The displayed list (filter + search + sort) was derived once this
    // tick by App::sync_caches and arrives as display-ordered call-ids;
    // only the rows actually drawn are resolved against the store.
    let row_ids = display.rows;

    // Always render the header, even when empty.
    // Show a help message below the header if there are no dialogs.
    if row_ids.is_empty() {
        // The marker column is reserved as it is for a filled list, so the
        // header sits at the same columns either way.
        let empty_table = Table::new(Vec::<Row>::new(), widths)
            .header(header)
            .column_spacing(1)
            .highlight_symbol("> ")
            .highlight_spacing(ratatui::widgets::HighlightSpacing::Always);
        frame.render_stateful_widget(empty_table, table_area, &mut state.table_state);
        mark_autoscroll(frame, table_area, state, theme, header_style);

        // Render help message below the header row
        if table_area.height > 1 {
            let msg_area = Rect {
                x: table_area.x,
                y: table_area.y + 1,
                width: table_area.width,
                height: table_area.height - 1,
            };
            let hint = empty_list_hint(display.offline, display.hidden, display.loading);
            frame.render_widget(
                Paragraph::new(hint).style(Style::default().fg(theme.muted)),
                msg_area,
            );
        }
        return;
    }

    // Only build Row objects for the visible window. The header takes 1 row,
    // so the visible data rows = area height - 1. We compute the scroll
    // offset from the selected row and only format rows within the window.
    let total = row_ids.len();
    // `total > 0` here — the empty list returned above.
    let selected = state.selected().min(total - 1);
    let window = state.window(table_area.height, total);
    let scroll_offset = window.start;
    // Resolve only the visible window (a cached id can miss if the dialog
    // was evicted since the tick's sync — the row simply skips one frame).
    // The capture's clock for the State cell (`SipDialog::state_at`), read
    // with the rows, not per frame.
    let capture_now = display.capture_now;
    let visible_dialogs: Vec<&crate::sip::dialog::SipDialog> = row_ids[window]
        .iter()
        .filter_map(|id| store.get(id))
        .collect();

    // Reference timestamps for delta modes (from full sorted list, not just visible slice)
    let first_ts = row_ids
        .first()
        .and_then(|id| store.get(id))
        .map(|d| d.created_at);

    let index_width = match all_widths[0] {
        Some(Constraint::Length(n)) => usize::from(n),
        _ => usize::MAX,
    };
    let rows: Vec<Row> = visible_dialogs
        .iter()
        .enumerate()
        .map(|(vis_idx, dialog)| {
            // Selection checkbox: [*] when checked, [ ] otherwise.
            // The checkbox marks which dialogs an action (e.g. save) applies to.
            let checkbox = if state.selected_rows.contains(dialog.call_id.as_str()) {
                "[*]"
            } else {
                "[ ]"
            };

            // Method cell colors
            let method_style = if theme.sngrep {
                super::sngrep_mode::tone(
                    theme,
                    super::sngrep_mode::method_style(dialog.method.as_str()),
                )
            } else {
                match dialog.method.as_str() {
                    "INVITE" => Style::default().fg(theme.good),
                    "BYE" => Style::default().fg(theme.bad),
                    "CANCEL" => Style::default().fg(theme.warning),
                    "REGISTER" => Style::default().fg(theme.header),
                    _ => Style::default(),
                }
            };

            // Date column formatting based on timestamp mode. Deferred into a
            // closure so the delta lookups run only when the Date column is
            // actually one of the visible columns.
            let date_str = || -> String {
                match timestamp_mode {
                    TimestampMode::Absolute => dialog.created_at.format("%H:%M:%S").to_string(),
                    // Scaled has no distinct call-list rendering: its spacer-row
                    // stretching is a call-flow concern, so here it falls
                    // through to the same delta-from-previous-dialog display as
                    // DeltaPrev (see `TimestampMode::Scaled`).
                    TimestampMode::DeltaPrev | TimestampMode::Scaled => {
                        // Delta from previous dialog in the sorted list
                        let full_idx = scroll_offset + vis_idx;
                        let prev_ts = if full_idx > 0 {
                            row_ids
                                .get(full_idx - 1)
                                .and_then(|id| store.get(id))
                                .map(|d| d.created_at)
                        } else {
                            None
                        };
                        match prev_ts {
                            Some(prev) => format_delta(dialog.created_at - prev),
                            None => "+0.000s".to_string(),
                        }
                    }
                    TimestampMode::DeltaFirst => match first_ts {
                        Some(first) => format_delta(dialog.created_at - first),
                        None => "+0.000s".to_string(),
                    },
                }
            };

            // Build cells for the visible columns only. Each match arm does its
            // own formatting/allocation on demand, so hidden columns cost
            // nothing and there is no all-columns array to clone per row.
            let visible_cells: Vec<Cell> = vis_indices
                .iter()
                .map(|&i| match i {
                    // A space between the box and the number: `[ ]1` read as
                    // one token.
                    // The number is the dialog's own (it only rises), so on a
                    // long capture it outgrows the box: then the checkbox
                    // shrinks to one cell (`*` checked) rather than the cell
                    // cutting the number short and naming another dialog.
                    0 => {
                        let number = dialog.number.to_string();
                        if checkbox.len() + 1 + number.len() <= index_width {
                            Cell::from(Span::raw(format!("{checkbox} {number}")))
                        } else {
                            let mark = if checkbox == "[*]" { '*' } else { ' ' };
                            Cell::from(Span::raw(format!("{mark}{number}")))
                        }
                    }
                    1 => Cell::from(Span::styled(dialog.method.as_str(), method_style)),
                    2 => Cell::from(Span::raw(format_from_to(
                        display.from_to_mode,
                        dialog.from_user.as_deref(),
                        dialog.from_host.as_deref(),
                        display.resolver,
                        display.name_mode,
                    ))),
                    3 => Cell::from(Span::raw(format_from_to(
                        display.from_to_mode,
                        dialog.to_user.as_deref(),
                        dialog.to_host.as_deref(),
                        display.resolver,
                        display.name_mode,
                    ))),
                    // Elided from the MIDDLE, not the right: at narrow widths
                    // the last octet is the only thing telling two hosts on
                    // one network apart.
                    4 => Cell::from(Span::raw(elide_middle(
                        &display
                            .resolver
                            .label_ip(dialog.src_addr, display.name_mode),
                        laid_out_width(&all_widths, 4),
                    ))),
                    5 => Cell::from(Span::raw(elide_middle(
                        &display
                            .resolver
                            .label_ip(dialog.dst_addr, display.name_mode),
                        laid_out_width(&all_widths, 5),
                    ))),
                    // State, plus a marker when something is wrong with the
                    // call: a reason of `--problems` or a signaling finding.
                    //
                    // The marker shares the State cell rather than taking a
                    // twelfth column: a new column would mean widening
                    // COLUMN_LABELS, visible_columns, the column selector and the
                    // width table at three breakpoints, and would move most of
                    // the 51 TUI snapshots — a lot of moving parts for one glyph.
                    //
                    // It is deliberately just a marker: the call list is a dense
                    // scan view. Status line 3 says what is wrong with the
                    // selected call, and the call flow names the messages.
                    //
                    // Width: State is 12, and the badge costs 2. Every state
                    // except `Transferring` (exactly 12) leaves room; a
                    // transferring dialog that also has a signaling finding is
                    // the one combination where ratatui will clip the marker.
                    // Accepted over widening every layout for a case that needs a
                    // transfer in flight and a failed transaction at once.
                    6 => {
                        let state = &dialog.state_at(capture_now);
                        let mut spans = vec![Span::styled(
                            state_display_str(state),
                            state_style(state, theme),
                        )];
                        let mark = display.marks.get(dialog.call_id.as_str());
                        if mark.is_some_and(Option::is_some) {
                            spans.push(Span::styled(
                                " \u{26a0}",
                                Style::default().fg(theme.warning),
                            ));
                        }
                        Cell::from(ratatui::text::Line::from(spans))
                    }
                    7 => Cell::from(Span::raw(dialog.messages.len().to_string())),
                    8 => Cell::from(Span::raw(date_str())),
                    9 => Cell::from(Span::raw(
                        dialog
                            .timing
                            .pdd_ms()
                            .map(|ms| format!("{}ms", ms))
                            .unwrap_or_default(),
                    )),
                    // Dialog duration (first to newest message) — distinct from
                    // PDD, which is only INVITE→first 18x provisional.
                    10 => Cell::from(Span::raw(format_duration_ms(
                        dialog.duration().num_milliseconds(),
                    ))),
                    #[expect(
                        clippy::unreachable,
                        reason = "i is drawn from 0..COLUMN_LABELS.len() and each of those indices has an arm above"
                    )]
                    _ => unreachable!("column index {i} out of range"),
                })
                .collect();
            let row = Row::new(visible_cells);

            // Row style based on state
            let row_style = match dialog.state_at(capture_now) {
                DialogState::Failed => Style::default().fg(theme.bad),
                DialogState::InCall | DialogState::Active => Style::default().fg(theme.good),
                DialogState::Canceled => Style::default().fg(theme.warning),
                _ => Style::default(),
            };

            // If multi-selected, bold the row instead of underline
            let row_style = if state.selected_rows.contains(dialog.call_id.as_str()) {
                row_style.add_modifier(Modifier::BOLD)
            } else {
                row_style
            };

            row.style(row_style)
        })
        .collect();

    // Adjust TableState: selected row is relative to the visible slice
    let relative_selected = selected.saturating_sub(scroll_offset);
    state.table_state.select(Some(relative_selected));
    *state.table_state.offset_mut() = 0; // rows are pre-sliced, offset is 0

    // No borders, reverse video for selected row
    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1)
        .row_highlight_style(if theme.sngrep {
            super::sngrep_mode::tone(theme, super::sngrep_mode::list_highlight())
        } else {
            Style::default().add_modifier(Modifier::REVERSED)
        })
        .highlight_symbol("> ");

    frame.render_stateful_widget(table, table_area, &mut state.table_state);
    mark_autoscroll(frame, table_area, state, theme, header_style);

    // Restore absolute selected index so the rest of the app works correctly
    state.table_state.select(Some(selected));
    *state.table_state.offset_mut() = scroll_offset;
}

/// sngrep mode: an `A` in the first cell of the column header while
/// autoscroll is on, where sngrep prints its autoscroll indicator.
fn mark_autoscroll(
    frame: &mut Frame,
    table_area: Rect,
    state: &CallListState,
    theme: &super::Theme,
    header_style: Style,
) {
    if theme.sngrep && state.autoscroll && table_area.width > 0 && table_area.height > 0 {
        frame.render_widget(
            Paragraph::new(Span::styled("A", header_style)),
            Rect {
                x: table_area.x,
                y: table_area.y,
                width: 1,
                height: 1,
            },
        );
    }
}

// ── Column width calculation ───────────────────────────────────────

/// What is wrong with the calls on screen, by Call-ID: the sentence of status
/// line 3, or `None` for a call without the `⚠` mark.
pub type CallMarks = HashMap<String, Option<String>>;

/// What is wrong with a call, in one sentence, when its row deserves the `⚠`:
/// the first reason `--problems` lists it for, or else its first signaling
/// finding.
///
/// It reads every message and stream of the call, so the render keeps the
/// answer for the calls on screen instead of asking on each frame.
pub(in crate::tui) fn call_mark(
    dialog: &crate::sip::dialog::SipDialog,
    streams: &[&crate::rtp::stream::RtpStream],
    capture: crate::rtp::diagnosis::CaptureMedia,
    thresholds: &crate::sip::dsl::AliasThresholds,
) -> Option<String> {
    let media = crate::rtp::diagnosis::diagnose_call(dialog, streams, capture);
    crate::sip::problems::reasons(dialog, streams, &media, thresholds)
        .into_iter()
        .next()
        .map(|reason| reason.fact)
        .or_else(|| crate::output::call_report::first_signaling_issue(dialog))
}

/// The narrowest From/To column that still names who the call is between.
///
/// Four cells is the width of the shortest identity these columns ever hold —
/// a 3-4 digit extension — and it is also the width of the `From` header
/// itself. It is not a new number: the narrow layout already reserved exactly
/// `2 * 4` cells for the From/To pair before handing anything to the address
/// columns. What changes is what happens when the reservation cannot be met.
/// It used to be met with zeroes; now the pair is dropped.
const MIN_IDENTITY_WIDTH: u16 = 4;

/// The narrowest Source/Destination column that can render a whole address.
///
/// Seven cells is the shortest IPv4 literal that exists (`1.2.3.4`);
/// [`NameResolver::label_ip`](crate::names::NameResolver::label_ip) renders
/// the address alone, with no port. Below seven the column cannot show ANY
/// address whole, so every cell it draws is a prefix that reads like a
/// complete address and is not one — `10.0.` for `10.0.0.1`, which is what
/// the 80-column layout drew for years.
///
/// Seven does not promise that a longer address fits; a 13-character
/// `192.168.1.100` in a 9-cell column is still truncated. That is ordinary
/// truncation and a truncated tail is visibly a tail. A zero-width column is
/// not visibly anything, which is the distinction this minimum draws.
const MIN_ADDRESS_WIDTH: u16 = 7;

/// Cells in a rendered table row that no column owns.
///
/// ratatui charges one cell of `.column_spacing(1)` between each adjacent
/// pair of laid-out columns, and `render_call_list` reserves two more for the
/// `"> "` highlight symbol. The count is a function of how many columns are
/// actually laid out, which is why dropping a column returns its own width
/// AND the gap that followed it — and why the fallback layouts in
/// [`compute_column_widths`] recompute the whole budget rather than just
/// redistributing the width they freed.
fn layout_overhead(columns: u16) -> u16 {
    2 + columns.saturating_sub(1)
}

/// Place the seven fixed widths and the surviving flex widths into one
/// answer in `ALL_COLUMNS` order.
///
/// `fixed` is `[#, Method, State, Msgs, Date, PDD, Duration]` — the fixed
/// columns in their own order, which is not their display order because the
/// four flex columns sit between Method and State. `None` is a column the
/// width cannot carry.
fn assemble_widths(
    fixed: [Option<u16>; 7],
    from: Option<u16>,
    to: Option<u16>,
    addr: Option<u16>,
) -> [Option<Constraint>; 11] {
    let length = |w: Option<u16>| w.map(Constraint::Length);
    [
        length(fixed[0]),
        length(fixed[1]),
        length(from),
        length(to),
        length(addr),
        length(addr),
        length(fixed[2]),
        length(fixed[3]),
        length(fixed[4]),
        length(fixed[5]),
        length(fixed[6]),
    ]
}

/// The order in which whole columns are dropped once Source and Destination
/// are gone and the row still does not fit: indexes into the fixed-width
/// array `[#, Method, State, Msgs, Date, PDD, Duration]`, first dropped
/// first.
///
/// | Dropped below | Column | Why this early or late |
/// |---|---|---|
/// | 85 columns | Source and Destination | the call flow shows them, one key away |
/// | 69 columns | Duration | describes a call already picked |
/// | 60 columns | Date (the timing column) | the list is already in time order |
/// | 51 columns | PDD | a measurement of one call, not a way to pick one |
/// | 44 columns | Msgs | the last hint of how much a call holds |
///
/// `#`, Method, From, To and State are never dropped at or above the
/// 40-column floor: they are what a call is picked by.
const NARROW_DROP_ORDER: [usize; 4] = [6, 4, 5, 3];

/// Compute dynamic column widths for the available terminal width, dropping
/// whole columns the width cannot show legibly, in a fixed order.
///
/// Fixed-width columns (#, Method, State, Msgs, Date, PDD, Duration) keep
/// their sizes at a given breakpoint. The four identity columns — From, To,
/// Source, Destination — share what is left, and each is subject to a
/// minimum ([`MIN_IDENTITY_WIDTH`], [`MIN_ADDRESS_WIDTH`]). A column that
/// cannot reach its minimum is NOT laid out at a token width; it is dropped,
/// and the cells it would have consumed — its own width plus the spacing cell
/// that followed it — go to the columns that remain.
///
/// The address pair is dropped as a pair, and first: Source without
/// Destination is half a fact, and in triage the parties are the primary
/// scan key while their transport addresses are the follow-up question — one
/// that the call flow answers with room to spare, one keystroke away. After
/// it, whole fixed columns go in [`NARROW_DROP_ORDER`]; From and To stay.
///
/// # Arguments
///
/// * `total_width` — full width of the table area in terminal cells.
///
/// # Returns
///
/// One entry per column in `ALL_COLUMNS` order (always 11 entries, regardless
/// of the user's visibility choices). `Some(Constraint::Length(n))` with
/// `n > 0` for a column to lay out; `None` for a column the width cannot
/// carry. The measured thresholds, at the default full visibility:
/// Source/Destination appear from 85 cols; below 69 the timing and count
/// columns go one at a time, as [`NARROW_DROP_ORDER`] lists them, and From/To
/// stay down to the 40-column floor. At 120 and above the wider breakpoint
/// applies, where the pool is large enough that nothing is ever dropped.
fn compute_column_widths(total_width: u16) -> [Option<Constraint>; 11] {
    // Fixed columns in `assemble_widths` order, and how much of the flex pool
    // an address column prefers, at each breakpoint.
    //
    // Wide (>= 120): #(7) holds "[ ] " plus up to a 3-digit index; addresses
    // want a quarter of the pool each, capped at 21 — comfortably past the
    // 15 cells a full IPv4 literal needs, with room for a short resolved name.
    // Narrow: #(6) holds "[ ] " plus a 2-digit index, and Method is 9 so the
    // longest common method (SUBSCRIBE) never truncates. Addresses want 2/5.
    // Duration is 8 at both breakpoints: its header is 8 letters, and at 7
    // the narrow layout drew it as "Duratio".
    let wide = total_width >= 120;
    let fixed: [u16; 7] = if wide {
        [7, 10, 12, 5, 8, 8, 8]
    } else {
        [6, 9, 10, 4, 8, 6, 8]
    };
    let fixed_sum: u16 = fixed.iter().sum();
    let preferred_addr = |flex: u16| if wide { 21.min(flex / 4) } else { flex * 2 / 5 };

    // Whatever is handed out has to fit `flex` EXACTLY. Claiming more does not
    // shrink the flex columns: ratatui's layout solver balances the row by
    // taking cells back out of the *fixed* columns, and Method absorbs the
    // largest share of it — the whole deficit at 88 cols (Method 9 -> 6), and
    // 4 of 7 at 80 cols (Method 9 -> 5, State -1, Date -2). That is how
    // "SUBSCRIBE" still rendered as "SUBSCR" in the 88-column demo terminal
    // long after the Method constraint itself was widened to 9: the constraint
    // was honest and the pool was not.
    let flex = total_width.saturating_sub(fixed_sum + layout_overhead(11));
    // From/To's minimum is reserved FIRST, so an address column is only ever
    // paid for out of cells the pool genuinely has. The reservation also drives
    // `preferred` down to 0 rather than overflowing once the pool is smaller
    // than the From/To floor itself. The old code carried a `.max(11)` floor
    // here, which was unreachable — this cap always bound lower — so the
    // address columns collapsed to 5 cells at 80 and to 0 at every width up to
    // 70 with nothing to stop them.
    let addr = preferred_addr(flex).min(flex.saturating_sub(2 * MIN_IDENTITY_WIDTH) / 2);
    // Exact, not saturating: `addr * 2 <= flex` holds by the clamp above, so
    // the remainder is what is genuinely left over.
    let identity_pool = flex - addr * 2;
    let (from, to) = (identity_pool / 2, identity_pool - identity_pool / 2);
    let mut kept = fixed.map(Some);
    if addr >= MIN_ADDRESS_WIDTH && from >= MIN_IDENTITY_WIDTH {
        return assemble_widths(kept, Some(from), Some(to), Some(addr));
    }

    // The address pair cannot be shown. Drop both, and then whole fixed
    // columns in `NARROW_DROP_ORDER`, re-budgeting each time: a dropped
    // column returns its width AND the spacing cell that followed it. The
    // first set that leaves From and To their minimum is the answer.
    //
    // The row must never claim more cells than the terminal has. When it did
    // (below 59 columns), ratatui's solver took the deficit out of whichever
    // columns it chose, and the choice differed from run to run.
    let mut drops = NARROW_DROP_ORDER.iter();
    loop {
        let fixed_sum: u16 = kept.iter().flatten().sum();
        let columns = u16::try_from(kept.iter().flatten().count() + 2).unwrap_or(u16::MAX);
        let flex = total_width.saturating_sub(fixed_sum + layout_overhead(columns));
        let (from, to) = (flex / 2, flex - flex / 2);
        // `to` is the larger half by construction, so testing `from` tests both.
        if from >= MIN_IDENTITY_WIDTH {
            return assemble_widths(kept, Some(from), Some(to), None);
        }
        match drops.next() {
            Some(&i) => kept[i] = None,
            // Below the 40-column floor `render_app` draws no call list. The
            // three columns left are the answer for any caller that asks.
            None => return assemble_widths(kept, None, None, None),
        }
    }
}

/// Format a dialog duration for the call list: sub-second in ms, under a
/// minute in seconds with one decimal, else `MmSs`.
fn format_duration_ms(ms: i64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        let secs = ms / 1000;
        format!("{}m{}s", secs / 60, secs % 60)
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Format a `DialogState` as a short display string, with the caller
/// supplying the label for the `Failed` state (`&'static str`, zero-alloc).
///
/// Every state maps to a fixed label except `Failed`: the call list shouts
/// it as `"FAILED"` while the export path renders a plain `"Failed"`. That
/// one divergence is parameterized so the full 12-arm mapping lives in a
/// single place (shared with [`crate::tui::save::format_dialog_state`]).
pub(in crate::tui) fn state_display_labeled(
    state: &DialogState,
    failed_label: &'static str,
) -> &'static str {
    // The canonical table, with the ONE label this surface overrides: the
    // call list shouts a failure as "FAILED" while the export path renders a
    // plain "Failed". Everything else comes from `as_str()`, so a spelling
    // cannot drift here without drifting everywhere.
    match state {
        DialogState::Failed => failed_label,
        other => other.as_str(),
    }
}

/// Format a `DialogState` as a short display string (&'static str, zero-alloc).
/// The call list renders a failed dialog as `"FAILED"`.
pub fn state_display_str(state: &DialogState) -> &'static str {
    state_display_labeled(state, "FAILED")
}

/// Sort a list of dialog references by the given column and direction.
///
/// # Arguments
///
/// * `dialogs` — slice sorted in place; expected in insertion order on
///   entry (the `Index` fast path relies on it).
/// * `column` — which column's key to compare.
/// * `ascending` — `true` for ascending, `false` reverses the ordering.
///
/// # Side effects
///
/// Reorders `dialogs` in place; no allocation for the `Index` column
/// (identity or plain reversal).
fn sort_dialogs(
    dialogs: &mut [&crate::sip::dialog::SipDialog],
    column: SortColumn,
    ascending: bool,
) {
    // Index = insertion order: the input already arrives in insertion order,
    // so ascending is the identity and descending is a plain reversal. (A
    // comparator returning Equal would make reversing the sort a visible
    // no-op on the default column.)
    if matches!(column, SortColumn::Index) {
        if !ascending {
            dialogs.reverse();
        }
        return;
    }
    dialogs.sort_by(|a, b| {
        let ord = match column {
            SortColumn::Index => Ordering::Equal, // handled above
            SortColumn::Method => a.method.cmp(&b.method),
            SortColumn::From => a
                .from_user
                .as_deref()
                .unwrap_or("")
                .cmp(b.from_user.as_deref().unwrap_or("")),
            SortColumn::To => a
                .to_user
                .as_deref()
                .unwrap_or("")
                .cmp(b.to_user.as_deref().unwrap_or("")),
            SortColumn::Source => a.src_addr.cmp(&b.src_addr),
            SortColumn::Destination => a.dst_addr.cmp(&b.dst_addr),
            SortColumn::State => state_display_str(a.state()).cmp(state_display_str(b.state())),
            SortColumn::Messages => a.messages.len().cmp(&b.messages.len()),
            SortColumn::Date => a.created_at.cmp(&b.created_at),
            SortColumn::Pdd => a
                .timing
                .pdd_ms()
                .unwrap_or(i64::MAX)
                .cmp(&b.timing.pdd_ms().unwrap_or(i64::MAX)),
            SortColumn::Duration => a.duration().cmp(&b.duration()),
            SortColumn::LastUpdate => a
                .latest_message_at
                .cmp(&b.latest_message_at)
                .then(a.number.cmp(&b.number)),
        };
        if ascending { ord } else { ord.reverse() }
    });
}

/// Render the column selector popup as a centered overlay.
///
/// # Arguments
///
/// * `frame` — ratatui frame to draw into.
/// * `area` — full screen area the popup is centered within.
/// * `state` — call list state supplying visibility flags and the
///   selector cursor position.
/// * `theme` — active color theme.
///
/// # Side effects
///
/// Clears the popup rectangle and draws the checkbox list plus a
/// two-line key hint footer into `frame`; lines that do not fit the
/// popup height are dropped.
pub fn render_column_selector(
    frame: &mut Frame,
    area: Rect,
    state: &CallListState,
    theme: &super::Theme,
) {
    let mut lines: Vec<ratatui::text::Line<'_>> = Vec::new();
    for (i, &col) in state.column_order.iter().enumerate() {
        let label = &COLUMN_LABELS[col];
        let check = if state.visible_columns[col] { "x" } else { " " };
        let prefix = if i == state.column_selector_cursor {
            "> "
        } else {
            "  "
        };
        let style = if i == state.column_selector_cursor {
            Style::default()
                .fg(theme.selected)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        lines.push(ratatui::text::Line::from(Span::styled(
            format!("{}[{}] {:<16}", prefix, check, label),
            style,
        )));
    }
    lines.push(ratatui::text::Line::from(""));
    lines.push(ratatui::text::Line::from(Span::styled(
        "  Space: toggle  Enter: apply  Esc: close",
        Style::default().fg(theme.muted),
    )));
    lines.push(ratatui::text::Line::from(Span::styled(
        "  s: save layout to config",
        Style::default().fg(theme.muted),
    )));

    // Sized to what it SAYS. The width was a constant 38 and the footer that
    // names the keys is 41 columns, so adding `Esc: close` -- which this
    // dialog has always accepted and never mentioned -- would have truncated
    // the line that documents it. `Paragraph` does not wrap here, so an
    // overlong line goes off the right edge in silence.
    let title = " Columns ";
    let content = lines
        .iter()
        .map(ratatui::text::Line::width)
        .max()
        .unwrap_or(0);
    // +2 for the borders, +1 so the longest line is not flush against them.
    let desired = u16::try_from(content.max(title.len()).saturating_add(3)).unwrap_or(u16::MAX);
    let w = desired.clamp(10, area.width.max(10));
    let popup_height: u16 = u16::try_from(lines.len().saturating_add(2)).unwrap_or(u16::MAX);
    let h = popup_height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    let popup_area = Rect::new(x, y, w, h);

    frame.render_widget(Clear, popup_area);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .style(Style::default().bg(theme.background));

    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    let visible_lines: Vec<ratatui::text::Line<'_>> =
        lines.into_iter().take(inner.height as usize).collect();
    let para = Paragraph::new(visible_lines).style(Style::default().bg(theme.background));
    frame.render_widget(para, inner);
}

/// Format a chrono TimeDelta as `+N.NNNs`.
fn format_delta(delta: chrono::TimeDelta) -> String {
    let ms = delta.num_milliseconds();
    format!("+{:.3}s", ms as f64 / 1000.0)
}

/// Return a style for a dialog state label.
fn state_style(state: &DialogState, theme: &super::Theme) -> Style {
    if theme.sngrep {
        return super::sngrep_mode::tone(theme, super::sngrep_mode::state_style(state));
    }
    match state {
        DialogState::Failed => Style::default().fg(theme.bad).add_modifier(Modifier::BOLD),
        DialogState::InCall | DialogState::Active => Style::default().fg(theme.good),
        DialogState::Canceled => Style::default().fg(theme.warning),
        DialogState::Completed | DialogState::Registered => Style::default().fg(theme.header),
        _ => Style::default(),
    }
}

/// Resolve an IP-literal host (with optional `:port`) through the name resolver
/// so the From/To columns stay consistent with the Source/Dest columns. FQDN
/// hosts, and IP hosts with no mapping, are returned unchanged.
///
/// # Arguments
///
/// * `host` — host part of a SIP URI: bare IPv4/hostname, bracketed
///   IPv6, either optionally followed by a numeric `:port`.
/// * `resolver` — IP-to-name resolver consulted for a mapping.
/// * `name_mode` — resolution mode; `Off` bypasses resolution entirely.
///
/// # Returns
///
/// The resolved `name[:port]` when the host parses as an IP with a
/// known name; otherwise the input unchanged.
fn resolve_host_label(
    host: &str,
    resolver: &crate::names::NameResolver,
    name_mode: crate::names::NameMode,
) -> String {
    use std::net::IpAddr;
    if name_mode == crate::names::NameMode::Off {
        return host.to_string();
    }
    // Bracketed IPv6: `[addr]` or `[addr]:port`.
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let addr = &rest[..close];
            let suffix = &rest[close + 1..]; // ":5060" or ""
            if let Ok(ip) = addr.parse::<IpAddr>()
                && let Some(name) = resolver.name(ip, name_mode)
            {
                return format!("{name}{suffix}");
            }
        }
        return host.to_string();
    }
    // IPv4 / hostname with an optional numeric `:port`.
    let (addr, suffix) = match host.rsplit_once(':') {
        Some((a, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            (a, format!(":{p}"))
        }
        _ => (host, String::new()),
    };
    if let Ok(ip) = addr.parse::<IpAddr>()
        && let Some(name) = resolver.name(ip, name_mode)
    {
        return format!("{name}{suffix}");
    }
    host.to_string()
}

/// Format a From/To column cell for the given `FromToMode`, resolving
/// IP-literal hosts through the name resolver.
///
/// # Arguments
///
/// * `mode` — user/host combination mode driving the final layout.
/// * `user` — SIP user part, when present.
/// * `host` — SIP host part, when present; resolved via `resolve_host_label`.
/// * `resolver` — IP-to-name resolver.
/// * `name_mode` — resolution mode.
///
/// # Returns
///
/// The formatted cell text; `"-"` when the mode has neither part to show.
fn format_from_to(
    mode: super::FromToMode,
    user: Option<&str>,
    host: Option<&str>,
    resolver: &crate::names::NameResolver,
    name_mode: crate::names::NameMode,
) -> String {
    let resolved = host.map(|h| resolve_host_label(h, resolver, name_mode));
    mode.format(user, resolved.as_deref())
}

// ── Tests ───────────────────────────────────────────────────────────

/// Unit tests for column layout, search matching, display ordering,
/// list-state navigation, and column-visibility round-trips.
#[cfg(test)]
mod tests {
    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// No width ever produces a ZERO-WIDTH column (#151).
    ///
    /// At 60-61 columns the fixed columns plus overhead consumed everything, so
    /// From, To, Source and Destination all resolved to `Length(0)`. They still
    /// cost their `column_spacing`, so about four cells went on invisible
    /// columns and the caller/callee identity vanished with nothing to say it
    /// had. A column that is present and zero wide is the display equivalent of
    /// a count that is present and zero: it reads as an answer.
    ///
    /// `None` drops the column outright — the row loses the header AND reclaims
    /// the spacing — which is why the constraint list is `Option<Constraint>`.
    /// This sweeps every width a terminal can plausibly be, because the defect
    /// lived in a narrow band nobody had modeled rather than at an obvious
    /// boundary.
    #[test]
    fn no_terminal_width_produces_a_zero_width_column() {
        for w in 0u16..=400 {
            for (i, c) in super::compute_column_widths(w).iter().enumerate() {
                if let Some(ratatui::layout::Constraint::Length(n)) = c {
                    assert_ne!(
                        *n, 0,
                        "column {i} is present and zero cells wide at {w} cols -- \
                         drop it (None) instead, so the row reclaims its spacing \
                         and the header does not imply a value that is not there"
                    );
                }
            }
        }
    }

    /// The identity columns come back once the width can pay for them, so the
    /// rule above is not satisfied by simply never showing them.
    #[test]
    fn a_wide_terminal_still_shows_from_and_to() {
        let wide = super::compute_column_widths(120);
        assert!(
            wide[2].is_some() && wide[3].is_some(),
            "From and To must be present at 120 columns: {wide:?}"
        );
        // From and To now stay down to the 40-column floor (the timing and
        // count columns go first), so the width that cannot pay for them is
        // 38, below anything `render_app` draws a call list into.
        let narrow = super::compute_column_widths(38);
        assert!(
            narrow[2].is_none() && narrow[3].is_none(),
            "From and To must be DROPPED at 38 columns, not rendered empty: {narrow:?}"
        );
    }

    use super::*;

    /// The empty call list says what to do, and which case it is in: a live
    /// capture still waiting, a file with no SIP in it, or a view filter that
    /// hides every dialog the store holds (which the old hint reported as
    /// "No SIP dialogs found" over a full capture).
    #[test]
    fn an_empty_list_during_a_load_says_the_file_is_being_read() {
        // Success: the hint names the load and the keys that still work.
        let hint = empty_list_hint(true, 0, true);
        assert!(hint.contains("Reading the file"), "{hint}");
        assert!(hint.contains("F1 shows help, q quits"), "{hint}");
    }

    /// Failure: during a load the hint does not say the file holds no SIP,
    /// nor that a live capture is waiting. It said the first.
    #[test]
    fn an_empty_list_during_a_load_does_not_blame_the_file() {
        for offline in [true, false] {
            let hint = empty_list_hint(offline, 0, true);
            assert!(!hint.contains("may not contain SIP traffic"), "{hint}");
            assert!(!hint.contains("Waiting for SIP traffic"), "{hint}");
        }
    }

    /// Edge: dialogs hidden by the filter are the reason even during a
    /// load, because clearing the filter is what shows them.
    #[test]
    fn hidden_dialogs_are_named_even_during_a_load() {
        let hint = empty_list_hint(true, 2, true);
        assert!(hint.contains("2 dialogs"), "{hint}");
        assert!(hint.contains("F9"), "{hint}");
    }

    /// Edge: a file opened during a live capture is also being read; the
    /// hint says so and not that the capture is waiting.
    #[test]
    fn a_load_during_a_live_capture_says_the_file_is_being_read() {
        let hint = empty_list_hint(false, 0, true);
        assert!(hint.contains("Reading the file"), "{hint}");
    }

    /// Edge: one hidden dialog during a load reads in the singular.
    #[test]
    fn one_hidden_dialog_during_a_load_reads_in_the_singular() {
        let hint = empty_list_hint(true, 1, true);
        assert!(hint.contains("1 dialog is hidden"), "{hint}");
    }

    /// What the call list says while it has no rows, by case.
    #[test]
    fn the_empty_list_hint_names_the_case_and_the_next_step() {
        let live = empty_list_hint(false, 0, false);
        assert!(live.contains("Waiting for SIP traffic"), "{live}");
        assert!(live.contains("F1"), "{live}");
        let file = empty_list_hint(true, 0, false);
        assert!(file.contains("may not contain SIP traffic"), "{file}");
        assert!(file.contains("O opens another file"), "{file}");
        let hidden = empty_list_hint(false, 3, false);
        assert!(hidden.contains("3 dialogs"), "{hidden}");
        assert!(hidden.contains("F9"), "{hidden}");
        assert!(!hidden.contains("No SIP dialogs found"), "{hidden}");
        assert!(
            empty_list_hint(true, 1, false).contains("1 dialog "),
            "singular"
        );
    }

    /// Regression: below 120 cols the Method column was `Length(8)`, which
    /// truncated `SUBSCRIBE` (9 chars) — visible on any 80-119-col terminal
    /// and in the demo recordings.
    ///
    /// NECESSARY BUT NOT SUFFICIENT, and the gap shipped: this assertion has
    /// been green since 2026-07-20 while the homepage Search tab still showed
    /// `SUBSCR`, because a `Constraint` is a request, not a rendered width.
    /// See `column_widths_never_oversubscribe_the_terminal` below for the
    /// invariant that makes the request honest, and
    /// `demo_terminal_renders_every_sip_method_whole` in
    /// `tests/site_journey_test.rs` for what actually reaches the screen.
    /// The header band must never draw text in the terminal's default color
    /// on top of a filled background.
    ///
    /// It did exactly that: `Style::default().bg(theme.header)` with no `.fg`,
    /// so the labels inherited the terminal foreground — light gray on most —
    /// and rendered as gray-on-cyan. Visible in every homepage demo.
    ///
    /// Asserts the CHOICE, and the companion below asserts what reaches the
    /// screen; a style that is right in isolation can still be overdrawn.
    #[test]
    fn a_filled_header_band_always_gets_a_foreground() -> Result<(), TestError> {
        // A filled band must name its own text color.
        for bg in [
            Color::Cyan,
            Color::Blue,
            Color::White,
            Color::Rgb(10, 14, 20),
            Color::Rgb(240, 240, 240),
        ] {
            let fg = header_foreground(bg);
            assert!(
                fg.is_some(),
                "header background {bg:?} left the foreground unset, so the \
                 labels inherit the terminal default and can be illegible"
            );
            assert_ne!(
                fg.ok_or("the header foreground is set")?,
                bg,
                "header foreground equals its background ({bg:?}) — invisible"
            );
        }

        // NO_COLOR: no band, so nothing to contrast with and nothing emitted.
        assert_eq!(
            header_foreground(Color::Reset),
            None,
            "the NO_COLOR theme must emit no header foreground at all"
        );
        Ok(())
    }

    /// Light backgrounds get dark text and dark backgrounds get light text.
    ///
    /// Without this, "set a foreground" is satisfied by always choosing white,
    /// which is unreadable on the light header a user is free to configure.
    #[test]
    fn header_foreground_follows_the_luminance_of_its_background() {
        for dark in [Color::Blue, Color::Black, Color::Rgb(10, 14, 20)] {
            assert_eq!(
                header_foreground(dark),
                Some(Color::White),
                "dark header {dark:?} needs light text"
            );
        }
        for light in [
            Color::White,
            Color::LightYellow,
            Color::Gray,
            Color::Rgb(240, 240, 240),
        ] {
            assert_eq!(
                header_foreground(light),
                Some(Color::Black),
                "light header {light:?} needs dark text"
            );
        }
    }

    /// The header text is whichever of black and white contrasts more with
    /// the band, by the WCAG 2 contrast ratio.
    ///
    /// The rule it replaces compared Rec. 601 luma against 140, which put
    /// white on the default cyan band: a contrast of about 2.9:1, where
    /// black gives about 7.2:1 (#470). This test computes the ratio itself,
    /// from the WCAG 2 definitions of relative luminance and contrast ratio,
    /// for every named ANSI color and a spread of RGB values.
    #[test]
    fn header_foreground_is_the_higher_contrast_of_black_and_white() -> Result<(), TestError> {
        fn channel(c: u8) -> f64 {
            let v = f64::from(c) / 255.0;
            if v <= 0.040_45 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        }
        fn luminance((r, g, b): (u8, u8, u8)) -> f64 {
            0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
        }
        fn ratio(a: f64, b: f64) -> f64 {
            (a.max(b) + 0.05) / (a.min(b) + 0.05)
        }
        let swatches: &[(Color, (u8, u8, u8))] = &[
            (Color::Black, (0, 0, 0)),
            (Color::Red, (170, 0, 0)),
            (Color::Green, (0, 170, 0)),
            (Color::Yellow, (170, 85, 0)),
            (Color::Blue, (0, 0, 170)),
            (Color::Magenta, (170, 0, 170)),
            (Color::Cyan, (0, 170, 170)),
            (Color::Gray, (170, 170, 170)),
            (Color::DarkGray, (85, 85, 85)),
            (Color::LightRed, (255, 85, 85)),
            (Color::LightGreen, (85, 255, 85)),
            (Color::LightYellow, (255, 255, 85)),
            (Color::LightBlue, (85, 85, 255)),
            (Color::LightMagenta, (255, 85, 255)),
            (Color::LightCyan, (85, 255, 255)),
            (Color::White, (255, 255, 255)),
            (Color::Rgb(0, 128, 128), (0, 128, 128)),
            (Color::Rgb(128, 128, 128), (128, 128, 128)),
            (Color::Rgb(255, 0, 0), (255, 0, 0)),
            (Color::Rgb(10, 14, 20), (10, 14, 20)),
        ];
        for &(bg, rgb) in swatches {
            let l = luminance(rgb);
            let (on_black, on_white) = (ratio(l, 0.0), ratio(l, 1.0));
            let want = if on_black >= on_white {
                Color::Black
            } else {
                Color::White
            };
            assert_eq!(
                header_foreground(bg),
                Some(want),
                "{bg:?}: black gives {on_black:.2}:1 and white {on_white:.2}:1"
            );
        }
        assert_eq!(header_foreground(Color::Cyan), Some(Color::Black), "#470");
        Ok(())
    }

    /// Two hosts that differ only in the last octet must not render as the
    /// same string at the demo geometry.
    ///
    /// They did. The address columns get 11 cells at 88 columns, an IPv4
    /// literal needs 15, and ratatui truncates from the RIGHT — so
    /// 203.0.113.145 and 203.0.113.101 both rendered as "203.0.113" and two
    /// different hosts looked like one. On a proxy or an SBC the two legs of a
    /// call differ ONLY in address, which is precisely the comparison the call
    /// list exists to support.
    #[test]
    fn addresses_differing_only_in_the_last_octet_stay_distinguishable() {
        for width in [9usize, 11, 13, 15] {
            let a = elide_middle("203.0.113.145", Some(width));
            let b = elide_middle("203.0.113.101", Some(width));
            assert_ne!(
                a, b,
                "at {width} cells the two hosts render identically as {a:?} — \
                  the distinguishing octet was truncated away"
            );
            assert!(
                a.chars().count() <= width,
                "elided {a:?} is wider than the {width} cells it must fit"
            );
        }
    }

    /// An address that fits is left exactly as it is: no ellipsis, no loss.
    #[test]
    fn an_address_that_fits_is_not_elided() {
        assert_eq!(elide_middle("203.0.113.145", Some(15)), "203.0.113.145");
        assert_eq!(elide_middle("10.0.0.1", Some(11)), "10.0.0.1");
        // No width known (column not laid out): never mangle the value.
        assert_eq!(elide_middle("203.0.113.145", None), "203.0.113.145");
    }

    /// The TAIL is what survives, because that is what differs between hosts
    /// on the same network — the case the call list is read for.
    #[test]
    fn elision_keeps_the_end_of_the_address() {
        let out = elide_middle("203.0.113.145", Some(11));
        assert!(
            out.ends_with("145"),
            "the last octet must survive elision, got {out:?}"
        );
        assert!(
            out.starts_with("203"),
            "the network prefix must remain recognizable, got {out:?}"
        );
    }

    #[test]
    fn method_column_fits_longest_sip_method_below_120_cols() {
        // Longest common SIP methods: SUBSCRIBE(9), REGISTER(8), OPTIONS(7).
        for width in [80u16, 98, 110, 119] {
            let widths = compute_column_widths(width);
            // Index 1 is the Method column (see COLUMN_LABELS order).
            assert!(
                matches!(widths[1], Some(Constraint::Length(w)) if w >= 9),
                "Method column at {width} cols must be >= 9 to fit SUBSCRIBE, \
                 got {:?}",
                widths[1]
            );
        }
    }

    /// Sum the widths of the columns that are actually laid out, and count
    /// them, so a test can charge the right `layout_overhead` for a row that
    /// dropped some columns.
    ///
    /// # Returns
    /// `(sum of laid-out widths, number of laid-out columns)`.
    fn laid_out(widths: &[Option<Constraint>; 11], width: u16) -> Result<(u16, u16), TestError> {
        let mut sum = 0;
        let mut count = 0;
        for c in widths.iter().flatten() {
            match c {
                Constraint::Length(n) => sum += n,
                other => {
                    return Err(format!("non-Length constraint {other:?} at {width} cols").into());
                }
            }
            count += 1;
        }
        Ok((sum, count))
    }

    /// The laid-out columns must never claim more cells than the terminal has.
    ///
    /// This is the gate the 2026-07-20 Method widening needed and did not
    /// get. When the columns over-claim, ratatui rebalances by taking cells
    /// back out of the fixed columns, and Method absorbs the largest share:
    /// the entire 3-cell deficit at 88 cols (Method 9 -> 6) and 4 of the 7
    /// at 80 cols (Method 9 -> 5). So `Length(9)` bought nothing at the
    /// measured 88-column VHS demo terminal — the constraint read 9 and the
    /// screen read `SUBSCR`, and the committed 80-col snapshots recorded
    /// `INVIT`. 34 of the 59 widths in 61..=119 were over-subscribed.
    ///
    /// The overhead is charged per laid-out column, not as a flat 12: a
    /// dropped column returns the spacing cell that followed it as well as
    /// its own width. With the four identity columns dropped, the fixed
    /// seven (51) plus their overhead (8) fit from 59 cols up. This sweep
    /// started there, and below it the row claimed more than the terminal
    /// had: the solver then chose which column to shorten, differently from
    /// run to run. Columns are now dropped whole, in a fixed order, so the
    /// sweep starts at the 40-column floor.
    #[test]
    fn column_widths_never_oversubscribe_the_terminal() -> Result<(), TestError> {
        for width in 40u16..=200 {
            let widths = compute_column_widths(width);
            let (sum, count) = laid_out(&widths, width)?;
            let overhead = layout_overhead(count);
            assert!(
                sum + overhead <= width,
                "at {width} cols the {count} laid-out columns claim {sum} + {overhead} \
                 overhead = {} cells in a {width}-cell row; ratatui charges the {}-cell \
                 deficit back to the fixed columns, Method absorbing the largest share, \
                 so a standard method renders truncated no matter what Length(..) the \
                 Method column asks for. widths: {widths:?}",
                sum + overhead,
                sum + overhead - width,
            );
        }
        Ok(())
    }

    /// Edge case: on narrow terminals the flex pool is too small for two
    /// 11-wide address columns, so the old `.max(11)` floor used to push the
    /// two Source/Destination columns past the shared flex budget. When they
    /// are laid out at all they must never together exceed it.
    #[test]
    fn narrow_layout_address_columns_fit_flex_budget() -> Result<(), TestError> {
        let len = |c: &Option<Constraint>| match c {
            Some(Constraint::Length(n)) => *n,
            _ => 0,
        };
        // Fixed (non-flex) columns in the narrow layout: #, Method, State,
        // Msgs, Date, PDD, Duration (indices 0,1,6,7,8,9,10).
        const FIXED_COLS: [usize; 7] = [0, 1, 6, 7, 8, 9, 10];
        // Widths spanning the narrow branch, including ones where the old
        // `.max(11)` floor overflowed the pool (61..=82).
        for width in [61u16, 66, 70, 72, 78, 80, 82, 83, 90, 119] {
            let widths = compute_column_widths(width);
            let (_, count) = laid_out(&widths, width)?;
            let fixed_sum: u16 = FIXED_COLS.iter().map(|&i| len(&widths[i])).sum();
            let flex = width.saturating_sub(fixed_sum + layout_overhead(count));
            // Indices 4 and 5 are Source/Destination.
            let addr_sum = len(&widths[4]) + len(&widths[5]);
            assert!(
                addr_sum <= flex,
                "at {width} cols the address columns ({addr_sum}) must fit the \
                 flex budget ({flex}), got widths {:?}",
                widths
            );
        }
        Ok(())
    }

    /// No column is ever laid out at a width it cannot say anything in.
    ///
    /// This is the invariant behind ticket #151. The layout used to satisfy
    /// its own arithmetic by handing the identity columns whatever was left,
    /// including nothing: measured over the reachable range, Source and
    /// Destination were `Length(0)` at EVERY width from the 40-column floor
    /// through 70, From was 0 through 62 and To through 61, and all four sat
    /// between 1 and 6 cells up to 82. ratatui draws a `Length(0)` column as
    /// a header cell of no width — an invisible column that still costs the
    /// spacing cell after it.
    ///
    /// A column that cannot reach its minimum must therefore be absent
    /// (`None`), never present-but-empty. The sweep starts at the layout's
    /// own floor (`render_app`'s `MIN_WIDTH`, 40) because that is the
    /// narrowest terminal the TUI will draw a call list into at all.
    #[test]
    fn no_laid_out_column_is_narrower_than_it_can_legibly_show() {
        for width in 40u16..=200 {
            let widths = compute_column_widths(width);
            for (i, c) in widths.iter().enumerate() {
                let Some(Constraint::Length(w)) = c else {
                    continue;
                };
                let min = match i {
                    2 | 3 => MIN_IDENTITY_WIDTH,
                    4 | 5 => MIN_ADDRESS_WIDTH,
                    // Fixed columns are constants at each breakpoint; they are
                    // never zero, and this arm keeps that true if one changes.
                    _ => 1,
                };
                assert!(
                    *w >= min,
                    "at {width} cols the {} column is laid out {w} cells wide, below \
                     the {min} it needs to show anything; ratatui will draw its header \
                     over an empty sliver and still charge a spacing cell for it. The \
                     column must be dropped instead. widths: {widths:?}",
                    COLUMN_LABELS[i],
                );
            }
        }
    }

    /// The measured widths at which each identity pair appears, so a future
    /// change to the fixed columns or the minimums cannot move the
    /// breakpoints silently.
    ///
    /// These are not the ticket's estimate. #151 said "below ~62 columns",
    /// which is where the To column stopped being exactly zero; the address
    /// columns were zero up to 70 and illegible up to 82.
    ///
    /// Each breakpoint moved one column right on 2026-09-22, when the index
    /// column grew a cell to put a space between the checkbox and the number
    /// (`[ ] 1`, which read as `[ ]1`).
    #[test]
    fn every_laid_out_fixed_column_holds_its_whole_header() {
        // Success: at every width the fixed columns are at least as wide as
        // their header label. Duration was 7 cells below 120 columns, so its
        // 8-letter header drew as "Duratio".
        for width in 40u16..=200 {
            let widths = compute_column_widths(width);
            for i in [1usize, 6, 7, 9, 10] {
                let Some(Constraint::Length(w)) = widths[i] else {
                    continue;
                };
                assert!(
                    usize::from(w) >= COLUMN_LABELS[i].len(),
                    "at {width} cols the {} column is {w} cells",
                    COLUMN_LABELS[i]
                );
            }
        }
    }

    /// Edge: the Duration column is 8 cells on both sides of the 120-column
    /// breakpoint.
    #[test]
    fn the_duration_column_is_eight_cells_at_both_breakpoints() {
        for width in [80u16, 119, 120] {
            assert_eq!(
                compute_column_widths(width)[10],
                Some(Constraint::Length(8)),
                "at {width} cols"
            );
        }
    }

    /// The narrowest width at which each column is laid out, by index in
    /// `ALL_COLUMNS` order. `#`, Method, From, To and State are never
    /// dropped at or above the 40-column floor.
    const FIRST_WIDTH: [u16; 11] = [40, 40, 40, 40, 85, 85, 40, 44, 60, 51, 69];

    /// Success: each column is laid out from its documented width up and at
    /// no narrower width, so a column that is dropped never comes back on a
    /// narrower terminal.
    #[test]
    fn each_column_is_laid_out_exactly_from_its_documented_width() {
        for width in 40u16..=200 {
            let widths = compute_column_widths(width);
            for (i, first) in FIRST_WIDTH.iter().enumerate() {
                assert_eq!(
                    widths[i].is_some(),
                    width >= *first,
                    "the {} column at {width} cols (laid out from {first})",
                    COLUMN_LABELS[i]
                );
            }
        }
    }

    /// Success: From and To are laid out at every width from the floor up,
    /// each at least as wide as the shortest identity. They were dropped
    /// below 69 columns, before any timing column.
    #[test]
    fn from_and_to_are_laid_out_at_every_width_from_the_floor() {
        for width in 40u16..=200 {
            let widths = compute_column_widths(width);
            for i in [2usize, 3] {
                // An absent column counts as zero cells, below any minimum.
                let w = match widths[i] {
                    Some(Constraint::Length(w)) => w,
                    _ => 0,
                };
                assert!(
                    w >= MIN_IDENTITY_WIDTH,
                    "the {} column is {w} cells at {width} cols (0 is absent)",
                    COLUMN_LABELS[i]
                );
            }
        }
    }

    /// Edge: the columns go in the documented order as the terminal
    /// narrows: Duration, then the timing column, then PDD, then Msgs.
    #[test]
    fn narrow_columns_are_dropped_in_the_documented_order() {
        let dropped_at = |i: usize| {
            (40u16..=200)
                .rev()
                .find(|w| compute_column_widths(*w)[i].is_none())
                .unwrap_or(0)
        };
        let (duration, date, pdd, msgs) =
            (dropped_at(10), dropped_at(8), dropped_at(9), dropped_at(7));
        assert!(
            duration > date && date > pdd && pdd > msgs,
            "Duration goes at {duration}, the timing column at {date}, PDD at {pdd}, Msgs at {msgs}"
        );
    }

    /// Failure: below 39 columns, narrower than `render_app` ever draws a
    /// call list (its floor is 40), From and To are absent and the three
    /// columns that are never dropped are still laid out. Nothing panics
    /// down to zero.
    #[test]
    fn below_the_floor_only_the_three_kept_columns_are_laid_out() {
        for width in 0u16..39 {
            let widths = compute_column_widths(width);
            for i in 0..11 {
                assert_eq!(
                    widths[i].is_some(),
                    matches!(i, 0 | 1 | 6),
                    "the {} column at {width} cols",
                    COLUMN_LABELS[i]
                );
            }
        }
    }

    /// The allocation-free search must match exactly what
    /// `to_ascii_lowercase().contains()` matched: ASCII case folding only,
    /// empty needle always matches, non-ASCII bytes compared verbatim.
    #[test]
    fn contains_ignore_ascii_case_matches_like_lowercased_contains() {
        assert!(contains_ignore_ascii_case(b"INVITE sip:Bob@x", "invite"));
        assert!(contains_ignore_ascii_case(b"abcDEF", "cde"));
        assert!(contains_ignore_ascii_case(b"abcDEF", "CDE"));
        assert!(!contains_ignore_ascii_case(b"abc", "abcd"));
        assert!(!contains_ignore_ascii_case(b"", "x"));
        assert!(contains_ignore_ascii_case(b"", ""));
        assert!(contains_ignore_ascii_case(b"x", ""));
        // needle at the very end
        assert!(contains_ignore_ascii_case(b"Call-ID: ABC", "abc"));
        // digits/punctuation fold to themselves
        assert!(contains_ignore_ascii_case(b"CSeq: 42 INVITE", "42 inv"));
        // non-ASCII bytes are compared verbatim (ASCII folding only)
        assert!(contains_ignore_ascii_case("Ünicode".as_bytes(), "nicode"));
        assert!(!contains_ignore_ascii_case("Ünicode".as_bytes(), "ünicode"));
    }
    use crate::names::{NameMode, NameResolver};
    use std::net::IpAddr;

    // ── dialog_matches_search: exhaustive field + adversarial coverage ──

    /// Build a dialog whose searchable fields are all distinct, so each
    /// test proves WHICH field matched.
    fn searchable_dialog(
        method: &str,
        call_id: &str,
        from: &str,
        to: &str,
    ) -> Result<crate::sip::dialog::SipDialog, TestError> {
        let raw = crate::test_utils::build_sip_message(
            &format!("{method} sip:{to}@example.com SIP/2.0"),
            &[
                &format!("From: <sip:{from}@example.com>;tag=t1"),
                &format!("To: <sip:{to}@example.com>"),
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: 7 {method}"),
                "User-Agent: NeedleInBody/9.9",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = crate::sip::parser::parse_sip(
            &raw,
            chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 7, 7, 8, 45, 0)
                .single()
                .ok_or("the timestamp is a single valid UTC instant")?,
            "192.0.2.10".parse()?,
            "198.51.100.20".parse()?,
            5060,
            5062,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("parse: {e:?}"))?;
        Ok(crate::sip::dialog::SipDialog::new(&msg).ok_or("dialog")?)
    }

    /// Each field the call list displays (plus the raw body) is reachable
    /// by search: one positive assertion per field.
    #[test]
    fn search_matches_every_displayed_field() -> Result<(), TestError> {
        let d = searchable_dialog("OPTIONS", "cid-xyz@host", "alice", "bob")?;
        // One assertion per field the call list displays.
        assert!(dialog_matches_search(&d, "cid-xyz")); // Call-ID
        assert!(dialog_matches_search(&d, "options")); // method, folded
        assert!(dialog_matches_search(&d, "alice")); // From user
        assert!(dialog_matches_search(&d, "bob")); // To user
        assert!(dialog_matches_search(&d, "192.0.2.10")); // source addr
        assert!(dialog_matches_search(&d, "198.51.100.20")); // dest addr
        assert!(dialog_matches_search(&d, "needleinbody")); // raw body, folded
        // State string ("Completed"/"Trying"/... per state_display_str).
        let state = state_display_str(d.state()).to_ascii_lowercase();
        assert!(dialog_matches_search(&d, &state));
        Ok(())
    }

    /// A search pass allocates nothing, whether the query could match an
    /// address or not.
    ///
    /// `dialog_matches_search` runs once per dialog per keystroke, and every
    /// field but the two addresses was already compared in place. The
    /// addresses were formatted with `to_string()` for each dialog on each
    /// pass: two allocations per dialog, and about 40% of the
    /// `tui_derived/displayed_10k_search_miss` bench in integer formatting.
    #[test]
    fn a_search_pass_allocates_nothing() -> Result<(), TestError> {
        let d = searchable_dialog("OPTIONS", "cid-1@host", "alice", "bob")?;
        for (query, expected) in [
            ("zzz-no-such-string", false),
            ("10.9.8", false),
            ("192.0.2.1", true),
            ("51.100.2", true),
            ("2001:db8", false),
        ] {
            let (allocations, matched) =
                crate::test_alloc::allocations_during(|| dialog_matches_search(&d, query));
            assert_eq!(
                matched, expected,
                "{query:?} against 192.0.2.10 -> 198.51.100.20"
            );
            assert_eq!(
                allocations, 0,
                "searching {query:?} allocated {allocations} time(s); the addresses must be \
                 compared without building a String"
            );
        }
        Ok(())
    }

    /// The address test answers exactly what `addr.to_string().contains(q)`
    /// answers: on every substring of each edge-case address's text, on
    /// needles that cannot occur in it, and on a deterministic sweep of
    /// addresses and short needles.
    #[test]
    fn the_address_test_agrees_with_the_formatted_text() -> Result<(), TestError> {
        let mut addrs: Vec<IpAddr> = [
            "0.0.0.0",
            "255.255.255.255",
            "192.0.2.10",
            "::",
            "::1",
            "::ffff:192.0.2.1",
            "2001:db8::",
            "2001:db8:1:2:3:4:5:6",
            "fe80::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ]
        .iter()
        .map(|s| s.parse())
        .collect::<Result<_, _>>()?;
        // A fixed linear congruential sequence: the same addresses every run.
        let mut x: u128 = 0x2545_f491_4f6c_dd1d;
        for _ in 0..2000 {
            x = x
                .wrapping_mul(0x5851_f42d_4c95_7f2d_1405_7b7e_f767_814f)
                .wrapping_add(1);
            addrs.push(IpAddr::V4(std::net::Ipv4Addr::from((x >> 96) as u32)));
            addrs.push(IpAddr::V6(std::net::Ipv6Addr::from(x)));
            // Runs of zero groups, so the `::` compression is exercised.
            let zeroed = x & !(0xffff_ffff_u128 << (16 * (x % 7) as u32));
            addrs.push(IpAddr::V6(std::net::Ipv6Addr::from(zeroed)));
        }
        let alphabet = b"0123456789abcdefABCDEF:.%[]x ";
        for addr in &addrs {
            let text = addr.to_string();
            let mut needles: Vec<String> = Vec::new();
            for i in 0..text.len() {
                for j in i..=text.len() {
                    needles.push(text[i..j].to_string());
                }
            }
            needles.push(format!("{text}0"));
            needles.push("a".repeat(64));
            for k in 0..40usize {
                let len = 1 + k % 6;
                let needle: String = (0..len)
                    .map(|p| char::from(alphabet[(k * 7 + p * 13 + text.len()) % alphabet.len()]))
                    .collect();
                needles.push(needle);
            }
            for needle in &needles {
                assert_eq!(
                    ip_text_contains(*addr, needle),
                    text.contains(needle.as_str()),
                    "{addr} ({text:?}) and needle {needle:?}"
                );
            }
        }
        Ok(())
    }

    /// The short cut that skips writing an address out says "cannot occur"
    /// exactly for needles with a byte the address's text never holds.
    ///
    /// Tested on its own because skipping it changes no answer and no
    /// allocation count, only the time a pass takes, which only the
    /// `tui_derived` bench can see (`displayed_10k_search_miss` and
    /// `displayed_10k_search_addr_miss`).
    #[test]
    fn the_short_cut_rejects_only_bytes_the_text_never_holds() -> Result<(), TestError> {
        let v4: IpAddr = "203.0.113.255".parse()?;
        let v6: IpAddr = "2001:db8::abcd:ef01".parse()?;
        for (addr, text) in [(v4, v4.to_string()), (v6, v6.to_string())] {
            for i in 0..text.len() {
                for j in i..=text.len() {
                    assert!(
                        addr_text_may_contain(addr, &text.as_bytes()[i..j]),
                        "{:?} occurs in {text:?}, so it must not be ruled out",
                        &text[i..j]
                    );
                }
            }
        }
        assert!(
            addr_text_may_contain(v6, b"::ffff:192.0.2.1"),
            "an IPv4-mapped tail"
        );
        for needle in ["a", "f", ":", "1a", "x", "%", " ", "Z"] {
            assert!(
                !addr_text_may_contain(v4, needle.as_bytes()),
                "IPv4 text holds only digits and dots, never {needle:?}"
            );
        }
        for needle in ["g", "A", "F", "%", "[", "x", " ", "z9"] {
            assert!(
                !addr_text_may_contain(v6, needle.as_bytes()),
                "IPv6 text holds only digits, lowercase hex, colons and dots, never {needle:?}"
            );
        }
        Ok(())
    }

    /// Absent needles never match, the empty query matches everything, and
    /// an over-long query returns false without panicking.
    #[test]
    fn search_no_match_and_empty_query() -> Result<(), TestError> {
        let d = searchable_dialog("OPTIONS", "cid-1@host", "alice", "bob")?;
        assert!(!dialog_matches_search(&d, "zzz-not-present"));
        // Empty query matches everything (no narrowing).
        assert!(dialog_matches_search(&d, ""));
        // Longer than any field: must not panic, must not match.
        let long = "x".repeat(10_000);
        assert!(!dialog_matches_search(&d, &long));
        Ok(())
    }

    /// Mixed-case fields match lower- and upper-case queries alike (ASCII
    /// folding in both directions).
    #[test]
    fn search_is_ascii_case_insensitive_both_directions() -> Result<(), TestError> {
        let d = searchable_dialog("INVITE", "MiXeD-CaSe@Host", "Alice", "BOB")?;
        assert!(dialog_matches_search(&d, "mixed-case"));
        assert!(dialog_matches_search(&d, "MIXED-CASE"));
        assert!(dialog_matches_search(&d, "alice"));
        assert!(dialog_matches_search(&d, "ALICE"));
        assert!(dialog_matches_search(&d, "bob"));
        Ok(())
    }

    /// Regex metacharacters, control bytes, and RTL/NUL sequences are
    /// treated as literal substrings — never interpreted, never panicking.
    #[test]
    fn search_adversarial_inputs_never_panic() -> Result<(), TestError> {
        let d = searchable_dialog("INVITE", "adv@host", "a", "b")?;
        // Backslashes, regex metacharacters, quotes: plain substring
        // semantics, no interpretation, no panic.
        for q in [
            "\\", "\\\\", ".*", "[", "(", ")", "'", "\"", "%s", "\r\n", "\t", "\u{0}", "a\u{0}b",
            "é", "☎", "\u{202e}",
        ] {
            let _ = dialog_matches_search(&d, q);
        }
        // A metacharacter that IS in the message matches literally.
        assert!(dialog_matches_search(&d, "sip:b@example.com"));
        // Backslash present in the raw body is found literally.
        let d2 = searchable_dialog("INVITE", "back\\slash@host", "a", "b")?;
        assert!(dialog_matches_search(&d2, "back\\slash"));
        Ok(())
    }

    /// Raw bodies are scanned as bytes: needles surrounded by NUL and
    /// invalid UTF-8 are still found, absent ones are not.
    #[test]
    fn search_scans_raw_bytes_with_embedded_nul_and_invalid_utf8() -> Result<(), TestError> {
        let mut d = searchable_dialog("INVITE", "nul@host", "a", "b")?;
        // Simulate a body carrying NUL and invalid UTF-8 around a needle.
        let mut raw = d.messages[0].raw.to_vec();
        raw.extend_from_slice(b"\x00\xff\xfeHIDDEN-NEEDLE\x00\xff");
        d.messages[0].raw = raw.into();
        assert!(dialog_matches_search(&d, "hidden-needle"));
        assert!(!dialog_matches_search(&d, "absent-needle"));
        Ok(())
    }

    // ── displayed_dialogs: filter ∩ search interplay ────────────────────

    /// Store with 3 OPTIONS + 2 INVITE dialogs with distinct users.
    fn mixed_store() -> Result<DialogStore, TestError> {
        let mut store = DialogStore::new(100, false);
        let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 7, 7, 8, 45, 0)
            .single()
            .ok_or("the timestamp is a single valid UTC instant")?;
        for (i, (method, from)) in [
            ("OPTIONS", "sipsak"),
            ("OPTIONS", "sipsak"),
            ("OPTIONS", "probe"),
            ("INVITE", "alice559"),
            ("INVITE", "carol"),
        ]
        .iter()
        .enumerate()
        {
            let raw = crate::test_utils::build_sip_message(
                &format!("{method} sip:dest@example.com SIP/2.0"),
                &[
                    &format!("From: <sip:{from}@example.com>;tag=t{i}"),
                    "To: <sip:dest@example.com>",
                    &format!("Call-ID: mix-{i}@test"),
                    &format!("CSeq: 1 {method}"),
                    "Content-Length: 0",
                ],
                b"",
            );
            let msg = crate::sip::parser::parse_sip(
                &raw,
                ts + chrono::TimeDelta::seconds(i as i64),
                "192.0.2.10".parse()?,
                "198.51.100.20".parse()?,
                5060,
                5060,
                crate::net::TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?;
            store.process_message(msg);
        }
        Ok(store)
    }

    /// A dialog's number is given once, when it is first seen: an update does
    /// not change it, eviction of older dialogs does not shift it, and after a
    /// clear the next dialog takes the next number, never one already shown.
    #[test]
    fn a_dialog_keeps_its_number_through_updates_eviction_and_clear() -> Result<(), TestError> {
        let mut store = DialogStore::new(2, true);
        let ts = chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 7, 7, 8, 45, 0)
            .single()
            .ok_or("the timestamp is a single valid UTC instant")?;
        let send = |store: &mut DialogStore, cid: &str, cseq: u32| -> Result<(), TestError> {
            let raw = crate::test_utils::build_sip_message(
                "REGISTER sip:example.com SIP/2.0",
                &[
                    "From: <sip:9004@example.com>;tag=t",
                    "To: <sip:9004@example.com>",
                    &format!("Call-ID: {cid}"),
                    &format!("CSeq: {cseq} REGISTER"),
                    "Content-Length: 0",
                ],
                b"",
            );
            let msg = crate::sip::parser::parse_sip(
                &raw,
                ts + chrono::TimeDelta::seconds(cseq.into()),
                "192.0.2.10".parse()?,
                "198.51.100.20".parse()?,
                5060,
                5060,
                crate::net::TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?;
            store.process_message(msg);
            Ok(())
        };
        let numbers = |store: &DialogStore| -> Vec<(String, u64)> {
            store
                .iter()
                .map(|d| (d.call_id.clone(), d.number))
                .collect()
        };
        send(&mut store, "a@h", 1)?;
        send(&mut store, "b@h", 2)?;
        send(&mut store, "a@h", 3)?; // a re-REGISTER
        assert_eq!(
            numbers(&store),
            [("a@h".into(), 1), ("b@h".into(), 2)],
            "an update keeps the dialog's number"
        );
        send(&mut store, "c@h", 4)?; // evicts a@h
        assert_eq!(
            numbers(&store),
            [("b@h".into(), 2), ("c@h".into(), 3)],
            "eviction renumbers nothing; the new dialog takes the next number"
        );
        store.clear();
        send(&mut store, "d@h", 5)?;
        assert_eq!(
            numbers(&store),
            [("d@h".into(), 4)],
            "clear does not restart the numbering"
        );
        Ok(())
    }

    /// Filter and search narrow independently and intersect: filter-only,
    /// search-only, both, and disjoint combinations all yield the expected
    /// row counts.
    #[test]
    fn displayed_dialogs_filter_and_search_intersect() -> Result<(), TestError> {
        let store = mixed_store()?;
        let all = displayed_dialogs(&store, None, None, None, "", SortColumn::Index, true);
        assert_eq!(all.len(), 5);

        // The field incident's expression matches everything here.
        let f = crate::sip::dsl::FilterExpr::parse("(method == 'OPTIONS' OR method == 'INVITE')")?;
        assert_eq!(
            displayed_dialogs(&store, Some(&f), None, None, "", SortColumn::Index, true).len(),
            5
        );
        // Search alone.
        assert_eq!(
            displayed_dialogs(&store, None, None, None, "sipsak", SortColumn::Index, true).len(),
            2
        );
        assert_eq!(
            displayed_dialogs(&store, None, None, None, "559", SortColumn::Index, true).len(),
            1
        );
        // Filter ∩ search: the invisible-narrowing composition from the
        // field incident.
        assert_eq!(
            displayed_dialogs(&store, Some(&f), None, None, "559", SortColumn::Index, true).len(),
            1
        );
        // A method-restricted filter composes with search on another field.
        let inv = crate::sip::dsl::FilterExpr::parse("method == 'INVITE'")?;
        assert_eq!(
            displayed_dialogs(
                &store,
                Some(&inv),
                None,
                None,
                "carol",
                SortColumn::Index,
                true
            )
            .len(),
            1
        );
        // Disjoint filter and search: empty, not an error.
        assert_eq!(
            displayed_dialogs(
                &store,
                Some(&inv),
                None,
                None,
                "sipsak",
                SortColumn::Index,
                true
            )
            .len(),
            0
        );
        Ok(())
    }

    /// The time window hides dialogs outside `[after, before)`, the upper bound
    /// exclusive — the TUI's half of the rule REST `/v1/dialogs` and the MCP
    /// `search_by_time` tool share, applied through `cursor::in_time_window`.
    /// `mixed_store`'s five dialogs open one second apart from 08:45:00Z.
    #[test]
    fn displayed_dialogs_time_window_is_half_open() -> Result<(), TestError> {
        let store = mixed_store()?;
        let at = |s: u32| {
            chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 7, 7, 8, 45, s)
                .single()
                .ok_or("the timestamp is a single valid UTC instant")
        };
        // No bounds: all five.
        assert_eq!(
            displayed_dialogs(&store, None, None, None, "", SortColumn::Index, true).len(),
            5
        );
        // [08:45:01, 08:45:04): lower inclusive, upper exclusive — admits :01,
        // :02, :03, and excludes both :00 (below) and the :04 boundary.
        assert_eq!(
            displayed_dialogs(
                &store,
                None,
                Some(at(1)?),
                Some(at(4)?),
                "",
                SortColumn::Index,
                true
            )
            .len(),
            3,
            "half-open window admits :01/:02/:03; excludes :00 and the :04 boundary"
        );
        // A lower bound alone is inclusive at its own instant.
        assert_eq!(
            displayed_dialogs(
                &store,
                None,
                Some(at(4)?),
                None,
                "",
                SortColumn::Index,
                true
            )
            .len(),
            1,
            "after == the last dialog's instant still admits it"
        );
        Ok(())
    }

    /// Adversarial search queries (escapes, quotes, NUL, unbalanced
    /// parens) run through the full display pipeline without panicking.
    #[test]
    fn displayed_dialogs_search_never_errors_on_adversarial_queries() -> Result<(), TestError> {
        let store = mixed_store()?;
        for q in ["\\", "'", "\u{0}", ".*", "((((", "559 ", " ", "\u{202e}"] {
            // Must not panic; result count is whatever literally matches.
            let _ = displayed_dialogs(&store, None, None, None, q, SortColumn::Index, true);
        }
        Ok(())
    }

    /// Duration formatting switches units at 1 s and 60 s boundaries
    /// (ms → decimal seconds → minutes+seconds).
    #[test]
    fn format_duration_ms_scales_units() {
        assert_eq!(format_duration_ms(0), "0ms");
        assert_eq!(format_duration_ms(850), "850ms");
        assert_eq!(format_duration_ms(1_000), "1.0s");
        assert_eq!(format_duration_ms(12_340), "12.3s");
        assert_eq!(format_duration_ms(59_999), "60.0s");
        assert_eq!(format_duration_ms(60_000), "1m0s");
        assert_eq!(format_duration_ms(61_500), "1m1s");
        assert_eq!(format_duration_ms(3_298_856), "54m58s");
    }

    /// Default From/To mode prefers the user, falls back to host[:port]
    /// when the user is missing, and shows a dash when both are absent.
    #[test]
    fn format_from_to_shows_host_when_user_missing() {
        let r = NameResolver::new();
        // Default mode: username present wins.
        assert_eq!(
            format_from_to(
                super::super::FromToMode::Default,
                Some("1001"),
                Some("pbx.example:5060"),
                &r,
                NameMode::Off
            ),
            "1001"
        );
        // Default mode: no username → host[:port] instead of a bare dash.
        assert_eq!(
            format_from_to(
                super::super::FromToMode::Default,
                None,
                Some("pbx.example:5060"),
                &r,
                NameMode::Off
            ),
            "pbx.example:5060"
        );
        // No user and no host → dash.
        assert_eq!(
            format_from_to(
                super::super::FromToMode::Default,
                None,
                None,
                &r,
                NameMode::Off
            ),
            "-"
        );
    }

    /// UserHostPort mode joins user and a bracketed IPv6 host into one
    /// long string without panicking (truncation is left to ratatui).
    #[test]
    fn format_from_to_user_host_combines_long_value() {
        let r = NameResolver::new();
        // UserHostPort with a bracketed IPv6 host must build a single long
        // string without panicking (column truncation is ratatui's job).
        let out = format_from_to(
            super::super::FromToMode::UserHostPort,
            Some("1001"),
            Some("[2001:db8::1]:5060"),
            &r,
            NameMode::Off,
        );
        assert_eq!(out, "1001@[2001:db8::1]:5060");
    }

    /// IPv4 literals resolve to names with the port suffix preserved;
    /// Off mode, unmapped IPs, and FQDNs pass through unchanged.
    #[test]
    fn resolve_host_label_maps_ip_literals_preserving_port() -> Result<(), TestError> {
        let r = NameResolver::new();
        r.set_manual("10.0.0.7".parse::<IpAddr>()?, "sbc-edge".to_string());
        // IPv4 with port → name + port.
        assert_eq!(
            resolve_host_label("10.0.0.7:5060", &r, NameMode::Names),
            "sbc-edge:5060"
        );
        // IPv4 no port → bare name.
        assert_eq!(
            resolve_host_label("10.0.0.7", &r, NameMode::Names),
            "sbc-edge"
        );
        // Off mode → never resolves.
        assert_eq!(
            resolve_host_label("10.0.0.7", &r, NameMode::Off),
            "10.0.0.7"
        );
        // Unmapped IP → unchanged.
        assert_eq!(
            resolve_host_label("10.0.0.99:5060", &r, NameMode::Names),
            "10.0.0.99:5060"
        );
        // FQDN host → never touched.
        assert_eq!(
            resolve_host_label("pbx.example:5060", &r, NameMode::Names),
            "pbx.example:5060"
        );
        Ok(())
    }

    /// Bracketed IPv6 hosts resolve to names, with and without a port.
    #[test]
    fn resolve_host_label_maps_bracketed_ipv6() -> Result<(), TestError> {
        let r = NameResolver::new();
        r.set_manual("2001:db8::1".parse::<IpAddr>()?, "core6".to_string());
        assert_eq!(
            resolve_host_label("[2001:db8::1]:5060", &r, NameMode::Names),
            "core6:5060"
        );
        assert_eq!(
            resolve_host_label("[2001:db8::1]", &r, NameMode::Names),
            "core6"
        );
        Ok(())
    }

    /// Moving up from row 0 stays at row 0 (no underflow).
    #[test]
    fn call_list_state_move_up_from_zero_stays() {
        let mut state = CallListState::new();
        state.move_up();
        assert_eq!(state.selected(), 0);
    }

    /// Moving down with room advances the selection by one.
    #[test]
    fn call_list_state_move_down_increments() {
        let mut state = CallListState::new();
        state.move_down(10);
        assert_eq!(state.selected(), 1);
    }

    /// Moving down at the last row of a one-item list stays put.
    #[test]
    fn call_list_state_move_down_clamps() {
        let mut state = CallListState::new();
        state.move_down(1); // only 1 item, already at 0
        assert_eq!(state.selected(), 0);
    }

    /// `move_to_bottom` selects the last row of the list.
    #[test]
    fn call_list_state_move_to_bottom() {
        let mut state = CallListState::new();
        state.move_to_bottom(50);
        assert_eq!(state.selected(), 49);
    }

    /// Page-down advances the selection by 20 rows.
    #[test]
    fn call_list_state_page_down() {
        let mut state = CallListState::new();
        state.page_down(100);
        assert_eq!(state.selected(), 20);
    }

    /// Page-up moves the selection back by 20 rows from the bottom.
    #[test]
    fn call_list_state_page_up() {
        let mut state = CallListState::new();
        state.move_to_bottom(100);
        state.page_up();
        assert_eq!(state.selected(), 79);
    }

    /// Toggling the same Call-ID twice checks then unchecks it.
    #[test]
    fn call_list_state_toggle_selection() {
        let mut state = CallListState::new();
        assert!(state.selected_rows.is_empty());
        state.toggle_selection("call-1@test");
        assert!(state.selected_rows.contains("call-1@test"));
        assert_eq!(state.selected_rows.len(), 1);
        state.toggle_selection("call-1@test");
        assert!(state.selected_rows.is_empty());
    }

    /// Setting a new sort column starts ascending; setting the same
    /// column again flips the direction.
    #[test]
    fn sort_column_toggle() {
        let mut state = CallListState::new();
        assert_eq!(state.sort_column(), SortColumn::Index);
        assert!(state.sort_ascending());

        state.set_sort(SortColumn::Method);
        assert_eq!(state.sort_column(), SortColumn::Method);
        assert!(state.sort_ascending());

        // Same column again toggles direction
        state.set_sort(SortColumn::Method);
        assert!(!state.sort_ascending());
    }

    /// State labels map to their expected short display strings.
    #[test]
    fn format_state_strings() {
        assert_eq!(state_display_str(&DialogState::Trying), "Trying");
        assert_eq!(state_display_str(&DialogState::InCall), "InCall");
        assert_eq!(state_display_str(&DialogState::Failed), "FAILED");
        assert_eq!(state_display_str(&DialogState::Completed), "Completed");
    }

    /// A fresh state reports every column label as visible.
    #[test]
    fn visible_column_names_default_is_all() {
        let state = CallListState::new();
        assert_eq!(state.visible_column_names(), COLUMN_LABELS.to_vec());
    }

    /// Hiding columns removes exactly their labels while preserving
    /// display order for the rest.
    #[test]
    fn visible_column_names_subset_in_order() {
        let mut state = CallListState::new();
        // Hide "Method" (idx 1) and "Date" (idx 8); the rest stay in order.
        state.visible_columns[1] = false;
        state.visible_columns[8] = false;
        let names = state.visible_column_names();
        assert!(!names.contains(&"Method".to_string()));
        assert!(!names.contains(&"Date".to_string()));
        assert_eq!(names.first().map(String::as_str), Some("#"));
        assert_eq!(names.last().map(String::as_str), Some("Duration"));
        assert_eq!(names.len(), 9);
    }

    /// With every column hidden the visible-name list is empty.
    #[test]
    fn visible_column_names_none_visible_is_empty() {
        let mut state = CallListState::new();
        state.visible_columns = [false; 11];
        assert!(state.visible_column_names().is_empty());
    }

    /// Getter output re-applies to an identical visibility set — the
    /// contract the save-then-reload config path relies on.
    #[test]
    fn visible_column_names_round_trips_through_apply() {
        // Names produced by the getter re-apply to the same visibility set —
        // the exact contract the save→reload path relies on.
        let mut state = CallListState::new();
        state.visible_columns[2] = false; // hide "From"
        state.visible_columns[5] = false; // hide "Destination"
        let names = state.visible_column_names();

        let mut reloaded = CallListState::new();
        reloaded.apply_visible_columns(&names);
        assert_eq!(reloaded.visible_columns, state.visible_columns);
    }

    /// A call gets a mark for bad audio with the limit it reached, for a
    /// signaling finding with its headline, and none without a fault.
    ///
    /// Tested through `call_mark` rather than by rendering a frame: what this
    /// owes verifying is the sentence behind the glyph. The snapshot suite
    /// covers the drawing.
    #[test]
    fn a_call_mark_names_the_fault() -> Result<(), TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        use std::net::{IpAddr, Ipv4Addr};

        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let ts = chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("valid timestamp")?;
        let msg = |raw: &str| {
            parse_sip(
                raw.replace('\n', "\r\n").as_bytes(),
                ts,
                ip,
                ip,
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("fixture parses: {e:?}"))
        };

        let invite = msg("INVITE sip:b@example.com SIP/2.0\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1\n\
             From: <sip:a@example.com>;tag=1\n\
             To: <sip:b@example.com>\n\
             Call-ID: marker@example.com\n\
             CSeq: 1 INVITE\n\
             Content-Length: 0\n\n")?;
        let mut dialog = crate::sip::dialog::SipDialog::new(&invite).ok_or("should create")?;

        let mark = |dialog: &crate::sip::dialog::SipDialog,
                    streams: &[&crate::rtp::stream::RtpStream]| {
            call_mark(
                dialog,
                streams,
                crate::rtp::diagnosis::CaptureMedia::Observed,
                &crate::sip::dsl::AliasThresholds::default(),
            )
        };
        // A lone INVITE has nothing wrong with it.
        assert_eq!(mark(&dialog, &[]), None, "a lone INVITE has no mark");

        // The caller sent it four times and nobody answered: no reason of
        // `--problems`, but a signaling finding.
        let mut unanswered = crate::sip::dialog::SipDialog::new(&invite).ok_or("should create")?;
        for n in 1..4 {
            let mut again = invite.clone();
            again.timestamp += chrono::TimeDelta::seconds(n);
            again.is_retransmission = true;
            unanswered.messages.push(again);
        }
        let text = mark(&unanswered, &[]).ok_or("a mark")?;
        assert!(text.starts_with("No response to INVITE"), "{text}");

        dialog.messages.push(msg("SIP/2.0 503 Service Unavailable\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1\n\
             From: <sip:a@example.com>;tag=1\n\
             To: <sip:b@example.com>;tag=2\n\
             Call-ID: marker@example.com\n\
             CSeq: 1 INVITE\n\
             Content-Length: 0\n\n")?);
        assert_eq!(
            mark(&dialog, &[]).as_deref(),
            Some("Final failure: 503 Service Unavailable"),
            "a refused call is marked with its answer"
        );
        Ok(())
    }

    /// The State column must hold its longest label plus the marker, so the
    /// common case never clips. `Transferring` is the documented exception.
    #[test]
    fn state_column_fits_its_labels_plus_the_marker() -> Result<(), TestError> {
        // " ⚠" costs 2 display columns.
        const MARKER: u16 = 2;
        for width in [80u16, 98, 119, 120, 160] {
            let widths = compute_column_widths(width);
            let Some(Constraint::Length(state_w)) = widths[6] else {
                return Err(
                    format!("State column should be a fixed Length, got {:?}", widths[6]).into(),
                );
            };
            // FAILED(6) is the state a final-failure diagnosis actually pairs
            // with, and it is the case that must never clip.
            assert!(
                state_w >= 6 + MARKER,
                "at {width} cols State is {state_w}, too narrow for FAILED plus the marker"
            );
        }
        Ok(())
    }
}

/// The Duration sort with one call read out of timestamp order: see
/// [`crate::test_utils::call_read_out_of_order`].
#[cfg(test)]
mod latest_message_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// Shortest first by duration to the newest message: a call of 1.5 s,
    /// read in order, sorts before the out-of-order call, which ran 2.505 s
    /// although its last message read is 0.905 s in.
    #[test]
    fn the_duration_sort_measures_to_the_newest_message() -> Result<(), TestError> {
        let (spanned, _) = crate::test_utils::call_read_out_of_order(
            "spanned@example.com",
            [192, 0, 2, 1].into(),
        )?;
        // A call read in order, opened at the same instant: its newest
        // message, and the one read last, at 1.5 s.
        let raw = crate::test_utils::build_sip_message(
            "BYE sip:caller@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 198.51.100.7:5060;branch=z9hG4bK-back",
                "From: <sip:+15550100@example.com>;tag=callee",
                "To: <sip:caller@example.com>;tag=caller",
                "Call-ID: short@example.com",
                "CSeq: 9 BYE",
                "Content-Length: 0",
            ],
            b"",
        );
        let t0 = chrono::DateTime::from_timestamp(crate::test_utils::OUT_OF_ORDER_T0, 0)
            .ok_or("the fixture's epoch")?;
        let mut short = crate::sip::dialog::SipDialog::new(
            &crate::sip::parser::parse_sip(
                &raw,
                t0,
                [198, 51, 100, 7].into(),
                [192, 0, 2, 2].into(),
                5060,
                5060,
                crate::net::TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?,
        )
        .ok_or("a dialog")?;
        short.latest_message_at = t0 + chrono::TimeDelta::milliseconds(1500);
        short.updated_at = short.latest_message_at;
        let a = spanned.get("spanned@example.com").ok_or("the call")?;
        let mut rows = vec![a, &short];
        sort_dialogs(&mut rows, SortColumn::Duration, true);
        let order: Vec<&str> = rows.iter().map(|d| d.call_id.as_str()).collect();
        assert_eq!(
            order,
            ["short@example.com", "spanned@example.com"],
            "1.5 s sorts before 2.505 s; by last message read, 0.905 s would sort first"
        );
        Ok(())
    }

    /// `L`: the dialog updated last sorts last, whatever its number; `L`
    /// again is the number order, and the status line names each.
    #[test]
    fn l_orders_by_the_last_message_and_back() -> Result<(), TestError> {
        let t0 = chrono::DateTime::from_timestamp(crate::test_utils::OUT_OF_ORDER_T0, 0)
            .ok_or("the fixture's epoch")?;
        let dialog =
            |cid: &str, last_ms: i64| -> Result<crate::sip::dialog::SipDialog, TestError> {
                let raw = crate::test_utils::build_sip_message(
                    "OPTIONS sip:pbx@example.com SIP/2.0",
                    &[
                        "Via: SIP/2.0/UDP 198.51.100.7:5060;branch=z9hG4bK-l",
                        "From: <sip:a@example.com>;tag=a",
                        "To: <sip:pbx@example.com>",
                        &format!("Call-ID: {cid}"),
                        "CSeq: 1 OPTIONS",
                        "Content-Length: 0",
                    ],
                    b"",
                );
                let mut d = crate::sip::dialog::SipDialog::new(
                    &crate::sip::parser::parse_sip(
                        &raw,
                        t0,
                        [198, 51, 100, 7].into(),
                        [192, 0, 2, 2].into(),
                        5060,
                        5060,
                        crate::net::TransportProto::Udp,
                    )
                    .map_err(|e| format!("parse: {e:?}"))?,
                )
                .ok_or("a dialog")?;
                d.latest_message_at = t0 + chrono::TimeDelta::milliseconds(last_ms);
                d.updated_at = d.latest_message_at;
                Ok(d)
            };
        let first = dialog("first@example.com", 5000)?;
        let second = dialog("second@example.com", 1000)?;
        let mut rows = vec![&first, &second];
        sort_dialogs(&mut rows, SortColumn::LastUpdate, true);
        let order: Vec<&str> = rows.iter().map(|d| d.call_id.as_str()).collect();
        assert_eq!(
            order,
            ["second@example.com", "first@example.com"],
            "ascending last update: the one updated last is at the bottom"
        );

        let mut state = CallListState::new();
        state.toggle_last_update_order();
        assert_eq!(
            state.sort_column(),
            SortColumn::LastUpdate,
            "L sorts by last update"
        );
        assert!(state.sort_ascending(), "L sorts ascending");
        assert_eq!(
            state.sort_column().label(),
            "Last update",
            "the status line label"
        );
        state.toggle_last_update_order();
        assert_eq!(
            state.sort_column(),
            SortColumn::Index,
            "L again goes back to #"
        );
        assert_eq!(state.sort_column().label(), "#", "the # label");
        Ok(())
    }
}
