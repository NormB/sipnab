// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which columns the TUI's CSV save writes, and what each one holds.
//!
//! The default set is fixed, so a consumer of today's file keeps working.
//! `[display] csv_columns = "call-list"` writes `call_id`, then the call
//! list's visible columns in display order. A CSV is read by programs, so a
//! column holds the data behind the call-list cell, never the drawn cell:
//! no checkbox, no display mode, no resolved name, no elision, no unit.

use crate::config::DisplayConfig;
use crate::sip::dialog::SipDialog;

/// The column set the CSV save writes (`[display] csv_columns`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CsvColumns {
    /// `call_id,method,state,from,to,src_ip,dst_ip,messages,pdd_ms,setup_ms,created_at`.
    #[default]
    Fixed,
    /// `call_id`, then the call list's visible columns in display order.
    CallList,
}

impl CsvColumns {
    /// Parse a `[display] csv_columns` value, without regard to case. `None`
    /// for any other spelling.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("fixed") {
            Some(Self::Fixed)
        } else if s.eq_ignore_ascii_case("call-list") {
            Some(Self::CallList)
        } else {
            None
        }
    }

    /// The set `[display] csv_columns` names; unset is [`Self::Fixed`]. The
    /// config loader has already refused any other spelling
    /// ([`DisplayConfig::validate`]).
    #[must_use]
    pub fn from_display(display: &DisplayConfig) -> Self {
        display
            .csv_columns
            .as_deref()
            .and_then(Self::parse)
            .unwrap_or_default()
    }
}

/// One CSV cell: text, which the writer escapes, or a number sipnab
/// formatted, which it writes as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Cell {
    /// Text, escaped by the shared CSV rule.
    Text(String),
    /// A non-negative integer, or empty when the value is unknown.
    Number(String),
}

/// One column a CSV save can write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Field {
    /// The dialog's Call-ID.
    CallId,
    /// The dialog's number, the one the call list's `#` column shows.
    Row,
    /// The initial SIP method.
    Method,
    /// The From user.
    From,
    /// The To user.
    To,
    /// The first message's source address.
    SrcIp,
    /// The first message's destination address.
    DstIp,
    /// The dialog state.
    State,
    /// The message count.
    Messages,
    /// When the dialog was created, RFC 3339 in UTC to the second.
    CreatedAt,
    /// Post-dial delay in milliseconds.
    PddMs,
    /// Setup time in milliseconds.
    SetupMs,
    /// First to newest message, in milliseconds.
    DurationMs,
}

impl Field {
    /// The header name.
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::CallId => "call_id",
            Self::Row => "row",
            Self::Method => "method",
            Self::From => "from",
            Self::To => "to",
            Self::SrcIp => "src_ip",
            Self::DstIp => "dst_ip",
            Self::State => "state",
            Self::Messages => "messages",
            Self::CreatedAt => "created_at",
            Self::PddMs => "pdd_ms",
            Self::SetupMs => "setup_ms",
            Self::DurationMs => "duration_ms",
        }
    }

    /// This field's cell for `dialog`. A missing user is an empty cell; an
    /// unknown or negative interval is an empty number.
    pub(super) fn cell(self, dialog: &SipDialog) -> Cell {
        /// A millisecond count as a number cell: empty when unknown or
        /// below zero.
        fn ms(value: Option<i64>) -> Cell {
            Cell::Number(
                value
                    .and_then(|v| u64::try_from(v).ok())
                    .map_or_else(String::new, |v| v.to_string()),
            )
        }
        match self {
            Self::CallId => Cell::Text(dialog.call_id.to_string()),
            Self::Row => Cell::Number(dialog.number.to_string()),
            Self::Method => Cell::Text(dialog.method.as_str().to_owned()),
            Self::From => Cell::Text(dialog.from_user.as_deref().unwrap_or("").to_owned()),
            Self::To => Cell::Text(dialog.to_user.as_deref().unwrap_or("").to_owned()),
            Self::SrcIp => Cell::Text(dialog.src_addr.to_string()),
            Self::DstIp => Cell::Text(dialog.dst_addr.to_string()),
            Self::State => Cell::Text(super::save::format_dialog_state(dialog.state()).to_owned()),
            Self::Messages => Cell::Number(dialog.messages.len().to_string()),
            Self::CreatedAt => Cell::Text(
                dialog
                    .created_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ),
            Self::PddMs => ms(dialog.timing.pdd_ms()),
            Self::SetupMs => ms(dialog.timing.setup_ms()),
            Self::DurationMs => ms(Some(dialog.duration().num_milliseconds())),
        }
    }
}

/// The fixed set, in its order.
pub(super) const FIXED_FIELDS: [Field; 11] = [
    Field::CallId,
    Field::Method,
    Field::State,
    Field::From,
    Field::To,
    Field::SrcIp,
    Field::DstIp,
    Field::Messages,
    Field::PddMs,
    Field::SetupMs,
    Field::CreatedAt,
];

/// The field behind each call-list column, indexed like
/// [`crate::tui::call_list::ALL_COLUMNS`].
pub(super) const COLUMN_FIELDS: [Field; 11] = [
    Field::Row,
    Field::Method,
    Field::From,
    Field::To,
    Field::SrcIp,
    Field::DstIp,
    Field::State,
    Field::Messages,
    Field::CreatedAt,
    Field::PddMs,
    Field::DurationMs,
];

/// What the save says when `call-list` is set and every call-list column is
/// hidden.
pub(super) const NO_VISIBLE_COLUMNS: &str = "No call-list columns are visible: show one with the \
     column selector, or set [display] csv_columns = \"fixed\"";

/// The fields a save in `mode` writes. For `call-list`: `call_id`, then each
/// column of `order` (indices into
/// [`crate::tui::call_list::ALL_COLUMNS`]) that `visible` shows. `None` when
/// `call-list` is set and no column is visible.
pub(super) fn csv_fields(
    mode: CsvColumns,
    order: &[usize],
    visible: &[bool],
) -> Option<Vec<Field>> {
    match mode {
        CsvColumns::Fixed => Some(FIXED_FIELDS.to_vec()),
        CsvColumns::CallList => {
            let shown: Vec<Field> = order
                .iter()
                .filter(|&&i| visible.get(i).copied().unwrap_or(false))
                .filter_map(|&i| COLUMN_FIELDS.get(i).copied())
                .collect();
            (!shown.is_empty()).then(|| [vec![Field::CallId], shown].concat())
        }
    }
}

/// The CSV text: a header of `fields`, then one row per dialog. Text cells
/// go through [`crate::csv::escape_field`]; numbers are written as they are.
pub(super) fn csv_text(fields: &[Field], dialogs: &[&SipDialog]) -> String {
    let names: Vec<&str> = fields.iter().map(|f| f.name()).collect();
    let mut out = names.join(",");
    out.push('\n');
    for dialog in dialogs {
        let cells: Vec<String> = fields
            .iter()
            .map(|f| match f.cell(dialog) {
                Cell::Text(t) => crate::csv::escape_field(&t),
                Cell::Number(n) => n,
            })
            .collect();
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::COLUMN_FIELDS;
    use super::Cell;
    use super::CsvColumns;
    use super::FIXED_FIELDS;
    use super::Field;
    use super::NO_VISIBLE_COLUMNS;
    use super::csv_fields;
    use super::csv_text;
    use crate::config::Config;
    use crate::net::TransportProto;
    use crate::sip::SipMessage;
    use crate::sip::parser::parse_sip;
    use crate::tui::App;
    use crate::tui::FromToMode;
    use crate::tui::TimestampMode;
    use crate::tui::TuiOptions;
    use crate::tui::call_list::COLUMN_LABELS;
    use crate::tui::save::save_to_csv_path;
    use chrono::DateTime;
    use chrono::TimeDelta;
    use chrono::TimeZone;
    use chrono::Utc;
    use std::net::IpAddr;
    use std::net::Ipv4Addr;

    type TestError = Box<dyn std::error::Error>;

    /// The fixed set's header, as every release before this one wrote it.
    const FIXED_HEADER: &str =
        "call_id,method,state,from,to,src_ip,dst_ip,messages,pdd_ms,setup_ms,created_at";

    /// The call-list header with every column shown in the default order.
    const ALL_COLUMNS_HEADER: [&str; 12] = [
        "call_id",
        "row",
        "method",
        "from",
        "to",
        "src_ip",
        "dst_ip",
        "state",
        "messages",
        "created_at",
        "pdd_ms",
        "duration_ms",
    ];

    /// The caller's address (RFC 5737).
    const CALLER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    /// The callee's address (RFC 5737).
    const CALLEE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

    /// A fixed capture clock.
    fn t0() -> Result<DateTime<Utc>, TestError> {
        Ok(Utc
            .with_ymd_and_hms(2026, 10, 28, 9, 30, 0)
            .single()
            .ok_or("invalid fixture time")?)
    }

    /// One SIP message at `at`, with `from_uri` and `to_uri` inside the From
    /// and To angle brackets. A request goes from [`CALLER`] to [`CALLEE`]
    /// and carries no To-tag, because an out-of-dialog request must not
    /// ([RFC 3261 section 8.1.1.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.2));
    /// a response goes back and carries the callee's. A tagged INVITE is a
    /// re-INVITE, and sipnab times a dialog from its initial INVITE only.
    fn sip_uri(
        first: &str,
        call_id: &str,
        from_uri: &str,
        to_uri: &str,
        at: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let (src, dst, to_tag) = if first.starts_with("SIP/2.0") {
            (CALLEE, CALLER, ";tag=t")
        } else {
            (CALLER, CALLEE, "")
        };
        let raw = format!(
            "{first}\r\nVia: SIP/2.0/UDP {src}:5060;branch=z9hG4bK-{n}\r\n\
             From: <{from_uri}>;tag=f\r\nTo: <{to_uri}>{to_tag}\r\n\
             Call-ID: {call_id}\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n",
            n = call_id.len()
        );
        Ok(parse_sip(
            raw.as_bytes(),
            at,
            src,
            dst,
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// A call with `from_uri` and `to_uri`: INVITE at `start`, 180 Ringing
    /// 250 ms later when `ringing`, 200 OK at 1 s. PDD is 250 ms (unknown
    /// without the 180) and the dialog spans 1000 ms.
    fn call_uri(
        call_id: &str,
        from_uri: &str,
        to_uri: &str,
        start: DateTime<Utc>,
        ringing: bool,
    ) -> Result<Vec<SipMessage>, TestError> {
        let mut out = vec![sip_uri(
            "INVITE sip:callee@example.com SIP/2.0",
            call_id,
            from_uri,
            to_uri,
            start,
        )?];
        if ringing {
            out.push(sip_uri(
                "SIP/2.0 180 Ringing",
                call_id,
                from_uri,
                to_uri,
                start + TimeDelta::milliseconds(250),
            )?);
        }
        out.push(sip_uri(
            "SIP/2.0 200 OK",
            call_id,
            from_uri,
            to_uri,
            start + TimeDelta::seconds(1),
        )?);
        Ok(out)
    }

    /// A ringing call from user `from` to user `to` at example.com.
    fn call(
        call_id: &str,
        from: &str,
        to: &str,
        start: DateTime<Utc>,
    ) -> Result<Vec<SipMessage>, TestError> {
        call_uri(
            call_id,
            &format!("sip:{from}@example.com"),
            &format!("sip:{to}@example.com"),
            start,
            true,
        )
    }

    /// An app holding `n` calls, 10 s apart: `call-1@example.com` from
    /// `5550101` to `5550201`, and so on.
    fn app_with_calls(n: usize) -> Result<App, TestError> {
        let mut messages = Vec::new();
        for i in 1..=n {
            let start = t0()? + TimeDelta::seconds(10 * i64::try_from(i)?);
            messages.extend(call(
                &format!("call-{i}@example.com"),
                &format!("5550{:03}", 100 + i),
                &format!("5550{:03}", 200 + i),
                start,
            )?);
        }
        Ok(App::with_processed_messages(messages))
    }

    /// An app holding one call whose From user is `from`; the From user is
    /// checked to have parsed as written, so a test on its escaping tests
    /// the escaping.
    fn app_with_from_user(from: &str) -> Result<App, TestError> {
        let app = App::with_processed_messages(call_uri(
            "call-x@example.com",
            &format!("sip:{from}@example.com"),
            "sip:5550201@example.com",
            t0()?,
            true,
        )?);
        let parsed = app
            .dialog_store
            .read()
            .get("call-x@example.com")
            .and_then(|d| d.from_user.clone());
        assert_eq!(
            parsed.as_deref(),
            Some(from),
            "the fixture's From user did not parse as written"
        );
        Ok(app)
    }

    /// Save `app` as CSV to `calls.csv` in a fresh temp directory; the
    /// save's status message and the file's text (`None` when no file was
    /// written).
    fn save(app: &App) -> Result<(String, Option<String>), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("calls.csv");
        let msg = save_to_csv_path(app, path.to_str().ok_or("temp path is not UTF-8")?);
        let text = if path.exists() {
            Some(std::fs::read_to_string(&path)?)
        } else {
            None
        };
        Ok((msg, text))
    }

    /// Read RFC 4180 `text` into rows of fields: a quoted field may hold
    /// commas, doubled quotes and line breaks.
    fn parse_csv(text: &str) -> Vec<Vec<String>> {
        let mut rows = Vec::new();
        let mut row = Vec::new();
        let mut field = String::new();
        let mut quoted = false;
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match (quoted, c) {
                (true, '"') if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                (true, '"') => quoted = false,
                (true, c) => field.push(c),
                (false, '"') => quoted = true,
                (false, ',') => row.push(std::mem::take(&mut field)),
                (false, '\n') => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                (false, c) => field.push(c),
            }
        }
        rows
    }

    /// The saved file's rows, header first, or an error when no file was
    /// written.
    fn saved_rows(app: &App) -> Result<Vec<Vec<String>>, TestError> {
        let (msg, text) = save(app)?;
        Ok(parse_csv(
            &text.ok_or_else(|| format!("no file written: {msg}"))?,
        ))
    }

    /// Show only the call-list columns labeled `labels`, in any order.
    fn show(app: &mut App, labels: &[&str]) {
        let names: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
        app.call_list.apply_visible_columns(&names);
    }

    /// The `call_id`s a save of `app` writes, in file order.
    fn saved_call_ids(app: &App) -> Result<Vec<String>, TestError> {
        Ok(saved_rows(app)?[1..].iter().map(|r| r[0].clone()).collect())
    }

    /// The value of column `name` in data row `row` (1-based) of `table`.
    fn column<'t>(table: &'t [Vec<String>], row: usize, name: &str) -> Result<&'t str, TestError> {
        let at = table
            .first()
            .and_then(|h| h.iter().position(|c| c == name))
            .ok_or_else(|| format!("no column {name}"))?;
        Ok(table
            .get(row)
            .and_then(|r| r.get(at))
            .ok_or_else(|| format!("no row {row}"))?)
    }

    // ── Success ──────────────────────────────────────────────────────────

    /// S1 (golden). With no `csv_columns` key the file is today's, byte for
    /// byte: the fixed header and one row per dialog in the fixed form.
    #[test]
    fn the_default_csv_is_the_fixed_set_byte_for_byte() -> Result<(), TestError> {
        let app = app_with_calls(2)?;
        assert_eq!(app.csv_columns, CsvColumns::Fixed, "the default is fixed");
        let (msg, text) = save(&app)?;
        assert!(msg.starts_with("Saved 2 dialogs (CSV)"), "status: {msg}");
        assert_eq!(
            text.ok_or("no file")?,
            "call_id,method,state,from,to,src_ip,dst_ip,messages,pdd_ms,setup_ms,created_at\n\
             call-1@example.com,INVITE,InCall,5550101,5550201,192.0.2.10,198.51.100.20,3,250,1000,2026-10-28T09:30:10Z\n\
             call-2@example.com,INVITE,InCall,5550102,5550202,192.0.2.10,198.51.100.20,3,250,1000,2026-10-28T09:30:20Z\n",
            "the fixed file changed"
        );
        Ok(())
    }

    /// S2. `call-list` writes `call_id`, then the visible columns in display
    /// order, whatever order the config listed them in.
    #[test]
    fn call_list_mode_writes_the_visible_columns_in_display_order() -> Result<(), TestError> {
        let mut app = app_with_calls(2)?;
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["PDD", "From", "State", "Method"]);
        let table = saved_rows(&app)?;
        assert_eq!(
            table[0],
            ["call_id", "method", "from", "state", "pdd_ms"],
            "header"
        );
        assert_eq!(table.len(), 3, "header and two rows");
        Ok(())
    }

    /// S3. A column moved in the call list (the column selector's `-` and
    /// `+`) moves in the file the same way.
    #[test]
    fn a_reordered_call_list_reorders_the_file() -> Result<(), TestError> {
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["Method", "From", "Duration"]);
        app.call_list.column_order = [10, 2, 0, 1, 3, 4, 5, 6, 7, 8, 9];
        let table = saved_rows(&app)?;
        assert_eq!(
            table[0],
            ["call_id", "duration_ms", "from", "method"],
            "the draw order"
        );
        assert_eq!(
            table[1],
            ["call-1@example.com", "1000", "5550101", "INVITE"],
            "the row follows its header"
        );
        Ok(())
    }

    /// S4. Every column shown, in the default order, names all eleven after
    /// `call_id`.
    #[test]
    fn every_visible_column_in_the_default_order() -> Result<(), TestError> {
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        let table = saved_rows(&app)?;
        assert_eq!(table[0], ALL_COLUMNS_HEADER, "the full call-list header");
        Ok(())
    }

    /// S5. Each column holds the data, not the drawn cell: From/To are the
    /// user whatever the From/To mode, the date is RFC 3339 whatever the
    /// timestamp mode, PDD and duration are integers in ms, the address is
    /// the plain IP, and `row` has no checkbox.
    #[test]
    fn call_list_mode_writes_the_data_not_the_drawn_cell() -> Result<(), TestError> {
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        app.set_from_to_mode(FromToMode::UserHostPort);
        app.timestamp_mode = TimestampMode::DeltaFirst;
        app.call_list.toggle_selection("call-1@example.com");
        let table = saved_rows(&app)?;
        assert_eq!(
            table[1],
            [
                "call-1@example.com",
                "1",
                "INVITE",
                "5550101",
                "5550201",
                "192.0.2.10",
                "198.51.100.20",
                "InCall",
                "3",
                "2026-10-28T09:30:10Z",
                "250",
                "1000"
            ],
            "the data row"
        );
        Ok(())
    }

    /// S6. `row` is the dialog's number, the one the `#` column shows, so
    /// checking rows 2 and 5 writes 2 and 5, not 1 and 2.
    #[test]
    fn row_is_the_dialogs_number() -> Result<(), TestError> {
        let mut app = app_with_calls(6)?;
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["#", "From"]);
        app.call_list.toggle_selection("call-2@example.com");
        app.call_list.toggle_selection("call-5@example.com");
        let table = saved_rows(&app)?;
        assert_eq!(table[0], ["call_id", "row", "from"], "header");
        assert_eq!(table[1], ["call-2@example.com", "2", "5550102"], "row 2");
        assert_eq!(table[2], ["call-5@example.com", "5", "5550105"], "row 5");
        assert_eq!(table.len(), 3, "two rows");
        Ok(())
    }

    /// S7. Both modes write the same dialogs in the same order: the checked
    /// rows when any are checked, else every displayed (searched) one.
    #[test]
    fn both_modes_write_the_same_dialogs() -> Result<(), TestError> {
        let mut app = app_with_calls(4)?;
        show(&mut app, &["From"]);
        app.search_query = "5550103".into();
        let fixed_searched = saved_call_ids(&app)?;
        app.csv_columns = CsvColumns::CallList;
        assert_eq!(
            saved_call_ids(&app)?,
            fixed_searched,
            "searched: the same dialogs"
        );
        assert_eq!(fixed_searched, ["call-3@example.com"], "the search");

        app.search_query.clear();
        app.call_list.toggle_selection("call-4@example.com");
        app.call_list.toggle_selection("call-1@example.com");
        let call_list_selected = saved_call_ids(&app)?;
        app.csv_columns = CsvColumns::Fixed;
        assert_eq!(
            saved_call_ids(&app)?,
            call_list_selected,
            "checked: the same dialogs"
        );
        assert_eq!(
            call_list_selected,
            ["call-1@example.com", "call-4@example.com"],
            "on-screen order, not the order checked"
        );
        Ok(())
    }

    /// S8. `csv_columns` takes `fixed` and `call-list` in any case.
    #[test]
    fn csv_columns_parses_both_spellings_in_any_case() {
        for (s, want) in [
            ("fixed", CsvColumns::Fixed),
            ("FIXED", CsvColumns::Fixed),
            ("Fixed", CsvColumns::Fixed),
            ("call-list", CsvColumns::CallList),
            ("Call-List", CsvColumns::CallList),
            ("CALL-LIST", CsvColumns::CallList),
        ] {
            assert_eq!(CsvColumns::parse(s), Some(want), "for {s:?}");
        }
    }

    /// S9. The key read from a config document picks the set.
    #[test]
    fn from_display_reads_the_key() -> Result<(), TestError> {
        let config: Config = toml::from_str("[display]\ncsv_columns = \"call-list\"\n")?;
        assert_eq!(
            CsvColumns::from_display(&config.display),
            CsvColumns::CallList,
            "call-list"
        );
        let config: Config = toml::from_str("[display]\ncsv_columns = \"Fixed\"\n")?;
        assert_eq!(
            CsvColumns::from_display(&config.display),
            CsvColumns::Fixed,
            "Fixed"
        );
        Ok(())
    }

    /// S10. A `call-list` save says what the fixed one says.
    #[test]
    fn a_call_list_save_reports_the_dialog_count() -> Result<(), TestError> {
        let mut app = app_with_calls(3)?;
        app.csv_columns = CsvColumns::CallList;
        let (msg, text) = save(&app)?;
        assert!(
            msg.starts_with("Saved 3 dialogs (CSV) to "),
            "status: {msg}"
        );
        assert_eq!(
            text.map(|t| t.lines().count()),
            Some(4),
            "a header and three rows"
        );
        Ok(())
    }

    /// S11. A column both sets write holds the same value in both: one rule
    /// per column.
    #[test]
    fn a_shared_column_holds_the_same_value_in_both_sets() -> Result<(), TestError> {
        let mut app = App::with_processed_messages(
            [
                call_uri(
                    "call-a@example.com",
                    "sip:=1+1@example.com",
                    "sip:5550201@example.com",
                    t0()?,
                    true,
                )?,
                call_uri(
                    "call-b@example.com",
                    "sip:example.com",
                    "sip:-5@example.com",
                    t0()? + TimeDelta::seconds(5),
                    false,
                )?,
            ]
            .concat(),
        );
        let fixed = saved_rows(&app)?;
        app.csv_columns = CsvColumns::CallList;
        let listed = saved_rows(&app)?;
        for name in [
            "call_id",
            "method",
            "from",
            "to",
            "src_ip",
            "dst_ip",
            "state",
            "messages",
            "created_at",
            "pdd_ms",
        ] {
            for row in 1..=2 {
                assert_eq!(
                    column(&listed, row, name)?,
                    column(&fixed, row, name)?,
                    "{name} in row {row}"
                );
            }
        }
        Ok(())
    }

    /// S12. A read-only config file still sets the column set: the key is
    /// only read.
    #[cfg(unix)]
    #[test]
    fn a_read_only_config_file_sets_the_column_set() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[display]\ncsv_columns = \"call-list\"\n")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))?;
        let config = Config::load_file_with_env(&path, &|_| None)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        config.display.validate()?;
        assert_eq!(
            CsvColumns::from_display(&config.display),
            CsvColumns::CallList,
            "read from the read-only file"
        );
        Ok(())
    }

    /// S13. Saving the column layout (the column selector writes
    /// `[display] visible_columns`) keeps `csv_columns` in the file.
    #[test]
    fn saving_the_column_layout_keeps_the_key() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[display]\ncsv_columns = \"call-list\"\n")?;
        crate::config::write_display_columns_file(&path, &["From".to_string()])?;
        let config = Config::load_file_with_env(&path, &|_| None)?;
        assert_eq!(
            CsvColumns::from_display(&config.display),
            CsvColumns::CallList,
            "csv_columns survived: {}",
            std::fs::read_to_string(&path)?
        );
        assert_eq!(
            config.display.visible_columns.as_deref(),
            Some(["From".to_string()].as_slice()),
            "the layout was written"
        );
        Ok(())
    }

    /// S14. The TUI's start-up options carry the set to the app.
    #[test]
    fn the_startup_options_carry_the_set() -> Result<(), TestError> {
        let fixture = app_with_calls(1)?;
        let app = TuiOptions {
            csv_columns: CsvColumns::CallList,
            ..TuiOptions::default()
        }
        .into_app(
            std::sync::Arc::clone(&fixture.dialog_store),
            std::sync::Arc::clone(&fixture.stream_store),
        );
        assert_eq!(app.csv_columns, CsvColumns::CallList, "carried");
        let table = saved_rows(&app)?;
        assert_eq!(table[0], ALL_COLUMNS_HEADER, "and used by the save");
        Ok(())
    }

    /// S15. The fixed fields name the fixed header, in order.
    #[test]
    fn the_fixed_fields_name_the_fixed_header() {
        let names: Vec<&str> = FIXED_FIELDS.iter().map(|f| f.name()).collect();
        assert_eq!(names.join(","), FIXED_HEADER, "the fixed header");
        assert_eq!(
            csv_fields(CsvColumns::Fixed, &[], &[]),
            Some(FIXED_FIELDS.to_vec()),
            "fixed ignores the call list"
        );
    }

    /// S16. `csv_text` writes a header and one line per dialog.
    #[test]
    fn csv_text_writes_a_header_and_a_line_per_dialog() -> Result<(), TestError> {
        let app = app_with_calls(2)?;
        let store = app.dialog_store.read();
        let dialogs: Vec<_> = store.iter().collect();
        let text = csv_text(&[Field::CallId, Field::Row], &dialogs);
        let mut lines: Vec<&str> = text.lines().collect();
        lines[1..].sort_unstable();
        assert_eq!(
            lines,
            [
                "call_id,row",
                "call-1@example.com,1",
                "call-2@example.com,2"
            ],
            "{text:?}"
        );
        assert!(text.ends_with('\n'), "the last line ends: {text:?}");
        Ok(())
    }

    // ── Failure ──────────────────────────────────────────────────────────

    /// F1. Any other spelling parses to nothing.
    #[test]
    fn other_spellings_do_not_parse() {
        for s in [
            "sorted",
            "",
            "call list",
            "calllist",
            "call_list",
            " fixed",
            "fixed ",
            "fixed,call-list",
            "visible",
        ] {
            assert_eq!(CsvColumns::parse(s), None, "for {s:?}");
        }
    }

    /// F2. The config loader refuses an unknown value, naming the key, the
    /// two values and what it got.
    #[test]
    fn the_loader_refuses_an_unknown_value() -> Result<(), TestError> {
        let bad: Config = toml::from_str("[display]\ncsv_columns = \"sorted\"\n")?;
        let err = bad
            .display
            .validate()
            .err()
            .ok_or("\"sorted\" was accepted")?
            .to_string();
        assert!(
            err.contains("[display] csv_columns")
                && err.contains("fixed, call-list")
                && err.contains("\"sorted\""),
            "the refusal: {err}"
        );
        Ok(())
    }

    /// F3. An empty value is refused, not taken as unset.
    #[test]
    fn the_loader_refuses_an_empty_value() -> Result<(), TestError> {
        let bad: Config = toml::from_str("[display]\ncsv_columns = \"\"\n")?;
        assert!(bad.display.validate().is_err(), "\"\" was accepted");
        Ok(())
    }

    /// F4. A value that is not a string does not load.
    #[test]
    fn a_non_string_value_does_not_load() {
        for doc in [
            "[display]\ncsv_columns = 1\n",
            "[display]\ncsv_columns = true\n",
            "[display]\ncsv_columns = [\"From\"]\n",
        ] {
            assert!(
                toml::from_str::<Config>(doc).is_err(),
                "{doc:?} was accepted"
            );
        }
    }

    /// F5. A config file with an unknown value fails the file's checks, so
    /// the TUI never starts with it.
    #[test]
    fn a_config_file_with_an_unknown_value_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[display]\ncsv_columns = \"call_list\"\n")?;
        let config = Config::load_file_with_env(&path, &|_| None)?;
        let err = config
            .display
            .validate()
            .err()
            .ok_or("\"call_list\" was accepted")?;
        assert!(err.to_string().contains("csv_columns"), "{err}");
        Ok(())
    }

    /// F6. With every call-list column hidden there is nothing to write: the
    /// save is refused and no file is written. The fixed set is not written
    /// in its place.
    #[test]
    fn call_list_mode_with_no_visible_column_writes_nothing() -> Result<(), TestError> {
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        app.call_list.visible_columns = [false; 11];
        let (msg, text) = save(&app)?;
        assert!(
            msg.contains("No call-list columns are visible"),
            "status: {msg}"
        );
        assert_eq!(msg, NO_VISIBLE_COLUMNS, "the one message");
        assert!(text.is_none(), "a file was written: {text:?}");
        Ok(())
    }

    /// F7. The refusal says how to get a file: show a column, or the fixed
    /// set.
    #[test]
    fn the_no_column_refusal_says_what_to_do() {
        assert!(
            NO_VISIBLE_COLUMNS.contains("csv_columns = \"fixed\""),
            "names the fixed set: {NO_VISIBLE_COLUMNS}"
        );
        assert!(
            NO_VISIBLE_COLUMNS.contains("column"),
            "names the column selector: {NO_VISIBLE_COLUMNS}"
        );
    }

    /// F8. `csv_fields` gives nothing for `call-list` with no column shown.
    #[test]
    fn csv_fields_is_none_with_no_visible_column() {
        assert_eq!(
            csv_fields(
                CsvColumns::CallList,
                &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
                &[false; 11]
            ),
            None,
            "nothing visible"
        );
    }

    /// F9. A `call-list` save with no dialogs says so and writes nothing.
    #[test]
    fn call_list_mode_with_no_dialogs_writes_nothing() -> Result<(), TestError> {
        let mut app = App::with_processed_messages(Vec::new());
        app.csv_columns = CsvColumns::CallList;
        let (msg, text) = save(&app)?;
        assert_eq!(msg, "No dialogs to save", "status");
        assert!(text.is_none(), "a file was written: {text:?}");
        Ok(())
    }

    /// F10. No dialogs and no columns: the dialogs are named first, as in
    /// the fixed set.
    #[test]
    fn no_dialogs_is_said_before_no_columns() -> Result<(), TestError> {
        let mut app = App::with_processed_messages(Vec::new());
        app.csv_columns = CsvColumns::CallList;
        app.call_list.visible_columns = [false; 11];
        let (msg, _) = save(&app)?;
        assert_eq!(msg, "No dialogs to save", "status");
        Ok(())
    }

    /// F11. A `call-list` save into a directory that does not exist fails
    /// and says so.
    #[test]
    fn call_list_mode_reports_a_failed_write() -> Result<(), TestError> {
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("missing").join("calls.csv");
        let msg = save_to_csv_path(&app, path.to_str().ok_or("temp path is not UTF-8")?);
        assert!(msg.starts_with("Save failed"), "status: {msg}");
        assert!(!path.exists(), "a file was written");
        Ok(())
    }

    /// F12. A searched-away checked row is not written in either set.
    #[test]
    fn a_checked_row_the_search_hides_is_not_written() -> Result<(), TestError> {
        let mut app = app_with_calls(3)?;
        app.csv_columns = CsvColumns::CallList;
        app.call_list.toggle_selection("call-1@example.com");
        app.call_list.toggle_selection("call-2@example.com");
        app.search_query = "5550102".into();
        assert_eq!(
            saved_call_ids(&app)?,
            ["call-2@example.com"],
            "only the displayed, checked dialog"
        );
        Ok(())
    }

    /// F13. An order that names only indices past the last column shows no
    /// column, so there is nothing to write.
    #[test]
    fn an_order_of_only_unknown_columns_writes_nothing() {
        let past = COLUMN_LABELS.len();
        assert_eq!(
            csv_fields(
                CsvColumns::CallList,
                &[past, past + 1, usize::MAX],
                &[true; 11]
            ),
            None,
            "no real column"
        );
    }

    /// F14. An order index past the last column is skipped, not a panic.
    #[test]
    fn an_order_index_past_the_last_is_skipped() {
        assert_eq!(
            csv_fields(CsvColumns::CallList, &[2, 11, 99], &[true; 11]),
            Some(vec![Field::CallId, Field::From]),
            "only the real column"
        );
    }

    /// F15. The explicit config path must exist; a missing file is an
    /// error, not the fixed set in silence.
    #[test]
    fn a_missing_explicit_config_file_is_an_error() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("absent.toml");
        assert!(
            Config::load_file_with_env(&path, &|_| None).is_err(),
            "a missing file loaded"
        );
        Ok(())
    }

    /// The non-root prerequisite of the permission cases.
    #[cfg(all(unix, feature = "native"))]
    fn denied() -> bool {
        crate::test_prereq::present(
            "non-root",
            crate::test_prereq::NON_ROOT,
            crate::config::save_permission_tests::chmod_probe(),
        )
    }

    /// F16. A `call-list` save into a read-only directory fails, says so,
    /// and leaves no file.
    #[cfg(all(unix, feature = "native"))]
    #[test]
    fn call_list_mode_into_a_read_only_directory_fails() -> Result<(), TestError> {
        use crate::config::save_permission_tests::Locked;
        if !denied() {
            return Ok(());
        }
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        let dir = tempfile::tempdir()?;
        let locked = Locked::new(dir.path().join("out"), 0o500, true)?;
        let path = locked.path.join("calls.csv");
        let msg = save_to_csv_path(&app, path.to_str().ok_or("temp path is not UTF-8")?);
        assert!(msg.starts_with("Save failed"), "status: {msg}");
        assert!(!path.exists(), "a file was written");
        Ok(())
    }

    /// F17. A failed `call-list` save leaves an earlier file as it was.
    #[cfg(all(unix, feature = "native"))]
    #[test]
    fn a_failed_call_list_save_keeps_the_old_file() -> Result<(), TestError> {
        use crate::config::save_permission_tests::Locked;
        if !denied() {
            return Ok(());
        }
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("out");
        std::fs::create_dir(&out)?;
        let path = out.join("calls.csv");
        std::fs::write(&path, "old\n")?;
        let _locked = Locked::new(out, 0o500, true)?;
        let msg = save_to_csv_path(&app, path.to_str().ok_or("temp path is not UTF-8")?);
        assert!(msg.starts_with("Save failed"), "status: {msg}");
        assert_eq!(std::fs::read_to_string(&path)?, "old\n", "the old file");
        Ok(())
    }

    /// F18. Saving the column layout into a read-only config fails and
    /// leaves `csv_columns` in the file.
    #[cfg(all(unix, feature = "native"))]
    #[test]
    fn a_read_only_config_keeps_the_key_when_the_layout_save_fails() -> Result<(), TestError> {
        use crate::config::save_permission_tests::Locked;
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        let before = "[display]\ncsv_columns = \"call-list\"\n";
        std::fs::write(&path, before)?;
        let _locked = Locked::new(path.clone(), 0o444, false)?;
        assert!(
            crate::config::write_display_columns_file(&path, &["From".to_string()]).is_err(),
            "wrote a read-only config"
        );
        assert_eq!(std::fs::read_to_string(&path)?, before, "unchanged");
        let config = Config::load_file_with_env(&path, &|_| None)?;
        assert_eq!(
            CsvColumns::from_display(&config.display),
            CsvColumns::CallList,
            "still call-list"
        );
        Ok(())
    }

    // ── Edge ─────────────────────────────────────────────────────────────

    /// E1. A column hidden in the call list is not in the file.
    #[test]
    fn a_hidden_column_is_left_out() -> Result<(), TestError> {
        let mut app = app_with_calls(2)?;
        app.csv_columns = CsvColumns::CallList;
        let all_but_source: Vec<&str> = COLUMN_LABELS
            .iter()
            .copied()
            .filter(|l| *l != "Source")
            .collect();
        show(&mut app, &all_but_source);
        let table = saved_rows(&app)?;
        let want: Vec<&str> = ALL_COLUMNS_HEADER
            .iter()
            .copied()
            .filter(|c| *c != "src_ip")
            .collect();
        assert_eq!(table[0], want, "header");
        for row in &table[1..] {
            assert_eq!(row.len(), table[0].len(), "width of {row:?}");
            assert!(
                !row.contains(&"192.0.2.10".to_string()),
                "the source is in {row:?}"
            );
        }
        Ok(())
    }

    /// E2. Every column has a cell. `row`, `messages`, `pdd_ms` and
    /// `duration_ms` are numbers, written raw, and each parses as a `u64`
    /// (so none can start with `-`); every other column is text, escaped.
    #[test]
    fn numbers_are_unsigned_and_everything_else_is_text() -> Result<(), TestError> {
        let app = app_with_calls(1)?;
        let store = app.dialog_store.read();
        let dialog = store.get("call-1@example.com").ok_or("dialog")?;
        let mut numbers = Vec::new();
        assert_eq!(
            COLUMN_FIELDS.len(),
            COLUMN_LABELS.len(),
            "one field per call-list column"
        );
        for (column, label) in COLUMN_LABELS.iter().enumerate() {
            let field = COLUMN_FIELDS
                .get(column)
                .ok_or_else(|| format!("no field for {column}"))?;
            match field.cell(dialog) {
                Cell::Number(v) => {
                    v.parse::<u64>()
                        .map_err(|e| format!("column {column} {v:?}: {e}"))?;
                    numbers.push(*label);
                }
                Cell::Text(_) => {}
            }
        }
        assert_eq!(numbers, ["#", "Msgs", "PDD", "Duration"], "the numbers");
        Ok(())
    }

    /// E3. A From user a spreadsheet would run is written as text through
    /// the shared writer, in the `call-list` set as in the fixed one.
    #[test]
    fn a_formula_from_user_is_written_as_text() -> Result<(), TestError> {
        let mut app = app_with_from_user("=1+1")?;
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["From"]);
        let (_, text) = save(&app)?;
        assert_eq!(
            text.ok_or("no file")?,
            "call_id,from\ncall-x@example.com,\"'=1+1\"\n",
            "the formula is prefixed and quoted"
        );
        Ok(())
    }

    /// E4. Each formula lead a SIP From user can start with is neutralized in
    /// a `call-list` text cell, the same as `crate::csv::escape_field` does.
    /// `sip:@5550101@example.com` does not parse to the user `@5550101`, so
    /// `@` (with TAB and CR) is held by the shared writer's own tests in
    /// `crate::csv`.
    #[test]
    fn every_formula_lead_is_neutralized_in_a_text_cell() -> Result<(), TestError> {
        for lead in ['+', '-', '='] {
            let user = format!("{lead}5550101");
            let app = app_with_from_user(&user)?;
            let store = app.dialog_store.read();
            let dialogs: Vec<_> = store.iter().collect();
            let text = csv_text(&[Field::From], &dialogs);
            assert_eq!(
                text,
                format!("from\n{}\n", crate::csv::escape_field(&user)),
                "lead {lead:?}"
            );
            assert!(
                text.contains("\"'"),
                "lead {lead:?} not neutralized: {text:?}"
            );
        }
        Ok(())
    }

    /// E5. A Call-ID that starts like a formula is neutralized too: the
    /// `call_id` column is text.
    #[test]
    fn a_formula_call_id_is_neutralized() -> Result<(), TestError> {
        let mut app =
            App::with_processed_messages(call("=cmd@example.com", "5550101", "5550201", t0()?)?);
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["Method"]);
        let (_, text) = save(&app)?;
        assert_eq!(
            text.ok_or("no file")?,
            "call_id,method\n\"'=cmd@example.com\",INVITE\n",
            "the Call-ID is prefixed and quoted"
        );
        Ok(())
    }

    /// E6. A To user holding a comma is quoted (RFC 4180) and reads back
    /// whole.
    #[test]
    fn a_comma_in_a_user_is_quoted() -> Result<(), TestError> {
        let mut app = App::with_processed_messages(call_uri(
            "call-c@example.com",
            "sip:5550101@example.com",
            "sip:a,b@example.com",
            t0()?,
            true,
        )?);
        let to = app
            .dialog_store
            .read()
            .get("call-c@example.com")
            .and_then(|d| d.to_user.clone());
        assert_eq!(to.as_deref(), Some("a,b"), "the fixture's To user");
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["To"]);
        let (_, text) = save(&app)?;
        let text = text.ok_or("no file")?;
        assert!(text.contains(",\"a,b\"\n"), "quoted: {text:?}");
        assert_eq!(column(&parse_csv(&text), 1, "to")?, "a,b", "reads back");
        Ok(())
    }

    /// E7. A dialog with no From user writes an empty `from`, as the fixed
    /// set does, not the `-` the call list draws.
    #[test]
    fn a_missing_user_is_an_empty_cell() -> Result<(), TestError> {
        let mut app = App::with_processed_messages(call_uri(
            "call-n@example.com",
            "sip:example.com",
            "sip:5550201@example.com",
            t0()?,
            true,
        )?);
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["From", "To"]);
        let (_, text) = save(&app)?;
        assert_eq!(
            text.ok_or("no file")?,
            "call_id,from,to\ncall-n@example.com,,5550201\n",
            "an empty from"
        );
        Ok(())
    }

    /// E8. A call that never rang has no PDD: an empty `pdd_ms`, not `0`.
    #[test]
    fn an_unknown_pdd_is_an_empty_cell() -> Result<(), TestError> {
        let mut app = App::with_processed_messages(call_uri(
            "call-p@example.com",
            "sip:5550101@example.com",
            "sip:5550201@example.com",
            t0()?,
            false,
        )?);
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["PDD", "Duration"]);
        let table = saved_rows(&app)?;
        assert_eq!(
            table[1],
            ["call-p@example.com", "", "1000"],
            "an empty pdd_ms, a known duration"
        );
        Ok(())
    }

    /// E18. `duration_ms` is first to newest message, not the setup time: a
    /// call that rang and was never answered lasted 250 ms and has no setup
    /// time.
    #[test]
    fn duration_is_first_to_newest_message_not_setup() -> Result<(), TestError> {
        let start = t0()?;
        let (from, to) = ("sip:5550101@example.com", "sip:5550201@example.com");
        let mut app = App::with_processed_messages(vec![
            sip_uri(
                "INVITE sip:callee@example.com SIP/2.0",
                "call-r@example.com",
                from,
                to,
                start,
            )?,
            sip_uri(
                "SIP/2.0 180 Ringing",
                "call-r@example.com",
                from,
                to,
                start + TimeDelta::milliseconds(250),
            )?,
        ]);
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["Duration"]);
        let table = saved_rows(&app)?;
        assert_eq!(
            table[1],
            ["call-r@example.com", "250"],
            "250 ms from the INVITE to the 180"
        );
        Ok(())
    }

    /// E9. One visible column writes two: `call_id` and that one.
    #[test]
    fn one_visible_column_writes_call_id_and_that_one() -> Result<(), TestError> {
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["Duration"]);
        let (_, text) = save(&app)?;
        assert_eq!(
            text.ok_or("no file")?,
            "call_id,duration_ms\ncall-1@example.com,1000\n",
            "two columns"
        );
        Ok(())
    }

    /// E10. The reversed draw order reverses the file's columns.
    #[test]
    fn the_reversed_order_reverses_the_columns() -> Result<(), TestError> {
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        app.call_list.column_order = [10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0];
        let table = saved_rows(&app)?;
        let mut want: Vec<&str> = ALL_COLUMNS_HEADER[1..].to_vec();
        want.reverse();
        want.insert(0, "call_id");
        assert_eq!(table[0], want, "reversed after call_id");
        Ok(())
    }

    /// E11. `call_id` is written once, first, even with the `#` column
    /// hidden; it is not a call-list column.
    #[test]
    fn call_id_is_first_and_once() -> Result<(), TestError> {
        let mut app = app_with_calls(1)?;
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["Method", "To"]);
        let table = saved_rows(&app)?;
        assert_eq!(table[0], ["call_id", "method", "to"], "header");
        assert_eq!(
            table[0].iter().filter(|c| *c == "call_id").count(),
            1,
            "once"
        );
        Ok(())
    }

    /// E12. A two-digit dialog number is written whole: the call list may
    /// shrink its checkbox to fit, the file has no checkbox.
    #[test]
    fn a_two_digit_row_is_written_whole() -> Result<(), TestError> {
        let mut app = app_with_calls(12)?;
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["#"]);
        app.call_list.toggle_selection("call-12@example.com");
        let table = saved_rows(&app)?;
        assert_eq!(table[1], ["call-12@example.com", "12"], "row 12");
        Ok(())
    }

    /// E13 (golden). The fixed set, with a formula From user, a missing
    /// user, a To user that starts with `-` and a call that never rang, is
    /// byte for byte what the fixed writer wrote before this change.
    #[test]
    fn the_fixed_set_with_odd_values_is_byte_for_byte() -> Result<(), TestError> {
        let app = App::with_processed_messages(
            [
                call_uri(
                    "call-a@example.com",
                    "sip:=1+1@example.com",
                    "sip:5550201@example.com",
                    t0()?,
                    true,
                )?,
                call_uri(
                    "call-b@example.com",
                    "sip:example.com",
                    "sip:-5@example.com",
                    t0()? + TimeDelta::seconds(5),
                    false,
                )?,
            ]
            .concat(),
        );
        let (_, text) = save(&app)?;
        assert_eq!(
            text.ok_or("no file")?,
            "call_id,method,state,from,to,src_ip,dst_ip,messages,pdd_ms,setup_ms,created_at\n\
             call-a@example.com,INVITE,InCall,\"'=1+1\",5550201,192.0.2.10,198.51.100.20,3,250,1000,2026-10-28T09:30:00Z\n\
             call-b@example.com,INVITE,InCall,,\"'-5\",192.0.2.10,198.51.100.20,2,,1000,2026-10-28T09:30:05Z\n",
            "the fixed file changed"
        );
        Ok(())
    }

    /// E14. A config with a `[display]` table but no `csv_columns`, and no
    /// config at all, both give the fixed set.
    #[test]
    fn no_key_and_no_config_are_the_fixed_set() -> Result<(), TestError> {
        let other: Config = toml::from_str("[display]\nfrom_to = \"user\"\n")?;
        assert_eq!(
            CsvColumns::from_display(&other.display),
            CsvColumns::Fixed,
            "no key"
        );
        let none = Config::load(None, true)?;
        assert_eq!(
            CsvColumns::from_display(&none.config.display),
            CsvColumns::Fixed,
            "--no-config"
        );
        assert_eq!(CsvColumns::default(), CsvColumns::Fixed, "the default");
        Ok(())
    }

    /// E15. The header names are unique, lower-case, and `call_id` is not a
    /// call-list column's name.
    #[test]
    fn the_column_names_are_unique() {
        let names: Vec<&str> = COLUMN_FIELDS.iter().map(|f| f.name()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "unique: {names:?}");
        for name in &names {
            assert!(!name.is_empty(), "an empty name in {names:?}");
            assert_eq!(*name, name.to_lowercase(), "lower-case: {name}");
            assert_ne!(*name, "call_id", "call_id is written once, first");
        }
    }

    /// E16. A non-ASCII user is written as it is.
    #[test]
    fn a_non_ascii_user_is_written_as_it_is() -> Result<(), TestError> {
        let mut app = app_with_from_user("zo\u{eb}")?;
        app.csv_columns = CsvColumns::CallList;
        show(&mut app, &["From"]);
        let (_, text) = save(&app)?;
        assert_eq!(
            text.ok_or("no file")?,
            "call_id,from\ncall-x@example.com,zo\u{eb}\n",
            "unchanged"
        );
        Ok(())
    }

    /// E17. Hiding a column in the visibility array but keeping it in the
    /// order, and the reverse, both leave it out: a column needs both.
    #[test]
    fn a_column_needs_to_be_visible_and_in_the_order() {
        let mut visible = [false; 11];
        visible[2] = true;
        visible[3] = true;
        assert_eq!(
            csv_fields(CsvColumns::CallList, &[3, 1, 0], &visible),
            Some(vec![Field::CallId, Field::To]),
            "From is visible but not in the order; Method and # are in the order but hidden"
        );
    }
}
