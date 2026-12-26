// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Questions to a fleet center about its members' traffic and alerts:
//! `sipnab fleet traffic`, `sipnab fleet alerts`, and the MCP tools
//! `fleet_traffic` and `fleet_alerts`.
//!
//! The center answers `GET /v1/fleet/traffic` and `GET /v1/fleet/alerts`
//! ([`super::fleet_center`]) from the rollups its members send
//! ([`super::fleet_rollups`]). The command and the tools ask the same
//! routes with the same query string ([`traffic_target`],
//! [`alerts_target`]) and show the center's own answer, so no surface
//! computes a rate of its own.
//!
//! The center is named by a center file: the hosts file of
//! `sipnab fleet inventory`, holding one `[[host]]` whose `url` is the
//! center and whose `token_file` holds a token of scope `inventory`.

use std::path::Path;
use std::time::Duration;

use super::fleet::{HostEntry, HostFiles};

/// The most bytes of a center's answer that are read.
const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;

/// The most bytes of the answer's status line and headers.
const MAX_HEAD_BYTES: usize = 16 * 1024;

/// The center a command or a tool asks: its entry and its files, read once.
pub struct CenterClient {
    /// The center file's one `[[host]]`.
    entry: HostEntry,
    /// Its URL, token and TLS configuration, or why they were refused.
    files: Result<HostFiles, String>,
    /// How long one step of a question may take.
    timeout: Duration,
}

impl std::fmt::Debug for CenterClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is never shown.
        f.debug_struct("CenterClient")
            .field("url", &self.entry.url)
            .field("ready", &self.files.is_ok())
            .finish_non_exhaustive()
    }
}

/// What a center answered a question.
#[derive(Debug, Clone, PartialEq)]
pub enum CenterAnswer {
    /// A `200` with a JSON body.
    Json(serde_json::Value),
    /// Another status, with the start of its body: the problem the center
    /// named, such as the parameter it refused.
    Refused {
        /// The status.
        status: u16,
        /// The start of the body.
        detail: String,
    },
}

impl CenterClient {
    /// The center the center file at `path` names, its token and CA files
    /// read now, so a run that drops privileges reads them first. A token
    /// or CA file that is refused is kept as the reason, and every question
    /// is then answered with it.
    ///
    /// # Errors
    ///
    /// The center file cannot be read, is not a hosts file, or names other
    /// than one `[[host]]`. The message names the file.
    pub fn open(path: &Path, timeout: Duration) -> Result<Self, String> {
        let shown = path.display();
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("center file '{shown}': {e}"))?;
        let mut entries =
            super::fleet::parse_hosts(&text).map_err(|e| format!("center file '{shown}': {e}"))?;
        if entries.len() != 1 {
            return Err(format!(
                "center file '{shown}' names {} [[host]] tables; it names the one center",
                entries.len()
            ));
        }
        let entry = entries.remove(0);
        let files = super::fleet::read_files(&entry);
        Ok(Self {
            entry,
            files,
            timeout,
        })
    }

    /// The center's URL, as the center file gives it.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.entry.url
    }

    /// `GET target` on the center, `target` being a route and its query.
    ///
    /// # Errors
    ///
    /// The center file's token or CA file was refused, or the center could
    /// not be reached or answered something that is not HTTP or not JSON.
    /// No message quotes the token.
    pub fn get(&self, target: &str) -> Result<CenterAnswer, String> {
        let files = self.files.as_ref().map_err(Clone::clone)?;
        super::fleet::get_with(files, target, self.timeout, &mut |reader| {
            read_answer(reader)
        })
    }
}

/// A center's answer read from `reader`.
fn read_answer(reader: &mut dyn std::io::BufRead) -> Result<CenterAnswer, String> {
    use super::https_client::{read_body, read_head, read_quoted_body, status_of};
    let head = read_head(reader, MAX_HEAD_BYTES, "the answer's headers")?;
    let status = status_of(&head)?;
    if status != 200 {
        let (body, _) = read_quoted_body(reader, &head, 4096);
        return Ok(CenterAnswer::Refused {
            status,
            detail: crate::output::query::clean(String::from_utf8_lossy(&body).trim()),
        });
    }
    let (body, more) = read_body(reader, &head, MAX_ANSWER_BYTES)?;
    if more {
        return Err(format!(
            "the answer is larger than {MAX_ANSWER_BYTES} bytes"
        ));
    }
    serde_json::from_slice(&body)
        .map(CenterAnswer::Json)
        .map_err(|e| format!("the answer is not JSON: {e}"))
}

/// `value` with every byte outside the unreserved set of
/// [RFC 3986 section 2.3](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.3)
/// percent-encoded, for a query string.
#[must_use]
pub fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `route` with the parameters of `pairs` that have a value, encoded.
fn target(route: &str, pairs: &[(&str, Option<String>)]) -> String {
    let query: Vec<String> = pairs
        .iter()
        .filter_map(|(name, value)| value.as_ref().map(|v| format!("{name}={}", encode(v))))
        .collect();
    if query.is_empty() {
        route.to_string()
    } else {
        format!("{route}?{}", query.join("&"))
    }
}

/// What a traffic question asks: the parameters of
/// `GET /v1/fleet/traffic`, each passed as given; the center checks them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrafficAsk {
    /// `from`, RFC 3339.
    pub from: Option<String>,
    /// `to`, RFC 3339.
    pub to: Option<String>,
    /// `member`.
    pub member: Option<String>,
    /// `group_by`, comma-separated.
    pub group_by: Option<String>,
    /// `step_secs`.
    pub step_secs: Option<u64>,
    /// `limit`.
    pub limit: Option<usize>,
}

/// The route and query of a traffic question.
#[must_use]
pub fn traffic_target(ask: &TrafficAsk) -> String {
    target(
        "/v1/fleet/traffic",
        &[
            ("from", ask.from.clone()),
            ("to", ask.to.clone()),
            ("member", ask.member.clone()),
            ("group_by", ask.group_by.clone()),
            ("step_secs", ask.step_secs.map(|s| s.to_string())),
            ("limit", ask.limit.map(|l| l.to_string())),
        ],
    )
}

/// The route and query of an alert question.
#[must_use]
pub fn alerts_target(recent_mins: Option<u64>, baseline_hours: Option<u64>) -> String {
    target(
        "/v1/fleet/alerts",
        &[
            ("recent_mins", recent_mins.map(|m| m.to_string())),
            ("baseline_hours", baseline_hours.map(|h| h.to_string())),
        ],
    )
}

/// The route and query of a question for the other legs of the call
/// `call_id` that `member` pushed.
#[must_use]
pub fn correlated_target(member: &str, call_id: &str, window_secs: Option<u64>) -> String {
    target(
        "/v1/fleet/correlated",
        &[
            ("member", Some(member.to_string())),
            ("call_id", Some(call_id.to_string())),
            ("window_secs", window_secs.map(|s| s.to_string())),
        ],
    )
}

/// The route and query of a members question.
#[must_use]
pub fn members_target(
    member: Option<&str>,
    silent: Option<bool>,
    page: &crate::cli::fleet_args::PageFlags,
) -> String {
    target(
        "/v1/fleet/members",
        &[
            ("member", member.map(str::to_string)),
            ("silent", silent.map(|s| s.to_string())),
            ("limit", page.limit.map(|l| l.to_string())),
            ("cursor", page.cursor.clone()),
        ],
    )
}

/// The route and query of a question for one member's heartbeats.
#[must_use]
pub fn history_target(flags: &crate::cli::fleet_args::HistoryFlags) -> String {
    target(
        &format!("/v1/fleet/members/{}/history", encode(&flags.member)),
        &[
            ("from", flags.from.clone()),
            ("to", flags.to.clone()),
            ("limit", flags.page.limit.map(|l| l.to_string())),
            ("cursor", flags.page.cursor.clone()),
        ],
    )
}

/// The route and query of a call records question.
#[must_use]
pub fn calls_target(flags: &crate::cli::fleet_args::CallsFlags) -> String {
    target(
        "/v1/fleet/calls",
        &[
            ("member", flags.member.clone()),
            ("call_id", flags.call_id.clone()),
            ("from", flags.from.clone()),
            ("to", flags.to.clone()),
            ("limit", flags.page.limit.map(|l| l.to_string())),
            ("cursor", flags.page.cursor.clone()),
        ],
    )
}

/// The route and query of a drill-down: `flags`' window, Call-ID, filter,
/// members and limit, each passed as given; the center checks them.
#[must_use]
pub fn dialogs_target(flags: &crate::cli::fleet_args::DialogsFlags) -> String {
    target(
        "/v1/fleet/dialogs",
        &[
            ("from", flags.from.clone()),
            ("to", flags.to.clone()),
            ("call_id", flags.call_id.clone()),
            ("filter", flags.filter.clone()),
            (
                "member",
                (!flags.member.is_empty()).then(|| flags.member.join(",")),
            ),
            ("limit", flags.limit.map(|l| l.to_string())),
            ("drill_id", flags.drill_id.clone()),
            ("wait_secs", flags.wait_secs.map(|w| w.to_string())),
        ],
    )
}

/// A drill-down answer as a table: a line naming the window and counting
/// the members, then each member with its status and the dialogs it
/// found, and why a member's answer is not whole.
#[must_use]
pub fn render_dialogs(answer: &serde_json::Value) -> String {
    let empty = Vec::new();
    let text = |value: &serde_json::Value, key: &str| cell(&value[key]);
    let mut out = [
        "Drill-down ",
        &text(answer, "from"),
        " to ",
        &text(answer, "to"),
    ]
    .concat();
    for (key, before, after) in [
        ("asked", ": ", " member(s) asked"),
        ("answered", ", ", " answered"),
        ("aged_out", ", ", " aged out"),
        ("unreachable", ", ", " unreachable"),
        ("pending", ", ", " pending"),
        ("timed_out", ", ", " timed out"),
        ("dialogs_found", "; ", " dialog(s) found\n"),
    ] {
        out.extend([before, &text(answer, key), after]);
    }
    for member in answer["members"].as_array().unwrap_or(&empty) {
        out.extend([&text(member, "member"), ": ", &text(member, "status")]);
        if member["error"].is_string() {
            out.extend([" (", &text(member, "error"), ")"]);
        }
        out.push('\n');
        let reply = &member["answer"];
        let mut rows = Vec::new();
        for found in reply["dialogs"].as_array().unwrap_or(&empty) {
            let mut note = String::new();
            for part in found["unfilled"].as_array().unwrap_or(&empty) {
                note.push_str(if note.is_empty() { "unfilled: " } else { "," });
                note.push_str(&cell(part));
            }
            if note.is_empty() {
                note.push('-');
            }
            rows.push(vec![
                ["  ", &text(found, "call_id")].concat(),
                text(found, "source"),
                text(&found["dialog"], "state"),
                note,
            ]);
        }
        if !rows.is_empty() {
            let header = ["  CALL-ID", "SOURCE", "STATE", "NOTE"].map(str::to_string);
            out.push_str(&columns(&header, &rows));
        }
        for reason in reply["incomplete"].as_array().unwrap_or(&empty) {
            out.extend(["  incomplete: ", &cell(reason), "\n"]);
        }
    }
    if answer["partial"].as_bool() == Some(true) {
        out.push_str("partial: a member did not answer whole; see each member above\n");
    }
    if answer["pending"].as_u64().is_some_and(|n| n > 0) {
        out.push_str(&format!(
            "pending: collect the answers with --drill-id {}\n",
            cell(&answer["drill_id"])
        ));
    }
    out
}

/// A value of an answer as a table shows it: `-` for none. A string is a
/// member's or a SIP sender's text (a `To` domain, a claimed version, a
/// Call-ID), so each control character in it becomes U+FFFD
/// ([`crate::output::query::clean`]): it cannot drive the reader's terminal.
fn cell(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "-".to_string(),
        serde_json::Value::String(s) => crate::output::query::clean(s),
        other => other.to_string(),
    }
}

/// One row of the traffic table: the group's values, then its counts.
fn traffic_row(row: &serde_json::Value, dims: &[String]) -> Vec<String> {
    let mut out: Vec<String> = dims.iter().map(|d| cell(&row[d.as_str()])).collect();
    out.extend([
        cell(&row["calls"]),
        cell(&row["asr"]),
        cell(&row["ner"]),
        cell(&row["acd_secs"]),
        cell(&row["setup_ms"]["p50"]),
        cell(&row["mos"]["p50"]),
        cell(&row["loss_pct"]),
    ]);
    out
}

/// `rows` as aligned columns under `header`. A cell built outside [`cell`]
/// is cleaned here, so no table prints a control character.
fn columns(header: &[String], rows: &[Vec<String>]) -> String {
    let cleaned: Vec<Vec<String>>;
    let rows = if rows.iter().flatten().any(|c| c.contains(char::is_control)) {
        cleaned = rows
            .iter()
            .map(|row| row.iter().map(|c| crate::output::query::clean(c)).collect())
            .collect();
        cleaned.as_slice()
    } else {
        rows
    };
    let mut widths: Vec<usize> = header.iter().map(String::len).collect();
    for row in rows {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.len());
        }
    }
    let line = |cells: &[String]| {
        let parts: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        format!("{}\n", parts.join("  ").trim_end())
    };
    let mut out = line(header);
    for row in rows {
        out.push_str(&line(row));
    }
    out
}

/// A traffic answer as a table: one line naming the window and the
/// members, the groups, the groups past the limit, and the total.
#[must_use]
pub fn render_traffic(answer: &serde_json::Value) -> String {
    let dims: Vec<String> = answer["group_by"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut header = dims.clone();
    header.extend(
        [
            "calls",
            "asr",
            "ner",
            "acd_s",
            "setup_p50_ms",
            "mos_p50",
            "loss_pct",
        ]
        .map(str::to_string),
    );
    let mut rows: Vec<Vec<String>> = answer["groups"]
        .as_array()
        .map(|groups| groups.iter().map(|g| traffic_row(g, &dims)).collect())
        .unwrap_or_default();
    let label = |text: &str| {
        let mut row = vec![text.to_string()];
        row.resize(dims.len().max(1), String::new());
        row
    };
    if !answer["other"].is_null() {
        let mut row = label("(other groups)");
        row.extend(traffic_row(&answer["other"], &[]));
        rows.push(row);
    }
    let mut total = label("(total)");
    total.extend(traffic_row(&answer["total"], &[]));
    rows.push(total);
    if dims.is_empty() {
        header.insert(0, String::new());
    }
    let mut out = format!(
        "Traffic from {} to {}: {} member(s), {} rollup(s), {} capture drop(s)\n",
        cell(&answer["from"]),
        cell(&answer["to"]),
        cell(&answer["members"]),
        cell(&answer["rollups"]),
        cell(&answer["capture_drops"])
    );
    out.push_str(&columns(&header, &rows));
    out.push_str(&incomplete_note(answer));
    out
}

/// An alert answer as a table: one line counting the alerts, then one line
/// per alert.
#[must_use]
pub fn render_alerts(answer: &serde_json::Value) -> String {
    let alerts = answer["alerts"].as_array().cloned().unwrap_or_default();
    let mut out = format!("Alerts at {}: {}\n", cell(&answer["now"]), alerts.len());
    let rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|a| vec![cell(&a["rule"]), cell(&a["member"]), cell(&a["detail"])])
        .collect();
    if !rows.is_empty() {
        out.push_str(&columns(
            &["rule", "member", "detail"].map(str::to_string),
            &rows,
        ));
    }
    out.push_str(&incomplete_note(answer));
    out
}

/// A legs answer as a table: one line naming the call and counting its
/// legs, one line per leg, and a line for each thing the answer could not
/// compare.
#[must_use]
pub fn render_correlated(answer: &serde_json::Value) -> String {
    let source = &answer["source"];
    let legs = answer["legs"].as_array().cloned().unwrap_or_default();
    let mut out = format!(
        "Legs of {} on {}: {} leg(s)\n",
        cell(&source["call_id"]),
        cell(&source["member"]),
        cell(&answer["total_matched"])
    );
    let rows: Vec<Vec<String>> = legs
        .iter()
        .map(|leg| {
            ["member", "call_id", "strategy", "score", "selected_by"]
                .iter()
                .map(|k| cell(&leg[*k]))
                .collect()
        })
        .collect();
    if !rows.is_empty() {
        out.push_str(&columns(
            &["member", "call_id", "strategy", "score", "selected_by"].map(str::to_string),
            &rows,
        ));
    }
    let shown = legs.len() as u64;
    if let Some(more) = answer["total_matched"].as_u64().filter(|n| *n > shown) {
        out.push_str(&format!(
            "{} more leg(s) past the first {shown}\n",
            more - shown
        ));
    }
    if source["keyed"].as_bool() == Some(false) {
        out.push_str(
            "the call's record carries no keys (pushed by release 0.5.299 or earlier): no leg can \
             be joined to it\n",
        );
    }
    if let Some(n) = answer["unkeyed"].as_u64().filter(|n| *n > 0) {
        out.push_str(&format!(
            "{n} record(s) in the window carry no keys and were not compared\n"
        ));
    }
    let waiting = answer["members_waiting"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !waiting.is_empty() {
        let names: Vec<String> = waiting.iter().map(|m| cell(&m["member"])).collect();
        let more = answer["total_waiting"]
            .as_u64()
            .and_then(|total| total.checked_sub(waiting.len() as u64))
            .filter(|more| *more > 0)
            .map(|more| format!(" and {more} more"))
            .unwrap_or_default();
        out.push_str(&format!(
            "call records still wait in the spool of {}{more}: a leg may not have arrived yet\n",
            names.join(", ")
        ));
    }
    out.push_str(&incomplete_note(answer));
    out
}

/// A members answer as a table: one line per member, then one line
/// counting them, and the cursor of the next page when there is one.
#[must_use]
pub fn render_members(answer: &serde_json::Value) -> String {
    let members = answer["members"].as_array().cloned().unwrap_or_default();
    let rows: Vec<Vec<String>> = members
        .iter()
        .map(|m| {
            // A version a member claims is its own text: shown as `cell` shows it.
            let build = cell(&serde_json::json!(super::fleet_rollups::build_of(
                &m["self_reported"]["inventory"]
            )));
            vec![
                cell(&m["member"]),
                cell(&m["silent"]),
                cell(&m["seconds_since_heartbeat"]),
                build,
                cell(&m["verified"]["peer"]),
                cell(&m["streams_active"]),
                cell(&m["clock_offset_secs"]),
            ]
        })
        .collect();
    let mut out = columns(
        &[
            "member",
            "silent",
            "last_heard_s",
            "build",
            "peer",
            "streams",
            "clock_offset_s",
        ]
        .map(str::to_string),
        &rows,
    );
    let silent = members.iter().filter(|m| m["silent"] == true).count();
    out.push_str(&format!(
        "{} member(s), {silent} silent, at {}\n",
        members.len(),
        cell(&answer["now"])
    ));
    if answer["center"]["store_writable"] == false {
        out.push_str(&format!(
            "the center cannot write its store since {}: {}\n",
            cell(&answer["center"]["degraded_since"]),
            cell(&answer["center"]["last_error"])
        ));
    }
    out.push_str(&next_note(answer));
    out
}

/// A heartbeats answer as a table: one line per heartbeat, newest first.
#[must_use]
pub fn render_history(answer: &serde_json::Value) -> String {
    let rows: Vec<Vec<String>> = answer["heartbeats"]
        .as_array()
        .map(|beats| {
            beats
                .iter()
                .map(|b| {
                    vec![
                        cell(&b["verified"]["received_at"]),
                        cell(&b["self_reported"]["stream"]),
                        cell(&b["self_reported"]["seq"]),
                        cell(&b["self_reported"]["sent_at"]),
                        cell(&b["verified"]["peer"]),
                    ]
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = format!(
        "Heartbeats of {}: {}\n",
        cell(&answer["member"]),
        rows.len()
    );
    if !rows.is_empty() {
        out.push_str(&columns(
            &["received_at", "stream", "seq", "sent_at", "peer"].map(str::to_string),
            &rows,
        ));
    }
    out.push_str(&next_note(answer));
    out.push_str(&incomplete_note(answer));
    out
}

/// A call records answer as a table: one line per record, newest first.
#[must_use]
pub fn render_calls(answer: &serde_json::Value) -> String {
    let rows: Vec<Vec<String>> = answer["calls"]
        .as_array()
        .map(|calls| {
            calls
                .iter()
                .map(|c| {
                    vec![
                        cell(&c["received_at"]),
                        cell(&c["member"]),
                        cell(&c["selected_by"]),
                        cell(&c["call"]["call_id"]),
                    ]
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = format!("Call records: {}\n", rows.len());
    if !rows.is_empty() {
        out.push_str(&columns(
            &["received_at", "member", "selected_by", "call_id"].map(str::to_string),
            &rows,
        ));
    }
    out.push_str(&next_note(answer));
    out.push_str(&incomplete_note(answer));
    out
}

/// The line that gives the cursor of the next page, or nothing on the
/// last one.
fn next_note(answer: &serde_json::Value) -> String {
    if answer["next"].is_string() {
        format!(
            "more: pass --cursor {} for the next page\n",
            cell(&answer["next"])
        )
    } else {
        String::new()
    }
}

/// The line that says an answer left files unread, or nothing.
fn incomplete_note(answer: &serde_json::Value) -> String {
    if answer["complete"].as_bool() == Some(false) {
        format!(
            "incomplete: {} file(s) refused, {} not read; the center's log names them\n",
            answer["refused"].as_array().map_or(0, Vec::len),
            cell(&answer["files_not_read"])
        )
    } else {
        String::new()
    }
}

/// What a command prints and exits with for `answer`: the JSON or the
/// table `render` draws, and 0, or 1 when the answer is incomplete or
/// `alarming` says it calls for a look.
fn shown(
    answer: &serde_json::Value,
    json: bool,
    render: fn(&serde_json::Value) -> String,
    alarming: bool,
) -> (String, i32) {
    let text = if json {
        serde_json::to_string_pretty(answer).map_or_else(|e| e.to_string(), |t| t + "\n")
    } else {
        crate::text::answer_text(&render(answer)).into_owned()
    };
    let complete = answer["complete"].as_bool() != Some(false);
    (text, i32::from(!complete || alarming))
}

/// `sipnab fleet traffic` or `sipnab fleet alerts`: ask `client` for
/// `target`, print the answer and return the exit code. 0 when the center
/// answered whole and, for alerts, raised none; 1 when it raised one, left
/// a file unread, refused the question or could not be reached.
fn ask_and_print(
    client: &CenterClient,
    target: &str,
    json: bool,
    render: fn(&serde_json::Value) -> String,
    alarms: fn(&serde_json::Value) -> bool,
    command: &str,
) -> i32 {
    use std::io::Write as _;
    match client.get(target) {
        Ok(CenterAnswer::Json(answer)) => {
            let (text, code) = shown(&answer, json, render, alarms(&answer));
            if super::batch::write_stdout(&text) {
                code
            } else {
                1
            }
        }
        Ok(CenterAnswer::Refused { status, detail }) => {
            let _ = writeln!(
                std::io::stderr(),
                "sipnab fleet {command}: {} answered {status}: {detail}",
                client.url()
            );
            1
        }
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "sipnab fleet {command}: {}: {e}",
                client.url()
            );
            1
        }
    }
}

/// `sipnab fleet traffic`. Returns the exit code.
pub fn traffic_command(flags: crate::cli::fleet_args::TrafficFlags) -> i32 {
    let ask = TrafficAsk {
        from: flags.from,
        to: flags.to,
        member: flags.member,
        group_by: flags.group_by,
        step_secs: flags.step_secs,
        limit: flags.limit,
    };
    with_center(&flags.center, "fleet traffic", |client| {
        ask_and_print(
            client,
            &traffic_target(&ask),
            flags.center.json,
            render_traffic,
            |_| false,
            "traffic",
        )
    })
}

/// `sipnab fleet alerts`. Returns the exit code.
pub fn alerts_command(flags: crate::cli::fleet_args::AlertFlags) -> i32 {
    let target = alerts_target(flags.recent_mins, flags.baseline_hours);
    with_center(&flags.center, "fleet alerts", |client| {
        ask_and_print(
            client,
            &target,
            flags.center.json,
            render_alerts,
            |answer| answer["count"].as_u64().is_some_and(|n| n > 0),
            "alerts",
        )
    })
}

/// `sipnab fleet correlated`. Returns the exit code.
pub fn correlated_command(flags: crate::cli::fleet_args::CorrelatedFlags) -> i32 {
    let target = correlated_target(&flags.member, &flags.call_id, flags.window_secs);
    with_center(&flags.center, "fleet correlated", |client| {
        ask_and_print(
            client,
            &target,
            flags.center.json,
            render_correlated,
            |_| false,
            "correlated",
        )
    })
}

/// `sipnab fleet members`. Returns the exit code.
pub fn members_command(flags: crate::cli::fleet_args::MembersFlags) -> i32 {
    let silent = match (flags.silent, flags.reporting) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    };
    let target = members_target(flags.member.as_deref(), silent, &flags.page);
    with_center(&flags.center, "fleet members", |client| {
        ask_and_print(
            client,
            &target,
            flags.center.json,
            render_members,
            |_| false,
            "members",
        )
    })
}

/// `sipnab fleet history`. Returns the exit code.
pub fn history_command(flags: crate::cli::fleet_args::HistoryFlags) -> i32 {
    let target = history_target(&flags);
    with_center(&flags.center, "fleet history", |client| {
        ask_and_print(
            client,
            &target,
            flags.center.json,
            render_history,
            |_| false,
            "history",
        )
    })
}

/// `sipnab fleet calls`. Returns the exit code.
pub fn calls_command(flags: crate::cli::fleet_args::CallsFlags) -> i32 {
    let target = calls_target(&flags);
    with_center(&flags.center, "fleet calls", |client| {
        ask_and_print(
            client,
            &target,
            flags.center.json,
            render_calls,
            |_| false,
            "calls",
        )
    })
}

/// `sipnab fleet dialogs`. Returns the exit code: 1 on a partial answer.
pub fn dialogs_command(flags: crate::cli::fleet_args::DialogsFlags) -> i32 {
    let target = dialogs_target(&flags);
    with_center(&flags.center, "fleet dialogs", |client| {
        ask_and_print(
            client,
            &target,
            flags.center.json,
            render_dialogs,
            |answer| answer["partial"].as_bool() != Some(false),
            "dialogs",
        )
    })
}

/// Open the center `flags` names, drop privileges as the early-exit row
/// `row` plans when started as root, and run `ask`. Returns its exit code,
/// or 2 when the center file or the drop is refused.
fn with_center(
    flags: &crate::cli::fleet_args::CenterFlags,
    row: &str,
    ask: impl FnOnce(&CenterClient) -> i32,
) -> i32 {
    use std::io::Write as _;
    crate::app::bootstrap::install_tls_rules(
        crate::config::TlsProfile::effective(flags.tls_profile, None),
        !flags.no_classical_tls,
    );
    // The files first, then the drop, then the network (COMMANDS-KEEP-ROOT).
    let client = match CenterClient::open(&flags.center, Duration::from_secs(flags.timeout)) {
        Ok(client) => client,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "sipnab {row}: {e}");
            return 2;
        }
    };
    if crate::privilege::is_root() {
        crate::app::bootstrap::init_logging_at("warn");
    }
    if let Err(e) = crate::early_exit::confine(row, flags.run_as.asked(), &[]) {
        let _ = writeln!(std::io::stderr(), "sipnab {e}");
        return 2;
    }
    ask(&client)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The answer `wire` holds, as [`CenterClient::get`] reads it.
    fn answer_of(wire: &[u8]) -> Result<CenterAnswer, String> {
        read_answer(&mut std::io::BufReader::new(wire))
    }

    #[test]
    fn success_a_traffic_target_encodes_each_parameter() {
        let target = traffic_target(&TrafficAsk {
            from: Some("2026-12-17T10:00:00+01:00".to_string()),
            group_by: Some("member,codec".to_string()),
            limit: Some(5),
            ..TrafficAsk::default()
        });
        assert_eq!(
            target,
            "/v1/fleet/traffic?from=2026-12-17T10%3A00%3A00%2B01%3A00&group_by=member%2Ccodec&limit=5",
            "a '+' in an offset must not reach the center as a space"
        );
    }

    #[test]
    fn edge_a_bare_question_has_no_query() {
        assert_eq!(
            traffic_target(&TrafficAsk::default()),
            "/v1/fleet/traffic",
            "no '?'"
        );
        assert_eq!(alerts_target(None, None), "/v1/fleet/alerts", "no '?'");
        assert_eq!(
            alerts_target(Some(5), Some(24)),
            "/v1/fleet/alerts?recent_mins=5&baseline_hours=24",
            "both"
        );
    }

    #[test]
    fn success_a_200_is_the_json() -> TestResult {
        let got = answer_of(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"count\":0}")?;
        assert_eq!(
            got,
            CenterAnswer::Json(serde_json::json!({"count": 0})),
            "the body"
        );
        Ok(())
    }

    #[test]
    fn failure_a_400_keeps_the_centers_reason() -> TestResult {
        let body = br#"{"detail":"limit must be a number from 1 to 1000"}"#;
        let wire = [
            format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
            body,
        ]
        .concat();
        let got = answer_of(&wire)?;
        assert!(
            matches!(&got, CenterAnswer::Refused { status: 400, detail } if detail.contains("limit must be")),
            "{got:?}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_body_that_is_not_json_is_refused() {
        let got = answer_of(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnot");
        assert!(
            got.is_err_and(|e| e.contains("not JSON")),
            "a 200 must carry JSON"
        );
    }

    #[test]
    fn failure_a_center_file_of_two_hosts_is_refused() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.toml");
        std::fs::write(
            &path,
            "[[host]]\nname = \"a\"\nurl = \"https://a\"\ntoken_file = \"t\"\n\
             [[host]]\nname = \"b\"\nurl = \"https://b\"\ntoken_file = \"t\"\n",
        )?;
        let got = CenterClient::open(&path, Duration::from_secs(1));
        assert!(got.is_err_and(|e| e.contains("names 2")), "one center only");
        Ok(())
    }

    #[test]
    fn failure_a_refused_token_file_answers_every_question() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.toml");
        std::fs::write(
            &path,
            format!(
                "[[host]]\nname = \"c\"\nurl = \"https://127.0.0.1:9\"\ntoken_file = \"{}\"\n",
                dir.path().join("absent.token").display()
            ),
        )?;
        let client = CenterClient::open(&path, Duration::from_secs(1))?;
        let got = client.get("/v1/fleet/alerts");
        assert!(
            got.is_err_and(|e| e.contains("token_file")),
            "the reason is the token file"
        );
        Ok(())
    }

    #[test]
    fn success_the_traffic_table_names_each_group_and_the_total() {
        let answer = serde_json::json!({
            "from": "2026-12-17T09:00:00Z", "to": "2026-12-17T10:00:00Z",
            "members": 2, "rollups": 3, "capture_drops": 0,
            "group_by": ["member"],
            "groups": [{"member": "edge-a", "calls": 3, "asr": 0.667, "ner": 1.0,
                        "acd_secs": 60.0, "setup_ms": {"p50": 300}, "mos": {"p50": 4.3},
                        "loss_pct": 0.0}],
            "other": null,
            "total": {"calls": 3, "asr": 0.667, "ner": 1.0, "acd_secs": 60.0,
                      "setup_ms": {"p50": 300}, "mos": {"p50": 4.3}, "loss_pct": 0.0},
            "complete": true
        });
        let table = render_traffic(&answer);
        assert!(table.contains("2 member(s), 3 rollup(s)"), "{table}");
        assert!(
            table
                .lines()
                .any(|l| l.starts_with("edge-a") && l.contains("0.667")),
            "{table}"
        );
        assert!(table.lines().any(|l| l.starts_with("(total)")), "{table}");
        assert!(!table.contains("incomplete"), "{table}");
    }

    #[test]
    fn edge_an_incomplete_answer_exits_1_and_says_so() {
        let answer = serde_json::json!({"now": "x", "alerts": [], "count": 0,
                                        "complete": false, "refused": [{}], "files_not_read": 0});
        let (text, code) = shown(&answer, false, render_alerts, false);
        assert_eq!(code, 1, "an answer missing a file is not a clean answer");
        assert!(text.contains("incomplete: 1 file(s) refused"), "{text}");
    }

    #[test]
    fn success_an_alert_answer_lists_each_alert() {
        let answer = serde_json::json!({"now": "2026-12-17T10:00:00Z", "count": 1, "complete": true,
            "alerts": [{"rule": "asr_drop", "member": "edge-a", "detail": "edge-a: ASR 0.2"}]});
        let (text, code) = shown(&answer, false, render_alerts, true);
        assert_eq!(code, 1, "an alert calls for a look");
        assert!(text.contains("asr_drop  edge-a"), "{text}");
    }

    #[test]
    fn edge_json_output_is_the_answer_itself() -> TestResult {
        let answer = serde_json::json!({"count": 0, "alerts": [], "complete": true});
        let (text, code) = shown(&answer, true, render_alerts, false);
        assert_eq!(code, 0, "no alert, complete");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text)?,
            answer,
            "verbatim"
        );
        Ok(())
    }

    #[test]
    fn success_a_correlated_target_encodes_the_call() {
        assert_eq!(
            correlated_target("sbc", "a@192.0.2.10", Some(600)),
            "/v1/fleet/correlated?member=sbc&call_id=a%40192.0.2.10&window_secs=600",
            "every parameter, encoded"
        );
        assert_eq!(
            correlated_target("sbc", "a", None),
            "/v1/fleet/correlated?member=sbc&call_id=a",
            "no window: the center's default"
        );
    }

    #[test]
    fn success_the_legs_table_names_each_leg_and_its_strategy() {
        let answer = serde_json::json!({
            "source": {"member": "sbc", "call_id": "a@x", "keyed": true},
            "legs": [{"member": "pbx", "call_id": "b@y", "strategy": "session_id",
                      "score": 100, "selected_by": "failed"}],
            "total_matched": 1, "unkeyed": 0, "complete": true});
        let (text, code) = shown(&answer, false, render_correlated, false);
        assert_eq!(code, 0, "answered whole");
        assert!(text.starts_with("Legs of a@x on sbc: 1 leg(s)\n"), "{text}");
        assert!(
            text.contains("pbx     b@y      session_id  100    failed"),
            "{text}"
        );
    }

    #[test]
    fn failure_a_source_without_keys_and_unkeyed_records_are_said() {
        let answer = serde_json::json!({
            "source": {"member": "sbc", "call_id": "a", "keyed": false},
            "legs": [], "total_matched": 0, "unkeyed": 3, "complete": true});
        let text = render_correlated(&answer);
        assert!(text.contains("carries no keys"), "{text}");
        assert!(
            text.contains("3 record(s) in the window carry no keys"),
            "{text}"
        );
    }

    /// Text a member or a SIP sender wrote reaches every table as U+FFFD
    /// for each control character: a rollup's `To` domain, an alert's
    /// detail, a leg's Call-ID, and a cell built outside [`cell`].
    #[test]
    fn failure_member_and_wire_text_cannot_drive_the_terminal() {
        let esc = "x\u{1b}[2J\u{9b}y";
        let shown = "x\u{FFFD}[2J\u{FFFD}y";
        let traffic = render_traffic(&serde_json::json!({
            "group_by": ["to_domain"],
            "groups": [{"to_domain": esc, "calls": 1}],
            "total": {"calls": 1}, "complete": true}));
        let alerts = render_alerts(&serde_json::json!({"now": "n", "complete": true,
            "alerts": [{"rule": "version_split", "member": null, "detail": esc}]}));
        let legs = render_correlated(&serde_json::json!({
            "source": {"member": "sbc", "call_id": esc, "keyed": true},
            "legs": [{"member": "pbx", "call_id": esc, "strategy": "call_id", "score": 1,
                      "selected_by": "all"}],
            "total_matched": 1, "complete": true}));
        let dialogs = render_dialogs(&serde_json::json!({
            "members": [
                {"member": "sbc", "status": "answered", "answer": {
                    "dialogs": [{"call_id": esc, "source": "memory",
                                 "dialog": {"state": esc}, "unfilled": [esc]}],
                    "incomplete": [esc]}},
                {"member": "pbx", "status": "unreachable", "error": esc}],
            "partial": true}));
        let table = columns(&["h".to_string()], &[vec![esc.to_string()]]);
        for (name, text, times) in [
            ("traffic", traffic, 1),
            ("alerts", alerts, 1),
            ("legs", legs, 2),
            ("dialogs", dialogs, 5),
            ("columns", table, 1),
        ] {
            assert!(
                !text.contains(['\u{1b}', '\u{9b}']),
                "{name}: no control character reaches the terminal: {text:?}"
            );
            assert_eq!(
                text.matches(shown).count(),
                times,
                "{name}: the value is shown with U+FFFD in place of each escape: {text}"
            );
        }
    }

    /// The reason a center gives with a refusal is printed to stderr and
    /// handed to an agent: its control characters are U+FFFD.
    #[test]
    fn failure_a_refusal_detail_cannot_drive_the_terminal() -> TestResult {
        let got = answer_of(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 6\r\n\r\nno\x1b[2J")?;
        assert_eq!(
            got,
            CenterAnswer::Refused {
                status: 400,
                detail: "no\u{FFFD}[2J".to_string()
            },
            "the escape in the refusal is U+FFFD"
        );
        Ok(())
    }

    #[test]
    fn success_members_whose_call_records_wait_are_named() {
        let answer = serde_json::json!({
            "source": {"member": "sbc", "call_id": "a", "keyed": true},
            "legs": [], "total_matched": 0, "unkeyed": 0, "complete": true, "refused": [],
            "files_not_read": 0,
            "members_waiting": [{"member": "pbx", "waiting_call_batches": 2},
                                {"member": "gw", "waiting_call_batches": 1}],
            "total_waiting": 3});
        let text = render_correlated(&answer);
        assert!(
            text.contains(
                "call records still wait in the spool of pbx, gw and 1 more: a leg may not have \
                 arrived yet"
            ),
            "no leg is not read as no other leg: {text}"
        );
    }

    #[test]
    fn edge_legs_past_the_cap_and_an_incomplete_answer_are_said() {
        let answer = serde_json::json!({
            "source": {"member": "sbc", "call_id": "a", "keyed": true},
            "legs": [{"member": "pbx", "call_id": "b", "strategy": "via_branch", "score": 80,
                      "selected_by": "all"}],
            "total_matched": 101, "unkeyed": 0, "complete": false, "refused": [],
            "files_not_read": 2});
        let (text, code) = shown(&answer, false, render_correlated, false);
        assert_eq!(code, 1, "an incomplete answer exits 1");
        assert!(text.contains("100 more leg(s) past the first 1"), "{text}");
        assert!(text.contains("incomplete:"), "{text}");
    }
}
