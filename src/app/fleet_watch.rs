// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What a fleet center says about itself (docs/fleet.md, "Watch the
//! center"): whether it can write its store, the requests it answered and
//! refused, the alerts that fire, and the command it runs when one starts
//! or ends.
//!
//! - [`Health`]: a store that cannot be written makes the center degraded
//!   until a write succeeds. The first failure is logged once, and then one
//!   line a minute counts the batches refused.
//! - [`Requests`]: each answer counted by route and status, and the
//!   refused ones (`400`, `401`, `403`, `408`, `413`) summed into one line
//!   a minute naming the token ids and addresses.
//! - [`Monitor`]: the alert rules are evaluated every minute; an alert that
//!   starts or ends is logged, counted in `/metrics`, and handed to the
//!   `--alert-exec` command ([`Hook`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use chrono::{DateTime, Utc};

use super::fleet_rollups::Alert;

/// The most ids a summary line names; the rest are counted.
pub const MAX_NAMED: usize = 10;

/// `items` as a list for a log line: the first [`MAX_NAMED`], then how
/// many more.
#[must_use]
pub fn named<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::new();
    let mut more = 0usize;
    for (i, item) in items.into_iter().enumerate() {
        if i < MAX_NAMED {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(item);
        } else {
            more += 1;
        }
    }
    if more > 0 {
        let _ = write!(out, " and {more} more");
    }
    out
}

/// Since when, and why, the center cannot write its store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Degraded {
    /// The first failure.
    pub since: DateTime<Utc>,
    /// The newest failure's error.
    pub last_error: String,
    /// The batches refused since then.
    pub refused: u64,
    /// `refused` as the last log line counted it.
    logged: u64,
}

/// Whether the center can write its store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Health {
    /// Set while the store cannot be written.
    pub degraded: Option<Degraded>,
    /// Batches refused because the store could not be written, since the
    /// center started.
    pub refused_total: u64,
}

impl Health {
    /// A write of the store failed at `now` with `error`. Logs the first
    /// failure of a degraded time once, at ERROR.
    pub fn failed(&mut self, now: DateTime<Utc>, error: &str) {
        self.refused_total = self.refused_total.saturating_add(1);
        match &mut self.degraded {
            Some(d) => {
                d.refused = d.refused.saturating_add(1);
                error.clone_into(&mut d.last_error);
            }
            None => {
                tracing::error!(
                    "fleet center: the store could not be written: {error}; the center answers \
                     members 503 until it can, and logs the refused batches once a minute"
                );
                self.degraded = Some(Degraded {
                    since: now,
                    last_error: error.to_string(),
                    refused: 1,
                    logged: 1,
                });
            }
        }
    }

    /// A write of the store succeeded at `now`. Returns whether that ended a
    /// degraded time, which is logged.
    pub fn written(&mut self, now: DateTime<Utc>) -> bool {
        let Some(d) = self.degraded.take() else {
            return false;
        };
        tracing::info!(
            "fleet center: the store is written again, after {} s; {} batch(es) were refused \
             meanwhile and members send them again",
            now.signed_duration_since(d.since).num_seconds().max(0),
            d.refused
        );
        true
    }

    /// Say, once a minute while the store cannot be written, how many
    /// batches were refused since the last such line. Returns that count;
    /// `None`, and no line, when there was none.
    pub fn log_minute(&mut self) -> Option<u64> {
        let d = self.degraded.as_mut()?;
        let new = d.refused.saturating_sub(d.logged);
        if new == 0 {
            return None;
        }
        d.logged = d.refused;
        tracing::warn!(
            "fleet center: the store still cannot be written ({}); {new} batch(es) refused in \
             the last minute, {} since {}",
            d.last_error,
            d.refused,
            d.since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        );
        Some(new)
    }

    /// What the members answer and `/readyz` say of the store.
    #[must_use]
    pub fn json(&self) -> serde_json::Value {
        let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        match &self.degraded {
            None => serde_json::json!({
                "store_writable": true,
                "degraded_since": null,
                "last_error": null,
                "refused": 0,
            }),
            Some(d) => serde_json::json!({
                "store_writable": false,
                "degraded_since": secs(d.since),
                "last_error": d.last_error,
                "refused": d.refused,
            }),
        }
    }
}

/// Whether an answer of `status` is a refusal [`Requests`] logs: the
/// request was not one the center takes, as opposed to one it could not
/// take now (`503`, which the member's own log reports).
#[must_use]
pub fn is_refusal(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 408 | 413)
}

/// The requests the center answered since it started, and the refusals
/// since the last summary line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requests {
    /// Answers by route and status.
    pub answered: BTreeMap<(String, u16), u64>,
    /// Refusals since the last summary, by status.
    refused: BTreeMap<u16, u64>,
    /// The token ids the refused requests claimed, unverified.
    refused_ids: BTreeSet<String>,
    /// The addresses they came from.
    refused_peers: BTreeSet<String>,
}

impl Requests {
    /// The most token ids, and addresses, one summary keeps.
    const KEPT: usize = 64;

    /// Count an answer of `status` on `route`; a refusal also notes the
    /// token id the request claimed, when it claimed one, and its address.
    pub fn answered(&mut self, route: &str, status: u16, id: Option<String>, peer: String) {
        *self
            .answered
            .entry((route.to_string(), status))
            .or_default() += 1;
        if !is_refusal(status) {
            return;
        }
        *self.refused.entry(status).or_default() += 1;
        if let Some(id) = id
            && self.refused_ids.len() < Self::KEPT
        {
            self.refused_ids.insert(id);
        }
        if self.refused_peers.len() < Self::KEPT {
            self.refused_peers.insert(peer);
        }
    }

    /// The refusals since the last summary, which it forgets: the count,
    /// the counts by status, the token ids claimed (`-` for none) and the
    /// addresses. `None` when there was none.
    pub fn take_refusals(&mut self) -> Option<(u64, String, String, String)> {
        if self.refused.is_empty() {
            return None;
        }
        let total: u64 = self.refused.values().sum();
        let by_status: Vec<String> = self
            .refused
            .iter()
            .map(|(status, n)| format!("{status} x{n}"))
            .collect();
        let ids = if self.refused_ids.is_empty() {
            "-".to_string()
        } else {
            named(self.refused_ids.iter().map(String::as_str))
        };
        let peers = named(self.refused_peers.iter().map(String::as_str));
        self.refused.clear();
        self.refused_ids.clear();
        self.refused_peers.clear();
        Some((total, by_status.join(", "), ids, peers))
    }

    /// Log the refusals since the last summary in one line, and forget
    /// them.
    pub fn log_refusals(&mut self) {
        if let Some((total, by_status, ids, peers)) = self.take_refusals() {
            tracing::warn!(
                "fleet center: {total} request(s) refused in the last minute ({by_status}); \
                 token ids claimed: {ids}; from: {peers}"
            );
        }
    }
}

/// An alert that fires: since when, and what it said last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firing {
    /// When the evaluation that first found it ran.
    pub since: DateTime<Utc>,
    /// Its newest detail.
    pub detail: String,
}

/// An alert, by rule and member.
pub type AlertKey = (String, Option<String>);

/// An alert that started or ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// `firing` or `resolved`.
    pub state: &'static str,
    /// The rule.
    pub rule: String,
    /// The member, none for a rule about the fleet.
    pub member: Option<String>,
    /// What the alert said.
    pub detail: String,
    /// When it started firing.
    pub since: DateTime<Utc>,
}

/// The alerts that fire, kept from one evaluation to the next.
#[derive(Debug, Default)]
pub struct Monitor {
    /// By rule and member.
    firing: BTreeMap<AlertKey, Firing>,
    /// Evaluations run.
    pub evaluations: u64,
}

impl Monitor {
    /// Take the alerts an evaluation at `now` found, and return what
    /// started (in `alerts`' order) and what ended (by rule and member).
    pub fn update(&mut self, now: DateTime<Utc>, alerts: &[Alert]) -> Vec<Change> {
        self.evaluations = self.evaluations.saturating_add(1);
        let mut changes = Vec::new();
        let mut found = BTreeSet::new();
        for alert in alerts {
            let key: AlertKey = (alert.rule.to_string(), alert.member.clone());
            found.insert(key.clone());
            match self.firing.get_mut(&key) {
                Some(firing) => alert.detail.clone_into(&mut firing.detail),
                None => {
                    self.firing.insert(
                        key,
                        Firing {
                            since: now,
                            detail: alert.detail.clone(),
                        },
                    );
                    changes.push(Change {
                        state: "firing",
                        rule: alert.rule.to_string(),
                        member: alert.member.clone(),
                        detail: alert.detail.clone(),
                        since: now,
                    });
                }
            }
        }
        let ended: Vec<AlertKey> = self
            .firing
            .keys()
            .filter(|key| !found.contains(*key))
            .cloned()
            .collect();
        for key in ended {
            if let Some(firing) = self.firing.remove(&key) {
                changes.push(Change {
                    state: "resolved",
                    rule: key.0,
                    member: key.1,
                    detail: firing.detail,
                    since: firing.since,
                });
            }
        }
        changes
    }

    /// Since when the alert of `rule` about `member` fires, when it does.
    #[must_use]
    pub fn since(&self, rule: &str, member: Option<&str>) -> Option<DateTime<Utc>> {
        self.firing
            .get(&(rule.to_string(), member.map(str::to_string)))
            .map(|f| f.since)
    }

    /// How many alerts of each rule fire.
    #[must_use]
    pub fn firing_by_rule(&self) -> BTreeMap<&str, u64> {
        let mut out = BTreeMap::new();
        for (rule, _) in self.firing.keys() {
            *out.entry(rule.as_str()).or_default() += 1;
        }
        out
    }
}

/// Log `changes`: one line per rule and state, naming the members.
pub fn log_changes(changes: &[Change]) {
    let mut by: BTreeMap<(&str, &str), Vec<&Change>> = BTreeMap::new();
    for change in changes {
        by.entry((change.state, change.rule.as_str()))
            .or_default()
            .push(change);
    }
    for ((state, rule), list) in by {
        if state == "firing" {
            log_firing(rule, &list);
        } else {
            log_resolved(rule, &list);
        }
    }
}

/// Log the alerts of `rule` that started, one line for many.
fn log_firing(rule: &str, list: &[&Change]) {
    match list {
        [one] => tracing::warn!("fleet alert {rule} firing: {}", one.detail),
        many => tracing::warn!(
            "fleet alert {rule} firing for {} member(s): {}",
            many.len(),
            named(many.iter().filter_map(|c| c.member.as_deref()))
        ),
    }
}

/// Log the alerts of `rule` that ended, one line for many.
fn log_resolved(rule: &str, list: &[&Change]) {
    match list {
        [one] => tracing::info!("fleet alert {rule} resolved: {}", one.detail),
        many => tracing::info!(
            "fleet alert {rule} resolved for {} member(s): {}",
            many.len(),
            named(many.iter().filter_map(|c| c.member.as_deref()))
        ),
    }
}

/// The most `--alert-exec` commands that run at once. Past it a change is
/// logged and counted, and its command does not run: the bound of
/// `--alert-exec` on a capture.
pub const MAX_HOOK_CHILDREN: usize = 100;

/// The `--alert-exec` command, run through `sh -c` for each alert that
/// starts or ends, with the alert in `SIPNAB_FLEET_ALERT_*` variables and
/// never in the command line.
#[derive(Debug)]
pub struct Hook {
    /// The command line.
    command: String,
    /// The environment it starts with.
    env: crate::security::hook_env::HookEnv,
    /// The commands still running.
    children: Vec<std::process::Child>,
    /// Commands not run: past [`MAX_HOOK_CHILDREN`], or the spawn failed.
    pub dropped: u64,
    /// Commands started.
    pub spawned: u64,
}

impl Hook {
    /// The hook running `command`.
    #[must_use]
    pub fn new(command: String) -> Self {
        Self {
            command,
            env: crate::security::hook_env::HookEnv::from_process(&[]),
            children: Vec::new(),
            dropped: 0,
            spawned: 0,
        }
    }

    /// Run the command for each of `changes`, while fewer than
    /// [`MAX_HOOK_CHILDREN`] run. One line says how many did not run.
    pub fn run(&mut self, changes: &[Change]) {
        self.children
            .retain_mut(|child| child.try_wait().ok().flatten().is_none());
        let mut not_run = 0u64;
        for change in changes {
            if self.children.len() >= MAX_HOOK_CHILDREN {
                not_run += 1;
                continue;
            }
            let mut command = std::process::Command::new("sh");
            command.arg("-c").arg(&self.command);
            self.env.apply(&mut command);
            command
                .env("SIPNAB_FLEET_ALERT_STATE", change.state)
                .env("SIPNAB_FLEET_ALERT_RULE", &change.rule)
                .env(
                    "SIPNAB_FLEET_ALERT_MEMBER",
                    change.member.as_deref().unwrap_or_default(),
                )
                .env("SIPNAB_FLEET_ALERT_DETAIL", &change.detail)
                .env(
                    "SIPNAB_FLEET_ALERT_SINCE",
                    change
                        .since
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                )
                .stdin(std::process::Stdio::null());
            match command.spawn() {
                Ok(child) => {
                    self.spawned = self.spawned.saturating_add(1);
                    self.children.push(child);
                }
                Err(e) => {
                    tracing::warn!("fleet center: --alert-exec did not start: {e}");
                    not_run += 1;
                }
            }
        }
        if not_run > 0 {
            self.dropped = self.dropped.saturating_add(not_run);
            tracing::warn!(
                "fleet center: --alert-exec was not run for {not_run} alert change(s): \
                 {MAX_HOOK_CHILDREN} commands still run or the command did not start; the \
                 changes are logged above"
            );
        }
    }
}

/// One series of the center's `/metrics`.
pub struct Series<'a> {
    /// The name.
    pub name: &'a str,
    /// `counter` or `gauge`.
    pub kind: &'a str,
    /// The help text.
    pub help: &'a str,
    /// Each sample: its labels, as `name="value"` pairs, and its value.
    pub samples: Vec<(Vec<(&'a str, String)>, f64)>,
}

/// `series` in the Prometheus text format.
#[must_use]
pub fn exposition(series: &[Series<'_>]) -> String {
    let mut out = String::new();
    for s in series {
        let _ = writeln!(out, "# HELP {} {}", s.name, s.help);
        let _ = writeln!(out, "# TYPE {} {}", s.name, s.kind);
        for (labels, value) in &s.samples {
            out.push_str(s.name);
            if !labels.is_empty() {
                let parts: Vec<String> = labels
                    .iter()
                    .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
                    .collect();
                let _ = write!(out, "{{{}}}", parts.join(","));
            }
            let _ = writeln!(out, " {value}");
        }
    }
    out
}

/// A label value as the text format writes it.
fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap_or_default()
    }

    fn alert(rule: &'static str, member: Option<&str>) -> Alert {
        Alert {
            rule,
            member: member.map(str::to_string),
            detail: format!("{rule} detail"),
            recent: None,
            baseline: None,
        }
    }

    /// An alert fires once, keeps its start while it is found again, and
    /// ends once when it is not.
    #[test]
    fn success_an_alert_starts_once_and_ends_once() {
        let mut m = Monitor::default();
        let first = m.update(at(0), &[alert("member_silent", Some("a"))]);
        assert_eq!(
            first.iter().map(|c| c.state).collect::<Vec<_>>(),
            vec!["firing"],
            "starts: {first:?}"
        );
        let again = m.update(at(60), &[alert("member_silent", Some("a"))]);
        assert!(again.is_empty(), "still firing changes nothing: {again:?}");
        assert_eq!(
            m.since("member_silent", Some("a")),
            Some(at(0)),
            "since the first evaluation that found it"
        );
        let end = m.update(at(120), &[]);
        assert_eq!(end.len(), 1, "ends once: {end:?}");
        assert_eq!(
            (end[0].state, end[0].since),
            ("resolved", at(0)),
            "the end carries its start"
        );
        assert!(
            m.update(at(180), &[]).is_empty(),
            "nothing more once it ended"
        );
    }

    /// The degraded state starts at the first failure, counts each one,
    /// says one line a minute only when more were refused, and ends at the
    /// next write.
    #[test]
    fn success_a_degraded_store_is_counted_and_ends_at_a_write() {
        let mut h = Health::default();
        h.failed(at(0), "No space left on device (os error 28)");
        h.failed(at(1), "No space left on device (os error 28)");
        assert_eq!(
            h.degraded.as_ref().map(|d| (d.since, d.refused)),
            Some((at(0), 2)),
            "since the first failure, both counted"
        );
        assert_eq!(
            h.log_minute(),
            Some(1),
            "the line counts the refusals after the first"
        );
        assert_eq!(h.log_minute(), None, "no new refusal, no line");
        assert_eq!(
            h.json()["store_writable"],
            serde_json::json!(false),
            "the answer says the store cannot be written"
        );
        assert!(h.written(at(5)), "a write ends the degraded time");
        assert!(!h.written(at(6)), "and ends it once");
        assert_eq!(h.refused_total, 2, "the total stays");
    }

    /// Refusals are summed into one line naming each status, id and
    /// address once, and the line forgets them; other answers are counted
    /// only.
    #[test]
    fn success_refusals_are_one_line_a_minute() {
        let mut r = Requests::default();
        for _ in 0..3 {
            r.answered(
                "/v1/fleet/ingest",
                401,
                Some("edge-a".to_string()),
                "192.0.2.1".to_string(),
            );
        }
        r.answered("/v1/fleet/ingest", 400, None, "192.0.2.2".to_string());
        r.answered("/v1/fleet/ingest", 200, None, "192.0.2.3".to_string());
        r.answered("/v1/fleet/ingest", 503, None, "192.0.2.4".to_string());
        let taken = r.take_refusals();
        assert_eq!(
            taken,
            Some((
                4,
                "400 x1, 401 x3".to_string(),
                "edge-a".to_string(),
                "192.0.2.1, 192.0.2.2".to_string()
            )),
            "each status, id and address once; a 200 and a 503 are no refusal"
        );
        assert_eq!(r.take_refusals(), None, "the summary forgot them");
        assert_eq!(
            r.answered.get(&("/v1/fleet/ingest".to_string(), 401)),
            Some(&3),
            "every answer stays counted"
        );
    }

    /// A list names ten and counts the rest.
    #[test]
    fn edge_a_long_list_names_ten() {
        let ids: Vec<String> = (0..13).map(|i| format!("m{i}")).collect();
        let text = named(ids.iter().map(String::as_str));
        assert!(text.ends_with("m9 and 3 more"), "{text}");
    }

    /// The exposition escapes a label value and writes each sample.
    #[test]
    fn success_the_exposition_is_the_text_format() {
        let text = exposition(&[Series {
            name: "sipnab_fleet_center_x",
            kind: "gauge",
            help: "An example.",
            samples: vec![(vec![("rule", "a\"b".to_string())], 2.0)],
        }]);
        assert_eq!(
            text,
            "# HELP sipnab_fleet_center_x An example.\n# TYPE sipnab_fleet_center_x gauge\n\
             sipnab_fleet_center_x{rule=\"a\\\"b\"} 2\n",
            "the text format"
        );
    }

    /// The hook runs the command with the alert in its environment, not
    /// in its command line.
    #[cfg(unix)]
    #[test]
    fn success_the_hook_gets_the_alert_in_its_environment() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("out");
        let mut hook = Hook::new(format!(
            "printf '%s|%s|%s' \"$SIPNAB_FLEET_ALERT_STATE\" \"$SIPNAB_FLEET_ALERT_RULE\" \
             \"$SIPNAB_FLEET_ALERT_MEMBER\" > '{}'",
            out.display()
        ));
        hook.run(&[Change {
            state: "firing",
            rule: "member_silent".to_string(),
            member: Some("edge-a; rm -rf /".to_string()),
            detail: "x".to_string(),
            since: at(0),
        }]);
        for child in &mut hook.children {
            child.wait()?;
        }
        assert_eq!(
            std::fs::read_to_string(&out)?,
            "firing|member_silent|edge-a; rm -rf /",
            "the values arrive as variables, the member's text unexpanded"
        );
        Ok(())
    }
}
