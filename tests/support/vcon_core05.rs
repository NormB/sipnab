// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors
// What a container sipnab writes must hold under
// draft-ietf-vcon-vcon-core-05, beyond what the working group's schema and
// sipnab's own report check.
//
// The report (`sipnab::output::vcon_schema::validate`) judges any container,
// so it follows the draft and no further. These rules are about sipnab's own
// output, where more is known: which event types it writes, that every
// Dialog Object belongs to one leg, and that a peer such as vcon-server
// refuses an index that resolves to nothing.
//
// Included by the unit tests of `src/output/vcon.rs` (`include!`) and by the
// integration tests (`#[path]`), so both hold the writer to one list.

use serde_json::Value;

/// Members core-05 removed from the Dialog Object (Appendix A.1).
const REMOVED_DIALOG_MEMBERS: [&str; 10] = [
    "party_history",
    "originator",
    "recordings",
    "recording_set",
    "transferor",
    "transferee",
    "transfer_target",
    "original",
    "consultation",
    "target_dialog",
];

/// Members only a transfer event may carry.
const TRANSFER_MEMBERS: [&str; 4] = [
    "transferee",
    "transfer_target",
    "consultation",
    "target_session",
];

fn list<'a>(v: &'a Value, name: &str) -> &'a [Value] {
    v[name].as_array().map(Vec::as_slice).unwrap_or_default()
}

/// Every index a value holds: one unsigned integer, or an array of them,
/// nested arrays and nulls included (a Dialog Object's `parties` per channel).
/// `None` for a value that is neither.
fn indices(value: &Value, out: &mut Vec<u64>) -> bool {
    match value {
        Value::Null => true,
        Value::Number(n) => n.as_u64().map(|i| out.push(i)).is_some(),
        Value::Array(items) => items.iter().all(|item| indices(item, out)),
        _ => false,
    }
}

/// Check that `object[member]`, when present, holds only indices below `len`.
fn resolve(broken: &mut Vec<String>, at: &str, object: &Value, member: &str, len: usize) {
    let Some(value) = object.get(member) else {
        return;
    };
    let mut found = Vec::new();
    if !indices(value, &mut found) {
        broken.push(format!(
            "{at}/{member} is not an index or a list of them: {value}"
        ));
        return;
    }
    for index in found {
        if usize::try_from(index).map_or(true, |i| i >= len) {
            broken.push(format!("{at}/{member} names {index}, and there are {len}"));
        }
    }
}

/// The Session Objects: every index resolves, a session reference names its
/// session and type, and each of the `dialogs` Dialog Objects is in exactly
/// one Session Object.
fn session_rules(broken: &mut Vec<String>, sessions: &[Value], parties: usize, dialogs: usize) {
    let mut owners = vec![0usize; dialogs];
    for (i, session) in sessions.iter().enumerate() {
        let at = format!("/sessions/{i}");
        resolve(broken, &at, session, "parties", parties);
        resolve(broken, &at, session, "originator", parties);
        resolve(broken, &at, session, "dialog", dialogs);
        for index in list(session, "dialog").iter().filter_map(Value::as_u64) {
            if let Some(count) = usize::try_from(index).ok().and_then(|d| owners.get_mut(d)) {
                *count += 1;
            }
        }
        for (r, reference) in list(session, "sessions").iter().enumerate() {
            let at = format!("{at}/sessions/{r}");
            if reference.get("session").is_none() || !reference["type"].is_string() {
                broken.push(format!("{at} lacks session or type: {reference}"));
            }
            resolve(broken, &at, reference, "session", sessions.len());
        }
    }
    for (d, count) in owners.iter().enumerate() {
        if *count != 1 {
            broken.push(format!(
                "/dialog/{d} is in {count} Session Objects, not one"
            ));
        }
    }
}

/// The Dialog Objects: no member or type core-05 removed, and every party
/// index resolves.
fn dialog_rules(broken: &mut Vec<String>, dialog: &[Value], parties: usize) {
    for (i, object) in dialog.iter().enumerate() {
        let at = format!("/dialog/{i}");
        for removed in REMOVED_DIALOG_MEMBERS {
            if object.get(removed).is_some() {
                broken.push(format!("{at}/{removed} was removed in core-05"));
            }
        }
        if matches!(object["type"].as_str(), Some("transfer" | "recording-set")) {
            broken.push(format!(
                "{at} has a type core-05 removed: {}",
                object["type"]
            ));
        }
        resolve(broken, &at, object, "parties", parties);
    }
}

/// One Event Object, at `at`: the members Tables 2 and 3 of core-05 section
/// 4.3.1 mark mandatory and not applicable for its type, and every index.
fn event_rules(broken: &mut Vec<String>, at: &str, event: &Value, parties: usize, sessions: usize) {
    let kind = event["type"].as_str().unwrap_or_default();
    let mut must = vec!["type", "time", "sessions", "party"];
    let mut must_not = vec!["dialog", "channel", "contributors"];
    match kind {
        "join" | "drop" | "hold" | "unhold" => {
            must_not.push("button");
            must_not.extend(TRANSFER_MEMBERS);
        }
        "keydown" | "keyup" => {
            must.push("button");
            must_not.extend(TRANSFER_MEMBERS);
        }
        "blind-transfer" => {
            must.extend(["transferee", "transfer_target", "target_session"]);
            must_not.extend(["button", "consultation"]);
        }
        "consultative-transfer" => {
            must.extend(TRANSFER_MEMBERS);
            must_not.push("button");
        }
        other => broken.push(format!("{at} has a type sipnab does not write: {other:?}")),
    }
    for member in must {
        if event.get(member).is_none() {
            broken.push(format!("{at} ({kind}) lacks `{member}`: {event}"));
        }
    }
    for member in must_not {
        if event.get(member).is_some() {
            broken.push(format!("{at} ({kind}) carries `{member}`: {event}"));
        }
    }
    resolve(broken, at, event, "sessions", sessions);
    for member in ["party", "transferee", "transfer_target"] {
        resolve(broken, at, event, member, parties);
    }
    for member in ["consultation", "target_session"] {
        resolve(broken, at, event, member, sessions);
    }
    if kind.ends_with("-transfer") {
        transfer_roles(broken, at, event);
    }
}

/// A transfer event names one Session Object in `sessions`, the original
/// call's (section 4.3.3), and a Session Object of its own for each role
/// (section 4.3.1.3).
fn transfer_roles(broken: &mut Vec<String>, at: &str, event: &Value) {
    if !event["sessions"].is_u64() {
        broken.push(format!("{at}/sessions is not a single index: {event}"));
    }
    let roles: Vec<&Value> = ["sessions", "consultation", "target_session"]
        .iter()
        .filter_map(|role| event.get(*role))
        .collect();
    let unique = roles
        .iter()
        .enumerate()
        .all(|(n, role)| !roles[..n].contains(role));
    if !unique {
        broken.push(format!(
            "{at} names one Session Object for two roles: {event}"
        ));
    }
}

/// Every rule `container` breaks, one sentence each. Empty for a container
/// that keeps them all.
pub fn broken_rules(container: &Value) -> Vec<String> {
    let mut broken = Vec::new();
    if container["vcon"] != "0.5.0" {
        broken.push(format!("vcon is {}, not \"0.5.0\"", container["vcon"]));
    }
    for renamed in ["redacted", "amended"] {
        if container.get(renamed).is_some() {
            broken.push(format!(
                "`{renamed}` was renamed `{renamed}_from` in core-05"
            ));
        }
    }
    if container.get("redacted_from").is_some() && container.get("amended_from").is_some() {
        broken.push("redacted_from and amended_from are mutually exclusive".into());
    }
    if let Some(from) = container.get("redacted_from")
        && !from["type"].is_string()
    {
        broken.push(format!("redacted_from has no type: {from}"));
    }

    let parties = list(container, "parties").len();
    let sessions = list(container, "sessions");
    let events = list(container, "events");
    let dialog = list(container, "dialog");
    if sessions.is_empty() && !(dialog.is_empty() && events.is_empty()) {
        broken.push("dialog or events holds an object and there is no Session Object".into());
    }

    session_rules(&mut broken, sessions, parties, dialog.len());
    dialog_rules(&mut broken, dialog, parties);
    for (i, event) in events.iter().enumerate() {
        event_rules(
            &mut broken,
            &format!("/events/{i}"),
            event,
            parties,
            sessions.len(),
        );
    }

    for (i, attachment) in list(container, "attachments").iter().enumerate() {
        let at = format!("/attachments/{i}");
        resolve(&mut broken, &at, attachment, "party", parties);
        resolve(&mut broken, &at, attachment, "dialog", dialog.len());
        resolve(&mut broken, &at, attachment, "session", sessions.len());
    }
    for (i, analysis) in list(container, "analysis").iter().enumerate() {
        let at = format!("/analysis/{i}");
        resolve(&mut broken, &at, analysis, "dialog", dialog.len());
        resolve(&mut broken, &at, analysis, "sessions", sessions.len());
    }
    broken
}
