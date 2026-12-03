// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Every registered MCP tool must have a release that added it.
//!
//! The "Since version" column in `docs/mcp-tools.md` cannot be typed by hand
//! and stay true: nothing in the repository disagrees with a wrong entry, and
//! nothing at all notices a missing one. The published tool table has already
//! under-reported the surface once, and a review read the wrong tool set off
//! the site because of it.
//!
//! So the column has a source — `CHANGELOG.md`, read by
//! [`sipnab::mcp::since`] — and this file is the gate on that source. It
//! compares the ROUTER against the release notes, in both directions that
//! matter:
//!
//! * a registered tool no release note names is a release note that forgot to
//!   mention a new tool, and it fails the build here rather than shipping as a
//!   blank cell;
//! * a version older than the first release that could have carried it, or
//!   newer than anything released, is a parse that went wrong.
//!
//! What this deliberately does NOT do is check the column itself. The column
//! does not exist yet, and a gate written against an absent column would have
//! to be skipped, which is a gate that asserts nothing while looking like one
//! that passes.

#![cfg(feature = "mcp")]

use parking_lot::RwLock;
use sipnab::mcp::SipnabMcp;
use sipnab::mcp::since::{since_version, versions};
use sipnab::rtp::stream_store::StreamStore;
use sipnab::sip::dialog_store::DialogStore;
use std::sync::Arc;

/// Every tool a stock server registers.
fn registered() -> Vec<String> {
    SipnabMcp::new(
        Arc::new(RwLock::new(DialogStore::new(64, false))),
        Arc::new(RwLock::new(StreamStore::new(64))),
    )
    .registered_tool_names()
}

/// The version's numeric components, for ordering.
fn numeric(version: &str) -> Vec<u64> {
    version
        .split_once('-')
        .map_or(version, |(head, _)| head)
        .split('.')
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect()
}

/// Every registered tool is named by some release note.
///
/// This is the gate that keeps the column honest. Add a tool without saying so
/// in `CHANGELOG.md` and the build stops here, naming the tool — which is a
/// far better failure than a table cell nobody can fill in six months later.
#[test]
fn every_registered_tool_has_a_release_that_added_it() {
    let tools = registered();
    assert!(
        tools.len() > 20,
        "the router registered only {} tools -- this test is reading an empty \
         router rather than checking the release notes: {tools:?}",
        tools.len()
    );

    let missing: Vec<&String> = tools
        .iter()
        .filter(|t| since_version(t).is_none())
        .collect();

    assert!(
        missing.is_empty(),
        "these MCP tools are registered and no CHANGELOG.md entry names them: \
         {missing:?}. Name the tool in the release note that added it -- the \
         \"Since version\" column in docs/mcp-tools.md is derived from those \
         entries, so a tool the notes never mention has no version to show"
    );
}

/// No tool claims a release older than the one that first carried MCP at all.
///
/// A parse that fell through to the wrong section would most likely land on
/// the oldest heading in the file, which predates the MCP server entirely.
/// That failure is invisible in a spot check and obvious here.
#[test]
fn no_tool_predates_the_mcp_server() {
    // 0.3.x carried the first MCP tools; nothing before 0.3 had a tool
    // surface to add to.
    const FLOOR: &[u64] = &[0, 3];
    for tool in registered() {
        let Some(version) = since_version(&tool) else {
            continue; // covered, by name, by the test above
        };
        // The pending section is newer than every release, not older than the
        // first: a tool named only under `## [Unreleased]` has shipped in no
        // release yet, and `owed_bulk_edit_gates_test` already treats that as
        // the legitimate answer it is.
        if version == "Unreleased" {
            continue;
        }
        let parts = numeric(version);
        assert!(
            parts.len() >= 2 && &parts[0..2] >= FLOOR,
            "{tool} claims {version}, which predates the MCP server -- the \
             changelog walk landed in the wrong section"
        );
    }
}

/// A tool takes the OLDEST release that names it, not the newest.
///
/// The tools added in the first MCP releases are still discussed in recent
/// entries, so a walk that kept the last mention would report almost every
/// tool as brand new — which is exactly the misreading the column exists to
/// prevent.
#[test]
fn a_long_lived_tool_keeps_its_first_release() {
    let tools = registered();
    let mut oldest: Option<Vec<u64>> = None;
    let mut newest: Option<Vec<u64>> = None;
    for tool in &tools {
        let Some(version) = since_version(tool) else {
            continue;
        };
        let parts = numeric(version);
        if oldest.as_ref().is_none_or(|o| parts < *o) {
            oldest = Some(parts.clone());
        }
        if newest.as_ref().is_none_or(|n| parts > *n) {
            newest = Some(parts);
        }
    }

    assert!(
        oldest < newest,
        "every registered tool resolved to the same release ({oldest:?}) -- a \
         walk that took the newest mention would do exactly this"
    );
    assert_eq!(
        since_version("list_dialogs"),
        Some("0.3.2"),
        "list_dialogs shipped with the first MCP tools and is named in later \
         entries too; the first one is the answer"
    );
}

/// The release each tool first shipped in, as `CHANGELOG.md` recorded it when
/// the released sections were rewritten as outlines (0.5.78 down to 0.5.52).
///
/// A rewrite or a bulk edit of an old section moves a tool's answer when it
/// drops the tool's first mention, or when it strips the `()` that keeps a
/// function such as `explain_response_code()` apart from the tool of that
/// name: the function's older section then reads as the tool's release. A
/// count of `()` spans cannot see either, and the outline format removes
/// function names on purpose, so the answer itself is pinned here.
const FIRST_RELEASES: &[(&str, &str)] = &[
    ("actions_revert", "0.5.196"),
    ("aggregate_dialogs", "0.5.123"),
    ("await_condition", "0.5.141"),
    ("build_evidence_package", "0.5.130"),
    ("cancel_find_in_captures", "0.5.207"),
    ("capture_health", "0.5.81"),
    ("capture_status", "0.5.70"),
    ("check_codec_negotiation", "0.5.70"),
    ("compare_captures", "0.5.130"),
    ("compare_dialogs", "0.5.70"),
    ("decode_evidence", "0.5.130"),
    ("decode_ng", "0.5.139"),
    ("describe_endpoint", "0.5.130"),
    ("diagnose_registration", "0.5.70"),
    ("evaluate_expectations", "0.5.130"),
    ("explain_attribution", "0.5.139"),
    ("explain_response_code", "0.5.70"),
    ("explain_rule", "0.5.75"),
    ("export_audio", "0.5.70"),
    ("export_capture", "0.5.70"),
    ("export_vcon", "0.5.125"),
    ("find_correlated", "0.5.81"),
    ("find_in_captures", "0.5.160"),
    ("find_in_captures_status", "0.5.207"),
    ("find_problems", "0.3.2"),
    ("generate_fail2ban_rule", "0.5.130"),
    ("generate_repro", "0.5.130"),
    ("generate_wireshark_filter", "0.5.130"),
    ("get_call_tree", "0.5.130"),
    ("get_capture_report", "0.5.123"),
    ("get_dialog", "0.3.2"),
    ("get_dialog_report", "0.3.2"),
    ("get_message", "0.3.2"),
    ("get_sdp_timeline", "0.5.70"),
    ("group_dialogs", "0.5.130"),
    ("hep_senders", "0.5.185"),
    ("lint_dialog", "0.5.75"),
    ("list_captures", "0.5.70"),
    ("list_dialogs", "0.3.2"),
    ("list_tls_libraries", "0.5.102"),
    ("media_diagnostics", "0.5.100"),
    ("open_capture", "0.5.74"),
    ("query_relay", "0.5.139"),
    ("reconcile_orphans", "0.5.139"),
    ("relay_compare", "0.5.170"),
    ("relay_stats", "0.5.170"),
    ("render_ladder", "0.3.2"),
    ("rtp_stats", "0.3.2"),
    ("runtime_stats", "0.5.156"),
    ("save_findings", "0.5.81"),
    ("search_by_time", "0.5.70"),
    ("search_messages", "0.3.2"),
    ("security_findings", "0.3.2"),
    ("server_capabilities", "0.5.70"),
    ("show_evidence", "0.5.84"),
    ("shutdown_server", "0.5.70"),
    ("siprec_metadata", "0.5.151"),
    ("start_tls_capture", "0.5.102"),
    ("stop_tls_capture", "0.5.102"),
    ("tail_dialogs", "0.3.2"),
    ("tfps_ban", "0.5.148"),
    ("tfps_banned", "0.5.148"),
    ("tfps_dropped", "0.5.148"),
    ("tfps_labels", "0.5.148"),
    ("tfps_status", "0.5.148"),
    ("tfps_unban", "0.5.148"),
    ("timeline", "0.5.130"),
    ("top_talkers", "0.5.130"),
    ("triage_call", "0.5.70"),
    ("validate_filter", "0.5.130"),
    ("validate_message", "0.5.75"),
    ("validate_vcon", "0.5.142"),
];

/// Every pinned tool keeps the first release `FIRST_RELEASES` records, and a
/// registered tool the table does not list resolves to a release newer than
/// every pinned one (it shipped after the pin), or to `Unreleased`.
#[test]
fn every_tool_keeps_its_recorded_first_release() {
    let mut moved = Vec::new();
    for (tool, expected) in FIRST_RELEASES {
        let found = since_version(tool);
        if found != Some(*expected) {
            moved.push(format!("{tool}: recorded {expected}, now {found:?}"));
        }
    }
    let newest = FIRST_RELEASES
        .iter()
        .map(|(_, version)| numeric(version))
        .max()
        .unwrap_or_default();
    for tool in registered() {
        if FIRST_RELEASES.iter().any(|(pinned, _)| *pinned == tool) {
            continue;
        }
        match since_version(&tool) {
            Some("Unreleased") => {}
            Some(version) if numeric(version) > newest => {}
            other => moved.push(format!(
                "{tool}: not in FIRST_RELEASES and resolves to {other:?}, which is not \
                 newer than every pinned release"
            )),
        }
    }
    assert!(
        moved.is_empty(),
        "a tool's first release moved: an edit of CHANGELOG.md dropped its first \
         mention, or stripped the `()` of a function that shares its name:\n{}",
        moved.join("\n")
    );
}

/// The index knows names that are no longer registered, and callers must
/// intersect rather than treat it as the tool list.
///
/// Stated as a test because the doc comment saying so is not enforcement: if
/// this ever became an equality, a removed tool's release note would fail the
/// build for describing history correctly.
#[test]
fn the_index_may_name_tools_the_router_does_not() {
    let tools = registered();
    let indexed = versions();
    assert!(
        indexed.len() >= tools.len(),
        "the changelog index knows {} names against {} registered tools -- it \
         is meant to be a superset",
        indexed.len(),
        tools.len()
    );
}
