// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The TFPS surfaces, driven through the doors users reach them through.
//!
//! `tests/tfps_contract_test.rs` proves the locator, the argument shapes and
//! the fixtures; `src/mcp/tools/tfps.rs` and `src/output/api.rs` prove each
//! handler against an in-process server. This file is the third layer: the
//! REAL binary, started with `--tfps-ctl` naming a fake, answering over the
//! MCP stdio wire and over HTTP. It is what lets `scripts/coverage-matrix.py`
//! call the six tools and six routes `exercised` rather than `defined only`,
//! and it is the only test here that can catch the flag being parsed, stored
//! and never handed to either server.
//!
//! The fake `tfps_ctl` dispatches on its subcommand and prints the matching
//! fixture, so every surface is driven against the bytes the contract pins.
#![cfg(all(unix, feature = "full"))]

use std::path::PathBuf;

#[path = "support/mcp.rs"]
mod mcp;
#[path = "support/server.rs"]
mod server;

use mcp::{McpSession, ok_payload};
use server::{ApiServer, TestError};

#[path = "support/executable.rs"]
mod executable;

const STATUS: &str = include_str!("fixtures/tfps-status-golden.json");
const BANNED: &str = include_str!("fixtures/tfps-banned-golden.jsonl");
const DROPPED: &str = include_str!("fixtures/tfps-dropped-golden.jsonl");
const BAN: &str = include_str!("fixtures/tfps-ban-golden.jsonl");
const UNBAN: &str = include_str!("fixtures/tfps-unban-golden.jsonl");
const LABELS: &str = include_str!("fixtures/tfps-labels-golden.jsonl");

const PCAP: &str = "tests/fixtures/sip_call.pcap";
const KEY: &str = "tfps-surfaces-test-key";
/// Signs the `actions` token the REST ban and unban need: a static key is
/// `full`, which reads everything and acts on nothing.
const SIGNING_KEY: &str = "tfps-surfaces-test-signing-key";

fn actions_token() -> String {
    sipnab::auth::mint(
        SIGNING_KEY.as_bytes(),
        "tfps-surfaces-actions",
        chrono::Utc::now().timestamp() + 3600,
        sipnab::auth::AUDIENCE_API,
        sipnab::auth::SCOPE_ACTIONS,
    )
}

/// A fake `tfps_ctl` that answers each subcommand with its fixture and
/// records every argv it was handed.
struct Fake {
    dir: tempfile::TempDir,
}

impl Fake {
    fn new() -> Result<Self, TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("tfps_ctl");
        let here = dir.path().display();
        let ban = BAN.lines().next().ok_or("a ban line")?;
        let unban = UNBAN.lines().next().ok_or("an unban line")?;
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" >> \"{here}/argv\"\n\
             case \"$1\" in\n\
             status) cat <<'SIPNAB_FIXTURE'\n{STATUS}\nSIPNAB_FIXTURE\n;;\n\
             banned) cat <<'SIPNAB_FIXTURE'\n{BANNED}\nSIPNAB_FIXTURE\n;;\n\
             dropped) cat <<'SIPNAB_FIXTURE'\n{DROPPED}\nSIPNAB_FIXTURE\n;;\n\
             log) cat <<'SIPNAB_FIXTURE'\n{LABELS}\nSIPNAB_FIXTURE\n;;\n\
             ban) cat <<'SIPNAB_FIXTURE'\n{ban}\nSIPNAB_FIXTURE\n;;\n\
             unban) cat <<'SIPNAB_FIXTURE'\n{unban}\nSIPNAB_FIXTURE\n;;\n\
             *) echo \"unknown subcommand $1\" >&2; exit 2;;\n\
             esac\n"
        );
        executable::write_executable(&path, &script)?;
        Ok(Self { dir })
    }

    /// A peer that holds `held` sources and limits its lists as TFPS does:
    /// `dropped` and `log` stop at `--limit`, or at 50 rows without one, and
    /// do not say so; `banned` prints every row.
    fn holding(held: usize) -> Result<Self, TestError> {
        let dir = tempfile::tempdir()?;
        let here = dir.path().display();
        for (name, fixture) in [("banned", BANNED), ("dropped", DROPPED), ("log", LABELS)] {
            let row = fixture.lines().next().ok_or("a fixture row")?;
            std::fs::write(dir.path().join(name), format!("{row}\n").repeat(held))?;
        }
        let script = format!(
            "#!/bin/sh\n\
             list=$1 limit=50\n\
             while [ $# -gt 0 ]; do\n\
             [ \"$1\" = --limit ] && limit=$2\n\
             shift\n\
             done\n\
             [ \"$list\" = banned ] && exec cat \"{here}/banned\"\n\
             exec head -n \"$limit\" \"{here}/$list\"\n"
        );
        executable::write_executable(&dir.path().join("tfps_ctl"), &script)?;
        Ok(Self { dir })
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("tfps_ctl")
    }

    fn path_str(&self) -> String {
        self.path().display().to_string()
    }

    /// Every argv the fake has been handed, one call per line group.
    fn argv_log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("argv")).unwrap_or_default()
    }
}

/// The page both doors are held to: over TFPS's own 50, so a list that TFPS
/// cut short cannot pass for a whole one.
const PAGE: usize = 60;

/// `returned`, `total` and `truncated` of a list, for `held` rows and a page
/// of `page`. `total` is `null` when it is absent: TFPS limits the list and
/// did not say how many it holds.
fn page_of(held: usize, page: usize) -> serde_json::Value {
    let total = (held <= page).then_some(held);
    serde_json::json!([held.min(page), total, held > page])
}

fn seen(answer: &serde_json::Value) -> serde_json::Value {
    serde_json::json!([answer["returned"], answer["total"], answer["truncated"]])
}

// ── MCP, over stdio ──────────────────────────────────────────────────

#[test]
fn every_tfps_tool_answers_over_the_mcp_wire_with_the_flag_wired_through() -> Result<(), TestError>
{
    let fake = Fake::new()?;
    let path = fake.path_str();
    // Ban and unban change another system, so this run enables them for MCP.
    let journal = fake.dir.path().join("journal").display().to_string();
    let config = fake.dir.path().join("sipnab.toml");
    std::fs::write(&config, "[action_limits]\naddress_cooldown_secs = 1\n")?;
    let config = config.display().to_string();
    let mut session = McpSession::start(
        PCAP,
        &[
            "--tfps-ctl",
            &path,
            "--allow-action",
            "tfps:mcp",
            "--journal-dir",
            &journal,
            "--config",
            &config,
        ],
    )?;

    let status = ok_payload(&session.call("tfps_status", serde_json::json!({}))?)?;
    assert_eq!(status["installed"], true, "{status}");
    assert_eq!(
        status["tfps_ctl"], path,
        "the flag named the executable that answered"
    );
    assert_eq!(status["status"]["blocked_now"], 3);

    let banned = ok_payload(&session.call("tfps_banned", serde_json::json!({}))?)?;
    assert_eq!(banned["total"], 3, "{banned}");
    assert_eq!(banned["rows"][0]["ip"], "198.51.100.10");

    let dropped = ok_payload(&session.call("tfps_dropped", serde_json::json!({}))?)?;
    assert_eq!(dropped["rows"][0]["drops"], 4200, "{dropped}");

    let labels = ok_payload(&session.call("tfps_labels", serde_json::json!({"limit": 3}))?)?;
    assert_eq!(labels["total"], 3, "{labels}");

    let ban = ok_payload(&session.call(
        "tfps_ban",
        serde_json::json!({"ip": "198.51.100.20", "ttl_secs": 3600}),
    )?)?;
    assert_eq!(ban["applied"], true, "{ban}");

    std::thread::sleep(std::time::Duration::from_millis(1100));
    let unban =
        ok_payload(&session.call("tfps_unban", serde_json::json!({"ip": "198.51.100.20"}))?)?;
    assert_eq!(unban["applied"], true, "{unban}");

    let log = fake.argv_log();
    assert!(
        log.contains("log\n--json\n--limit\n4\n"),
        "the limit and one row more reached TFPS: {log}"
    );
    assert!(log.contains("--ttl\n3600\n"), "ttl passed through: {log}");
    Ok(())
}

/// One row below the page, exactly the page, and one above it: a list says it
/// is whole only when it is.
#[test]
fn an_mcp_list_never_calls_a_cut_answer_complete() -> Result<(), TestError> {
    for held in [PAGE - 1, PAGE, PAGE + 1] {
        let fake = Fake::holding(held)?;
        let rows = PAGE.to_string();
        let mut session = McpSession::start(
            PCAP,
            &["--tfps-ctl", &fake.path_str(), "--mcp-max-rows", &rows],
        )?;
        for (tool, args, page) in [
            ("tfps_dropped", serde_json::json!({}), PAGE),
            ("tfps_labels", serde_json::json!({}), PAGE),
            (
                "tfps_labels",
                serde_json::json!({ "limit": PAGE - 1 }),
                PAGE - 1,
            ),
        ] {
            let answer = ok_payload(&session.call(tool, args.clone())?)?;
            assert_eq!(
                seen(&answer),
                page_of(held, page),
                "{tool} {args}: [returned, total, truncated] with {held} rows held"
            );
        }
        let banned = ok_payload(&session.call("tfps_banned", serde_json::json!({}))?)?;
        assert_eq!(
            seen(&banned),
            serde_json::json!([held.min(PAGE), held, held > PAGE]),
            "tfps_banned prints every row, so its total is known: {held} held"
        );
    }
    Ok(())
}

/// An address that is not one is refused by the server, before the fake is
/// asked, with the JSON-RPC code a client can branch on.
#[test]
fn a_bad_address_is_refused_over_the_wire_before_the_peer_is_asked() -> Result<(), TestError> {
    let fake = Fake::new()?;
    let path = fake.path_str();
    // Ban and unban change another system, so this run enables them for MCP.
    let journal = fake.dir.path().join("journal").display().to_string();
    let config = fake.dir.path().join("sipnab.toml");
    std::fs::write(&config, "[action_limits]\naddress_cooldown_secs = 1\n")?;
    let config = config.display().to_string();
    let mut session = McpSession::start(
        PCAP,
        &[
            "--tfps-ctl",
            &path,
            "--allow-action",
            "tfps:mcp",
            "--journal-dir",
            &journal,
            "--config",
            &config,
        ],
    )?;
    let reply = session.call("tfps_ban", serde_json::json!({"ip": "not an address"}))?;
    assert_eq!(reply["error"]["code"], -32602, "{reply}");
    // An IPv6 address is an address TFPS cannot hold: its block map is IPv4,
    // and tfps_ctl fails on one outright rather than refusing it.
    for tool in ["tfps_ban", "tfps_unban"] {
        let reply = session.call(tool, serde_json::json!({"ip": "2001:db8::1"}))?;
        assert_eq!(reply["error"]["code"], -32602, "{tool}: {reply}");
    }
    assert!(
        !fake.argv_log().contains("ban"),
        "the fake must not have been asked: {}",
        fake.argv_log()
    );
    Ok(())
}

// ── REST, over HTTP ──────────────────────────────────────────────────

#[test]
fn every_tfps_route_answers_over_http_with_the_flag_wired_through() -> Result<(), TestError> {
    let fake = Fake::new()?;
    let path = fake.path_str();
    // Actions are journaled, and an address rests between actions; a second
    // is enough here, where the shipped minute would stall the test.
    let journal = fake.dir.path().join("journal").display().to_string();
    let config = fake.dir.path().join("sipnab.toml");
    std::fs::write(&config, "[action_limits]\naddress_cooldown_secs = 1\n")?;
    let config = config.display().to_string();
    let srv = ApiServer::spawn(&[
        "--api-key",
        KEY,
        "--api-signing-key",
        SIGNING_KEY,
        "--tfps-ctl",
        &path,
        "--allow-action",
        "tfps:rest",
        "--journal-dir",
        &journal,
        "--config",
        &config,
    ])?;

    let status = srv.get_bearer("/v1/tfps/status", KEY)?;
    assert_eq!(status.status, 200, "{}", status.body);
    let status = status.json()?;
    assert_eq!(status["installed"], true, "{status}");
    assert_eq!(status["tfps_ctl"], path);
    assert_eq!(status["status"]["enforcement"], "active");

    let banned = srv.get_bearer("/v1/tfps/banned", KEY)?.json()?;
    assert_eq!(
        banned["rows"][0]["detail"], "pplsip",
        "REST returns the text verbatim: {banned}"
    );
    assert_eq!(
        banned["rows"][2]["reason"],
        serde_json::Value::Null,
        "null survives: {banned}"
    );

    let dropped = srv.get_bearer("/v1/tfps/dropped", KEY)?.json()?;
    assert_eq!(dropped["rows"][0]["events"], 40, "{dropped}");

    let labels = srv.get_bearer("/v1/tfps/labels?limit=2", KEY)?.json()?;
    assert_eq!(
        (&labels["returned"], &labels["truncated"]),
        (&serde_json::json!(2), &serde_json::json!(true)),
        "two of the three rows, and it says so: {labels}"
    );

    let ban = srv.post_json_bearer(
        "/v1/tfps/ban",
        r#"{"ip":"198.51.100.20","ttl_secs":600}"#,
        &actions_token(),
    )?;
    assert_eq!(ban.status, 200, "{}", ban.body);
    assert_eq!(ban.json()?["applied"], true);

    std::thread::sleep(std::time::Duration::from_millis(1100));
    let unban = srv.post_json_bearer(
        "/v1/tfps/unban",
        r#"{"ip":"198.51.100.20"}"#,
        &actions_token(),
    )?;
    assert_eq!(unban.status, 200, "{}", unban.body);
    assert_eq!(unban.json()?["applied"], true, "{}", unban.body);

    let log = fake.argv_log();
    assert!(
        log.contains("log\n--json\n--limit\n3\n"),
        "the limit and one row more reached TFPS: {log}"
    );
    assert!(log.contains("--ttl\n600\n"), "{log}");
    Ok(())
}

/// As `an_mcp_list_never_calls_a_cut_answer_complete`, over HTTP.
#[test]
fn a_rest_list_never_calls_a_cut_answer_complete() -> Result<(), TestError> {
    for held in [PAGE - 1, PAGE, PAGE + 1] {
        let fake = Fake::holding(held)?;
        let rows = PAGE.to_string();
        let srv = ApiServer::spawn(&[
            "--api-key",
            KEY,
            "--tfps-ctl",
            &fake.path_str(),
            "--api-max-rows",
            &rows,
        ])?;
        let short = format!("/v1/tfps/labels?limit={}", PAGE - 1);
        for (route, page) in [
            ("/v1/tfps/dropped", PAGE),
            ("/v1/tfps/labels", PAGE),
            (short.as_str(), PAGE - 1),
        ] {
            let answer = srv.get_bearer(route, KEY)?.json()?;
            assert_eq!(
                seen(&answer),
                page_of(held, page),
                "{route}: [returned, total, truncated] with {held} rows held"
            );
        }
        let banned = srv.get_bearer("/v1/tfps/banned", KEY)?.json()?;
        assert_eq!(
            seen(&banned),
            serde_json::json!([held.min(PAGE), held, held > PAGE]),
            "/v1/tfps/banned prints every row, so its total is known: {held} held"
        );
    }
    Ok(())
}

/// Behind the same guard as every other `/v1/` route: a bare request is
/// `401`, and it is refused before the peer is asked.
#[test]
fn the_tfps_routes_sit_behind_the_bearer_guard() -> Result<(), TestError> {
    let fake = Fake::new()?;
    let path = fake.path_str();
    let srv = ApiServer::spawn(&["--api-key", KEY, "--tfps-ctl", &path])?;
    for route in [
        "/v1/tfps/status",
        "/v1/tfps/banned",
        "/v1/tfps/dropped",
        "/v1/tfps/labels",
    ] {
        let resp = srv.get(route)?;
        assert_eq!(
            resp.status, 401,
            "GET {route} without a token: {}",
            resp.body
        );
    }
    for route in ["/v1/tfps/ban", "/v1/tfps/unban"] {
        let resp = srv.post_json(route, r#"{"ip":"198.51.100.20"}"#)?;
        assert_eq!(
            resp.status, 401,
            "POST {route} without a token: {}",
            resp.body
        );
    }
    assert!(
        fake.argv_log().is_empty(),
        "an unauthenticated request reached the peer: {}",
        fake.argv_log()
    );
    Ok(())
}

/// The peer's failure is `502`, with its standard error where a client can
/// read it.
#[test]
fn a_failing_peer_is_a_502_carrying_its_stderr() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("tfps_ctl");
    executable::write_executable(
        &path,
        "#!/bin/sh\necho 'tfps.db: database is locked' >&2\nexit 3\n",
    )?;
    let path = path.display().to_string();
    let srv = ApiServer::spawn(&["--api-key", KEY, "--tfps-ctl", &path])?;
    let resp = srv.get_bearer("/v1/tfps/status", KEY)?;
    assert_eq!(resp.status, 502, "{}", resp.body);
    let body = resp.json()?;
    assert_eq!(body["type"], "https://sipnab.com/problems/bad-gateway");
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("tfps.db: database is locked")),
        "{body}"
    );
    Ok(())
}
