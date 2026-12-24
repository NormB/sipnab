// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fleet rollups, end to end on real binaries: two `sipnab` members that
//! read a capture and send a rollup each interval, and a `sipnab fleet
//! serve` center that files them and answers `GET /v1/fleet/traffic` and
//! `GET /v1/fleet/alerts`, asked directly and through `sipnab fleet
//! traffic` and `sipnab fleet alerts`.
//!
//! What only real processes show: the totals the center answers for each
//! member equal that member's own REST aggregate of the same calls, and the
//! command prints the center's own answer.

#![cfg(all(feature = "fleet-store", unix))]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "support/server.rs"]
mod server;

#[path = "support/fleet_center.rs"]
mod fleet_center;

#[path = "support/pcap_build.rs"]
mod pcap_build;

#[path = "support/ports.rs"]
mod ports;

use fleet_center::{Center, TestError, http, sipnab_within, store_key_file};
use server::ApiServer;

/// The center's signing key.
const CENTER_KEY: &str = "fleet-rollups-e2e-center-key-0123456789abcdef";

/// The members' own API signing key.
const MEMBER_KEY: &str = "fleet-rollups-e2e-member-key-0123456789abcdef";

/// How long a test waits for the rollups: a member counts an ended call
/// once it has stood 5 seconds in its sight, and looks every 5 seconds.
const ROLLUP_WAIT: Duration = Duration::from_secs(60);

/// A token of the center's key, valid for 30 days: one within 7 days of
/// its expiry fires `token_expiring`.
fn token(id: &str, scope: &str) -> String {
    sipnab::auth::mint(
        CENTER_KEY.as_bytes(),
        id,
        chrono::Utc::now().timestamp() + 30 * 86_400,
        sipnab::auth::AUDIENCE_API,
        scope,
    )
}

/// `text` in a new file of `dir` that only this user can read.
fn private_file(dir: &Path, name: &str, text: &str) -> Result<PathBuf, TestError> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    let mut f = std::fs::File::create(&path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(text.as_bytes())?;
    Ok(path)
}

/// A center whose store is in `dir`, filing every second.
fn center(dir: &Path) -> Result<Center, TestError> {
    let key = private_file(dir, "center.signing", CENTER_KEY)?;
    let store = dir.join("center.store");
    let store_key = store_key_file(dir)?;
    Center::start(&[
        "--listen",
        "127.0.0.1:0",
        "--plain-http",
        "--store",
        store.to_str().ok_or("utf-8")?,
        "--store-key-file",
        store_key.to_str().ok_or("utf-8")?,
        "--signing-key-file",
        key.to_str().ok_or("utf-8")?,
        "--calls-flush-secs",
        "1",
    ])
}

/// A member named `name` that reads `pcap` and reports to `center` with a
/// rollup every second.
fn member(dir: &Path, name: &str, center: &str, pcap: &str) -> Result<ApiServer, TestError> {
    let tok = private_file(
        dir,
        &format!("{name}.token"),
        &token(name, sipnab::auth::SCOPE_FLEET_REPORT),
    )?;
    let spool = dir.join(format!("{name}.spool"));
    let cfg = dir.join(format!("{name}.toml"));
    std::fs::write(
        &cfg,
        format!(
            "[fleet]\nallow_http = true\nreport_url = \"http://{center}\"\nreport_token_file = {:?}\n\
             spool_dir = {:?}\nheartbeat_secs = 1\nrollup_secs = 1\n",
            tok.to_str().ok_or("utf-8")?,
            spool.to_str().ok_or("utf-8")?,
        ),
    )?;
    ApiServer::spawn_with_pcap(
        pcap,
        &[
            "--api-signing-key",
            MEMBER_KEY,
            "--node-name",
            name,
            "--config",
            cfg.to_str().ok_or("utf-8")?,
        ],
    )
}

/// The center's answer to `GET target` with a reader's token.
fn ask(addr: &str, target: &str) -> Result<serde_json::Value, TestError> {
    let reader = token("reader", sipnab::auth::SCOPE_INVENTORY);
    let (status, body) = http(addr, "GET", target, &reader, b"")?;
    if status != 200 {
        return Err(format!("{target} answered {status}: {body}").into());
    }
    Ok(serde_json::from_str(&body)?)
}

/// The member's own REST aggregate of its dialogs by response code.
fn member_codes(member: &ApiServer) -> Result<serde_json::Value, TestError> {
    let reader = sipnab::auth::mint(
        MEMBER_KEY.as_bytes(),
        "reader",
        chrono::Utc::now().timestamp() + 3600,
        sipnab::auth::AUDIENCE_API,
        sipnab::auth::SCOPE_FULL,
    );
    let resp = member.get_bearer("/v1/aggregate?by=response_code", &reader)?;
    if resp.status != 200 {
        return Err(format!("aggregate answered {}: {}", resp.status, resp.body).into());
    }
    resp.json()
}

/// Poll `f` until it is true or `within` has passed.
fn wait_until(
    within: Duration,
    mut f: impl FnMut() -> Result<bool, TestError>,
) -> Result<bool, TestError> {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if f()? {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(false)
}

/// One SIP message between the two test hosts, as an Ethernet frame.
fn frame(first_line: &str, call_id: &str, cseq: &str, from_caller: bool) -> Vec<u8> {
    let text = format!(
        "{first_line}\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{call_id}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:+12025550101@192.0.2.10>;tag=a\r\n\
         To: <sip:+12025550102@example.net>;tag=b\r\nCall-ID: {call_id}\r\nCSeq: {cseq}\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let (a, b) = ([192, 0, 2, 10], [192, 0, 2, 20]);
    if from_caller {
        pcap_build::udp_frame(a, b, 5060, 5060, text.as_bytes())
    } else {
        pcap_build::udp_frame(b, a, 5060, 5060, text.as_bytes())
    }
}

/// A capture in `dir` of `busy` calls answered `486 Busy Here` and
/// `answered` calls answered and ended with `BYE`.
fn capture(dir: &Path, busy: usize, answered: usize) -> Result<String, TestError> {
    let invite = "INVITE sip:+12025550102@example.net SIP/2.0";
    let ack = "ACK sip:+12025550102@example.net SIP/2.0";
    let mut frames = Vec::new();
    for i in 0..busy {
        let id = format!("busy-{i}@192.0.2.10");
        frames.push(frame(invite, &id, "1 INVITE", true));
        frames.push(frame("SIP/2.0 486 Busy Here", &id, "1 INVITE", false));
        frames.push(frame(ack, &id, "1 ACK", true));
    }
    for i in 0..answered {
        let id = format!("answered-{i}@192.0.2.10");
        frames.push(frame(invite, &id, "1 INVITE", true));
        frames.push(frame("SIP/2.0 200 OK", &id, "1 INVITE", false));
        frames.push(frame(ack, &id, "1 ACK", true));
        frames.push(frame(
            "BYE sip:+12025550102@example.net SIP/2.0",
            &id,
            "2 BYE",
            true,
        ));
        frames.push(frame("SIP/2.0 200 OK", &id, "2 BYE", false));
    }
    let path = dir.join(format!("calls-{busy}-{answered}.pcap"));
    pcap_build::write_pcap(&path, &frames)?;
    Ok(path.to_str().ok_or("utf-8")?.to_string())
}

/// The count of `code` in a member's aggregate by response code.
fn bucket(codes: &serde_json::Value, code: &str) -> u64 {
    codes["buckets"]
        .as_array()
        .and_then(|b| b.iter().find(|row| row["value"] == code))
        .and_then(|row| row["count"].as_u64())
        .unwrap_or(0)
}

/// The group of `traffic` whose `dims` values are `values`.
fn group<'a>(
    traffic: &'a serde_json::Value,
    pairs: &[(&str, &str)],
) -> Option<&'a serde_json::Value> {
    traffic["groups"]
        .as_array()?
        .iter()
        .find(|g| pairs.iter().all(|(dim, value)| g[*dim] == *value))
}

/// Two members and one center. Each member's rollups reach the center,
/// and the center's totals for that member, by response class, equal the
/// member's own REST aggregate of the same calls; the whole fleet's total
/// is the two members' together. `sipnab fleet traffic` prints the same
/// answer, and `sipnab fleet alerts` finds no alert for two members of one
/// version.
#[test]
fn the_centers_totals_equal_each_members_own_aggregate() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let c = center(dir.path())?;
    let addr = c.addr.clone();
    let a = member(dir.path(), "edge-a", &addr, &capture(dir.path(), 2, 3)?)?;
    let b = member(dir.path(), "edge-b", &addr, &capture(dir.path(), 1, 4)?)?;
    let by_member = "/v1/fleet/traffic?group_by=member,response_class";
    let arrived = wait_until(ROLLUP_WAIT, || {
        Ok(ask(&addr, by_member)?["total"]["calls"] == 10)
    })?;
    assert!(arrived, "the rollups arrive: {}", ask(&addr, by_member)?);
    let traffic = ask(&addr, by_member)?;
    assert_eq!(traffic["complete"], true, "{traffic}");
    assert_eq!(traffic["members"], 2, "{traffic}");
    for (name, srv) in [("edge-a", &a), ("edge-b", &b)] {
        let codes = member_codes(srv)?;
        let counted = |class: &str| {
            group(&traffic, &[("member", name), ("response_class", class)])
                .and_then(|g| g["calls"].as_u64())
                .unwrap_or(0)
        };
        assert_eq!(
            (counted("2xx"), counted("4xx")),
            (bucket(&codes, "200"), bucket(&codes, "486")),
            "{name}: the center's rollups equal the member's own aggregate {codes}"
        );
        assert_eq!(
            counted("2xx") + counted("4xx"),
            codes["total_matched"].as_u64().unwrap_or(0),
            "{name}: every call the member holds is counted once"
        );
    }
    let total = &traffic["total"];
    assert_eq!(total["answered"], 7, "{total}");
    assert_eq!(total["asr"], 0.7, "{total}");
    assert_eq!(total["ner"], 1.0, "busy is the user's answer: {total}");

    // The whole window as one total, by the command, from a center file.
    let reader = private_file(dir.path(), "reader.token", &token("reader", "inventory"))?;
    let center_file = dir.path().join("center.toml");
    std::fs::write(
        &center_file,
        format!(
            "[[host]]\nname = \"center\"\nallow_http = true\nurl = \"http://{addr}\"\ntoken_file = {:?}\n",
            reader.to_str().ok_or("utf-8")?
        ),
    )?;
    let file = center_file.to_str().ok_or("utf-8")?;
    let (code, out, err) = sipnab_within(
        &[
            "fleet",
            "traffic",
            "--center",
            file,
            "--json",
            "--group-by",
            "member",
        ],
        Duration::from_secs(30),
    )?;
    assert_eq!(code, Some(0), "{err}");
    let printed: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(
        printed["total"], traffic["total"],
        "the command prints the center's answer"
    );
    let (code, out, err) = sipnab_within(
        &["fleet", "traffic", "--center", file, "--group-by", "member"],
        Duration::from_secs(30),
    )?;
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.lines()
            .any(|l| l.starts_with("edge-a") && l.contains(" 5 ")),
        "one line per member: {out}"
    );
    let (code, out, err) = sipnab_within(
        &["fleet", "alerts", "--center", file],
        Duration::from_secs(30),
    )?;
    assert_eq!((code, err.as_str()), (Some(0), ""), "no alert: {out}");
    assert!(out.starts_with("Alerts at "), "{out}");
    Ok(())
}

/// What a member's rollup costs the center, measured on this capture's
/// rollup: its line as the member sends it, per day at the default
/// interval, for one member and for the 2,000 of the design point.
#[test]
fn a_rollups_bytes_per_member_per_day_are_measured() -> Result<(), TestError> {
    use sipnab::app::fleet_rollups::{DEFAULT_ROLLUP_SECS, rollup_line};
    let dir = tempfile::tempdir()?;
    let c = center(dir.path())?;
    let addr = c.addr.clone();
    let _m = member(dir.path(), "edge-m", &addr, &capture(dir.path(), 2, 8)?)?;
    let arrived = wait_until(ROLLUP_WAIT, || {
        Ok(ask(&addr, "/v1/fleet/traffic")?["total"]["calls"] == 10)
    })?;
    assert!(arrived, "the rollups arrive");
    // The rollups as the center holds them, read back from its store.
    use sipnab::app::fleet_history::{CLASS_ROLLUPS, History, Query, RollupRow};
    use sipnab_common::seal::{Keys, MasterKey};
    let keys = Keys::new(
        MasterKey::parse("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")?,
        Vec::new(),
    );
    let history = History::reader(&dir.path().join("center.store"), std::sync::Arc::new(keys));
    let filed = wait_until(ROLLUP_WAIT, || {
        Ok(!history.list(CLASS_ROLLUPS, &Query::all())?.is_empty())
    })?;
    assert!(filed, "the center files its rollups");
    let mut sizes = Vec::new();
    let files = history.list(CLASS_ROLLUPS, &Query::all())?;
    let scanned = history.scan(&files, &Query::all(), 100, &mut |row: RollupRow| {
        if let Some(rollup) = row.rollup() {
            sizes.push(rollup_line(&row.0.stream, row.0.seq, row.0.sent_at, &rollup).len());
        }
    });
    assert!(scanned.complete(), "{scanned:?}");
    let largest = sizes.iter().copied().max().ok_or("a rollup")?;
    let per_day = largest as u64 * 86_400 / DEFAULT_ROLLUP_SECS;
    eprintln!(
        "rollup line: {largest} B; per member per day at {DEFAULT_ROLLUP_SECS} s: {per_day} B; \
         2,000 members: {} B a day",
        per_day * 2000
    );
    assert!(
        largest < 2048,
        "a rollup of two buckets stays under 2 KiB: {largest} B"
    );
    Ok(())
}
