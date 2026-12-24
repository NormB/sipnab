// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Cross-member correlation, end to end on real binaries: an SBC member and
//! a PBX member, each `sipnab` reading the capture of its own leg of one
//! call, push the failed leg to a `sipnab fleet serve` center, and
//! `GET /v1/fleet/correlated` and `sipnab fleet correlated` follow the SBC's
//! leg to the PBX's.
//!
//! What only real processes show: the keys a member builds from what it
//! captured, sent through its spool and kept by the center, join the two
//! legs by the strategy the member's own correlation names, while a decoy
//! call on the PBX at the same instant, with no shared identifier, is not
//! joined.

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
const CENTER_KEY: &str = "fleet-correlate-e2e-center-key-0123456789abcdef";

/// The members' own API signing key.
const MEMBER_KEY: &str = "fleet-correlate-e2e-member-key-0123456789abcdef";

/// A spool key file's text: a key whose every byte is 2.
const SPOOL_KEY: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\n";

/// How long the test waits for the pushes: a member looks at its dialogs
/// at its start and every 5 seconds after.
const PUSH_WAIT: Duration = Duration::from_secs(40);

/// The call's RFC 7989 Session-ID, which the SBC passes to the PBX.
const SESSION: &str = "ab30317f1a784dc48ff824d0d3715d86";

/// The decoy's own Session-ID.
const DECOY_SESSION: &str = "47755a9de7794ba387653f2099600ef2";

/// A token of the center's key.
fn token(id: &str, scope: &str) -> String {
    sipnab::auth::mint(
        CENTER_KEY.as_bytes(),
        id,
        chrono::Utc::now().timestamp() + 3600,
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

/// A center whose store is in `dir`.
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
    ])
}

/// A member named `name` that reads `pcap` and pushes its failed calls to
/// `center`.
fn member(dir: &Path, name: &str, center: &str, pcap: &str) -> Result<ApiServer, TestError> {
    let tok = private_file(
        dir,
        &format!("{name}.token"),
        &token(name, sipnab::auth::SCOPE_FLEET_REPORT),
    )?;
    let key = private_file(dir, &format!("{name}.spoolkey"), SPOOL_KEY)?;
    let spool = dir.join(format!("{name}.spool"));
    let cfg = dir.join(format!("{name}.toml"));
    std::fs::write(
        &cfg,
        format!(
            "[fleet]\nallow_http = true\nreport_url = \"http://{center}\"\nreport_token_file = {:?}\n\
             spool_dir = {:?}\nheartbeat_secs = 1\nspool_key_file = {:?}\n\
             call_push = \"exceptions\"\n",
            tok.to_str().ok_or("utf-8")?,
            spool.to_str().ok_or("utf-8")?,
            key.to_str().ok_or("utf-8")?,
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

/// One SIP message of `call_id` from `src` to `dst` carrying the
/// Session-ID `session`, as an Ethernet frame.
fn frame(
    first_line: &str,
    call_id: &str,
    cseq: &str,
    session: &str,
    (src, dst): ([u8; 4], [u8; 4]),
) -> Vec<u8> {
    let text = format!(
        "{first_line}\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{call_id}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:+12025550101@example.com>;tag=a\r\n\
         To: <sip:+12025550102@example.net>;tag=b\r\nCall-ID: {call_id}\r\nCSeq: {cseq}\r\n\
         Session-ID: {session}\r\nContent-Length: 0\r\n\r\n"
    );
    pcap_build::udp_frame(src, dst, 5060, 5060, text.as_bytes())
}

/// A capture in `dir` named `name` of each of `calls` (Call-ID and
/// Session-ID) sent from `caller` to `callee` and answered `486 Busy Here`.
fn capture(
    dir: &Path,
    name: &str,
    calls: &[(&str, &str)],
    caller: [u8; 4],
    callee: [u8; 4],
) -> Result<String, TestError> {
    let invite = "INVITE sip:+12025550102@example.net SIP/2.0";
    let ack = "ACK sip:+12025550102@example.net SIP/2.0";
    let mut frames = Vec::new();
    for (id, session) in calls {
        frames.push(frame(invite, id, "1 INVITE", session, (caller, callee)));
        frames.push(frame(
            "SIP/2.0 486 Busy Here",
            id,
            "1 INVITE",
            session,
            (callee, caller),
        ));
        frames.push(frame(ack, id, "1 ACK", session, (caller, callee)));
    }
    let path = dir.join(format!("{name}.pcap"));
    pcap_build::write_pcap(&path, &frames)?;
    Ok(path.to_str().ok_or("utf-8")?.to_string())
}

/// `member`'s verified count of call records at the center on `addr`.
fn stored(addr: &str, member: &str) -> Result<u64, TestError> {
    let reader = token("reader", sipnab::auth::SCOPE_INVENTORY);
    let (status, body) = http(addr, "GET", "/v1/fleet/members", &reader, b"")?;
    if status != 200 {
        return Err(format!("members answered {status}: {body}").into());
    }
    let answer: serde_json::Value = serde_json::from_str(&body)?;
    Ok(answer["members"]
        .as_array()
        .and_then(|m| m.iter().find(|r| r["member"] == member))
        .and_then(|r| r["verified"]["call_records"].as_u64())
        .unwrap_or(0))
}

/// Whether `f` holds within `within`, asked every 200 ms.
fn wait_until(
    within: Duration,
    mut f: impl FnMut() -> Result<bool, TestError>,
) -> Result<bool, TestError> {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if f()? {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(false)
}

/// The SBC's failed leg is followed to the PBX's by their shared
/// Session-ID, through the route and through the command; the PBX's decoy
/// of the same instant is not joined.
#[test]
fn an_exception_on_the_sbc_is_followed_to_the_pbx_leg_and_not_to_the_decoy() -> Result<(), TestError>
{
    let dir = tempfile::tempdir()?;
    let c = center(dir.path())?;
    let addr = c.addr.clone();
    let (caller, sbc, pbx) = ([192, 0, 2, 10], [192, 0, 2, 20], [192, 0, 2, 30]);
    let sbc_pcap = capture(dir.path(), "sbc", &[("a-leg@sbc", SESSION)], caller, sbc)?;
    let pbx_pcap = capture(
        dir.path(),
        "pbx",
        &[("b-leg@pbx", SESSION), ("decoy@pbx", DECOY_SESSION)],
        sbc,
        pbx,
    )?;
    let _sbc = member(dir.path(), "sbc", &addr, &sbc_pcap)?;
    let _pbx = member(dir.path(), "pbx", &addr, &pbx_pcap)?;
    let pushed = wait_until(PUSH_WAIT, || {
        Ok(stored(&addr, "sbc")? == 1 && stored(&addr, "pbx")? == 2)
    })?;
    assert!(pushed, "both members pushed their failed calls");

    let full = token("ops", sipnab::auth::SCOPE_FULL);
    let (status, body) = http(
        &addr,
        "GET",
        "/v1/fleet/correlated?member=sbc&call_id=a-leg%40sbc",
        &full,
        b"",
    )?;
    assert_eq!(status, 200, "answered: {body}");
    let answer: serde_json::Value = serde_json::from_str(&body)?;
    let legs: Vec<(String, String, String)> = answer["legs"]
        .as_array()
        .map(|legs| {
            legs.iter()
                .map(|l| {
                    (
                        l["member"].as_str().unwrap_or_default().to_string(),
                        l["call_id"].as_str().unwrap_or_default().to_string(),
                        l["strategy"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        legs,
        [(
            "pbx".to_string(),
            "b-leg@pbx".to_string(),
            "session_id".to_string()
        )],
        "the PBX's leg by Session-ID, and not the decoy: {answer}"
    );
    assert_eq!(
        answer["keyed"], 1,
        "only the PBX record that shares a value was compared; the decoy shares none: {answer}"
    );

    let token_file = private_file(dir.path(), "ops.token", &full)?;
    let center_file = dir.path().join("center.toml");
    std::fs::write(
        &center_file,
        format!(
            "[[host]]\nname = \"center\"\nallow_http = true\nurl = \"http://{addr}\"\ntoken_file = {:?}\n",
            token_file.to_str().ok_or("utf-8")?
        ),
    )?;
    let file = center_file.to_str().ok_or("utf-8")?;
    let (code, out, err) = sipnab_within(
        &[
            "fleet",
            "correlated",
            "--center",
            file,
            "--member",
            "sbc",
            "--call-id",
            "a-leg@sbc",
        ],
        Duration::from_secs(30),
    )?;
    assert_eq!(code, Some(0), "the command answered: {err}");
    assert!(
        out.starts_with("Legs of a-leg@sbc on sbc: 1 leg(s)\n")
            && out.contains("b-leg@pbx")
            && out.contains("session_id")
            && !out.contains("decoy"),
        "the command prints the center's answer: {out}"
    );
    let (code, _, err) = sipnab_within(
        &[
            "fleet",
            "correlated",
            "--center",
            file,
            "--member",
            "sbc",
            "--call-id",
            "never@sbc",
        ],
        Duration::from_secs(30),
    )?;
    assert_eq!(code, Some(1), "an unknown call exits 1: {err}");
    assert!(err.contains("answered 404"), "and says why: {err}");
    Ok(())
}
