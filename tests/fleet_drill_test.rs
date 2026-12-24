// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fleet drill-down, end to end on real binaries: a `sipnab fleet serve`
//! center and three `sipnab` members on 127.0.0.1, each reading the capture
//! of its own calls and pushing none of them.
//!
//! What only real processes show: the center learns each member's URL from
//! its heartbeat, pulls `GET /v1/fleet/drill` with the `fleet-drill` token
//! that member's own key minted, finds the call on the member that holds it
//! and on no other, lists every member asked with its status, and keeps a
//! sealed audit record of the drill-down. A member stopped mid-run is
//! `unreachable` and the answer `partial`; a window before anything a
//! member holds is `aged_out`.
//!
//! Relayed asks: a member with `[fleet] answer_asks` and no URL the center
//! pins checks in at the center and answers on its own connection; a
//! member not answered when the drill-down returns is `pending`, collected
//! later by `drill_id`, and `timed_out` once its ask passes
//! `--ask-ttl-secs`.

#![cfg(all(feature = "api", unix))]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "support/server.rs"]
mod server;

#[path = "support/fleet_center.rs"]
mod fleet_center;

#[path = "support/pcap_build.rs"]
mod pcap_build;

use fleet_center::{Center, TestError, http, sipnab_within, store_key_file};
use server::ApiServer;

/// The center's signing key.
const CENTER_KEY: &str = "fleet-drill-e2e-center-key-0123456789abcdef";

/// The window that holds every call of the captures, from the first packet
/// `write_pcap` writes: a window that starts before what a member holds is
/// an incomplete answer.
const AFTER: &str = "2023-11-14T22:13:20Z";

/// The window's end.
const BEFORE: &str = "2023-11-14T22:14:00Z";

/// How long the test waits for each member's first heartbeat.
const BEAT_WAIT: Duration = Duration::from_secs(40);

/// A token of the center's key, or of a member's own when `key` is one.
fn token(key: &str, id: &str, scope: &str) -> String {
    let audience = if key == CENTER_KEY {
        sipnab::auth::AUDIENCE_FLEET
    } else {
        sipnab::auth::AUDIENCE_API
    };
    token_for(key, id, scope, audience)
}

/// A token of `key` for `audience`.
fn token_for(key: &str, id: &str, scope: &str, audience: &str) -> String {
    sipnab::auth::mint(
        key.as_bytes(),
        id,
        chrono::Utc::now().timestamp() + 3600,
        audience,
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

/// A member's own API signing key.
fn member_key(name: &str) -> String {
    format!("fleet-drill-e2e-{name}-key-0123456789abcdef")
}

/// A member named `name` reading `pcap`, reporting to `center` every
/// second, its API on a port of its own choosing. With `pin`, its drill
/// token and the URL of that port are put in `pin`, the center's drill
/// directory. The member advertises no URL: the center pulls the pinned one.
/// With `asks`, it checks in for relayed asks.
fn member(
    dir: &Path,
    name: &str,
    center: &str,
    pcap: &str,
    pin: Option<&Path>,
    asks: bool,
) -> Result<ApiServer, TestError> {
    let tok = private_file(
        dir,
        &format!("{name}.report"),
        &token(CENTER_KEY, name, sipnab::auth::SCOPE_FLEET_REPORT),
    )?;
    let spool = dir.join(format!("{name}.spool"));
    let cfg = dir.join(format!("{name}.toml"));
    std::fs::write(
        &cfg,
        format!(
            "[fleet]\nallow_http = true\nreport_url = \"http://{center}\"\nreport_token_file = {:?}\n\
             spool_dir = {:?}\nheartbeat_secs = 1\ncall_push = \"none\"\nanswer_asks = {asks}\n",
            tok.to_str().ok_or("utf-8")?,
            spool.to_str().ok_or("utf-8")?,
        ),
    )?;
    let key = member_key(name);
    let srv = ApiServer::spawn_with_pcap(
        pcap,
        &[
            "--api-signing-key",
            &key,
            "--node-name",
            name,
            "--config",
            cfg.to_str().ok_or("utf-8")?,
        ],
    )?;
    if let Some(drill_dir) = pin {
        private_file(
            drill_dir,
            &format!("{name}.token"),
            &token(&key, "center", sipnab::auth::SCOPE_FLEET_DRILL),
        )?;
        private_file(
            drill_dir,
            &format!("{name}.url"),
            &format!("http://{}\n", srv.addr),
        )?;
    }
    Ok(srv)
}

/// A capture in `dir` named `name` of each call of `calls`, answered `486
/// Busy Here`.
fn capture(dir: &Path, name: &str, calls: &[&str]) -> Result<String, TestError> {
    let mut frames = Vec::new();
    for id in calls {
        for (first, cseq, from, to) in [
            (
                "INVITE sip:+12025550102@example.net SIP/2.0",
                "1 INVITE",
                [192, 0, 2, 10],
                [192, 0, 2, 20],
            ),
            (
                "SIP/2.0 486 Busy Here",
                "1 INVITE",
                [192, 0, 2, 20],
                [192, 0, 2, 10],
            ),
            (
                "ACK sip:+12025550102@example.net SIP/2.0",
                "1 ACK",
                [192, 0, 2, 10],
                [192, 0, 2, 20],
            ),
        ] {
            let text = format!(
                "{first}\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{id}\r\n\
                 Max-Forwards: 70\r\nFrom: <sip:+12025550101@example.com>;tag=a\r\n\
                 To: <sip:+12025550102@example.net>;tag=b\r\nCall-ID: {id}\r\nCSeq: {cseq}\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            frames.push(pcap_build::udp_frame(from, to, 5060, 5060, text.as_bytes()));
        }
    }
    let path = dir.join(format!("{name}.pcap"));
    pcap_build::write_pcap(&path, &frames)?;
    Ok(path.to_str().ok_or("utf-8")?.to_string())
}

/// The members answer of the center on `addr`.
fn members(addr: &str) -> Result<serde_json::Value, TestError> {
    let reader = token(CENTER_KEY, "reader", sipnab::auth::SCOPE_INVENTORY);
    let (status, body) = http(addr, "GET", "/v1/fleet/members", &reader, b"")?;
    if status != 200 {
        return Err(format!("members answered {status}: {body}").into());
    }
    Ok(serde_json::from_str(&body)?)
}

/// `member`'s row of a members answer.
fn row<'a>(answer: &'a serde_json::Value, member: &str) -> Option<&'a serde_json::Value> {
    answer["members"]
        .as_array()?
        .iter()
        .find(|r| r["member"] == member)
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

/// A drill-down through the route.
fn drill(addr: &str, query: &str) -> Result<serde_json::Value, TestError> {
    let full = token(CENTER_KEY, "ops", sipnab::auth::SCOPE_FULL);
    let (status, body) = http(
        addr,
        "GET",
        &format!("/v1/fleet/dialogs?{query}"),
        &full,
        b"",
    )?;
    if status != 200 {
        return Err(format!("dialogs answered {status}: {body}").into());
    }
    Ok(serde_json::from_str(&body)?)
}

/// Each member of a drill-down answer with its status.
fn statuses(answer: &serde_json::Value) -> Vec<(String, String)> {
    answer["members"]
        .as_array()
        .map(|m| {
            m.iter()
                .map(|r| {
                    (
                        r["member"].as_str().unwrap_or_default().to_string(),
                        r["status"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The center, its drill-token directory and its center file for a `full`
/// token.
struct Setup {
    dir: tempfile::TempDir,
    drill_dir: PathBuf,
    center: Center,
    center_file: PathBuf,
}

fn setup(extra: &[&str]) -> Result<Setup, TestError> {
    let dir = tempfile::tempdir()?;
    let drill_dir = dir.path().join("drill");
    std::fs::create_dir(&drill_dir)?;
    let key = private_file(dir.path(), "center.signing", CENTER_KEY)?;
    let store = dir.path().join("center.store");
    let store_key = store_key_file(dir.path())?;
    let center = Center::start(
        &[
            "--listen",
            "127.0.0.1:0",
            "--plain-http",
            "--store",
            store.to_str().ok_or("utf-8")?,
            "--store-key-file",
            store_key.to_str().ok_or("utf-8")?,
            "--signing-key-file",
            key.to_str().ok_or("utf-8")?,
            "--drill-token-dir",
            drill_dir.to_str().ok_or("utf-8")?,
            "--drill-timeout-secs",
            "10",
            "--drill-allow-loopback",
            "--allow-http",
        ]
        .iter()
        .chain(extra)
        .copied()
        .collect::<Vec<_>>(),
    )?;
    let full = private_file(
        dir.path(),
        "ops.token",
        &token(CENTER_KEY, "ops", sipnab::auth::SCOPE_FULL),
    )?;
    let center_file = dir.path().join("center.toml");
    std::fs::write(
        &center_file,
        format!(
            "[[host]]\nname = \"center\"\nallow_http = true\nurl = \"http://{}\"\ntoken_file = {:?}\n",
            center.addr,
            full.to_str().ok_or("utf-8")?
        ),
    )?;
    Ok(Setup {
        dir,
        drill_dir,
        center,
        center_file,
    })
}

/// The call is found on the member that holds it and on no other; a member
/// with no URL is unreachable and the answer partial; asking only the
/// reachable members is whole; the command prints the same and exits by
/// it; a window before what the members hold is aged out; a stopped member
/// is unreachable; and every drill-down is in the audit record.
#[test]
fn a_call_is_found_on_its_member_and_every_member_asked_is_accounted_for() -> Result<(), TestError>
{
    let s = setup(&[])?;
    let addr = s.center.addr.clone();
    let d = s.dir.path();
    let sbc_pcap = capture(d, "sbc", &["a-leg@sbc"])?;
    let pbx_pcap = capture(d, "pbx", &["b-leg@pbx"])?;
    let dark_pcap = capture(d, "dark", &["c-leg@dark"])?;
    let _sbc = member(d, "sbc", &addr, &sbc_pcap, Some(&s.drill_dir), false)?;
    let pbx = member(d, "pbx", &addr, &pbx_pcap, Some(&s.drill_dir), false)?;
    let _dark = member(d, "dark", &addr, &dark_pcap, None, false)?;
    let reported = wait_until(BEAT_WAIT, || {
        let m = members(&addr)?;
        Ok(["sbc", "pbx", "dark"].iter().all(|n| row(&m, n).is_some())
            && row(&m, "sbc").is_some_and(|r| r["self_reported"]["drill"]["holds"].is_object()))
    })?;
    assert!(
        reported,
        "the three members heartbeat, sbc with what it holds"
    );
    let m = members(&addr)?;
    assert_eq!(
        row(&m, "dark").map(|r| r["reach"]["state"].clone()),
        Some(serde_json::json!("unreachable")),
        "a member the center holds no token or URL for is unreachable from the start: {m}"
    );
    assert_eq!(
        row(&m, "sbc").map(|r| r["reach"]["state"].clone()),
        Some(serde_json::json!("untried")),
        "{m}"
    );

    let answer = drill(
        &addr,
        &format!("call_id=a-leg%40sbc&from={AFTER}&to={BEFORE}"),
    )?;
    let mut got = statuses(&answer);
    got.sort();
    assert_eq!(
        got,
        [
            ("dark".to_string(), "unreachable".to_string()),
            ("pbx".to_string(), "answered".to_string()),
            ("sbc".to_string(), "answered".to_string()),
        ],
        "every member asked is listed: {answer}"
    );
    assert_eq!(answer["partial"], true, "dark is missing: {answer}");
    assert_eq!(answer["dialogs_found"], 1, "{answer}");
    let found = answer["members"]
        .as_array()
        .and_then(|m| m.iter().find(|r| r["member"] == "sbc"))
        .map(|r| r["answer"]["dialogs"][0].clone())
        .ok_or("sbc's answer")?;
    assert_eq!(found["call_id"], "a-leg@sbc", "{found}");
    assert_eq!(found["source"], "memory", "{found}");
    assert_eq!(
        found["dialog"]["call_id"], "a-leg@sbc",
        "the member's own REST dialog answer: {found}"
    );
    let m = members(&addr)?;
    assert_eq!(
        row(&m, "sbc").map(|r| r["reach"]["state"].clone()),
        Some(serde_json::json!("direct")),
        "the pull answered: {m}"
    );

    let whole = drill(
        &addr,
        &format!("call_id=a-leg%40sbc&from={AFTER}&to={BEFORE}&member=sbc,pbx"),
    )?;
    assert_eq!(
        whole["partial"], false,
        "both named members answered whole: {whole}"
    );

    let file = s.center_file.to_str().ok_or("utf-8")?;
    let (code, out, err) = sipnab_within(
        &[
            "fleet",
            "dialogs",
            "--center",
            file,
            "--from",
            AFTER,
            "--to",
            BEFORE,
            "--call-id",
            "a-leg@sbc",
            "--member",
            "sbc",
            "--member",
            "pbx",
        ],
        Duration::from_secs(60),
    )?;
    assert_eq!(code, Some(0), "a whole answer exits 0: {err}");
    assert!(
        out.contains("2 member(s) asked, 2 answered") && out.contains("a-leg@sbc"),
        "the command prints the center's answer: {out}"
    );
    let (code, out, _) = sipnab_within(
        &[
            "fleet",
            "dialogs",
            "--center",
            file,
            "--from",
            AFTER,
            "--to",
            BEFORE,
            "--call-id",
            "a-leg@sbc",
        ],
        Duration::from_secs(60),
    )?;
    assert_eq!(code, Some(1), "a partial answer exits 1: {out}");
    assert!(out.contains("dark: unreachable"), "{out}");

    let aged = drill(
        &addr,
        "call_id=a-leg%40sbc&from=2020-01-01T00:00:00Z&to=2020-01-01T01:00:00Z&member=sbc",
    )?;
    assert_eq!(
        statuses(&aged),
        [("sbc".to_string(), "aged_out".to_string())],
        "{aged}"
    );
    assert_eq!(aged["partial"], false, "aged out is an answer: {aged}");

    drop(pbx);
    let stopped = drill(
        &addr,
        &format!("call_id=b-leg%40pbx&from={AFTER}&to={BEFORE}&member=pbx"),
    )?;
    assert_eq!(
        statuses(&stopped),
        [("pbx".to_string(), "unreachable".to_string())],
        "a stopped member: {stopped}"
    );
    assert_eq!(stopped["partial"], true, "{stopped}");

    check_audit(&addr, d)
}

/// A member with no URL the center pins answers through the relay: it
/// checks in, so its reach is `relayed`; a drill-down that waits finds the
/// call on it; one that does not wait leaves it `pending`, and the asker
/// collects the answer by `drill_id`, by the route and by the command. A
/// member that takes an ask and never answers is `timed_out` once the ask
/// passes `--ask-ttl-secs`, and another member cannot answer its ask.
#[test]
fn a_member_the_center_cannot_reach_answers_through_the_relay() -> Result<(), TestError> {
    let s = setup(&["--ask-ttl-secs", "10"])?;
    let addr = s.center.addr.clone();
    let d = s.dir.path();
    let nat_pcap = capture(d, "nat", &["n-leg@nat"])?;
    let mute_pcap = capture(d, "mute", &["m-leg@mute"])?;
    let _nat = member(d, "nat", &addr, &nat_pcap, None, true)?;
    let _mute = member(d, "mute", &addr, &mute_pcap, None, false)?;
    let relayed = wait_until(BEAT_WAIT, || {
        let m = members(&addr)?;
        Ok(
            row(&m, "nat").is_some_and(|r| r["reach"]["state"] == "relayed")
                && row(&m, "mute").is_some(),
        )
    })?;
    assert!(relayed, "nat checks in for asks: {}", members(&addr)?);

    let answer = drill(
        &addr,
        &format!("call_id=n-leg%40nat&from={AFTER}&to={BEFORE}&member=nat&wait_secs=8"),
    )?;
    assert_eq!(
        statuses(&answer),
        [("nat".to_string(), "answered".to_string())],
        "{answer}"
    );
    assert_eq!(answer["dialogs_found"], 1, "{answer}");
    assert_eq!(answer["partial"], false, "{answer}");

    // mute's check-ins are the test's own, so when it answers is up to
    // the test: once late, to be collected, and once never.
    let mute = token(CENTER_KEY, "mute", sipnab::auth::SCOPE_FLEET_REPORT);
    let (status, body) = http(&addr, "GET", "/v1/fleet/asks?wait=0", &mute, b"")?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body)?,
        serde_json::json!({"asks": []}),
        "no ask waits yet"
    );
    let early = drill(
        &addr,
        &format!("call_id=m-leg%40mute&from={AFTER}&to={BEFORE}&member=mute&wait_secs=0"),
    )?;
    assert_eq!(
        statuses(&early),
        [("mute".to_string(), "pending".to_string())],
        "not waited for: {early}"
    );
    assert_eq!(early["partial"], true, "pending is not whole: {early}");
    let id = early["drill_id"].as_str().ok_or("a drill_id")?.to_string();
    let (status, body) = http(&addr, "GET", "/v1/fleet/asks?wait=5", &mute, b"")?;
    assert_eq!(status, 200, "{body}");
    let asks: serde_json::Value = serde_json::from_str(&body)?;
    let late = serde_json::json!({
        "kind": "drill",
        "id": asks["asks"][0]["id"],
        "answer": {
            "schema_version": 1,
            "status": "answered",
            "holds": {"memory_since": AFTER},
            "dialogs": [],
            "matched": 0,
            "complete": true,
        },
    });
    let (status, body) = http(
        &addr,
        "POST",
        "/v1/fleet/answers",
        &mute,
        late.to_string().as_bytes(),
    )?;
    assert_eq!(status, 200, "the late answer is taken: {body}");
    let (status, _) = http(
        &addr,
        "POST",
        "/v1/fleet/answers",
        &mute,
        late.to_string().as_bytes(),
    )?;
    assert_eq!(status, 404, "an ask is answered once");
    let collected = drill(&addr, &format!("drill_id={id}&wait_secs=0"))?;
    assert_eq!(
        statuses(&collected),
        [("mute".to_string(), "answered".to_string())],
        "collected by drill_id: {collected}"
    );
    let file = s.center_file.to_str().ok_or("utf-8")?;
    let (code, out, err) = sipnab_within(
        &["fleet", "dialogs", "--center", file, "--drill-id", &id],
        Duration::from_secs(30),
    )?;
    assert_eq!(code, Some(0), "a collected whole answer exits 0: {err}");
    assert!(out.contains("mute: answered"), "{out}");
    let other = token(CENTER_KEY, "intruder", sipnab::auth::SCOPE_FULL);
    let (status, _) = http(
        &addr,
        "GET",
        &format!("/v1/fleet/dialogs?drill_id={id}"),
        &other,
        b"",
    )?;
    assert_eq!(status, 404, "only the asker collects its drill-down");

    let asked = drill(
        &addr,
        &format!("call_id=m-leg%40mute&from={AFTER}&to={BEFORE}&member=mute&wait_secs=0"),
    )?;
    assert_eq!(
        statuses(&asked),
        [("mute".to_string(), "pending".to_string())],
        "{asked}"
    );
    let id = asked["drill_id"].as_str().ok_or("a drill_id")?.to_string();
    let (status, body) = http(&addr, "GET", "/v1/fleet/asks?wait=5", &mute, b"")?;
    assert_eq!(status, 200, "{body}");
    let asks: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(
        asks["asks"][0]["question"]["call_id"], "m-leg@mute",
        "{asks}"
    );
    let ask_id = asks["asks"][0]["id"].as_str().ok_or("an ask id")?;
    let nat = token(CENTER_KEY, "nat", sipnab::auth::SCOPE_FLEET_REPORT);
    let forged = serde_json::json!({"kind": "drill", "id": ask_id, "refused": "not mine"});
    let (status, _) = http(
        &addr,
        "POST",
        "/v1/fleet/answers",
        &nat,
        forged.to_string().as_bytes(),
    )?;
    assert_eq!(status, 404, "another member cannot answer mute's ask");
    let timed_out = wait_until(Duration::from_secs(25), || {
        let got = drill(&addr, &format!("drill_id={id}&wait_secs=0"))?;
        Ok(statuses(&got) == [("mute".to_string(), "timed_out".to_string())])
    })?;
    assert!(timed_out, "an unanswered ask times out");
    Ok(())
}

/// The audit record at `addr` lists the six drill-downs of the test, the
/// newest first, to an `admin` token only, and the file in `d` holds no
/// Call-ID in clear.
fn check_audit(addr: &str, d: &Path) -> Result<(), TestError> {
    let admin = token(CENTER_KEY, "auditor", sipnab::auth::SCOPE_ADMIN);
    let (status, body) = http(addr, "GET", "/v1/fleet/audit", &admin, b"")?;
    assert_eq!(status, 200, "{body}");
    let audit: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(audit["count"], 6, "every drill-down is recorded: {audit}");
    assert_eq!(
        audit["records"][0]["members"],
        serde_json::json!(["pbx"]),
        "{audit}"
    );
    assert_eq!(audit["records"][0]["asker"], "ops", "{audit}");
    let full = token(CENTER_KEY, "ops", sipnab::auth::SCOPE_FULL);
    let (status, _) = http(addr, "GET", "/v1/fleet/audit", &full, b"")?;
    assert_eq!(status, 401, "the audit record needs admin");
    let audit_file = std::fs::read(d.join("center.store.audit"))?;
    assert!(
        !audit_file.windows(9).any(|w| w == b"a-leg@sbc"),
        "the audit record holds no Call-ID in clear"
    );
    Ok(())
}

/// The drill route answers a `fleet-drill` token of the member's own key
/// and nothing else: not `full`, not a drill token of another key, and not
/// on a member that checks no credentials.
#[test]
fn the_drill_route_answers_its_own_scope_only() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = capture(dir.path(), "solo", &["s@solo"])?;
    let key = member_key("solo");
    let srv = ApiServer::spawn_with_pcap(&pcap, &["--api-signing-key", &key])?;
    let path = format!("/v1/fleet/drill?call_id=s%40solo&from={AFTER}&to={BEFORE}");
    let drill = token(&key, "center", sipnab::auth::SCOPE_FLEET_DRILL);
    let ok = srv.get_bearer(&path, &drill)?;
    assert_eq!(ok.status, 200, "{}", ok.body);
    let answer = ok.json()?;
    assert_eq!(answer["status"], "answered", "{answer}");
    assert_eq!(answer["dialogs"][0]["call_id"], "s@solo", "{answer}");
    for (tok, why) in [
        (token(&key, "ops", sipnab::auth::SCOPE_FULL), "full"),
        (token(&key, "ops", sipnab::auth::SCOPE_ADMIN), "admin"),
        (
            token(
                &member_key("other"),
                "center",
                sipnab::auth::SCOPE_FLEET_DRILL,
            ),
            "another member's key",
        ),
        (
            token_for(
                &key,
                "center",
                sipnab::auth::SCOPE_FLEET_DRILL,
                sipnab::auth::AUDIENCE_FLEET,
            ),
            "the audience of a center",
        ),
    ] {
        let got = srv.get_bearer(&path, &tok)?;
        assert_eq!(got.status, 401, "{why} is refused: {}", got.body);
    }
    let bad = srv.get_bearer(
        "/v1/fleet/drill?call_id=s&from=2023-11-14T22:13:00Z",
        &drill,
    )?;
    assert_eq!(bad.status, 400, "no before: {}", bad.body);
    let open = ApiServer::spawn_with_pcap(&pcap, &[])?;
    let got = open.get(&path)?;
    assert_eq!(
        got.status, 403,
        "a server that checks no credentials: {}",
        got.body
    );
    Ok(())
}
