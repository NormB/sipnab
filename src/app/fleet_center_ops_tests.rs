// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! How a fleet center runs (FleetOps OPS-07, -09, -10, -11, -17, FD-12):
//! forgetting apart from retention, silence after the center's own outage,
//! a store that cannot be written, the routes about the center, clocks and
//! the alert evaluation.

use super::behavior_tests::{bearer, call, key, member, state};
use super::{
    Center, Heartbeat, Record, Registry, alert_facts, apply_retention, evaluate, evaluate_and_tell,
    front_router, test_keys,
};
use crate::auth::MemberScope;
use chrono::{DateTime, Utc};
use std::sync::Arc;

type TestError = Box<dyn std::error::Error>;

fn t(s: &str) -> Result<DateTime<Utc>, TestError> {
    Ok(DateTime::parse_from_rfc3339(s)?.with_timezone(&Utc))
}

fn hb(stream: &str, seq: u64, sent_at: DateTime<Utc>) -> Heartbeat {
    Heartbeat {
        stream: stream.to_string(),
        seq,
        sent_at,
        heartbeat_secs: 30,
        inventory: serde_json::json!({"node_name": "edge-a"}),
        calls: None,
        drill: None,
    }
}

/// `registry` takes the heartbeat `seq` of `stream`, sent at `sent` and
/// received at `received`.
fn beat(
    registry: &mut Registry,
    stream: &str,
    seq: u64,
    sent: DateTime<Utc>,
    received: DateTime<Utc>,
) {
    let plan = registry.plan("edge-a", "192.0.2.1", received, &[hb(stream, seq, sent)]);
    registry.commit(plan);
}

/// A token of `scope` for the center the test state verifies with.
fn reader(scope: &str) -> String {
    crate::auth::mint(
        key(),
        "reader",
        Utc::now().timestamp() + 3600,
        crate::auth::AUDIENCE_API,
        scope,
    )
}

/// One heartbeat line sent now, of `stream` at `seq`, with `inventory`.
fn line_with(stream: &str, seq: u64, inventory: serde_json::Value) -> Vec<u8> {
    let mut text = serde_json::json!({
        "schema_version": 1,
        "kind": "heartbeat",
        "stream": stream,
        "seq": seq,
        "sent_at": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "heartbeat_secs": 30,
        "inventory": inventory,
    })
    .to_string();
    text.push('\n');
    text.into_bytes()
}

/// The clock offset is the largest of the last heartbeats' `sent_at -
/// received_at`: the one the network delayed least.
#[test]
fn success_the_clock_offset_is_the_least_delayed_heartbeat() -> Result<(), TestError> {
    let at = |s: i64| t("2026-11-07T12:00:00Z").map(|t0| t0 + chrono::TimeDelta::seconds(s));
    let mut registry = Registry::default();
    // The member's clock is 7200 s ahead; the network delays 1 to 3 s.
    for (seq, delay) in [(1, 3), (2, 1), (3, 2)] {
        let received = at(i64::try_from(seq * 30)?)?;
        let sent = received + chrono::TimeDelta::seconds(7200 - delay);
        beat(&mut registry, "s", seq, sent, received);
    }
    assert_eq!(
        registry.clock_offset_secs("edge-a"),
        Some(7199),
        "the offset of the heartbeat delayed 1 s"
    );
    assert_eq!(
        registry.clock_offset_secs("edge-b"),
        None,
        "no offset for a member not heard"
    );
    Ok(())
}

/// A center that starts after its members last reported measures their
/// silence from its start: they are not silent at once, and are after
/// their missed intervals.
#[test]
fn success_silence_is_measured_from_the_centers_start() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("center.store");
    let keep = (chrono::Duration::hours(72), chrono::Duration::days(30));
    let heard = t("2026-11-07T12:00:00Z")?;
    {
        let (mut center, _) = Center::open(
            &path,
            test_keys(1),
            heard,
            keep,
            crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
            &|| false,
        )?
        .ok_or("a center")?;
        center.take(
            "edge-a",
            "192.0.2.1",
            heard,
            &[Record::Heartbeat(hb("s", 1, heard))],
        )?;
        center
            .store
            .compact_with(&center.registry, &center.waiting.rows())?;
    }
    let started = heard + chrono::TimeDelta::minutes(10);
    let (center, _) = Center::open(
        &path,
        test_keys(1),
        started,
        keep,
        crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
        &|| false,
    )?
    .ok_or("a center")?;
    assert!(
        center
            .registry
            .silent(started + chrono::TimeDelta::seconds(5), 3)
            .is_empty(),
        "not silent right after the start"
    );
    assert_eq!(
        center
            .registry
            .silent(started + chrono::TimeDelta::seconds(91), 3),
        vec!["edge-a".to_string()],
        "silent once 3 intervals of 30 s passed since the start"
    );
    Ok(())
}

/// A member past `--retention-hours` stays listed until
/// `--forget-after-days`; then it is forgotten and noted for
/// `member_expired`.
#[test]
fn success_a_member_is_forgotten_after_the_forget_days_not_the_retention() -> Result<(), TestError>
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("center.store");
    let keep = (chrono::Duration::hours(72), chrono::Duration::days(30));
    let heard = t("2026-11-01T00:00:00Z")?;
    let (mut center, _) = Center::open(
        &path,
        test_keys(1),
        heard,
        keep,
        crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
        &|| false,
    )?
    .ok_or("a center")?;
    center.take(
        "edge-a",
        "192.0.2.1",
        heard,
        &[Record::Heartbeat(hb("s", 1, heard))],
    )?;
    let gone = apply_retention(&mut center, heard + chrono::TimeDelta::days(5), 72);
    assert!(gone.is_empty(), "kept past the retention: {gone:?}");
    assert_eq!(
        center.registry.records().len(),
        1,
        "still listed after 5 days"
    );
    let later = heard + chrono::TimeDelta::days(31);
    let gone = apply_retention(&mut center, later, 72);
    assert_eq!(gone, vec!["edge-a".to_string()], "forgotten after 30 days");
    let every = MemberScope::default();
    let (_, facts) = alert_facts(
        &mut center,
        later + chrono::TimeDelta::minutes(1),
        3,
        &every,
    );
    assert_eq!(
        facts.expired,
        vec![("edge-a".to_string(), later)],
        "member_expired has it"
    );
    let (_, facts) = alert_facts(
        &mut center,
        later + chrono::TimeDelta::minutes(16),
        3,
        &every,
    );
    assert!(
        facts.expired.is_empty(),
        "member_expired lasts one window: {:?}",
        facts.expired
    );
    Ok(())
}

/// A store that cannot be written: `503` with the reason, the center
/// degraded in the members answer and `/readyz`, and no member reported
/// silent meanwhile.
#[tokio::test]
async fn failure_an_unwritable_store_is_degraded_and_says_why() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    let tok = bearer(&member("edge-a"));
    let (ok, _) = call(
        &st,
        "POST",
        "/v1/fleet/ingest",
        Some(&tok),
        line_with("s", 1, serde_json::json!({})),
    )
    .await?;
    assert_eq!(ok, 200, "the first heartbeat is taken");
    std::fs::remove_file(dir.path().join("center.store"))?;
    std::fs::create_dir(dir.path().join("center.store"))?;
    let (status, body) = call(
        &st,
        "POST",
        "/v1/fleet/ingest",
        Some(&tok),
        line_with("s", 2, serde_json::json!({})),
    )
    .await?;
    assert_eq!(status, 503, "refused: {body}");
    assert!(
        body.contains("the center could not write its store") && body.contains("seconds"),
        "the detail says why and when to send again: {body}"
    );
    let (ready, why) = call(&st, "GET", "/readyz", None, Vec::new()).await?;
    assert_eq!(ready, 503, "not ready: {why}");
    let (_, members) = call(
        &st,
        "GET",
        "/v1/fleet/members",
        Some(&bearer(&reader(crate::auth::SCOPE_INVENTORY))),
        Vec::new(),
    )
    .await?;
    let members: serde_json::Value = serde_json::from_str(&members)?;
    assert_eq!(
        members["center"]["store_writable"],
        serde_json::json!(false),
        "the answer says so: {members}"
    );
    let later = Utc::now() + chrono::TimeDelta::seconds(60);
    assert!(
        st.center.lock().registry.silent(later, 3).is_empty(),
        "no member is silent while the center refuses them"
    );
    let (fired, _) = evaluate(
        &st,
        Utc::now(),
        super::super::fleet_rollups::AlertQuery::default(),
        MemberScope::default(),
    )
    .await
    .map_err(|p| format!("{:?}", p.detail))?;
    assert!(
        fired.iter().any(|a| a.rule == "center_degraded"),
        "center_degraded fires: {fired:?}"
    );
    Ok(())
}

/// `/healthz` and `/readyz` need no token; `/metrics` needs `metrics` and
/// `/v1/inventory` needs `inventory`, and a member's token reads neither.
#[tokio::test]
async fn success_the_center_answers_about_itself() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    let slot = Arc::new(std::sync::OnceLock::new());
    let (health, _) = {
        use tower::ServiceExt as _;
        let req = axum::http::Request::builder()
            .uri("/healthz")
            .body(axum::body::Body::empty())?;
        let resp = front_router(Arc::clone(&slot)).oneshot(req).await?;
        (resp.status().as_u16(), ())
    };
    assert_eq!(health, 200, "alive while the center opens");
    let (ready, _) = call(&st, "GET", "/readyz", None, Vec::new()).await?;
    assert_eq!(ready, 200, "ready once it serves");
    let as_member = bearer(&member("edge-a"));
    for path in ["/metrics", "/v1/inventory"] {
        let (status, _) = call(&st, "GET", path, Some(&as_member), Vec::new()).await?;
        assert_eq!(status, 401, "{path} refuses a member's token");
    }
    let (status, text) = call(
        &st,
        "GET",
        "/metrics",
        Some(&bearer(&reader(crate::auth::SCOPE_METRICS))),
        Vec::new(),
    )
    .await?;
    assert_eq!(status, 200, "{text}");
    for want in [
        "sipnab_fleet_center_requests_total{route=\"/metrics\",status=\"401\"} 1",
        "sipnab_fleet_center_store_writable 1",
        "sipnab_fleet_center_alerts_firing{rule=\"center_degraded\"} 0",
    ] {
        assert!(text.contains(want), "{want} missing from:\n{text}");
    }
    let (status, body) = call(
        &st,
        "GET",
        "/v1/inventory",
        Some(&bearer(&reader(crate::auth::SCOPE_INVENTORY))),
        Vec::new(),
    )
    .await?;
    let inventory: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(
        (
            status,
            inventory["role"].as_str(),
            inventory["build"]["version"].as_str()
        ),
        (200, Some("fleet-center"), Some(env!("CARGO_PKG_VERSION"))),
        "the center's build: {inventory}"
    );
    Ok(())
}

/// A refused request is counted with the token id it claimed, for the
/// summary line.
#[tokio::test]
async fn success_a_refused_request_is_noted_with_its_claimed_id() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    let forged = crate::auth::mint(
        &key().iter().map(|b| b ^ 1).collect::<Vec<u8>>(),
        "edge-z",
        Utc::now().timestamp() + 3600,
        crate::auth::AUDIENCE_API,
        crate::auth::SCOPE_FLEET_REPORT,
    );
    let (status, _) = call(
        &st,
        "POST",
        "/v1/fleet/ingest",
        Some(&bearer(&forged)),
        line_with("s", 1, serde_json::json!({})),
    )
    .await?;
    assert_eq!(status, 401, "a token of another key is refused");
    let taken = st.watch.requests.lock().take_refusals();
    assert_eq!(
        taken,
        Some((
            1,
            "401 x1".to_string(),
            "edge-z".to_string(),
            "127.0.0.1".to_string()
        )),
        "the refusal, its claimed id and its address"
    );
    Ok(())
}

/// A member whose token ends within a week fires `token_expiring`, and the
/// minute's evaluation keeps when it started: the answer shows `since`.
#[tokio::test]
async fn success_token_expiring_fires_and_keeps_its_start() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    let soon = (Utc::now() + chrono::TimeDelta::days(3))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let inventory = serde_json::json!({"fleet_report": {"token_expires_at": soon}});
    let (ok, _) = call(
        &st,
        "POST",
        "/v1/fleet/ingest",
        Some(&bearer(&member("edge-a"))),
        line_with("s", 1, inventory),
    )
    .await?;
    assert_eq!(ok, 200, "taken");
    let first = Utc::now();
    evaluate_and_tell(&st, first).await;
    let (status, body) = call(
        &st,
        "GET",
        "/v1/fleet/alerts",
        Some(&bearer(&reader(crate::auth::SCOPE_INVENTORY))),
        Vec::new(),
    )
    .await?;
    let answer: serde_json::Value = serde_json::from_str(&body)?;
    let row = answer["alerts"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["rule"] == "token_expiring"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        (status, row["member"].as_str(), row["since"].as_str()),
        (
            200,
            Some("edge-a"),
            Some(
                first
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                    .as_str()
            )
        ),
        "fires, about the member, since the evaluation: {answer}"
    );
    Ok(())
}

/// The members answer pages by id: `limit` members, then the `next`
/// cursor, and the last page has none. `silent=false` keeps the members
/// that report; a cursor the center did not give is `400`.
#[tokio::test]
async fn success_the_members_answer_pages_by_id() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    for id in ["edge-c", "edge-a", "edge-b"] {
        let (ok, _) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member(id))),
            line_with("s", 1, serde_json::json!({})),
        )
        .await?;
        assert_eq!(ok, 200, "{id} taken");
    }
    let reader = bearer(&reader(crate::auth::SCOPE_INVENTORY));
    let page = |path: String| {
        let reader = reader.clone();
        let st = st.clone();
        async move {
            let (status, body) = call(&st, "GET", &path, Some(&reader), Vec::new()).await?;
            let v: serde_json::Value = serde_json::from_str(&body)?;
            let ids: Vec<String> = v["members"]
                .as_array()
                .map(|m| {
                    m.iter()
                        .filter_map(|r| r["member"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Ok::<_, TestError>((status, ids, v["next"].as_str().map(str::to_string)))
        }
    };
    let (status, first, next) = page("/v1/fleet/members?limit=2&silent=false".to_string()).await?;
    assert_eq!(
        (status, first),
        (200, vec!["edge-a".to_string(), "edge-b".to_string()]),
        "the first two by id"
    );
    let next = next.ok_or("a next cursor")?;
    let (_, second, last) = page(format!(
        "/v1/fleet/members?limit=2&silent=false&cursor={next}"
    ))
    .await?;
    assert_eq!(
        (second, last),
        (vec!["edge-c".to_string()], None),
        "the rest, and no cursor after the last page"
    );
    let (bad, _, _) = page("/v1/fleet/members?cursor=not-one".to_string()).await?;
    assert_eq!(bad, 400, "a cursor the center did not give");
    let (all, every, _) = page("/v1/fleet/members".to_string()).await?;
    assert_eq!((all, every.len()), (200, 3), "no limit: every member");
    Ok(())
}

/// A member's heartbeats page newest first: each page's `next` leads to
/// the following heartbeats, none twice and none left out.
#[cfg(feature = "fleet-store")]
#[tokio::test]
async fn success_the_history_pages_with_a_cursor() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    for seq in 1..=5 {
        let (ok, _) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            line_with("s", seq, serde_json::json!({})),
        )
        .await?;
        assert_eq!(ok, 200, "heartbeat {seq} taken");
    }
    let reader = bearer(&reader(crate::auth::SCOPE_INVENTORY));
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let path = match &cursor {
            Some(c) => format!("/v1/fleet/members/edge-a/history?limit=2&cursor={c}"),
            None => "/v1/fleet/members/edge-a/history?limit=2".to_string(),
        };
        let (status, body) = call(&st, "GET", &path, Some(&reader), Vec::new()).await?;
        assert_eq!(status, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body)?;
        seen.extend(
            v["heartbeats"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|b| b["self_reported"]["seq"].as_u64()),
        );
        cursor = v["next"].as_str().map(str::to_string);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        seen,
        vec![5, 4, 3, 2, 1],
        "every heartbeat once, newest first"
    );
    Ok(())
}

/// A heartbeat taken through the ingest counts toward the member's
/// streams and clock offset, as one the registry plans and commits does.
#[tokio::test]
async fn success_an_ingested_heartbeat_counts_its_stream_and_clock() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    let (ok, _) = call(
        &st,
        "POST",
        "/v1/fleet/ingest",
        Some(&bearer(&member("edge-a"))),
        line_with("s", 1, serde_json::json!({})),
    )
    .await?;
    assert_eq!(ok, 200, "taken");
    let (_, body) = call(
        &st,
        "GET",
        "/v1/fleet/members",
        Some(&bearer(&reader(crate::auth::SCOPE_INVENTORY))),
        Vec::new(),
    )
    .await?;
    let v: serde_json::Value = serde_json::from_str(&body)?;
    let row = &v["members"][0];
    assert_eq!(
        row["streams_active"],
        serde_json::json!(1),
        "one stream heard: {row}"
    );
    assert!(
        row["clock_offset_secs"]
            .as_i64()
            .is_some_and(|s| s.abs() <= 5),
        "an offset near zero for a member on the center's clock: {row}"
    );
    Ok(())
}
