// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Who reads a fleet center's routes, and how many pulls its drill-downs
//! run.

use super::behavior_tests::{bearer, call, call_with_cert, key, member, state};
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;

type TestError = Box<dyn std::error::Error>;

/// A token of `scope` and `audience` minted with the center's key.
fn token(scope: &str, audience: &str) -> String {
    crate::auth::mint(
        key(),
        "reader",
        Utc::now().timestamp() + 3600,
        audience,
        scope,
    )
}

/// Every route that reads answers the scopes the documentation names for it
/// and refuses every other with `401`; none takes a token of the MCP audience.
#[tokio::test]
async fn failure_each_reader_route_takes_only_its_scopes_and_audience() -> Result<(), TestError> {
    use crate::auth::{
        AUDIENCE_FLEET, AUDIENCE_MCP, SCOPE_ACTIONS, SCOPE_ADMIN, SCOPE_AUDIO, SCOPE_FLEET_DRILL,
        SCOPE_FLEET_REPORT, SCOPE_FULL, SCOPE_INVENTORY, SCOPE_METRICS, SCOPE_READ,
    };
    const SCOPES: [&str; 9] = [
        SCOPE_INVENTORY,
        SCOPE_FULL,
        SCOPE_ACTIONS,
        SCOPE_ADMIN,
        SCOPE_METRICS,
        SCOPE_READ,
        SCOPE_AUDIO,
        SCOPE_FLEET_REPORT,
        SCOPE_FLEET_DRILL,
    ];
    let summary = &SCOPES[..4];
    let content = &SCOPES[1..4];
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    for (path, takes) in [
        ("/v1/fleet/members", summary),
        ("/v1/fleet/members/edge-a/history", summary),
        ("/v1/fleet/traffic", summary),
        ("/v1/fleet/alerts", summary),
        ("/v1/inventory", summary),
        ("/v1/fleet/calls", content),
        ("/v1/fleet/correlated", content),
        ("/v1/fleet/dialogs", content),
        ("/v1/fleet/audit", &[SCOPE_ADMIN][..]),
        ("/v1/fleet/asks?wait=0", &[SCOPE_FLEET_REPORT][..]),
    ] {
        for scope in SCOPES {
            let auth = bearer(&token(scope, AUDIENCE_FLEET));
            let (status, _) = call(&st, "GET", path, Some(&auth), Vec::new()).await?;
            assert_eq!(
                status != 401 && status != 403,
                takes.contains(&scope),
                "{path} with scope {scope} answered {status}"
            );
        }
        let auth = bearer(&token(SCOPE_ADMIN, AUDIENCE_MCP));
        let (status, _) = call(&st, "GET", path, Some(&auth), Vec::new()).await?;
        assert_eq!(status, 401, "{path} refuses a token of the MCP audience");
    }
    Ok(())
}

/// An asker that hangs up leaves its pulls running, and its drill-down keeps
/// its place until they end: asking and hanging up again and again does not
/// start more of them than the center runs in all.
#[tokio::test]
async fn failure_abandoned_drill_downs_do_not_pile_up_pulls() -> Result<(), TestError> {
    use crate::app::fleet_dialogs::{
        DrillCenter, DrillSettings, MAX_DRILLS_AT_ONCE, MAX_PULLS_AT_ONCE, MAX_PULLS_IN_ALL,
    };
    let dir = tempfile::tempdir()?;
    let mut st = state(dir.path(), 0)?;
    st.drill = Arc::new(DrillCenter::new(DrillSettings {
        // Longer than the test: only the end of it ends the pulls.
        timeout: Duration::from_secs(600),
        max_members: MAX_PULLS_AT_ONCE,
        ..st.drill.settings.clone()
    }));
    // A member that takes every connection and never answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}\n", listener.local_addr()?);
    let held = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let taker = Arc::clone(&held);
    let taking = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            taker.lock().push(sock);
        }
    });
    let drill = token(crate::auth::SCOPE_FLEET_DRILL, crate::auth::AUDIENCE_API);
    for n in 0..MAX_PULLS_AT_ONCE {
        let name = format!("edge-{n}");
        for (file, text) in [("token", &drill), ("url", &url)] {
            let path = dir.path().join(format!("{name}.{file}"));
            std::fs::write(&path, text)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        let beat = serde_json::json!({
            "schema_version": 1, "kind": "heartbeat", "stream": "s", "seq": 1,
            "sent_at": Utc::now().to_rfc3339(), "heartbeat_secs": 30, "inventory": {},
        });
        let (status, body) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member(&name))),
            format!("{beat}\n").into_bytes(),
        )
        .await?;
        assert_eq!(status, 200, "{name} heartbeats: {body}");
    }
    let path = "/v1/fleet/dialogs?call_id=a&from=2026-12-19T10:00:00Z&to=2026-12-19T11:00:00Z";
    // Until the member holds `count` connections, or 60 seconds.
    let holds = |count: usize| {
        let held = Arc::clone(&held);
        async move {
            for _ in 0..6_000 {
                if held.lock().len() >= count {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }
    };
    for round in 0..2 * MAX_DRILLS_AT_ONCE {
        let auth = bearer(&crate::auth::mint(
            key(),
            &format!("reader-{round}"),
            Utc::now().timestamp() + 3600,
            crate::auth::AUDIENCE_FLEET,
            crate::auth::SCOPE_FULL,
        ));
        let ask = call(&st, "GET", path, Some(&auth), Vec::new());
        if round < MAX_DRILLS_AT_ONCE {
            // Dropping `ask` with every pull under way is the asker hanging
            // up.
            let reached = tokio::select! {
                answered = ask => Err(answered),
                all = holds((round + 1) * MAX_PULLS_AT_ONCE) => Ok(all),
            };
            assert!(
                matches!(reached, Ok(true)),
                "round {round}: every pull reaches the member, which answers none: {reached:?}"
            );
        } else {
            let (status, body) = ask.await?;
            assert_eq!(
                status, 429,
                "round {round}: the drill-downs left behind still hold every place: {body}"
            );
        }
    }
    taking.abort();
    // Closing them ends the pulls the runtime waits for.
    let pulls = std::mem::take(&mut *held.lock()).len();
    assert_eq!(
        pulls, MAX_PULLS_IN_ALL,
        "the pulls that ran at once are the most the center runs"
    );
    Ok(())
}

/// A member's check-in waits up to a minute, so it holds none of the
/// center's places while it does: with more check-ins held than the center
/// has places, every place is free and a reader is answered.
#[tokio::test]
async fn failure_held_check_ins_take_no_place_among_the_requests() -> Result<(), TestError> {
    use crate::app::fleet_gate::MAX_IN_FLIGHT;
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    let names: Vec<String> = (0..=MAX_IN_FLIGHT).map(|n| format!("edge-{n}")).collect();
    let mut held = tokio::task::JoinSet::new();
    for name in &names {
        let st = st.clone();
        let auth = bearer(&member(name));
        held.spawn(async move {
            call(
                &st,
                "GET",
                "/v1/fleet/asks?wait=60",
                Some(&auth),
                Vec::new(),
            )
            .await
            .map(|(status, _)| status)
            .map_err(|e| e.to_string())
        });
    }
    let all_held = || {
        let now = std::time::Instant::now();
        names.iter().all(|name| st.drill.relay.checks_in(name, now))
    };
    let waited = tokio::time::timeout(Duration::from_secs(50), async {
        while !all_held() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "all {} members check in", names.len());
    assert!(
        held.try_join_next().is_none(),
        "no check-in is refused or answered while no ask waits"
    );
    assert_eq!(
        st.gate.in_flight().available_permits(),
        MAX_IN_FLIGHT,
        "every place is free while the check-ins wait"
    );
    let reader = bearer(&token(
        crate::auth::SCOPE_INVENTORY,
        crate::auth::AUDIENCE_FLEET,
    ));
    let (status, body) = call(&st, "GET", "/v1/fleet/members", Some(&reader), Vec::new()).await?;
    assert_eq!(status, 200, "a reader is answered: {body}");
    Ok(())
}

/// With `--tls-bind-token-to-cert`, a member takes and answers asks only
/// over the certificate that names it, as it reports.
#[tokio::test]
async fn failure_asks_and_answers_need_the_members_own_certificate() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let mut st = state(dir.path(), 0)?;
    st.gate = Arc::new(crate::app::fleet_gate::Gate::new(
        Arc::clone(&st.verifier),
        0,
        Some(crate::config::CertBinding::SanDns),
    ));
    let auth = bearer(&member("edge-a"));
    for (at, own) in [
        (("GET", "/v1/fleet/asks?wait=0"), 200),
        // Nobody asked it, which it is told once it is let in.
        (("POST", "/v1/fleet/answers"), 404),
    ] {
        for (dns, want) in [(Some("edge-b"), 403), (None, 403), (Some("edge-a"), own)] {
            let (status, _) = call_with_cert(&st, dns, at, &auth, b"{}".to_vec()).await?;
            assert_eq!(status, want, "{} over the certificate of {dns:?}", at.1);
        }
    }
    Ok(())
}

/// A member that no ask waits for is refused before its answer is read:
/// a body past the limit is not what the center complains about.
#[tokio::test]
async fn failure_an_answer_nobody_asked_for_is_not_read() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    let body = vec![b' '; super::MAX_INGEST_BYTES + 1];
    let auth = bearer(&member("edge-a"));
    let (status, _) = call(&st, "POST", "/v1/fleet/answers", Some(&auth), body.clone()).await?;
    assert_eq!(status, 404, "no ask waits for edge-a");
    let query = crate::app::fleet_drill::DrillQuery::new(
        Some("a"),
        None,
        Some("2026-12-19T10:00:00Z"),
        Some("2026-12-19T11:00:00Z"),
        None,
    )?;
    let now = std::time::Instant::now();
    let drill = st.drill.relay.open("reader", &query, now)?;
    st.drill.relay.ask(&drill, "edge-a", now, Utc::now())?;
    let (status, _) = call(&st, "POST", "/v1/fleet/answers", Some(&auth), body).await?;
    assert_eq!(status, 413, "an ask waits, so the body is judged");
    Ok(())
}

/// A drill-down is collected by its asker's id, and two tokens of one id
/// can differ in reach: a scoped one is not told of the members out of its
/// reach.
#[tokio::test]
async fn failure_a_scoped_reader_collects_only_its_members() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let st = state(dir.path(), 0)?;
    let query = crate::app::fleet_drill::DrillQuery::new(
        Some("a"),
        None,
        Some("2026-12-19T10:00:00Z"),
        Some("2026-12-19T11:00:00Z"),
        None,
    )?;
    let now = std::time::Instant::now();
    let drill = st.drill.relay.open("reader", &query, now)?;
    for name in ["edge-a", "west-a"] {
        st.drill.relay.ask(&drill, name, now, Utc::now())?;
    }
    let path = format!("/v1/fleet/dialogs?drill_id={drill}&wait_secs=0");
    let reader = |members: &[String]| {
        bearer(&crate::auth::mint_claims(
            key(),
            &crate::auth::MintClaims {
                id: "reader",
                iat_unix: Utc::now().timestamp(),
                exp_unix: Utc::now().timestamp() + 3600,
                audience: crate::auth::AUDIENCE_FLEET,
                scope: crate::auth::SCOPE_FULL,
                members,
            },
        ))
    };
    for (members, want) in [
        (vec![], vec!["edge-a", "west-a"]),
        (vec!["edge-*".to_string()], vec!["edge-a"]),
    ] {
        let auth = reader(&members);
        let (status, body) = call(&st, "GET", &path, Some(&auth), Vec::new()).await?;
        assert_eq!(status, 200, "reach {members:?}: {body}");
        let answer: serde_json::Value = serde_json::from_str(&body)?;
        let named: Vec<&str> = answer["members"]
            .as_array()
            .ok_or("members")?
            .iter()
            .filter_map(|m| m["member"].as_str())
            .collect();
        assert_eq!(named, want, "what a token of reach {members:?} is told");
    }
    Ok(())
}
