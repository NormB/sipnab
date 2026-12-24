// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! End-to-end REST API tests (verification plan M3 — T3.2/T3.3).
//!
//! Unlike the in-process tower tests in `src/output/api.rs`, these spawn a real
//! `sipnab --api` process and drive it over HTTP, so they exercise the full
//! bind → serve → JSON path. Every endpoint is checked for **status + schema**;
//! the dialog/stream schemas authored in T1.3 get their first *live-output*
//! validation here (their CLI surfaces don't emit these shapes).
#![cfg(feature = "api")]

#[path = "support/pcap_build.rs"]
mod pcap_build;
#[path = "support/server.rs"]
mod server;
#[path = "support/mod.rs"]
mod support;
#[path = "support/tls_pki.rs"]
mod tls_pki;

use server::{ApiServer, run_and_capture_stderr};
use support::schema::{assert_valid, load_validator};

include!("support/timeout.rs");

use server::TestError;

/// The Call-ID of the single dialog in the default `sip_call.pcap` fixture,
/// used to address per-dialog endpoints. Its host part, like the caller's
/// address below, moved to RFC 5737 documentation addresses in September 2026,
/// when the fixture was regenerated so that no committed capture carries an
/// address from a private network.
const CALL_ID: &str = "test-call-1@192.0.2.1";

/// `GET /health` returns 200 with the literal body `ok`.
#[test]
fn health_returns_ok() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/health")?;
    assert_eq!(resp.status, 200, "/health status");
    assert_eq!(resp.body.trim(), "ok");
    Ok(())
}

/// `GET /v1/capabilities` reports the shipped binary's compiled feature set and
/// the run's opt-ins, so a client can discover the surface before a refusal it
/// could have predicted (PAR3). Driven against the real binary, so the `api`
/// feature it reports is the one that actually served the request.
#[test]
fn capabilities_reports_features_and_opt_ins() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/capabilities")?;
    assert_eq!(resp.status, 200, "/v1/capabilities status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    let features = body["features"].as_array().ok_or("features array")?;
    assert!(
        features.iter().any(|f| f == "api"),
        "the api feature is on in the binary that served this route"
    );
    // A server spawned without --api-allow-relay-query reports the opt-in off,
    // which is a different fact from the feature being absent.
    assert_eq!(body["runtime"]["api_allow_relay_query"], false);
    Ok(())
}

/// `GET /v1/dialogs/{id}/correlated` answers over the shipped binary with the
/// versioned envelope, so a program can walk a call's legs (PAR3). The single
/// call in the fixture stands alone, so the leg list is empty and total_matched
/// is zero — the point is the shape and the 200, not a match.
#[test]
fn correlated_answers_with_the_versioned_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get(&format!("/v1/dialogs/{CALL_ID}/correlated"))?;
    assert_eq!(resp.status, 200, "/v1/dialogs/{{id}}/correlated status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["source_call_id"], CALL_ID);
    assert!(body["legs"].is_array(), "legs is an array");
    assert!(body["total_matched"].is_number(), "total_matched present");
    Ok(())
}

/// `GET /v1/dialogs/{id}/tree` answers over the shipped binary with the tree
/// envelope (PAR3). The single call in the fixture is its own root and only leg.
#[test]
fn tree_answers_with_the_versioned_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get(&format!("/v1/dialogs/{CALL_ID}/tree"))?;
    assert_eq!(resp.status, 200, "/v1/dialogs/{{id}}/tree status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["root_call_id"], CALL_ID);
    assert!(body["legs"].is_array(), "legs is an array");
    assert!(
        body["total_legs"].as_u64().unwrap_or(0) >= 1,
        "the root is always a leg"
    );
    Ok(())
}

/// `GET /v1/aggregate` answers over the shipped binary with the buckets
/// envelope (PAR3). The single call groups into one bucket by state.
#[test]
fn aggregate_answers_with_the_buckets_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/aggregate?by=state")?;
    assert_eq!(resp.status, 200, "/v1/aggregate status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["group_by"], "state");
    assert!(body["buckets"].is_array(), "buckets is an array");
    assert!(body["total_matched"].is_number(), "total_matched present");
    Ok(())
}

/// `GET /v1/timeline` answers over the shipped binary with the buckets envelope
/// (PAR3).
#[test]
fn timeline_answers_with_the_buckets_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/timeline")?;
    assert_eq!(resp.status, 200, "/v1/timeline status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert!(body["buckets"].is_array(), "buckets is an array");
    assert!(body["bucket_seconds"].is_number(), "bucket_seconds present");
    Ok(())
}

/// `GET /v1/dialogs/compare` answers over the shipped binary with the
/// comparison envelope (PAR3). A call compared to itself differs in nothing, so
/// `differences` is empty — the point is the shape, the 200, and that the diff
/// ran over the socket.
#[test]
fn compare_answers_over_the_socket() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get(&format!("/v1/dialogs/compare?a={CALL_ID}&b={CALL_ID}"))?;
    assert_eq!(resp.status, 200, "/v1/dialogs/compare status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["a"]["call_id"], CALL_ID);
    assert_eq!(body["b"]["call_id"], CALL_ID);
    assert!(
        body["differences"]
            .as_array()
            .ok_or("differences is an array")?
            .is_empty(),
        "a call equals itself, so nothing differs"
    );
    Ok(())
}

/// `GET /v1/dialogs/tail` answers over the shipped binary with the change-page
/// envelope (PAR3). The fixture's one dialog comes back with a cursor to resume
/// from, and that cursor carries no `+` — it rides in a URL query.
#[test]
fn tail_answers_with_the_change_page_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/dialogs/tail")?;
    assert_eq!(resp.status, 200, "/v1/dialogs/tail status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert!(body["dialogs"].is_array(), "dialogs is an array");
    assert_eq!(body["returned"], 1);
    let cursor = body["next_cursor"].as_str().ok_or("a resume cursor")?;
    assert!(
        !cursor.contains('+'),
        "the cursor rides in a URL query, where `+` decodes to a space: {cursor}"
    );
    Ok(())
}

/// `GET /v1/dialogs/rates` answers over the shipped binary with the carrier-
/// metrics envelope (PAR3): a group per dimension value, each figure's unit,
/// and the group's population beside it.
#[test]
fn rates_answer_with_the_metrics_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/dialogs/rates?by=method")?;
    assert_eq!(resp.status, 200, "/v1/dialogs/rates status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["group_by"], "method");
    assert!(body["groups"].is_array(), "groups is an array");
    assert!(
        body["units"]["asr"].is_string(),
        "each metric names its unit"
    );
    assert!(
        body["groups"][0]["population"]["dialogs"].is_number(),
        "each group publishes the population its figures were computed over"
    );
    Ok(())
}

/// `GET /v1/talkers` answers over the shipped binary with the ranking envelope
/// (PAR3): a row per participant with dialog and message counts, and
/// `distinct_talkers` counting every one.
#[test]
fn talkers_answer_with_the_ranking_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/talkers?by=ip")?;
    assert_eq!(resp.status, 200, "/v1/talkers status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["by"], "ip");
    assert!(body["talkers"].is_array(), "talkers is an array");
    assert!(
        body["distinct_talkers"].is_number(),
        "distinct_talkers present"
    );
    assert!(body["total_matched"].is_number(), "total_matched present");
    assert!(
        body["talkers"][0]["dialogs"].is_number(),
        "each talker carries its dialog count"
    );
    Ok(())
}

/// `GET /v1/endpoints` answers over the shipped binary with the describe
/// envelope (PAR3): the selector echoed, dialog and message counts, the banner
/// rows, the call and registration facets, and a page of recent dialogs. The
/// fixture's caller `192.0.2.1` sent the one dialog, so it is a real endpoint.
#[test]
fn endpoints_answer_with_the_describe_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/endpoints?ip=192.0.2.1")?;
    assert_eq!(resp.status, 200, "/v1/endpoints status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["endpoint_kind"], "ip");
    assert_eq!(body["endpoint"], "192.0.2.1");
    assert!(body["dialogs"].is_number(), "dialog count present");
    assert!(
        body["messages_sent"].as_u64().ok_or("messages_sent")? >= 1,
        "the caller sent at least the INVITE"
    );
    assert!(body["user_agents"].is_array(), "banner rows is an array");
    assert!(body["calls"]["invites"].is_number(), "call facet present");
    assert!(
        body["registration"]["applicable"].is_boolean(),
        "registration facet present"
    );
    assert!(
        body["recent_dialogs"].is_array(),
        "recent dialogs is an array"
    );
    Ok(())
}

/// `GET /v1/security/findings` answers over the shipped binary with the
/// findings envelope (PAR3). With no detector armed, the shipping binary reports
/// `detection_armed: false` and a note — the distinction a SOC dashboard needs,
/// which a bare empty array cannot draw.
#[test]
fn security_findings_answer_with_the_armed_state_distinction() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/security/findings")?;
    assert_eq!(resp.status, 200, "/v1/security/findings status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert!(body["findings"].is_array(), "findings is an array");
    assert!(body["total_matched"].is_number(), "total_matched present");
    assert_eq!(
        body["detection_armed"], false,
        "no detector was armed on this run"
    );
    assert!(
        body["note"]
            .as_str()
            .is_some_and(|n| n.contains("nothing was watching")),
        "an unarmed server explains its empty list"
    );
    Ok(())
}

/// With `--kill-scanner`, the shipping binary arms the scanner detector, and the
/// REST route reflects that end-to-end: `detection_armed` is true and
/// `armed_kinds` names the scanner. Proves the CLI flag reaches the API state.
#[test]
fn security_findings_reflects_an_armed_detector() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&["--kill-scanner"])?;
    let resp = srv.get("/v1/security/findings")?;
    assert_eq!(resp.status, 200, "/v1/security/findings status");
    let body = resp.json()?;
    assert_eq!(
        body["detection_armed"], true,
        "--kill-scanner arms the scanner detector"
    );
    let armed: Vec<&str> = body["armed_kinds"]
        .as_array()
        .ok_or("armed_kinds array")?
        .iter()
        .filter_map(|k| k.as_str())
        .collect();
    assert!(
        armed.contains(&"scanner"),
        "the armed scanner detector is named: {armed:?}"
    );
    assert!(body["note"].is_null(), "an armed server attaches no note");
    Ok(())
}

/// A `--reg-flood` run over a capture that holds REGISTERs and no answer to
/// any of them files an observation gap the REST findings page carries, over
/// the shipped binary: the route a SOC dashboard polls says the detector could
/// not see, instead of an empty list that reads as a quiet registrar.
#[test]
fn security_findings_reports_what_reg_flood_could_not_establish() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("oneway.pcap");
    let frames: Vec<(Vec<u8>, u64)> = (0..3)
        .map(|i| {
            let msg = format!(
                "REGISTER sip:10.2.0.1 SIP/2.0\r\n\
                 Via: SIP/2.0/UDP 10.1.0.1:5060;branch=z9hG4bKoneway{i}\r\n\
                 Max-Forwards: 70\r\n\
                 From: <sip:alice@10.1.0.1>;tag=t{i}\r\n\
                 To: <sip:alice@10.2.0.1>\r\n\
                 Call-ID: oneway-{i}@10.1.0.1\r\n\
                 CSeq: 1 REGISTER\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            let frame =
                pcap_build::udp_frame([10, 1, 0, 1], [10, 2, 0, 1], 5060, 5060, msg.as_bytes());
            (frame, i as u64 * 10_000)
        })
        .collect();
    pcap_build::write_pcap_at(&path, &frames, 1)?;
    let srv = ApiServer::spawn_with_pcap(path.to_str().ok_or("utf-8")?, &["--reg-flood"])?;

    // The gap is filed when the input ends, which races the first request, so
    // poll for it inside a bounded wait. The periodic refresh a LIVE capture
    // gets every five seconds is not reachable from a file whose end files the
    // final word anyway; `outcome_gap(false)` is unit-tested in reg_flood.rs.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let body = loop {
        let resp = srv.get("/v1/security/findings?kinds=reg_flood")?;
        assert_eq!(resp.status, 200, "/v1/security/findings status");
        let body = resp.json()?;
        if body["observation_gaps"]
            .as_array()
            .is_some_and(|g| !g.is_empty())
        {
            break body;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no observation gap was filed for a capture with no REGISTER answers: {body}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let gap = &body["observation_gaps"][0];
    assert_eq!(gap["rule_name"], "reg_flood");
    assert_eq!(gap["reason"], "no_answers");
    assert_eq!(gap["seen"], 3);
    assert_eq!(gap["unestablished"], 3);
    assert!(
        body["findings"].as_array().is_some_and(Vec::is_empty),
        "the gap is advisory and files no finding: {body}"
    );
    Ok(())
}

/// `GET /v1/dialogs/{call_id}/audio` answers over the shipped binary with a WAV/// `GET /v1/dialogs/{call_id}/audio` answers over the shipped binary with a WAV
/// (PAR3). With `--retain-audio` and a G.711 fixture, the route returns
/// `audio/wav` bytes that begin with the RIFF/WAVE magic and carry the embedded
/// provenance note — the same bytes the file export and the vCon inliner make.
#[test]
fn audio_answers_with_a_wav_over_the_shipping_binary() -> Result<(), TestError> {
    let srv =
        ApiServer::spawn_with_pcap("tests/pcap-samples/sip-rtp-g711.pcap", &["--retain-audio"])?;
    let dialogs = srv.get("/v1/dialogs")?.json()?;
    let call_id = dialogs["dialogs"][0]["call_id"]
        .as_str()
        .ok_or("the fixture must produce a dialog, or this test proves nothing")?;
    let resp = srv.get(&format!("/v1/dialogs/{call_id}/audio"))?;
    assert_eq!(resp.status, 200, "/v1/dialogs/{{id}}/audio status");
    assert_eq!(
        resp.content_type.as_deref(),
        Some("audio/wav"),
        "the route declares the audio it returns"
    );
    assert!(
        resp.body.starts_with("RIFF") && resp.body.contains("WAVE"),
        "the body is a RIFF/WAVE file"
    );
    assert!(
        resp.body.contains("sipnab-capture"),
        "the provenance note is embedded in the file, not only in a header"
    );
    Ok(())
}

/// `GET /v1/captures/compare` answers over the shipped binary with the diff
/// envelope (PAR3): with `--api-file-root` set, two real fixtures diff by state,
/// each side naming its own file and each bucket carrying a signed delta.
#[test]
fn captures_compare_diffs_two_files_over_the_shipping_binary() -> Result<(), TestError> {
    let root = format!("{}/tests/pcap-samples", env!("CARGO_MANIFEST_DIR"));
    let srv = ApiServer::spawn(&["--api-file-root", &root])?;
    let resp = srv
        .get("/v1/captures/compare?a=b2bua-asterisk.pcapng&b=sip-rtp-g711.pcap&dimensions=state")?;
    assert_eq!(resp.status, 200, "/v1/captures/compare status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["a"]["filename"], "b2bua-asterisk.pcapng");
    assert_eq!(body["b"]["filename"], "sip-rtp-g711.pcap");
    assert_eq!(body["dimensions"][0]["dimension"], "state");
    assert!(
        body["dimensions"][0]["buckets"].is_array(),
        "each dimension carries its ranked buckets"
    );
    Ok(())
}

/// Without `--api-file-root`, the shipping binary answers 503 — capture
/// comparison is a file-reading capability that is off by default.
#[test]
fn captures_compare_without_a_file_root_is_503() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/captures/compare?a=a.pcap&b=b.pcap")?;
    assert_eq!(
        resp.status, 503,
        "the capability is off until --api-file-root is set"
    );
    Ok(())
}

/// `GET /v1/relay/holdings` answers over the shipping binary (ST5, query_relay):
/// with no relay configured it classifies `not_configured` at HTTP 200, proving
/// the route is served and gated like the other relay routes rather than
/// transmitting.
#[test]
fn relay_holdings_answers_over_the_shipping_binary() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let list = srv.get("/v1/relay/holdings")?;
    assert_eq!(list.status, 200, "/v1/relay/holdings status");
    let list_body = list.json()?;
    assert_eq!(
        list_body["outcome"], "not_configured",
        "no relay was configured, so the route classifies rather than transmits"
    );
    assert_eq!(list_body["responsibility"], "invocation");

    let per_call = srv.get("/v1/relay/holdings/abc123@203.0.113.9")?;
    assert_eq!(per_call.status, 200, "/v1/relay/holdings/{{id}} status");
    assert_eq!(per_call.json()?["outcome"], "not_configured");
    Ok(())
}

/// `GET /v1/dialogs/{id}/lint` answers over the shipped binary with the findings
/// envelope (PAR3).
#[test]
fn lint_answers_with_the_findings_envelope() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get(&format!("/v1/dialogs/{CALL_ID}/lint"))?;
    assert_eq!(resp.status, 200, "/v1/dialogs/{{id}}/lint status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["call_id"], CALL_ID);
    assert!(body["findings"].is_array(), "findings is an array");
    assert!(body["finding_count"].is_number(), "finding_count present");
    Ok(())
}

/// `POST /v1/vcon/validate` answers over the shipped binary with the verdict
/// envelope (PAR3). An empty object is not a valid vCon.
///
/// Gated like `vcon_route_is_served_by_the_shipping_binary` below: the route is
/// `#[cfg(feature = "vcon")]`, so a build without the feature answers 404 and
/// this test would fail in the no-vcon feature combos CI runs.
#[cfg(feature = "vcon")]
#[test]
fn vcon_validate_answers_over_the_socket() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.post_json("/v1/vcon/validate", "{}")?;
    assert_eq!(resp.status, 200, "/v1/vcon/validate status");
    let body = resp.json()?;
    // 3: the report judges a container by the version it names, and carries
    // `syntax`, `draft` and `notes`.
    assert_eq!(body["schema_version"], 3);
    assert_eq!(body["verdict"], "invalid");
    assert!(body["errors"].is_array(), "errors is an array");
    Ok(())
}

/// `POST /v1/vcon/analyze` answers over the shipped binary: a container
/// handed over inline comes back analyzed, apart from the capture the server
/// holds, with the dialog it stores and the finding that says where it came
/// from. Gated like the validate route above, for the same reason.
#[cfg(feature = "vcon")]
#[test]
fn vcon_analyze_answers_over_the_socket() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let invite = "INVITE sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\n\
                  From: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>\r\n\
                  Call-ID: socket-vcon\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
    let container = serde_json::json!({
        "vcon": "0.4.0",
        "uuid": "01928e10-193e-8231-b9a2-279e0d16bc46",
        "created_at": "2026-10-09T12:00:00Z",
        "parties": [{"name": "observer"}],
        "attachments": [{"purpose": "sip-invite", "start": "2026-10-09T12:00:00Z",
                         "party": 0, "dialog": 0, "mediatype": "message/sip",
                         "encoding": "none", "body": invite}]
    });
    let resp = srv.post_json("/v1/vcon/analyze", &container.to_string())?;
    assert_eq!(resp.status, 200, "/v1/vcon/analyze status");
    let body = resp.json()?;
    assert_eq!(body["verdict"], "analyzed", "{body}");
    assert_eq!(body["dialogs"][0]["call_id"], "socket-vcon", "{body}");
    assert_eq!(body["analysis"]["findings"][0]["kind"], "rebuilt_from_vcon");
    // The server's own capture is untouched: the container's dialog is not
    // among the dialogs it serves.
    let listed = srv.get("/v1/dialogs")?.json()?;
    assert!(
        !listed.to_string().contains("socket-vcon"),
        "an inline container reached the server's store: {listed}"
    );
    Ok(())
}

/// `GET /v1/vcon/spool` answers over the shipped binary from the directory
/// `--export-vcon-dir` names, and moves nothing in it.
///
/// Gated like `vcon_validate_answers_over_the_socket`: the route exists only
/// where the `vcon` feature does.
#[cfg(feature = "vcon")]
#[test]
fn vcon_spool_answers_over_the_socket() -> Result<(), TestError> {
    let spool = tempfile::tempdir()?;
    std::fs::write(spool.path().join("waiting.vcon.json"), "{}")?;
    std::fs::create_dir_all(spool.path().join("failed"))?;
    std::fs::write(spool.path().join("failed/refused.vcon.json"), "{}")?;
    let dir = spool.path().to_str().ok_or("utf-8 spool path")?;
    let srv = ApiServer::spawn(&[
        "--export-vcon-when",
        "response_code >= 700",
        "--export-vcon-dir",
        dir,
    ])?;
    let resp = srv.get("/v1/vcon/spool")?;
    assert_eq!(resp.status, 200, "/v1/vcon/spool status: {}", resp.body);
    let body = resp.json()?;
    assert_eq!(body["pending"], 1, "{body}");
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(
        body["failures"][0]["record_problem"],
        "refused.vcon.json.error.json is missing beside the container",
        "{body}"
    );
    assert!(
        spool.path().join("waiting.vcon.json").exists(),
        "the route must not move the pending container"
    );
    Ok(())
}

/// The server accepts `--api-max-conn` (the in-flight-request cap) and still
/// serves — keeps the flag under test coverage.
#[test]
fn api_max_conn_flag_accepted_and_serves() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&["--api-max-conn", "8"])?;
    let resp = srv.get("/health")?;
    assert_eq!(
        resp.status, 200,
        "server started with --api-max-conn should serve /health"
    );
    assert_eq!(resp.body.trim(), "ok");
    Ok(())
}

/// `GET /v1/dialogs` returns the versioned list wrapper (schema_version/total/
/// offset/limit) and each summary validates against `dialog.schema.json`.
#[test]
fn list_dialogs_wrapper_and_summaries_validate() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/dialogs")?;
    assert_eq!(resp.status, 200, "/v1/dialogs status");
    let body = resp.json()?;

    // List wrapper shape.
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["total"], 1);
    assert!(body.get("offset").is_some() && body.get("limit").is_some());

    // Each dialog summary validates against the T1.3 dialog schema.
    let dialog_schema = load_validator("dialog.schema.json")?;
    let dialogs = body["dialogs"].as_array().ok_or("dialogs array")?;
    assert_eq!(dialogs.len(), 1, "fixture has one dialog");
    for (i, d) in dialogs.iter().enumerate() {
        assert_valid(&dialog_schema, d, &format!("dialog summary {i}"));
    }
    Ok(())
}

/// Both `GET /v1/dialogs/{id}` and `/v1/dialogs/{id}/report` return 200 and
/// validate against `call_report.schema.json`.
#[test]
fn get_dialog_and_report_validate_call_report_schema() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let cr = load_validator("call_report.schema.json")?;

    for path in [
        format!("/v1/dialogs/{CALL_ID}"),
        format!("/v1/dialogs/{CALL_ID}/report"),
    ] {
        let resp = srv.get(&path)?;
        assert_eq!(resp.status, 200, "{path} status");
        assert_valid(&cr, &resp.json()?, &path);
    }
    Ok(())
}

/// Requesting a Call-ID that is not in the store returns 404.
#[test]
fn unknown_dialog_returns_404() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/dialogs/does-not-exist@nowhere")?;
    assert_eq!(resp.status, 404, "unknown dialog must 404");
    Ok(())
}

/// A recorded call's SIPREC metadata reaches the REST surface.
///
/// Not a second projection: `GET /v1/dialogs/{id}` serves `dialog_to_json`, so
/// this asserts that the one definition really does feed every surface rather
/// than each having grown its own copy of the dialog shape. If REST ever stops
/// carrying a field the CLI JSON has, it is because someone forked that
/// projection, and this is the test that says so.
#[test]
fn a_recorded_dialog_carries_its_siprec_metadata_over_http() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/siprec-opensips-invite.pcap", &[])?;
    let resp = srv.get("/v1/dialogs/4f1c0a2e-siprec@172.28.0.31")?;
    assert_eq!(resp.status, 200, "body: {}", resp.body);
    let v: serde_json::Value = serde_json::from_str(&resp.body)?;
    let sr = &v["siprec"];
    assert_eq!(sr["session_id"], "4f1c0a2e", "body: {}", resp.body);
    assert_eq!(sr["mode"], "complete");
    assert_eq!(
        sr["streams"][0]["participant_id"], "9b2d1f00",
        "stream ownership must survive the HTTP projection: {sr}"
    );
    Ok(())
}

/// The per-dialog report carries the recording metadata too.
///
/// `/report` is a second projection of the same dialog, and an operator
/// escalating a call reaches for the report rather than the raw object. A
/// field that reached one and not the other would be found by whoever needed
/// it least.
#[test]
fn the_dialog_report_endpoint_carries_siprec() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/siprec-opensips-invite.pcap", &[])?;
    let resp = srv.get("/v1/dialogs/4f1c0a2e-siprec@172.28.0.31/report")?;
    assert_eq!(resp.status, 200, "body: {}", resp.body);
    assert!(
        resp.body.contains("4f1c0a2e"),
        "the report must name the recording session: {}",
        resp.body
    );
    Ok(())
}

/// The recorded dialog is listed like any other over HTTP.
///
/// The same claim the MCP surface makes, asserted here because the listing is
/// a different code path: SIPREC is a property of a call, not a separate kind
/// of object, and an operator filtering the list must not have to know that a
/// recorded call needs asking for differently.
#[test]
fn a_recorded_dialog_is_listed_like_any_other_over_http() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/siprec-opensips-invite.pcap", &[])?;
    let resp = srv.get("/v1/dialogs")?;
    assert_eq!(resp.status, 200, "body: {}", resp.body);
    assert!(
        resp.body.contains("4f1c0a2e-siprec@172.28.0.31"),
        "the recording dialog must appear in the ordinary listing: {}",
        resp.body
    );
    Ok(())
}

/// A call with no SIPREC omits the key over HTTP too.
#[test]
fn an_ordinary_dialog_omits_siprec_over_http() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get(&format!("/v1/dialogs/{CALL_ID}"))?;
    assert_eq!(resp.status, 200, "body: {}", resp.body);
    let v: serde_json::Value = serde_json::from_str(&resp.body)?;
    assert!(
        v.get("siprec").is_none(),
        "an unrecorded call must omit the key, not send null: {}",
        resp.body
    );
    Ok(())
}

/// `GET /v1/dialogs/{call_id}/vcon` is served by the binary that ships, and an
/// unknown Call-ID is a 404 there too.
///
/// Driven through `ApiServer::spawn` rather than the in-process router, for
/// the reason `/v1/report` is: a handler can be correct, and tested, and still
/// not be wired into the shipping binary. That is a live risk here in a way it
/// is not elsewhere, because both the route registration and the handler sit
/// behind `#[cfg(feature = "vcon")]` — a build that silently lost the feature
/// would keep every in-process test compiling and stop answering.
///
/// The caveat assertions are the point of the route rather than decoration.
/// A sipnab vCon is an OBSERVER's record: it carries signaling only, nothing
/// in it is signed, and a capture that lost messages to compaction or a port
/// gate has to say so. A container that reached a consumer without that text
/// would read as a recording of the call.
#[cfg(feature = "vcon")]
#[test]
fn vcon_route_is_served_by_the_shipping_binary() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;

    let resp = srv.get(&format!("/v1/dialogs/{CALL_ID}/vcon"))?;
    assert_eq!(resp.status, 200, "/v1/dialogs/{CALL_ID}/vcon status");
    let body = resp.json()?;
    assert!(
        body.is_object(),
        "the container must arrive as an object, not a stringified blob: {body}"
    );
    assert_eq!(
        body["vcon"], "0.5.0",
        "the syntax version a consumer keys its parser on: {body}"
    );
    assert_eq!(
        body["dialog"][0]["sip_call_id"], CALL_ID,
        "the container must name the Call-ID it was built from: {body}"
    );

    // Section 2.3.2 of draft-ietf-vcon-vcon-core-04 makes an `encoding: "json"`
    // body the JSON value itself, so the report is read as the object.
    let analysis_body = &body["analysis"][0]["body"];
    if !analysis_body.is_object() {
        return Err(format!("an analysis body must be the object itself: {body}").into());
    }
    let note = analysis_body["capture_completeness"]["note"]
        .as_str()
        .ok_or_else(|| format!("no completeness note: {body}"))?;
    // NOT "SIGNALING ONLY". This door attempts media like the CLI and MCP
    // doors since 0.5.125, so the caveat reports what this run MEASURED about
    // media instead of a fixed claim that the container carries none. The two
    // clauses below are the ones that must never soften: they are what stops a
    // reader taking an observation for a recording of the call.
    for clause in ["OBSERVED", "not identities anyone established"] {
        assert!(
            note.contains(clause),
            "the caveat must say `{clause}` — without it the container reads \
             as a recording of the call: {note}"
        );
    }
    assert!(
        note.contains("not a finding that the call was silent"),
        "an absence of media must read as a fact about this RUN, never about \
         the conversation: {note}"
    );

    let unknown = srv.get("/v1/dialogs/does-not-exist@nowhere/vcon")?;
    assert_eq!(
        unknown.status, 404,
        "an unknown Call-ID must 404 here as it does on every other per-call \
         route, rather than return an empty container"
    );
    Ok(())
}

/// The persistence gate is reachable on the shipping binary, and a run with no
/// persistence flags reports no authority.
///
/// The unit tests build a router in-process. This drives the real binary,
/// because a handler can be correct and still not be wired into what ships --
/// and this route is the one an operator reaches for when they want recording
/// to stop, so "the route exists" is part of the promise.
#[test]
fn the_persistence_gate_answers_on_the_shipping_binary() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;

    let resp = srv.get("/v1/persistence")?;
    assert_eq!(resp.status, 200, "/v1/persistence status");
    let body = resp.json()?;
    assert_eq!(
        body["authorized"], false,
        "this run carries no persistence flags: {body}"
    );
    assert_eq!(
        body["enabled"], false,
        "so nothing is being written: {body}"
    );
    Ok(())
}

/// Enabling persistence over REST on a run the command line never authorized
/// changes nothing, through the real binary.
///
/// The narrow-only property is the one an operator has to be able to trust
/// without reading the source: starting sipnab without a persistence flag
/// means no API key can turn recording on. Proved end to end rather than
/// against an in-process gate, because the ceiling is computed in one place
/// during startup and this is the only test that runs that code.
#[test]
fn rest_cannot_enable_persistence_the_command_line_never_authorized() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;

    let resp = srv.post_json("/v1/persistence", r#"{"enabled":true}"#)?;
    assert_eq!(resp.status, 200, "/v1/persistence POST status");
    let body = resp.json()?;
    assert_eq!(
        body["enabled"], false,
        "a REST caller enabled content on a run started without the flags: {body}"
    );
    assert_eq!(
        body["authorized"], false,
        "and the reason is visible: {body}"
    );

    assert_eq!(
        srv.get("/v1/persistence")?.json()?,
        body,
        "the next read must agree with what the POST reported"
    );
    Ok(())
}

/// A run started WITH a persistence flag reports authority, and can be closed.
///
/// The mirror of the test above, and the one that proves the ceiling is read
/// from the flags rather than hardcoded: a `persists_content` that always
/// answered `false` would pass every other test in this file.
// Only --export-vcon and --export-vcon-when grant content authority
// (Cli::persists_content), and a build without `vcon` refuses both at
// startup (VCON-NOFEAT-1), so this run exists only where they do.
#[cfg(feature = "vcon")]
#[test]
fn a_run_started_with_export_flags_reports_authority_and_can_be_closed() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let srv = ApiServer::spawn(&[
        "--export-vcon-when",
        "response_code >= 200",
        "--export-vcon-dir",
        dir.path().to_str().ok_or("utf-8 temp path")?,
    ])?;

    let body = srv.get("/v1/persistence")?.json()?;
    assert_eq!(
        body["authorized"], true,
        "--export-vcon-when authorizes content: {body}"
    );
    assert_eq!(body["enabled"], true, "and it starts open: {body}");

    let closed = srv
        .post_json("/v1/persistence", r#"{"enabled":false}"#)?
        .json()?;
    assert_eq!(closed["enabled"], false, "the close landed: {closed}");
    assert_eq!(
        closed["authorized"], true,
        "closing does not erase the authority it was closed against: {closed}"
    );
    Ok(())
}

/// A body the server cannot read is refused, and moves nothing.
///
/// Driven over a real socket so the refusal is the SERVER's and not axum's
/// extractor answering before the route was reached. `[true]` is the shape
/// that got through in development: a derived `Deserialize` reads a struct
/// from a sequence as happily as from a map.
// Only --export-vcon and --export-vcon-when grant content authority
// (Cli::persists_content), and a build without `vcon` refuses both at
// startup (VCON-NOFEAT-1), so this run exists only where they do.
#[cfg(feature = "vcon")]
#[test]
fn a_malformed_persistence_body_is_refused_by_the_shipping_binary() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let srv = ApiServer::spawn(&[
        "--export-vcon-when",
        "response_code >= 200",
        "--export-vcon-dir",
        dir.path().to_str().ok_or("utf-8 temp path")?,
    ])?;

    assert_eq!(
        srv.post_json("/v1/persistence", r#"{"enabled":false}"#)?
            .json()?["enabled"],
        false,
        "the fixture starts from a closed gate"
    );

    for body in ["[true]", "{}", "not json", r#"{"enabled":"true"}"#] {
        let resp = srv.post_json("/v1/persistence", body)?;
        assert_eq!(
            resp.status, 400,
            "body {body:?} was accepted: {}",
            resp.body
        );
        assert_eq!(
            srv.get("/v1/persistence")?.json()?["enabled"],
            false,
            "body {body:?} reopened a closed gate"
        );
    }
    Ok(())
}

/// `GET /v1/stats` returns 200 with schema_version 2, correct dialog counts
/// for the fixture, and a `timing` object.
///
/// The fixture's one dialog is completed, so `dialogs.active` and
/// `dialogs.in_call` are both 0 here and this asserts the KEY exists rather
/// than a value. The two are proved to be different computations in
/// `sip::dialog_store::tests::active_call_count_excludes_setup_and_subscriptions`.
#[test]
fn stats_returns_structured_json() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/stats")?;
    assert_eq!(resp.status, 200, "/v1/stats status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 2);
    assert_eq!(body["dialogs"]["total"], 1);
    assert_eq!(body["dialogs"]["completed"], 1);
    assert!(
        body["dialogs"]["in_call"].is_number(),
        "the concurrent-call figure must be its own key: {body}"
    );
    assert!(body["timing"].is_object(), "stats has a timing block");
    Ok(())
}

/// `/v1/report` answers for the whole capture, through a real server.
///
/// The per-call route answers for one Call-ID. This is the only REST route that
/// can speak for the capture: orphaned media, STUN and ICMP evidence, and what
/// the retention caps shed belong to no single dialog, so every other route is
/// blind to them. MCP has answered this as `get_capture_report` and the CLI as
/// `--report`; a REST client had to reimplement the analysis it came here for.
///
/// Driven through `ApiServer::spawn` rather than an in-process router, like
/// every other route in this file — a handler can be correct and still not be
/// wired into the binary that ships.
#[test]
fn capture_report_answers_for_the_whole_capture() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/report")?;
    assert_eq!(resp.status, 200, "/v1/report status");

    let body = resp.json()?;
    assert!(
        body.is_object(),
        "the report must be an object a client reads fields out of, not a \
         stringified blob it parses a second time: {body}"
    );
    // What it looked at, and whether it saw all of it. `complete` is the
    // honesty flag: a findings list from a capture that lost packets is a
    // FLOOR, and a reader who does not know that reads it as a total.
    for key in ["dialogs_examined", "streams_examined", "complete"] {
        assert!(
            body.get(key).is_some(),
            "`{key}` missing — the report must say what it examined and whether \
             it saw all of it: {body}"
        );
    }
    assert_eq!(
        body["dialogs_examined"], 1,
        "the report must describe the capture it was built from: {body}"
    );
    Ok(())
}

/// `/v1/stats` carries the capture-quality block on every response, with the
/// three losses under three names and one flag rolling them up.
///
/// The counters behind these fields have existed for a while and reached only
/// a `warn` line on stderr. A client polling `/v1/stats` — which is what the
/// support recipes in `docs/rest-api.md` tell an operator to do — could read
/// dialog and stream totals off a run that had dropped part of the wire with
/// nothing in the payload to say so.
#[test]
fn stats_reports_capture_quality() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let body = srv.get("/v1/stats")?.json()?;

    let q = &body["capture_quality"];
    assert!(
        q.is_object(),
        "capture_quality must be present on every /v1/stats response: {body}"
    );
    // A file replay has no capture ring and no NIC in the path, so all three
    // are legitimately zero — and must be present AT zero, because a key that
    // shows up only on a bad run is a key no client learns exists.
    for field in [
        "kernel_dropped_packets",
        "interface_dropped_packets",
        "invalid_timestamps",
    ] {
        assert_eq!(
            q[field], 0,
            "capture_quality.{field} must be present and zero for a file \
             replay: {q}"
        );
    }
    assert_eq!(
        q["degraded"], false,
        "nothing was observed wrong on a file replay, so degraded must be \
         false rather than absent: {q}"
    );
    Ok(())
}

/// With an RTP fixture loaded, `/v1/streams` summaries carry all expected keys
/// and the `/v1/streams/{ssrc}` detail validates against `stream.schema.json`.
#[test]
fn streams_endpoints_validate_against_stream_schema() -> Result<(), TestError> {
    // sip_call.pcap has no RTP; use an RTP fixture so streams are non-empty.
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/sip-rtp-g711.pcap", &[])?;

    // List: wrapper + non-empty summary items (summary shape carries `mos`).
    let resp = srv.get("/v1/streams")?;
    assert_eq!(resp.status, 200, "/v1/streams status");
    let body = resp.json()?;
    assert_eq!(body["schema_version"], 2);
    // Present at zero on every response, not only on the ones that held
    // something back: a key that shows up only when a filter bites is a key no
    // client learns exists.
    assert_eq!(
        body["ungrounded_excluded"], 0,
        "an unfiltered list bounded nothing, so it held nothing back: {body}"
    );
    let streams = body["streams"].as_array().ok_or("streams array")?;
    assert!(!streams.is_empty(), "RTP fixture must yield streams");
    let ssrc = streams[0]["ssrc"]
        .as_str()
        .ok_or("ssrc string")?
        .to_string();
    for s in streams {
        for k in [
            "ssrc",
            "src",
            "dst",
            "packets",
            "jitter_ms",
            "loss_pct",
            "mos",
            // What that `mos` is worth, on the same row and never optional.
            // A summary carrying the number without its grounding is the
            // shape that let a placeholder pass for a measurement.
            "mos_grounded",
            "mos_grounding",
        ] {
            assert!(s.get(k).is_some(), "stream summary missing `{k}`");
        }
    }

    // The fixture is G.711, which G.113 publishes an impairment value for, so
    // this is the grounded arm end to end -- through a real server, a real
    // pcap and a real HTTP response rather than a hand-built struct.
    assert_eq!(
        streams[0]["mos_grounding"], "published",
        "sip-rtp-g711.pcap is PCMU: {}",
        streams[0]
    );
    assert!(
        streams[0]["mos_note"].is_null(),
        "a published score has no caveat to disclose: {}",
        streams[0]
    );

    // Detail: the full StreamJson validates against the T1.3 stream schema.
    let stream_schema = load_validator("stream.schema.json")?;
    let resp = srv.get(&format!("/v1/streams/{ssrc}"))?;
    assert_eq!(resp.status, 200, "/v1/streams/{{ssrc}} status");
    assert_valid(&stream_schema, &resp.json()?, "stream detail");
    Ok(())
}

// ── auth (T3.3) ──────────────────────────────────────────────────────────

/// With `--api-key` set, the correct Bearer token gets 200 while a missing
/// token, wrong token, Basic scheme, and prefix-less raw key each get 401.
#[test]
fn auth_accepts_correct_bearer_and_rejects_everything_else() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&["--api-key", "s3cret-key"])?;

    // Correct token → 200.
    assert_eq!(
        srv.get_bearer("/v1/dialogs", "s3cret-key")?.status,
        200,
        "correct bearer must be accepted"
    );

    // Negative cases (auth bypass = critical): each must be 401.
    assert_eq!(srv.get("/v1/dialogs")?.status, 401, "missing token");
    assert_eq!(
        srv.get_bearer("/v1/dialogs", "wrong-key")?.status,
        401,
        "wrong token"
    );
    assert_eq!(
        srv.get_with_auth("/v1/dialogs", "Basic czNjcmV0")?.status,
        401,
        "non-Bearer scheme"
    );
    assert_eq!(
        srv.get_with_auth("/v1/dialogs", "s3cret-key")?.status,
        401,
        "raw key without Bearer prefix"
    );
    Ok(())
}

/// The per-IP rate limiter of the real binary, on the real clock, rejects a
/// source IP over its budget with 503 (not 429), on a route its guard runs
/// for even without auth.
///
/// `--api-rate-limit-per-peer 1` and three requests, timed from before the
/// first to after the last. The limiter's windows are fixed and one second
/// long (`sipnab::rate_limit::WINDOW`), so a span shorter than a window
/// touches at most two windows, and three requests in two windows put two in
/// one: one of them must be refused. The premise is measured, and a host that
/// took a whole window for three local requests fails with the time it took.
///
/// This replaced a burst of up to 250 requests at the shipped cap of 100,
/// which needed 101 of them inside one second. On a loaded runner a request
/// took longer than 10 ms, the window ended mid-burst, the budget came back,
/// and no request was refused. The shipped cap itself is checked with the
/// limiter's clock held still, in `output::api`'s unit tests
/// (`the_default_cap_refuses_the_request_after_it`).
#[test]
fn rate_limiter_rejects_when_per_ip_budget_exhausted() -> Result<(), TestError> {
    // Unsettled: the readiness poll is itself charged against the cap of 1.
    let srv = ApiServer::spawn_unsettled(&["--api-rate-limit-per-peer", "1"])?;
    let started = std::time::Instant::now();
    let mut statuses = Vec::new();
    for _ in 0..3 {
        statuses.push(srv.get("/v1/dialogs")?.status);
    }
    let span = started.elapsed();
    assert!(
        span < sipnab::rate_limit::WINDOW,
        "three requests took {span:?}, a whole window: the premise does not hold ({statuses:?})"
    );
    assert!(
        statuses.iter().all(|s| *s == 200 || *s == 503),
        "only 200 and 503 come from the guard: {statuses:?}"
    );
    assert!(
        statuses.contains(&503),
        "three requests within {span:?} at a cap of 1 must include a 503: {statuses:?}"
    );
    Ok(())
}

/// The same server serves an address under its cap: the first request a
/// fresh limiter sees with `--api-rate-limit-per-peer 1` is answered 200.
#[test]
fn rate_limiter_serves_the_first_request_under_the_cap() -> Result<(), TestError> {
    let srv = ApiServer::spawn_unsettled(&["--api-rate-limit-per-peer", "1"])?;
    assert_eq!(
        srv.get("/v1/dialogs")?.status,
        200,
        "the first request a fresh limiter sees is under the cap"
    );
    Ok(())
}

/// A CA and a server certificate it issued, from the helper every listener's
/// TLS tests share (`support/tls_pki.rs`).
fn test_pki() -> Result<tls_pki::TestPki, TestError> {
    tls_pki::test_pki("api")
}

/// The CLI arguments that turn on the API's HTTPS with `pki`'s files.
fn api_args(pki: &tls_pki::TestPki) -> [&str; 4] {
    pki.args("--api-tls-cert", "--api-tls-key")
}

/// `GET path` over HTTPS, trusting only `ca`: `(status, body)`, or the error
/// text when the handshake or the exchange failed.
fn https_get(
    addr: &str,
    path: &str,
    ca: &rustls::pki_types::CertificateDer<'static>,
) -> Result<(u16, String), String> {
    tls_pki::https_get(addr, path, ca, test_timeout(10))
}

/// With `--api-tls-cert` and `--api-tls-key` the REST API serves HTTPS: a
/// client trusting the issuing CA gets `/health` with a 200 and its body.
#[test]
fn tls_flags_serve_https() -> Result<(), TestError> {
    let pki = test_pki()?;
    let srv = ApiServer::spawn_unsettled(&api_args(&pki))?;
    let (status, body) = https_get(&srv.addr, "/health", &pki.ca)?;
    assert_eq!(status, 200, "/health over HTTPS");
    assert_eq!(body.trim(), "ok");
    Ok(())
}

/// The peer address still reaches the handlers over TLS: `/v1/dialogs`
/// extracts `ConnectInfo<SocketAddr>` for its rate limiter and answers 500
/// ("Missing request extension") when the listener does not supply it.
#[test]
fn tls_keeps_the_peer_address_for_guarded_routes() -> Result<(), TestError> {
    let pki = test_pki()?;
    let srv = ApiServer::spawn_unsettled(&api_args(&pki))?;
    let (status, body) = https_get(&srv.addr, "/v1/dialogs", &pki.ca)?;
    assert_eq!(status, 200, "/v1/dialogs over HTTPS: {body}");
    assert!(body.contains("\"total\""), "a dialog listing: {body}");
    Ok(())
}

/// A plain-HTTP request to the TLS port is not served: whatever comes back,
/// it is not an HTTP 200.
#[test]
fn plain_http_to_the_tls_port_is_not_served() -> Result<(), TestError> {
    use std::io::{Read, Write};
    let pki = test_pki()?;
    let srv = ApiServer::spawn_unsettled(&api_args(&pki))?;
    let mut sock = std::net::TcpStream::connect(&srv.addr)?;
    sock.set_read_timeout(Some(test_timeout(10))).ok();
    sock.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")?;
    let mut raw = Vec::new();
    let _ = sock.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    assert!(
        !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200"),
        "plain HTTP must not be answered on the TLS port: {text}"
    );
    Ok(())
}

/// A client that does not trust the server's certificate fails the
/// handshake rather than being served.
#[test]
fn a_client_not_trusting_the_certificate_fails_the_handshake() -> Result<(), TestError> {
    let pki = test_pki()?;
    let other = test_pki()?;
    let srv = ApiServer::spawn_unsettled(&api_args(&pki))?;
    let err = https_get(&srv.addr, "/health", &other.ca)
        .err()
        .ok_or("a client trusting another CA must not complete the handshake")?;
    assert!(
        err.contains("certificate") || err.contains("UnknownIssuer"),
        "the failure must be the certificate check: {err}"
    );
    Ok(())
}

/// One client's failed handshake does not stop the server: after an
/// untrusting client, a plain-HTTP client and a client sending garbage, a
/// trusting client is still served.
#[test]
fn a_failed_handshake_does_not_stop_the_server() -> Result<(), TestError> {
    use std::io::{Read, Write};
    let pki = test_pki()?;
    let other = test_pki()?;
    let srv = ApiServer::spawn_unsettled(&api_args(&pki))?;
    assert!(https_get(&srv.addr, "/health", &other.ca).is_err());
    for garbage in [
        &b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n"[..],
        &[0x16, 0x03, 0x01, 0xff, 0xff, 0, 0, 0][..],
    ] {
        let mut s = std::net::TcpStream::connect(&srv.addr)?;
        s.set_read_timeout(Some(test_timeout(10))).ok();
        let _ = s.write_all(garbage);
        let _ = s.read_to_end(&mut Vec::new());
    }
    let (status, _) = https_get(&srv.addr, "/health", &pki.ca)?;
    assert_eq!(status, 200);
    Ok(())
}

/// A client that connects and never speaks does not hold up anyone else's
/// handshake (Slowloris): the handshakes run side by side, off the accept
/// path, so a trusting client connecting after it is served while the silent
/// peer is still connected.
///
/// The check is the silent connection, not the elapsed time. A listener that ran
/// each handshake inline would serve the second client only after closing
/// the silent one at the 10 s handshake timeout, so the silent connection
/// still being open when the answer arrives proves the two ran side by side,
/// on a loaded host as on an idle one.
#[test]
fn a_silent_client_does_not_block_other_handshakes() -> Result<(), TestError> {
    let pki = test_pki()?;
    let srv = ApiServer::spawn_unsettled(&api_args(&pki))?;
    let silent = std::net::TcpStream::connect(&srv.addr)?;
    let (status, _) = https_get(&srv.addr, "/health", &pki.ca)?;
    assert_eq!(status, 200);
    assert!(
        tls_pki::server_still_holds(&silent)?,
        "the server closed the silent connection before it served the second \
         client: the silent peer held the accept loop until its handshake timeout"
    );
    Ok(())
}

/// The API does not start without a certificate, on loopback or off it and
/// although it has a key, and the refusal holds the commands that start it.
/// `--api-plain-http` does not count off loopback.
#[test]
fn plain_http_is_refused_with_the_commands_that_start_it() -> Result<(), TestError> {
    let pcap = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sip_call.pcap");
    for (bind, more, option) in [
        ("127.0.0.1:0", None, "--api-plain-http"),
        ("[::1]:0", None, "--api-plain-http"),
        ("0.0.0.0:0", None, "--api-insecure-plain-http-on-network"),
        (
            "0.0.0.0:0",
            Some("--api-plain-http"),
            "--api-insecure-plain-http-on-network",
        ),
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(["-N", "-I", pcap, "--api", bind, "--api-key", "k"])
            .args(more)
            .output()?;
        let log = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{bind} {more:?}: {log}");
        for command in [
            "sipnab cert create --dir tls".to_string(),
            format!("--api {bind} --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem"),
            format!("--api {bind} {option}"),
        ] {
            assert!(log.contains(&command), "missing {command:?}:\n{log}");
        }
    }
    Ok(())
}

/// The options for plain HTTP warn at each start, on loopback and off it,
/// from the flag and from the config key, and a TLS bind does not warn.
#[test]
fn the_plain_http_option_warns_at_the_start() -> Result<(), TestError> {
    const WARNING: &str = "INSECURE: REST API serves plain HTTP";
    let pki = test_pki()?;
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("sipnab.toml");
    std::fs::write(&config, "[api]\ninsecure_plain_http_on_network = true\n")?;
    let config = config.to_str().ok_or("utf-8 path")?;
    // The harness starts every loopback server with `--api-plain-http`.
    let loopback = ApiServer::spawn_unsettled(&[])?;
    assert!(
        loopback
            .startup_log
            .contains("REST API serves plain HTTP on 127.0.0.1"),
        "--api-plain-http must warn:\n{}",
        loopback.startup_log
    );
    for allow in [
        &["--api-insecure-plain-http-on-network"][..],
        &["--config", config],
    ] {
        let mut args = vec!["--api-key", "k"];
        args.extend(allow);
        let plain = ApiServer::spawn_unsettled_on("0.0.0.0:0", &args)?;
        assert!(
            plain.startup_log.contains(WARNING),
            "{allow:?} must warn:\n{}",
            plain.startup_log
        );
    }
    let mut args = vec!["--api-key", "k"];
    args.extend(api_args(&pki));
    let tls = ApiServer::spawn_unsettled_on("0.0.0.0:0", &args)?;
    assert!(
        !tls.startup_log.contains(WARNING),
        "a TLS bind must not warn about plain HTTP:\n{}",
        tls.startup_log
    );
    let (status, _) = https_get(&tls.addr, "/health", &pki.ca)?;
    assert_eq!(status, 200);
    Ok(())
}

/// A bad TLS configuration stops the run before the API serves, with an
/// error naming the file at fault. The cases themselves are unit-tested in
/// `src/output/api.rs`; this is the end-to-end proof that the error reaches
/// the operator and the port is never opened.
#[test]
fn a_missing_tls_file_fails_fast_naming_it() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("no-such-cert.pem");
    let missing = missing.to_string_lossy();
    let pki = test_pki()?;
    let logs = run_and_capture_stderr(
        &["--api-tls-cert", &missing, "--api-tls-key", &pki.key],
        test_timeout(3),
    )?;
    assert!(
        logs.contains(missing.as_ref()),
        "the error must name {missing}, got:\n{logs}"
    );
    assert!(
        !logs.contains("REST API listening on"),
        "a bad TLS file must prevent the API from serving:\n{logs}"
    );
    Ok(())
}

/// Only one of the two TLS flags stops the run before the API serves, with
/// an error naming the file that was given and the flag that was not —
/// rather than serving plain HTTP on a port the operator meant for HTTPS.
#[test]
fn one_tls_flag_alone_fails_fast_naming_it() -> Result<(), TestError> {
    let pki = test_pki()?;
    for (given, missing) in [
        (["--api-tls-cert", pki.cert.as_str()], "--api-tls-key"),
        (["--api-tls-key", pki.key.as_str()], "--api-tls-cert"),
    ] {
        let logs = run_and_capture_stderr(&given, test_timeout(3))?;
        assert!(
            logs.contains(given[1]) && logs.contains(missing),
            "{} alone must be refused naming {} and {missing}, got:\n{logs}",
            given[0],
            given[1]
        );
        assert!(
            !logs.contains("REST API listening on"),
            "{} alone must prevent the API from serving:\n{logs}",
            given[0]
        );
    }
    Ok(())
}

/// `GET /metrics` returns 200 and contains the `sipnab_dialogs_total` counter
/// TYPE line, proving the Prometheus exposition endpoint serves.
#[test]
fn metrics_endpoint_serves_prometheus_text() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/metrics")?;
    assert_eq!(resp.status, 200, "/metrics status");
    // Detailed Prometheus parsing lives in T3.4; here just prove it serves.
    assert!(resp.body.contains("# TYPE sipnab_dialogs_total counter"));
    Ok(())
}

/// `GET /v1/dialogs` reports what its `total` is made of, split by the method
/// that opened each dialog.
///
/// The MCP `DialogPage` gained this in AS4 because a triage page is dominated
/// by whatever the fleet does most — on a real capture, 98 of 110 rows were
/// OPTIONS — and a caller reading the first page could not tell. REST answers
/// the same question from the same store and must not answer it differently:
/// a statistic reachable over one surface and not the other is the parity
/// defect this project has already fixed twice.
///
/// `b2bua-asterisk.pcapng` is used rather than the default fixture because the
/// default holds one dialog, and a breakdown over a single method cannot
/// distinguish a correct implementation from one that emits the first row it
/// sees.
#[test]
fn dialog_list_says_what_its_total_is_made_of() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/b2bua-asterisk.pcapng", &[])?;
    let body = srv.get("/v1/dialogs")?.json()?;

    let rows = body["by_method"]
        .as_array()
        .ok_or_else(|| format!("by_method must be an array, got: {}", body["by_method"]))?;
    assert!(
        !rows.is_empty(),
        "a capture with dialogs must report at least one method"
    );

    // The breakdown covers the FILTERED set, which is what `total` counts —
    // not the page. Summing to `returned` instead would make the field agree
    // with itself while describing a different population.
    let summed: u64 = rows
        .iter()
        .map(|r| r["count"].as_u64().ok_or("a by_method row has no count"))
        .sum::<Result<u64, _>>()?;
    assert_eq!(
        summed,
        body["total"]
            .as_u64()
            .ok_or("body[\"total\"].as_u64() was None")?,
        "by_method must account for every dialog in total, got {rows:?}"
    );

    // Descending count, then method name, so the dominant class is first and
    // two runs over the same capture cannot disagree about the order.
    let mut keyed = rows
        .iter()
        .map(|r| {
            let count = r["count"].as_u64().ok_or("a by_method row has no count")?;
            let method = r["method"]
                .as_str()
                .ok_or("a by_method row has no method")?;
            Ok::<_, TestError>((std::cmp::Reverse(count), method.to_owned(), r.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let expected: Vec<serde_json::Value> = keyed.into_iter().map(|(_, _, r)| r).collect();
    assert_eq!(rows, &expected, "by_method must be ordered, got {rows:?}");

    // More than one method, or the ordering assertion above is vacuous.
    assert!(
        rows.len() > 1,
        "fixture must hold more than one opening method for this test to \
         discriminate, got {rows:?}"
    );
    Ok(())
}

/// `by_method` follows the `state` filter rather than describing the store.
///
/// The field's whole contract is that it covers the FILTERED set. Nothing
/// exercised that: the one existing test asks for the unfiltered list, where a
/// breakdown of the store and a breakdown of the filter are the same answer.
#[test]
fn dialog_list_by_method_follows_the_state_filter() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/b2bua-asterisk.pcapng", &[])?;
    let all = srv.get("/v1/dialogs?limit=1000")?.json()?;
    let state = all["dialogs"][0]["state"]
        .as_str()
        .ok_or("the fixture must produce a dialog")?
        .to_string();

    let filtered = srv.get(&format!("/v1/dialogs?state={state}"))?.json()?;
    let f_total = filtered["total"].as_u64().ok_or("total")?;
    assert!(
        f_total >= 1,
        "the state taken from a real row must match it"
    );
    assert!(
        f_total < all["total"].as_u64().ok_or("total")?,
        "the fixture must hold more than one state, or this proves nothing"
    );

    let summed: u64 = filtered["by_method"]
        .as_array()
        .ok_or("by_method")?
        .iter()
        .map(|r| r["count"].as_u64().ok_or("a by_method row has no count"))
        .sum::<Result<u64, _>>()?;
    assert_eq!(
        summed, f_total,
        "by_method must describe the filtered set: {}",
        filtered["by_method"]
    );
    Ok(())
}

/// `by_method` follows the `from` regex filter too.
///
/// A second filter, because `state` and `from` are applied by different code —
/// a string compare and a compiled regex — and a breakdown wired to only one
/// of them would still pass the test above.
#[test]
fn dialog_list_by_method_follows_the_from_filter() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/b2bua-asterisk.pcapng", &[])?;
    let all = srv.get("/v1/dialogs?limit=1000")?.json()?;
    let from = all["dialogs"]
        .as_array()
        .ok_or("rows")?
        .iter()
        .find_map(|d| d["from_user"].as_str())
        .ok_or("some dialog carries a From user")?
        .to_string();

    let filtered = srv.get(&format!("/v1/dialogs?from=^{from}$"))?.json()?;
    let f_total = filtered["total"].as_u64().ok_or("total")?;
    assert!(
        f_total >= 1,
        "an anchored match on a real From user must match"
    );

    let summed: u64 = filtered["by_method"]
        .as_array()
        .ok_or("by_method")?
        .iter()
        .map(|r| r["count"].as_u64().ok_or("a by_method row has no count"))
        .sum::<Result<u64, _>>()?;
    assert_eq!(summed, f_total, "got {}", filtered["by_method"]);
    Ok(())
}

/// The page bounds do not touch `by_method`.
///
/// The other half of the contract, and the one a naive implementation gets
/// wrong: tallying the rows it is about to return is the obvious thing to
/// write, and it produces a breakdown that shrinks as `limit` shrinks. An
/// operator would read the composition of a page and believe it was the
/// composition of the capture.
#[test]
fn dialog_list_by_method_ignores_the_page_bounds() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/b2bua-asterisk.pcapng", &[])?;
    let whole = srv.get("/v1/dialogs?limit=1000")?.json()?;
    let one_row = srv.get("/v1/dialogs?limit=1")?.json()?;

    assert_eq!(
        one_row["dialogs"].as_array().ok_or("rows")?.len(),
        1,
        "the page really is bounded"
    );
    assert!(
        whole["dialogs"].as_array().ok_or("rows")?.len() > 1,
        "and the unbounded page really is bigger, or this proves nothing"
    );
    assert_eq!(
        one_row["by_method"], whole["by_method"],
        "by_method describes the filtered set, not the page"
    );
    assert_eq!(one_row["total"], whole["total"]);
    Ok(())
}

/// A filter matching nothing gives an empty breakdown, not the whole store.
///
/// The negative case. A tally computed before the filter, or one that fell back
/// to the unfiltered set when the filter matched nothing, would answer here
/// with the store's composition beside a `total` of zero — two fields
/// contradicting each other in the same response.
#[test]
fn dialog_list_by_method_is_empty_when_nothing_matches() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/b2bua-asterisk.pcapng", &[])?;
    let none = srv
        .get("/v1/dialogs?from=^definitely-no-such-user$")?
        .json()?;

    assert_eq!(
        none["total"].as_u64(),
        Some(0),
        "the filter matches nothing"
    );
    assert_eq!(
        none["by_method"].as_array().map(Vec::len),
        Some(0),
        "an empty result set has an empty breakdown, got {}",
        none["by_method"]
    );
    Ok(())
}

/// Each method appears once, and no row claims zero.
///
/// A tally keyed on something other than the method — or one that pushed a row
/// per dialog instead of per bucket — still sums to `total`, so the sum
/// assertions above cannot see it. This is the shape check they need beside
/// them.
#[test]
fn dialog_list_by_method_has_one_row_per_method() -> Result<(), TestError> {
    let srv = ApiServer::spawn_with_pcap("tests/pcap-samples/b2bua-asterisk.pcapng", &[])?;
    let body = srv.get("/v1/dialogs?limit=1000")?.json()?;
    let rows = body["by_method"].as_array().ok_or("by_method")?;

    let mut names: Vec<&str> = rows
        .iter()
        .map(|r| r["method"].as_str().ok_or("a by_method row has no method"))
        .collect::<Result<_, _>>()?;
    let before = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(
        before,
        names.len(),
        "a method must not get two rows: {rows:?}"
    );
    assert!(
        rows.iter().all(|r| r["count"].as_u64().unwrap_or(0) >= 1),
        "a bucket with nothing in it must not be reported: {rows:?}"
    );
    Ok(())
}

// Reads `/proc`, which exists on Linux and nowhere else. Guarded rather than
// loosened: an assertion weakened until it passes on every platform stops
// proving the values are readable on the one platform that has them. The other
// arm is `off_linux_runtime_reports_absence_rather_than_zero`.
#[cfg(target_os = "linux")]
/// `GET /v1/runtime` answers with the envelope both surfaces share.
///
/// sipnab exports 37 Prometheus metrics and the listener that serves them is
/// off by default, so on most deployments those numbers exist in-process and
/// nothing can read them. This route answers without one.
#[test]
fn runtime_reports_the_process_and_the_host() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/runtime")?;
    assert_eq!(resp.status, 200, "/v1/runtime status");
    let body = resp.json()?;

    assert_eq!(body["schema_version"], 1);
    assert!(
        body["process"]["rss_bytes"]
            .as_u64()
            .ok_or("Linux exposes VmRSS")?
            > 0,
        "a running process holds memory"
    );
    assert!(body["process"]["threads"].as_u64().ok_or("Threads")? >= 1);
    assert!(
        body["host"]["memory_total_bytes"]
            .as_u64()
            .ok_or("MemTotal")?
            > 0
    );
    assert!(
        matches!(body["host"]["basis"].as_str(), Some("host" | "cgroup")),
        "the denominator names itself: {}",
        body["host"]["basis"]
    );
    Ok(())
}

/// Occupancy is reported against the cap, not as a bare count.
///
/// `dialogs.used` alone is a number; beside `capacity` it is a decision. An
/// operator who cannot see occupancy learns about eviction by noticing that
/// calls have gone missing.
#[test]
fn runtime_reports_occupancy_against_the_caps() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let body = srv.get("/v1/runtime")?.json()?;

    for store in ["dialogs", "streams"] {
        let cap = body[store]["capacity"].as_u64().ok_or("a cap")?;
        let used = body[store]["used"].as_u64().ok_or("a count")?;
        assert!(cap > 0, "{store} must report the cap it evicts against");
        assert!(used <= cap, "{store}: {used} held against a cap of {cap}");
        let pct = body[store]["pct"].as_f64().ok_or("a percentage")?;
        assert!(
            (0.0..=100.0).contains(&pct),
            "{store} pct {pct} out of range"
        );
    }
    Ok(())
}

// Reads `/proc`, which exists on Linux and nowhere else. Guarded rather than
// loosened: an assertion weakened until it passes on every platform stops
// proving the values are readable on the one platform that has them. The other
// arm is `off_linux_runtime_reports_absence_rather_than_zero`.
#[cfg(target_os = "linux")]
/// The impact verdict is computed and stated, with its threshold.
///
/// A capture that is itself the reason a proxy started dropping calls is the
/// worst failure this tool can have, and it used to be invisible.
#[test]
fn runtime_states_whether_sipnab_is_load_bearing() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let body = srv.get("/v1/runtime")?.json()?;

    assert!(
        body["impact"]["significant"].is_boolean(),
        "the verdict is present: {}",
        body["impact"]
    );
    let note = body["impact"]["note"].as_str().ok_or("a note")?;
    assert!(
        note.contains("threshold"),
        "the note states the threshold so a reader can disagree with the \
         setting rather than the finding: {note}"
    );
    Ok(())
}

/// Off Linux, the route answers with absence rather than with zeros.
///
/// A macOS or BSD reader gets the same envelope, and every field sourced from
/// `/proc` is simply not there. Reporting `0` where nothing was read would
/// tell that reader sipnab costs their host nothing, which is a stronger claim
/// than "not measurable here" and a false one.
#[cfg(not(target_os = "linux"))]
#[test]
fn off_linux_runtime_reports_absence_rather_than_zero() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/runtime")?;
    assert_eq!(resp.status, 200, "the route still answers");
    let body = resp.json()?;

    assert_eq!(body["schema_version"], 1);
    for absent in [
        "rss_bytes",
        "virtual_bytes",
        "threads",
        "open_fds",
        "cpu_seconds",
    ] {
        assert!(
            body["process"].get(absent).is_none() || body["process"][absent].is_null(),
            "process.{absent} must be absent, not zero: {}",
            body["process"]
        );
    }
    assert!(
        body["host"].get("memory_total_bytes").is_none()
            || body["host"]["memory_total_bytes"].is_null(),
        "there is no /proc/meminfo here: {}",
        body["host"]
    );
    assert_eq!(
        body["host"]["basis"], "host",
        "with no control group to read, the machine is the honest basis"
    );
    assert!(
        body["impact"].get("significant").is_none() || body["impact"]["significant"].is_null(),
        "no denominator means no verdict, not a false negative: {}",
        body["impact"]
    );

    // The platform-independent half still answers, which is what makes this a
    // degraded reply rather than a broken route.
    assert!(
        body["dialogs"]["capacity"]
            .as_u64()
            .ok_or("body[\"dialogs\"][\"capacity\"] is not a number")?
            > 0
    );
    assert!(body["capture_packets_total"].is_u64());
    Ok(())
}

/// A requested window is sampled and the window actually used is reported.
///
/// The rate half of the runtime answer is the half an operator asked for:
/// "1,284,301 messages" answers nothing, "312 messages/second, of which 190
/// are OPTIONS" answers the question they have. It has to be reachable from
/// REST and not only from MCP, or the two surfaces answer different questions.
#[test]
fn runtime_samples_a_rate_when_a_window_is_requested() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/runtime?sample_seconds=1")?;
    assert_eq!(resp.status, 200, "a one-second window is inside the cap");
    let body = resp.json()?;

    let rates = &body["rates"];
    assert!(!rates.is_null(), "a window was requested: {body}");
    assert!(
        rates["window_seconds"].as_u64().ok_or("the window used")? >= 1,
        "the window that was applied is reported, not the one requested: \
         {rates}"
    );
    assert!(
        rates["packets_per_second"].as_f64().ok_or("a rate")? >= 0.0,
        "a rate is never negative: {rates}"
    );
    assert!(
        rates["calls_per_second_by_method"].is_array(),
        "the breakdown is the point — an undifferentiated total describes the \
         keepalive plane rather than the calls: {rates}"
    );
    Ok(())
}

/// A zero window is refused rather than answered with zero deltas.
///
/// Zero deltas is exactly what a healthy quiet capture reports, so answering
/// an empty window hands back a number the caller cannot tell from silence.
/// The refusal is the same one MCP gives, from the same function.
#[test]
fn runtime_refuses_a_zero_sample_window() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/runtime?sample_seconds=0")?;
    assert_eq!(resp.status, 400, "a zero window is refused: {}", resp.body);
    assert!(
        resp.body.contains("at least 1"),
        "the refusal says what to send instead: {}",
        resp.body
    );
    Ok(())
}

/// A window that is not a number is refused, not read as no window at all.
///
/// Silently ignoring an unparseable parameter would answer with the cumulative
/// counters and no `rates` key — indistinguishable from a caller who never
/// asked, which is the failure mode this route exists to avoid.
#[test]
fn runtime_refuses_a_sample_window_that_is_not_a_number() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let resp = srv.get("/v1/runtime?sample_seconds=soon")?;
    assert_eq!(
        resp.status, 400,
        "an unparseable window is an error, not an absent one: {}",
        resp.body
    );
    Ok(())
}

/// Rates are absent unless asked for, and the counters are cumulative.
///
/// Measuring a rate costs a wait, so it is opt-in over MCP. The REST route
/// answers with the cumulative counters, and they must be present.
#[test]
fn runtime_reports_cumulative_counters_without_a_sampling_wait() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let body = srv.get("/v1/runtime")?.json()?;

    assert!(body["capture_packets_total"].is_u64(), "a cumulative total");
    // Present because `start_servers` hands this process's capture meter to
    // the API door. It used to be present because the field was a `u64`
    // hardcoded to `meter.map_or(0, ..)` with `None` always passed — a
    // confident "the queue is clear" on a box whose queue was full. The unit
    // test `without_a_meter_the_queue_counters_are_absent_rather_than_zero`
    // holds the other half: no meter, no number.
    assert!(
        body["capture_queue_depth_packets"].is_u64(),
        "the capture meter must reach the API door, or this field would be \
         absent: {body}"
    );
    assert!(
        body["capture_backpressure_blocks_total"].is_u64(),
        "and its sibling, from the same meter: {body}"
    );
    assert!(body["uptime_seconds"].is_u64());
    assert!(
        body.get("rates").is_none() || body["rates"].is_null(),
        "no sampling window was requested, so no rate is claimed"
    );
    Ok(())
}

// ── Host allowlist: DNS rebinding (CWE-352) ─────────────────────────────
//
// A page at `http://evil.example:<port>/` that rebinds its own name to
// 127.0.0.1 is same-origin with a keyless loopback API as far as the browser
// is concerned. The name it cannot change is the one it sends as `Host`.

/// A keyless loopback API refuses a request whose `Host` names a stranger,
/// for a read and for the state-changing persistence switch, and says which
/// host and which flag.
#[test]
fn a_rebound_host_is_refused_by_a_keyless_loopback_api() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let evil = format!("evil.example:{}", srv.port()?);
    for resp in [
        srv.get_as_host("/v1/dialogs", &evil)?,
        srv.get_as_host("/v1/dialogs", "evil.example")?,
        srv.post_json_as_host("/v1/persistence", r#"{"enabled":false}"#, &evil)?,
    ] {
        assert_eq!(resp.status, 403, "a rebound Host was served: {}", resp.body);
        assert!(
            resp.body.contains("evil.example"),
            "names the host: {}",
            resp.body
        );
        assert!(
            resp.body.contains("--api-allowed-host"),
            "names the flag: {}",
            resp.body
        );
    }
    Ok(())
}

/// The loopback names a local client really sends are served, with a port
/// and without.
#[test]
fn loopback_hosts_are_served() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    let port = srv.port()?;
    for host in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
        "localhost".to_string(),
    ] {
        let resp = srv.get_as_host("/v1/dialogs", &host)?;
        assert_eq!(resp.status, 200, "Host {host}: {}", resp.body);
    }
    Ok(())
}

/// `--api-allowed-host` adds a name (a reverse proxy's public one) and
/// leaves every other name refused.
#[test]
fn api_allowed_host_adds_a_name() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&["--api-allowed-host", "proxy.example"])?;
    let resp = srv.get_as_host("/v1/dialogs", "proxy.example")?;
    assert_eq!(resp.status, 200, "the added name: {}", resp.body);
    let resp = srv.get_as_host("/v1/dialogs", "evil.example")?;
    assert_eq!(resp.status, 403, "another name: {}", resp.body);
    Ok(())
}

/// `[api] allowed_hosts` in the config file adds a name the way the flag
/// does.
#[test]
fn the_allowed_hosts_config_key_adds_a_name() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("sipnab.toml");
    std::fs::write(&cfg, "[api]\nallowed_hosts = [\"cfg.example\"]\n")?;
    let srv = ApiServer::spawn(&["--config", cfg.to_str().ok_or("utf-8 path")?])?;
    assert_eq!(srv.get_as_host("/v1/dialogs", "cfg.example")?.status, 200);
    assert_eq!(srv.get_as_host("/v1/dialogs", "evil.example")?.status, 403);
    Ok(())
}

/// `--api-allowed-host '*'` turns the check off.
#[test]
fn api_allowed_host_star_disables_the_check() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&["--api-allowed-host", "*"])?;
    let resp = srv.get_as_host("/v1/dialogs", "evil.example")?;
    assert_eq!(resp.status, 200, "with '*': {}", resp.body);
    Ok(())
}

/// An HTTP/1.0 request with no `Host` header is refused with 400, as the
/// MCP transport refuses it: the server cannot tell which name it was
/// reached by.
#[test]
fn a_request_without_a_host_is_a_bad_request() -> Result<(), TestError> {
    use std::io::{Read, Write};
    let srv = ApiServer::spawn(&[])?;
    let mut sock = std::net::TcpStream::connect(&srv.addr)?;
    sock.set_read_timeout(Some(test_timeout(10))).ok();
    sock.write_all(b"GET /v1/dialogs HTTP/1.0\r\n\r\n")?;
    let mut raw = Vec::new();
    let _ = sock.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.0 400") || text.starts_with("HTTP/1.1 400"),
        "no Host must be a 400: {text}"
    );
    Ok(())
}

/// A refused request changes nothing: the persistence switch a rebound page
/// tries to close stays open.
// Only --export-vcon-when grants content authority, so only there does the
// gate start open and a close have something to change.
#[cfg(feature = "vcon")]
#[test]
fn a_refused_request_does_not_flip_persistence() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let srv = ApiServer::spawn(&[
        "--export-vcon-when",
        "response_code >= 200",
        "--export-vcon-dir",
        dir.path().to_str().ok_or("utf-8 temp path")?,
    ])?;
    assert_eq!(
        srv.get("/v1/persistence")?.json()?["enabled"],
        true,
        "the fixture starts open"
    );
    let evil = format!("evil.example:{}", srv.port()?);
    let resp = srv.post_json_as_host("/v1/persistence", r#"{"enabled":false}"#, &evil)?;
    assert_eq!(resp.status, 403, "{}", resp.body);
    assert_eq!(
        srv.get("/v1/persistence")?.json()?["enabled"],
        true,
        "a refused request closed the gate"
    );
    Ok(())
}

/// `GET /v1/dialogs/{call_id}/vcon` names the call's other leg, as the batch
/// export does: the related-legs attachment carries the other leg's container
/// uuid, which is the uuid its own route returns.
#[cfg(feature = "vcon")]
#[test]
fn the_vcon_route_names_the_other_leg() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("legs.pcap");
    pcap_build::write_two_linked_legs(&pcap)?;
    let cfg = dir.path().join("sipnab.toml");
    std::fs::write(&cfg, "[sip]\nxcid_headers = [\"X-Call-ID\"]\n")?;
    let srv = ApiServer::spawn_with_pcap(
        pcap.to_str().ok_or("utf-8 path")?,
        &["--config", cfg.to_str().ok_or("utf-8 path")?],
    )?;
    let a = srv.get("/v1/dialogs/a-leg/vcon")?.json()?;
    let b = srv.get("/v1/dialogs/b-leg/vcon")?.json()?;
    for (this, other) in [(&a, &b), (&b, &a)] {
        let attachment = this["attachments"]
            .as_array()
            .ok_or("attachments")?
            .iter()
            .find(|x| x["purpose"] == "sipnab-related-legs")
            .ok_or("a related-legs attachment")?;
        let body = &attachment["body"];
        assert_eq!(body["legs"][0]["uuid"], other["uuid"], "{body}");
        assert_eq!(body["legs"][0]["strategy"], "x_call_id", "{body}");
    }
    Ok(())
}

// ── Web console (`--api-console` / `[api] console`) ────────────────────────
//
// Static files on the API listener. The in-process tests beside the module
// (`src/output/api/console.rs`) cover the headers and the routes; these drive
// the real binary, so they cover the flag, the config key and the wiring
// between them.

/// `--api-console` serves the page on the API listener, and the API routes
/// answer beside it.
#[test]
fn api_console_serves_the_page() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&["--api-console"])?;
    let page = srv.get("/console/")?;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(
        page.content_type.as_deref(),
        Some("text/html; charset=utf-8"),
        "the page is HTML in UTF-8"
    );
    assert!(
        page.body.contains("<title>sipnab console</title>"),
        "the page is the console"
    );
    assert_eq!(
        srv.get("/v1/dialogs/tail")?.status,
        200,
        "the API answers beside the console"
    );
    Ok(())
}

/// Without the flag the listener has no console path.
#[test]
fn the_console_is_not_served_without_the_flag() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&[])?;
    for path in ["/console", "/console/", "/console/console.js"] {
        assert_eq!(srv.get(path)?.status, 404, "{path}");
    }
    Ok(())
}

/// `[api] console = true` turns the console on as the flag does, and
/// `--api-console=false` turns it off for one run over that file.
#[test]
fn the_console_config_key_turns_it_on_and_the_flag_overrides_it() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("sipnab.toml");
    std::fs::write(&cfg, "[api]\nconsole = true\n")?;
    let cfg = cfg.to_str().ok_or("utf-8 path")?;
    let on = ApiServer::spawn(&["--config", cfg])?;
    assert_eq!(on.get("/console/")?.status, 200, "the key");
    let off = ApiServer::spawn(&["--config", cfg, "--api-console=false"])?;
    assert_eq!(off.get("/console/")?.status, 404, "the flag over the key");
    Ok(())
}

// CONSOLE-FLAG-WITHOUT-API: the console has no listener of its own, so
// `--api-console` on a run that starts no REST API is refused before anything
// is read. `[api] console = true` on such a run is unused, not refused.

/// The whole refusal, as `docs/errors.md` lists it.
const CONSOLE_WITHOUT_API: &str = "--api-console needs the REST API, and this run does \
     not start one. Add --api ADDR (for example --api 127.0.0.1:8080), or remove --api-console";

/// How long a run that should be refused at startup may take.
const REFUSAL_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// A capture for the runs below.
const CONSOLE_PCAP: &str = "tests/fixtures/sip_call.pcap";

/// A config file holding `body`, and the directory that keeps it.
fn console_config(body: &str) -> Result<(tempfile::TempDir, String), TestError> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("sipnab.toml");
    std::fs::write(&cfg, body)?;
    let path = cfg.to_str().ok_or("utf-8 path")?.to_string();
    Ok((dir, path))
}

/// `--api-console` with no `--api`: exit 2, the message alone on stderr, and
/// nothing on stdout, where the dialogs of the capture would have gone.
#[test]
fn the_console_flag_without_the_api_is_refused() -> Result<(), TestError> {
    for flag in ["--api-console", "--api-console=true"] {
        let args = ["--no-config", "-N", "-I", CONSOLE_PCAP, flag];
        let run = server::run_to_exit(&args, "off", REFUSAL_WAIT)?;
        assert_eq!(run.code, Some(2), "{flag}: {}", run.stderr);
        assert_eq!(run.stderr.trim_end(), CONSOLE_WITHOUT_API, "{flag}");
        assert_eq!(run.stdout, "", "{flag}: nothing is read after a refusal");
    }
    Ok(())
}

/// `[api] console = true` with no `--api` is not a refusal: the key means
/// "serve the console whenever the API is on", and a run with the API off
/// reads its capture and says nothing about the console, as it does with
/// every other `[api]` key.
#[test]
fn the_console_key_alone_runs_without_the_api() -> Result<(), TestError> {
    let (_dir, cfg) = console_config("[api]\nconsole = true\n")?;
    let args = ["--config", &cfg, "-N", "-I", CONSOLE_PCAP];
    let run = server::run_to_exit(&args, "info", REFUSAL_WAIT)?;
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stdout.contains(" INVITE "),
        "the capture was read: {}",
        run.stdout
    );
    assert!(
        !run.stderr.contains("console"),
        "nothing is said about the console: {}",
        run.stderr
    );
    Ok(())
}

/// The flag beside the key is the command line's request: exit 2, whichever
/// value the key holds.
#[test]
fn the_console_flag_beside_the_key_is_refused_with_exit_2() -> Result<(), TestError> {
    for key in ["true", "false"] {
        let (_dir, cfg) = console_config(&format!("[api]\nconsole = {key}\n"))?;
        let args = ["--config", &cfg, "-N", "-I", CONSOLE_PCAP, "--api-console"];
        let run = server::run_to_exit(&args, "off", REFUSAL_WAIT)?;
        assert_eq!(run.code, Some(2), "console = {key}: {}", run.stderr);
        assert_eq!(
            run.stderr.trim_end(),
            CONSOLE_WITHOUT_API,
            "console = {key}"
        );
    }
    Ok(())
}

/// `--api-console=false` over a file that turns the console on asks for
/// nothing: the run is not refused, and it reads the capture.
#[test]
fn the_flag_set_to_false_runs_without_the_api_over_the_key() -> Result<(), TestError> {
    let (_dir, cfg) = console_config("[api]\nconsole = true\n")?;
    let args = [
        "--config",
        &cfg,
        "-N",
        "-I",
        CONSOLE_PCAP,
        "--api-console=false",
    ];
    let run = server::run_to_exit(&args, "off", REFUSAL_WAIT)?;
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stdout.contains(" INVITE "),
        "the capture was read: {}",
        run.stdout
    );
    assert!(!run.stderr.contains("--api-console"), "{}", run.stderr);
    Ok(())
}

/// A console that is off needs nothing: with no key, with the key off, and
/// with the flag off, a run without the API reads its capture.
#[test]
fn a_console_that_is_off_is_not_refused_without_the_api() -> Result<(), TestError> {
    let (_dir, cfg) = console_config("[api]\nconsole = false\n")?;
    let runs: [&[&str]; 3] = [
        &["--no-config", "-N", "-I", CONSOLE_PCAP],
        &[
            "--no-config",
            "-N",
            "-I",
            CONSOLE_PCAP,
            "--api-console=false",
        ],
        &["--config", &cfg, "-N", "-I", CONSOLE_PCAP],
    ];
    for args in runs {
        let run = server::run_to_exit(args, "off", REFUSAL_WAIT)?;
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        assert!(run.stdout.contains(" INVITE "), "{args:?}: {}", run.stdout);
    }
    Ok(())
}

/// The refusal comes before the terminal UI starts: without `-N` the run
/// ends the same way and draws nothing.
#[test]
fn the_console_without_the_api_is_refused_before_the_terminal_ui() -> Result<(), TestError> {
    let args = ["--no-config", "-I", CONSOLE_PCAP, "--api-console"];
    let run = server::run_to_exit(&args, "off", REFUSAL_WAIT)?;
    assert_eq!(run.code, Some(2), "{}", run.stderr);
    assert_eq!(
        run.stderr.trim_end(),
        CONSOLE_WITHOUT_API,
        "the refusal is the only line on stderr"
    );
    assert_eq!(run.stdout, "", "no screen was drawn");
    Ok(())
}

/// A command that prints and exits without planning a capture reads the same
/// file without being refused: `-D` prints the configuration, console key
/// included, and `--version` and `--help` print what they always print.
#[test]
fn a_command_that_plans_no_capture_reads_the_console_key_unrefused() -> Result<(), TestError> {
    let (_dir, cfg) = console_config("[api]\nconsole = true\n")?;
    let dump = server::run_to_exit(&["--config", &cfg, "-D"], "off", REFUSAL_WAIT)?;
    assert_eq!(dump.code, Some(0), "{}", dump.stderr);
    assert!(dump.stdout.contains("console = true"), "{}", dump.stdout);
    for (flag, shown) in [("--version", "sipnab "), ("--help", "--api-console")] {
        let run = server::run_to_exit(&["--config", &cfg, flag], "off", REFUSAL_WAIT)?;
        assert_eq!(run.code, Some(0), "{flag}: {}", run.stderr);
        assert!(run.stdout.contains(shown), "{flag}: {}", run.stdout);
        assert_eq!(run.stderr, "", "{flag}");
    }
    Ok(())
}

/// The message does not depend on the log level: it is the same line at
/// `info`, with the level's own lines beside it at most.
#[test]
fn the_console_refusal_is_printed_at_every_log_level() -> Result<(), TestError> {
    for level in ["off", "error", "info", "debug"] {
        let args = ["--no-config", "-N", "-I", CONSOLE_PCAP, "--api-console"];
        let run = server::run_to_exit(&args, level, REFUSAL_WAIT)?;
        assert_eq!(run.code, Some(2), "{level}: {}", run.stderr);
        assert_eq!(
            run.stderr
                .lines()
                .filter(|l| *l == CONSOLE_WITHOUT_API)
                .count(),
            1,
            "{level}: {}",
            run.stderr
        );
    }
    Ok(())
}

/// On a server with a key, the page needs no token and every data route
/// still does: the console is no way around the credential.
#[test]
fn the_console_page_needs_no_token_and_the_data_does() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&["--api-key", "s3cret-key", "--api-console"])?;
    assert_eq!(srv.get("/console/")?.status, 200, "the page");
    assert_eq!(srv.get("/v1/dialogs/tail")?.status, 401, "no token");
    assert_eq!(
        srv.get_bearer("/v1/dialogs/tail", "wrong-key")?.status,
        401,
        "wrong token"
    );
    assert_eq!(
        srv.get_bearer("/v1/dialogs/tail", "s3cret-key")?.status,
        200,
        "the token the page sends"
    );
    Ok(())
}

/// The `Host` allowlist covers the console: a rebound name gets neither the
/// page nor a script.
#[test]
fn a_rebound_host_does_not_get_the_console() -> Result<(), TestError> {
    let srv = ApiServer::spawn(&["--api-console"])?;
    for path in ["/console/", "/console/console.js"] {
        let resp = srv.get_as_host(path, "evil.example")?;
        assert_eq!(resp.status, 403, "{path}: {}", resp.body);
    }
    Ok(())
}
