// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! One analysis, two encodings, three doors.
//!
//! The capture analysis is served plain (`--json-analyze`, `GET /v1/report`,
//! MCP `get_capture_report`) and RFC 7951-encoded against the YANG module
//! `sipnab-diagnosis` (`--yang-analyze`, `GET /v1/report?format=yang-json`,
//! `get_capture_report {"format": "yang-json"}`). The claim this file tests is
//! the one that makes the second encoding worth having: it is the SAME value.
//! Each door is asked for both encodings of one run, the RFC 7951 document is
//! decoded back with the strict decoder, and the two must be equal.
//!
//! # What this file cannot check, and who does
//!
//! Whether the documents are valid YANG data is a question for a YANG
//! implementation, not for the code that wrote them. With
//! `SIPNAB_YANG_EXPORT_DIR` set, every RFC 7951 document below is also written
//! there, one file per door and fixture, and `scripts/check-yang.py` hands
//! each to libyang's `yanglint -t data`. CI's check job runs that with the
//! tools installed (the pre-push hook ran it too until 2026-12-02). Unset, nothing is written and the
//! equality checks still run.

#![cfg(all(feature = "api", feature = "mcp", feature = "native"))]

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use sipnab::analysis::yang;

#[path = "support/server.rs"]
mod server;

#[path = "support/mcp.rs"]
mod mcp;

use server::TestError;

/// The captures `tests/analyze_test.rs` drives: every severity, a clean
/// capture, a capture with no SIP at all, and a port-gate run that is blind.
const CASES: &[(&str, &str, &[&str])] = &[
    ("stun_nat_probe", "tests/fixtures/stun_nat_probe.pcap", &[]),
    (
        "stun_sdp_mismatch",
        "tests/fixtures/stun_sdp_mismatch.pcap",
        &[],
    ),
    (
        "sip_problem_call",
        "tests/pcap-samples/sip-problem-call.pcap",
        &[],
    ),
    (
        "sip_problem_call_portrange",
        "tests/pcap-samples/sip-problem-call.pcap",
        &["--portrange", "6000-6001"],
    ),
    ("sip_call", "tests/fixtures/sip_call.pcap", &[]),
];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Write one export for `scripts/check-yang.py`, when it asked for them.
fn export(door: &str, case: &str, doc: &Value) -> Result<(), TestError> {
    let Some(dir) = std::env::var_os("SIPNAB_YANG_EXPORT_DIR").filter(|d| !d.is_empty()) else {
        return Ok(());
    };
    let dir = PathBuf::from(dir);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{door}-{case}.json"));
    std::fs::write(&path, serde_json::to_string_pretty(doc)?)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(())
}

/// Decode an RFC 7951 document, or fail naming the door that wrote it.
fn decoded(door: &str, case: &str, doc: &Value) -> Result<Value, TestError> {
    Ok(
        yang::decode(doc)
            .map_err(|e| format!("{door} {case}: not a valid document: {e}\n{doc}"))?,
    )
}

/// `--json-analyze --yang-analyze` in ONE run: both lines describe the same
/// analysis, computed once.
#[test]
fn the_cli_prints_one_analysis_in_both_encodings() -> Result<(), TestError> {
    for (case, path, extra) in CASES {
        let mut args = vec![
            "-N",
            "-I",
            path,
            "--json-analyze",
            "--yang-analyze",
            "--no-cli-print",
        ];
        args.extend_from_slice(extra);
        let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(repo())
            .args(&args)
            .env("SIPNAB_LOG", "warn")
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{case}: sipnab exited {:?}\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<&str> = stdout.lines().filter(|l| l.starts_with('{')).collect();
        assert_eq!(lines.len(), 2, "{case}: expected two objects:\n{stdout}");
        let plain: Value = serde_json::from_str(lines[0])?;
        let doc: Value = serde_json::from_str(lines[1])?;
        assert!(
            doc.get("sipnab-diagnosis:capture-analysis").is_some(),
            "{case}: the second line is not the RFC 7951 document: {doc}"
        );
        assert_eq!(
            decoded("cli", case, &doc)?,
            plain,
            "{case}: the two encodings of one run disagree"
        );
        export("cli", case, &doc)?;
    }
    Ok(())
}

/// `--yang-analyze` alone prints the document and nothing else.
#[test]
fn the_cli_prints_the_document_alone() -> Result<(), TestError> {
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(repo())
        .args([
            "-N",
            "-I",
            "tests/fixtures/stun_sdp_mismatch.pcap",
            "--yang-analyze",
            "--no-cli-print",
        ])
        .env("SIPNAB_LOG", "warn")
        .output()?;
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout)?;
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "one document, one line:\n{stdout}");
    let doc: Value = serde_json::from_str(lines[0])?;
    decoded("cli", "stun_sdp_mismatch", &doc)?;
    Ok(())
}

/// `GET /v1/report?format=yang-json` is the same analysis as `GET /v1/report`,
/// under the media type RFC 8040 section 11.3.2 registers for it.
#[test]
fn rest_serves_one_analysis_in_both_encodings() -> Result<(), TestError> {
    for (case, path, extra) in CASES {
        let srv = server::ApiServer::spawn_with_pcap(path, extra)?;
        let plain = srv.get("/v1/report")?;
        assert_eq!(plain.status, 200, "{case}: {}", plain.body);
        let yang_resp = srv.get("/v1/report?format=yang-json")?;
        assert_eq!(yang_resp.status, 200, "{case}: {}", yang_resp.body);
        assert_eq!(
            yang_resp.content_type.as_deref(),
            Some("application/yang-data+json"),
            "{case}: the RFC 7951 body must say what it is"
        );
        let doc: Value = serde_json::from_str(&yang_resp.body)?;
        // The plain answer names the capture it describes; the RFC 7951
        // document cannot, because RFC 7951 section 4 admits no unqualified
        // member at its top and the module declares no such leaf. Everything
        // else is one analysis.
        let mut plain_analysis = plain.json()?;
        assert!(
            plain_analysis["capture_identity"]["instance"].is_string(),
            "{case}: the plain answer must name the capture it describes"
        );
        plain_analysis
            .as_object_mut()
            .ok_or("the analysis is an object")?
            .remove("capture_identity");
        assert_eq!(
            decoded("rest", case, &doc)?,
            plain_analysis,
            "{case}: the two encodings disagree"
        );
        // `json` is the default spelled out, and answers exactly as the default.
        assert_eq!(srv.get("/v1/report?format=json")?.json()?, plain.json()?);
        export("rest", case, &doc)?;
    }
    Ok(())
}

/// A format REST does not serve is refused, not silently answered in JSON.
#[test]
fn rest_refuses_a_format_it_does_not_serve() -> Result<(), TestError> {
    let srv = server::ApiServer::spawn(&[])?;
    for bad in ["xml", "yang-xml", "markdown", "YANG-JSON", ""] {
        let resp = srv.get(&format!("/v1/report?format={bad}"))?;
        assert_eq!(resp.status, 400, "format={bad:?} answered {}", resp.status);
        assert!(
            resp.body.contains("yang-json"),
            "the refusal must name what is accepted: {}",
            resp.body
        );
    }
    Ok(())
}

/// `get_capture_report {"format": "yang-json"}` is the same analysis as the
/// default `json` answer, and the completeness envelope MCP stamps on every
/// JSON answer, with the `capture_identity` naming the capture, arrives beside
/// the document rather than inside it: RFC 7951 section 4 admits no
/// unqualified member at the top of an instance document.
#[test]
fn mcp_answers_one_analysis_in_both_encodings() -> Result<(), TestError> {
    for (case, path, extra) in CASES {
        let mut session = mcp::McpSession::start(path, extra)?;
        let mut plain = session.ok("get_capture_report", serde_json::json!({}))?;
        let msg = session.call(
            "get_capture_report",
            serde_json::json!({"format": "yang-json"}),
        )?;
        let doc = mcp::ok_payload(&msg)?;
        let obj = doc.as_object().ok_or("the document is an object")?;
        assert!(
            obj.keys().all(|k| k.contains(':')),
            "{case}: every top-level member must be module-qualified: {doc}"
        );
        let envelope: Value = serde_json::from_str(
            msg["result"]["content"][1]["text"]
                .as_str()
                .ok_or_else(|| format!("{case}: no envelope block beside the document: {msg}"))?,
        )?;
        assert_eq!(envelope["source_exhausted"], true, "{case}: {envelope}");
        assert!(
            envelope["capture_identity"]["instance"].is_string(),
            "{case}: the envelope must name the capture the document describes: {envelope}"
        );
        for key in [
            "source_exhausted",
            "source_stopped_early",
            "capture_identity",
        ] {
            assert_eq!(
                plain[key], envelope[key],
                "{case}: the two answers disagree about `{key}`"
            );
            plain.as_object_mut().ok_or("object")?.remove(key);
        }
        assert_eq!(
            decoded("mcp", case, &doc)?,
            plain,
            "{case}: the two encodings disagree"
        );
        export("mcp", case, &doc)?;
    }
    Ok(())
}
