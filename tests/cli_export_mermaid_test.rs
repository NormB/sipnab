// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `--export-mermaid`: a call's ladder as a Mermaid sequence diagram, on the
//! CLI, held to REST and MCP.
//!
//! `tests/pcap-samples/sip-problem-call.pcap` holds a completed call and four
//! that failed; the one named here is refused with a 503.

#![cfg(all(unix, feature = "full"))]

#[path = "support/surface_parity.rs"]
mod surface_parity;

use surface_parity::{Surfaces, run_cli};

type TestError = Box<dyn std::error::Error>;

const PCAP: &str = "tests/pcap-samples/sip-problem-call.pcap";
const CALL: &str = "unavail-4e5f60@192.0.2.50";

/// The whole diagram of [`CALL`].
const DIAGRAM: &str = "sequenceDiagram
    autonumber
    participant p0 as 192.0.2.50:5060
    participant p1 as 192.0.2.60:5060

    p0->>p1: INVITE (SDP)
    Note right of p1: +0.000s
    p1-->>p0: 100 Trying
    Note right of p0: +0.004s
    p1-->>p0: 503 Service Unavailable
    Note right of p0: +1.800s
    p0->>p1: ACK
    Note right of p1: +1.810s
";

/// The flag prints the diagram and nothing else, REST answers with the same
/// bytes for `format=mermaid`, MCP draws the same one, and `--json` and
/// `--markdown` carry it whole.
#[test]
fn every_surface_draws_the_same_diagram() -> Result<(), TestError> {
    let mut surfaces = Surfaces::start(PCAP)?;
    let run = surfaces.cli(&["--export-mermaid", CALL, "--quiet"])?;
    assert_eq!(run.code, Some(0), "stderr:\n{}", run.stderr);
    assert_eq!(run.stdout, DIAGRAM, "the diagram and nothing else");

    let route = format!("/v1/dialogs/{CALL}/report");
    let rest = surfaces.rest.get(&format!("{route}?format=mermaid"))?;
    assert_eq!((rest.status, rest.body.as_str()), (200, DIAGRAM), "REST");
    let refused = surfaces.rest.get(&format!("{route}?format=svg"))?;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert!(refused.body.contains("json or mermaid"), "{}", refused.body);

    let mcp = surfaces.mcp.call(
        "render_ladder",
        serde_json::json!({"call_id": CALL, "format": "mermaid"}),
    )?;
    let drawn = mcp["result"]["content"][0]["text"].as_str();
    assert!(
        drawn.is_some_and(|text| text.contains(DIAGRAM.trim_end())),
        "{mcp}"
    );

    let run = surfaces.cli(&[
        "--export-mermaid",
        CALL,
        "--json",
        "--no-cli-print",
        "--quiet",
    ])?;
    let json = run.last_json()?;
    assert_eq!(
        (&json["call_id"], &json["mermaid"]),
        (&CALL.into(), &DIAGRAM.into()),
        "{json}"
    );

    let run = surfaces.cli(&["--export-mermaid", CALL, "--markdown", "--quiet"])?;
    let block = format!("```mermaid\n{DIAGRAM}```\n");
    assert_eq!(run.stdout, block, "a fenced block");
    Ok(())
}

/// `all` writes one file per call the filter selects and lists them, with
/// `--cores` as well.
#[test]
fn all_writes_one_file_per_selected_call() -> Result<(), TestError> {
    for cores in [&[][..], &["--cores", "2"][..]] {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("diagrams");
        let out = out.to_str().ok_or("a UTF-8 path")?;
        let mut args = vec!["--export-mermaid", "all", "--export-mermaid-dir", out];
        args.extend(["--filter", "state == 'Failed'", "--quiet"]);
        args.extend(cores);
        let run = run_cli(PCAP, &args)?;
        assert_eq!(run.code, Some(0), "stderr:\n{}", run.stderr);
        assert!(run.stdout.starts_with("4 diagrams in "), "{}", run.stdout);
        assert!(run.stdout.contains(CALL), "{}", run.stdout);
        assert_eq!(std::fs::read_dir(out)?.count(), 4, "{}", run.stdout);
        let file = std::path::Path::new(out).join("unavail-4e5f60_192.0.2.50.mmd");
        assert_eq!(std::fs::read_to_string(file)?, DIAGRAM, "the file");

        // The files are there now, so the same command replaces none.
        let again = run_cli(PCAP, &args)?;
        assert_eq!(again.code, Some(1), "stdout:\n{}", again.stdout);
        assert!(
            again.stderr.contains("--export-mermaid: could not write"),
            "{}",
            again.stderr
        );
    }
    Ok(())
}

/// `all` without a directory is refused before the capture is read, an
/// unknown Call-ID and an empty selection fail the run, and each says why.
#[test]
fn a_diagram_that_cannot_be_drawn_fails_the_run() -> Result<(), TestError> {
    for (args, code, why) in [
        (
            &["--export-mermaid", "all"][..],
            2,
            "--export-mermaid-dir <DIR>",
        ),
        (
            &["--export-mermaid", "unavail-4e5f60"][..],
            1,
            "Call-ID 'unavail-4e5f60' not found in tracked dialogs",
        ),
    ] {
        let run = run_cli(PCAP, args)?;
        assert_eq!(run.code, Some(code), "{args:?} stderr:\n{}", run.stderr);
        assert!(run.stderr.contains(why), "{args:?} stderr:\n{}", run.stderr);
        assert!(!run.stdout.contains("sequenceDiagram"), "{}", run.stdout);
    }

    let dir = tempfile::tempdir()?;
    let out = dir.path().join("diagrams");
    let mut args = vec!["--export-mermaid", "all", "--export-mermaid-dir"];
    args.push(out.to_str().ok_or("a UTF-8 path")?);
    args.extend(["--filter", "from.user == 'nobody'"]);
    let run = run_cli(PCAP, &args)?;
    assert_eq!(run.code, Some(1), "stderr:\n{}", run.stderr);
    assert!(
        run.stderr.contains("holds no call to draw"),
        "{}",
        run.stderr
    );
    assert!(!out.exists(), "no directory is made for nothing");
    Ok(())
}
