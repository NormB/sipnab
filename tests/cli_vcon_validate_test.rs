// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `--vcon-validate`: a vCon container checked against sipnab's vendored
//! schema on the CLI, held to REST.
//!
//! The same check `POST /v1/vcon/validate` and the MCP `validate_vcon` tool
//! run: `output::vcon_schema::validate`, after the readers' one step opens a
//! signed or encrypted container. The CLI prints the REST answer, so
//! `--vcon-validate --json` and the route agree field for field. It is a file
//! job: it reads the file it is given, runs before any capture opens, and
//! needs no `-I`. A valid container exits 0 and an invalid one 3, the code
//! for "the tool worked, the input is non-conformant", so a CI step can gate
//! on it.

#![cfg(all(unix, feature = "full"))]

#[path = "support/server.rs"]
mod server;

type TestError = Box<dyn std::error::Error>;

const VALID: &str = "tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json";

/// Run `sipnab <args>` from the repository root, with no capture.
fn run(args: &[&str]) -> Result<std::process::Output, TestError> {
    Ok(std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()?)
}

/// The fixture with `uuid` made a number, which the schema refuses. The
/// `vcon` member is left as it is, so the container is still judged as the
/// `0.4.0` it names.
fn invalid_copy(dir: &std::path::Path) -> Result<std::path::PathBuf, TestError> {
    let text =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VALID))?;
    let mut v: serde_json::Value = serde_json::from_str(&text)?;
    v["uuid"] = serde_json::json!(7);
    let path = dir.join("bad.vcon.json");
    std::fs::write(&path, v.to_string())?;
    Ok(path)
}

/// The last line of stdout as JSON.
fn last_json(out: &std::process::Output) -> Result<serde_json::Value, TestError> {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().last().ok_or("no stdout")?;
    Ok(serde_json::from_str(line)?)
}

/// A valid container is `valid`, exit 0, and the JSON is the REST answer.
#[test]
fn a_valid_container_is_valid_and_matches_rest() -> Result<(), TestError> {
    let out = run(&["--vcon-validate", VALID, "--json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cli = last_json(&out)?;
    assert_eq!(cli["verdict"], "valid", "{cli}");
    assert_eq!(cli["errors"], serde_json::json!([]), "{cli}");

    let srv = server::ApiServer::spawn_with_pcap("tests/pcap-samples/sip-problem-call.pcap", &[])?;
    let body =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VALID))?;
    let rest = srv.post_json("/v1/vcon/validate", &body)?;
    assert_eq!(rest.status, 200, "{}", rest.body);
    assert_eq!(cli, rest.json()?, "CLI --vcon-validate --json == REST");
    Ok(())
}

/// A container is judged by the version it names, on the CLI and over REST
/// alike. An example the draft prints is valid as `0.5.0`. Without its
/// `sessions` it is invalid as `0.5.0`, which requires a Session Object
/// beside a Dialog Object, and valid under the name `0.4.0`, which has none.
#[test]
fn a_container_is_judged_by_the_version_it_names() -> Result<(), TestError> {
    let example = "tests/fixtures/vcon-core-05-examples/ab_call_ext_rec.vcon";
    let out = run(&["--vcon-validate", example])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stdout:\n{stdout}");
    assert_eq!(
        stdout.trim_end(),
        format!("{example}: valid as vCon 0.5.0 (draft-ietf-vcon-vcon-core-05)"),
        "the line names the syntax and its draft"
    );

    let text =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(example))?;
    let mut v: serde_json::Value = serde_json::from_str(&text)?;
    assert_eq!(v["vcon"], "0.5.0", "the example names its version");
    v.as_object_mut().ok_or("an object")?.remove("sessions");
    let dir = tempfile::tempdir()?;
    let srv = server::ApiServer::spawn_with_pcap("tests/pcap-samples/sip-problem-call.pcap", &[])?;
    let judged = |name: &str, v: &serde_json::Value| -> Result<_, TestError> {
        let path = dir.path().join(name);
        std::fs::write(&path, v.to_string())?;
        let out = run(&[
            "--vcon-validate",
            path.to_str().ok_or("a UTF-8 temp path")?,
            "--json",
        ])?;
        let cli = last_json(&out)?;
        let rest = srv.post_json("/v1/vcon/validate", &v.to_string())?;
        assert_eq!(cli, rest.json()?, "CLI --vcon-validate --json == REST");
        Ok((out.status.code(), cli))
    };

    let (code, cli) = judged("no-session.vcon.json", &v)?;
    assert_eq!(code, Some(3), "core-05 requires `sessions` here: {cli}");
    assert_eq!(
        (
            &cli["schema_version"],
            &cli["syntax"],
            &cli["draft"],
            &cli["schema_path"]
        ),
        (
            &serde_json::json!(3),
            &serde_json::json!("0.5.0"),
            &serde_json::json!("draft-ietf-vcon-vcon-core-05"),
            &serde_json::json!("tests/schemas/vcon-0.5.0.schema.json"),
        ),
        "{cli}"
    );
    assert_eq!(
        cli["errors"],
        serde_json::json!([{
            "instance_path": "",
            "keyword": "required",
            "detail": "missing required properties: sessions"
        }]),
        "{cli}"
    );

    v["vcon"] = serde_json::json!("0.4.0");
    let (code, cli) = judged("as-0-4-0.vcon.json", &v)?;
    assert_eq!(code, Some(0), "core-04 has no Session Object: {cli}");
    assert_eq!(
        (&cli["syntax"], &cli["draft"], &cli["schema_path"]),
        (
            &serde_json::json!("0.4.0"),
            &serde_json::json!("draft-ietf-vcon-vcon-core-04"),
            &serde_json::json!("tests/schemas/vcon.schema.json"),
        ),
        "{cli}"
    );
    Ok(())
}

/// An invalid container exits 3, names each finding, and its JSON is the
/// REST answer.
#[test]
fn an_invalid_container_exits_3_and_matches_rest() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let bad = invalid_copy(dir.path())?;
    let bad_str = bad.to_str().ok_or("a UTF-8 temp path")?;

    let out = run(&["--vcon-validate", bad_str])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "stdout:\n{stdout}");
    assert!(
        stdout.contains("invalid: 1 finding as vCon 0.4.0 (draft-ietf-vcon-vcon-core-04)"),
        "{stdout}"
    );
    let row: Vec<&str> = stdout
        .lines()
        .find(|l| l.starts_with("/uuid"))
        .ok_or("the finding row")?
        .split_whitespace()
        .collect();
    assert_eq!(&row[..2], &["/uuid", "type"], "{stdout}");

    let out = run(&["--vcon-validate", bad_str, "--json"])?;
    assert_eq!(out.status.code(), Some(3));
    let cli = last_json(&out)?;
    let srv = server::ApiServer::spawn_with_pcap("tests/pcap-samples/sip-problem-call.pcap", &[])?;
    let rest = srv.post_json("/v1/vcon/validate", &std::fs::read_to_string(&bad)?)?;
    assert_eq!(cli, rest.json()?, "CLI --vcon-validate --json == REST");
    Ok(())
}

/// A file that is not JSON, or JSON that is not an object, cannot be
/// validated: exit 1 with REST's reason. A file that cannot be read exits 1
/// naming it.
#[test]
fn what_cannot_be_validated_exits_1() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let not_json = dir.path().join("not.json");
    std::fs::write(&not_json, "not json")?;
    let array = dir.path().join("array.json");
    std::fs::write(&array, "[1]")?;
    for (path, why) in [
        (&not_json, "must be a JSON vCon container"),
        (&array, "a vCon container is a JSON object"),
    ] {
        let out = run(&["--vcon-validate", path.to_str().ok_or("utf-8")?])?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "stderr:\n{stderr}");
        assert!(stderr.contains(why), "stderr:\n{stderr}");
    }
    let missing = dir.path().join("missing.json");
    let out = run(&["--vcon-validate", missing.to_str().ok_or("utf-8")?])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{stderr}");
    assert!(stderr.contains("missing.json"), "stderr:\n{stderr}");
    Ok(())
}

/// `[vcon_input] supported_critical` holds for `--vcon-validate` as for the
/// REST and MCP readers: a container whose `critical` names an extension the
/// key lists is checked, and without the key it cannot be.
#[test]
fn a_critical_extension_the_config_supports_is_checked() -> Result<(), TestError> {
    const VECTOR: &str =
        "tests/fixtures/vcon-conformance/core-05/valid/unsigned-critical-supported.vcon";
    let dir = tempfile::tempdir()?;
    let none = dir.path().join("none.toml");
    std::fs::write(&none, "")?;
    let listed = dir.path().join("listed.toml");
    std::fs::write(
        &listed,
        "[vcon_input]\nsupported_critical = [\"example-supported\"]\n",
    )?;
    for (config, code) in [(&none, 1), (&listed, 0)] {
        let config = config.to_str().ok_or("utf-8")?;
        let out = run(&["--config", config, "--vcon-validate", VECTOR])?;
        assert_eq!(
            out.status.code(),
            Some(code),
            "{config}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}
