// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! End-to-end test for the worked plugin example.
//!
//! The host's own unit tests use hand-written WAT fixtures, which prove the
//! host handles a conforming module, a hostile one, and a broken one. They do
//! not prove that the documented way to *write* a plugin actually produces a
//! module this host accepts — and that is the claim the docs make.
//!
//! So this builds `crates/sipnab-plugin-example` for
//! `wasm32-unknown-unknown` exactly as the documentation tells a reader to, and
//! runs the result. If the published build command stops producing a working
//! plugin, this fails.
//!
//! It builds rather than skipping when the artifact is missing. A test that
//! quietly passes when it did nothing is worse than no test: it reports the
//! documented workflow as verified on runs where nothing was verified.

#![cfg(feature = "plugins")]
//
// Every test here is named `wasm_plugin_*` on purpose. The coverage job skips
// them by that prefix: they shell out to `cargo build --target
// wasm32-unknown-unknown`, and a nested build cannot carry the coverage
// harness's instrumentation (wasm32 has no `profiler_builtins`). The prefix is
// the filter, so renaming one out of it silently drops it back into the
// coverage run — keep it.

use std::path::PathBuf;
use std::process::Command;

use sipnab::plugin::{ABI_VERSION, Plugin};

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// The target the example plugin is built for, read from
/// `.config/test-toolchain.toml`, the one place it is declared.
/// `scripts/check-hook-prerequisites.py tests plugin_example_test` reads the
/// same entry and checks, before any build, that the active toolchain has it.
fn plugin_target() -> Result<String, TestError> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/.config/test-toolchain.toml");
    let table: toml::Table = toml::from_str(&std::fs::read_to_string(path)?)?;
    let targets = table
        .get("plugin_example_test")
        .and_then(|entry| entry.get("targets"))
        .and_then(toml::Value::as_array)
        .map(Vec::as_slice);
    match targets {
        Some([one]) => one
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{path}: plugin_example_test's target is not a string").into()),
        _ => Err(format!("{path} must give plugin_example_test exactly one target").into()),
    }
}

/// Build the example plugin the way the spec's "Writing a plugin" section says
/// to, and return the artifact path.
fn build_example() -> Result<PathBuf, TestError> {
    // Build exactly once per test binary.
    //
    // Every test here needs the artifact, and libtest runs them in parallel —
    // so the first version fired five concurrent `cargo build`s at the same
    // target directory. They serialize on cargo's package-cache lock, but the
    // artifact check does not: one test can stat the path while another
    // build is still putting it there, which fails as "build reported success
    // but produced no artifact". It passed on Linux and failed on macOS, which
    // is what a race looks like when you only run it twice.
    //
    // The OnceLock shares the build between threads only. Under cargo-nextest,
    // which the suite runs on since 2026-11-06, each test is a process of its
    // own, so the five builds ran concurrently again: cargo re-links the
    // uplifted `.wasm` on every build, fresh or not, by removing it and linking
    // it anew, and a check or a read in another process can fall in that gap
    // (PR #684's macOS run). `build_example_once` therefore builds under a
    // lock file every process takes, and hands each test a copy of its own.
    // The cached value is the build's `Result`, so a failed build fails every
    // test that needs it, with the same message. The error is kept as a
    // `String` because a `static` must be `Sync`.
    static ARTIFACT: std::sync::OnceLock<Result<PathBuf, String>> = std::sync::OnceLock::new();
    ARTIFACT
        .get_or_init(|| build_example_once().map_err(|e| e.to_string()))
        .clone()
        .map_err(Into::into)
}

/// The actual build. Called once, behind [`build_example`]'s `OnceLock`.
fn build_example_once() -> Result<PathBuf, TestError> {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(manifest);

    // Do not inherit the parent run's instrumentation.
    //
    // Under `cargo llvm-cov` the coverage flags arrive through the
    // environment, and a nested build picks them up — but
    // `wasm32-unknown-unknown` ships no `profiler_builtins`, so the build dies
    // with "can't find crate for `profiler_builtins`". The wasm artifact is a
    // plugin under test, not part of the coverage measurement, so it wants a
    // clean build environment rather than the harness's.
    for var in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "RUSTDOCFLAGS",
        "LLVM_PROFILE_FILE",
    ] {
        cmd.env_remove(var);
    }

    // One build at a time across processes, and the copy taken before the
    // lock is released, so no other build can be re-linking the artifact.
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .or_else(|| std::env::var_os("CARGO_BUILD_TARGET_DIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(manifest).join("target"));
    std::fs::create_dir_all(&target_root)?;
    let lock = std::fs::File::create(target_root.join(".sipnab-plugin-example.lock"))?;
    lock.lock()?;

    let target = plugin_target()?;
    let out = cmd
        .args([
            "build",
            "--release",
            "--target",
            &target,
            "-p",
            "sipnab-plugin-example",
        ])
        .output()?;

    assert!(
        out.status.success(),
        "the documented build command failed — if this is a missing target, \
         `rustup target add {target}` is what the docs tell a reader to run \
         (`python3 scripts/check-hook-prerequisites.py tests plugin_example_test` \
         checks it):\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Resolve the target directory the way cargo just did, rather than assuming
    // `<manifest>/target`. Anyone verifying in isolation sets CARGO_TARGET_DIR —
    // which is the required practice when several agents build one checkout —
    // and cargo writes the artifact THERE while this assertion looked in the
    // manifest. All five tests in this file then failed with a message claiming
    // the build produced nothing, which reads as a toolchain fault and sends the
    // reader hunting for a break that does not exist.
    let path = target_root
        .join(&target)
        .join("release/sipnab_plugin_example.wasm");
    assert!(
        path.is_file(),
        "the build reported success but no artifact is at {}. That directory \
         comes from CARGO_TARGET_DIR when it is set (here: {:?}), otherwise \
         <manifest>/target — so a mismatch means this test is looking in the \
         wrong place, not that the build failed.",
        path.display(),
        std::env::var_os("CARGO_TARGET_DIR")
    );
    let copy = private_copy_path(&target_root)?;
    std::fs::copy(&path, &copy)?;
    drop(lock);
    Ok(copy)
}

/// Where this test process keeps its own copy of the artifact: a directory
/// in the target directory named by the process, under the artifact's own
/// file name (the host names a plugin by it), so no build in another process
/// can replace it while this one reads it.
fn private_copy_path(target_root: &std::path::Path) -> std::io::Result<PathBuf> {
    let dir = target_root
        .join("sipnab-plugin-example-copies")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join("sipnab_plugin_example.wasm"))
}

/// The artifact a test runs is its process's own copy, not the file cargo
/// re-links on every build, and it is a complete copy of that file.
#[test]
fn wasm_plugin_artifact_is_a_private_copy_of_the_build() -> Result<(), TestError> {
    let path = build_example()?;
    let built = PathBuf::from(plugin_target()?).join("release/sipnab_plugin_example.wasm");
    assert!(
        !path.ends_with(&built),
        "a test must not read the file other builds re-link: {}",
        path.display()
    );
    let bytes = std::fs::read(&path)?;
    assert_eq!(&bytes[..4], b"\0asm", "a wasm module: {}", path.display());
    Ok(())
}

/// One dialog in the shape `plugin_input_json` produces: answered, then a BYE
/// two seconds later.
fn short_call_input() -> String {
    serde_json::json!({
        "dialog": { "call_id": "short@example.com", "state": "Completed" },
        "messages": [
            { "index": 0, "is_request": true, "method": "INVITE", "status_code": null,
              "reason": null, "offset_ms": 0, "cseq_number": 1, "cseq_method": "INVITE",
              "headers": {} },
            { "index": 1, "is_request": false, "method": null, "status_code": 200,
              "reason": "OK", "offset_ms": 1000, "cseq_number": 1, "cseq_method": "INVITE",
              "headers": {} },
            { "index": 2, "is_request": true, "method": "BYE", "status_code": null,
              "reason": null, "offset_ms": 3000, "cseq_number": 2, "cseq_method": "BYE",
              "headers": {} }
        ]
    })
    .to_string()
}

/// Same call, torn down after a minute — a normal conversation.
///
/// Built from the same JSON value rather than by string-replacing the short
/// one. The first version patched `"offset_ms": 3000`, which `serde_json`
/// never emits — it writes `"offset_ms":3000` with no space — so the replace
/// silently did nothing and "normal call" was byte-identical to "short call".
/// The test still passed the case it was checking and proved nothing about the
/// case it was named for.
fn normal_call_input() -> Result<String, TestError> {
    let mut v: serde_json::Value = serde_json::from_str(&short_call_input())?;
    v["messages"][2]["offset_ms"] = serde_json::json!(61_000);
    Ok(v.to_string())
}

#[test]
fn wasm_plugin_documented_build_produces_a_plugin_this_host_accepts() -> Result<(), TestError> {
    let path = build_example()?;
    let plugin = Plugin::load(&path).map_err(|e| {
        format!("the example plugin must load in a stock host (ABI v{ABI_VERSION}): {e}")
    })?;
    assert_eq!(plugin.name(), "sipnab_plugin_example");
    Ok(())
}

#[test]
fn wasm_plugin_detects_a_short_answered_call_and_cites_its_evidence() -> Result<(), TestError> {
    let plugin = Plugin::load(build_example()?)?;
    let findings = plugin.analyze(&short_call_input())?;

    assert_eq!(findings.len(), 1, "expected one finding, got {findings:?}");
    let f = &findings[0];
    assert_eq!(f.id, "short-answered-call");
    // The answer and the BYE, which is what a reader needs to check the claim.
    assert_eq!(f.evidence, vec![1, 2]);
    assert!(
        f.summary.contains("2.0s"),
        "the summary must state the measured duration, got: {}",
        f.summary
    );
    // Attribution is the host's, from the file stem — never the plugin's own.
    assert_eq!(f.plugin, "sipnab_plugin_example");
    Ok(())
}

#[test]
fn wasm_plugin_stays_quiet_on_a_normal_length_call() -> Result<(), TestError> {
    let plugin = Plugin::load(build_example()?)?;
    let findings = plugin.analyze(&normal_call_input()?)?;
    assert!(
        findings.is_empty(),
        "a 60s call is not a short call; a detection that fires on healthy \
         traffic teaches the reader to ignore it: {findings:?}"
    );
    Ok(())
}

/// The example must survive input it did not expect, because a plugin that
/// traps on an odd dialog takes its findings out for every dialog like it.
#[test]
fn wasm_plugin_survives_unexpected_input() -> Result<(), TestError> {
    let plugin = Plugin::load(build_example()?)?;
    for weird in [
        "{}",
        r#"{"messages":[]}"#,
        r#"{"dialog":{},"messages":[{"index":0}]}"#,
        r#"{"messages":[{"index":0,"offset_ms":0,"status_code":200,"cseq_method":"INVITE","headers":{"X":"}{\"tricky\":1"}}]}"#,
    ] {
        let got = plugin.analyze(weird);
        assert!(
            got.is_ok(),
            "input {weird} produced {got:?}; a plugin must not trap on a shape \
             it did not anticipate"
        );
    }
    Ok(())
}

/// The `--plugin` flag itself, end to end through the binary.
///
/// The tests above drive the host API directly, which proves the ABI but not
/// the wiring. This runs the real binary against a real capture and asserts the
/// finding reaches `--json-dialogs` output — the path a user actually takes.
///
/// `sip-over-tcp.pcap` holds a call answered and torn down in 2.2s, which is
/// what the example detects.
#[test]
fn wasm_plugin_flag_puts_findings_in_json_dialogs_output() -> Result<(), TestError> {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let wasm = build_example()?;

    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(manifest)
        .args([
            "-N",
            "-I",
            "tests/pcap-samples/sip-over-tcp.pcap",
            "--json-dialogs",
            "--no-cli-print",
            "--quiet",
            "--plugin",
        ])
        .arg(&wasm)
        .output()?;
    assert!(
        out.status.success(),
        "sipnab --plugin exited {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout)?;
    let mut seen = 0;
    for line in stdout.lines().filter(|l| l.trim_start().starts_with('{')) {
        let v: serde_json::Value = serde_json::from_str(line)?;
        if let Some(findings) = v.get("plugin_findings").and_then(|f| f.as_array()) {
            for f in findings {
                assert_eq!(f["id"], "short-answered-call");
                assert_eq!(f["plugin"], "sipnab_plugin_example");
                assert!(
                    f["evidence"].as_array().is_some_and(|e| !e.is_empty()),
                    "a finding reaching the output must still cite evidence: {f}"
                );
                seen += 1;
            }
        }
    }
    assert_eq!(
        seen, 1,
        "expected exactly one short-call finding from this capture; got {seen}.\n{stdout}"
    );
    Ok(())
}

/// The text of `docs/plugins.md` under "## Check that it worked".
fn plugins_page_check() -> Result<&'static str, TestError> {
    let page = include_str!("../docs/plugins.md");
    let heading = "\n## Check that it worked\n";
    let at = page
        .find(heading)
        .ok_or("docs/plugins.md has no \"## Check that it worked\" section")?;
    let body = page.get(at + heading.len()..).ok_or("section start")?;
    let end = body.find("\n## ").unwrap_or(body.len());
    Ok(body.get(..end).ok_or("section end")?)
}

/// Runs the binary on `sip-proxy.pcap` with `--plugin plugin`, as the page's
/// check does, without `--quiet` so the log line of a load is printed.
fn page_check_run(plugin: &std::path::Path) -> Result<std::process::Output, TestError> {
    Ok(Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-N",
            "-I",
            "tests/pcap-samples/sip-proxy.pcap",
            "--json-dialogs",
            "--no-cli-print",
            "--plugin",
        ])
        .arg(plugin)
        .env("NO_COLOR", "1")
        .env("XDG_CONFIG_HOME", "/no-such-config-dir")
        .env_remove("SIPNAB_LOG")
        .output()?)
}

/// The check `docs/plugins.md` gives for a plugin that loaded: the log line,
/// exit status 0 and the finding's id.
#[test]
fn wasm_plugin_page_check_shows_the_load_line_and_the_finding() -> Result<(), TestError> {
    let check = plugins_page_check()?;
    let out = page_check_run(&build_example()?)?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "the page says a run whose plugins all loaded exits 0"
    );
    let log = String::from_utf8_lossy(&out.stderr);
    let line = "loaded plugin sipnab_plugin_example";
    assert!(log.contains(line), "no {line:?} in the log:\n{log}");
    assert!(
        check.contains(line),
        "the page's check no longer quotes {line:?}"
    );
    let stdout = String::from_utf8(out.stdout)?;
    let ids: Vec<String> = stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v.get("plugin_findings").cloned())
        .filter_map(|f| f.as_array().cloned())
        .flatten()
        .filter_map(|f| f["id"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        ids,
        vec!["short-answered-call".to_string()],
        "the page's check prints one finding id for this capture"
    );
    assert!(
        check.contains("```text\n\"short-answered-call\"\n```"),
        "the page's check no longer shows the id jq prints"
    );
    Ok(())
}

/// The other side of the page's check: a plugin that did not load leaves no
/// load line, and the run exits 1.
#[test]
fn wasm_plugin_page_check_tells_a_failed_load_apart() -> Result<(), TestError> {
    let check = plugins_page_check()?;
    let out = page_check_run(std::path::Path::new("/no-such-dir/absent.wasm"))?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "the page says a run with a plugin that did not load exits 1"
    );
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(
        !log.contains("loaded plugin"),
        "a plugin that did not load must not log a load:\n{log}"
    );
    assert!(
        check.contains("exits `1`"),
        "the page's check no longer states the exit status of a failed load"
    );
    Ok(())
}
