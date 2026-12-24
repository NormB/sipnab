// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A unit test that captures logs goes through ONE helper.
//!
//! `tracing` caches, per call site and for the whole process, whether any
//! subscriber wants that call site's events. `with_default` installs a
//! subscriber for one thread only. When another test thread, running with no
//! subscriber, reaches a call site first, the cached answer can be "nobody",
//! and the capturing test then misses an event it asserted on. That is how
//! `a_relay_that_is_down_is_reported_once_not_once_per_stream` failed in CI's
//! `native,hep,api,mcp,mcp-http` leg on 2026-09-22: the first line of the run
//! arrived, the closing line did not, and the test passed every time it ran
//! alone.
//!
//! `test_utils::capture_logs` keeps a second dispatcher registered for the
//! whole run, which turns off tracing-core's one-dispatcher shortcut (the
//! shortcut asks only the registering thread, and a thread with no subscriber
//! answers "never"), and it rebuilds the cache after installing its
//! subscriber. The unit test
//! `capture_logs_sees_a_call_site_another_thread_registered_first` in
//! `src/test_utils.rs` drives the race deterministically when run alone. What
//! this file holds is the rule: no unit test calls `with_default` itself, so
//! there is one place the fix lives.

#![cfg(feature = "full")]

use std::path::{Path, PathBuf};

/// The one file allowed to call `with_default`: the helper.
const HELPER: &str = "src/test_utils.rs";

/// A subscriber that keeps nothing: a call with it silences and captures no
/// log, so no event can be missing from what it returns.
const SILENCE: &str = "subscriber::with_default(tracing::subscriber::NoSubscriber";

/// Every `path:line` in `files` that calls `tracing::subscriber::with_default`
/// outside the helper, to capture. Pure, so both directions are driven from
/// fixtures.
fn raw_calls(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (path, text) in files {
        if path == HELPER {
            continue;
        }
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("subscriber::with_default(") && !code.contains(SILENCE) {
                out.push(format!("{path}:{}", n + 1));
            }
        }
    }
    out
}

fn rust_files(root: &Path, dir: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![root.join(dir)];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, std::fs::read_to_string(&p).unwrap_or_default()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn the_scan_finds_a_raw_call_and_spares_the_helper_and_comments() {
    let files = vec![
        (
            "src/a.rs".to_owned(),
            "fn t() {\n    tracing::subscriber::with_default(sub, f);\n}\n".to_owned(),
        ),
        (
            HELPER.to_owned(),
            "tracing::subscriber::with_default(sub, f);\n".to_owned(),
        ),
        (
            "src/c.rs".to_owned(),
            format!("tracing::{SILENCE}::default(), f);\n"),
        ),
        (
            "src/b.rs".to_owned(),
            "// never call tracing::subscriber::with_default( directly\n".to_owned(),
        ),
    ];
    assert_eq!(raw_calls(&files), vec!["src/a.rs:2".to_owned()]);
}

#[test]
fn unit_tests_capture_logs_through_the_one_helper() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let files = rust_files(&root, "src");
    assert!(
        files.iter().any(|(p, _)| p == HELPER),
        "{HELPER} is missing; the scan is reading the wrong tree"
    );
    let raw = raw_calls(&files);
    assert!(
        raw.is_empty(),
        "these call `with_default` themselves, and can miss events another \
         test thread's cached call-site interest hides. Use \
         `crate::test_utils::capture_logs` instead:\n  {}",
        raw.join("\n  ")
    );
}
