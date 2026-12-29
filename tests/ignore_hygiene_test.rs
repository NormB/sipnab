// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Every `#[ignore]`d test says why, and something runs it.
//!
//! An ignored test is skipped by every plain `cargo test`, the pre-commit hook
//! and CI's main suite included. That is fine while the test runs somewhere
//! else. It is a silent hole when nothing runs it: the test keeps compiling,
//! looks like coverage, and has not executed since the day it was written.
//!
//! Two rules, over every `#[ignore]` in `src/` and `tests/`:
//!
//! 1. **A reason.** `#[ignore = "needs tmux"]`, not a bare `#[ignore]`. libtest
//!    prints the reason beside the skip, so a reader of the output learns why
//!    without opening the file.
//! 2. **A runner.** One of:
//!    - a workflow under `.github/workflows/` passes `--ignored` (or
//!      `--include-ignored`) to a `--test` target that is the test's file, itself
//!      or in the part of a script that it runs (`scripts/mac-check.sh check`);
//!    - the test is a CHILD ROLE: its own file spawns it with `"--ignored"` and
//!      names it in a string literal, so the parent test runs it every time the
//!      suite runs;
//!    - it is listed in [`MANUAL_ONLY`] with the reason no CI runner can run it.
//!
//! The scan is a pure function over source text, driven by fixtures below
//! before it is pointed at the tree.

#![cfg(feature = "full")]

use std::path::{Path, PathBuf};

type TestError = Box<dyn std::error::Error>;

/// Ignored tests that no CI runner can execute, with the reason.
///
/// Each entry is `(file, test name, why no CI step runs it)`. An entry that
/// names no ignored test is itself a failure, so this list cannot outlive the
/// tests it excuses.
const MANUAL_ONLY: &[(&str, &str, &str)] = &[
    (
        "src/app/fleet_history.rs",
        "a_legs_question_over_a_million_records",
        "a measurement and not a check: it files 1,000,000 call records and prints \
         how long a question about a call's legs takes as release 0.5.300 read it \
         and through the key index, the figures docs/fleet-calls.md quotes. It takes about \
         a minute optimized. Run by hand with `cargo test --profile corpus --lib \
         --features fleet-store -- --ignored --nocapture \
         a_legs_question_over_a_million_records`.",
    ),
    (
        "src/tui/terminal_input.rs",
        "record_crossterm_events",
        "a recorder and not a check: it prints the events crossterm's own reader \
         gives for the input corpus, the table input_parse::CROSSTERM_0_29 holds, \
         which changes only when crossterm or the corpus does. Run by hand on \
         Linux with `cargo test --features tui --lib record_crossterm_events -- \
         --ignored --nocapture`, as CONTRIBUTING.md says.",
    ),
    (
        "src/capture/fanout.rs",
        "fanout_applies_to_an_open_pcap_handle",
        "opens a live AF_PACKET socket, which needs CAP_NET_RAW. The GitHub-hosted \
         runners run cargo as an unprivileged user, and the self-hosted aarch64 runner \
         runner in self-hosted-smoke.yml runs without sudo. Run by hand with \
         `sudo <test-binary> --ignored fanout_applies_to_an_open_pcap_handle`.",
    ),
    (
        "tests/fleet_history_test.rs",
        "edge_a_pass_of_the_binary_is_measured_for_a_fleet",
        "a measurement and not a check: it files a store of the size of a fleet and \
         prints how long a pass of the real `sipnab fleet verify` takes and what it \
         prints, which is a figure only in a release build on a named machine. Run by \
         hand with `cargo test --release --features full --test fleet_history_test \
         a_pass_of_the_binary_is_measured -- --ignored --nocapture`.",
    ),
];

/// One `#[ignore]` attribute found in a source file.
#[derive(Debug, PartialEq)]
struct Ignore {
    /// 1-based line of the attribute.
    line: usize,
    /// The test function the attribute applies to, when one follows it.
    test: Option<String>,
    /// The non-empty reason string, or `None` for a bare `#[ignore]`.
    reason: Option<String>,
}

/// Every `#[ignore]` attribute in `src`, with its reason and its test.
///
/// Only a line that STARTS with `#[ignore` counts, so a string literal or a
/// comment that mentions the attribute is not mistaken for one.
fn ignores_in(src: &str) -> Vec<Ignore> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim_start();
        if !line.starts_with("#[ignore") {
            continue;
        }
        let reason = line
            .strip_prefix("#[ignore")
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('='))
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('"'))
            .and_then(|rest| rest.split('"').next())
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(str::to_string);
        let test = lines[i + 1..].iter().map(|l| l.trim_start()).find_map(|l| {
            let l = l.strip_prefix("pub ").unwrap_or(l);
            let l = l.strip_prefix("async ").unwrap_or(l);
            let name = l.strip_prefix("fn ")?;
            let end = name
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(name.len());
            Some(name[..end].to_string())
        });
        out.push(Ignore {
            line: i + 1,
            test,
            reason,
        });
    }
    out
}

/// The `--test` targets a workflow runs with `--ignored` or
/// `--include-ignored`, as file stems.
fn ci_ignored_targets(workflow: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in workflow.lines() {
        if !(line.contains("--ignored") || line.contains("--include-ignored")) {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        for pair in words.windows(2) {
            if pair[0] == "--test" {
                out.push(pair[1].to_string());
            }
        }
    }
    out
}

/// The parts of scripts that a workflow runs, as `(script, part)`: `bash`, a
/// shell script of `scripts/`, and its first argument. A comment runs nothing.
fn script_parts(workflow: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in workflow.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        for w in words.windows(3) {
            if w[0] == "bash" && w[1].starts_with("scripts/") && w[1].ends_with(".sh") {
                out.push((w[1].to_string(), w[2].to_string()));
            }
        }
    }
    out
}

/// The commands of the shell function `part` in `script`, without its comments;
/// empty when there is no such function.
fn shell_function(script: &str, part: &str) -> String {
    let head = format!("{part}() {{");
    script
        .lines()
        .skip_while(|l| *l != head)
        .skip(1)
        .take_while(|l| *l != "}")
        .filter(|l| !l.trim_start().starts_with('#'))
        .fold(String::new(), |all, l| all + l + "\n")
}

/// Whether `file_src` spawns `test` itself as an `#[ignore]`d child role, by
/// its name or (a unit test in the lib's binary) by its module path.
fn is_self_spawned_child(file_src: &str, test: &str) -> bool {
    file_src.contains("\"--ignored\"")
        && (file_src.contains(&format!("\"{test}\"")) || file_src.contains(&format!("::{test}\"")))
}

/// Why one ignore in `rel` breaks a rule, or `None` when it is clean.
fn violation(
    rel: &str,
    file_src: &str,
    ig: &Ignore,
    ci_targets: &[String],
    manual: &[(&str, &str, &str)],
) -> Option<String> {
    let at = format!("{rel}:{}", ig.line);
    let Some(test) = &ig.test else {
        return Some(format!("{at}: `#[ignore]` with no test function after it"));
    };
    if ig.reason.is_none() {
        return Some(format!(
            "{at}: `{test}` has a bare `#[ignore]`. Write `#[ignore = \"why\"]`"
        ));
    }
    let stem = Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let run_by_ci = rel.starts_with("tests/") && ci_targets.iter().any(|t| t == stem);
    let manual_only = manual.iter().any(|(f, t, _)| *f == rel && t == test);
    if run_by_ci || manual_only || is_self_spawned_child(file_src, test) {
        None
    } else {
        Some(format!(
            "{at}: `{test}` is ignored and nothing runs it: no workflow, and no part \
             of a script that a workflow runs, passes `--ignored` to `--test {stem}`, \
             its file does not spawn it, and it is not in MANUAL_ONLY"
        ))
    }
}

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

/// Every `.rs` file under `dir`, recursively, as repo-relative paths.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "fixtures") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every workflow's `--ignored` targets, read off the real files, with those of
/// the script parts it runs.
fn tree_ci_targets() -> Result<Vec<String>, TestError> {
    let mut targets = Vec::new();
    let dir = repo().join(".github/workflows");
    for entry in std::fs::read_dir(&dir)?.flatten() {
        let text = std::fs::read_to_string(entry.path())?;
        targets.extend(ci_ignored_targets(&text));
        for (script, part) in script_parts(&text) {
            let script = std::fs::read_to_string(repo().join(script))?;
            targets.extend(ci_ignored_targets(&shell_function(&script, &part)));
        }
    }
    Ok(targets)
}

#[test]
fn the_scanner_reads_reasons_and_test_names() -> Result<(), TestError> {
    let src = "#[test]\n#[ignore = \"needs tmux\"]\nfn one() {}\n\n#[test]\n#[ignore] // slow\npub fn two() {}\n";
    assert_eq!(
        ignores_in(src),
        vec![
            Ignore {
                line: 2,
                test: Some("one".into()),
                reason: Some("needs tmux".into()),
            },
            Ignore {
                line: 6,
                test: Some("two".into()),
                reason: None,
            },
        ]
    );
    Ok(())
}

#[test]
fn an_empty_reason_is_no_reason() -> Result<(), TestError> {
    let src = "#[ignore = \"  \"]\nfn blank() {}\n";
    assert_eq!(ignores_in(src)[0].reason, None);
    Ok(())
}

#[test]
fn a_mention_in_a_string_or_comment_is_not_an_attribute() -> Result<(), TestError> {
    let src = "let s = \"#[ignore]\";\n// #[ignore] is how\n/// `#[ignore]`d child\nfn f() {}\n";
    assert!(ignores_in(src).is_empty());
    Ok(())
}

#[test]
fn ci_targets_come_only_from_ignored_invocations() -> Result<(), TestError> {
    let wf = "      run: |\n          cargo test --features tui --test tui_e2e_test -- --ignored\n          cargo test --test plain_test\n          cargo test --test inc_test -- --include-ignored\n";
    assert_eq!(ci_ignored_targets(wf), vec!["tui_e2e_test", "inc_test"]);
    Ok(())
}

/// GIVEN a script with two parts, each with an ignored test
/// WHEN a workflow runs one part, or names it only in a comment
/// THEN that part's test alone has a runner, and none has in the second case.
#[test]
fn a_script_gives_a_runner_only_to_the_part_a_workflow_runs() -> Result<(), TestError> {
    let script = "one() {\n\tcargo test --test a_test -- --ignored\n\t# cargo test --test c_test -- --ignored\n}\n\ntwo() {\n\tcargo test --test b_test -- --ignored\n}\n";
    let targets = |workflow: &str| -> Vec<String> {
        script_parts(workflow)
            .iter()
            .flat_map(|(_, part)| ci_ignored_targets(&shell_function(script, part)))
            .collect()
    };
    assert_eq!(
        targets("        run: bash scripts/mac-check.sh one\n"),
        vec!["a_test"],
        "only the part that the workflow runs counts"
    );
    for nothing in [
        "      # bash scripts/mac-check.sh one\n",
        "        run: bash scripts/mac-check.sh three\n",
        "        run: bash scripts/mac-check.sh\n",
    ] {
        assert!(targets(nothing).is_empty(), "{nothing:?} runs no part");
    }
    Ok(())
}

#[test]
fn a_bare_ignore_is_refused_even_when_ci_runs_it() -> Result<(), TestError> {
    let src = "#[ignore]\nfn e2e() {}\n";
    let ig = &ignores_in(src)[0];
    let v = violation("tests/e2e_test.rs", src, ig, &["e2e_test".into()], &[]);
    assert!(v.is_some_and(|m| m.contains("bare")));
    Ok(())
}

#[test]
fn an_ignore_nothing_runs_is_refused() -> Result<(), TestError> {
    let src = "#[ignore = \"needs root\"]\nfn orphan() {}\n";
    let ig = &ignores_in(src)[0];
    assert!(violation("tests/x_test.rs", src, ig, &["other_test".into()], &[]).is_some());
    // A `src/` unit test is not covered by a `--test` target of the same stem.
    assert!(violation("src/x_test.rs", src, ig, &["x_test".into()], &[]).is_some());
    Ok(())
}

#[test]
fn each_runner_clears_a_reasoned_ignore() -> Result<(), TestError> {
    let src = "#[ignore = \"child\"]\nfn role() {}\n";
    let ig = &ignores_in(src)[0];
    assert_eq!(
        violation("tests/a_test.rs", src, ig, &["a_test".into()], &[]),
        None
    );
    assert_eq!(
        violation(
            "tests/a_test.rs",
            src,
            ig,
            &[],
            &[("tests/a_test.rs", "role", "manual")]
        ),
        None
    );
    let spawner = format!("{src}run(\"role\");\ncmd.args([\"--exact\", \"--ignored\"]);\n");
    assert_eq!(violation("tests/a_test.rs", &spawner, ig, &[], &[]), None);
    Ok(())
}

/// A unit test's child role is spawned by its full module path, which is
/// the name `--exact` matches in the lib's test binary.
#[test]
fn a_child_role_spawned_by_its_module_path_is_run() -> Result<(), TestError> {
    let src = "#[ignore = \"child\"]\nfn role() {}\n";
    let ig = &ignores_in(src)[0];
    let spawner =
        format!("{src}cmd.args([\"--exact\", \"app::x::tests::role\", \"--ignored\"]);\n");
    assert_eq!(
        violation("src/app/x.rs", &spawner, ig, &[], &[]),
        None,
        "the role is spawned by its path"
    );
    let other =
        format!("{src}cmd.args([\"--exact\", \"app::x::tests::my_role\", \"--ignored\"]);\n");
    assert!(
        violation("src/app/x.rs", &other, ig, &[], &[]).is_some(),
        "a path that ends in another name does not run this role"
    );
    Ok(())
}

#[test]
fn every_ignore_in_the_tree_has_a_reason_and_a_runner() -> Result<(), TestError> {
    let root = repo();
    let ci = tree_ci_targets()?;
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    files.sort();

    let mut seen = 0usize;
    let mut problems = Vec::new();
    let mut ignored_tests = Vec::new();
    for path in &files {
        let src = std::fs::read_to_string(path)?;
        let rel = path
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        for ig in ignores_in(&src) {
            seen += 1;
            if let Some(t) = &ig.test {
                ignored_tests.push((rel.clone(), t.clone()));
            }
            problems.extend(violation(&rel, &src, &ig, &ci, MANUAL_ONLY));
        }
    }
    // The scanner found the tree's ignores rather than nothing: there are
    // dozens of child roles alone.
    assert!(
        seen >= 20,
        "found only {seen} #[ignore] attributes; the scan is broken"
    );

    for (file, test, why) in MANUAL_ONLY {
        assert!(
            !why.trim().is_empty(),
            "MANUAL_ONLY {file}::{test} has no reason"
        );
        if !ignored_tests.iter().any(|(f, t)| f == file && t == test) {
            problems.push(format!(
                "MANUAL_ONLY names {file}::{test}, which is not an ignored test"
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "{} ignore problem(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
    Ok(())
}
