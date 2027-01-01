// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Gates owed for a bulk text edit that damaged what it was not aiming at.
//!
//! # The failures these exist for
//!
//! A repository-wide rename was applied with regular expressions, three times,
//! and each attempt broke something outside its intent:
//!
//! 1. `\(\)` — meant to tidy the empty parentheses left behind by deleting a
//!    parenthetical — stripped the call parens off **every function-call form in
//!    the changelog**. `explain_response_code()` became `explain_response_code`,
//!    which is exactly the distinction [`mcp::since`] exists to preserve: the
//!    former is a fix to the function, the latter is the release that shipped
//!    the tool. One unit test caught one instance of it.
//!
//! 2. ` +\)` — meant to close up the space before a closing paren — dedented
//!    closing parens in unrelated JavaScript and SCSS.
//!
//! 3. The rename itself rewrote the names **inside URLs**, producing nine
//!    404s. Covered in `doc_link_hygiene_test`.
//!
//! The common shape is a substitution with no idea what it is inside. None of
//! it was caught by review; two of three were caught by machines, and the third
//! by an audit of my own diff. These gates make the invariants explicit so the
//! next bulk edit is checked rather than trusted.

use std::path::PathBuf;
use std::process::Command;

#[path = "../src/test_prereq.rs"]
mod test_prereq;

type TestError = Box<dyn std::error::Error>;

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

// ── 1. The changelog's function-call forms ──────────────────────────────────

/// Every tool must still resolve to the release that added it.
///
/// `mcp::since` pins ONE pair by name. That is the pair that happened to be
/// known when the rule was written, and a bulk edit does not damage one entry —
/// it damages all of them. This asks the same question of the whole surface.
///
/// Gated on the item rather than the file: the other gates here read the
/// changelog, the workflows and the site's JavaScript, none of which need a
/// feature, and they must keep running in every combination the matrix builds.
#[cfg(feature = "mcp")]
#[test]
fn every_registered_tool_resolves_a_since_version() -> Result<(), TestError> {
    let versions = sipnab::mcp::since::versions();
    assert!(
        versions.len() > 20,
        "only {} tools resolved a since-version; the changelog index is not \
         reading what it thinks it is",
        versions.len()
    );
    for (tool, ver) in versions {
        // "Unreleased" is a legitimate answer: a tool named in the pending
        // section has shipped in no release yet, and saying so is the point.
        let released =
            ver.split('.').count() == 3 && ver.split('.').all(|p| p.parse::<u32>().is_ok());
        assert!(
            released || ver == "Unreleased",
            "{tool} resolved to {ver:?}, which is neither a version nor Unreleased"
        );
    }
    Ok(())
}

/// The changelog still holds the function form the `\(\)` edit stripped.
///
/// This is the invariant `\(\)` destroyed, stated on the instance it hit:
/// `explain_response_code()` (0.5.68, the function) must keep its parentheses,
/// or `since_version` answers 0.5.68 for the tool that shipped in 0.5.70.
///
/// It used to be a floor of more than 50 `()` spans. The outline rewrite of
/// the released sections removes function names on purpose (format rule 3), so
/// a count measures that rewrite rather than an edit's damage. The whole
/// surface is pinned instead: `every_tool_keeps_its_recorded_first_release` in
/// `tests/mcp_since_version_test.rs` records each tool's first release, and
/// `scripts/check-changelog-merge.py` refuses any change to the released part
/// that does not move `.config/changelog-released.sha256`.
#[test]
fn the_changelog_still_distinguishes_a_function_from_a_tool() -> Result<(), TestError> {
    let text = std::fs::read_to_string(repo().join("CHANGELOG.md"))
        .map_err(|e| format!("CHANGELOG.md: {e}"))?;
    assert!(
        text.contains("`explain_response_code()`"),
        "CHANGELOG.md no longer holds `explain_response_code()` in call form. An \
         edit has stripped the parentheses that separate `name()` (the function) \
         from `name` (the tool), which is the pair mcp::since reads"
    );
    Ok(())
}

// ── 2. Web assets a text pass has no business reformatting ──────────────────

fn site_js() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let dir = repo().join("website/static/js");
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("js") {
                out.push(p);
            }
        }
    }
    out
}

/// The site's JavaScript must still parse.
///
/// A prose pass that reaches into `website/static/js` is a prose pass that has
/// gone wrong, and the damage is invisible to every other gate here: Rust
/// formatting does not see it, Vale does not read it, and the site build will
/// happily copy a broken file to `public/`.
#[test]
fn the_sites_javascript_parses() -> Result<(), TestError> {
    let files = site_js();
    let probe = match Command::new("node").arg("--version").output() {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("`node --version` did not start: {e}")),
    };
    if !test_prereq::present(
        "node",
        test_prereq::Need::Optional(
            "Node.js is needed only for the site's JavaScript; CI's Linux runners install it.",
        ),
        probe,
    ) {
        return Ok(());
    }
    let mut broken = Vec::new();
    for f in &files {
        let out = Command::new("node")
            .arg("--check")
            .arg(f)
            .output()
            .map_err(|e| format!("node --check: {e}"))?;
        if !out.status.success() {
            broken.push(format!(
                "{}: {}",
                f.file_name().unwrap_or_default().to_string_lossy(),
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .next()
                    .unwrap_or("")
            ));
        }
    }
    assert!(
        broken.is_empty(),
        "site JavaScript does not parse:\n  {}",
        broken.join("\n  ")
    );
    Ok(())
}

/// POSITIVE CONTROL for the check above: it must be looking at real files.
#[test]
fn the_javascript_checker_has_files_to_check() -> Result<(), TestError> {
    let files = site_js();
    assert!(
        files.len() >= 3,
        "only {} JavaScript file(s) found under website/static/js; the parse \
         check above is passing over nothing",
        files.len()
    );
    Ok(())
}

// ── 3. Reporting a subset as the whole ──────────────────────────────────────

/// Every workflow in `.github/workflows` must be known to this test.
///
/// Owed for a different failure in the same session: after a push I read ONE
/// workflow's result and reported the repository green. Eight run here, and two
/// of them were failing at that moment. Reading `--limit 1` and calling it the
/// state is the same error as sampling one file and calling it the tree.
///
/// A list that must be updated when a workflow is added is the cheapest
/// possible reminder that the set is bigger than one.
#[test]
fn the_full_workflow_set_is_accounted_for() -> Result<(), TestError> {
    // Read from the directory, not from memory. Guessing this list is how the
    // original mistake was made in the first place.
    const KNOWN: &[&str] = &[
        "bench.yml",
        "binary-size.yml",
        "ci.yml",
        "ci-extended.yml",
        "ci-full.yml",
        "contract.yml",
        "cert-expiry.yml",
        "clusterfuzzlite.yml",
        "codeql.yml",
        "docker.yml",
        "fuzz.yml",
        "links.yml",
        "macos.yml",
        "macos-part.yml",
        "memcheck.yml",
        "mutants.yml",
        "osv-scanner.yml",
        "pages.yml",
        "pr-closed.yml",
        "pr-text.yml",
        "proofs.yml",
        "quality.yml",
        "release.yml",
        "reproducible.yml",
        "rerun-not-acquired.yml",
        "sanitizers.yml",
        "scorecard.yml",
        "self-hosted-smoke.yml",
        "wiki-sync.yml",
    ];
    let dir = repo().join(".github/workflows");
    let mut found: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| format!("workflows directory: {e}"))?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".yml") || n.ends_with(".yaml"))
        .collect();
    found.sort();
    assert!(
        found.len() >= 5,
        "only {} workflow(s) found; this gate is reading the wrong directory",
        found.len()
    );
    let unknown: Vec<&String> = found
        .iter()
        .filter(|n| !KNOWN.contains(&n.as_str()))
        .collect();
    assert!(
        unknown.is_empty(),
        "workflow(s) not in this list: {unknown:?}. Add them here, and remember \
         that checking one workflow's result is not checking the repository's"
    );
    Ok(())
}

/// The count is the thing that gets forgotten, so it is asserted separately.
#[test]
fn more_than_one_workflow_gates_this_repository() -> Result<(), TestError> {
    let dir = repo().join(".github/workflows");
    let n = std::fs::read_dir(&dir)
        .map_err(|e| format!("workflows directory: {e}"))?
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.ends_with(".yml") || n.ends_with(".yaml")
        })
        .count();
    assert!(
        n > 1,
        "expected several workflows; found {n}. If this ever becomes 1, the \
         habit of reading a single result stops being wrong -- until it is again"
    );
    Ok(())
}
