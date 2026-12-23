// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Branch protection on `main` must match what this repository CLAIMS it is.
//!
//! GATE2 was closed by hand on 2026-08-23 by turning `enforce_admins` on, and
//! was reopened on 2026-08-26 when the API reported it off again. Nothing
//! noticed in between. It was turned on again on 2026-09-29, for the OpenSSF
//! Baseline control that asks for direct pushes to `main` to be prevented. A setting fixed by hand, with no gate holding it, is a
//! setting that reverts silently — and the cost is specific: the settings page
//! and `docs/internals/build-ci-release.md` go on describing a guarantee that
//! stopped existing, so a reader who checks the documentation is misled by it
//! rather than informed.
//!
//! This file does NOT assert that protection is enforced. That is a decision
//! about how the repository is worked, not a fact about the code, and it is
//! recorded in the backlog under GATE2. What this file asserts is that the
//! declared state and the real state are the SAME state, whichever one is
//! chosen. Flipping `enforce_admins` in the GitHub UI without touching the
//! documentation fails this test; so does editing the documentation to claim a
//! protection the API does not report.

#[path = "../src/test_prereq.rs"]
mod test_prereq;

use std::process::Command;

/// The error a test returns: any error, boxed, so `?` works on I/O,
/// parse and JSON errors alike.
type TestError = Box<dyn std::error::Error>;

/// What this repository currently declares about `main`, in ONE place.
///
/// Changing protection means changing this constant and the prose in
/// `docs/internals/build-ci-release.md` together. The failure messages below
/// name both, because a gate whose fixer is ambiguous gets worked around.
const DECLARED_ENFORCE_ADMINS: bool = true;
const DECLARED_REQUIRES_PULL_REQUEST: bool = true;
const DECLARED_STATUS_CHECK: &str = "CI success";
const DECLARED_SIGN_OFF_CHECK: &str = "DCO";
/// The status the retired CLA posted; main must no longer require it.
const RETIRED_CLA_CHECK: &str = "license/cla";

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

fn read(rel: &str) -> Result<String, TestError> {
    Ok(std::fs::read_to_string(repo().join(rel)).map_err(|e| format!("cannot read {rel}: {e}"))?)
}

/// What GitHub reports about `main`.
struct Protection {
    /// The required checks hold administrators too, which is what the
    /// `enforce_admins` switch sets.
    enforce_admins: bool,
    /// The required status checks.
    contexts: Vec<String>,
    /// A change needs a pull request.
    requires_pull_request: bool,
}

/// The answer to `gh api ARGS`, or `None` when `gh` cannot give one.
fn gh_api(args: &[&str]) -> Option<serde_json::Value> {
    let out = Command::new("gh")
        .arg("api")
        .args(args)
        .current_dir(repo())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

/// The live protection, or `None` when `gh` genuinely cannot answer.
///
/// Read from the two places that answer any reader. The protection endpoint
/// itself answers only an administrator's token, which CI's jobs do not have.
fn live_protection() -> Option<Protection> {
    let branch = gh_api(&["repos/NormB/sipnab/branches/main"])?;
    let checks = &branch["protection"]["required_status_checks"];
    let rule = gh_api(&[
        "graphql",
        "-f",
        "query={repository(owner:\"NormB\",name:\"sipnab\"){ref(qualifiedName:\"refs/heads/main\")\
         {refUpdateRule{requiredApprovingReviewCount}}}}",
    ])?;
    let reviews = rule.pointer("/data/repository/ref/refUpdateRule/requiredApprovingReviewCount");
    Some(Protection {
        enforce_admins: checks["enforcement_level"] == "everyone",
        contexts: checks["contexts"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        // A number, zero included, when a pull request is required.
        requires_pull_request: reviews.is_some_and(serde_json::Value::is_u64),
    })
}

/// Prove `gh` cannot answer, rather than skipping quietly.
fn why_gh_cannot_answer() -> String {
    match Command::new("gh").arg("--version").output() {
        Err(e) => format!("gh is not installed ({e})"),
        Ok(o) if !o.status.success() => "gh exits non-zero".to_string(),
        Ok(_) => "gh works but cannot read main's protection (no token or \
                  no network)"
            .to_string(),
    }
}

/// The live protection, or `None` for a skip decided by
/// `src/test_prereq.rs` when `gh` cannot read it.
///
/// # Errors
/// Where `SIPNAB_REQUIRE_PREREQS` names `gh` and it cannot answer.
fn protection_or_skip() -> Result<Option<Protection>, test_prereq::PrereqError> {
    test_prereq::check(
        "gh",
        test_prereq::Need::Optional(
            "reading the live protection needs gh with a token and the network; \
             the suite does not have them everywhere.",
        ),
        live_protection().ok_or_else(why_gh_cannot_answer),
    )
}

/// 1. The live `enforce_admins` matches what this repository declares.
#[test]
fn the_enforce_admins_switch_matches_what_the_repository_declares() -> Result<(), TestError> {
    let Some(p) = protection_or_skip()? else {
        return Ok(());
    };
    let live = p.enforce_admins;
    assert_eq!(
        live, DECLARED_ENFORCE_ADMINS,
        "`enforce_admins` on main is {live}, but this repository declares \
         {DECLARED_ENFORCE_ADMINS}. This exact drift is GATE2: the switch was \
         turned on by hand on 2026-08-23 and was off again by 2026-08-26 with \
         nothing reporting it. Change BOTH or neither:\n  \
         - DECLARED_ENFORCE_ADMINS in tests/branch_protection_drift_test.rs\n  \
         - the protection section of docs/internals/build-ci-release.md\n  \
         - the GATE2 entry in docs/design/backlog.md, which records WHY"
    );
    Ok(())
}

/// 2. The required status check is still the one the release flow depends on.
#[test]
fn the_required_status_check_is_still_the_aggregate_ci_gate() -> Result<(), TestError> {
    let Some(p) = protection_or_skip()? else {
        return Ok(());
    };
    let contexts = p.contexts;
    assert!(
        contexts.iter().any(|c| c == DECLARED_STATUS_CHECK),
        "main no longer requires the `{DECLARED_STATUS_CHECK}` check; it \
         requires {contexts:?}. `CI success` is the aggregate job every other \
         CI job feeds, so dropping it silently removes the only check that \
         speaks for the whole matrix."
    );
    Ok(())
}

/// 3. The pull-request requirement matches what is declared.
#[test]
fn the_pull_request_requirement_matches_what_is_declared() -> Result<(), TestError> {
    let Some(p) = protection_or_skip()? else {
        return Ok(());
    };
    let live = p.requires_pull_request;
    assert_eq!(
        live,
        DECLARED_REQUIRES_PULL_REQUEST,
        "main {} a pull request, but this repository declares that it {}. A \
         required status check cannot gate a DIRECT push — the push creates \
         the commit and its status together, so the check has nothing to run \
         against in time. Removing the pull-request requirement therefore \
         removes the only thing that gives `{DECLARED_STATUS_CHECK}` something \
         to gate.",
        if live { "requires" } else { "does not require" },
        if DECLARED_REQUIRES_PULL_REQUEST {
            "does"
        } else {
            "does not"
        }
    );
    Ok(())
}

/// 4. The documentation states the same `enforce_admins` value as the constant.
///
/// Without this, the two halves of the declaration drift from each other and
/// the test above keeps passing while the page a reader consults is wrong.
#[test]
fn the_documentation_states_the_same_enforce_admins_value() -> Result<(), TestError> {
    let doc = read("docs/internals/build-ci-release.md")?;
    assert!(
        doc.contains("enforce_admins"),
        "docs/internals/build-ci-release.md no longer mentions \
         `enforce_admins`. It is the switch that decides whether any other \
         protection setting means anything, so a page describing this \
         repository's gates without it describes gates that may all be \
         advisory."
    );
    // The page must say which way the switch is set, in a form a reader cannot
    // misread. Both spellings below are assertions of state, not prose about
    // the setting in general.
    let says_off = doc.contains("`enforce_admins` is OFF")
        || doc.contains("`enforce_admins.enabled` **false**");
    let says_on =
        doc.contains("`enforce_admins` is ON") || doc.contains("`enforce_admins.enabled` **true**");
    assert!(
        says_off || says_on,
        "docs/internals/build-ci-release.md mentions `enforce_admins` without \
         stating whether it is on or off. Say it in one of the forms this gate \
         recognizes, so the claim stays checkable:\n  \
         \"`enforce_admins` is OFF\" / \"`enforce_admins` is ON\""
    );
    assert!(
        !(says_off && says_on),
        "docs/internals/build-ci-release.md states BOTH that `enforce_admins` \
         is on and that it is off. One of them is a leftover from the \
         2026-08-23 change or the 2026-08-26 revert; delete the stale one."
    );
    assert_eq!(
        says_on,
        !DECLARED_ENFORCE_ADMINS as u8 == 0,
        "the documentation and DECLARED_ENFORCE_ADMINS disagree: the page says \
         `enforce_admins` is {}, the constant says {DECLARED_ENFORCE_ADMINS}. \
         These are the two halves of one declaration and must move together.",
        if says_on { "ON" } else { "OFF" }
    );
    Ok(())
}

/// 5. The `DCO` sign-off check is required, the retired `license/cla` is not,
///    and the docs say so.
///
/// OpenSSF Baseline LE-01.01 asks that every contributor assert they may
/// contribute. Until the switch to the Developer Certificate of Origin, CLA
/// Assistant's `license/cla` was that assertion and was required on `main`
/// from 2026-09-29. Now the `DCO` job in .github/workflows/pr-text.yml is, and
/// the CLA is retired (owner decisions (i) and (iii), 2026-11-18).
#[test]
fn the_sign_off_check_is_required_and_documented_as_required() -> Result<(), TestError> {
    for rel in ["MAINTAINERS.md", "CONTRIBUTING.md"] {
        let doc = read(rel)?;
        assert!(
            doc.contains(&format!("`{DECLARED_SIGN_OFF_CHECK}`")),
            "{rel} does not name the required `{DECLARED_SIGN_OFF_CHECK}` check"
        );
        assert!(
            !doc.contains("does not require the `DCO` check yet")
                && !doc.contains("requires `CI success` and `license/cla`"),
            "{rel} still describes the CLA as required or the `DCO` check as \
             advisory, but main requires `{DECLARED_SIGN_OFF_CHECK}` in place of \
             `{RETIRED_CLA_CHECK}`"
        );
    }
    let Some(p) = protection_or_skip()? else {
        return Ok(());
    };
    let contexts = p.contexts;
    assert!(
        contexts.iter().any(|c| c == DECLARED_SIGN_OFF_CHECK),
        "main does not require `{DECLARED_SIGN_OFF_CHECK}` (it requires {contexts:?}), \
         but MAINTAINERS.md and CONTRIBUTING.md describe it as required"
    );
    assert!(
        !contexts.iter().any(|c| c == RETIRED_CLA_CHECK),
        "main still requires the retired `{RETIRED_CLA_CHECK}` (it requires \
         {contexts:?}), but MAINTAINERS.md and CONTRIBUTING.md say the CLA is retired"
    );
    Ok(())
}
