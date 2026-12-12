// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Gate logic, driven through states this repository is not currently in.
//!
//! # The defect this file exists for
//!
//! Writing the delivery gates, I put their decision logic inline, reading git
//! and the filesystem. It looked tested — the gates ran, the suite was green,
//! and I had mutation-tested them. Then two mutations SURVIVED:
//!
//! - deleting the check that the site actually names the newest tag, and
//! - making an empty changeset count as advertising a release.
//!
//! Both survived for the same reason, and it is not that the tests were lazy.
//! **This tree cannot reach those branches.** The changeset since the newest
//! tag is never empty here, and `published_version` already equals that tag,
//! so removing either check changed nothing any test could observe. The logic
//! was not under-tested by oversight; it was *untestable in place*.
//!
//! That is the failure class: **a gate whose logic can only run in one state
//! is a gate whose logic is mostly untested, and it looks healthy the entire
//! time.** It is the same shape as a scanner that matches nothing agreeing
//! with any tree, and as a monitor whose silence reads as calm.
//!
//! # What this file does about it
//!
//! Every function under test takes its inputs as arguments and touches nothing
//! global, so each one can be asked about states that do not exist here: an
//! empty changeset, a site left a release behind, a burst shorter than a
//! debounce window. The cases below walk the full truth table of each input
//! dimension rather than the one row this checkout happens to occupy.
//!
//! Exercising it that way immediately found a real hole. The path rule used
//! `starts_with` for every entry, so `docs/install.md.bak`,
//! `CHANGELOG.md.orig`, `website/config.toml.tmp` and `website/config.tomlx`
//! were all treated as release advertisements — meaning a commit carrying one
//! of those beside real work would have skipped every delivery gate. Nothing
//! in the live tree produces such a name, which is exactly why no test that
//! only observed the tree could have found it.

#![cfg(feature = "full")]

#[path = "support/release_logic.rs"]
mod release_logic;

use release_logic::{
    ADVERTISEMENT_PATHS, LOAD_VERIFICATION_RECORD, MAX_UNRELEASED_COMMITS, advertisement_path,
    debounce_ceiling, dependency_path, is_advertisement, is_advertisement_beside_dependency_bumps,
    is_dependency_bump, parse_version, unreleased_accumulation, unreleased_section,
};

/// Any error, boxed, so `?` works on every error type alike.
type TestError = Box<dyn std::error::Error>;

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

/// A version triple standing in for "the newest tag", chosen so the tests do
/// not depend on what this checkout is tagged at.
const TAG: (u32, u32, u32) = (0, 5, 131);

/// Advertisement files, as a changeset.
fn ads() -> Vec<String> {
    vec!["website/config.toml".into(), "docs/install.md".into()]
}

// ── A. `is_advertisement`: the full truth table ─────────────────────

/// An empty changeset advertises nothing.
///
/// The branch a mutation survived in, because this tree never has one.
#[test]
fn an_empty_changeset_is_not_an_advertisement() -> Result<(), TestError> {
    assert!(
        !is_advertisement(&[], TAG, TAG),
        "returning true for an empty changeset would exempt the case where \
         git reported nothing at all — the same error as reading 'cannot \
         look' as 'nothing to see'"
    );
    Ok(())
}

/// The site config alone, with the site naming the tag, is the release's
/// second phase.
#[test]
fn the_site_config_alone_is_an_advertisement() -> Result<(), TestError> {
    assert!(is_advertisement(
        &["website/config.toml".to_string()],
        TAG,
        TAG
    ));
    Ok(())
}

/// The install page alone likewise.
#[test]
fn the_install_page_alone_is_an_advertisement() -> Result<(), TestError> {
    assert!(is_advertisement(&["docs/install.md".to_string()], TAG, TAG));
    Ok(())
}

/// Every advertisement path together is still an advertisement.
#[test]
fn all_advertisement_paths_together_are_an_advertisement() -> Result<(), TestError> {
    let changed: Vec<String> = vec![
        "website/config.toml".into(),
        "docs/install.md".into(),
        "website/content/docs/install.md".into(),
        "website/static/llms.txt".into(),
        "CHANGELOG.md".into(),
    ];
    assert!(is_advertisement(&changed, TAG, TAG));
    Ok(())
}

/// One source file makes it ordinary work.
#[test]
fn a_source_file_in_the_changeset_is_never_an_advertisement() -> Result<(), TestError> {
    let mut changed = ads();
    changed.push("src/main.rs".into());
    assert!(
        !is_advertisement(&changed, TAG, TAG),
        "a changeset containing code is never merely an advertisement"
    );
    Ok(())
}

/// So does one test file.
#[test]
fn a_test_file_in_the_changeset_is_never_an_advertisement() -> Result<(), TestError> {
    let mut changed = ads();
    changed.push("tests/release_delivery_test.rs".into());
    assert!(!is_advertisement(&changed, TAG, TAG));
    Ok(())
}

/// And the manifest, which is how a version bump would sneak through.
#[test]
fn the_manifest_in_the_changeset_is_never_an_advertisement() -> Result<(), TestError> {
    let mut changed = ads();
    changed.push("Cargo.toml".into());
    assert!(
        !is_advertisement(&changed, TAG, TAG),
        "Cargo.toml carries the crate version; exempting it would let a bump \
         ship undeclared"
    );
    Ok(())
}

/// A site left behind the newest tag is not advertising it.
///
/// The other branch a mutation survived in: here `published` already equals
/// the tag, so deleting the comparison changed nothing observable.
#[test]
fn a_site_a_release_behind_is_not_advertising_the_tag() -> Result<(), TestError> {
    let behind = (TAG.0, TAG.1, TAG.2 - 1);
    assert!(
        !is_advertisement(&ads(), behind, TAG),
        "touching the advertisement files while the site still names \
         {behind:?} against a newest tag of {TAG:?} is ordinary work in the \
         release flow's clothes"
    );
    Ok(())
}

/// A site ahead of the newest tag is not advertising it either.
#[test]
fn a_site_ahead_of_the_newest_tag_is_not_advertising_it() -> Result<(), TestError> {
    let ahead = (TAG.0, TAG.1, TAG.2 + 1);
    assert!(
        !is_advertisement(&ads(), ahead, TAG),
        "the site naming a version with no tag is a different fault, not an \
         advertisement"
    );
    Ok(())
}

/// Names that merely BEGIN with an advertisement file are not advertisements.
///
/// The hole this file found. Every one of these was exempt under the original
/// `starts_with` rule, and none of them can occur in the live tree — which is
/// precisely why observing the tree could never have caught it.
#[test]
fn a_name_that_merely_begins_with_an_advertisement_file_is_rejected() -> Result<(), TestError> {
    for trap in [
        "docs/install.md.bak",
        "docs/install.md~",
        "CHANGELOG.md.orig",
        "website/config.toml.tmp",
        "website/config.tomlx",
    ] {
        assert!(
            !advertisement_path(trap),
            "{trap} is treated as a release advertisement; a commit carrying \
             it beside real work would skip every delivery gate"
        );
        assert!(
            !is_advertisement(&[trap.to_string()], TAG, TAG),
            "{trap} reached is_advertisement as an advertisement"
        );
    }
    Ok(())
}

// ── A2. the load-verification record is part of phase two ───────────

/// The eBPF load record is an advertisement path.
///
/// Phase two of a release cannot avoid touching it. LIVE3's gate refuses to
/// let `published_version` name a version with no recorded load verification,
/// so the commit that moves `published_version` is the same commit that adds
/// the row — and if the classifier does not know that, the only clean
/// phase-two commit in the flow is unpushable.
///
/// That is what happened on 0.5.164: every gate passed, the artifact had been
/// downloaded and loaded on a real kernel, and the push was refused because
/// one gate demanded a file another gate's classifier called ordinary work.
/// The two now read the same constant.
#[test]
fn the_load_verification_record_is_an_advertisement_path() -> Result<(), TestError> {
    assert!(
        advertisement_path(LOAD_VERIFICATION_RECORD),
        "{LOAD_VERIFICATION_RECORD} is required by the LIVE3 gate in phase \
         two and rejected by the phase-two classifier, so the correct commit \
         cannot be pushed without a bypass"
    );
    Ok(())
}

/// A whole phase-two changeset, exactly as the release flow produces it.
///
/// Named files rather than a loop over `ADVERTISEMENT_PATHS`: this is the
/// shape the flow actually emits, and it is the shape that was refused.
#[test]
fn a_phase_two_changeset_carrying_the_load_record_is_an_advertisement() -> Result<(), TestError> {
    let changed: Vec<String> = vec![
        "website/config.toml".into(),
        "docs/install.md".into(),
        "website/content/docs/install.md".into(),
        LOAD_VERIFICATION_RECORD.into(),
        "website/content/docs/internals/uprobe-capture.md".into(),
        "website/static/llms-full.txt".into(),
    ];
    assert!(
        is_advertisement(&changed, TAG, TAG),
        "this is the six-file commit phase two produces once the load \
         verification has run; refusing it leaves a bypass as the only route"
    );
    Ok(())
}

/// Exempting it did not create a new way past the delivery gates.
///
/// The record is only an advertisement while the site names the newest tag.
/// Without this, adding the path would have handed any commit touching the
/// uprobe record a free pass through every gate in the delivery set.
#[test]
fn the_load_record_alone_does_not_advertise_a_tag_the_site_omits() -> Result<(), TestError> {
    let behind = (TAG.0, TAG.1, TAG.2 - 1);
    assert!(
        !is_advertisement(&[LOAD_VERIFICATION_RECORD.to_string()], behind, TAG),
        "recording a load verification while the site still names {behind:?} \
         is ordinary work, not phase two of {TAG:?}"
    );
    let mut with_code = vec![LOAD_VERIFICATION_RECORD.to_string()];
    with_code.push("src/capture/uprobe/bpf.rs".into());
    assert!(
        !is_advertisement(&with_code, TAG, TAG),
        "code beside the record is ordinary work whatever the site says"
    );
    Ok(())
}

/// The gate that DEMANDS the record and the classifier that EXEMPTS it name
/// the same file.
///
/// Derived, not restated: the path is read out of the LIVE3 gate's source. A
/// second copy of the name is how this broke — one gate learned a new
/// obligation and the other never heard about it.
#[test]
fn the_gate_demanding_the_record_names_the_file_the_classifier_exempts() -> Result<(), TestError> {
    let gate = std::fs::read_to_string(repo().join("tests/bpf_load_verification_test.rs"))
        .map_err(|e| format!("the LIVE3 gate is in the tree: {e}"))?;
    assert!(
        gate.contains("use release_logic::LOAD_VERIFICATION_RECORD;"),
        "tests/bpf_load_verification_test.rs no longer reads the shared \
         constant, so the file it demands and the file this classifier \
         exempts are free to drift apart again"
    );
    let quoted = format!("{LOAD_VERIFICATION_RECORD:?}");
    assert!(
        !gate.contains(&quoted),
        "tests/bpf_load_verification_test.rs still spells \
         {LOAD_VERIFICATION_RECORD} out; a second copy of the name is exactly \
         how the two gates disagreed"
    );
    assert!(
        repo().join(LOAD_VERIFICATION_RECORD).is_file(),
        "{LOAD_VERIFICATION_RECORD} does not exist, so both gates are naming \
         a file that cannot hold a row"
    );
    Ok(())
}

// ── B. directory entries versus file entries ────────────────────────

/// A directory entry matches its children.
#[test]
fn a_directory_entry_matches_its_children() -> Result<(), TestError> {
    for child in [
        "website/content/docs/install.md",
        "website/content/_index.md",
        "website/static/llms-full.txt",
    ] {
        assert!(
            advertisement_path(child),
            "{child} is inside a directory the exemption names and must match"
        );
    }
    Ok(())
}

/// A sibling that shares a directory's prefix does not.
#[test]
fn a_sibling_sharing_a_directory_prefix_is_rejected() -> Result<(), TestError> {
    for sibling in ["website/contentious.md", "website/staticky.txt"] {
        assert!(
            !advertisement_path(sibling),
            "{sibling} merely shares a prefix with a directory entry; \
             matching it would exempt an arbitrary file"
        );
    }
    Ok(())
}

/// The directory itself, with no child, is not a file that changed.
#[test]
fn a_bare_directory_name_is_not_a_changed_file() -> Result<(), TestError> {
    assert!(
        !advertisement_path("website/content"),
        "a directory is not a file; git reports children, and accepting the \
         bare name would accept a file called exactly that"
    );
    Ok(())
}

// ── C. `debounce_ceiling` across window ratios ──────────────────────

/// A burst shorter than one window still allows the pending flush.
#[test]
fn a_burst_shorter_than_one_window_allows_the_pending_flush() -> Result<(), TestError> {
    assert_eq!(debounce_ceiling(0.001, 1.0), 2);
    Ok(())
}

/// Exactly one window is one notification plus the flush.
#[test]
fn exactly_one_window_allows_two() -> Result<(), TestError> {
    assert_eq!(debounce_ceiling(1.0, 1.0), 2);
    Ok(())
}

/// Two windows, three notifications.
#[test]
fn two_windows_allow_three() -> Result<(), TestError> {
    assert_eq!(debounce_ceiling(2.0, 1.0), 3);
    Ok(())
}

/// The ceiling never decreases as the burst lengthens.
#[test]
fn the_ceiling_is_monotonic_in_the_burst_length() -> Result<(), TestError> {
    let mut prev = 0;
    for tenths in 0..60 {
        let c = debounce_ceiling(f64::from(tenths) / 10.0, 1.0);
        assert!(
            c >= prev,
            "ceiling fell from {prev} to {c} as the burst grew; a longer burst \
             can never permit fewer notifications"
        );
        prev = c;
    }
    Ok(())
}

/// The ceiling is never below two, so a correct server is never failed for
/// sending the one notification the burst earned plus its flush.
#[test]
fn the_ceiling_never_drops_below_two_for_a_real_burst() -> Result<(), TestError> {
    // Any burst with duration earns at least one window plus the flush.
    for secs in [0.001, 0.5, 1.0, 3.0, 60.0] {
        assert!(
            debounce_ceiling(secs, 1.0) >= 2,
            "ceiling for a {secs}s burst is below two, which would fail a \
             server that debounced perfectly"
        );
    }
    // A zero-length burst is the degenerate case and earns only the flush.
    // Asserted rather than excluded: my first version of this test demanded
    // two here and failed, and the code was right — no window elapsed, so
    // there is nothing to notify about beyond the pending change.
    assert_eq!(
        debounce_ceiling(0.0, 1.0),
        1,
        "a burst of no duration earns the flush and nothing more"
    );
    Ok(())
}

/// A wider window permits fewer notifications for the same burst.
#[test]
fn a_wider_debounce_window_permits_fewer_notifications() -> Result<(), TestError> {
    assert!(
        debounce_ceiling(10.0, 5.0) < debounce_ceiling(10.0, 1.0),
        "doubling the window must not leave the ceiling unchanged, or the \
         window is not what the arithmetic depends on"
    );
    Ok(())
}

// ── D. purity: the property that made the logic testable ────────────

/// The decision does not change when the working tree does.
///
/// The defect in one sentence: logic that reads the tree cannot be asked about
/// any other state. This asserts the opposite property directly.
#[test]
fn the_decision_does_not_depend_on_the_working_tree() -> Result<(), TestError> {
    let before = is_advertisement(&ads(), TAG, TAG);
    // Touch something real. If the answer moved, the function is reading the
    // tree behind the caller's back.
    let probe = repo().join("Cargo.toml");
    let _ = std::fs::metadata(&probe).map_err(|e| format!("Cargo.toml exists: {e}"))?;
    let after = is_advertisement(&ads(), TAG, TAG);
    assert_eq!(
        before, after,
        "the answer moved without its arguments moving"
    );
    Ok(())
}

/// Repeated calls agree, so there is no hidden state between them.
#[test]
fn repeated_calls_with_the_same_inputs_agree() -> Result<(), TestError> {
    let a = is_advertisement(&ads(), TAG, TAG);
    let b = is_advertisement(&ads(), TAG, TAG);
    let c = is_advertisement(&ads(), TAG, TAG);
    assert!(a == b && b == c, "the decision is not deterministic");
    assert_eq!(
        debounce_ceiling(2.0, 1.0),
        debounce_ceiling(2.0, 1.0),
        "the ceiling is not deterministic"
    );
    Ok(())
}

/// Argument order matters, and swapping it is detectable.
///
/// `is_advertisement(changed, published, tag)` takes two same-typed triples in
/// a row, which is the shape that produced a swapped-argument defect elsewhere
/// in this release. A test that only ever passes equal values cannot see it.
#[test]
fn the_two_version_arguments_are_not_interchangeable() -> Result<(), TestError> {
    let behind = (TAG.0, TAG.1, TAG.2 - 1);
    assert!(!is_advertisement(&ads(), behind, TAG));
    assert!(!is_advertisement(&ads(), TAG, behind));
    assert!(
        is_advertisement(&ads(), behind, behind),
        "equal values in either order must agree; only the mismatch is a \
         refusal"
    );
    Ok(())
}

// ── E. the list itself, and the coverage claim ──────────────────────

/// No entry may be a prefix of another.
///
/// Overlapping entries make the rule ambiguous: whether a path is exempt would
/// depend on which entry the iterator reached first.
#[test]
fn no_advertisement_entry_is_a_prefix_of_another() -> Result<(), TestError> {
    for a in ADVERTISEMENT_PATHS {
        for b in ADVERTISEMENT_PATHS {
            if a == b {
                continue;
            }
            assert!(
                !a.starts_with(b),
                "{a:?} is covered by {b:?}; overlapping entries make the rule \
                 depend on iteration order"
            );
        }
    }
    Ok(())
}

/// Every entry names something that exists, in the form it claims.
///
/// An entry describing a tree that is not this one silently exempts nothing,
/// or exempts the wrong thing after a rename.
#[test]
fn every_advertisement_entry_names_something_real() -> Result<(), TestError> {
    for p in ADVERTISEMENT_PATHS {
        let is_dir_entry = p.ends_with('/');
        let target = repo().join(p.trim_end_matches('/'));
        assert!(
            target.exists(),
            "ADVERTISEMENT_PATHS names {p}, which does not exist here"
        );
        assert_eq!(
            target.is_dir(),
            is_dir_entry,
            "{p} is written as a {} but is a {} on disk; the trailing slash \
             decides whether children match",
            if is_dir_entry { "directory" } else { "file" },
            if target.is_dir() { "directory" } else { "file" }
        );
    }
    Ok(())
}

/// The exemption stays small.
///
/// Each entry is a place undeclared work can hide, so growth should be a
/// decision rather than an accumulation.
#[test]
fn the_advertisement_list_stays_small() -> Result<(), TestError> {
    assert!(
        ADVERTISEMENT_PATHS.len() <= 6,
        "the exemption has grown to {} entries",
        ADVERTISEMENT_PATHS.len()
    );
    assert!(
        !ADVERTISEMENT_PATHS.is_empty(),
        "an empty list exempts nothing, which would make the release flow's \
         second phase fail every gate again"
    );
    Ok(())
}

/// Nothing under `src/` or `tests/` is reachable through the exemption.
#[test]
fn no_code_path_is_reachable_through_the_exemption() -> Result<(), TestError> {
    for forbidden in [
        "src/main.rs",
        "src/mcp/server.rs",
        "src/capture/hep.rs",
        "tests/gate_logic_test.rs",
        "Cargo.lock",
        ".github/workflows/ci.yml",
        ".githooks/pre-push",
    ] {
        assert!(
            !advertisement_path(forbidden),
            "{forbidden} is reachable through the exemption; a change to it \
             would skip the delivery gates"
        );
    }
    Ok(())
}

/// The version parser accepts the forms this repository writes, and rejects
/// the shapes that would silently become a wrong triple.
#[test]
fn the_version_parser_accepts_real_forms_and_rejects_junk() -> Result<(), TestError> {
    assert_eq!(parse_version("0.5.131"), Some((0, 5, 131)));
    assert_eq!(parse_version("v0.5.131"), Some((0, 5, 131)));
    assert_eq!(parse_version("  v0.5.131  "), Some((0, 5, 131)));
    assert_eq!(parse_version("0.5"), None, "two parts is not a release");
    assert_eq!(parse_version("0.5.131.1"), None, "four parts is not one");
    assert_eq!(parse_version("v0.5.x"), None);
    assert_eq!(parse_version(""), None);
    assert_eq!(parse_version("v"), None);
    Ok(())
}

/// This suite drives states the live tree cannot produce.
///
/// The claim the whole file rests on, asserted rather than left implicit. If
/// every case here happened to match the checkout, the file would be back to
/// testing one row of the truth table and the defect could return.
#[test]
fn this_suite_exercises_states_this_checkout_is_not_in() -> Result<(), TestError> {
    // An empty changeset: never true of a tree with commits since the tag.
    assert!(!is_advertisement(&[], TAG, TAG));
    // A mismatched pair: never true while the release flow is complete.
    let behind = (TAG.0, TAG.1, TAG.2 - 1);
    assert!(!is_advertisement(&ads(), behind, TAG));
    // A filename no repository would carry.
    assert!(!advertisement_path("website/config.toml.tmp"));
    // A burst shorter than a debounce window.
    assert_eq!(debounce_ceiling(0.001, 1.0), 2);

    // And the source of this file must actually contain fabricated inputs —
    // a suite that only read the tree would satisfy every assertion above by
    // accident on some future checkout.
    let src = std::fs::read_to_string(repo().join("tests/gate_logic_test.rs"))
        .map_err(|e| format!("read this test file: {e}"))?;
    for marker in ["config.toml.tmp", "install.md.bak", "TAG.2 - 1"] {
        assert!(
            src.contains(marker),
            "this suite no longer fabricates {marker}; it has drifted back to \
             observing the tree, which is the defect it exists to prevent"
        );
    }
    Ok(())
}

/// A dependency bump is a post-tag commit that legitimately declares nothing.
///
/// The delivery gate fires on any commit past the newest tag with no CHANGELOG
/// entry. Correct for feature work; wrong for a lockfile bump, which ships
/// nothing a reader needs told about and is authored by a bot that cannot write
/// an entry. Six Dependabot pull requests sat unmergeable on exactly this.
#[test]
fn a_lockfile_bump_is_recognized_as_declaring_nothing() -> Result<(), TestError> {
    for paths in [
        vec!["Cargo.lock"],
        vec!["Cargo.toml", "Cargo.lock"],
        vec!["fuzz/Cargo.lock"],
        vec!["e2e/package-lock.json", "e2e/package.json"],
        vec![".github/workflows/ci.yml"],
        vec!["Dockerfile"],
        vec!["bench/Dockerfile"],
    ] {
        let v: Vec<String> = paths.iter().map(|s| (*s).to_string()).collect();
        assert!(
            is_dependency_bump(&v),
            "{paths:?} is a dependency bump and must not demand a changelog entry"
        );
    }
    Ok(())
}

/// Real work is not a dependency bump, however few files it touches.
///
/// The exemption has to stay narrow or it swallows the gate: a commit that
/// edits `Cargo.toml` beside `src/` is a feature, and a version bump touches
/// the site config and the man page as well.
#[test]
fn real_work_is_not_mistaken_for_a_dependency_bump() -> Result<(), TestError> {
    for paths in [
        vec!["Cargo.toml", "src/lib.rs"],
        vec!["src/mcp/server.rs"],
        vec!["Cargo.toml", "website/config.toml", "man/sipnab.1"],
        vec!["Cargo.lock", "docs/install.md"],
        vec!["CHANGELOG.md"],
    ] {
        let v: Vec<String> = paths.iter().map(|s| (*s).to_string()).collect();
        assert!(
            !is_dependency_bump(&v),
            "{paths:?} is not a dependency bump; exempting it would let real \
             work past the delivery gate unannounced"
        );
    }
    assert!(
        !is_dependency_bump(&[]),
        "an empty changeset bumps nothing -- treating 'cannot look' as \
         'nothing to see' is the failure the sibling predicate documents"
    );
    Ok(())
}

/// The prefix rule is exact, the same way the advertisement one is.
///
/// `Cargo.lock.bak` and `Cargo.tomlx` are not dependency manifests, and a
/// `starts_with` over the same list would exempt both.
#[test]
fn a_name_that_merely_begins_like_a_manifest_is_not_one() -> Result<(), TestError> {
    for f in [
        "Cargo.lock.bak",
        "Cargo.tomlx",
        "fuzz/Cargo.lock.orig",
        "Dockerfile.dev",
        ".github/workflows-old/ci.yml",
    ] {
        assert!(
            !dependency_path(f),
            "{f} is not a dependency manifest; exempting it lets a commit \
             carrying real work past the gate beside a plausible name"
        );
    }
    assert!(dependency_path(".github/workflows/ci.yml"));
    assert!(dependency_path("Cargo.lock"));
    Ok(())
}

/// Phase two landing after Dependabot merges declares nothing either.
///
/// Each exemption asks whether EVERY path is of its own kind, over the whole
/// diff since the tag. So the one history that is both -- 0.5.182 was tagged,
/// the `github-actions` and `fuzz` groups merged, and then the advertisement
/// commit landed -- matched neither, and the pre-push hook refused phase two
/// of a release as undeclared work. Every path in it was exempt; only their
/// mixture was not.
#[test]
fn an_advertisement_beside_dependency_bumps_declares_nothing() -> Result<(), TestError> {
    let changed: Vec<String> = [
        ".github/workflows/ci.yml",
        "fuzz/Cargo.lock",
        "website/config.toml",
        "docs/install.md",
        "website/content/docs/install.md",
        "website/static/llms-full.txt",
        LOAD_VERIFICATION_RECORD,
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    assert!(
        !is_advertisement(&changed, TAG, TAG) && !is_dependency_bump(&changed),
        "fixture no longer reproduces the mixture: one sibling predicate \
         accepts it on its own, so this test would pass without the new one"
    );
    assert!(
        is_advertisement_beside_dependency_bumps(&changed, TAG, TAG),
        "the newest tag's advertisement beside dependency bumps is refused, \
         so phase two cannot be pushed once a Dependabot merge lands after the tag"
    );
    Ok(())
}

/// The mixture exemption keeps both siblings' refusals.
///
/// It is the union of two narrow rules, not a wider third one: the dependency
/// half must be real, the rest must advertise THIS tag, and anything that is
/// neither is work.
#[test]
fn the_mixture_exemption_keeps_both_siblings_refusals() -> Result<(), TestError> {
    let v = |paths: &[&str]| -> Vec<String> { paths.iter().map(|s| (*s).to_string()).collect() };
    let behind = (TAG.0, TAG.1, TAG.2 - 1);
    // What the case is, its changeset, and the version the site advertises.
    type Case = (&'static str, Vec<String>, (u32, u32, u32));
    let cases: &[Case] = &[
        (
            "a site behind the newest tag",
            v(&["Cargo.lock", "website/config.toml"]),
            behind,
        ),
        (
            "a source file beside both",
            v(&["Cargo.lock", "website/config.toml", "src/lib.rs"]),
            TAG,
        ),
        (
            "a name that merely begins like an advertisement file",
            v(&["Cargo.lock", "website/config.tomlx"]),
            TAG,
        ),
        ("dependency bumps alone", v(&["Cargo.lock"]), TAG),
        ("an advertisement alone", v(&["website/config.toml"]), TAG),
        ("an empty changeset", Vec::new(), TAG),
    ];
    for (what, changed, published) in cases {
        assert!(
            !is_advertisement_beside_dependency_bumps(changed, *published, TAG),
            "{what} was accepted as an advertisement beside dependency bumps"
        );
    }
    Ok(())
}

/// Past the bound, cutting the release is the remedy the gate asks for, so a
/// cut must be pushable. It was not: the count still read 26 on the commit that
/// bumps the version, and the tag cannot be pushed before that commit's CI has
/// run, so once past the bound nothing could release.
#[test]
fn a_release_being_cut_is_the_remedy_not_a_violation() -> Result<(), TestError> {
    let past = MAX_UNRELEASED_COMMITS + 1;
    assert!(unreleased_accumulation(past, true, None).is_ok());
    assert!(
        unreleased_accumulation(past, false, None).is_err(),
        "no cut and no reason is still the stall the gate exists for"
    );
    Ok(())
}

/// The gate's own message offers a second remedy: say in `[Unreleased]` why
/// the work is held. A reason with nothing in it is not one.
#[test]
fn a_stated_hold_reason_is_accepted_and_an_empty_one_is_not() -> Result<(), TestError> {
    let past = MAX_UNRELEASED_COMMITS + 1;
    assert!(
        unreleased_accumulation(
            past,
            false,
            Some("the P5 features land together in the next release")
        )
        .is_ok()
    );
    for empty in ["", "   ", "tbd"] {
        assert!(
            unreleased_accumulation(past, false, Some(empty)).is_err(),
            "{empty:?} explains nothing"
        );
    }
    assert!(unreleased_accumulation(MAX_UNRELEASED_COMMITS, false, None).is_ok());
    Ok(())
}

// ── `unreleased_section`: what a gate on today's code may read ──────

/// A changelog with work in progress and two released entries, the second of
/// which states a figure that was true when it shipped.
const CHANGELOG: &str = "# Changelog\n\nintro\n\n## [Unreleased]\n\n### Added\n\n- new work\n\n\
## [0.5.184] - 2026-09-21\n\n- shipped\n\n## [0.5.156] - 2026-09-01\n\n- 32 Prometheus metrics\n";

/// Only the `[Unreleased]` body: released entries are a record of what was
/// true when each shipped, and holding them to today's code forces a rewrite
/// of history, as it did to 0.5.156's "32 Prometheus metrics".
#[test]
fn the_unreleased_section_stops_at_the_first_released_entry() -> Result<(), TestError> {
    let body = unreleased_section(CHANGELOG).ok_or("the fixture has one")?;
    assert!(body.contains("- new work"), "{body:?}");
    assert!(!body.contains("shipped"), "{body:?}");
    assert!(!body.contains("32 Prometheus metrics"), "{body:?}");
    Ok(())
}

/// No `[Unreleased]` heading is not an empty section: a gate must be able to
/// tell the two apart.
#[test]
fn a_changelog_without_an_unreleased_heading_has_no_section() -> Result<(), TestError> {
    assert_eq!(
        unreleased_section("# Changelog\n\n## [0.5.184] - x\n\n- a\n"),
        None
    );
    assert_eq!(
        unreleased_section("## [unreleased]\n\n## [0.5.184] - x\n").as_deref(),
        Some("")
    );
    Ok(())
}

// ── G. A change no user can see: one rule ───────────────────────────
//
// RELEASE-GATE-VS-FORMAT-RULE-6. The changelog format gives a change that no
// user of a released artifact can see no entry; the delivery gate refused a
// `src/` change after a tag unless `[Unreleased]` held text. The interim text,
// a `Not released.` line, was release text the moment a release renamed the
// heading. A change no user can see now says so in its own commit, with a
// `Changelog-Internal:` trailer, and the changelog carries nothing for it.
mod internal_change {
    use super::release_logic::{
        INTERIM_MARKER, INTERNAL_CHANGE_TRAILER, PostTagCommit, change_declared, interim_lines,
        says_something, undeclared_changes, unreleased_accumulation, unreleased_declares_work,
    };

    const REASON: &str = "test fixture only; the binary is byte for byte the same";

    fn commit(id: &str, reasons: &[&str]) -> PostTagCommit {
        PostTagCommit {
            id: id.to_string(),
            reasons: reasons.iter().map(|r| (*r).to_string()).collect(),
        }
    }

    fn paths(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| (*s).to_string()).collect()
    }

    // ── success ──

    #[test]
    fn success_a_commit_with_a_reason_is_declared() {
        let found = undeclared_changes(&[commit("a1", &[REASON])], &[], &[]);
        assert!(
            found.is_empty(),
            "a commit with a reason is declared: {found:?}"
        );
    }

    #[test]
    fn success_every_commit_with_a_reason_leaves_nothing_undeclared() {
        let commits = [
            commit("a1", &[REASON]),
            commit("b2", &[REASON]),
            commit("c3", &[REASON]),
        ];
        let found = undeclared_changes(&commits, &paths(&["src/a.rs"]), &[]);
        assert!(found.is_empty(), "three declared commits: {found:?}");
    }

    #[test]
    fn success_no_commits_and_no_changes_leave_nothing_undeclared() {
        let found = undeclared_changes(&[], &[], &[]);
        assert!(found.is_empty(), "nothing to declare: {found:?}");
    }

    #[test]
    fn success_an_unreleased_entry_declares_the_change() {
        assert!(
            change_declared(true, false, &paths(&["commit a1 ..."])),
            "an [Unreleased] entry declares every change past the tag"
        );
    }

    #[test]
    fn success_a_newer_version_section_declares_the_change() {
        assert!(
            change_declared(false, true, &paths(&["commit a1 ..."])),
            "a section for a version past the tag declares the change"
        );
    }

    #[test]
    fn success_trailers_alone_declare_the_change() {
        assert!(
            change_declared(false, false, &[]),
            "with every commit declared, no changelog text is needed"
        );
    }

    #[test]
    fn success_one_entry_declares_work() {
        assert!(
            unreleased_declares_work("\n- **A lead.**\n  - Effect: x.\n"),
            "one entry is work"
        );
    }

    #[test]
    fn success_an_entry_under_a_kind_heading_declares_work() {
        assert!(
            unreleased_declares_work("\n### Fixed\n\n- **A lead.**\n  - Was: x.\n"),
            "an entry under ### Fixed is work"
        );
    }

    #[test]
    fn success_one_reason_that_says_something_is_enough() {
        let found = undeclared_changes(&[commit("a1", &["", REASON])], &[], &[]);
        assert!(
            found.is_empty(),
            "one of two trailers says something: {found:?}"
        );
    }

    #[test]
    fn success_twelve_letters_say_something() {
        assert!(
            says_something("abcdefghijkl"),
            "twelve letters are a reason"
        );
    }

    #[test]
    fn success_an_uncommitted_file_the_tag_already_holds_is_not_listed() {
        // A merge of the release in progress: the released files differ from
        // HEAD but not from the tag.
        let found = undeclared_changes(
            &[commit("a1", &[REASON])],
            &paths(&["src/topic.rs"]),
            &paths(&["src/released.rs"]),
        );
        assert!(found.is_empty(), "the tag holds src/released.rs: {found:?}");
    }

    #[test]
    fn success_a_committed_change_is_judged_by_its_commit_not_listed_as_a_file() {
        let found = undeclared_changes(&[commit("a1", &[REASON])], &paths(&["src/a.rs"]), &[]);
        assert!(
            found.is_empty(),
            "src/a.rs is committed and declared: {found:?}"
        );
    }

    #[test]
    fn success_a_body_of_entries_has_no_interim_line() {
        let lines = interim_lines("\n### Added\n\n- **A lead.**\n  - Effect: x.\n");
        assert!(lines.is_empty(), "no interim line: {lines:?}");
    }

    #[test]
    fn success_a_held_reason_still_passes_the_accumulation_bound() {
        assert_eq!(
            unreleased_accumulation(40, false, Some("waiting on the upstream fix")),
            Ok(()),
            "the Held rule reads the same `says_something`"
        );
    }

    // ── failure ──

    #[test]
    fn failure_a_commit_without_a_trailer_is_listed() {
        let found = undeclared_changes(&[commit("a1b2c3", &[])], &[], &[]);
        assert_eq!(found.len(), 1, "one undeclared commit: {found:?}");
        assert!(
            found[0].contains("a1b2c3"),
            "the commit is named: {found:?}"
        );
    }

    #[test]
    fn failure_a_blank_reason_is_listed() {
        let found = undeclared_changes(&[commit("a1", &["   "])], &[], &[]);
        assert_eq!(
            found.len(),
            1,
            "a blank trailer declares nothing: {found:?}"
        );
    }

    #[test]
    fn failure_a_placeholder_reason_is_listed() {
        let found = undeclared_changes(&[commit("a1", &["n/a"])], &[], &[]);
        assert_eq!(found.len(), 1, "`n/a` says nothing: {found:?}");
    }

    #[test]
    fn failure_eleven_letters_say_nothing() {
        assert!(
            !says_something("abcdefghijk"),
            "eleven letters are under the floor"
        );
    }

    #[test]
    fn failure_an_uncommitted_change_past_the_tag_is_listed() {
        let found = undeclared_changes(&[], &paths(&["src/a.rs"]), &paths(&["src/a.rs"]));
        assert_eq!(
            found.len(),
            1,
            "an uncommitted change has no commit to declare it: {found:?}"
        );
        assert!(
            found[0].contains("src/a.rs"),
            "the file is named: {found:?}"
        );
    }

    #[test]
    fn failure_every_undeclared_commit_is_listed_in_order() {
        let commits = [
            commit("first", &[]),
            commit("ok", &[REASON]),
            commit("second", &[]),
        ];
        let found = undeclared_changes(&commits, &[], &[]);
        assert_eq!(found.len(), 2, "two undeclared commits: {found:?}");
        assert!(
            found[0].contains("first") && found[1].contains("second"),
            "in order: {found:?}"
        );
    }

    #[test]
    fn failure_the_message_names_the_trailer() {
        let found = undeclared_changes(&[commit("a1", &[])], &[], &[]);
        assert!(
            !found.is_empty() && found.iter().all(|m| m.contains(INTERNAL_CHANGE_TRAILER)),
            "the remedy is named: {found:?}"
        );
    }

    #[test]
    fn failure_an_interim_line_is_found() {
        let lines = interim_lines("\nNot released. A test fix that no user can see.\n");
        assert_eq!(lines.len(), 1, "the interim line is found: {lines:?}");
    }

    #[test]
    fn failure_an_indented_interim_line_is_found() {
        let lines = interim_lines("\n   Not released. internal\n");
        assert_eq!(lines.len(), 1, "indentation does not hide it: {lines:?}");
    }

    #[test]
    fn failure_nothing_declares_an_undeclared_commit() {
        assert!(
            !change_declared(false, false, &paths(&["commit a1 has no trailer"])),
            "no entry, no newer section and an undeclared commit"
        );
    }

    #[test]
    fn failure_kind_headings_alone_declare_no_work() {
        assert!(
            !unreleased_declares_work("\n### Added\n\n### Fixed\n"),
            "headings are not entries"
        );
    }

    #[test]
    fn failure_an_interim_line_declares_no_work() {
        assert!(
            !unreleased_declares_work("\nNot released. A test fix that no user can see.\n"),
            "the interim line is not an entry"
        );
    }

    #[test]
    fn failure_a_held_line_alone_declares_no_work() {
        assert!(
            !unreleased_declares_work("\n**Held:** waiting on the upstream fix\n"),
            "a Held line says why work waits, it is not work"
        );
    }

    #[test]
    fn failure_an_entry_inside_a_code_fence_declares_no_work() {
        assert!(
            !unreleased_declares_work("\n```markdown\n- **A lead.**\n```\n"),
            "a fenced example is not an entry"
        );
    }

    // ── edge ──

    #[test]
    fn edge_punctuation_says_nothing() {
        assert!(
            !says_something("..............--------"),
            "punctuation is not a reason"
        );
    }

    #[test]
    fn edge_letters_of_any_script_count() {
        assert!(
            says_something("ÄÖÜäöüßéèêëç"),
            "twelve non-ASCII letters are a reason"
        );
    }

    #[test]
    fn edge_a_sub_bullet_alone_is_not_an_entry() {
        assert!(
            !unreleased_declares_work("\n  - Effect: x.\n"),
            "a sub-bullet without its entry is not work"
        );
    }

    #[test]
    fn edge_a_dash_without_a_space_is_not_an_entry() {
        assert!(
            !unreleased_declares_work("\n---\n"),
            "a rule is not an entry"
        );
    }

    #[test]
    fn edge_an_entry_that_starts_with_the_marker_is_not_an_interim_line() {
        let lines = interim_lines("\n- Not released. as an entry\n");
        assert!(
            lines.is_empty(),
            "an entry is judged as an entry: {lines:?}"
        );
    }

    #[test]
    fn edge_an_interim_line_inside_a_code_fence_is_not_found() {
        let lines = interim_lines("\n```text\nNot released. example\n```\n");
        assert!(lines.is_empty(), "a fenced example is not text: {lines:?}");
    }

    #[test]
    fn edge_an_empty_body_declares_no_work_and_has_no_interim_line() {
        assert!(!unreleased_declares_work(""), "nothing is no work");
        assert!(interim_lines("").is_empty(), "nothing holds no line");
    }

    #[test]
    fn edge_only_merges_past_the_tag_leave_nothing_undeclared() {
        // The gate lists non-merge commits; a range of merges lists none, and
        // a merge's own text is the commits it brings.
        let found = undeclared_changes(&[], &paths(&["src/a.rs"]), &[]);
        assert!(
            found.is_empty(),
            "no commit and no uncommitted file: {found:?}"
        );
    }

    #[test]
    fn edge_a_file_listed_twice_is_named_once() {
        let found = undeclared_changes(
            &[],
            &paths(&["src/a.rs", "src/a.rs"]),
            &paths(&["src/a.rs", "src/a.rs"]),
        );
        assert_eq!(found.len(), 1, "one file, one line: {found:?}");
    }

    #[test]
    fn edge_the_trailer_and_marker_names_are_the_documented_ones() {
        assert_eq!(
            INTERNAL_CHANGE_TRAILER, "Changelog-Internal",
            "the docs name this trailer"
        );
        assert_eq!(
            INTERIM_MARKER, "Not released.",
            "the marker the format gate refuses"
        );
    }

    #[test]
    fn edge_crlf_line_ends_still_read_as_entries() {
        assert!(
            unreleased_declares_work("\r\n- **A lead.**\r\n  - Effect: x.\r\n"),
            "a CRLF file still has its entry"
        );
    }

    #[test]
    fn edge_a_reason_with_surrounding_space_is_judged_by_its_words() {
        let found = undeclared_changes(
            &[commit("a1", &["   only the tests changed here   "])],
            &[],
            &[],
        );
        assert!(
            found.is_empty(),
            "space around a reason does not hide it: {found:?}"
        );
    }

    #[test]
    fn edge_a_declared_commit_does_not_cover_an_uncommitted_file() {
        let found = undeclared_changes(
            &[commit("a1", &[REASON])],
            &paths(&["src/a.rs"]),
            &paths(&["src/a.rs"]),
        );
        assert_eq!(
            found.len(),
            1,
            "the edit after the commit is undeclared: {found:?}"
        );
    }

    #[test]
    fn edge_a_held_reason_of_eleven_letters_is_still_refused() {
        assert!(
            unreleased_accumulation(40, false, Some("abcdefghijk")).is_err(),
            "the shared floor is twelve"
        );
    }
}
