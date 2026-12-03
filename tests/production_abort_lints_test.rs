// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Every crate root of every workspace member turns on clippy's six
//! "abort here" lints, so `cargo clippy --workspace -- -D warnings` refuses
//! `.unwrap()`, `.expect()`, `panic!`, `unreachable!`, `todo!` and
//! `unimplemented!` on a production path. Tests are exempt through
//! clippy.toml. A site that cannot be reached carries
//! `#[expect(clippy::<lint>, reason = "...")]`.
//!
//! The lints are crate attributes rather than `[workspace.lints]` entries, so
//! integration-test and bench crates are not covered (see the comment above
//! `[workspace.lints.clippy]` in Cargo.toml). That makes each crate root
//! responsible for stating them, and this file checks that each one does.

use std::path::PathBuf;

type TestError = Box<dyn std::error::Error>;

/// The lints every production crate root must turn on.
const ABORT_LINTS: [&str; 6] = [
    "unwrap_used",
    "expect_used",
    "panic",
    "unreachable",
    "todo",
    "unimplemented",
];

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

/// The clippy lints that `source`'s inner `warn`, `deny` or `forbid`
/// attributes turn on. A comment, an outer attribute and an `allow` turn
/// nothing on.
fn enabled_clippy_lints(source: &str) -> Result<Vec<String>, TestError> {
    let attr = regex::Regex::new(r"(?m)^[ \t]*#!\[(?:warn|deny|forbid)\(([^\]]*)\)\]")?;
    let name = regex::Regex::new(r"clippy::([a-z_]+)")?;
    let mut out = Vec::new();
    for c in attr.captures_iter(source) {
        for n in name.captures_iter(&c[1]) {
            out.push(n[1].to_string());
        }
    }
    Ok(out)
}

/// Which of [`ABORT_LINTS`] `source` does not turn on.
fn missing_abort_lints(source: &str) -> Result<Vec<&'static str>, TestError> {
    let enabled = enabled_clippy_lints(source)?;
    Ok(ABORT_LINTS
        .into_iter()
        .filter(|l| !enabled.iter().any(|e| e == l))
        .collect())
}

/// Every crate root of every workspace member: `src/lib.rs`, `src/main.rs`
/// and each `src/bin/*.rs` that exists.
fn crate_roots() -> Result<Vec<PathBuf>, TestError> {
    let manifest: toml::Table = std::fs::read_to_string(repo().join("Cargo.toml"))?.parse()?;
    let members = manifest
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
        .ok_or("Cargo.toml has no [workspace] members")?;
    let mut roots = Vec::new();
    for m in members {
        let dir = repo().join(m.as_str().ok_or("a member is not a string")?);
        for name in ["src/lib.rs", "src/main.rs"] {
            let p = dir.join(name);
            if p.is_file() {
                roots.push(p);
            }
        }
        if let Ok(entries) = std::fs::read_dir(dir.join("src/bin")) {
            for e in entries {
                let p = e?.path();
                if p.extension().is_some_and(|x| x == "rs") {
                    roots.push(p);
                }
            }
        }
    }
    roots.sort();
    Ok(roots)
}

#[test]
fn every_crate_root_turns_on_the_abort_lints() -> Result<(), TestError> {
    let roots = crate_roots()?;
    assert!(
        roots.len() >= 8,
        "found only {} crate root(s) in the workspace members; the walk is broken",
        roots.len()
    );
    let mut problems = Vec::new();
    for root in &roots {
        let missing = missing_abort_lints(&std::fs::read_to_string(root)?)?;
        if !missing.is_empty() {
            let rel = root.strip_prefix(repo()).unwrap_or(root).display();
            problems.push(format!("{rel}: clippy::{}", missing.join(", clippy::")));
        }
    }
    assert!(
        problems.is_empty(),
        "these crate roots do not turn on the abort lints, so clippy does not \
         refuse an abort on their production paths:\n  {}",
        problems.join("\n  ")
    );
    Ok(())
}

#[test]
fn the_crate_root_walk_reaches_every_kind_of_root() -> Result<(), TestError> {
    let roots = crate_roots()?;
    let rel: Vec<String> = roots
        .iter()
        .map(|p| p.strip_prefix(repo()).unwrap_or(p).display().to_string())
        .collect();
    for expected in [
        "src/lib.rs",
        "src/main.rs",
        "src/bin/gen_fixture.rs",
        "crates/sipnab-message-check/src/main.rs",
        "crates/g729/src/lib.rs",
    ] {
        assert!(
            rel.iter().any(|r| r == expected),
            "the walk did not reach {expected}: {rel:?}"
        );
    }
    Ok(())
}

// Success: sources that turn every lint on.

#[test]
fn one_attribute_naming_all_six_passes() -> Result<(), TestError> {
    let src = "#![warn(clippy::unwrap_used, clippy::expect_used, clippy::panic, \
               clippy::unreachable, clippy::todo, clippy::unimplemented)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        Vec::<&str>::new(),
        "all six named"
    );
    Ok(())
}

#[test]
fn the_lints_may_be_split_across_attributes_and_levels() -> Result<(), TestError> {
    let src = "#![warn(clippy::unwrap_used, clippy::expect_used)]\n\
               #![deny(clippy::panic, clippy::unreachable)]\n\
               #![forbid(clippy::todo)]\n#![warn(clippy::unimplemented)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        Vec::<&str>::new(),
        "warn, deny and forbid each turn a lint on"
    );
    Ok(())
}

#[test]
fn an_attribute_over_several_lines_counts() -> Result<(), TestError> {
    let src = "//! Crate doc.\n\n#![warn(\n    clippy::unwrap_used,\n    clippy::expect_used,\n    \
               clippy::panic,\n    clippy::unreachable,\n    clippy::todo,\n    \
               clippy::unimplemented\n)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        Vec::<&str>::new(),
        "multi-line attribute"
    );
    Ok(())
}

#[test]
fn other_lints_beside_the_six_do_not_matter() -> Result<(), TestError> {
    let src = "#![warn(missing_docs, clippy::missing_docs_in_private_items, \
               clippy::unwrap_used, clippy::expect_used, clippy::panic, \
               clippy::unreachable, clippy::todo, clippy::unimplemented)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        Vec::<&str>::new(),
        "extra lints ignored"
    );
    Ok(())
}

// Failure: sources that leave a lint off.

#[test]
fn a_missing_lint_is_named() -> Result<(), TestError> {
    let src = "#![warn(clippy::unwrap_used, clippy::expect_used)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        vec!["panic", "unreachable", "todo", "unimplemented"],
        "the four macro lints are missing"
    );
    Ok(())
}

#[test]
fn an_allow_does_not_turn_a_lint_on() -> Result<(), TestError> {
    let src = "#![warn(clippy::unwrap_used, clippy::expect_used, clippy::panic, \
               clippy::unreachable, clippy::todo)]\n#![allow(clippy::unimplemented)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        vec!["unimplemented"],
        "allow is not warn"
    );
    Ok(())
}

#[test]
fn a_commented_out_attribute_does_not_count() -> Result<(), TestError> {
    let src = "// #![warn(clippy::unwrap_used, clippy::expect_used, clippy::panic, \
               clippy::unreachable, clippy::todo, clippy::unimplemented)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        ABORT_LINTS.to_vec(),
        "a comment turns nothing on"
    );
    Ok(())
}

#[test]
fn an_outer_attribute_does_not_count() -> Result<(), TestError> {
    let src = "#[warn(clippy::unwrap_used, clippy::expect_used, clippy::panic, \
               clippy::unreachable, clippy::todo, clippy::unimplemented)]\nfn f() {}\n";
    assert_eq!(
        missing_abort_lints(src)?,
        ABORT_LINTS.to_vec(),
        "an outer attribute covers one item, not the crate"
    );
    Ok(())
}

// Edge cases.

#[test]
fn an_empty_source_misses_every_lint() -> Result<(), TestError> {
    assert_eq!(
        missing_abort_lints("")?,
        ABORT_LINTS.to_vec(),
        "empty source"
    );
    Ok(())
}

#[test]
fn a_lint_whose_name_extends_another_is_not_that_lint() -> Result<(), TestError> {
    let src = "#![warn(clippy::unwrap_used, clippy::expect_used, clippy::panic_in_result_fn, \
               clippy::unreachable, clippy::todo, clippy::unimplemented)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        vec!["panic"],
        "panic_in_result_fn is a different lint from panic"
    );
    Ok(())
}

#[test]
fn a_rustc_lint_of_the_same_name_is_not_the_clippy_lint() -> Result<(), TestError> {
    let src = "#![warn(unreachable_code, clippy::unwrap_used, clippy::expect_used, \
               clippy::panic, clippy::todo, clippy::unimplemented)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        vec!["unreachable"],
        "rustc's unreachable_code is not clippy::unreachable"
    );
    Ok(())
}

#[test]
fn an_indented_inner_attribute_counts() -> Result<(), TestError> {
    let src = "  #![warn(clippy::unwrap_used, clippy::expect_used, clippy::panic, \
               clippy::unreachable, clippy::todo, clippy::unimplemented)]\n";
    assert_eq!(
        missing_abort_lints(src)?,
        Vec::<&str>::new(),
        "leading whitespace"
    );
    Ok(())
}
