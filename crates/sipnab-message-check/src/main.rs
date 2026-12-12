// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab-message-check --root <repository> <message-file>`: one commit
//! message or pull request description, checked for the lab's private
//! identities and for AI attribution.
//!
//! The rules are tests/support/message_identity.rs, the file
//! tests/private_identity_test.rs also compiles; this binary holds none of its
//! own. scripts/check-message-identity.sh runs it, and reads its exit status:
//!
//! - 0: nothing found. The one line printed is [`CLEAN`] and the number of
//!   lines read, so a run that printed nothing checked nothing.
//! - 1: something was found; the report names each line, its class and what to
//!   write instead.
//! - 2: the check could not run (arguments, an unreadable file, a bad
//!   `SIPNAB_MESSAGE_WHOLE`, or `git interpret-trailers` failing).
//!
//! `SIPNAB_MESSAGE_WHOLE=1` reads past a scissors line; unset or empty, the
//! scan stops there; any other value is an error.

// No abort on a production path; tests are exempt through clippy.toml.
// tests/production_abort_lints_test.rs checks every crate root states this.
#![warn(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]

use std::process::ExitCode;

#[path = "../../../tests/support/ai_attribution.rs"]
mod ai_attribution;
// The binary reads the message rules only; the tree-scan rules beside them in
// the same file are tests/private_identity_test.rs's.
#[expect(
    dead_code,
    reason = "the tree-scan rules in the shared file are read only by the test crate"
)]
#[path = "../../../tests/support/message_identity.rs"]
mod message_identity;
// The one place the shared rules build a `git` command (its trailer parse).
#[path = "../../../tests/support/git.rs"]
mod git;

use message_identity::{Scissors, all_message_findings, guidance_for};

/// The first word of the line a clean check prints.
const CLEAN: &str = "sipnab-message-check: clean";

/// The parsed command line: the repository root and the message file.
fn arguments(args: &[String]) -> Result<(String, String), String> {
    match args {
        [flag, root, file] if flag == "--root" => Ok((root.clone(), file.clone())),
        _ => Err("usage: sipnab-message-check --root <repository> <message-file>".to_string()),
    }
}

/// The scissors mode `SIPNAB_MESSAGE_WHOLE` names.
fn scissors(whole: Option<&str>) -> Result<Scissors, String> {
    match whole {
        None | Some("") => Ok(Scissors::Cut),
        Some("1") => Ok(Scissors::Read),
        Some(other) => Err(format!(
            "SIPNAB_MESSAGE_WHOLE is '{other}'; set it to 1 or leave it unset"
        )),
    }
}

/// The report of a message that names a private identity.
fn report(path: &str, found: &[message_identity::Finding]) -> String {
    let lines: Vec<String> = found
        .iter()
        .map(|(n, class, line)| {
            format!(
                "  line {n}: class {class}: {}\n    {}",
                line.trim(),
                guidance_for(class)
            )
        })
        .collect();
    format!(
        "the message in {path} names a private identity. A commit message is \
         published when the commit is pushed, and a pull request description \
         is public from the moment the pull request is opened.\n{}",
        lines.join("\n")
    )
}

/// The whole check: Ok(exit status) or the reason it could not run.
fn run(args: &[String], whole: Option<&str>) -> Result<u8, String> {
    let (root, path) = arguments(args)?;
    let mode = scissors(whole)?;
    if !std::path::Path::new(&root)
        .join(message_identity::rule::DCO_SCRIPT)
        .is_file()
    {
        return Err(format!(
            "{root} holds no {}, which names the DCO noreply pattern; pass the repository root as --root",
            message_identity::rule::DCO_SCRIPT
        ));
    }
    let _ = message_identity::REPO_ROOT.set(root.into());
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read the message in {path}: {e}"))?;
    let found = all_message_findings(&text, mode).map_err(|e| e.to_string())?;
    if found.is_empty() {
        println!("{CLEAN} ({} lines read)", text.lines().count());
        return Ok(0);
    }
    println!("{}", report(&path, &found));
    Ok(1)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let whole = std::env::var("SIPNAB_MESSAGE_WHOLE").ok();
    match run(&args, whole.as_deref()) {
        Ok(code) => ExitCode::from(code),
        Err(why) => {
            eprintln!("sipnab-message-check: {why}");
            ExitCode::from(2)
        }
    }
}
