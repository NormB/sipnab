// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors
//! sipnab's TFPS readers against a real `tfps_ctl`, when one is named.
//!
//! `tfps_contract_test` holds the contract with fakes: shell scripts that
//! print fixtures, so it runs anywhere and needs no TFPS. This file runs the
//! same readers against the peer itself, because a fake can only agree with
//! what its author believed the peer prints. Set `SIPNAB_TFPS_CTL` to a
//! `tfps_ctl` binary to run it:
//!
//! ```text
//! SIPNAB_TFPS_CTL=/path/to/tfps_ctl cargo test --features full --test tfps_real_peer_test
//! ```
//!
//! Unset, each test prints how to run it and passes: CI has no TFPS, and a
//! test that needs one is opt-in rather than faked. Nothing here needs root
//! or touches a block map. `status` reads a database that need not exist.
//! `dropped` fails before it reads anything on a TFPS release, which lacks the
//! subcommand; built from sippulse/tfps `master` at or after `18609bcd` it reads
//! the database `SIPNAB_TFPS_DB` names. Run on 2026-12-18 against `cb90c384`
//! with a database holding four drop rows, it read all four.
//!
//! Point it at a `tfps_ctl` that has JSON mode: sippulse/tfps `master` at or
//! after `984577dc`, the merge of sippulse/tfps#6 that added `--json`. Run on
//! 2026-09-18 against that commit, both tests passed. Against v0.2.1, the
//! newest tag, both fail by design: it rejects `--json` before it reads the
//! subcommand, and the failure message carries the JSON-mode hint instead. By hand, with root and a throwaway pinned map, the same binary
//! also answered `ban`, `banned`, `unban` and `log` in exactly the keys of
//! `tests/fixtures/tfps-*-golden.json*`, including all three `ban` refusals
//! (`local`, `declared`, `kernel`) and `unban`'s `not-blocked`.
#![cfg(all(unix, feature = "native"))]

use std::path::PathBuf;

#[path = "../src/test_prereq.rs"]
mod test_prereq;

use sipnab::security::tfps::{DROPPED_HINT, Reply, TfpsLocator};

type TestError = Box<dyn std::error::Error>;

/// Names the `tfps_ctl` to test against.
const ENV_VAR: &str = "SIPNAB_TFPS_CTL";

/// The named binary, or `None` after saying how to name one.
fn real_ctl(_test: &str) -> Result<Option<PathBuf>, TestError> {
    match std::env::var_os(ENV_VAR).map(PathBuf::from) {
        Some(p) if p.is_file() => Ok(Some(p)),
        Some(p) => Err(format!("{ENV_VAR}={} is not a file", p.display()).into()),
        None => Ok(test_prereq::check(
            "tfps-ctl",
            test_prereq::Need::Optional(
                "a real TFPS peer is opt-in: set SIPNAB_TFPS_CTL=/path/to/tfps_ctl to run it.",
            ),
            Err::<PathBuf, String>(format!("{ENV_VAR} is not set")),
        )?),
    }
}

#[test]
fn a_real_peer_answers_status_in_the_shape_sipnab_reads() -> Result<(), TestError> {
    let Some(ctl) = real_ctl("a_real_peer_answers_status_in_the_shape_sipnab_reads")? else {
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("no-such.db");
    let reply = TfpsLocator::new(Some(ctl.clone()), Some(db.clone()))
        .status()
        .map_err(|e| format!("{} status --json: {e}", ctl.display()))?;
    let Reply::Answered { value, .. } = reply else {
        return Err("an explicitly named tfps_ctl was reported as not installed".into());
    };
    assert_eq!(
        value.db,
        db.display().to_string(),
        "status must name the database sipnab passed with --db"
    );
    assert!(
        !value.version.is_empty(),
        "status must carry the peer's version"
    );
    Ok(())
}

/// Names a TFPS database holding drop rows, for the `dropped` reader.
const DB_VAR: &str = "SIPNAB_TFPS_DB";

/// A peer from a TFPS release has no `dropped`, and its refusal reaches the
/// operator with the hint. A peer built from sippulse/tfps `master` at or
/// after `18609bcd` has it, and answers in the shape sipnab reads when
/// `SIPNAB_TFPS_DB` names a database with a `drop_log` table.
#[test]
fn a_real_peer_asked_for_drops_answers_or_names_the_gap() -> Result<(), TestError> {
    let Some(ctl) = real_ctl("a_real_peer_asked_for_drops_answers_or_names_the_gap")? else {
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    let db = std::env::var_os(DB_VAR).map_or_else(|| dir.path().join("no-such.db"), PathBuf::from);
    match TfpsLocator::new(Some(ctl), Some(db.clone())).dropped() {
        Ok(Reply::Answered { value, .. }) => {
            assert!(
                std::env::var_os(DB_VAR).is_some(),
                "a database that does not exist cannot answer: {value:?}"
            );
            assert!(
                value
                    .iter()
                    .all(|r| !r.ip.is_empty() && r.drops >= r.events),
                "every row names its source, and the kernel's count is at \
                 least the sample: {value:?}"
            );
        }
        Ok(Reply::NotInstalled { reason }) => {
            return Err(format!("an explicitly named tfps_ctl was not installed: {reason}").into());
        }
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("unknown command: dropped") {
                assert!(
                    msg.contains(DROPPED_HINT),
                    "a peer without dropped must reach the operator with the hint: {msg}"
                );
            } else {
                assert!(
                    !msg.contains(DROPPED_HINT) && msg.contains(&db.display().to_string()),
                    "a peer that has dropped fails on the database, and is not \
                     told it lacks the subcommand: {msg}"
                );
            }
        }
    }
    Ok(())
}
