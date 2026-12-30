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
//! `dropped` fails before it reads anything on TFPS v0.3.1 and earlier, which
//! lack the subcommand; v0.4.0 and later read the database `SIPNAB_TFPS_DB`
//! names.
//!
//! Point it at a `tfps_ctl` that has JSON mode, TFPS v0.3.0 or later. Against
//! v0.2.1 both tests fail by design: it rejects `--json` before it reads the
//! subcommand, and the failure message carries the JSON-mode hint instead. By
//! hand, with root and a throwaway pinned map, a build at `984577dc` also
//! answered `ban`, `banned`, `unban` and `log` in exactly the keys of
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

/// TFPS v0.3.1 and earlier have no `dropped`, and the refusal reaches the
/// operator with the hint. v0.4.0 and later have it, and answer in the shape
/// sipnab reads when `SIPNAB_TFPS_DB` names a database with a `drop_log`
/// table. A page one row short of what the peer holds knows that rows are
/// missing.
#[test]
fn a_real_peer_asked_for_drops_answers_or_names_the_gap() -> Result<(), TestError> {
    let Some(ctl) = real_ctl("a_real_peer_asked_for_drops_answers_or_names_the_gap")? else {
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    let db = std::env::var_os(DB_VAR).map_or_else(|| dir.path().join("no-such.db"), PathBuf::from);
    let locator = TfpsLocator::new(Some(ctl), Some(db.clone()));
    match locator.dropped(100_000) {
        Ok(Reply::Answered { value, .. }) => {
            assert!(
                std::env::var_os(DB_VAR).is_some(),
                "a database that does not exist cannot answer: {value:?}"
            );
            assert!(
                value
                    .rows
                    .iter()
                    .all(|r| !r.ip.is_empty() && r.drops >= r.events),
                "every row names its source, and the kernel's count is at \
                 least the sample: {value:?}"
            );
            let held = value.rows.len();
            assert!(held > 0, "{DB_VAR} names a database without drop rows");
            for (page, more) in [(held - 1, true), (held, false), (held + 1, false)] {
                let Reply::Answered { value, .. } = locator.dropped(page)? else {
                    return Err("the peer answered a moment ago".into());
                };
                assert_eq!(
                    (value.rows.len(), value.more),
                    (page.min(held), more),
                    "a page of {page} from a peer that holds {held}"
                );
            }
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
