// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The TFPS contract, enforced on this side.
//!
//! Every fixture under `tests/fixtures/tfps-*` carries exactly the keys, in
//! order, that `tfps_ctl --json` emits at sippulse/tfps `master` `984577dc`,
//! the merge of sippulse/tfps#6 -- checked 2026-09-18 by running that binary.
//! `tfps-dropped-golden.jsonl` is newer: it is what `tfps_ctl dropped --json`
//! printed at sippulse/tfps `master` `cb90c384` on 2026-12-18, run against a
//! database holding one source of each attribution (an audit-log block, the
//! APIBAN feed, a manual ban and nothing).
//! Upstream ships no fixture files, so these are sipnab's own; the first test
//! pins each file's SHA-256 so an edit is deliberate, and
//! `upstreams_own_goldens_read_through_sipnabs_readers` holds them to the
//! JSON lines upstream's own unit tests assert. The two `sipnab-evidence-*`
//! fixtures are byte-identical to the copies on the fork's unmerged
//! `05-evidence-ingest` branch, the only TFPS code that reads them. The rest prove each fixture parses into the type sipnab reads it
//! through, and pin the argument shapes sipnab sends, in `tfps_ctl`'s own
//! grammar.
//!
//! # The executable is an input
//!
//! No test here needs TFPS. `tfps_ctl` is a shell script written into a
//! temporary directory: one that echoes a fixture, one that exits 3 with a
//! message, one that sleeps, one that records its arguments -- and, for the
//! ordinary case, a directory holding nothing. The locator is handed that
//! directory as its `PATH`, so a machine that does have TFPS installed sees
//! the same results as one that does not.
#![cfg(all(unix, feature = "native"))]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sipnab::security::tfps::{
    Invocation, NOT_INSTALLED_REASON, Reply, TfpsAction, TfpsActionAnswer, TfpsBanned, TfpsCommand,
    TfpsDropped, TfpsError, TfpsLabel, TfpsListAnswer, TfpsLocator, TfpsStatus, TfpsStatusAnswer,
};

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

#[path = "support/executable.rs"]
mod executable;

const STATUS: &str = include_str!("fixtures/tfps-status-golden.json");
const BANNED: &str = include_str!("fixtures/tfps-banned-golden.jsonl");
const DROPPED: &str = include_str!("fixtures/tfps-dropped-golden.jsonl");
const BAN: &str = include_str!("fixtures/tfps-ban-golden.jsonl");
const UNBAN: &str = include_str!("fixtures/tfps-unban-golden.jsonl");
const LABELS: &str = include_str!("fixtures/tfps-labels-golden.jsonl");
const EVIDENCE: &str = include_str!("fixtures/sipnab-evidence-golden.jsonl");
const EVIDENCE_RESULT: &str = include_str!("fixtures/sipnab-evidence-result-golden.jsonl");

/// Every fixture, with the digest of the bytes verified against the peer. A
/// byte moved here fails until the fixture is re-derived and re-pinned.
const PINNED: &[(&str, &str, &str)] = &[
    (
        "tfps-status-golden.json",
        STATUS,
        "815424e6ee4a4b2668c145bba039650480f929224a16fa60b864b777de45b6ba",
    ),
    (
        "tfps-banned-golden.jsonl",
        BANNED,
        "4ad2cef31de83b0f7ceacee1471d32e9be9b4980957f21bb01590586a15f11da",
    ),
    (
        "tfps-dropped-golden.jsonl",
        DROPPED,
        "5c5d2d246b711e352009f0b1c18684da279202176e75cca89cdae1027861df16",
    ),
    (
        "tfps-ban-golden.jsonl",
        BAN,
        "06fec15aa71a3a665b7c2e79276e7c9146e98f11f8ae066d9a4c274bc3e5139b",
    ),
    (
        "tfps-unban-golden.jsonl",
        UNBAN,
        "2511f25adb6d19fda7f7bf51495b61e7366345fcc695e68e7cae8285f2c0f5f9",
    ),
    (
        "tfps-labels-golden.jsonl",
        LABELS,
        "37b4cccc253e0e3230949a2356f72b533f391fc75f81bd18eb1a7702a821e10e",
    ),
    (
        "sipnab-evidence-golden.jsonl",
        EVIDENCE,
        "f970bef4633647733e03e466209e94dc2888d69636c832901707504221553167",
    ),
    (
        "sipnab-evidence-result-golden.jsonl",
        EVIDENCE_RESULT,
        "b31b2611670b369db616667bbd43bf25071a58b73dea2eb16b3553f8f9a47b3a",
    ),
];

/// A permit to act on TFPS: what `--allow-action tfps:rest` grants. The
/// contract under test is the argv and the reply, so these calls are made as
/// an enabled server would make them.
fn permit() -> Result<sipnab::security::actions::ActionPermit, TestError> {
    Ok(
        sipnab::security::actions::ActionPolicy::from_settings(&["tfps:rest".to_string()], &[])?
            .permit(
                sipnab::security::actions::ActionTarget::Tfps,
                sipnab::security::actions::ActionSurface::Rest,
            )
            .map_err(|e| e.to_string())?,
    )
}

/// The source most fixtures are about.
fn the_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))
}

/// The first non-empty line of a JSON Lines fixture.
fn first_line(text: &str) -> Result<&str, TestError> {
    Ok(text
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or("the fixture has a line")?)
}

/// Line `n` (1-based) of a JSON Lines fixture.
fn line(text: &str, n: usize) -> Result<&str, TestError> {
    Ok(text.lines().nth(n - 1).ok_or("the fixture has that line")?)
}

/// A directory holding one executable named `tfps_ctl`, or nothing.
struct FakeCtl {
    dir: tempfile::TempDir,
}

impl FakeCtl {
    /// A `tfps_ctl` that runs `body` under `/bin/sh`.
    fn with_body(body: &str) -> Result<Self, TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("tfps_ctl");
        executable::write_executable(&path, &format!("#!/bin/sh\n{body}\n"))?;
        Ok(Self { dir })
    }

    /// A `tfps_ctl` that prints `text` and exits 0, whatever it is asked.
    fn echoing(text: &str) -> Result<Self, TestError> {
        Self::with_body(&format!("cat <<'SIPNAB_FIXTURE'\n{text}\nSIPNAB_FIXTURE"))
    }

    /// A `tfps_ctl` that prints `text` and exits `code` -- TFPS's refusal
    /// convention: the structured result on stdout, the tally on stderr,
    /// exit 1.
    fn echoing_then_exiting(text: &str, code: i32, stderr: &str) -> Result<Self, TestError> {
        Self::with_body(&format!(
            "cat <<'SIPNAB_FIXTURE'\n{text}\nSIPNAB_FIXTURE\necho '{stderr}' >&2\nexit {code}"
        ))
    }

    /// A directory with no `tfps_ctl` in it at all.
    fn absent() -> Result<Self, TestError> {
        Ok(Self {
            dir: tempfile::tempdir()?,
        })
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("tfps_ctl")
    }

    /// A locator that finds this fake on `PATH` and nowhere else.
    fn on_path(&self) -> TfpsLocator {
        TfpsLocator::new(None, None).with_search_path(self.dir.path().as_os_str())
    }

    /// A locator told where this fake is outright.
    fn explicit(&self) -> TfpsLocator {
        TfpsLocator::new(Some(self.path()), None)
    }
}

/// The keys of every JSON object in `text` (one per line), as one set.
fn keys_of_every_line(text: &str) -> Result<BTreeSet<String>, TestError> {
    let mut all = BTreeSet::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line)?;
        let o = v.as_object().ok_or("fixture line is an object")?;
        for k in o.keys() {
            all.insert(k.clone());
        }
    }
    Ok(all)
}

/// `expected`, as a set.
fn set(expected: &[&str]) -> BTreeSet<String> {
    expected.iter().map(|s| (*s).to_string()).collect()
}

// ── The fixtures are what the emitter really prints ──────────────────

#[test]
fn every_fixture_is_pinned_to_its_verified_bytes() -> Result<(), TestError> {
    use sha2::{Digest, Sha256};
    for (name, text, expected) in PINNED {
        let digest: String = Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            &digest, expected,
            "tests/fixtures/{name} changed. These fixtures are what a released \
             `tfps_ctl --json` actually emits, verified by running it -- not a \
             shape anyone chose here. Change one only after the emitter \
             changes, re-derive it from real output, and re-pin the digest in \
             the same commit."
        );
    }
    assert_eq!(PINNED.len(), 8, "every shared fixture is pinned");
    Ok(())
}

/// The `--json` lines upstream's own unit tests assert, copied verbatim from
/// `crates/tfps/src/bin/tfps_ctl.rs` at sippulse/tfps `984577dc` (line numbers
/// at that commit). Only the subcommands sipnab asks are here.
const UPSTREAM_STATUS_ACTIVE: &str = r#"{"enforcement":"active","mode":null,"interface":null,"map":"own map id 7","blocked_now":3,"pairs":120,"peers":4,"last_checkpoint":1756800000,"db":"/var/lib/tfps/tfps.db","version":"0.1.0"}"#; // :2102
const UPSTREAM_STATUS_INACTIVE: &str = r#"{"enforcement":"inactive","mode":null,"interface":null,"map":null,"blocked_now":0,"pairs":120,"peers":4,"last_checkpoint":1756800000,"db":"/x","version":"0.1.0"}"#; // :2122
const UPSTREAM_BANNED_ATTRIBUTED: &str = r#"{"ip":"198.51.100.10","reason":"user-agent","detail":"pplsip","first_seen":1756917600,"expires":1756921200,"enforced":true}"#; // :2221
const UPSTREAM_BANNED_UNATTRIBUTED: &str = r#"{"ip":"198.51.100.12","reason":null,"detail":null,"first_seen":null,"expires":null,"enforced":true}"#; // :2232
const UPSTREAM_LOG: &str = r#"{"ip":"198.51.100.10","reason":"scanner","detail":"sipvicious","first_seen":1756800000,"expires":1756803600,"unbanned_at":null,"enforced":true,"disposition":"block"}"#; // :2429
const UPSTREAM_BAN: &str = r#"{"ip":"198.51.100.20","action":"ban","applied":true,"refused":null,"expires":1756921210,"source":"operator"}"#; // :2678
/// `dropped` reached sippulse/tfps `master` in commit `18609bcd` (2026-12-06,
/// merged as sippulse/tfps#15), after `984577dc`, so this golden is copied from
/// `crates/tfps/src/bin/tfps_ctl.rs` at `cb90c384` instead.
const UPSTREAM_DROPPED: &str = r#"{"ip":"198.51.100.7","drops":30,"events":4,"first_seen":100,"last_seen":160,"last_port":5060,"last_len":300,"last_proto":"udp","last_line":"OPTIONS sip:100@example.test SIP/2.0","reason":"scanner","detail":"sipvicious"}"#; // :3430

/// Upstream's own goldens, through the code path sipnab reads a live peer
/// with, and read into the right fields: a renamed key on either side leaves
/// an `Option` field `None` and still parses, so the VALUES are asserted.
#[test]
fn upstreams_own_goldens_read_through_sipnabs_readers() -> Result<(), TestError> {
    fn answered<T>(reply: Reply<T>) -> Result<T, TestError> {
        Ok(match reply {
            Reply::Answered { value, .. } => value,
            Reply::NotInstalled { reason } => {
                return Err(format!("an explicit fake is installed: {reason}").into());
            }
        })
    }

    let s = answered(
        FakeCtl::echoing(UPSTREAM_STATUS_ACTIVE)?
            .explicit()
            .status()?,
    )?;
    assert_eq!(
        (
            s.enforcement.as_str(),
            s.map.as_deref(),
            s.blocked_now,
            s.pairs,
            s.peers,
            s.last_checkpoint
        ),
        (
            "active",
            Some("own map id 7"),
            3,
            Some(120),
            Some(4),
            Some(1_756_800_000)
        )
    );
    assert_eq!(
        (s.mode, s.interface),
        (None, None),
        "upstream never fills these"
    );
    let s = answered(
        FakeCtl::echoing(UPSTREAM_STATUS_INACTIVE)?
            .explicit()
            .status()?,
    )?;
    assert_eq!(
        (s.enforcement.as_str(), s.map, s.blocked_now),
        ("inactive", None, 0)
    );

    let banned = answered(
        FakeCtl::echoing(&format!(
            "{UPSTREAM_BANNED_ATTRIBUTED}\n{UPSTREAM_BANNED_UNATTRIBUTED}"
        ))?
        .explicit()
        .banned()?,
    )?;
    assert_eq!(banned.len(), 2);
    assert_eq!(
        (
            banned[0].reason.as_deref(),
            banned[0].detail.as_deref(),
            banned[0].first_seen,
            banned[0].expires
        ),
        (
            Some("user-agent"),
            Some("pplsip"),
            Some(1_756_917_600),
            Some(1_756_921_200)
        )
    );
    assert_eq!(
        (
            banned[1].reason.as_deref(),
            banned[1].first_seen,
            banned[1].expires,
            banned[1].enforced
        ),
        (None, None, None, true)
    );

    let log = answered(FakeCtl::echoing(UPSTREAM_LOG)?.explicit().labels(50)?)?.rows;
    assert_eq!(
        (
            log[0].reason.as_str(),
            log[0].detail.as_str(),
            log[0].expires,
            log[0].disposition.as_str()
        ),
        ("scanner", "sipvicious", Some(1_756_803_600), "block")
    );

    let ban = answered(FakeCtl::echoing(UPSTREAM_BAN)?.explicit().ban(
        &permit()?,
        the_ip(),
        Some(3600),
    )?)?;
    assert_eq!(
        (
            ban.action.as_str(),
            ban.applied,
            ban.refused.as_deref(),
            ban.expires,
            ban.source.as_str()
        ),
        ("ban", true, None, Some(1_756_921_210), "operator")
    );

    let dropped = answered(FakeCtl::echoing(UPSTREAM_DROPPED)?.explicit().dropped(50)?)?.rows;
    assert_eq!(
        (
            dropped[0].ip.as_str(),
            dropped[0].drops,
            dropped[0].events,
            dropped[0].first_seen,
            dropped[0].last_seen,
            dropped[0].last_port,
            dropped[0].last_len,
            dropped[0].last_proto.as_str(),
            dropped[0].last_line.as_str(),
            dropped[0].reason.as_deref(),
            dropped[0].detail.as_deref(),
            dropped[0].source.as_deref(),
        ),
        (
            "198.51.100.7",
            30,
            4,
            100,
            160,
            5060,
            300,
            "udp",
            "OPTIONS sip:100@example.test SIP/2.0",
            Some("scanner"),
            Some("sipvicious"),
            None,
        ),
        "every field of upstream's dropped golden is read into its place"
    );
    Ok(())
}

/// Where a fixture line and an upstream golden describe the same case they
/// are the same bytes, so the fixtures cannot drift from what upstream asserts.
#[test]
fn the_fixtures_repeat_upstreams_goldens_byte_for_byte() -> Result<(), TestError> {
    for (fixture, name, golden) in [
        (
            BANNED,
            "tfps-banned-golden.jsonl",
            UPSTREAM_BANNED_ATTRIBUTED,
        ),
        (
            BANNED,
            "tfps-banned-golden.jsonl",
            UPSTREAM_BANNED_UNATTRIBUTED,
        ),
        (LABELS, "tfps-labels-golden.jsonl", UPSTREAM_LOG),
        (BAN, "tfps-ban-golden.jsonl", UPSTREAM_BAN),
    ] {
        assert!(
            fixture.lines().any(|l| l == golden),
            "tests/fixtures/{name} no longer carries upstream's golden {golden}"
        );
    }
    Ok(())
}

// ── Each fixture parses into the type, and carries exactly the agreed keys ──

#[test]
fn the_status_fixture_parses_and_carries_every_agreed_field() -> Result<(), TestError> {
    let s: TfpsStatus = serde_json::from_str(STATUS)?;
    assert_eq!(s.enforcement, "active");
    // A released `tfps_ctl` opens the block map, not the XDP program, so it
    // cannot see either of these and always answers null. `map` is the one
    // enforcement fact it does have.
    assert_eq!(s.mode, None);
    assert_eq!(s.interface, None);
    assert_eq!(s.map.as_deref(), Some("own map id 7"));
    assert_eq!(s.blocked_now, 3);
    assert_eq!(s.pairs, Some(120));
    assert_eq!(s.peers, Some(4));
    assert_eq!(s.last_checkpoint, Some(1_756_800_500));
    assert_eq!(s.db, "/var/lib/tfps/tfps.db");
    assert_eq!(s.version, "0.2.1");
    assert_eq!(
        keys_of_every_line(STATUS)?,
        set(&[
            "enforcement",
            "mode",
            "interface",
            "map",
            "blocked_now",
            "pairs",
            "peers",
            "last_checkpoint",
            "db",
            "version"
        ])
    );
    // `null` where TFPS could not look, per its own contract.
    let inactive: TfpsStatus = serde_json::from_str(
        r#"{"enforcement":"inactive","mode":null,"interface":null,"map":null,"blocked_now":0,"pairs":null,"peers":null,"last_checkpoint":null,"db":"/x","version":"0.2.1"}"#,
    )?;
    assert_eq!(inactive.mode, None);
    Ok(())
}

/// Every row of the ban table, including the one that is all `null` but the
/// address: a block that predates any audit row.
#[test]
fn the_banned_fixture_parses_and_carries_every_agreed_field() -> Result<(), TestError> {
    let rows: Vec<TfpsBanned> = BANNED
        .lines()
        .map(|l| -> Result<_, TestError> { Ok(serde_json::from_str(l)?) })
        .collect::<Result<_, TestError>>()?;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].ip, "198.51.100.10");
    assert_eq!(rows[0].reason.as_deref(), Some("user-agent"));
    assert_eq!(rows[0].detail.as_deref(), Some("pplsip"));
    // Epoch seconds, not RFC 3339: a released TFPS renders every time this
    // way and leaves presentation to the reader.
    assert_eq!(rows[0].first_seen, Some(1_756_917_600));
    assert_eq!(rows[0].expires, Some(1_756_921_200));
    assert!(rows[0].enforced);
    assert_eq!(rows[1].reason.as_deref(), Some("apiban"));
    assert_eq!(rows[1].first_seen, None, "a feed entry has no first_seen");
    assert_eq!(
        (
            rows[2].reason.as_deref(),
            rows[2].detail.as_deref(),
            rows[2].expires
        ),
        (None, None, None),
        "a block with no audit row is all null but the address"
    );
    assert_eq!(
        keys_of_every_line(BANNED)?,
        set(&[
            "ip",
            "reason",
            "detail",
            "first_seen",
            "expires",
            "enforced"
        ])
    );
    Ok(())
}

/// Rows `tfps_ctl` v0.5.0 (the released x86_64 program) printed on 2026-12-30
/// for a source that failed its passwords without echoing a nonce sent to it.
/// TFPS v0.4.0 introduced the reason `auth-unproven` for that case. A reason
/// is TFPS's own word, and sipnab hands on one it has never seen.
const BANNED_UNPROVEN_050: &str = r#"{"ip":"10.99.0.3","reason":"auth-unproven","detail":"rejected","first_seen":1798637789,"expires":1798641388,"enforced":true}"#;
const DROPPED_UNPROVEN_050: &str = r#"{"ip":"10.99.0.3","drops":6,"events":6,"first_seen":1798637789,"last_seen":1798637795,"last_port":5060,"last_len":464,"last_proto":"udp","last_line":"REGISTER sip:10.99.0.1 SIP/2.0","reason":"auth-unproven","detail":"rejected"}"#;
const LABEL_UNPROVEN_050: &str = r#"{"ip":"10.99.0.3","reason":"auth-unproven","detail":"rejected","first_seen":1798637789,"expires":null,"unbanned_at":null,"enforced":true,"disposition":"block"}"#;

#[test]
fn a_reason_new_in_tfps_0_4_reaches_the_reader_unchanged() -> Result<(), TestError> {
    let banned: TfpsBanned = serde_json::from_str(BANNED_UNPROVEN_050)?;
    let dropped: TfpsDropped = serde_json::from_str(DROPPED_UNPROVEN_050)?;
    let label: TfpsLabel = serde_json::from_str(LABEL_UNPROVEN_050)?;
    assert_eq!(
        (
            banned.reason.as_deref(),
            dropped.reason.as_deref(),
            label.reason.as_str()
        ),
        (
            Some("auth-unproven"),
            Some("auth-unproven"),
            "auth-unproven"
        ),
        "TFPS's word for the reason, in every list that carries one"
    );
    Ok(())
}

/// A `banned --json` row for a hand-placed ban, as sippulse/tfps `68628398`
/// and every release since v0.3.0 write it: `BannedDoc` has an optional
/// `source` between `detail` and `first_seen`, and `manual_attribution` gives
/// a ban with no `--reason` the reason `manual` and the detail `no reason
/// given` (crates/tfps/src/bin/tfps_ctl.rs at that commit, the test
/// `banned_json_names_who_placed_a_manual_ban`). sipnab's `ban` passes no
/// `--source`, so the row names `operator`. Built by hand from that source,
/// not captured from a run: no TFPS runs here.
const BANNED_MANUAL_68628398: &str = r#"{"ip":"198.51.100.20","reason":"manual","detail":"no reason given","source":"operator","first_seen":null,"expires":1756921210,"enforced":true}"#;

/// The key TFPS added at `68628398` is read past, not refused, and the rest of
/// the row still lands in its fields.
#[test]
fn a_manual_ban_row_with_its_source_parses() -> Result<(), TestError> {
    let row: TfpsBanned = serde_json::from_str(BANNED_MANUAL_68628398)
        .map_err(|e| format!("a 68628398 banned row must parse: {e}"))?;
    assert_eq!(
        (
            row.ip.as_str(),
            row.reason.as_deref(),
            row.detail.as_deref(),
            row.first_seen,
            row.expires,
            row.enforced
        ),
        (
            "198.51.100.20",
            Some("manual"),
            Some("no reason given"),
            None,
            Some(1_756_921_210),
            true
        ),
        "every field but `source` is read into its place"
    );
    Ok(())
}

#[test]
fn the_dropped_fixture_parses_and_carries_every_agreed_field() -> Result<(), TestError> {
    let rows: Vec<TfpsDropped> = DROPPED
        .lines()
        .map(|l| -> Result<_, TestError> { Ok(serde_json::from_str(l)?) })
        .collect::<Result<_, TestError>>()?;
    assert_eq!(rows.len(), 4, "one row per attribution");
    assert_eq!(
        (rows[0].ip.as_str(), rows[0].drops, rows[0].events),
        ("198.51.100.10", 4200, 40),
        "the kernel's exact count and the sampled events"
    );
    assert_eq!(
        (rows[0].first_seen, rows[0].last_seen),
        (1_796_083_205, 1_796_086_800),
        "times are epoch seconds"
    );
    assert_eq!(
        (
            rows[0].last_port,
            rows[0].last_len,
            rows[0].last_proto.as_str()
        ),
        (5060, 412, "udp"),
        "the latest drop's port, length and protocol"
    );
    assert_eq!(
        rows[0].last_line, "OPTIONS sip:100@198.51.100.1 SIP/2.0",
        "the latest sampled request line"
    );
    assert_eq!(
        (rows[0].reason.as_deref(), rows[0].detail.as_deref()),
        (Some("user-agent"), Some("friendly-scanner")),
        "an audit-log block keeps its reason and detail"
    );
    assert_eq!(
        (rows[1].reason.as_deref(), rows[1].last_proto.as_str()),
        (Some("apiban"), "tcp"),
        "a feed block, sampled over TCP"
    );
    assert_eq!(
        (
            rows[2].reason.as_deref(),
            rows[2].detail.as_deref(),
            rows[2].source.as_deref()
        ),
        (Some("manual"), Some("toll fraud test calls"), Some("noc")),
        "a manual ban names who placed it"
    );
    assert_eq!(rows[0].source, None, "only a manual ban carries `source`");
    assert_eq!(
        (rows[3].reason.as_deref(), rows[3].detail.as_deref()),
        (None, None),
        "nothing explains the block, and the row says so"
    );
    assert_eq!(rows[3].last_line, "", "no request line was sampled");
    assert_eq!(
        keys_of_every_line(DROPPED)?,
        set(&[
            "ip",
            "drops",
            "events",
            "first_seen",
            "last_seen",
            "last_port",
            "last_len",
            "last_proto",
            "last_line",
            "reason",
            "detail",
            "source",
        ])
    );
    Ok(())
}

/// Every outcome `ban` can answer with: applied with an expiry, applied
/// forever, refused as the host's own address, refused by `ignoreip`, and
/// refused as invalid with no address at all.
#[test]
fn the_ban_fixture_parses_every_outcome() -> Result<(), TestError> {
    let rows: Vec<TfpsAction> = BAN
        .lines()
        .map(|l| -> Result<_, TestError> { Ok(serde_json::from_str(l)?) })
        .collect::<Result<_, TestError>>()?;
    assert_eq!(rows.len(), 5);
    assert!(
        rows.iter()
            .all(|r| r.action == "ban" && r.source == "operator")
    );
    assert_eq!(rows[0].ip.as_deref(), Some("198.51.100.20"));
    assert!(rows[0].applied && rows[0].refused.is_none());
    assert_eq!(rows[0].expires, Some(1_756_921_210));
    assert!(rows[1].applied && rows[1].expires.is_none(), "forever");
    let refusals: Vec<&str> = rows[2..]
        .iter()
        .filter_map(|r| r.refused.as_deref())
        .collect();
    // TFPS's own glossary: `local` is an address of the host, `declared` an
    // operator ignoreip entry, `kernel` a failed map write -- which is
    // enforcement broken, not policy, and must stay its own term.
    assert_eq!(refusals, ["local", "declared", "kernel"]);
    assert!(rows[2..].iter().all(|r| !r.applied));
    // There is no `invalid` row: a released `tfps_ctl ban` parses its
    // addresses with `?` before any per-address work, so an unparseable one
    // aborts the whole command instead of producing a line.
    assert!(rows.iter().all(|r| r.ip.is_some()));
    assert_eq!(
        keys_of_every_line(BAN)?,
        set(&["ip", "action", "applied", "refused", "expires", "source"])
    );
    Ok(())
}

#[test]
fn the_unban_fixture_parses_every_outcome() -> Result<(), TestError> {
    let rows: Vec<TfpsAction> = UNBAN
        .lines()
        .map(|l| -> Result<_, TestError> { Ok(serde_json::from_str(l)?) })
        .collect::<Result<_, TestError>>()?;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|r| r.action == "unban" && r.expires.is_none())
    );
    assert!(rows[0].applied);
    assert_eq!(rows[1].refused.as_deref(), Some("not-blocked"));
    // No `invalid` row: `unban` parses with `?` too, so an unparseable address
    // aborts the command rather than producing a line.
    assert_eq!(
        keys_of_every_line(UNBAN)?,
        set(&["ip", "action", "applied", "refused", "expires", "source"])
    );
    Ok(())
}

/// The label export parses into the typed row too. `tfps_label_corpus_test`
/// reads it structurally for the harness; `tfps_labels` hands it to an agent
/// through this type, and both must accept the same bytes.
#[test]
fn the_labels_fixture_parses_into_the_typed_row() -> Result<(), TestError> {
    let rows: Vec<TfpsLabel> = LABELS
        .lines()
        .map(|l| -> Result<_, TestError> { Ok(serde_json::from_str(l)?) })
        .collect::<Result<_, TestError>>()?;
    assert_eq!(rows.len(), 3);
    // A released TFPS writes only `block`: `block_log` has four columns and no
    // way to record the exempt or would-block classes. The vocabulary is
    // CONTEXT.md's, so this is the glossary term, not the past tense.
    let dispositions: BTreeSet<&str> = rows.iter().map(|r| r.disposition.as_str()).collect();
    assert_eq!(dispositions, ["block"].into());
    assert!(
        rows.iter().any(|r| r.expires == Some(0))
            && rows.iter().any(|r| r.expires.is_none())
            && rows.iter().any(|r| r.unbanned_at.is_some()),
        "all three meanings of expires and the operator lift must survive the typed read"
    );
    Ok(())
}

/// What `tfps_ctl ingest` answers, per evidence line, is an action with
/// `source: "sipnab"` -- the same type `ban --json` prints. sipnab does not
/// read that stream back today; the fixture is pinned so that when it does,
/// the type is already the right one.
#[test]
fn the_evidence_result_fixture_is_an_action_per_line_from_sipnab() -> Result<(), TestError> {
    let rows: Vec<TfpsAction> = EVIDENCE_RESULT
        .lines()
        .map(|l| -> Result<_, TestError> { Ok(serde_json::from_str(l)?) })
        .collect::<Result<_, TestError>>()?;
    assert_eq!(rows.len(), 5);
    assert!(
        rows.iter()
            .all(|r| r.source == "sipnab" && r.action == "ban")
    );
    assert_eq!(
        rows.iter().filter(|r| r.applied).count(),
        2,
        "two findings became bans; the host, the ignoreip entry and the torn line did not"
    );
    Ok(())
}

// ── Locating the executable ──────────────────────────────────────────

#[test]
fn an_empty_search_path_finds_nothing() -> Result<(), TestError> {
    let fake = FakeCtl::absent()?;
    assert_eq!(fake.on_path().locate(), None);
    assert_eq!(
        TfpsLocator::new(None, None).locate_in(None),
        None,
        "no PATH at all is the same answer"
    );
    Ok(())
}

#[test]
fn an_executable_on_the_search_path_is_found() -> Result<(), TestError> {
    let fake = FakeCtl::echoing(STATUS)?;
    assert_eq!(fake.on_path().locate(), Some(fake.path()));
    Ok(())
}

/// A directory entry that is not a regular file is not the program.
#[test]
fn a_directory_named_tfps_ctl_is_not_the_program() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    std::fs::create_dir(dir.path().join("tfps_ctl"))?;
    let locator = TfpsLocator::new(None, None).with_search_path(dir.path().as_os_str());
    assert_eq!(locator.locate(), None);
    Ok(())
}

#[test]
fn an_explicit_path_wins_over_the_search_path() -> Result<(), TestError> {
    let on_path = FakeCtl::echoing(STATUS)?;
    let named = PathBuf::from("/opt/tfps/bin/tfps_ctl");
    let locator = TfpsLocator::new(Some(named.clone()), None)
        .with_search_path(on_path.dir.path().as_os_str());
    assert_eq!(
        locator.locate(),
        Some(named),
        "the operator named a program; PATH is not consulted"
    );
    Ok(())
}

#[test]
fn the_flag_wins_over_the_config_file() -> Result<(), TestError> {
    let flag = Path::new("/from/flag");
    let cfg = Path::new("/from/config");
    let db = Path::new("/var/lib/tfps/tfps.db");
    let both = TfpsLocator::resolve(Some(flag), Some(cfg), Some(db));
    assert_eq!(both.ctl(), Some(flag));
    assert_eq!(both.db(), Some(db));
    let config_only = TfpsLocator::resolve(None, Some(cfg), None);
    assert_eq!(config_only.ctl(), Some(cfg));
    assert_eq!(config_only.db(), None);
    let neither = TfpsLocator::resolve(None, None, None);
    assert_eq!(
        neither,
        TfpsLocator::default(),
        "nothing configured is the default"
    );
    Ok(())
}

// ── The argument shapes sipnab sends, in tfps_ctl's grammar ─────────

/// Every argv, exactly. `tfps_ctl` parses `--flag value` as two elements and
/// nothing else, and answers `log` and `dropped` with 50 rows unless
/// `--limit` is given. A caller never receives more than one page.
#[test]
fn a_callers_limit_never_gets_more_than_a_page() {
    use sipnab::security::tfps::page_rows;
    for (limit, rows, why) in [
        (None, 1000, "absent: a page"),
        (Some(0), 1000, "0 is the default, as elsewhere"),
        (Some(250), 250, "a limit a page holds is kept"),
        (Some(1000), 1000, "exactly a page"),
        (Some(5000), 1000, "more than a page is a page"),
        (Some(u64::MAX), 1000, "more than a machine word is a page"),
    ] {
        assert_eq!(page_rows(limit, 1000), rows, "{limit:?}: {why}");
    }
}

/// The peer stops at the limit it is given and does not say so. One row more
/// than the page tells the two cases apart, on either side of the edge.
#[test]
fn a_page_knows_whether_tfps_holds_more() -> Result<(), TestError> {
    let rows: Vec<&str> = LABELS.lines().collect();
    assert_eq!(rows.len(), 3, "the fixture this test counts on");
    for (page, kept, more) in [(2, 2, true), (3, 3, false), (4, 3, false)] {
        // `$4` is the value of `--limit`: the argv is pinned below.
        let fake = FakeCtl::with_body(&format!(
            "head -n \"$4\" <<'SIPNAB_FIXTURE'\n{LABELS}SIPNAB_FIXTURE"
        ))?;
        let Reply::Answered { value, .. } = fake.explicit().labels(page)? else {
            return Err("an explicit fake is installed".into());
        };
        assert_eq!(
            (value.rows.len(), value.more),
            (kept, more),
            "a page of {page} from a log of 3"
        );
    }
    Ok(())
}

#[test]
fn every_command_has_the_agreed_argv() -> Result<(), TestError> {
    let argv = |cmd: &TfpsCommand, db: Option<&Path>| -> Vec<String> {
        cmd.argv(db)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    };
    assert_eq!(argv(&TfpsCommand::Status, None), ["status", "--json"]);
    assert_eq!(argv(&TfpsCommand::Banned, None), ["banned", "--json"]);
    assert_eq!(
        argv(&TfpsCommand::Dropped { limit: 1001 }, None),
        ["dropped", "--json", "--limit", "1001"],
        "without --limit TFPS answers 50 rows"
    );
    assert_eq!(
        argv(&TfpsCommand::Labels { limit: 250 }, None),
        ["log", "--json", "--limit", "250"]
    );
    assert_eq!(
        argv(
            &TfpsCommand::Ban {
                ip: the_ip(),
                ttl_secs: None
            },
            None
        ),
        ["ban", "--json", "198.51.100.20"]
    );
    assert_eq!(
        argv(
            &TfpsCommand::Ban {
                ip: the_ip(),
                ttl_secs: Some(86_400)
            },
            None
        ),
        ["ban", "--json", "198.51.100.20", "--ttl", "86400"]
    );
    assert_eq!(
        argv(&TfpsCommand::Unban { ip: the_ip() }, None),
        ["unban", "--json", "198.51.100.20"]
    );
    assert_eq!(
        argv(
            &TfpsCommand::Status,
            Some(Path::new("/var/lib/tfps/tfps.db"))
        ),
        ["status", "--json", "--db", "/var/lib/tfps/tfps.db"],
        "[tfps] db is passed through on every command"
    );
    assert!(
        TfpsCommand::Ban {
            ip: the_ip(),
            ttl_secs: None
        }
        .refusal_carries_a_result()
            && TfpsCommand::Unban { ip: the_ip() }.refusal_carries_a_result()
            && !TfpsCommand::Status.refusal_carries_a_result()
            && !TfpsCommand::Labels { limit: 50 }.refusal_carries_a_result(),
        "only the two actions answer a refusal with a result"
    );
    Ok(())
}

/// The database path is one `argv` element after `--db`, whatever it holds.
/// Proved on the wire: the fake records what it received, one per line.
#[test]
fn the_database_path_arrives_as_its_own_argument() -> Result<(), TestError> {
    let fake = FakeCtl::with_body(&format!(
        "for a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$(dirname \"$0\")/argv\"\n\
         cat <<'SIPNAB_FIXTURE'\n{STATUS}\nSIPNAB_FIXTURE"
    ))?;
    let db = PathBuf::from("/var/lib/tfps/space in name.db");
    let locator = TfpsLocator::new(Some(fake.path()), Some(db));
    assert!(matches!(locator.status()?, Reply::Answered { .. }));
    let recorded = std::fs::read_to_string(fake.dir.path().join("argv"))?;
    assert_eq!(
        recorded.lines().collect::<Vec<_>>(),
        ["status", "--json", "--db", "/var/lib/tfps/space in name.db"],
        "the path reached the program as one argument and no shell saw it"
    );
    Ok(())
}

// ── Invoking it ──────────────────────────────────────────────────────

/// The ordinary case on a bare machine: an answer, with the one agreed
/// reason, and no error.
#[test]
fn an_absent_peer_is_an_answer_not_an_error() -> Result<(), TestError> {
    let fake = FakeCtl::absent()?;
    let got = fake.on_path().invoke(&TfpsCommand::Status)?;
    assert_eq!(
        got,
        Invocation::NotInstalled {
            reason: NOT_INSTALLED_REASON.to_string()
        }
    );
    assert_eq!(
        NOT_INSTALLED_REASON, "tfps_ctl not found on PATH; pass --tfps-ctl or [tfps] ctl",
        "the reason is part of the contract: both doors and the docs quote it"
    );
    let typed = fake.on_path().status()?;
    assert!(matches!(typed, Reply::NotInstalled { .. }));
    Ok(())
}

/// An explicit path that does not run is a misconfiguration, reported as
/// one -- not folded into "not installed", which would tell the operator to
/// pass the flag they already passed.
#[test]
fn an_explicit_path_that_cannot_run_is_an_error_naming_it() -> Result<(), TestError> {
    let missing = PathBuf::from("/nonexistent/sipnab-test/tfps_ctl");
    let err = TfpsLocator::new(Some(missing.clone()), None)
        .invoke(&TfpsCommand::Status)
        .err()
        .ok_or("a path that does not exist cannot be spawned")?;
    assert!(
        matches!(&err, TfpsError::Spawn { ctl, .. } if *ctl == missing),
        "{err}"
    );
    assert!(err.to_string().contains(&missing.display().to_string()));
    Ok(())
}

/// A freshly written executable can be open for writing at the moment sipnab
/// execs it -- by the installer that wrote it, or by a forked child of some
/// other thread that inherited the write descriptor and has not exec'd yet.
/// The kernel answers `ETXTBSY`. That is a moment, not a state, and sipnab
/// waits it out rather than reporting a peer that is there as one it cannot
/// run. Reproduced deterministically: the test holds the write handle open
/// itself and lets go after 50 ms.
///
/// Linux only, and the reason is the reproduction rather than the behavior.
/// `ETXTBSY` on `execve` while a writable descriptor is open is a Linux
/// guarantee; macOS does not enforce it, so the exec there succeeds at once,
/// nothing is retried, and the test measures a wait that never had to happen.
/// The retry path itself is not platform-specific -- only this way of
/// provoking it is.
#[cfg(target_os = "linux")]
#[test]
fn a_peer_busy_being_written_is_retried_not_refused() -> Result<(), TestError> {
    let fake = FakeCtl::echoing(STATUS)?;
    let held = std::fs::OpenOptions::new().append(true).open(fake.path())?;
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
    });
    let started = std::time::Instant::now();
    let reply = fake.explicit().status()?;
    assert!(matches!(reply, Reply::Answered { .. }), "{reply:?}");
    assert!(
        started.elapsed() >= Duration::from_millis(40),
        "the answer arrived before the handle was released, so nothing was retried"
    );
    release.join().map_err(|_| "thread panicked")?;
    Ok(())
}

/// The same moment, stretched the way a loaded host stretches it. A writer
/// told to let go after 50 ms left the file busy past the half second
/// sipnab used to wait, on a loaded host, whether the writer was this
/// process or another one (see `ETXTBSY_PATIENCE` in `src/security/tfps.rs`
/// for the counts). Nothing bounds that but the scheduler, so sipnab waits
/// five seconds; this holds the handle for one, which the old half second
/// refused every time.
#[cfg(target_os = "linux")]
#[test]
fn a_peer_busy_for_more_than_half_a_second_is_still_waited_for() -> Result<(), TestError> {
    let fake = FakeCtl::echoing(STATUS)?;
    let held = std::fs::OpenOptions::new().append(true).open(fake.path())?;
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        drop(held);
    });
    let reply = fake.explicit().status()?;
    assert!(matches!(reply, Reply::Answered { .. }), "{reply:?}");
    release.join().map_err(|_| "thread panicked")?;
    Ok(())
}

#[test]
fn a_zero_exit_is_answered_with_its_stdout() -> Result<(), TestError> {
    let fake = FakeCtl::echoing(STATUS)?;
    match fake.explicit().invoke(&TfpsCommand::Status)? {
        Invocation::Answered {
            ctl,
            status,
            stdout,
            ..
        } => {
            assert_eq!(ctl, fake.path());
            assert_eq!(status, Some(0));
            assert_eq!(stdout.trim(), STATUS.trim());
        }
        other => return Err(format!("expected an answer, got {other:?}").into()),
    }
    Ok(())
}

/// The peer's own diagnosis, verbatim. Paraphrasing it would lose the part
/// that says what to fix.
#[test]
fn a_non_zero_exit_is_an_error_carrying_stderr_verbatim() -> Result<(), TestError> {
    let fake = FakeCtl::with_body("echo 'database is locked: /var/lib/tfps/tfps.db' >&2; exit 3")?;
    let err = fake.explicit().banned().err().ok_or("exit 3 is an error")?;
    match &err {
        TfpsError::Failed {
            status,
            stderr,
            subcommand,
            ..
        } => {
            assert_eq!(*status, Some(3));
            assert_eq!(stderr.trim(), "database is locked: /var/lib/tfps/tfps.db");
            assert_eq!(subcommand, "banned");
        }
        other => return Err(format!("expected Failed, got {other:?}").into()),
    }
    assert!(
        err.to_string()
            .contains("database is locked: /var/lib/tfps/tfps.db"),
        "the rendered error carries stderr: {err}"
    );
    Ok(())
}

/// TFPS's `ban` exits 1 when the request was refused and still prints the
/// structured line. That is the peer answering, and it is reported as an
/// answer: `applied: false`, `refused: "self"`.
/// A `tfps_ctl` from a tagged TFPS release rejects `--json` in its argument
/// parser: `error: unknown option: --json`, the usage text, exit 2. Read from
/// `crates/tfps/src/bin/tfps_ctl.rs` at v0.2.1, the newest tag on 2026-09-18.
/// JSON output reached sippulse/tfps `master` in #6 (merge commit `984577dc`)
/// and TFPS v0.3.0 is the first release that carries it, so this is what an
/// operator with an older packaged TFPS meets on every question sipnab asks.
/// They get the peer's own words AND which release to install.
#[test]
fn a_released_peer_without_json_is_told_where_json_is() -> Result<(), TestError> {
    let fake = FakeCtl::with_body(
        "printf 'error: unknown option: --json\\n\\nUSAGE: tfps_ctl <command> [options]\\n' >&2\nexit 2",
    )?;
    let msg = fake
        .explicit()
        .status()
        .err()
        .ok_or("a tfps_ctl without --json cannot answer")?
        .to_string();
    assert!(
        msg.contains("unknown option: --json"),
        "the peer's own words must survive: {msg}"
    );
    assert!(
        msg.contains("sippulse/tfps#6")
            && msg.contains(sipnab::security::tfps::JSON_MODE_SINCE)
            && msg.contains("v0.2.1"),
        "the operator must be told where --json came from, which release has \
         it and which releases lack it: {msg}"
    );
    Ok(())
}

/// TFPS v0.4.0 is the first release with `dropped`: v0.3.1 answers
/// `error: unknown command: dropped` and exit 1 (both run 2026-12-30). An
/// operator asking sipnab for kernel drops from an older TFPS is told which
/// release to install, not only that this one failed.
#[test]
fn a_peer_without_dropped_is_told_where_it_is() -> Result<(), TestError> {
    let fake = FakeCtl::with_body("echo 'error: unknown command: dropped' >&2\nexit 1")?;
    let msg = fake
        .explicit()
        .dropped(50)
        .err()
        .ok_or("a tfps_ctl without dropped cannot answer")?
        .to_string();
    assert!(
        msg.contains("unknown command: dropped"),
        "the peer's own words must survive: {msg}"
    );
    assert!(
        msg.contains(sipnab::security::tfps::DROPPED_HINT),
        "the operator must be told which TFPS has dropped: {msg}"
    );
    Ok(())
}

/// The hints are for the two capability gaps and nothing else. A failure
/// that is the operator's to fix -- here the database path -- keeps the
/// peer's words alone, so a hint never points at the wrong cause.
#[test]
fn an_ordinary_peer_failure_carries_no_capability_hint() -> Result<(), TestError> {
    let fake = FakeCtl::with_body(
        "echo 'error: opening /var/lib/tfps/tfps.db read-only: unable to open database file' >&2\nexit 1",
    )?;
    let msg = fake
        .explicit()
        .labels(50)
        .err()
        .ok_or("an unreadable database is a failure")?
        .to_string();
    assert!(msg.contains("unable to open database file"), "{msg}");
    assert!(
        !msg.contains("sippulse/tfps#6") && !msg.contains(sipnab::security::tfps::DROPPED_HINT),
        "a database error must not be dressed up as a missing capability: {msg}"
    );
    Ok(())
}

/// The `dropped` hint names one missing subcommand, so it is given for that
/// one alone. A `tfps_ctl` that does not know some other subcommand has a
/// different gap, and the `dropped` hint would send its operator after the
/// wrong thing.
#[test]
fn another_missing_subcommand_is_not_reported_as_the_dropped_gap() -> Result<(), TestError> {
    let fake = FakeCtl::with_body("echo 'error: unknown command: log' >&2\nexit 1")?;
    let msg = fake
        .explicit()
        .labels(50)
        .err()
        .ok_or("a tfps_ctl without log cannot answer")?
        .to_string();
    assert!(msg.contains("unknown command: log"), "{msg}");
    assert!(
        !msg.contains(sipnab::security::tfps::DROPPED_HINT),
        "a missing log subcommand is not the dropped gap: {msg}"
    );
    Ok(())
}

#[test]
fn a_refused_ban_exits_one_and_is_still_an_answer() -> Result<(), TestError> {
    let fake = FakeCtl::echoing_then_exiting(line(BAN, 3)?, 1, "error: 1 of 1 refused")?;
    let reply = fake
        .explicit()
        .ban(&permit()?, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), None)?;
    match reply {
        Reply::Answered { value, .. } => {
            assert!(!value.applied);
            assert_eq!(value.refused.as_deref(), Some("local"));
        }
        other => return Err(format!("expected an answer, got {other:?}").into()),
    }
    let fake = FakeCtl::echoing_then_exiting(line(UNBAN, 2)?, 1, "error: 1 of 1 not lifted")?;
    let reply = fake
        .explicit()
        .unban(&permit()?, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 21)))?;
    assert!(
        matches!(reply, Reply::Answered { value, .. } if value.refused.as_deref() == Some("not-blocked"))
    );
    Ok(())
}

/// Exit 1 with NOTHING readable on stdout is a failure, stderr and all --
/// the refusal convention does not turn every crash of `ban` into a result.
#[test]
fn a_ban_that_exits_one_without_a_result_is_a_failure() -> Result<(), TestError> {
    let fake = FakeCtl::with_body("echo 'error: cannot open block map: CAP_BPF' >&2; exit 1")?;
    let err = fake
        .explicit()
        .ban(&permit()?, the_ip(), None)
        .err()
        .ok_or("no result line means it failed")?;
    assert!(
        matches!(&err, TfpsError::Failed { status: Some(1), stderr, .. } if stderr.contains("CAP_BPF")),
        "{err}"
    );
    // And exit 1 on a command with no refusal convention is a failure even
    // with something parseable on stdout.
    let fake = FakeCtl::echoing_then_exiting(STATUS, 1, "error: whatever")?;
    let err = fake
        .explicit()
        .status()
        .err()
        .ok_or("status has no refusal convention")?;
    assert!(
        matches!(
            err,
            TfpsError::Failed {
                status: Some(1),
                ..
            }
        ),
        "{err}"
    );
    Ok(())
}

#[test]
fn output_that_is_not_the_contract_is_an_error() -> Result<(), TestError> {
    let fake = FakeCtl::echoing("this is not json")?;
    let err = fake.explicit().status().err().ok_or("not JSON")?;
    assert!(matches!(err, TfpsError::Unparseable { .. }), "{err}");
    // A list with one bad line among good ones is refused whole, for the
    // reason the label harness gives: a quietly shortened list describes a
    // smaller world than the peer reported.
    let fake = FakeCtl::echoing(&format!("{BANNED}not json\n"))?;
    let err = fake.explicit().banned().err().ok_or("one bad line")?;
    match err {
        TfpsError::Unparseable { what, .. } => {
            assert!(what.contains("line 4"), "names the line: {what}");
        }
        other => return Err(format!("expected Unparseable, got {other:?}").into()),
    }
    // One address asked, two results answered: reported, not resolved.
    let fake = FakeCtl::echoing(&format!("{}\n{}", line(BAN, 1)?, line(BAN, 2)?))?;
    let err = fake
        .explicit()
        .ban(&permit()?, the_ip(), None)
        .err()
        .ok_or("two lines")?;
    assert!(
        matches!(&err, TfpsError::Unparseable { what, .. } if what.contains("2 result lines")),
        "{err}"
    );
    Ok(())
}

/// The whole tree is stopped, not just the peer. The fake is a shell whose
/// `sleep` is a grandchild holding the pipe: killing the shell alone left the
/// reader waiting the full thirty seconds, which is how this test first ran,
/// and returning without waiting would have hidden an orphan that kept
/// running. So the fake records the grandchild's pid and the test checks it
/// is dead, not merely that the call came back.
#[test]
fn a_peer_that_hangs_is_stopped_and_reported() -> Result<(), TestError> {
    let fake = FakeCtl::with_body(
        "echo 'still opening the database' >&2\n\
         sleep 300 &\n\
         echo $! > \"$(dirname \"$0\")/sleep.pid\"\n\
         wait",
    )?;
    // The premise is a grandchild holding the pipe. On a loaded host the
    // shell can be stopped before it starts `sleep`, and then there is no
    // grandchild to check, so a run without one is repeated with twice the
    // timeout until the premise holds. The timeout is not what this test is
    // about -- any length that lets the shell start `sleep` will do -- so the
    // ladder only decides how slow a host it tolerates. It used to stop at
    // 3 s, and with the load average climbing to 146 it failed 3 runs in 200
    // that way; doubling up to 76.8 s keeps the first rung's 300 ms on an
    // idle host. The grandchild sleeps 300 s so the longest rung still
    // ends by the timeout, not by the sleep finishing.
    let pid_file = fake.dir.path().join("sleep.pid");
    let mut outcome = None;
    let ladder = std::iter::successors(Some(300u64), |ms| Some(ms * 2)).take(9);
    for timeout_ms in ladder {
        let _ = std::fs::remove_file(&pid_file);
        let started = std::time::Instant::now();
        let err = fake
            .explicit()
            .invoke_with(&TfpsCommand::Status, Duration::from_millis(timeout_ms))
            .err()
            .ok_or("a hang is an error")?;
        let elapsed = started.elapsed();
        if let Ok(text) = std::fs::read_to_string(&pid_file)
            && !text.trim().is_empty()
        {
            outcome = Some((err, elapsed, timeout_ms, text));
            break;
        }
    }
    let (err, elapsed, timeout_ms, text) =
        outcome.ok_or("the fake never started its grandchild, even with a 76.8 s timeout")?;
    assert!(
        elapsed < Duration::from_millis(timeout_ms) + Duration::from_secs(5),
        "the call took {elapsed:?} against a {timeout_ms} ms timeout: the reader \
         waited on a pipe the grandchild held",
    );
    let pid: i32 = text.trim().parse()?;
    // `kill(pid, 0)` asks whether the process exists without signaling it.
    // A moment's grace: the group kill is asynchronous with the wait.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut alive = true;
    while alive && std::time::Instant::now() < deadline {
        // SAFETY: signal 0 delivers nothing; it only reports existence.
        alive = unsafe { libc::kill(pid, 0) } == 0;
        if alive {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    if alive {
        // Do not leave it behind for the next test to trip over.
        // SAFETY: the pid is the grandchild this test's own fake started.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        return Err(format!(
            "the grandchild sleep (pid {pid}) survived the timeout: the process group was not killed"
        ).into());
    }
    match &err {
        TfpsError::TimedOut { after, stderr, .. } => {
            assert_eq!(*after, Duration::from_millis(timeout_ms));
            assert!(stderr.contains("still opening"), "{stderr}");
        }
        other => return Err(format!("expected TimedOut, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn the_typed_readers_reach_every_shape() -> Result<(), TestError> {
    let status = FakeCtl::echoing(STATUS)?.explicit().status()?;
    assert!(matches!(status, Reply::Answered { value, .. } if value.blocked_now == 3));

    let banned = FakeCtl::echoing(BANNED)?.explicit().banned()?;
    assert!(matches!(banned, Reply::Answered { value, .. } if value.len() == 3));

    let dropped = FakeCtl::echoing(DROPPED)?.explicit().dropped(50)?;
    assert!(
        matches!(&dropped, Reply::Answered { value, .. } if value.rows[0].drops == 4200),
        "the kernel's count is read: {dropped:?}"
    );

    let labels = FakeCtl::echoing(LABELS)?.explicit().labels(50)?;
    assert!(
        matches!(&labels, Reply::Answered { value, .. } if value.rows.len() == 3),
        "every row is read: {labels:?}"
    );

    let ban =
        FakeCtl::echoing(first_line(BAN)?)?
            .explicit()
            .ban(&permit()?, the_ip(), Some(3600))?;
    assert!(matches!(ban, Reply::Answered { value, .. } if value.applied));

    let unban = FakeCtl::echoing(first_line(UNBAN)?)?
        .explicit()
        .unban(&permit()?, the_ip())?;
    assert!(matches!(unban, Reply::Answered { value, .. } if value.action == "unban"));
    Ok(())
}

// ── What both doors answer with ──────────────────────────────────────

/// `installed: false` carries the reason and NOTHING else. A client keyed on
/// the presence of `status` must not find an empty one.
#[test]
fn the_absent_answer_is_exactly_installed_false_and_a_reason() -> Result<(), TestError> {
    let answer = TfpsStatusAnswer::from(Reply::<TfpsStatus>::NotInstalled {
        reason: NOT_INSTALLED_REASON.to_string(),
    });
    let v = serde_json::to_value(&answer)?;
    assert_eq!(
        v,
        serde_json::json!({"installed": false, "reason": NOT_INSTALLED_REASON})
    );

    let list = TfpsListAnswer::<TfpsBanned>::bounded(
        Reply::NotInstalled {
            reason: NOT_INSTALLED_REASON.to_string(),
        },
        50,
    );
    assert_eq!(
        serde_json::to_value(&list)?,
        serde_json::json!({"installed": false, "reason": NOT_INSTALLED_REASON})
    );

    let action = TfpsActionAnswer::from(Reply::<TfpsAction>::NotInstalled {
        reason: NOT_INSTALLED_REASON.to_string(),
    });
    assert_eq!(
        serde_json::to_value(&action)?,
        serde_json::json!({"installed": false, "reason": NOT_INSTALLED_REASON})
    );
    Ok(())
}

#[test]
fn a_present_answer_names_the_executable_and_carries_the_value() -> Result<(), TestError> {
    let s: TfpsStatus = serde_json::from_str(STATUS)?;
    let answer = TfpsStatusAnswer::from(Reply::Answered {
        ctl: PathBuf::from("/usr/local/bin/tfps_ctl"),
        value: s.clone(),
    });
    let v = serde_json::to_value(&answer)?;
    assert_eq!(v["installed"], true);
    assert_eq!(v["tfps_ctl"], "/usr/local/bin/tfps_ctl");
    assert_eq!(v["status"]["blocked_now"], 3);
    assert!(
        v.get("reason").is_none(),
        "no reason when there is an answer"
    );
    Ok(())
}

/// The door's row cap bounds a list the same way every page on the MCP
/// surface is bounded, and says so.
#[test]
fn a_list_answer_is_bounded_by_the_row_cap_and_says_so() -> Result<(), TestError> {
    let rows: Vec<TfpsLabel> = LABELS
        .lines()
        .map(|l| -> Result<_, TestError> { Ok(serde_json::from_str(l)?) })
        .collect::<Result<_, TestError>>()?;
    let reply = Reply::Answered {
        ctl: PathBuf::from("/x/tfps_ctl"),
        value: rows.clone(),
    };
    let bounded = TfpsListAnswer::bounded(reply, 2);
    assert_eq!(bounded.total, Some(3));
    assert_eq!(bounded.returned, Some(2));
    assert_eq!(bounded.truncated, Some(true));
    assert_eq!(bounded.rows.as_ref().map(Vec::len), Some(2));

    let reply = Reply::Answered {
        ctl: PathBuf::from("/x/tfps_ctl"),
        value: rows,
    };
    let whole = TfpsListAnswer::bounded(reply, 50);
    assert_eq!(whole.total, Some(3));
    assert_eq!(whole.returned, Some(3));
    assert_eq!(
        whole.truncated,
        Some(false),
        "a cap that withheld nothing says so rather than staying silent"
    );
    Ok(())
}
