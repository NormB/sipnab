// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What the code exposes, and whether any document names it.
//!
//! # Why these are ratchets rather than pass/fail
//!
//! Four surfaces here are documented in part and not in whole: numeric policy
//! ceilings, REST schema strictness, MCP output schemas, and configuration
//! keys outside `[limits]`. Demanding all of them at once would either block
//! every commit or get the gate deleted, and a gate that gets deleted protects
//! nothing.
//!
//! So each one pins the CURRENT gap and refuses to let it grow. The number may
//! only move down. That is the same shape `flag_coverage_test` uses, and the
//! reason it works is that the expensive part is never the first item — it is
//! the hundredth one landing unnoticed because nobody was counting.
//!
//! Two of the five are not ratchets at all, because the gap turned out to be
//! one item each and closing it outright was cheaper than pinning it:
//! environment variables an operator can set, and clap aliases.
//!
//! # The rule for moving a number
//!
//! Down, in the same commit that documents the thing. Never up. A count moving
//! the wrong way is the alarm, and the correct response is to attribute the
//! change per item rather than to update the constant.

#![cfg(feature = "full")]

#[path = "support/tracked.rs"]
mod tracked;

use std::collections::BTreeSet;

/// Any error, boxed, so `?` works on I/O, parse and lookup failures alike.
type TestError = Box<dyn std::error::Error>;

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

/// Every `.rs` file under `src/`, concatenated.
fn source() -> String {
    let mut out = String::new();
    let mut stack = vec![repo().join("src")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
                out.push('\n');
            }
        }
    }
    out
}

/// Every TRACKED `.md` file under `docs/`, plus the root policy documents.
///
/// Tracked, not every file on disk. `docs/design/backlog.local.md` is
/// gitignored and exists on one machine: walking the directory counted the six
/// bounds it named as documented there and nowhere else, so this gate passed
/// locally and failed in CI over the same commit. A bound a caller can hit has
/// to be named somewhere they can read.
fn documentation() -> Result<String, TestError> {
    let mut out = String::new();
    let listed = tracked::ls_files(repo(), &["--", ":(glob)docs/**/*.md"])?;
    for rel in listed.iter().map(String::as_str) {
        if rel.is_empty() {
            continue;
        }
        out.push_str(&std::fs::read_to_string(repo().join(rel)).unwrap_or_default());
        out.push('\n');
    }
    for f in ["README.md", "SECURITY.md", "CHANGELOG.md"] {
        out.push_str(&std::fs::read_to_string(repo().join(f)).unwrap_or_default());
    }
    Ok(out)
}

/// Environment variables read only by tests, and why each is exempt.
///
/// An explicit table rather than a `#[cfg(test)]` stripper. The first version
/// of this file hand-rolled one by counting braces, and it swallowed most of
/// the tree -- 2 environment reads found instead of 10, which read as "the
/// pattern broke" and would have read as "everything is documented" had the
/// guard below not been there: brace COUNTING is not brace matching. A
/// four-entry table needs neither.
const TEST_ONLY_ENV: &[(&str, &str)] = &[
    (
        "SIPNAB_FANOUT_DEV",
        "picks the interface for one #[ignore]d test that needs CAP_NET_RAW. \
     Documenting it in the CLI reference would tell an operator about a knob \
     that does nothing outside `cargo test`.",
    ),
    (
        "SIPNAB_GOLDEN_APPLY",
        "rewrites the capture writer's goldens from a `#[cfg(test)]` module of \
         src/capture/writer.rs; CONTRIBUTING.md says when to set it. It does \
         nothing outside `cargo test`.",
    ),
];

/// The scanners see a real tree.
#[test]
fn the_coverage_scanners_read_a_real_tree() -> Result<(), TestError> {
    let src = source();
    let docs = documentation()?;
    assert!(
        src.len() > 500_000,
        "read only {} bytes of source; every count below would be low for the \
         wrong reason",
        src.len()
    );
    assert!(
        docs.len() > 200_000,
        "read only {} bytes of documentation; every item would look \
         undocumented",
        docs.len()
    );
    assert!(
        !TEST_ONLY_ENV.is_empty(),
        "the test-only exemption table is empty; if that is now true the env \
         gate below needs no exemptions and the table should go, not sit here \
         unused"
    );
    Ok(())
}

// ── DOC10: environment variables ────────────────────────────────────

/// Every environment variable an operator can set is documented.
///
/// Not a ratchet: the gap was one variable, and it was a test-only one. This
/// is the shape the others are aiming at.
#[test]
fn every_operator_environment_variable_is_documented() -> Result<(), TestError> {
    let re = regex::Regex::new(r#"env::var(?:_os)?\(\s*"([A-Z][A-Z0-9_]+)""#)
        .map_err(|e| format!("pattern: {e}"))?;
    let src = source();
    let docs = documentation()?;
    let read: BTreeSet<String> = re.captures_iter(&src).map(|c| c[1].to_string()).collect();
    assert!(
        read.len() >= 8,
        "found only {} environment read(s); the pattern has stopped matching \
         and this gate would report a clean tree",
        read.len()
    );
    let exempt: BTreeSet<&str> = TEST_ONLY_ENV.iter().map(|(v, _)| *v).collect();
    // An exemption that no longer applies is a hole nobody is watching.
    for (v, _) in TEST_ONLY_ENV {
        assert!(
            read.contains(*v),
            "{v} is exempted as test-only and is no longer read anywhere; \
             remove the entry rather than leaving a stale exemption"
        );
    }
    let undocumented: Vec<&String> = read
        .iter()
        .filter(|v| !exempt.contains(v.as_str()))
        .filter(|v| !docs.contains(v.as_str()))
        .collect();
    assert!(
        undocumented.is_empty(),
        "these environment variables are read at runtime and named in no \
         document: {undocumented:?}\n\nAn operator cannot set what nobody told \
         them about, and a credential-bearing one they do not know about is \
         worse than that."
    );
    Ok(())
}

// ── DOC13: clap aliases ─────────────────────────────────────────────

/// Every accepted flag alias is documented.
///
/// Also not a ratchet, and also one item: the British-spelled uprobe alias
/// (removed in 0.5.157) was accepted and
/// named nowhere. An alias exists because a released flag is a contract, which
/// is exactly the argument for writing it down -- a reader with an old script
/// needs to find out that the spelling still works.
#[test]
fn every_flag_alias_is_documented() -> Result<(), TestError> {
    let re = regex::Regex::new(r#"(?:visible_)?alias(?:es)?\s*=\s*"([a-z0-9][a-z0-9-]+)""#)
        .map_err(|e| format!("pattern: {e}"))?;
    let src = source();
    let docs = documentation()?;
    let aliases: BTreeSet<String> = re.captures_iter(&src).map(|c| c[1].to_string()).collect();
    assert!(
        !aliases.is_empty(),
        "no clap aliases found at all; the pattern has stopped matching and \
         this gate is checking nothing"
    );
    // Only the ones that are actually flag spellings. A value alias like
    // `full` is an enum variant, documented with its values.
    let undocumented: Vec<&String> = aliases
        .iter()
        .filter(|a| a.contains('-'))
        .filter(|a| !docs.contains(&format!("--{a}")))
        .collect();
    assert!(
        undocumented.is_empty(),
        "these flag aliases are accepted and documented nowhere: \
         {undocumented:?}\n\nA script written against the old spelling keeps \
         working, and its author has no way to learn that from the docs."
    );
    Ok(())
}

// ── DOC11: numeric policy ceilings ──────────────────────────────────

/// Numeric policy ceilings named in no document.
///
/// Measured 2026-08-30. Every one of these is a bound a caller can hit, and
/// each shipped with a test proving the bound and nothing telling an operator
/// it exists. `MAX_EXPRESSION_NODES` was in this set until DOC7 moved it into
/// the filter reference, which is the worked example of how the number comes
/// down.
///
/// 106 -> 100 on 2026-09-03: the six detector-map ceilings -- the flood,
/// scanner and fraud detectors' source maps, the flood detector's per-source
/// open transactions, and the alert engine's cooldown and exec-budget maps --
/// named in `docs/internals/invariants.md` section 4 when they moved to
/// constant-time eviction.
///
/// 100 -> 99 on 2026-09-10, and it took a detour worth recording. Two new
/// bounds landed the same day -- `MAX_ALLOWLIST` with the seccomp program
/// builder and `MAX_RECORD_LEN` with the DTLS length rules -- which would have
/// carried this to 101. Raising the number was the wrong move and this gate
/// says why: a bound nothing documents is one a caller meets as an unexplained
/// refusal. Both are named in `docs/design/` now, so the count went DOWN by one
/// instead of up by one. Attributed by counting: 146 ceiling constants
/// declared, 99 of them named in no document.
///
/// 99 -> 98 on 2026-10-14, measured on release/0.5.219. origin/main already
/// measured 98. The vCon Dialog content work added `MAX_FINDING_TAGS`
/// (src/output/vcon.rs, +1) and `MAX_KEY_PRESSES` (src/rtp/stream.rs, +1);
/// docs/vcon.md names both (-2), so the count holds at 98.
/// The Opus and vCon reader picks added `MAX_PACKET` (src/rtp/ogg_opus.rs,
/// +1) and `MAX_SIGNED_LAYERS` (src/output/vcon_jose.rs, +1); docs/vcon.md
/// names both (-2), so it still holds at 98.
const UNDOCUMENTED_CEILINGS: usize = 98;

/// Whether a documented ceiling's parenthesized number matches the source.
///
/// The two halves are written down separately — `MAX_CAUSE_TEXT_CHARS` in
/// Rust and `` `MAX_CAUSE_TEXT_CHARS` (200) `` in a Markdown table — and only
/// one of them is read by the ratchet above, which asks whether the NAME
/// appears at all. A doc that names the right constant and the wrong number is
/// worse than one that names neither: a reader takes the number.
///
/// Values that are expressions (`64 * 1024`, `1 << 20`) are skipped, because
/// resolving one means evaluating Rust. The count of declarations that DID
/// parse is returned and asserted, so the skip cannot quietly swallow the
/// whole scan.
fn documented_ceiling_values(
    src: &str,
    docs: &str,
) -> Result<(Vec<String>, usize, usize), TestError> {
    let decl = regex::Regex::new(
        r"(?m)^\s*(?:pub(?:\([a-z]+\))?\s+)?const ((?:MAX|MIN|DEFAULT)_[A-Z0-9_]+)\s*:\s*(?:usize|u\d+)\s*=\s*([^;]+);",
    )
    .map_err(|e| format!("declaration pattern: {e}"))?;
    // Every value a name is declared with: two modules may reuse a name (see
    // `a_name_declared_twice_agrees_with_either_value_in_any_order`).
    let mut values: std::collections::BTreeMap<String, std::collections::BTreeSet<u128>> =
        std::collections::BTreeMap::new();
    for c in decl.captures_iter(src) {
        let raw = c[2].trim().trim_end_matches("_usize");
        let cleaned: String = raw.chars().filter(|c| *c != '_').collect();
        // An expression (`64 * 1024`, `1 << 20`) is skipped rather than
        // guessed at: resolving one means evaluating Rust, and a wrong guess
        // here would report a disagreement that is not there.
        if let Ok(v) = cleaned.parse::<u128>() {
            values.entry(c[1].to_string()).or_default().insert(v);
        }
    }

    let cited = regex::Regex::new(r"`((?:MAX|MIN|DEFAULT)_[A-Z0-9_]+)`\s*\((\d[\d,_]*)\)")
        .map_err(|e| format!("citation pattern: {e}"))?;
    let mut disagreeing = Vec::new();
    let mut checked = 0usize;
    for c in cited.captures_iter(docs) {
        let Some(declared) = values.get(&c[1]) else {
            continue;
        };
        let written: String = c[2].chars().filter(|c| c.is_ascii_digit()).collect();
        let Ok(written) = written.parse::<u128>() else {
            continue;
        };
        checked += 1;
        if !declared.contains(&written) {
            let declared: Vec<String> = declared.iter().map(u128::to_string).collect();
            disagreeing.push(format!(
                "  {} is {} in source and {written} in a document",
                &c[1],
                declared.join(" or ")
            ));
        }
    }
    Ok((disagreeing, checked, values.len()))
}

/// **First of two tests owed** for the ceiling ratchet this change turned red.
///
/// The ratchet asks whether a bound is NAMED in a document. This asks whether
/// the number beside the name is the one the code enforces — the other half of
/// a fact written twice, and the half a reader actually uses.
#[test]
fn a_documented_ceiling_carries_the_number_the_code_enforces() -> Result<(), TestError> {
    let (disagreeing, checked, declared) = documented_ceiling_values(&source(), &documentation()?)?;
    assert!(
        declared >= 50,
        "only {declared} ceiling declaration(s) parsed; the pattern has \
         stopped matching"
    );
    assert!(
        checked >= 5,
        "only {checked} document citation(s) carried a number to compare — \
         this gate is passing vacuously"
    );
    assert!(
        disagreeing.is_empty(),
        "{} documented ceiling(s) disagree with the source. A reader takes the \
         number:\n{}",
        disagreeing.len(),
        disagreeing.join("\n")
    );
    Ok(())
}

/// **Second of two.** The comparison above can actually fail.
///
/// A scan that reports nothing is indistinguishable from one whose patterns
/// never match, and this file already carries two ratchets whose whole job is
/// to notice that. So the predicate is driven on synthetic input in both
/// directions.
#[test]
fn the_ceiling_value_comparison_fires_on_a_disagreement() -> Result<(), TestError> {
    let src = "pub const MAX_PROBE_ONE: usize = 200;\nconst MAX_PROBE_TWO: u32 = 1_000;\n";

    let (bad, checked, declared) =
        documented_ceiling_values(src, "keeps `MAX_PROBE_ONE` (500) of them")?;
    assert_eq!(declared, 2, "both declarations must parse");
    assert_eq!(checked, 1, "one citation carried a number");
    assert_eq!(bad.len(), 1, "the disagreement must be reported: {bad:?}");
    assert!(bad[0].contains("200") && bad[0].contains("500"), "{bad:?}");

    let (good, checked, _) = documented_ceiling_values(
        src,
        "keeps `MAX_PROBE_ONE` (200) of them, and `MAX_PROBE_TWO` (1,000) of those",
    )?;
    assert_eq!(checked, 2, "both citations must be compared");
    assert!(
        good.is_empty(),
        "an agreeing pair must not be reported: {good:?}"
    );

    // A name nothing declares is not this gate's business, and must not be
    // reported as a disagreement.
    let (unknown, checked, _) = documented_ceiling_values(src, "`MAX_NOT_DECLARED` (7)")?;
    assert_eq!(checked, 0);
    assert!(unknown.is_empty(), "{unknown:?}");
    Ok(())
}

/// Two modules may declare a bound under the same name.
///
/// `capture::archive::MAX_DEPTH` is 4 and `rtpengine::bencode::MAX_DEPTH` is
/// 16. The first version kept one value per name, so the declaration read
/// LAST won, and which one that was depended on the order `read_dir` returned
/// files in. The gate passed on the aarch64 development host and failed in CI's Coverage job over
/// the same commit, reporting the correct `MAX_DEPTH` (4) as wrong. A document
/// citing either value is citing a real bound, so both orders must agree with
/// both values, and a number matching neither must still be reported.
#[test]
fn a_name_declared_twice_agrees_with_either_value_in_any_order() -> Result<(), TestError> {
    let archive = "pub const MAX_SHARED: usize = 4;\n";
    let bencode = "pub const MAX_SHARED: usize = 16;\n";
    for src in [format!("{archive}{bencode}"), format!("{bencode}{archive}")] {
        for cited in ["`MAX_SHARED` (4)", "`MAX_SHARED` (16)"] {
            let (bad, checked, _) = documented_ceiling_values(&src, cited)?;
            assert_eq!(checked, 1, "{cited} must be compared");
            assert!(bad.is_empty(), "{cited} is a real bound: {bad:?}");
        }
        let (bad, checked, _) = documented_ceiling_values(&src, "`MAX_SHARED` (9)")?;
        assert_eq!(checked, 1);
        assert_eq!(bad.len(), 1, "9 matches neither declaration: {bad:?}");
        assert!(
            bad[0].contains('4') && bad[0].contains("16") && bad[0].contains('9'),
            "the report names every declared value: {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn undocumented_numeric_ceilings_do_not_increase() -> Result<(), TestError> {
    let re = regex::Regex::new(
        r"(?m)^\s*(?:pub\s+)?const ((?:MAX|MIN|DEFAULT)_[A-Z0-9_]+)\s*:\s*(?:usize|u\d+)\s*=",
    )
    .map_err(|e| format!("pattern: {e}"))?;
    let src = source();
    let docs = documentation()?;
    let all: BTreeSet<String> = re.captures_iter(&src).map(|c| c[1].to_string()).collect();
    assert!(
        all.len() >= 50,
        "found only {} ceiling constant(s); the pattern has stopped matching",
        all.len()
    );
    let undocumented: Vec<&String> = all.iter().filter(|c| !docs.contains(c.as_str())).collect();
    assert!(
        undocumented.len() <= UNDOCUMENTED_CEILINGS,
        "undocumented numeric ceilings rose from {UNDOCUMENTED_CEILINGS} to \
         {}. A new bound shipped with no document naming it; a caller meets it \
         as an unexplained refusal.\n\nThe ones not documented: {undocumented:?}",
        undocumented.len()
    );
    assert!(
        undocumented.len() >= UNDOCUMENTED_CEILINGS.saturating_sub(15),
        "undocumented ceilings fell from {UNDOCUMENTED_CEILINGS} to {} -- good, \
         but lower the constant in the same commit so the gain is held.",
        undocumented.len()
    );
    Ok(())
}

// ── DOC14: REST schema strictness ───────────────────────────────────

/// OpenAPI components that accept unknown fields.
///
/// The contract test passes bodies carrying `input_origin`, `evidence_omitted`
/// and `snapped_frames` because the schema never said they were not allowed.
/// The check is one-directional: a response missing a documented field fails, a
/// response carrying an undocumented one does not.
/// 19 -> 23 by the `GET /v1/runtime` envelope (OBS1-OBS7): `Runtime` and its
/// nested `RuntimeProcess`, `RuntimeHost`, `RuntimeImpact`, `RuntimeInterface`
/// and `RuntimeOccupancy`.
///
/// These describe a RESPONSE and derive no `Deserialize`, so
/// `serde(deny_unknown_fields)` — a deserialization attribute — would be inert
/// on them and this ratchet counts it textually. Raising the number rather than
/// adding an attribute that does nothing keeps the count honest about what it
/// measures.
///
/// The exposure the comment above names is still real for them, and the
/// mitigation is `the_dialog_summary_component_declares_exactly_what_the_projection_emits`
/// in `tests/openapi_contract_test.rs`: it compares a component's declared
/// property set against what the projection actually serializes, in BOTH
/// directions, which is the check `additionalProperties` would have given.
/// Extending that test to the runtime envelope is the way to bring this back
/// down rather than to keep raising it.
///
/// 23 -> 24 by exactly one component: `RuntimeRates`, the `rates` object the
/// route returns when the caller sends `sample_seconds`. Attributed by
/// counting `ToSchema` derives against HEAD — no other component was added.
///
/// The extension the paragraph above asks for now EXISTS:
/// `the_runtime_schema_names_every_field_the_route_sends` compares `Runtime`
/// against the serialized envelope in both directions, and each of
/// `RuntimeProcess`, `RuntimeHost`, `RuntimeImpact`, `RuntimeOccupancy` and
/// `RuntimeRates` in the direction that matters — an undocumented field
/// reaching a client. The number does not fall because this ratchet counts
/// `deny_unknown_fields` TEXTUALLY, and adding an attribute that is inert on a
/// response-only type to satisfy a counter is the dishonest version of fixing
/// this. Six of the twenty-four are now covered by a real check; the ratchet
/// cannot see that, and this note is where that fact lives.
// 24 -> 25 at ST5, for `RelayStatsResponse`: one envelope carries all four
// relay-statistics routes' clean shapes (C1-C4) PLUS the five ST-S4
// classifications, discriminated by `outcome`. Pinning it strictly would be five
// schemas where the discriminator already separates them, and the payload
// sub-objects are the relay's own version-specific vocabulary sipnab does not
// freeze into a type. Permissive here is the honest shape, not a dodge.
// 25 -> 27 at PAR3, for `Capabilities` and `CapabilitiesRuntime`, the
// `GET /v1/capabilities` response. Both are response-only: `deny_unknown_fields`
// governs Deserialize and would be inert here, which the note above names as the
// dishonest way to move this counter. What actually pins them is the contract
// test `every_documented_response_matches_what_the_server_sends`, since the
// server, not a caller, chooses these fields. Two components, attributed by
// counting `ToSchema` derives against HEAD.
// 27 -> 29 at PAR3, for `Correlated` and `CorrelatedLeg`, the
// `GET /v1/dialogs/{call_id}/correlated` response. Response-only for the same
// reason, pinned by the same contract test. Two components.
// 29 -> 31 at PAR3, for `CallTree` and `CallTreeLeg`, the
// `GET /v1/dialogs/{call_id}/tree` response. Response-only, same reason, pinned
// by the same contract test. Two components.
// 31 -> 33 at PAR3, for `Aggregate` and `AggregateBucket`, the
// `GET /v1/aggregate` response. Response-only, same reason, pinned by the same
// contract test. Two components.
// 33 -> 35 at PAR3, for `Lint` and `LintFinding`, the
// `GET /v1/dialogs/{call_id}/lint` response. Response-only, same reason, pinned
// by the same contract test. Two components.
// 35 -> 38 at PAR3, for `VconValidation`, `VconFinding` and `VconExplanation`,
// the `POST /v1/vcon/validate` response. Response-only, same reason. The POST
// route's body schema is not checked by the GET-only contract test, but the
// response shape is pinned by the same rule. Three components.
// 38 -> 40 at PAR3, for `Timeline` and `TimelineBucket`, the `GET /v1/timeline`
// response. Response-only, same reason, pinned by the same contract test. Two
// components.
// 40 -> 42 at PAR3, for `Comparison` and `ComparisonSide`, the
// `GET /v1/dialogs/compare` response. Response-only, same reason, pinned by the
// same contract test. Two components.
// 42 -> 43 at PAR3, for `TailPage`, the `GET /v1/dialogs/tail` response. Doc-
// only (like `DialogList`): the route answers with untyped summaries, so this
// mirrors the shape for the contract test. One component.
// 43 -> 46 at PAR3, for `Rates`, `RateGroup` and `RatePopulation`, the
// `GET /v1/dialogs/rates` response. Response-only, same reason, pinned by the
// same contract test. Three components.
// 46 -> 48 at PAR3, for `Talker` and `Talkers`, the `GET /v1/talkers` response.
// Response-only, same reason, pinned by the same contract test. Two components.
// 48 -> 53 at PAR3, for `EndpointBannerRow`, `EndpointCalls`, `EndpointReg`,
// `EndpointStreamsView` and `EndpointDescription`, the `GET /v1/endpoints`
// response. Response-only, same reason, pinned by the same contract test. Five
// components.
// 53 -> 55 at PAR3, for `SecurityFinding` and `SecurityFindings`, the
// `GET /v1/security/findings` response. Response-only, same reason, pinned by
// the same contract test. Two components.
// 55 -> 59 at PAR3, for `CaptureSideView`, `BucketDeltaView`, `DimensionDiffView`
// and `CaptureComparisonView`, the `GET /v1/captures/compare` response.
// Response-only, same reason. Four components. (`GET /v1/dialogs/{id}/audio`
// added no component — its body is binary `audio/wav`, not JSON.)
// 59 -> 60 at CT6b, for `Libpcap`, the `libpcap` object nested in the
// `GET /v1/capabilities` response. Response-only, same reason, pinned by the
// same contract test. One component, attributed by counting `ToSchema`
// derives against HEAD.
// 60 -> 61 (merged; the branch counted 59 -> 60) for `RuntimeHepExport`, the `hep_export` object `GET /v1/runtime`
// carries on a `--hep-send` run. Response-only like `RuntimeRates`, and pinned
// the same way: `the_runtime_schema_names_every_field_the_route_sends` checks
// it among the nested components, so an undocumented field reaching a client
// fails there. One component, attributed by counting `ToSchema` derives in
// api.rs against HEAD. (`GET /v1/hep/senders` added none here: its components
// derive `ToSchema` on the model in `src/output/model.rs`.)
const PERMISSIVE_SCHEMA_COMPONENTS: usize = 61;

#[test]
fn permissive_rest_schema_components_do_not_increase() -> Result<(), TestError> {
    let re = regex::Regex::new(r"#\[derive\([^)]*ToSchema[^)]*\)\]")
        .map_err(|e| format!("pattern: {e}"))?;
    let src = source();
    let total = re.find_iter(&src).count();
    assert!(
        total >= 10,
        "found only {total} OpenAPI component(s); the derive pattern has \
         stopped matching"
    );
    let strict = src.matches("deny_unknown_fields").count();
    let permissive = total.saturating_sub(strict);
    assert!(
        permissive <= PERMISSIVE_SCHEMA_COMPONENTS,
        "REST components accepting unknown fields rose from \
         {PERMISSIVE_SCHEMA_COMPONENTS} to {permissive}. Each one is a body \
         the contract test will pass while carrying a field the schema never \
         described."
    );
    Ok(())
}

// ── DOC15: MCP output schemas ───────────────────────────────────────

/// MCP tools that declare no `outputSchema`.
///
/// A client cannot validate what it gets back, so an undocumented response key
/// is indistinguishable from a typo. 17 live response keys are documented
/// nowhere for the same reason.
///
/// 45 -> 36 when `find_problems`, `list_dialogs`, `search_messages`,
/// `triage_call`, `get_call_tree`, `group_dialogs`, `tail_dialogs`, `timeline`
/// and `validate_filter` declared schemas (36 of 72 tools declare one). The
/// same change made the count read `output_schema = ` attribute lines rather
/// than every mention of the word: at that change the word appeared 63 times
/// under `src/mcp` and 36 of those were declarations.
///
/// 36 -> 38 by `fleet_traffic` and `fleet_alerts` (src/mcp/tools/fleet.rs),
/// which return the document another process, the fleet center, wrote. A
/// schema this build declared would hold a center of another version to this
/// build's keys; the documents are described on docs/mcp-tools-server.md and
/// carry their own `schema_version`.
const TOOLS_WITHOUT_OUTPUT_SCHEMA: usize = 38;

#[test]
fn mcp_tools_without_an_output_schema_do_not_increase() -> Result<(), TestError> {
    let re = regex::Regex::new(r#"(?m)^\s+name = "([a-z0-9_]+)","#)
        .map_err(|e| format!("pattern: {e}"))?;
    let mut src = String::new();
    let mut stack = vec![repo().join("src/mcp")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                src.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
                src.push('\n');
            }
        }
    }
    let tools: BTreeSet<String> = re.captures_iter(&src).map(|c| c[1].to_string()).collect();
    assert!(
        tools.len() >= 40,
        "found only {} MCP tool(s); the walk or the pattern is wrong",
        tools.len()
    );
    let declared = regex::Regex::new(r"(?m)^\s+output_schema = ")
        .map_err(|e| format!("pattern: {e}"))?
        .find_iter(&src)
        .count();
    let without = tools.len().saturating_sub(declared);
    assert!(
        without <= TOOLS_WITHOUT_OUTPUT_SCHEMA,
        "MCP tools with no declared output schema rose from \
         {TOOLS_WITHOUT_OUTPUT_SCHEMA} to {without}. A client written against \
         one of these cannot tell a renamed key from a missing one."
    );
    Ok(())
}
