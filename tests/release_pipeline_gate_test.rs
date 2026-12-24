// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What the published binaries actually carry, and what proves it before a tag.
//!
//! Two defects of the same shape live here.
//!
//! The first: `--uprobe-tls` has two backends and only one of them can name the
//! peer a TLS session went out to. `tracefs` sees no socket, so its dialogs name
//! a process; `bpf` pairs each write with its `tcp_sendmsg` and recovers the
//! real addresses. `bpf` sat outside the `full` feature set while
//! `release.yml` built every target with `--features full`, so no published
//! binary could produce addressed output and `--uprobe-backend bpf` refused on
//! every one of them. Nothing noticed, because nothing compared what the
//! workflow compiles against what the tool advertises.
//!
//! The second: the artefact-describing steps that trail the build —
//! `THIRD-PARTY-NOTICES.md` and the CycloneDX SBOM — name their feature set by
//! hand. The notices generator is also what the drift gate compares against, so
//! generator and gate can agree with each other while both disagree with the
//! shipped binary. A gate that stays green while the artefact carries unlisted
//! dependencies is worse than no gate: it certifies the gap.
//!
//! Everything here DERIVES the answer by running `release.yml`'s own
//! feature-computing step rather than restating what it is believed to say. A
//! new target, a new variant, or a changed `case` arm is covered the day it
//! lands.

#[path = "../src/test_prereq.rs"]
mod test_prereq;
#[path = "../src/test_scratch.rs"]
mod test_scratch;

use std::collections::{BTreeMap, BTreeSet};

type TestError = Box<dyn std::error::Error>;

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

/// Read a repo-relative file, panicking with the path on failure.
fn read(rel: &str) -> Result<String, TestError> {
    Ok(std::fs::read_to_string(repo().join(rel)).map_err(|e| format!("read {rel}: {e}"))?)
}

/// The dedented `run:` script of one named workflow step.
///
/// Panics when the step is missing or duplicated: a scan that takes the first
/// of two identically named steps reads whichever an author put first, and the
/// real one can be neutered behind a decoy.
fn step_script(workflow: &str, step_name: &str) -> Result<String, TestError> {
    let text = read(workflow)?;
    let lines: Vec<&str> = text.lines().collect();
    let needle = format!("- name: {step_name}");
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.trim() == needle)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "{workflow} has {} steps named {step_name:?}; expected exactly one",
        starts.len()
    );
    let start = starts[0];
    let indent = lines[start].len() - lines[start].trim_start().len();
    let mut body: Vec<&str> = vec![lines[start]];
    for l in &lines[start + 1..] {
        let t = l.trim_start();
        if t.is_empty() {
            body.push(l);
            continue;
        }
        let ind = l.len() - t.len();
        if ind < indent || (ind == indent && t.starts_with("- ")) {
            break;
        }
        body.push(l);
    }

    let run_at = body
        .iter()
        .position(|l| l.trim_start().starts_with("run:"))
        .ok_or_else(|| format!("{workflow} step {step_name:?} has no `run:` block"))?;
    let run_indent = body[run_at].len() - body[run_at].trim_start().len();
    let block: Vec<&str> = body[run_at + 1..]
        .iter()
        .take_while(|l| {
            let t = l.trim_start();
            t.is_empty() || l.len() - t.len() > run_indent
        })
        .copied()
        .collect();
    let dedent = block
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    let script = block
        .iter()
        .map(|l| if l.len() >= dedent { &l[dedent..] } else { *l })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !script.trim().is_empty(),
        "{workflow} step {step_name:?}: extracted an empty script — this gate \
         would be executing nothing"
    );
    Ok(script)
}

/// Every `(target, variant)` pair `release.yml`'s build matrix produces.
///
/// `variant` is the empty string for the ordinary entries, matching what
/// GitHub substitutes for an unset matrix key.
fn release_matrix() -> Result<Vec<(String, String)>, TestError> {
    let text = read(".github/workflows/release.yml")?;
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(target) = t.strip_prefix("- target: ") {
            out.push((target.trim().to_string(), String::new()));
        } else if let Some(variant) = t.strip_prefix("variant: ")
            && let Some(last) = out.last_mut()
        {
            last.1 = variant.trim().to_string();
        }
    }
    assert!(
        out.len() >= 7,
        "release matrix extraction found {} entries — the regex or the matrix \
         shape changed, and every assertion below would be checking nothing",
        out.len()
    );
    Ok(out)
}

/// Run `release.yml`'s "Compute feature set" step for one matrix entry and
/// return the `$GITHUB_OUTPUT` it wrote.
///
/// Executing the step is the point. Every text-level check on a `case` arm
/// stays true through the ways of getting the arm wrong — a missing `;;`, an
/// arm ordered after the catch-all, a variable assigned and never read.
fn feature_step_outputs(
    target: &str,
    variant: &str,
) -> Result<BTreeMap<String, String>, TestError> {
    let script = step_script(".github/workflows/release.yml", "Compute feature set")?
        .replace("${{ matrix.target }}", target)
        .replace("${{ matrix.variant }}", variant);

    // Unique per CALL, not per (target, variant): two tests in this file run
    // the step for the same matrix entry concurrently, and a shared path meant
    // one test's cleanup deleted the other's output between write and read.
    // tempfile gives each call its own directory.
    let dir = test_scratch::ScratchDir::new("sipnab-featstep-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&dir)?;
    let out_file = dir.join("github_output");
    std::fs::write(&out_file, "")?;

    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&script)
        .current_dir(&dir)
        .env("GITHUB_OUTPUT", &out_file)
        .output()?;
    let written = std::fs::read_to_string(&out_file).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "the feature-computing step failed for target={target} variant={variant:?}\n\
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let map: BTreeMap<String, String> = written
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert!(
        map.contains_key("features"),
        "the feature-computing step wrote no `features=` output for \
         target={target} variant={variant:?}; it wrote:\n{written}"
    );
    Ok(map)
}

/// `Cargo.toml`'s `[features]` table as name -> direct members, with `dep:`
/// and `crate/feature` entries dropped (they name packages, not features).
fn feature_table() -> Result<BTreeMap<String, Vec<String>>, TestError> {
    let toml = read("Cargo.toml")?;
    let mut map = BTreeMap::new();
    let mut in_features = false;
    for line in toml.lines() {
        if line.starts_with('[') {
            in_features = line.trim() == "[features]";
            continue;
        }
        if !in_features {
            continue;
        }
        let Some((name, rest)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        let members: Vec<String> = rest
            .split('"')
            .skip(1)
            .step_by(2)
            .filter(|s| !s.starts_with("dep:") && !s.contains('/'))
            .map(str::to_string)
            .collect();
        map.insert(name.to_string(), members);
    }
    assert!(
        map.contains_key("full") && map.contains_key("bpf"),
        "could not parse [features] from Cargo.toml — got {:?}",
        map.keys().collect::<Vec<_>>()
    );
    Ok(map)
}

/// Expand a comma-separated cargo feature list into the leaf features it
/// enables, following `full` and friends transitively.
fn expand(list: &str, table: &BTreeMap<String, Vec<String>>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack: Vec<String> = list
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    while let Some(f) = stack.pop() {
        if !out.insert(f.clone()) {
            continue;
        }
        if let Some(children) = table.get(&f) {
            stack.extend(children.iter().cloned());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// UPR1: the uprobe backend that can name a peer must reach the people who
// install a release.
// ---------------------------------------------------------------------------

/// Every published `*-linux-gnu` binary carries the `bpf` uprobe backend.
///
/// These are the artefacts a SIP operator installs on a server: the two gnu
/// tarballs and the `.deb`/`.rpm` built from the `noaudio` variants of the same
/// targets. `bpf` is orthogonal to `audio`, so the headless packages — the ones
/// most likely to be pointed at a TLS-terminating proxy — must carry it too.
#[test]
fn every_published_linux_gnu_binary_carries_the_bpf_uprobe_backend() -> Result<(), TestError> {
    let table = feature_table()?;
    let mut checked = 0usize;
    for (target, variant) in release_matrix()? {
        if !target.ends_with("-linux-gnu") {
            continue;
        }
        let outputs = feature_step_outputs(&target, &variant)?;
        let features = &outputs["features"];
        assert!(
            expand(features, &table).contains("bpf"),
            "release.yml builds {target} (variant {variant:?}) with \
             `--features {features}`, which does not enable `bpf`. That binary \
             ships an --uprobe-tls that cannot name a peer, and \
             `--uprobe-backend bpf` refuses on it."
        );
        checked += 1;
    }
    assert_eq!(
        checked, 4,
        "expected the four *-linux-gnu matrix entries (two architectures x \
         plain/noaudio), examined {checked}. Fewer means the scan went blind, \
         not that the gnu builds stopped shipping."
    );
    Ok(())
}

/// No musl or macOS artefact pays for `bpf`.
///
/// Not a preference. Measured on the published 0.5.117 x86_64 musl binary:
/// 12,252,424 bytes, with `bpf` costing +589,952. Under the 12 MB
/// (12,582,912-byte) ceiling that left 330,488 bytes of headroom and enabling
/// `bpf` there turned every release red at the size gate. The ceiling
/// `release.yml` reads from `website/config.toml` is 14 MB now, so size is no
/// longer the reason: musl stays without it because changing what a static
/// artifact carries is a decision nobody has made, not because the bytes
/// refuse to fit. macOS is excluded for a different reason: `aya` is declared
/// under `[target.'cfg(target_os = "linux")'.dependencies]`, so the feature
/// would compile to nothing but still be advertised by `--version`.
#[test]
fn no_musl_or_macos_artifact_pays_for_the_bpf_backend() -> Result<(), TestError> {
    let table = feature_table()?;
    let mut checked = 0usize;
    for (target, variant) in release_matrix()? {
        if target.ends_with("-linux-gnu") {
            continue;
        }
        let outputs = feature_step_outputs(&target, &variant)?;
        let features = &outputs["features"];
        assert!(
            !expand(features, &table).contains("bpf"),
            "release.yml builds {target} (variant {variant:?}) with \
             `--features {features}`, which enables `bpf`. musl has no room \
             under the published size ceiling and macOS cannot load a BPF \
             program at all."
        );
        checked += 1;
    }
    assert!(
        checked >= 3,
        "expected at least the two musl entries and the macOS one, examined {checked}"
    );
    Ok(())
}

/// The notices and the SBOM are generated from a feature set that covers every
/// binary the same workflow publishes.
///
/// `THIRD-PARTY-NOTICES.md` ships inside every artefact, and MIT and Apache-2.0
/// both require it to travel with the binary. It is generated by
/// `scripts/build-third-party-notices.py`, and `third_party_notices_are_current`
/// compares the committed file against THAT SAME generator — so if the
/// generator names a narrower feature set than the release builds, the gate is
/// green precisely while the shipped artefact carries dependencies the notices
/// omit. The SBOM has the identical coupling and an in-file comment claiming it
/// "over-covers rather than under-covers every sipnab binary published here",
/// which is a claim about the release matrix that nothing checked.
#[test]
fn the_notices_and_sbom_cover_every_released_feature_set() -> Result<(), TestError> {
    let table = feature_table()?;

    let mut shipped: BTreeSet<String> = BTreeSet::new();
    for (target, variant) in release_matrix()? {
        let outputs = feature_step_outputs(&target, &variant)?;
        shipped.extend(expand(&outputs["features"], &table));
    }
    assert!(
        shipped.contains("bpf"),
        "no released feature set enables `bpf`, so this gate cannot tell a \
         covering generator from a lucky one"
    );

    let notices_src = read("scripts/build-third-party-notices.py")?;
    let declared = notices_src
        .lines()
        .find_map(|l| l.trim().strip_prefix("RELEASE_FEATURES = "))
        .map(|v| v.trim().trim_matches('"').to_string())
        .ok_or(
            "scripts/build-third-party-notices.py declares no RELEASE_FEATURES — \
             the feature set it walks must be named in one place this gate can read",
        )?;
    let covered = expand(&declared, &table);
    let missing: Vec<&String> = shipped.difference(&covered).collect();
    assert!(
        missing.is_empty(),
        "the release publishes binaries built with {missing:?}, which \
         `scripts/build-third-party-notices.py` (RELEASE_FEATURES = \
         {declared:?}) does not walk. THIRD-PARTY-NOTICES.md ships inside those \
         artefacts and would omit their dependencies, while the drift gate — \
         which compares against this same generator — stays green."
    );

    let release = read(".github/workflows/release.yml")?;
    let sbom_features = release
        .lines()
        .find(|l| l.contains("cargo cyclonedx"))
        .and_then(|l| l.split("--features ").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or("release.yml has no `cargo cyclonedx ... --features` invocation")?
        .to_string();
    let sbom_covered = expand(&sbom_features, &table);
    let sbom_missing: Vec<&String> = shipped.difference(&sbom_covered).collect();
    assert!(
        sbom_missing.is_empty(),
        "the SBOM is generated with `--features {sbom_features}`, which omits \
         {sbom_missing:?} — features the same workflow compiles into published \
         binaries. A vulnerability scan of that document under-covers the \
         artefact it claims to describe."
    );
    Ok(())
}

/// `sipnab --version` names every feature the crate can be built with.
///
/// The runtime refusal for a `tracefs`-only binary says "this binary does not
/// carry it", and until `compiled_features()` listed `bpf` there was no way to
/// check which build you held. `plugins` had the same hole. Derived from
/// `Cargo.toml` rather than from a list here, so the next feature is covered
/// the day it is declared.
#[test]
fn compiled_features_names_every_feature_cargo_declares() -> Result<(), TestError> {
    let table = feature_table()?;
    let cli = read("src/cli.rs")?;
    let start = cli
        .find("fn compiled_features()")
        .ok_or("src/cli.rs has no compiled_features()")?;
    let body = &cli[start..];
    let end = body
        .find("\n}\n")
        .ok_or("compiled_features() body is not delimited")?;
    let body = &body[..end];

    let mut missing = Vec::new();
    for name in table.keys() {
        // `default` and `full` are aggregates: reporting them would say nothing
        // about what is compiled in, because their members are already listed.
        if name == "default" || name == "full" {
            continue;
        }
        if !body.contains(&format!("cfg!(feature = \"{name}\")"))
            || !body.contains(&format!("out.push(\"{name}\")"))
        {
            missing.push(name.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "compiled_features() omits {missing:?}, so `sipnab --version` cannot \
         tell an operator whether the binary they hold carries them"
    );
    Ok(())
}

/// The combinations ci.yml's `features` job checks: the first word of each
/// line of .github/feature-combos.txt, comments and blank lines aside.
fn ci_feature_combos() -> Result<Vec<String>, TestError> {
    let text = read(".github/feature-combos.txt")?;
    Ok(text
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_whitespace().next())
        .map(|w| w.trim_matches(['"', '\'']).to_string())
        .collect())
}

/// CI compiles the `bpf` combination, with its test files.
///
/// The reduced-combination matrix exists because `--all-features` alone let
/// `#[cfg]`-gating rot. `--tests` is what makes it real: without it no test
/// file is built and the leg passes over nothing.
#[test]
fn the_feature_matrix_compiles_the_bpf_combo_with_its_tests() -> Result<(), TestError> {
    let ci = read(".github/workflows/ci-extended.yml")?;
    let combos = ci_feature_combos()?;
    assert!(
        combos.len() >= 11,
        "found {} feature combinations in ci.yml ({combos:?}) — the matrix \
         scan went blind",
        combos.len()
    );
    assert!(
        combos.iter().any(|c| c.split(',').any(|f| f == "bpf")),
        "ci.yml's feature matrix has no `bpf` combination ({combos:?}), so the \
         only build of the backend published binaries now carry happens on a \
         release tag — the shape that shipped 0.5.113's .rpm broken"
    );
    let script = read("scripts/check-feature-matrix.py")?;
    assert!(
        script.contains(r#""--tests", "--", "-D", "warnings"]"#),
        "scripts/check-feature-matrix.py no longer passes `--tests`, so no test \
         file is compiled and every combination is green over nothing"
    );
    assert!(
        ci.contains("python3 scripts/check-feature-matrix.py --group "),
        "ci.yml no longer runs the feature combinations through \
         scripts/check-feature-matrix.py"
    );
    Ok(())
}

/// One job of ci-extended.yml (tier 2 of CI, where the feature matrix runs):
/// its header up to the next top-level job.
fn ci_job(id: &str) -> Result<String, TestError> {
    let ci = read(".github/workflows/ci-extended.yml")?;
    let body = ci
        .split_once(&format!("\n  {id}:\n"))
        .ok_or_else(|| format!("ci-extended.yml has no top-level `{id}:` job"))?
        .1;
    // The next job header is a two-space-indented `name:` line on its own.
    let end = body
        .lines()
        .position(|l| {
            l.len() > 2
                && l.starts_with("  ")
                && !l.starts_with("   ")
                && l.trim_end().ends_with(':')
                && !l.trim_start().starts_with('#')
        })
        .unwrap_or(body.lines().count());
    Ok(body.lines().take(end).collect::<Vec<_>>().join("\n"))
}

/// ci-extended.yml's `features` job, which runs the feature-combination groups.
fn ci_features_job() -> Result<String, TestError> {
    ci_job("features")
}

/// Every leg of the feature matrix is LINTED, not only compiled.
///
/// The job ran `cargo check --tests` on each combination, and nothing linted a
/// partial feature set: CI's clippy steps cover `--all-features` and the empty
/// set only. A lint that fires only when some features are off then reaches
/// main unread. The default build was one: without `g729`, a `#[cfg]` block in
/// `run_pending_install` vanishes, the `return` before it becomes the
/// function's tail, and `cargo clippy --all-targets -- -D warnings` with the
/// default features failed on main while every gate passed. Clippy checks what
/// `cargo check` checks, so the lint step replaces the compile step rather
/// than sitting beside it.
///
/// Since 2026-11-03 the combinations run in a few jobs through
/// scripts/check-feature-matrix.py, so the lint lives in that script's
/// `lint_command`, and the job must reach it on every group, unguarded.
#[test]
fn the_feature_matrix_lints_every_leg_with_its_tests() -> Result<(), TestError> {
    let job = ci_features_job()?;
    let want = "run: env -u SIPNAB_CORPUS -u SIPNAB_VCON_DATASETS python3 scripts/check-feature-matrix.py --group ";
    let lines: Vec<&str> = job.lines().map(str::trim).collect();
    let runs: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with(want))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        runs.len(),
        1,
        "ci.yml's features job must run `{want}...` once, on every group, so \
         every combination is linted:\n{job}"
    );
    for at in runs {
        let guard = lines[..at]
            .iter()
            .rev()
            .take_while(|l| !l.starts_with("- "))
            .find_map(|l| l.strip_prefix("if: "));
        assert!(
            guard.is_none(),
            "a feature-combination step runs only `if: {}`, so some groups skip it",
            guard.unwrap_or_default()
        );
    }
    let script = read("scripts/check-feature-matrix.py")?;
    let lint = script
        .split_once("def lint_command(")
        .and_then(|(_, rest)| rest.split_once("\ndef "))
        .map(|(body, _)| body)
        .ok_or("scripts/check-feature-matrix.py has no lint_command()")?;
    let clippy = r#"return ["cargo", "clippy", "--no-default-features", "--features", features,
            "--tests", "--", "-D", "warnings"]"#;
    assert!(
        lint.contains(clippy),
        "lint_command() no longer lints a combination with clippy and its tests, \
         so a lint that fires only on a partial feature set reaches main \
         unread:\n{lint}"
    );
    // No combination is only checked: `cargo check` checks types and never
    // lints. wasm was, until 2026-12-03, and src/wasm.rs carried four clippy
    // errors under it. wasm is linted for wasm32, lib-only, with warnings
    // denied.
    assert_eq!(
        lint.matches(r#""cargo", "check""#).count(),
        0,
        "lint_command() compiles a combination with `cargo check`, which \
         checks types and never lints:\n{lint}"
    );
    let wasm = r#"return ["cargo", "clippy", "--target", "wasm32-unknown-unknown",
                "--no-default-features", "--features", features, "--lib",
                "--", "-D", "warnings"]"#;
    assert!(
        lint.contains(r#"if features == "wasm":"#) && lint.contains(wasm),
        "lint_command() no longer lints the wasm combination for wasm32 with \
         warnings denied:\n{lint}"
    );
    Ok(())
}

/// The feature matrix includes the crate's DEFAULT feature set.
///
/// `cargo build` with no flags is what most contributors run, and it was the
/// one combination neither the clippy steps nor the matrix built. The set is
/// read from Cargo.toml's `default = [...]`, so a change to the defaults that
/// is not mirrored in ci.yml fails here.
#[test]
fn the_feature_matrix_includes_the_default_feature_set() -> Result<(), TestError> {
    let table = feature_table()?;
    let default = table
        .get("default")
        .ok_or("Cargo.toml [features] has no `default` entry")?;
    assert!(
        !default.is_empty(),
        "Cargo.toml's `default` feature list parsed empty; the scan is wrong"
    );
    let want = expand(&default.join(","), &table);
    let combos = ci_feature_combos()?;
    assert!(
        combos.iter().any(|c| expand(c, &table) == want),
        "ci.yml's feature matrix has no leg equal to Cargo.toml's default \
         features `{}`, so the build a bare `cargo build` produces is never \
         linted with its tests. Legs: {combos:?}",
        default.join(",")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// UPR1: build.rs has two explicitly chosen modes, and a release picks the
// strict one.
// ---------------------------------------------------------------------------

/// Compile `build.rs` standalone with `--cfg feature="bpf"` and run it with a
/// prepared `PATH`, returning `(exit ok, stdout, stderr)`.
///
/// Running the real build script is the only way to test the degrade/refuse
/// decision: a build script cannot be called from an integration test, and a
/// full `cargo build --features bpf` costs minutes. It has no dependencies, so
/// `rustc build.rs` is enough.
///
/// # Arguments
/// * `path` — the `PATH` the script runs with; controls whether `bpf-linker`
///   and `rustup` appear to exist.
/// * `required` — sets `SIPNAB_BPF_REQUIRED=1` when true.
#[cfg(target_os = "linux")]
fn run_build_script(path: &str, required: bool) -> Result<(bool, String), TestError> {
    let dir = test_scratch::ScratchDir::new("sipnab-buildrs-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&dir)?;
    let exe = dir.join("build_script");

    let compile = std::process::Command::new("rustc")
        .args(["--edition", "2024", "--cfg", r#"feature="bpf""#, "-o"])
        .arg(&exe)
        .arg(repo().join("build.rs"))
        .current_dir(&dir)
        .output()?;
    assert!(
        compile.status.success(),
        "could not compile build.rs standalone:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir)?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.current_dir(&dir)
        .env_clear()
        .env("PATH", path)
        .env("OUT_DIR", &out_dir)
        .env("CARGO_CFG_TARGET_ENDIAN", "little")
        .env("CARGO_CFG_TARGET_ARCH", "x86_64");
    if required {
        cmd.env("SIPNAB_BPF_REQUIRED", "1");
    }
    let run = cmd.output()?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let ok = run.status.success();
    let _ = std::fs::remove_dir_all(&dir);
    Ok((ok, combined))
}

/// A `PATH` holding only the stubs this test creates, plus optionally a fake
/// `bpf-linker` that answers `--version`.
#[cfg(target_os = "linux")]
fn stub_path(with_linker: bool) -> Result<(tempfile::TempDir, String), TestError> {
    let dir = tempfile::tempdir()?;
    if with_linker {
        let p = dir.path().join("bpf-linker");
        std::fs::write(&p, "#!/bin/sh\necho 'fake bpf-linker 0.11.0'\n")?;
        let mut perms = std::fs::metadata(&p)?.permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(&p, perms)?;
    }
    let path = dir.path().display().to_string();
    Ok((dir, path))
}

/// Without the opt-in, a machine that cannot build the kernel half still
/// builds sipnab.
///
/// `cargo build --all-features` is the pre-push clippy gate, the rustdoc gate
/// and every contributor's habit, and it sweeps up `bpf`. Exploding there would
/// mean a contributor without nightly or `bpf-linker` cannot build sipnab at
/// all, which is the degrade this default exists for. Both prerequisites must
/// degrade the same way: it used to warn for a missing `bpf-linker` and panic
/// for a missing nightly, which is one rule applied to one side.
#[test]
#[cfg(target_os = "linux")]
fn a_contributor_build_degrades_when_either_bpf_prerequisite_is_missing() -> Result<(), TestError> {
    let (_keep, no_tools) = stub_path(false)?;
    let (ok, out) = run_build_script(&no_tools, false)?;
    assert!(
        ok,
        "build.rs failed without bpf-linker in the default mode; a contributor \
         who runs `cargo build --all-features` can no longer build sipnab.\n{out}"
    );
    assert!(
        out.contains("cargo:warning") && out.contains("bpf-linker"),
        "the degrade is silent — nothing told the builder the kernel programs \
         are absent.\n{out}"
    );

    let (_keep2, linker_only) = stub_path(true)?;
    let (ok, out) = run_build_script(&linker_only, false)?;
    assert!(
        ok,
        "build.rs failed with bpf-linker present but no nightly toolchain, in \
         the default mode. Missing prerequisites degrade; that is the whole \
         rule, and it must not depend on WHICH one is missing.\n{out}"
    );
    assert!(
        out.contains("cargo:warning"),
        "the missing-toolchain degrade is silent.\n{out}"
    );
    Ok(())
}

/// With `SIPNAB_BPF_REQUIRED=1`, a build that cannot produce the kernel
/// programs fails instead of shipping a binary that refuses at runtime.
///
/// The degrading default embeds an EMPTY placeholder object, so the binary
/// advertises `bpf` in `--version` and `--uprobe-backend bpf` refuses on every
/// host. That is the right trade for a contributor and exactly the wrong one
/// for a release: the artefact reaches thousands of machines claiming a
/// capability it does not have. `release.yml` sets the variable.
#[test]
#[cfg(target_os = "linux")]
fn a_release_build_refuses_to_ship_without_the_kernel_programs() -> Result<(), TestError> {
    let (_keep, no_tools) = stub_path(false)?;
    let (ok, out) = run_build_script(&no_tools, true)?;
    assert!(
        !ok,
        "SIPNAB_BPF_REQUIRED=1 with no bpf-linker on PATH still succeeded. The \
         release would publish a binary whose `bpf` backend refuses on every \
         host.\n{out}"
    );
    assert!(
        out.contains("bpf-linker"),
        "the refusal does not name the missing tool.\n{out}"
    );

    let (_keep2, linker_only) = stub_path(true)?;
    let (ok, out) = run_build_script(&linker_only, true)?;
    assert!(
        !ok,
        "SIPNAB_BPF_REQUIRED=1 with bpf-linker present but no nightly toolchain \
         still succeeded — the same empty placeholder, reached down the other \
         branch.\n{out}"
    );
    Ok(())
}

/// The release workflow asks for the strict mode on the targets that ship
/// `bpf`, and only there.
#[test]
fn the_release_build_opts_into_the_strict_bpf_mode() -> Result<(), TestError> {
    let release = read(".github/workflows/release.yml")?;
    assert!(
        release.contains("SIPNAB_BPF_REQUIRED"),
        "release.yml never sets SIPNAB_BPF_REQUIRED, so a release built on a \
         runner without bpf-linker would publish the empty-placeholder binary \
         with nothing failing"
    );
    // Derived from the same step the other gates run, so the two cannot drift.
    let table = feature_table()?;
    for (target, variant) in release_matrix()? {
        let outputs = feature_step_outputs(&target, &variant)?;
        if !expand(&outputs["features"], &table).contains("bpf") {
            continue;
        }
        assert_eq!(
            outputs.get("bpf_required").map(String::as_str),
            Some("1"),
            "release.yml compiles {target} (variant {variant:?}) with `bpf` but \
             its feature step did not export bpf_required=1, so the build script \
             stays in the degrading mode"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PKG1: the Homebrew generator must meet real input before a tag, not on one.
// ---------------------------------------------------------------------------

/// The formula generator is exercised against a real release manifest in CI,
/// and the checker that does it is not decoration.
///
/// `test-update-formula.sh` has 21 assertions and CI runs them on every push —
/// against a FIXTURE. The generator only ever meets the real `SHA256SUMS.txt`
/// on a tag, so a failure that depends on real input (a new artefact name, a
/// platform that did not build, a change in asset count or ordering) is
/// discovered while the workflow is already publishing. This is the shape that
/// shipped 0.5.113's `.rpm` broken.
///
/// Two claims, checked separately: that CI runs the real-input checker, and
/// that the checker actually fails on input it should reject. The second is
/// what stops it becoming a step that downloads a file and exits 0.
#[test]
fn the_homebrew_generator_meets_a_real_sums_file_in_ci() -> Result<(), TestError> {
    let checker = repo().join("packaging/homebrew/test-real-sums.sh");
    assert!(
        checker.is_file(),
        "packaging/homebrew/test-real-sums.sh is missing — the generator still \
         meets real input for the first time on a release tag"
    );

    let ci = read(".github/workflows/ci.yml")?;
    assert!(
        ci.contains("packaging/homebrew/test-real-sums.sh"),
        "no CI job runs the real-input check, so it exists and proves nothing"
    );
    // Comments in ci.yml discuss `continue-on-error` at length (it was removed
    // from a job for exactly this reason), so the scan has to read code.
    assert!(
        !ci.lines()
            .any(|l| !l.trim_start().starts_with('#') && l.contains("continue-on-error")),
        "a live `continue-on-error` appeared in ci.yml; a step whose conclusion \
         is rewritten to success gates nothing"
    );

    // Mutation: real input, one platform missing. A generator that emitted a
    // blank checksum here would publish a formula every `brew install` rejects.
    let dir = tempfile::tempdir()?;
    let full = "\
3aff883c628f9e4205a5e8ce114da485f6059658f98f431b781802279367322d  sipnab-9.9.9-aarch64-apple-darwin.tar.gz
b2c6195d628599ad947401346bf826c987271ee3f3b7253e52ed06223e9774dd  sipnab-9.9.9-aarch64-unknown-linux-gnu.tar.gz
2e9d6587f02e3413966175c7a47d59dbeaf098a0acd109c5a9b02559ec64602d  sipnab-9.9.9-aarch64-unknown-linux-musl.tar.gz
bda7a1463b6a85f5ad40cd74aa6be51b7dc7a8d9321d22fedc288b0da4512aa7  sipnab-9.9.9-x86_64-unknown-linux-gnu.tar.gz
b4b0b321622cf35c8eda402f9f54c27a0ccd70889ec5c8149478224cf6bdf670  sipnab-9.9.9-x86_64-unknown-linux-musl.tar.gz
9e9b22af848487637d9805d4b961f5e6491dd7960161ffc971fc08f2d96c21ec  sipnab_9.9.9_amd64-noaudio.deb
1b7fca4e880a9ffefe5f7a7265521f72b0da6db8e2fcbdb8d817028df50e41fe  sipnab_9.9.9_amd64.deb
b20bde02b03ad3ca92b6cbb3b1aeac3bde10ec6ed2b7d056fcda7ccf462cbfcb  sipnab_9.9.9_arm64-noaudio.deb
6b4e27595d46124835a76079184fce153aa09b6cfc2b7c70b84452ff1f043eb2  sipnab_9.9.9_arm64.deb
179531bf404c4088c450535dfdda5b38dc3af0fbb520c4aec2ddc247d3041870  sipnab-9.9.9-1.aarch64-noaudio.rpm
506dbf804bd799331100fbe65e6372c3d33d76811b61d7514d6878ca63bcff53  sipnab-9.9.9-1.aarch64.rpm
9f22739d4989b26cb3e765764f5d3497c106bf5293866cd683255dbe59f708b1  sipnab-9.9.9-1.x86_64-noaudio.rpm
3ad4a343cebb105b78fc8656e4a27572219d2fef6b21d0ded359b1b3f0b668ed  sipnab-9.9.9-1.x86_64.rpm
a593140488b02315cdf326d12768de38c93b775e17e3a05a8748f4ed82f6ecb7  sipnab-9.9.9.cdx.json
ee5cc4e74838d322291a815c511c790723a4bfd37ac548cbed78640e4b2bb2a6  sipnab-audio-9.9.9.cdx.json
";
    let good = dir.path().join("SHA256SUMS.txt");
    std::fs::write(&good, full)?;
    let run = |file: &std::path::Path| {
        std::process::Command::new("bash")
            .arg(repo().join("packaging/homebrew/test-real-sums.sh"))
            .arg(file)
            .arg("9.9.9")
            .current_dir(repo())
            .output()
    };

    let out = run(&good)?;
    assert!(
        out.status.success(),
        "the real-input checker rejected a manifest with the exact shape the \
         release publishes\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let missing_platform: String = full
        .lines()
        .filter(|l| !l.contains("x86_64-unknown-linux-gnu"))
        .collect::<Vec<_>>()
        .join("\n");
    let broken = dir.path().join("missing.txt");
    std::fs::write(&broken, missing_platform)?;
    let out = run(&broken)?;
    assert!(
        !out.status.success(),
        "a release manifest missing the x86_64 Linux tarball was accepted. That \
         is a platform that did not build, and the formula would carry a blank \
         or wrong checksum for it.\nstdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // A manifest of 0.5.293 or older also lists the Intel macOS tarball, which
    // the formula no longer reads. CI runs the checker against the latest
    // published release, so it must pass on that shape too, with the Intel
    // digest kept out of the formula.
    let with_intel = dir.path().join("with-intel.txt");
    std::fs::write(
        &with_intel,
        format!(
            "{full}aea6ea76045bd1f5f72ca95e70d6316b594a25d3d348a5b0f430a15505861c09  \
             sipnab-9.9.9-x86_64-apple-darwin.tar.gz\n"
        ),
    )?;
    let out = run(&with_intel)?;
    assert!(
        out.status.success(),
        "the real-input checker rejected a manifest that still lists the Intel \
         macOS tarball, as every release up to 0.5.293 does\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Mutation: the three tarballs alone. This is what a stub or a truncated
    // download looks like, and accepting it is how "the fetch succeeded"
    // becomes indistinguishable from "the fetch returned nothing real".
    let stub = dir.path().join("stub.txt");
    std::fs::write(
        &stub,
        full.lines()
            .filter(|l| l.contains(".tar.gz") && !l.contains("musl"))
            .collect::<Vec<_>>()
            .join("\n"),
    )?;
    let out = run(&stub)?;
    assert!(
        !out.status.success(),
        "a three-line stub passed as a real release manifest, so a truncated or \
         empty download would read as a successful check\nstdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Mutation: a whole ARTIFACT KIND absent, with the line count still high
    // enough that only the kind check can catch it. Removing the four `.rpm`
    // rows leaves eleven entries — the exact shape of a release where the rpm
    // build failed. Without this case the kind check could be deleted and the
    // three cases above would all still fail for other reasons, which is how a
    // check ends up unwatched inside a watched script.
    let no_rpm = dir.path().join("no-rpm.txt");
    std::fs::write(
        &no_rpm,
        full.lines()
            .filter(|l| !l.ends_with(".rpm"))
            .collect::<Vec<_>>()
            .join("\n"),
    )?;
    let out = run(&no_rpm)?;
    assert!(
        !out.status.success(),
        "a manifest with no .rpm at all was accepted as a real release. \
         release.yml checksums *.tar.gz *.deb *.rpm *.cdx.json into one file, \
         so a missing kind means a build leg failed.\nstdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    Ok(())
}

/// What `strings` shows of a musl binary around the banner: sipnab's own
/// `libpcap version` text packed between neighboring Rust literals, the way
/// the 0.5.185 x86_64-musl build printed it when this check failed that
/// release.
const DECOY: &[u8] =
    b"\x01\x02Linux SLL packetEthernet (DLT 1)libpcap version sipnab-diagnosiscapture-analysis\x00";

/// The same text where a non-printable byte happens to precede it, so
/// `strings` starts a line with it. Only the version number tells it from the
/// banner.
const LINE_START_DECOY: &[u8] = b"\x7flibpcap version sipnab-diagnosis\x00";

/// libpcap's own banner, a NUL-terminated C string, as the musl images build it.
const REAL_WITH_NETMAP: &[u8] =
    b"\x00libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap)\x00";

/// The same banner from a libpcap built without the netmap module.
const REAL_WITHOUT_NETMAP: &[u8] =
    b"\x00libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3)\x00";

/// Run `release.yml`'s "Record the capture backends this artifact carries"
/// step for `target` over a binary made of `parts`, placed where the step
/// reads it. Returns whether it passed and what it printed. `None` when this
/// host has no `strings`, which the step itself needs.
fn backend_record(target: &str, parts: &[&[u8]]) -> Result<Option<(bool, String)>, TestError> {
    let probe = match std::process::Command::new("strings")
        .arg("--version")
        .output()
    {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("`strings` did not start: {e}")),
    };
    if test_prereq::check(
        "strings",
        test_prereq::Need::Optional(
            "`strings` ships with binutils, which a non-Linux host may lack; \
             the release runner and CI's Linux runners have it.",
        ),
        probe,
    )?
    .is_none()
    {
        return Ok(None);
    }
    let script = step_script(
        ".github/workflows/release.yml",
        "Record the capture backends this artifact carries",
    )?
    .replace("${{ matrix.target }}", target);
    let dir = tempfile::tempdir()?;
    let bin_dir = dir.path().join(format!("target/{target}/release"));
    std::fs::create_dir_all(&bin_dir)?;
    std::fs::write(bin_dir.join("sipnab"), parts.concat())?;
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&script)
        .current_dir(dir.path())
        .output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(Some((out.status.success(), text)))
}

/// The step reads libpcap's banner, not sipnab's own text that happens to say
/// "libpcap version". Taking the first `strings` line with those words failed
/// 0.5.185's two musl builds, which carried netmap, before any asset was
/// published.
#[test]
fn the_backend_record_reads_libpcap_s_banner_not_sipnab_s_own_text() -> Result<(), TestError> {
    let Some((ok, out)) = backend_record("x86_64-unknown-linux-musl", &[DECOY, REAL_WITH_NETMAP])?
    else {
        return Ok(());
    };
    assert!(
        ok,
        "a musl binary whose libpcap has netmap must pass:\n{out}"
    );
    assert!(
        out.contains(
            "embedded: libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap)"
        ),
        "the step must report libpcap's banner:\n{out}"
    );
    Ok(())
}

/// Reading the right line must not cost the check its point: a musl libpcap
/// without netmap still fails the release.
#[test]
fn the_backend_record_still_refuses_a_musl_libpcap_without_netmap() -> Result<(), TestError> {
    let Some((ok, out)) =
        backend_record("x86_64-unknown-linux-musl", &[DECOY, REAL_WITHOUT_NETMAP])?
    else {
        return Ok(());
    };
    assert!(
        !ok,
        "a musl libpcap without netmap must fail the release:\n{out}"
    );
    assert!(out.contains("has no netmap module"), "{out}");
    Ok(())
}

/// sipnab's own text is not a libpcap banner, so a musl binary carrying only
/// that is reported as carrying no libpcap at all.
#[test]
fn the_backend_record_refuses_a_musl_binary_with_no_libpcap_banner() -> Result<(), TestError> {
    let Some((ok, out)) = backend_record("x86_64-unknown-linux-musl", &[DECOY, LINE_START_DECOY])?
    else {
        return Ok(());
    };
    assert!(!ok, "no banner must fail a musl build:\n{out}");
    assert!(out.contains("embeds no libpcap version banner"), "{out}");
    Ok(())
}

// ---------------------------------------------------------------------------
// PW-MUSL: the static musl tarballs and the -noaudio packages read archives.
// ---------------------------------------------------------------------------

/// What the static musl set leaves out of `full`, each on purpose.
///
/// `audio` because the playback plugin arrives through `dlopen` and static musl
/// has no dynamic loader. `plugins` because no release has ever built it into
/// these artifacts and adding it changes what a static binary carries, a
/// decision nobody has taken. `vcon` because of size: it added 1,508,928
/// bytes to a release build of this feature set (aarch64 gnu, measured
/// 2026-11-12), and the x86_64 musl binary of 0.5.249 had 857,472 bytes under
/// its 26,214,400-byte ceiling. `opus` because it writes Ogg Opus recordings
/// into vCon containers, and these artifacts have no `vcon`; it is also C
/// (libopus, compiled with cmake), which the static builds were decided to
/// leave out. `fleet-store` because of size (decided 2026-11-11): the
/// `parquet` crate added 1,245,248 bytes to a release build of this feature
/// set (aarch64 gnu), and the x86_64 musl binary of 0.5.246 had 1,041,920
/// bytes under its 26,214,400-byte ceiling. A fleet center built from these
/// artifacts says at start that it has no history store, and
/// `GET /v1/fleet/calls` answers `501` with the builds that have one.
/// Anything else `full` gains reaches these artifacts too, unless someone
/// names it here with a reason.
const MUSL_EXCLUSIONS: [&str; 5] = ["audio", "fleet-store", "opus", "plugins", "vcon"];

/// What the gnu `-noaudio` packages leave out of `full`, each on purpose.
///
/// The musl list without `vcon` (decided 2026-11-13): the gnu `-noaudio`
/// `.deb` and `.rpm` have no size ceiling, and a headless server is where a
/// vCon export runs. `opus` stays out: it is C (libopus, compiled with
/// cmake), and the decision covered `vcon` alone, so these packages write WAV
/// recordings into a vCon container. `audio`, `plugins` and `fleet-store` as
/// in the musl list.
const GNU_NOAUDIO_EXCLUSIONS: [&str; 4] = ["audio", "fleet-store", "opus", "plugins"];

/// The feature list of the static musl builds, which the decision of
/// 2026-11-13 leaves as it was.
const MUSL_FEATURES: &str = "native,tui,tls,hep,api,mcp,mcp-http,metrics,archive,g729";

/// The named exclusions of one reduced release build.
fn exclusions_of(target: &str) -> BTreeSet<String> {
    let names: &[&str] = if target.ends_with("-linux-musl") {
        &MUSL_EXCLUSIONS
    } else {
        &GNU_NOAUDIO_EXCLUSIONS
    };
    names.iter().map(|s| s.to_string()).collect()
}

/// Every published binary reads password-protected ZIP and 7z archives.
///
/// `archive` sat in `full` only, so the gnu tarballs, the macOS builds and the
/// full packages read `-I evidence.zip` while the static musl tarballs and the
/// `-noaudio` .deb/.rpm refused it with "archive passwords need the 'archive'
/// feature". The cli reference told readers "the release binaries include it".
#[test]
fn every_published_binary_reads_password_protected_archives() -> Result<(), TestError> {
    let table = feature_table()?;
    let mut checked = 0usize;
    for (target, variant) in release_matrix()? {
        let outputs = feature_step_outputs(&target, &variant)?;
        let features = &outputs["features"];
        assert!(
            expand(features, &table).contains("archive"),
            "release.yml builds {target} (variant {variant:?}) with \
             `--features {features}`, which does not enable `archive`, so that \
             binary refuses `-I evidence.zip` and every archive password flag"
        );
        checked += 1;
    }
    assert!(
        checked >= 7,
        "expected every release matrix entry, examined {checked}"
    );
    Ok(())
}

/// Each reduced set is `full` minus its named exclusions, and nothing else.
///
/// The release comment called it "full minus audio" while it also dropped
/// `plugins`, `vcon` and `archive`. Reading both sides from their sources
/// means a feature added to `full` reaches the musl and `-noaudio` artifacts
/// unless it is excluded here by name.
#[test]
fn the_no_audio_set_is_full_minus_its_named_exclusions() -> Result<(), TestError> {
    let table = feature_table()?;
    // The aggregate's own name is not a feature any binary lacks.
    let mut full = expand("full", &table);
    full.remove("full");
    let mut checked = 0usize;
    for (target, variant) in release_matrix()? {
        if !target.ends_with("-linux-musl") && variant != "noaudio" {
            continue;
        }
        let excluded = exclusions_of(&target);
        let outputs = feature_step_outputs(&target, &variant)?;
        let features = &outputs["features"];
        let got = expand(features, &table);
        let missing: BTreeSet<String> = full.difference(&got).cloned().collect();
        assert_eq!(
            missing, excluded,
            "release.yml builds {target} (variant {variant:?}) with \
             `--features {features}`. Against `full` it lacks {missing:?}, and \
             the named exclusions are {excluded:?}. Add the feature to \
             static_set or noaudio_set, or name it in MUSL_EXCLUSIONS or \
             GNU_NOAUDIO_EXCLUSIONS with the reason."
        );
        checked += 1;
    }
    assert_eq!(
        checked, 4,
        "expected two musl entries and two gnu noaudio entries, examined {checked}"
    );
    Ok(())
}

/// The gnu `-noaudio` packages carry `vcon`; the static musl builds keep the
/// feature list they had, to the letter.
///
/// Decided 2026-11-13. The musl list is compared as text, not as a set: the
/// decision left that build alone, and a set comparison passes a reordering
/// that changes the published binary's hash for no reason.
#[test]
fn the_gnu_noaudio_packages_carry_vcon_and_the_musl_builds_are_unchanged() -> Result<(), TestError>
{
    let table = feature_table()?;
    let mut gnu = 0usize;
    let mut musl = 0usize;
    for (target, variant) in release_matrix()? {
        let outputs = feature_step_outputs(&target, &variant)?;
        let features = &outputs["features"];
        if target.ends_with("-linux-musl") {
            assert_eq!(
                features, MUSL_FEATURES,
                "release.yml builds {target} with a feature list other than the one \
                 the musl build had before the -noaudio packages gained vcon"
            );
            musl += 1;
        } else if variant == "noaudio" {
            let got = expand(features, &table);
            assert!(
                got.contains("vcon"),
                "release.yml builds {target} (variant noaudio) with `--features \
                 {features}`, which has no `vcon`: that package refuses --export-vcon"
            );
            assert_eq!(
                features,
                &format!("{MUSL_FEATURES},vcon,bpf"),
                "the gnu -noaudio list is the musl list with vcon and bpf added"
            );
            gnu += 1;
        }
    }
    assert_eq!(
        (gnu, musl),
        (2, 2),
        "two gnu noaudio entries and two musl entries"
    );
    Ok(())
}

/// The musl size ceiling is the 28 MiB (29,360,128 bytes) last decided, and
/// the step that enforces it still runs on the musl targets alone.
///
/// The number is pinned here on purpose, not read from config: this test is
/// the second signature on a ceiling move. 25 -> 27 was the maintainer's decision
/// of 2026-12-03 for post-quantum TLS (#993); 27 -> 28 was decided on 2026-12-19,
/// after 0.5.299 left 82,208 bytes under 27 MiB. The record is in
/// website/config.toml.
#[test]
fn the_musl_size_ceiling_is_unchanged_and_covers_musl_alone() -> Result<(), TestError> {
    let config = read("website/config.toml")?;
    let ceiling: Vec<&str> = config
        .lines()
        .filter(|l| l.starts_with("binary_size_ceiling_mb = "))
        .collect();
    assert_eq!(
        ceiling,
        ["binary_size_ceiling_mb = \"28\""],
        "website/config.toml states the ceiling once, as 28"
    );
    let workflow = read(".github/workflows/release.yml")?;
    assert!(
        workflow.contains(
            "      - name: Enforce published binary size (musl targets)\n        \
             if: contains(matrix.target, '-linux-musl')\n"
        ),
        "the size step no longer runs on the musl targets alone"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The docs index says what the musl and -noaudio builds leave out.
// ---------------------------------------------------------------------------

/// The page whose "What is in your build" table names what each build carries.
const BUILD_TABLE_PAGE: &str = "website/content/docs/_index.md";

/// The heading of that table's section.
const BUILD_TABLE_HEADING: &str = "## What is in your build";

/// The body rows of the first table under `heading`, each as (first cell, row).
///
/// The header row and the `|---|` separator are skipped. The table ends at
/// the first line that is not a table line after it started.
fn build_table_rows(doc: &str, heading: &str) -> Result<Vec<(String, String)>, String> {
    let mut lines = doc.lines().skip_while(|l| l.trim_end() != heading);
    if lines.next().is_none() {
        return Err(format!("no heading `{heading}`"));
    }
    let table: Vec<&str> = lines
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .collect();
    if table.len() < 3 {
        return Err(format!(
            "no table with a body row under `{heading}`: {} table lines",
            table.len()
        ));
    }
    Ok(table[2..]
        .iter()
        .map(|row| {
            let first = row.split('|').nth(1).unwrap_or("").trim().to_string();
            (first, row.to_string())
        })
        .collect())
}

/// The one row whose first cell contains `needle`.
fn row_for<'a>(rows: &'a [(String, String)], needle: &str) -> Result<&'a str, String> {
    let hits: Vec<&str> = rows
        .iter()
        .filter(|(first, _)| first.contains(needle))
        .map(|(_, row)| row.as_str())
        .collect();
    match hits.as_slice() {
        [one] => Ok(one),
        _ => Err(format!(
            "expected one row whose first cell contains {needle:?}, found {}",
            hits.len()
        )),
    }
}

/// The Cargo feature names a row writes in code font, among `known`.
fn named_features(row: &str, known: &BTreeSet<String>) -> BTreeSet<String> {
    row.split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| known.contains(*span))
        .map(str::to_string)
        .collect()
}

/// The docs index names, for the musl and the `-noaudio` builds, exactly the
/// features each leaves out of `full`, and gives each build its own row.
///
/// The index once gave both one row, "the same, minus audio playback.
/// Everything else, WAV export included, stays the same", while the musl
/// build also left out `vcon`, `opus`, `plugins` and `fleet-store`, and the
/// `-noaudio` packages all of those but `vcon`. A released musl binary refuses
/// `--vcon-forward` and `--export-vcon-dir`. The rows are read against the
/// same exclusion lists that hold release.yml.
#[test]
fn the_docs_index_names_what_the_musl_and_noaudio_builds_leave_out() -> Result<(), TestError> {
    let table = feature_table()?;
    let mut full = expand("full", &table);
    full.remove("full");
    let doc = read(BUILD_TABLE_PAGE)?;
    let rows = build_table_rows(&doc, BUILD_TABLE_HEADING)
        .map_err(|e| format!("{BUILD_TABLE_PAGE}: {e}"))?;
    let musl = row_for(&rows, "musl").map_err(|e| format!("{BUILD_TABLE_PAGE}: {e}"))?;
    let noaudio = row_for(&rows, "-noaudio").map_err(|e| format!("{BUILD_TABLE_PAGE}: {e}"))?;
    assert_ne!(
        musl, noaudio,
        "{BUILD_TABLE_PAGE} gives the musl and -noaudio builds one row, but they \
         leave out different features: {MUSL_EXCLUSIONS:?} against {GNU_NOAUDIO_EXCLUSIONS:?}"
    );
    for (name, row, expected) in [
        ("musl", musl, &MUSL_EXCLUSIONS[..]),
        ("-noaudio", noaudio, &GNU_NOAUDIO_EXCLUSIONS[..]),
    ] {
        let expected: BTreeSet<String> = expected.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            named_features(row, &full),
            expected,
            "{BUILD_TABLE_PAGE}: the {name} row must name in code font exactly the \
             features that build leaves out of `full`, and no other feature. Row: {row}"
        );
    }
    Ok(())
}

/// A small feature set for the parser tests.
fn known(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

const SAMPLE_PAGE: &str = "intro\n\n## What is in your build\n\ntext\n\n\
| Build | Included |\n|---|---|\n\
| Static musl binaries | Without `vcon` and `audio` |\n\
| The `-noaudio` packages | Without `audio` |\n\
\nafter | not a row\n| later | table |\n";

/// The error of a call the test expects to fail, or a test error naming `what`.
fn err_of<T>(result: Result<T, String>, what: &str) -> Result<String, TestError> {
    match result {
        Ok(_) => Err(format!("expected an error: {what}").into()),
        Err(e) => Ok(e),
    }
}

#[test]
fn success_build_table_rows_reads_the_body_rows() -> Result<(), TestError> {
    let firsts: Vec<String> = build_table_rows(SAMPLE_PAGE, BUILD_TABLE_HEADING)?
        .into_iter()
        .map(|(first, _)| first)
        .collect();
    assert_eq!(
        firsts,
        ["Static musl binaries", "The `-noaudio` packages"],
        "the two body rows, header and separator skipped"
    );
    Ok(())
}

#[test]
fn success_build_table_rows_stops_at_the_end_of_the_table() -> Result<(), TestError> {
    let rows = build_table_rows(SAMPLE_PAGE, BUILD_TABLE_HEADING)?;
    assert!(
        rows.iter().all(|(first, _)| first != "later"),
        "a second table after the first is not read"
    );
    Ok(())
}

#[test]
fn success_row_for_finds_the_one_matching_row() -> Result<(), TestError> {
    let rows = build_table_rows(SAMPLE_PAGE, BUILD_TABLE_HEADING)?;
    let row = row_for(&rows, "musl")?;
    assert!(
        row.contains("`vcon`"),
        "the musl row is returned whole: {row}"
    );
    Ok(())
}

#[test]
fn success_named_features_reads_code_spans_that_are_features() {
    let got = named_features(
        "| The `-noaudio` `.deb` | Without `audio` or `vcon` |",
        &known(&["audio", "vcon", "tls"]),
    );
    assert_eq!(
        got,
        known(&["audio", "vcon"]),
        "only known feature spans count"
    );
}

#[test]
fn failure_build_table_rows_without_the_heading() -> Result<(), TestError> {
    let err = err_of(
        build_table_rows("| a | b |\n|---|---|\n| c | d |\n", BUILD_TABLE_HEADING),
        "no heading",
    )?;
    assert!(
        err.contains("no heading"),
        "the error names the cause: {err}"
    );
    Ok(())
}

#[test]
fn failure_build_table_rows_with_no_body_row() -> Result<(), TestError> {
    let doc = "## What is in your build\n\n| Build | Included |\n|---|---|\n\ntext\n";
    let err = err_of(build_table_rows(doc, BUILD_TABLE_HEADING), "no body row")?;
    assert!(
        err.contains("2 table lines"),
        "the error counts the lines: {err}"
    );
    Ok(())
}

#[test]
fn failure_row_for_refuses_two_matching_rows() -> Result<(), TestError> {
    let rows = vec![
        ("musl one".to_string(), "| musl one |".to_string()),
        ("musl two".to_string(), "| musl two |".to_string()),
    ];
    let err = err_of(row_for(&rows, "musl"), "two rows")?;
    assert!(err.contains("found 2"), "the error counts the rows: {err}");
    Ok(())
}

#[test]
fn failure_row_for_refuses_no_matching_row() -> Result<(), TestError> {
    let rows = build_table_rows(SAMPLE_PAGE, BUILD_TABLE_HEADING)?;
    let err = err_of(row_for(&rows, "macOS"), "no macOS row")?;
    assert!(err.contains("found 0"), "the error counts the rows: {err}");
    Ok(())
}

#[test]
fn edge_row_for_matches_the_first_cell_only() -> Result<(), TestError> {
    let rows = build_table_rows(SAMPLE_PAGE, BUILD_TABLE_HEADING)?;
    let err = err_of(
        row_for(&rows, "Without"),
        "Without is in the second cell only",
    )?;
    assert!(
        err.contains("found 0"),
        "the second cell is not searched: {err}"
    );
    Ok(())
}

#[test]
fn edge_named_features_ignores_an_unclosed_code_span() {
    let got = named_features(
        "| musl | Without `vcon` and `audio |",
        &known(&["audio", "vcon"]),
    );
    assert_eq!(
        got,
        known(&["vcon"]),
        "an unclosed span is not a feature name"
    );
}

#[test]
fn edge_named_features_counts_a_repeated_name_once() {
    let got = named_features("`vcon`, then `vcon` again", &known(&["vcon"]));
    assert_eq!(got, known(&["vcon"]), "a set, not a count");
}

#[test]
fn edge_named_features_ignores_a_name_outside_code_font() {
    let got = named_features("| musl | no vcon export |", &known(&["vcon"]));
    assert!(got.is_empty(), "plain text is not a named feature: {got:?}");
}

/// `cargo tree --offline --locked --target all --prefix none <args>`, its
/// standard output.
///
/// `--offline --locked` reads Cargo.lock and the local registry and reaches no
/// network. `--target all` so that a dependency of any platform counts, which
/// needs every platform's crates in the local registry: a build downloads only
/// its own platform's. CI runs `cargo fetch --locked` before the suite
/// (scripts/check-suite-fetch.py holds that); on a cold registry elsewhere
/// the failure says to run it ([`tree_failure_message`]).
fn offline_tree(args: &[&str]) -> Result<String, TestError> {
    let out = std::process::Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "--locked",
            "--target",
            "all",
            "--prefix",
            "none",
        ])
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    if !out.status.success() {
        return Err(
            tree_failure_message(&args.join(" "), &String::from_utf8_lossy(&out.stderr)).into(),
        );
    }
    Ok(String::from_utf8(out.stdout)?)
}

/// What cargo prints when `--offline` keeps it from downloading a crate.
const OFFLINE_REFUSAL: &str = "--offline was specified";

/// The error for a failed `cargo tree <what>`: cargo's own text, and, when
/// cargo could not download a crate offline, what to run.
fn tree_failure_message(what: &str, stderr: &str) -> String {
    let mut msg = format!("cargo tree {what} failed: {stderr}");
    if stderr.contains(OFFLINE_REFUSAL) {
        msg.push_str(
            "\nThe local cargo registry lacks a crate of another platform. Run \
             `cargo fetch --locked` (no `--target`, so every platform's crates \
             are downloaded), then run the test again.",
        );
    }
    msg
}

/// A package cargo resolves for a feature list, by name, from `cargo tree`.
fn resolved_packages(features: &str) -> Result<BTreeSet<String>, TestError> {
    Ok(offline_tree(&[
        "--edges",
        "normal,build",
        "--no-default-features",
        "--features",
        features,
    ])?
    .lines()
    .filter_map(|l| l.split_whitespace().next())
    .map(str::to_string)
    .collect())
}

/// cargo's stderr from macOS shard 2 of CI run 44155082565, attempt 2.
const COLD_ALSA: &str = "error: failed to download `alsa v0.11.0`\n\nCaused by:\n  \
                         attempting to make an HTTP request, but --offline was specified\n";
/// The same run's other failure, with the color escapes the log held.
const COLD_ANDROID: &str = "\u{1b}\u{1b}error\u{1b}: failed to download `android_system_properties \
                            v0.1.5`\n\nCaused by:\n  attempting to make an HTTP request, but \
                            --offline was specified\n";
const HINT: &str = "cargo fetch --locked";

#[test]
fn success_a_cold_registry_failure_says_to_fetch() {
    let msg = tree_failure_message("--package sipnab-audio", COLD_ALSA);
    assert!(msg.contains(HINT), "the message names the fix: {msg}");
}

#[test]
fn success_a_colored_cold_registry_failure_says_to_fetch() {
    let msg = tree_failure_message("--features native", COLD_ANDROID);
    assert!(
        msg.contains(HINT),
        "escapes in cargo's text do not hide the cause: {msg}"
    );
}

#[test]
fn success_the_hint_keeps_cargos_own_text() {
    let msg = tree_failure_message("--package sipnab-audio", COLD_ALSA);
    assert!(
        msg.contains("failed to download `alsa v0.11.0`"),
        "cargo's text stays: {msg}"
    );
}

#[test]
fn success_the_message_names_the_command() {
    let msg = tree_failure_message("--package sipnab-audio", COLD_ALSA);
    assert!(
        msg.starts_with("cargo tree --package sipnab-audio failed"),
        "the command: {msg}"
    );
}

#[test]
fn success_the_hint_says_not_to_narrow_the_fetch() {
    let msg = tree_failure_message("--package sipnab-audio", COLD_ALSA);
    assert!(
        msg.contains("no `--target`"),
        "a narrowed fetch would not help: {msg}"
    );
}

#[test]
fn failure_a_stale_lock_gets_no_fetch_hint() {
    let err = "error: the lock file Cargo.lock needs to be updated but --locked was passed to prevent this\n";
    let msg = tree_failure_message("--features native", err);
    assert!(
        !msg.contains(HINT),
        "fetching does not fix a stale lock: {msg}"
    );
}

#[test]
fn failure_an_unknown_feature_gets_no_fetch_hint() {
    let err = "error: none of the selected packages contains these features: nosuch\n";
    let msg = tree_failure_message("--features nosuch", err);
    assert!(
        !msg.contains(HINT),
        "fetching does not fix a feature name: {msg}"
    );
}

#[test]
fn failure_a_network_error_gets_no_fetch_hint() {
    let err = "error: failed to download `alsa v0.11.0`\n\nCaused by:\n  [6] Couldn't resolve host name\n";
    let msg = tree_failure_message("--package sipnab-audio", err);
    assert!(
        !msg.contains(HINT),
        "only the offline refusal names the fetch: {msg}"
    );
}

#[test]
fn failure_other_errors_keep_cargos_text() {
    let err = "error: none of the selected packages contains these features: nosuch\n";
    let msg = tree_failure_message("--features nosuch", err);
    assert!(msg.contains(err), "cargo's text stays: {msg}");
}

#[test]
fn edge_an_empty_stderr_names_the_command_and_no_hint() {
    let msg = tree_failure_message("--package sipnab-audio", "");
    assert_eq!(
        msg, "cargo tree --package sipnab-audio failed: ",
        "nothing invented"
    );
}

#[test]
fn edge_offline_mentioned_without_the_refusal_gets_no_hint() {
    let err =
        "warning: --offline is set, using the cached index\nerror: no matching package named `x`\n";
    let msg = tree_failure_message("--package x", err);
    assert!(
        !msg.contains(HINT),
        "only cargo's refusal text counts: {msg}"
    );
}

#[test]
fn edge_two_offline_refusals_give_one_hint() {
    let both = format!("{COLD_ALSA}{COLD_ANDROID}");
    let msg = tree_failure_message("--features native", &both);
    assert_eq!(msg.matches(HINT).count(), 1, "the hint once: {msg}");
}

/// The sound packages: a binary that resolves one of them links, or loads,
/// the ALSA library.
const SOUND_PACKAGES: [&str; 5] = ["alsa", "alsa-sys", "cpal", "rodio", "coreaudio-rs"];

/// The sound packages among `packages`.
fn sound_packages_in(packages: &BTreeSet<String>) -> Vec<&'static str> {
    SOUND_PACKAGES
        .iter()
        .copied()
        .filter(|name| packages.contains(*name))
        .collect()
}

/// The sound-package filter, on sets that hold one, several and none, and on
/// names that only resemble one.
#[test]
fn the_sound_package_filter_names_each_sound_package_in_a_set() {
    let set =
        |names: &[&str]| -> BTreeSet<String> { names.iter().map(|s| s.to_string()).collect() };
    for (names, expected) in [
        (&["aws-lc-rs", "alsa-sys"][..], &["alsa-sys"][..]),
        (&["rodio", "cpal", "serde"][..], &["cpal", "rodio"][..]),
        (&["alsa"][..], &["alsa"][..]),
        (&["coreaudio-rs"][..], &["coreaudio-rs"][..]),
        (
            &["alsa", "alsa-sys", "cpal", "rodio", "coreaudio-rs"][..],
            &["alsa", "alsa-sys", "cpal", "rodio", "coreaudio-rs"][..],
        ),
        (&[][..], &[][..]),
        (&["aws-lc-rs", "serde", "tokio"][..], &[][..]),
        (&["alsa-like", "salsa20", "rodio-extras"][..], &[][..]),
        (&["ALSA", "Rodio"][..], &[][..]),
    ] {
        assert_eq!(
            sound_packages_in(&set(names)),
            expected,
            "the sound packages among {names:?}"
        );
    }
}

/// The `-noaudio` packages have no ALSA dependency: the feature list they are
/// built with resolves no sound package, with `vcon` in it as before it.
///
/// The packaging tests (packaging/deb/test-build-deb.sh and the rpm one) hold
/// the other half: the `noaudio` variant declares no `libasound` in its
/// control data and ships no playback plugin.
#[test]
fn the_gnu_noaudio_feature_list_resolves_no_sound_package() -> Result<(), TestError> {
    let mut checked = 0usize;
    for (target, variant) in release_matrix()? {
        if variant != "noaudio" {
            continue;
        }
        let outputs = feature_step_outputs(&target, &variant)?;
        let features = &outputs["features"];
        let packages = resolved_packages(features)?;
        assert!(
            packages.contains("aws-lc-rs"),
            "`--features {features}` should resolve the crypto library, aws-lc-rs; \
             the tree read was {} packages",
            packages.len()
        );
        let sound = sound_packages_in(&packages);
        assert!(
            sound.is_empty(),
            "release.yml builds {target} (variant noaudio) with `--features \
             {features}`, which resolves {sound:?}: the -noaudio package would \
             need the ALSA library"
        );
        checked += 1;
    }
    assert_eq!(checked, 2, "two gnu noaudio entries");
    Ok(())
}

/// The sound-package check can see a sound package: the workspace's playback
/// plugin resolves `rodio`, so the names in SOUND_PACKAGES are the ones cargo
/// prints.
#[test]
fn the_sound_package_names_match_what_the_playback_plugin_resolves() -> Result<(), TestError> {
    let text = offline_tree(&["--edges", "normal", "--package", "sipnab-audio"])?;
    let names: BTreeSet<&str> = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    for needed in SOUND_PACKAGES {
        assert!(
            names.contains(needed) && SOUND_PACKAGES.contains(&needed),
            "the playback plugin should resolve {needed}, and SOUND_PACKAGES should name it"
        );
    }
    Ok(())
}

/// CI compiles every reduced feature set the release publishes, with its tests.
///
/// The release job is the only other place these combinations build, and it
/// runs after a tag is public. A published set that is not `full` or a superset
/// of it must be a leg of ci.yml's feature matrix, which pre-push also runs.
#[test]
fn ci_compiles_every_reduced_feature_set_the_release_publishes() -> Result<(), TestError> {
    let table = feature_table()?;
    let full = expand("full", &table);
    let legs: Vec<BTreeSet<String>> = ci_feature_combos()?
        .iter()
        .map(|c| expand(c, &table))
        .collect();
    let mut reduced = 0usize;
    for (target, variant) in release_matrix()? {
        let outputs = feature_step_outputs(&target, &variant)?;
        let features = &outputs["features"];
        let got = expand(features, &table);
        if got.is_superset(&full) {
            continue;
        }
        reduced += 1;
        assert!(
            legs.contains(&got),
            "release.yml publishes {target} (variant {variant:?}) built with \
             `--features {features}`, and no leg of ci.yml's feature matrix \
             compiles that set. Add it, so the combination builds before a tag \
             rather than on one."
        );
    }
    assert!(
        reduced >= 4,
        "expected the musl and gnu noaudio entries to be reduced sets, found {reduced}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// OPS-9: every build that compiles `audio` ships the playback plugin.
// ---------------------------------------------------------------------------

/// The audio plugin ships with every dynamic build whose feature set enables
/// `audio`, and with no other build.
///
/// The `.deb`, the `.rpm` and the tarball steps add `libsipnab_audio` (and
/// the libasound / alsa-lib Recommends) only when the feature step says
/// `audio_plugin=yes`. That decision compared the whole feature string to
/// `"full"`. From 0.5.118 the gnu builds append `,bpf`, the string became
/// `full,bpf`, the comparison went false, and every gnu tarball, `.deb` and
/// `.rpm` shipped without the plugin while macOS, still plain `full`, kept it.
///
/// The expected answer is derived from the feature set the step computes,
/// expanded through `Cargo.toml`, so a later addition to the list (another
/// `,bpf`) cannot silently change it. The fixed count pins the shape: the two
/// gnu default builds and the macOS build ship the plugin, the two gnu
/// `noaudio` builds and the two static musl builds do not. (Up to 0.5.293
/// there was a second macOS build, for Intel Macs.)
#[test]
fn every_build_that_compiles_audio_ships_the_audio_plugin() -> Result<(), TestError> {
    let table = feature_table()?;
    let mut with_plugin: Vec<String> = Vec::new();
    let mut without_plugin: Vec<String> = Vec::new();
    for (target, variant) in release_matrix()? {
        let outputs = feature_step_outputs(&target, &variant)?;
        let features = &outputs["features"];
        let has_audio = expand(features, &table).contains("audio");
        // musl is static: dlopen cannot load a plugin there, so even a musl
        // build with `audio` must not ship one.
        let expected = has_audio && !target.ends_with("-linux-musl");
        let got = outputs.get("audio_plugin").map(String::as_str);
        assert_eq!(
            got,
            Some(if expected { "yes" } else { "no" }),
            "release.yml builds {target} (variant {variant:?}) with \
             `--features {features}`, which {} `audio`, but the feature step \
             wrote audio_plugin={got:?}. A build with audio and no plugin \
             ships a --play that cannot load its backend, and its .deb/.rpm \
             drop the libasound Recommends.",
            if has_audio {
                "enables"
            } else {
                "does not enable"
            }
        );
        let label = if variant.is_empty() {
            target.clone()
        } else {
            format!("{target}-{variant}")
        };
        if expected {
            with_plugin.push(label);
        } else {
            without_plugin.push(label);
        }
    }
    with_plugin.sort();
    without_plugin.sort();
    assert_eq!(
        with_plugin,
        [
            "aarch64-apple-darwin",
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
        ],
        "the builds that ship the audio plugin"
    );
    assert_eq!(
        without_plugin,
        [
            "aarch64-unknown-linux-gnu-noaudio",
            "aarch64-unknown-linux-musl",
            "x86_64-unknown-linux-gnu-noaudio",
            "x86_64-unknown-linux-musl",
        ],
        "the builds that ship no audio plugin"
    );
    Ok(())
}
