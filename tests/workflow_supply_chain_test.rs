// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! CI must not install a binary it has not checked the bytes of.
//!
//! Every `uses:` in this repo is pinned to a commit SHA rather than a tag,
//! because a tag is a movable label and a supply-chain review that stops at the
//! version number stops one step short. Two tools -- Zola and Vale -- arrive by
//! `curl` instead, and for a while they were pinned only by version: the URL
//! named `v0.19.2`, and whatever bytes GitHub served for that name got installed
//! into `/usr/local/bin` and run. A release asset can be replaced after
//! publication, so that is the same movable-label problem wearing a different
//! hat.
//!
//! The consequence is not theoretical for Zola specifically. It builds the site
//! that `pages.yml` publishes, in a job holding `pages: write` -- including the
//! download page telling users which sipnab binary to fetch. A swapped Zola is
//! therefore a path to rewriting sipnab's own install instructions.
//!
//! These tests exist because the fix is one line that a future edit can drop
//! without anything noticing. A new tool added the obvious way -- copy the
//! nearest install step, change the URL -- inherits a checksum line only if
//! something insists.
//!
//! Scope: this proves the *shape* holds, not that any hash is the right one. No
//! test can establish that from inside the repo; a hash is only ever as good as
//! the fetch that recorded it. What it does guarantee is that the bytes reaching
//! `install` are the bytes someone committed to, and that a silent substitution
//! fails the job instead of running.

use std::collections::BTreeMap;
use std::path::PathBuf;

type TestError = Box<dyn std::error::Error>;

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

fn workflows() -> Result<Vec<(String, String)>, TestError> {
    let dir = repo().join(".github/workflows");
    let mut out: Vec<(String, String)> = Vec::new();
    for e in std::fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let p: PathBuf = e.map_err(|e| format!("dir entry: {e}"))?.path();
        if !p.extension().is_some_and(|x| x == "yml" || x == "yaml") {
            continue;
        }
        let name = p
            .file_name()
            .ok_or("file name")?
            .to_string_lossy()
            .into_owned();
        let body = std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        out.push((name, body));
    }
    out.sort();
    assert!(
        !out.is_empty(),
        "no workflow files found -- this suite would pass vacuously"
    );
    Ok(out)
}

/// Split a workflow into YAML list items. A step's `env:` block and its `run:`
/// block live in the same item, which is the granularity the checks need: a
/// checksum is only meaningful if it guards the download sitting beside it.
fn steps(body: &str) -> Vec<String> {
    let mut chunks: Vec<String> = Vec::new();
    let mut cur = String::new();
    for line in body.lines() {
        if line.trim_start().starts_with("- ") && !cur.is_empty() {
            chunks.push(std::mem::take(&mut cur));
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

/// Every composite action under `.github/actions/`, as (path, text).
fn composite_actions() -> Result<Vec<(String, String)>, TestError> {
    let dir = repo().join(".github/actions");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let p = e
            .map_err(|e| format!("dir entry: {e}"))?
            .path()
            .join("action.yml");
        if !p.is_file() {
            continue;
        }
        let rel = p.strip_prefix(repo()).unwrap_or(&p).display().to_string();
        let body = std::fs::read_to_string(&p).map_err(|e| format!("read {rel}: {e}"))?;
        out.push((rel, body));
    }
    out.sort();
    Ok(out)
}

/// The composite action every pinned release download goes through.
const PINNED_DOWNLOAD: &str = "uses: ./.github/actions/pinned-download";

/// The script that composite action runs, and release.yml runs directly.
const FETCH_PINNED: &str = "scripts/fetch-pinned.sh";

/// Why one step's release download breaks the one rule, or `None` when the
/// step does not download a release asset or does it through the rule.
///
/// The rule (CI-TOOL-DOWNLOAD-RESILIENCE): a step that names a
/// `releases/download/` URL either is a `pinned-download` step passing a
/// `sha256:` input, or runs `scripts/fetch-pinned.sh` with `--sha256`. It
/// never fetches with `curl` or `wget` itself: those were one live download
/// with about 25 s of retries, and github.com answered 504 for most of an
/// hour on 2026-11-08.
fn release_download_violation(step: &str) -> Option<&'static str> {
    if !step.contains("releases/download/") {
        return None;
    }
    let code: String = step
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    let fetches_itself = code
        .split(|c: char| c.is_whitespace() || c == '(' || c == ';' || c == '|' || c == '&')
        .any(|w| w == "curl" || w == "wget" || w.ends_with("/curl") || w.ends_with("/wget"));
    if fetches_itself {
        return Some("fetches the release asset with curl or wget itself");
    }
    let through_action = code.contains(PINNED_DOWNLOAD)
        && code.lines().any(|l| l.trim_start().starts_with("sha256:"));
    let through_script = code.contains(FETCH_PINNED) && code.contains("--sha256");
    if through_action || through_script {
        None
    } else {
        Some("names a release asset without going through pinned-download or fetch-pinned.sh")
    }
}

/// The classifier accepts the two forms of the rule and rejects the rest.
#[test]
fn the_release_download_classifier_accepts_only_the_one_rule() {
    let url = "https://github.com/o/r/releases/download/v1/t.tgz";
    let action =
        format!("- name: Fetch\n  {PINNED_DOWNLOAD}\n  with:\n    sha256: abc\n    url: {url}\n");
    let script = format!(
        "- name: Fetch\n  run: |\n    bash {FETCH_PINNED} --url \"{url}\" --sha256 \"$S\" --dest t.tgz\n"
    );
    let bare_curl = format!("- name: Fetch\n  run: |\n    curl -fsSL -o t.tgz \"{url}\"\n");
    let checked_curl = format!(
        "- name: Fetch\n  run: |\n    curl --retry 5 -o t.tgz \"{url}\"\n    echo \"$S  t.tgz\" | sha256sum -c -\n"
    );
    let wget = format!("- name: Fetch\n  run: wget -q \"{url}\"\n");
    let unchecked_action = format!("- name: Fetch\n  {PINNED_DOWNLOAD}\n  with:\n    url: {url}\n");
    let script_and_curl = format!(
        "- name: Fetch\n  run: |\n    bash {FETCH_PINNED} --url u --sha256 s --dest d\n    (curl -o x \"{url}\")\n"
    );
    let commented = format!(
        "- name: Fetch\n  # once was: curl -o t.tgz {url}\n  {PINNED_DOWNLOAD}\n  with:\n    sha256: abc\n"
    );
    assert_eq!(release_download_violation(&action), None, "{action}");
    assert_eq!(release_download_violation(&script), None, "{script}");
    assert_eq!(
        release_download_violation(&commented),
        None,
        "a comment naming curl is not a fetch: {commented}"
    );
    assert_eq!(
        release_download_violation("- name: Build\n  run: cargo build\n"),
        None,
        "a step with no release URL is out of scope"
    );
    for bad in [
        &bare_curl,
        &checked_curl,
        &wget,
        &unchecked_action,
        &script_and_curl,
    ] {
        assert!(
            release_download_violation(bad).is_some(),
            "a download outside the one rule was accepted:\n{bad}"
        );
    }
}

/// Every step that downloads a release artifact goes through the one rule:
/// `.github/actions/pinned-download` (cache, then `scripts/fetch-pinned.sh`)
/// or, where no cache can help, `scripts/fetch-pinned.sh` itself. Both verify
/// the sha256 on every run, so this also proves no release asset is
/// installed unchecked.
#[test]
fn no_workflow_installs_a_release_artifact_without_checking_its_bytes() -> Result<(), TestError> {
    let mut checked = 0usize;
    let mut bad: Vec<String> = Vec::new();

    let mut files = workflows()?;
    files.extend(composite_actions()?);
    for (name, body) in files {
        for step in steps(&body) {
            if !step.contains("releases/download/") {
                continue;
            }
            checked += 1;
            if let Some(why) = release_download_violation(&step) {
                let label = step
                    .lines()
                    .find(|l| l.contains("name:"))
                    .map_or("<unnamed step>", str::trim)
                    .to_string();
                bad.push(format!("{name}: {label}: {why}"));
            }
        }
    }

    assert!(
        bad.is_empty(),
        "these steps download a release artifact outside the one rule. Use \
         {PINNED_DOWNLOAD} (or {FETCH_PINNED} where no cache can help), which \
         verifies the pinned sha256 on every run and retries an outage for up \
         to five minutes:\n  {}",
        bad.join("\n  ")
    );

    // Without this the suite would pass by finding nothing to check -- exactly
    // what would happen if the URL shape changed or the splitter stopped working.
    // The nine: Zola in pages.yml and three quality.yml jobs, Vale and its
    // Google style, bpf-linker in release.yml, and the pagefind and nextest
    // actions.
    assert!(
        checked >= 9,
        "expected at least the 9 known release downloads, found {checked}. Fewer \
         means the scan stopped seeing them, not that the risk went away"
    );
    Ok(())
}

/// A third-party action that downloads its own tool from a GitHub release,
/// with no checksum and one live attempt, is the same fragility the one rule
/// removes, one layer down where a `releases/download/` scan cannot see it.
///
/// lycheeverse/lychee-action v2.9.0 runs `curl -sfLO` of
/// `lychee/releases/download/lychee-v0.24.2/...` with no retry. On
/// 2026-11-08, after this pull request's own fetches recovered from 504s and a
/// timeout, that download failed the Docs job's "Dead links" step with
/// exit 22. lychee is now fetched through `pinned-download` and run directly.
///
/// taiki-e/install-action (cargo-audit, cargo-deny, cargo-llvm-cov,
/// clippy-sarif, sarif-fmt, cargo-cyclonedx) and sigstore/cosign-installer
/// (cosign) fetched their tools from GitHub releases the same way: one live
/// download inside the action, outside fetch-pinned.sh's retry budget, so a
/// 504 failed the job. RELEASE-FAST D moved each tool to a pinned, cached,
/// sha256-checked download; `every_pinned_tool_is_fetched_by_the_one_rule`
/// holds each one there.
///
/// aquasecurity/setup-trivy (called by trivy-action unless
/// `skip-setup-trivy: true`), actions/setup-go and actions/setup-node
/// (CI-TRIVY-BINARY-LOOKUP-NETWORK) each look up the release at job time
/// whenever their cache misses, then install bytes no pin in this repository
/// names. On main 6f717a557 (2026-11-27) setup-trivy's lookup answered 504 and
/// the Docker scan failed twice; the same CI run's setup-go and setup-node
/// missed the runner's tool cache, looked up a manifest and downloaded Go and
/// Node.js from the actions/go-versions and actions/node-versions releases.
/// `no_job_installs_trivy_through_a_release_lookup` in
/// tests/ci_local_fetch_gate_test.rs holds trivy-action's half.
const ACTIONS_THAT_FETCH_THEIR_OWN_TOOL: &[&str] = &[
    "lycheeverse/lychee-action",
    "taiki-e/install-action",
    "sigstore/cosign-installer",
    "aquasecurity/setup-trivy",
    "actions/setup-go",
    "actions/setup-node",
];

/// No workflow uses an action listed in `ACTIONS_THAT_FETCH_THEIR_OWN_TOOL`.
#[test]
fn no_workflow_uses_an_action_that_fetches_its_tool_unchecked() -> Result<(), TestError> {
    let mut found = Vec::new();
    for (name, body) in workflows()? {
        for (i, line) in body.lines().enumerate() {
            let t = line.trim_start().trim_start_matches("- ");
            let Some(used) = t.strip_prefix("uses: ") else {
                continue;
            };
            let action = used.split('@').next().unwrap_or(used);
            if ACTIONS_THAT_FETCH_THEIR_OWN_TOOL.contains(&action) {
                found.push(format!("{name}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(
        found.is_empty(),
        "these steps use an action that downloads its own tool from a GitHub \
         release with no checksum and no retry. Fetch the tool through \
         {PINNED_DOWNLOAD} and run it directly:\n  {}",
        found.join("\n  ")
    );
    Ok(())
}

/// `.github/actions/pinned-download` is one cached, verified rule.
///
/// It restores the archive from the actions cache under a key made of the
/// tool's name, version and sha256, runs `scripts/fetch-pinned.sh` on every
/// run (so a restored file is hashed before it is used, and fetched on a
/// miss), and saves only after a miss and only from `main`, as
/// tests/ci_cache_policy_test.rs requires of the cargo caches. The directory
/// is the job's own `runner.temp`: the self-hosted runners share one home
/// directory, and on run 42267347105 two jobs writing one file under it
/// corrupted each other's check.
#[test]
fn pinned_download_is_one_cached_and_verified_rule() -> Result<(), TestError> {
    const ACTION: &str = ".github/actions/pinned-download/action.yml";
    const KEY: &str = "key: pinned-${{ inputs.name }}-${{ inputs.version }}-${{ inputs.sha256 }}";
    const PATH: &str = "path: ${{ runner.temp }}/sipnab-pinned/${{ inputs.name }}";
    let action =
        std::fs::read_to_string(repo().join(ACTION)).map_err(|e| format!("read {ACTION}: {e}"))?;
    let parts: Vec<&str> = action.split("\n    - name: ").skip(1).collect();
    let find = |name: &str| -> Result<(usize, &str), TestError> {
        Ok(parts
            .iter()
            .enumerate()
            .find(|(_, s)| s.starts_with(name))
            .map(|(i, s)| (i, *s))
            .ok_or_else(|| format!("{ACTION} has no step named {name:?}"))?)
    };
    let (restore_at, restore) = find("Restore the pinned archive")?;
    let (fetch_at, fetch) = find("Verify the restored archive, or fetch it")?;
    let (save_at, save) = find("Save the pinned archive")?;
    assert!(
        restore.contains("uses: actions/cache/restore@")
            && restore.contains(KEY)
            && restore.contains(PATH),
        "the restore does not read the job's own directory under the pin key:\n{restore}"
    );
    assert!(
        save.contains("uses: actions/cache/save@") && save.contains(KEY) && save.contains(PATH),
        "the save does not write the key and directory the restore reads:\n{save}"
    );
    assert_eq!(
        action.matches("key: ").count(),
        2,
        "{ACTION} names a cache key other than the restore's and the save's"
    );
    assert!(
        !action.contains("~/.cache") && !action.contains("$HOME/.cache"),
        "{ACTION} keeps the archive under the shared home directory"
    );
    assert!(
        fetch.contains(FETCH_PINNED)
            && fetch.contains("--sha256 \"$SHA256\"")
            && fetch.contains("SHA256: ${{ inputs.sha256 }}"),
        "the fetch step does not run {FETCH_PINNED} against the pinned sha256:\n{fetch}"
    );
    assert!(
        !fetch.lines().any(|l| l.trim_start().starts_with("if:")),
        "the verify-or-fetch step is conditional, so a restored archive could \
         be used without its sha256 being checked:\n{fetch}"
    );
    assert!(
        save.contains(
            "if: steps.cache.outputs.cache-hit != 'true' && github.ref == 'refs/heads/main'"
        ),
        "the save runs on a hit or off main:\n{save}"
    );
    assert!(
        restore_at < fetch_at && fetch_at < save_at,
        "{ACTION} runs restore, verify-or-fetch and save out of order; a save \
         before the check stores bytes nobody checked"
    );
    Ok(())
}

/// The Google style package is named in two places: `Packages =` in `.vale.ini`,
/// which is what a local `vale sync` follows, and the URL quality.yml's fetch
/// step builds from `VALE_GOOGLE_VERSION`, which is the copy that gets
/// checksummed. If those drift, CI lints against a different rule set than a
/// contributor's machine does, and the checksum guards a package nobody else
/// is using.
#[test]
fn the_vale_package_url_is_the_same_in_the_config_and_the_workflow() -> Result<(), TestError> {
    let ini = std::fs::read_to_string(repo().join(".vale.ini"))
        .map_err(|e| format!("read .vale.ini: {e}"))?;
    let from_ini = ini
        .lines()
        .find_map(|l| l.strip_prefix("Packages ="))
        .map(str::trim)
        .ok_or("`Packages =` not found in .vale.ini")?;

    let quality = std::fs::read_to_string(repo().join(".github/workflows/quality.yml"))
        .map_err(|e| format!("read quality.yml: {e}"))?;
    let version = quality
        .lines()
        .find_map(|l| l.trim().strip_prefix("VALE_GOOGLE_VERSION:"))
        .map(|v| v.trim().trim_matches(['\'', '"']).to_string())
        .ok_or("VALE_GOOGLE_VERSION not found in quality.yml")?;
    let step = steps(&quality)
        .into_iter()
        .find(|s| s.contains("- name: Fetch the Vale Google style (pinned, cached)"))
        .ok_or("quality.yml has no step `Fetch the Vale Google style (pinned, cached)`")?;
    let url = step
        .lines()
        .find_map(|l| l.trim().strip_prefix("url:"))
        .map(str::trim)
        .ok_or("the Vale Google style fetch passes no url")?;
    let from_workflow = url.replace("${{ env.VALE_GOOGLE_VERSION }}", &version);

    assert_eq!(
        from_ini, from_workflow,
        "the Vale package URL in .vale.ini and quality.yml disagree; the checksummed \
         download and the one `vale sync` performs are not the same package"
    );
    Ok(())
}

/// A pinned hash has to be a whole SHA-256, not a prefix or a placeholder.
#[test]
fn every_pinned_checksum_is_a_full_sha256() -> Result<(), TestError> {
    for (name, body) in workflows()? {
        for line in body.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if !key.trim().ends_with("_SHA256") {
                continue;
            }
            let hash = value.trim().trim_matches(['\'', '"']);
            assert_eq!(
                hash.len(),
                64,
                "{name}: {} is {} chars; a SHA-256 is 64",
                key.trim(),
                hash.len()
            );
            assert!(
                hash.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "{name}: {} is not lowercase hex -- `sha256sum -c` compares textually",
                key.trim()
            );
        }
    }
    Ok(())
}

/// `pip install pytest==8.4.2` is the movable-label problem again: PyPI serves
/// whatever file sits under that version, and pip resolves the dependencies
/// unpinned. OpenSSF Scorecard's Pinned-Dependencies check reports it, and
/// ci.yml's `code-scanning-clean` job turns that open alert into a red main,
/// which is how 3ada003c found out. `--require-hashes` makes pip refuse any
/// file, dependency included, whose SHA-256 the requirements file does not
/// list. Scorecard runs only in CI; this is the local copy of its rule.
#[test]
fn every_pip_install_requires_hashes() -> Result<(), TestError> {
    let mut installs = 0;
    for (name, body) in workflows()? {
        for (i, line) in body.lines().enumerate() {
            let cmd = line.trim();
            if cmd.starts_with('#') || !cmd.contains("pip install") && !cmd.contains("pip3 install")
            {
                continue;
            }
            installs += 1;
            let at = format!("{name}:{}", i + 1);
            assert!(
                cmd.contains("--require-hashes"),
                "{at}: `{cmd}` installs without --require-hashes"
            );
            let words: Vec<&str> = cmd.split_whitespace().collect();
            let req = words
                .iter()
                .position(|w| *w == "-r")
                .and_then(|p| words.get(p + 1))
                .ok_or_else(|| format!("{at}: `{cmd}` names no -r requirements file"))?;
            let text = std::fs::read_to_string(repo().join(req))
                .map_err(|e| format!("{at}: read {req}: {e}"))?;
            // pip's own format: `name==version \` then `--hash=sha256:...` lines.
            let mut packages = 0;
            for entry in text.split('\n').filter(|l| {
                let l = l.trim_start();
                !l.is_empty() && !l.starts_with('#') && !l.starts_with("--hash")
            }) {
                packages += 1;
                assert!(
                    entry.contains("=="),
                    "{req}: `{entry}` is not pinned to a version"
                );
            }
            let hashes: Vec<&str> = text
                .split_whitespace()
                .filter_map(|w| w.strip_prefix("--hash=sha256:"))
                .collect();
            assert!(packages > 0, "{req}: lists no packages");
            assert!(
                hashes.len() >= packages,
                "{req}: fewer hashes than packages"
            );
            for h in hashes {
                assert!(
                    h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()),
                    "{req}: `{h}` is not a full SHA-256"
                );
            }
        }
    }
    assert!(
        installs > 0,
        "no pip install found in any workflow: either the matcher broke, or the \
         last one was removed and this test should go with it"
    );
    Ok(())
}

/// Zola is installed by two different workflows. Both must agree on version and
/// hash, or one of them is quietly building the site with a different binary.
#[test]
fn a_tool_installed_by_more_than_one_workflow_is_pinned_identically() -> Result<(), TestError> {
    let mut seen: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();

    for (name, body) in workflows()? {
        for line in body.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim();
            if !(key.ends_with("_SHA256") || key.ends_with("_VERSION") || key.ends_with("_URL")) {
                continue;
            }
            let value = value.trim().trim_matches(['\'', '"']).to_string();
            if value.is_empty() || value.contains("${{") {
                continue;
            }
            seen.entry(key.to_string())
                .or_default()
                .entry(value)
                .or_default()
                .push(name.clone());
        }
    }

    for (key, values) in &seen {
        assert!(
            values.len() <= 1,
            "{key} is pinned to {} different values across workflows: {:?}. \
             One workflow is installing a different build than the other",
            values.len(),
            values
        );
    }

    // A bare hash is unmaintainable: the next person cannot tell what it is
    // supposed to be the hash OF, so they cannot re-derive it to check an
    // upgrade. Something adjacent has to identify the artifact -- either the
    // version that composes the URL, or the URL itself.
    for key in seen.keys().filter(|k| k.ends_with("_SHA256")) {
        let stem = key.trim_end_matches("_SHA256");
        let version = format!("{stem}_VERSION");
        let url = format!("{stem}_URL");
        assert!(
            seen.contains_key(&version) || seen.contains_key(&url),
            "{key} has neither {version} nor {url} beside it -- a hash that names no \
             artifact cannot be re-derived when the pin needs bumping"
        );
    }
    assert!(
        seen.keys().any(|k| k.ends_with("_SHA256")),
        "no *_SHA256 pins found at all -- the checks above would hold vacuously"
    );
    Ok(())
}

/// Every job in every workflow bounds how long it may run.
///
/// # Why this is a supply-chain concern and not housekeeping
///
/// `ci.yml` deliberately does NOT supersede on `main`:
///
/// ```yaml
/// concurrency:
///   group: ci-${{ github.workflow }}-${{ github.ref }}
///   cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
/// ```
///
/// That is correct — every commit on main deserves a real verdict rather than
/// being canceled by the next push, and it should stay. But it means a run
/// holds its concurrency group until it ENDS, and with no `timeout-minutes`
/// nothing bounds that.
///
/// On 2026-08-05 the two combined: run 31024491079 reached 20 completed jobs and
/// then its `CI success` aggregation job — the only check branch protection
/// requires — sat in `queued` with its dependencies already canceled. It could
/// never finish. It held `ci-CI-refs/heads/main`, and the 0.5.83 release commit's
/// CI stayed `pending` with ZERO jobs created for 80 minutes. `gh run cancel`
/// stalled; only the force-cancel API cleared it.
///
/// The reason it went unnoticed that long is the reason it needs a gate rather
/// than a habit: a `pending` run with no jobs is indistinguishable from ordinary
/// runner contention. Blocked-forever and busy-be-patient render identically.
///
/// `pages.yml` shares the shape with `group: pages, cancel-in-progress: false`,
/// so it is covered here too rather than only `ci.yml`.
///
/// The values are not policed — only their presence. Sizing is a judgement call
/// against observed durations; having no bound at all is not.
#[test]
fn every_workflow_job_bounds_its_runtime() -> Result<(), TestError> {
    let mut missing: Vec<String> = Vec::new();
    let mut checked = 0usize;

    for (name, body) in workflows()? {
        // Only the `jobs:` mapping. `on:`, `env:`, `permissions:` and
        // `concurrency:` also carry two-space keys, and none of them is a job.
        let mut in_jobs = false;
        let mut current: Option<String> = None;
        let mut has_timeout = false;

        let close = |job: &Option<String>, found: bool, out: &mut Vec<String>| {
            if let Some(j) = job
                && !found
            {
                out.push(format!("{name}: job `{j}`"));
            }
        };

        for line in body.lines() {
            let trimmed = line.trim_start();
            let indent = line.len() - trimmed.len();

            if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
                close(&current, has_timeout, &mut missing);
                current = None;
                in_jobs = trimmed.starts_with("jobs:");
                continue;
            }
            if !in_jobs {
                continue;
            }
            if indent == 2 && trimmed.ends_with(':') && !trimmed.starts_with('#') {
                close(&current, has_timeout, &mut missing);
                current = Some(trimmed.trim_end_matches(':').to_string());
                has_timeout = false;
                checked += 1;
            } else if current.is_some()
                && indent == 4
                // A job that calls a workflow of this repository takes no
                // timeout; the jobs of that workflow are read here too.
                && (trimmed.starts_with("timeout-minutes:")
                    || trimmed.starts_with("uses: ./.github/workflows/"))
            {
                has_timeout = true;
            }
        }
        close(&current, has_timeout, &mut missing);
    }

    // A parser that finds nothing reports a clean bill of health, which is
    // indistinguishable from a safe one.
    assert!(
        checked >= 20,
        "only {checked} workflow jobs parsed -- the scan is broken and a pass \
         here means nothing"
    );

    assert!(
        missing.is_empty(),
        "these workflow jobs set no `timeout-minutes`, so nothing bounds how \
         long they may hold their concurrency group:\n  {}\n\n\
         On main, ci.yml and pages.yml never supersede, so one job that wedges \
         blocks every later commit indefinitely -- and a `pending` run with no \
         jobs looks exactly like ordinary queueing. Size the value against the \
         job's observed duration with headroom; the number is a judgement call, \
         having one is not.",
        missing.join("\n  ")
    );
    Ok(())
}

/// A job that declares its own `permissions:` must grant everything its steps
/// need, because a job-level block REPLACES the workflow-level one rather than
/// extending it.
///
/// This is the failure mode that gate exists for. `docker.yml` declared
/// `security-events: write` at workflow level for Trivy, then the publishing job
/// restated `contents/packages/id-token/attestations` and omitted it. The
/// workflow read as if the grant were present -- it was there, eight lines up --
/// and the job that needed it silently had none.
///
/// What made it expensive is where it surfaced. The image built, Trivy ran, the
/// scan found nothing, and only the final `upload-sarif` step failed, with
/// `Resource not accessible by integration`. That message names neither the
/// missing permission nor the override that dropped it, and it is the same
/// message a fork PR produces for entirely legitimate reasons -- so the obvious
/// reading is "expected on forks", which is exactly wrong on a push to main.
///
/// The file already carried a comment explaining that a job block replaces the
/// workflow block, written when `contents: read` had to be restated for the same
/// reason. The comment did not prevent the next omission. A comment states the
/// rule once, where a reader has to remember to apply it; this applies it.
///
/// Only permissions inferable from a step are checked, and the level is part of
/// the inference: `write` satisfies a `read` requirement and `read` does not
/// satisfy `write`. Ignoring the level would make two of these checks vacuous,
/// because every job in this repository grants `contents: read` -- so a check
/// that asked only "is `contents` present?" would clear the release job whether
/// or not it could actually create a release.
///
/// `packages: write` is inferred only for the `build-push-action` invocation
/// that sets `push: true`. The same job also builds a local image for Trivy to
/// scan, and requiring push rights for a build that never pushes would fail a
/// job that is correct as written.
///
/// Two things stay out of the table deliberately. `codecov-action` needs
/// `id-token: write` only under `use_oidc`, which is not how it is called here.
/// A `permissions:` block written as `write-all` has no child keys and so reads
/// here as granting nothing, failing loudly; that is the wanted outcome, since
/// the blanket form is what Scorecard marks down.
#[test]
fn a_job_permissions_block_grants_what_its_steps_need() -> Result<(), TestError> {
    // (marker in a `uses:` line, permission that marker requires, level)
    const NEEDS: &[(&str, &str, &str)] = &[
        ("upload-sarif", "security-events", "write"),
        ("codeql-action/analyze", "security-events", "write"),
        ("attest-build-provenance", "attestations", "write"),
        ("attest-build-provenance", "id-token", "write"),
        ("deploy-pages", "pages", "write"),
        ("deploy-pages", "id-token", "write"),
        ("action-gh-release", "contents", "write"),
        // Exchanges the job's OIDC token for a crates.io one.
        ("crates-io-auth-action", "id-token", "write"),
    ];
    // Conditional on `push: true`, so it is resolved per job rather than here.
    const PUSH_MARKER: &str = "build-push-action";

    fn grants(perms: &[(String, String)], need: &str, level: &str) -> bool {
        perms
            .iter()
            .any(|(k, v)| k == need && (v == "write" || v == level))
    }

    /// What the scan has found across every workflow.
    #[derive(Default)]
    struct Tally {
        /// Jobs seen to need an inferable permission.
        jobs_needing: usize,
        /// Jobs whose permissions block omits one they need.
        gaps: Vec<String>,
    }

    /// The job the scan is inside, and what it has seen of it.
    #[derive(Default)]
    struct JobScan {
        /// The job's name, once its header is read.
        name: Option<String>,
        /// Its own `permissions:` block, when it has one.
        perms: Option<Vec<(String, String)>>,
        /// Whether the scan is inside that block.
        in_perms: bool,
        /// Markers of steps that need a permission.
        markers: Vec<&'static str>,
        /// Whether a step sets `push: true`.
        pushes: bool,
    }

    let mut tally = Tally::default();

    for (name, body) in workflows()? {
        let mut wf_perms: Vec<(String, String)> = Vec::new();
        let mut in_wf_perms = false;
        let mut in_jobs = false;

        let mut scan = JobScan::default();

        // Borrowed by the loop and again after it, so it takes its state as
        // arguments rather than capturing.
        fn close(file: &str, wf: &[(String, String)], scan: &JobScan, tally: &mut Tally) {
            let Some(j) = &scan.name else { return };
            let (perms, markers, pushes) = (&scan.perms, &scan.markers, scan.pushes);

            let mut needs: Vec<(&str, &str)> = Vec::new();
            for m in markers {
                for (marker, perm, level) in NEEDS {
                    if m == marker && !needs.iter().any(|(p, _)| p == perm) {
                        needs.push((perm, level));
                    }
                }
            }
            // `push: true` is an input written below the `uses:` line, so this
            // cannot be decided where the marker is seen.
            if pushes
                && markers.contains(&PUSH_MARKER)
                && !needs.iter().any(|(p, _)| *p == "packages")
            {
                needs.push(("packages", "write"));
            }
            if needs.is_empty() {
                return;
            }
            tally.jobs_needing += 1;

            // No job block means the workflow block applies unmodified.
            let effective = perms.as_deref().unwrap_or(wf);
            for (need, level) in needs {
                if !grants(effective, need, level) {
                    let via = if perms.is_some() {
                        "its own permissions block"
                    } else {
                        "the workflow-level block"
                    };
                    tally.gaps.push(format!(
                        "{file}: job `{j}` needs `{need}: {level}` -- {via} omits it"
                    ));
                }
            }
        }

        for line in body.lines() {
            let trimmed = line.trim_start();
            let indent = line.len() - trimmed.len();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if indent == 0 {
                close(&name, &wf_perms, &scan, &mut tally);
                scan = JobScan::default();
                in_wf_perms = trimmed.starts_with("permissions:");
                in_jobs = trimmed.starts_with("jobs:");
                continue;
            }

            // Workflow-level `permissions:` keys sit at indent 2, before `jobs:`.
            if in_wf_perms && !in_jobs && indent == 2 {
                if let Some((k, v)) = trimmed.split_once(':') {
                    wf_perms.push((k.to_string(), v.trim().to_string()));
                }
                continue;
            }
            if !in_jobs {
                continue;
            }

            if indent == 2 && trimmed.ends_with(':') {
                close(&name, &wf_perms, &scan, &mut tally);
                scan = JobScan {
                    name: Some(trimmed.trim_end_matches(':').to_string()),
                    ..JobScan::default()
                };
                continue;
            }
            if scan.name.is_none() {
                continue;
            }

            if indent == 4 {
                scan.in_perms = trimmed.starts_with("permissions:");
                if scan.in_perms {
                    scan.perms = Some(Vec::new());
                }
            } else if scan.in_perms
                && indent == 6
                && let Some((k, v)) = trimmed.split_once(':')
                && let Some(p) = scan.perms.as_mut()
            {
                p.push((k.to_string(), v.trim().to_string()));
            }

            // Steps live deeper than the job's own keys; a `uses:` anywhere
            // inside the job is this job's step.
            if trimmed.contains("uses:") {
                for (marker, _, _) in NEEDS {
                    if trimmed.contains(marker) && !scan.markers.contains(marker) {
                        scan.markers.push(marker);
                    }
                }
                if trimmed.contains(PUSH_MARKER) && !scan.markers.contains(&PUSH_MARKER) {
                    scan.markers.push(PUSH_MARKER);
                }
            }
            // `push: true`, or an `outputs:` that pushes (a push by digest).
            if trimmed == "push: true"
                || (trimmed.starts_with("outputs:") && trimmed.contains("push=true"))
            {
                scan.pushes = true;
            }
        }
        close(&name, &wf_perms, &scan, &mut tally);
    }

    // A detector that recognizes nothing reports every workflow as correct.
    assert!(
        tally.jobs_needing >= 6,
        "only {} jobs were seen to need an inferable permission -- \
         SARIF upload, CodeQL analysis, attestation, Pages deployment, release \
         creation and the GHCR push are spread across more jobs than that, so \
         the parser is broken and a pass here means nothing",
        tally.jobs_needing
    );

    assert!(
        tally.gaps.is_empty(),
        "these jobs run a step whose permission their own block does not \
         grant:\n  {}\n\n\
         A job-level `permissions:` block REPLACES the workflow-level one, so a \
         grant declared at the top of the file does not reach a job that \
         restates permissions. The step fails with `Resource not accessible by \
         integration`, which names neither the permission nor the override, and \
         which fork PRs produce for unrelated reasons.",
        tally.gaps.join("\n  ")
    );
    Ok(())
}

/// The `path:` entries of one `actions/upload-artifact` step: the inline value,
/// or every line of a `path: |` block.
fn upload_paths(step: &str) -> Vec<String> {
    let lines: Vec<&str> = step.lines().collect();
    let Some(at) = lines
        .iter()
        .position(|l| l.trim_start().starts_with("path:"))
    else {
        return Vec::new();
    };
    let head = lines[at].trim_start().trim_start_matches("path:").trim();
    if head != "|" && head != ">" {
        return vec![head.to_string()];
    }
    let indent = lines[at].len() - lines[at].trim_start().len();
    lines[at + 1..]
        .iter()
        .take_while(|l| l.trim().is_empty() || l.len() - l.trim_start().len() > indent)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// An artifact upload of a hidden path must say `include-hidden-files: true`.
///
/// `actions/upload-artifact` v4.4 and later skip every file under a
/// dot-prefixed path component unless that input is set, and a skipped file is
/// not an error: with `if-no-files-found: ignore` or `warn` the step is green.
/// The Lighthouse job uploaded `e2e/.lighthouseci` that way from the day it was
/// added. Its log said "No files were found with the provided path", and the
/// reports were never kept -- so when `/download/` finally went over its layout
/// shift budget on 2026-09-17, the per-run evidence that would have named the
/// shifting element did not exist, and the defect had to be re-measured from
/// scratch.
#[test]
fn an_artifact_upload_of_a_hidden_path_opts_into_hidden_files() -> Result<(), TestError> {
    let mut uploads = 0usize;
    let mut offenders: Vec<String> = Vec::new();
    for (name, body) in workflows()? {
        for step in steps(&body) {
            if !step.contains("uses: actions/upload-artifact@") {
                continue;
            }
            uploads += 1;
            let paths = upload_paths(&step);
            assert!(
                !paths.is_empty(),
                "{name}: an upload-artifact step has no `path:` this test can \
                 read, so the rule below cannot be checked for it:\n{step}"
            );
            let hidden: Vec<&String> = paths
                .iter()
                .filter(|p| {
                    p.split('/')
                        .any(|c| c.starts_with('.') && c != "." && c != "..")
                })
                .collect();
            let opted_in = step
                .lines()
                .any(|l| l.trim() == "include-hidden-files: true");
            if !hidden.is_empty() && !opted_in {
                offenders.push(format!("{name}: {hidden:?}"));
            }
        }
    }
    assert!(
        uploads >= 5,
        "only {uploads} upload-artifact steps were found across the workflows; \
         coverage, fuzz, scorecard, sanitizer, release and Lighthouse uploads \
         exist, so the step parser is broken and a pass here means nothing"
    );
    assert!(
        offenders.is_empty(),
        "these artifact uploads name a hidden path without \
         `include-hidden-files: true`, so upload-artifact silently skips \
         everything under it:\n  {}",
        offenders.join("\n  ")
    );
    Ok(())
}

/// CodeQL's analyze step uploads the database it built by default, and to
/// upload it first zips it with `codeql database bundle`. Nothing here reads
/// that upload: the findings travel as SARIF, which the step sends either way.
/// The zip took 25-35 s on five runs, then 18+ minutes (killed by the job's
/// 30-minute bound) and 11m45s on 2026-09-17, so it is the one step that can
/// fail a clean analysis on time alone. Raising the bound would hide the growth;
/// turning the upload off removes the step. In the pinned action, the
/// `upload-database` check returns before either `bundleDb` call in
/// `src/database-upload.ts`.
#[test]
fn codeql_analyze_does_not_bundle_a_database_nobody_reads() -> Result<(), TestError> {
    let mut checked = 0usize;
    let mut uploading: Vec<String> = Vec::new();
    for (name, body) in workflows()? {
        for step in steps(&body) {
            if !step.contains("github/codeql-action/analyze@") {
                continue;
            }
            checked += 1;
            let off = step.lines().any(|l| l.trim() == "upload-database: false");
            if !off {
                uploading.push(format!("{name}:\n{step}"));
            }
        }
    }
    assert!(
        checked > 0,
        "no codeql-action/analyze step found -- this test would pass vacuously"
    );
    assert!(
        uploading.is_empty(),
        "these CodeQL analyze steps still upload (and so bundle) the database; \
         set `upload-database: false`:\n{}",
        uploading.join("\n")
    );
    Ok(())
}

/// OpenSSF Baseline AC-04.02: a job gets only the permissions it needs.
///
/// A workflow-level `permissions:` block applies to EVERY job in the file, so
/// a write scope there reaches jobs that never use it: `pages.yml` granted
/// `pages: write` and `id-token: write` to its build and csp jobs as well as
/// to deploy, and `cert-expiry.yml` granted `issues: write` the same way.
/// Write scopes belong on the job that needs them; the workflow level may
/// only read.
#[test]
fn no_workflow_level_permissions_block_grants_a_write_scope() -> Result<(), TestError> {
    let mut offenders = Vec::new();
    for (name, body) in workflows()? {
        let mut inside = false;
        for line in body.lines() {
            if line.starts_with("permissions:") {
                inside = true;
                if line.contains("write") {
                    offenders.push(format!("{name}: {line}"));
                }
                continue;
            }
            if inside {
                if !line.starts_with(' ') && !line.trim().is_empty() {
                    inside = false;
                } else if !line.trim_start().starts_with('#') && line.contains("write") {
                    offenders.push(format!("{name}: {}", line.trim()));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "workflow-level permissions grant write to every job in the file; move \
         each write scope into the job that uses it:\n  {}",
        offenders.join("\n  ")
    );
    Ok(())
}

/// cargo-nextest, which runs the suite, is installed through one pinned rule
/// (TEST-DEADLINE-NEXTEST-SIPNAB).
///
/// `scripts/parallel-tests.py` runs the suite under the nextest version
/// `.config/nextest.toml` pins and refuses any other, so every job that runs
/// it must install that version first, and nothing else may install nextest.
/// `.github/actions/nextest` is the one install: it names the same version as
/// the config, a full SHA-256 for each runner it serves, a cache key made of
/// the version, the target and the hash, a fetch only on a miss, a check on
/// every run, and a save only from `main`.
#[test]
fn nextest_is_installed_through_one_pinned_rule() -> Result<(), TestError> {
    const ACTION: &str = ".github/actions/nextest/action.yml";
    const USES: &str = "uses: ./.github/actions/nextest";
    let read = |rel: &str| -> Result<String, TestError> {
        Ok(std::fs::read_to_string(repo().join(rel)).map_err(|e| format!("read {rel}: {e}"))?)
    };
    let pin = |text: &str, re: &str| -> Result<Vec<String>, TestError> {
        let re = regex::Regex::new(re).map_err(|e| format!("regex: {e}"))?;
        Ok(re.captures_iter(text).map(|c| c[1].to_string()).collect())
    };

    let config = read(".config/nextest.toml")?;
    let action = read(ACTION)?;
    let pinned = pin(
        &config,
        r#"(?m)^nextest-version = \{ required = "([0-9.]+)" \}$"#,
    )?;
    let installs = pin(&action, r"(?m)^\s+NEXTEST_VERSION: '([^']+)'$")?;
    assert_eq!(
        pinned.len(),
        1,
        ".config/nextest.toml pins no single nextest-version: {pinned:?}"
    );
    assert_eq!(
        installs, pinned,
        "{ACTION} installs cargo-nextest {installs:?} while .config/nextest.toml \
         pins {pinned:?}: scripts/parallel-tests.py would refuse every CI run"
    );
    let hashes = pin(&action, r"(?m)^\s+NEXTEST_SHA256_[A-Z0-9_]+: '([^']*)'$")?;
    assert!(
        hashes.len() >= 3,
        "{ACTION} pins {} tarball hash(es); the suite runs on aarch64 Linux, \
         x86_64 Linux and macOS",
        hashes.len()
    );
    for h in &hashes {
        assert!(
            h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()),
            "{ACTION}: `{h}` is not a full SHA-256"
        );
    }
    // The tarball comes through the one cached, verified rule, which
    // `pinned_download_is_one_cached_and_verified_rule` holds; this action
    // only chooses the pin for the runner and installs the result.
    assert!(
        !action.contains("actions/cache"),
        "{ACTION} uses actions/cache itself, beside {PINNED_DOWNLOAD}: a second \
         cache rule to drift from the first"
    );
    let parts: Vec<&str> = action.split("\n    - name: ").skip(1).collect();
    let find = |name: &str| -> Result<(usize, &str), TestError> {
        Ok(parts
            .iter()
            .enumerate()
            .find(|(_, s)| s.starts_with(name))
            .map(|(i, s)| (i, *s))
            .ok_or_else(|| format!("{ACTION} has no step named {name:?}"))?)
    };
    let (pick_at, _) = find("Choose the cargo-nextest tarball")?;
    let (fetch_at, fetch) = find("Fetch the cargo-nextest tarball (pinned, cached)")?;
    let (install_at, install) = find("Install cargo-nextest")?;
    for want in [
        PINNED_DOWNLOAD,
        "id: archive",
        // The target is in the name, so it is in the cache key: an aarch64
        // tarball is never restored for an x86_64 runner.
        "name: cargo-nextest-${{ steps.pick.outputs.target }}",
        "version: ${{ steps.pick.outputs.version }}",
        "sha256: ${{ steps.pick.outputs.sha256 }}",
        "url: https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${{ steps.pick.outputs.version }}/${{ steps.pick.outputs.tarball }}",
        "file: ${{ steps.pick.outputs.tarball }}",
    ] {
        assert!(
            fetch.contains(want),
            "{ACTION}'s fetch step lacks `{want}`:\n{fetch}"
        );
    }
    assert!(
        install.contains("${{ steps.archive.outputs.path }}"),
        "{ACTION} installs something other than the verified archive:\n{install}"
    );
    assert!(
        pick_at < fetch_at && fetch_at < install_at,
        "{ACTION} runs choose, fetch and install out of order"
    );

    // Every job that runs the suite installs nextest first; nothing else
    // installs it.
    let job_re =
        regex::Regex::new(r"(?m)^  [A-Za-z0-9_-]+:\s*$").map_err(|e| format!("regex: {e}"))?;
    let mut suite_jobs = 0usize;
    for (name, body) in workflows()? {
        for st in steps(&body) {
            let another = st.contains("cargo install cargo-nextest")
                || st.contains("get.nexte.st")
                || (st.contains("install-action") && st.contains("nextest"));
            assert!(
                !another,
                "{name} installs nextest another way; {ACTION} is the one install:\n{st}"
            );
        }
        let starts: Vec<usize> = job_re.find_iter(&body).map(|m| m.start()).collect();
        for (i, &start) in starts.iter().enumerate() {
            let job = &body[start..starts.get(i + 1).copied().unwrap_or(body.len())];
            let first_run = job
                .match_indices("scripts/parallel-tests.py")
                .filter(|(at, _)| !job[*at..].starts_with("scripts/parallel-tests.py merge"))
                .map(|(at, _)| at)
                .chain(
                    job.match_indices("scripts/check-feature-matrix.py --group")
                        .map(|(at, _)| at),
                )
                .filter(|&at| {
                    // A mention in a comment is not a run.
                    let line_start = job[..at].rfind('\n').map_or(0, |n| n + 1);
                    !job[line_start..at].trim_start().starts_with('#')
                })
                .min();
            let Some(run_at) = first_run else { continue };
            suite_jobs += 1;
            let label = job.lines().next().unwrap_or("?").trim();
            let installed = job.find(USES);
            assert!(
                installed.is_some_and(|at| at < run_at),
                "{name}: job `{label}` runs the suite without installing the pinned \
                 cargo-nextest first ({USES})"
            );
        }
    }
    // Two: the macOS suite runs through scripts/mac-check.sh
    // (tests/support/macos_suite.rs holds that).
    assert!(
        suite_jobs >= 2,
        "only {suite_jobs} job(s) found running the suite; ci.yml's test and features \
         jobs both do, so the scan stopped matching"
    );
    Ok(())
}

/// A release tag does not start a workflow whose push trigger is limited by
/// `paths`. GitHub does not evaluate `on.push.paths` for a tag push, so a
/// `push` trigger with `paths` and no `branches` runs for every tag: the
/// v0.5.295 tag started the mutation run, and each tag started the
/// certificate check, memcheck and the sanitizers.
#[test]
fn a_tag_push_does_not_start_a_workflow_limited_by_paths() -> Result<(), TestError> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut limited = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("workflow name")?
            .to_string();
        if !name.ends_with(".yml") {
            continue;
        }
        let body = std::fs::read_to_string(&path)?;
        let push: Vec<&str> = body
            .lines()
            .skip_while(|l| *l != "  push:")
            .skip(1)
            .take_while(|l| l.starts_with("    ") || l.trim().is_empty())
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .collect();
        // The list may carry an anchor, or be one that `pull_request` holds.
        if !push
            .iter()
            .any(|l| *l == "paths:" || l.starts_with("paths: &") || l.starts_with("paths: *"))
        {
            continue;
        }
        assert!(
            push.contains(&"branches: [main]"),
            "{name}: `on.push` has `paths` and needs `branches: [main]`: {push:?}"
        );
        assert!(
            !push.iter().any(|l| l.starts_with("tags")),
            "{name}: `on.push` has `paths` and must not name tags: {push:?}"
        );
        limited.push(name);
    }
    // The scan is known to match: these five have such a trigger.
    for name in [
        "cert-expiry.yml",
        "memcheck.yml",
        "mutants.yml",
        "proofs.yml",
        "sanitizers.yml",
    ] {
        assert!(
            limited.iter().any(|n| n == name),
            "{name}: no `on.push` with `paths` found; the scan stopped matching: {limited:?}"
        );
    }
    Ok(())
}

/// The tools `.github/actions/pinned-tool` installs, each with the command a
/// workflow runs it by. RELEASE-FAST D: these came from
/// taiki-e/install-action and sigstore/cosign-installer, which each fetched
/// the tool from a GitHub release inside the action, in one live attempt.
const PINNED_TOOLS: &[(&str, &str)] = &[
    ("cargo-audit", "cargo audit"),
    ("cargo-deny", "cargo deny"),
    ("cargo-llvm-cov", "cargo llvm-cov"),
    ("clippy-sarif", "clippy-sarif"),
    ("sarif-fmt", "sarif-fmt"),
    ("cargo-cyclonedx", "cargo cyclonedx"),
    // .github/workflows/mutants.yml, the weekly mutation run.
    ("cargo-mutants", "cargo mutants"),
    ("cosign", "cosign "),
    // CI-TRIVY-BINARY-LOOKUP-NETWORK. trivy-action runs `trivy` from PATH,
    // so the action's own name is how a job runs it.
    ("trivy", "aquasecurity/trivy-action"),
    ("go", "gofmt "),
    ("node", "node --check"),
];

const PINNED_TOOL_ACTION: &str = ".github/actions/pinned-tool/action.yml";
const PINNED_TOOL_USES: &str = "uses: ./.github/actions/pinned-tool";

/// A workflow's jobs as `(id, lines)`, comments dropped: the `jobs:` mapping
/// split at its two-space keys.
fn workflow_jobs(body: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_jobs = false;
    for line in body.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if indent == 0 {
            in_jobs = trimmed.starts_with("jobs:");
        } else if in_jobs && indent == 2 && trimmed.ends_with(':') {
            out.push((trimmed.trim_end_matches(':').to_string(), Vec::new()));
        } else if in_jobs && let Some((_, lines)) = out.last_mut() {
            lines.push(line.to_string());
        }
    }
    out
}

/// The `tool:` inputs of a job's `pinned-tool` steps.
fn pinned_tool_inputs(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for step in steps(&lines.join("\n")) {
        if !step.contains(PINNED_TOOL_USES) {
            continue;
        }
        for line in step.lines() {
            if let Some(v) = line.trim().strip_prefix("tool:") {
                out.push(v.trim().trim_matches(['\'', '"']).to_string());
            }
        }
    }
    out
}

/// Every job that runs one of `PINNED_TOOLS` installs it through
/// `.github/actions/pinned-tool` in the same job.
#[test]
fn every_pinned_tool_is_fetched_by_the_one_rule() -> Result<(), TestError> {
    let mut runs = 0;
    let mut missing = Vec::new();
    for (name, body) in workflows()? {
        for (job, lines) in workflow_jobs(&body) {
            let installed = pinned_tool_inputs(&lines);
            for (tool, command) in PINNED_TOOLS {
                let used = lines.iter().any(|l| {
                    let t = l.trim_start().trim_start_matches("- ");
                    !t.starts_with("name:") && !t.starts_with("tool:") && l.contains(command)
                });
                if !used {
                    continue;
                }
                runs += 1;
                if !installed.iter().any(|t| t == tool) {
                    missing.push(format!("{name} job {job} runs `{}` without a {PINNED_TOOL_USES} step with tool: {tool}", command.trim()));
                }
            }
        }
    }
    assert!(
        missing.is_empty(),
        "install these through {PINNED_TOOL_ACTION}, not an action that downloads them itself:\n  {}",
        missing.join("\n  ")
    );
    assert!(
        runs >= PINNED_TOOLS.len(),
        "only {runs} job(s) found running a pinned tool; ci.yml (audit, deny), quality.yml \
         (llvm-cov twice, clippy-sarif, sarif-fmt) and release.yml (cyclonedx, cosign) all do, \
         so the scan stopped matching"
    );
    Ok(())
}

/// Every `tool:` given to `pinned-tool` is one the action pins.
#[test]
fn every_pinned_tool_step_names_a_tool_the_action_pins() -> Result<(), TestError> {
    let mut seen = 0;
    for (name, body) in workflows()? {
        for (job, lines) in workflow_jobs(&body) {
            for tool in pinned_tool_inputs(&lines) {
                seen += 1;
                assert!(
                    PINNED_TOOLS.iter().any(|(t, _)| *t == tool),
                    "{name} job {job} asks {PINNED_TOOL_ACTION} for `{tool}`, which it does not pin"
                );
            }
        }
    }
    assert!(
        seen >= PINNED_TOOLS.len(),
        "only {seen} pinned-tool step(s) found"
    );
    Ok(())
}

/// `pinned-tool` pins a version and a full sha256 for every tool, fetches
/// through `pinned-download` only, and downloads nothing itself.
#[test]
fn the_pinned_tool_action_pins_every_tool_through_pinned_download() -> Result<(), TestError> {
    let action = std::fs::read_to_string(repo().join(PINNED_TOOL_ACTION))
        .map_err(|e| format!("read {PINNED_TOOL_ACTION}: {e}"))?;
    for (tool, _) in PINNED_TOOLS {
        let key = tool.to_uppercase().replace('-', "_");
        let version = regex::Regex::new(&format!(
            r"(?m)^\s+{key}_VERSION: '([0-9][0-9A-Za-z.\-]*)'$"
        ))
        .map_err(|e| format!("regex: {e}"))?;
        assert!(
            version.is_match(&action),
            "{PINNED_TOOL_ACTION} pins no {key}_VERSION for {tool}"
        );
        let sha = regex::Regex::new(&format!(r"(?m)^\s+{key}_SHA256_[A-Z0-9_]+: '([^']*)'$"))
            .map_err(|e| format!("regex: {e}"))?;
        let hashes: Vec<String> = sha
            .captures_iter(&action)
            .map(|c| c[1].to_string())
            .collect();
        assert!(
            !hashes.is_empty(),
            "{PINNED_TOOL_ACTION} pins no {key}_SHA256_* for {tool}"
        );
        for h in &hashes {
            assert!(
                h.len() == 64
                    && h.chars()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "{PINNED_TOOL_ACTION}: {tool} hash `{h}` is not a full lowercase sha256"
            );
        }
    }
    assert!(
        action.contains(PINNED_DOWNLOAD),
        "{PINNED_TOOL_ACTION} must fetch through {PINNED_DOWNLOAD}"
    );
    for fetcher in ["curl ", "wget ", "gh release download"] {
        assert!(
            !action.contains(fetcher),
            "{PINNED_TOOL_ACTION} downloads with `{fetcher}` itself; only {PINNED_DOWNLOAD} may"
        );
    }
    Ok(())
}

/// The pinned Go never downloads a toolchain of its own.
///
/// actions/setup-go exported `GOTOOLCHAIN=local` to every later step (main CI
/// run 46047562227, job 140670523772, "Check the Go, JavaScript and
/// TypeScript clients": `GOTOOLCHAIN: local`). Without it, a `go` or
/// `toolchain` line in a go.mod newer than the pin makes `go` fetch that
/// toolchain from proxy.golang.org at job time: the release lookup the pin
/// exists to remove, with bytes no pin names.
#[test]
fn the_pinned_go_runs_only_its_own_toolchain() -> Result<(), TestError> {
    let action = std::fs::read_to_string(repo().join(PINNED_TOOL_ACTION))
        .map_err(|e| format!("read {PINNED_TOOL_ACTION}: {e}"))?;
    assert!(
        action.lines().any(|l| !l.trim_start().starts_with('#')
            && l.contains("echo \"GOTOOLCHAIN=local\" >> \"$GITHUB_ENV\"")),
        "{PINNED_TOOL_ACTION} must export GOTOOLCHAIN=local when it installs go, as setup-go did"
    );
    Ok(())
}

/// The `repo_token` the Scorecard step passes, written once.
///
/// With the workflow's default token, Scorecard's Branch-Protection check
/// reports "internal error: ... some github tokens can't read classic branch
/// protection rules" and scores -1. The scorecard-action documentation
/// (docs/authentication/fine-grained-auth-token.md at the pinned v2.5.0) has the
/// fix: a fine-grained token with Administration: Read-only in the repository
/// secret `SCORECARD_TOKEN`. The `|| github.token` half keeps the workflow
/// working while that secret is absent (not yet created, deleted, or on a
/// fork): an unset secret is the empty string, so the expression yields the
/// default token, which is also the action's own default for this input.
const SCORECARD_REPO_TOKEN: &str = "repo_token: ${{ secrets.SCORECARD_TOKEN || github.token }}";

/// A workflow line with its trailing YAML comment and surrounding blanks
/// removed. `${{ }}` expressions hold no `#`, so the first ` #` starts the
/// comment.
fn yaml_code(line: &str) -> &str {
    let t = line.trim();
    if t.starts_with('#') {
        return "";
    }
    t.split_once(" #").map_or(t, |(code, _)| code.trim_end())
}

/// The key and value of a step line, without a leading `- ` list marker.
fn step_key(line: &str) -> &str {
    let code = yaml_code(line);
    code.strip_prefix("- ").map_or(code, str::trim_start)
}

/// Every reason `workflow` does not pass the Scorecard token the one safe way.
///
/// Rules: exactly one `ossf/scorecard-action` step; it is pinned to a 40-hex
/// commit SHA; it carries [`SCORECARD_REPO_TOKEN`] exactly once; no other step
/// names `SCORECARD_TOKEN` in code (a comment may); and the workflow has no
/// `pull_request_target` trigger, which would run with the secret in reach of
/// a fork's pull request.
fn scorecard_token_problems(workflow: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let all = steps(workflow);
    let is_scorecard_uses = |l: &str| step_key(l).starts_with("uses: ossf/scorecard-action@");
    let scorecard: Vec<&String> = all
        .iter()
        .filter(|s| s.lines().any(is_scorecard_uses))
        .collect();
    if workflow
        .lines()
        .any(|l| step_key(l).starts_with("pull_request_target"))
    {
        problems.push(
            "the workflow has a pull_request_target trigger, which runs with \
             SCORECARD_TOKEN in reach of a fork's pull request"
                .to_string(),
        );
    }
    let [step] = scorecard.as_slice() else {
        problems.push(format!(
            "{} ossf/scorecard-action steps; expected exactly 1",
            scorecard.len()
        ));
        return problems;
    };
    let uses = step
        .lines()
        .find(|l| is_scorecard_uses(l))
        .map(step_key)
        .unwrap_or("");
    let sha = uses
        .split_once('@')
        .map_or("", |(_, r)| r.split_whitespace().next().unwrap_or(""));
    if !(sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit())) {
        problems.push(format!("`{uses}` is not pinned to a 40-hex commit SHA"));
    }
    let tokens: Vec<&str> = step
        .lines()
        .map(step_key)
        .filter(|t| t.starts_with("repo_token:"))
        .collect();
    match tokens.as_slice() {
        [] => problems.push(
            "the scorecard step passes no repo_token, so Branch-Protection \
             cannot read the classic protection rules and scores -1"
                .to_string(),
        ),
        [t] if *t == SCORECARD_REPO_TOKEN => {}
        [t] if *t == "repo_token: ${{ secrets.SCORECARD_TOKEN }}" => {
            problems.push(format!(
                "`{t}` has no `|| github.token` fallback: the step gets an \
                 empty token, and fails, while the secret is absent"
            ));
        }
        [t] => problems.push(format!("`{t}` is not `{SCORECARD_REPO_TOKEN}`")),
        many => problems.push(format!(
            "{} repo_token lines in the scorecard step; expected 1",
            many.len()
        )),
    }
    for other in all.iter().filter(|s| !std::ptr::eq(*s, *step)) {
        if other
            .lines()
            .map(yaml_code)
            .any(|c| c.contains("SCORECARD_TOKEN"))
        {
            problems.push(format!(
                "SCORECARD_TOKEN reaches a step other than the scorecard \
                 analysis: {}",
                other.lines().next().unwrap_or("").trim()
            ));
        }
    }
    problems
}

/// The facts the CI documentation must give about the Scorecard token, each
/// with what it is for.
const SCORECARD_TOKEN_DOC_FACTS: &[(&str, &str)] = &[
    ("SCORECARD_TOKEN", "the secret's name"),
    ("fine-grained", "the kind of token"),
    ("Administration", "the one permission it needs"),
    ("Read-only", "the level of that permission"),
    ("NormB/sipnab", "the one repository it may reach"),
    // Whole phrases, not stems: "renew" alone also matched the section's
    // own sentence about this test, so deleting the renewal step passed.
    ("expires one year after", "when it expires"),
    ("regenerate the token", "how it is renewed"),
    ("GITHUB_TOKEN", "what runs when the secret is absent"),
    ("settings/personal-access-tokens", "where it is created"),
];

/// The heading of the section that documents the token.
const SCORECARD_TOKEN_HEADING: &str = "### Scorecard token";

/// The body of the `### Scorecard token` section of `doc`, up to the
/// next heading of any level, or `None` when the section is absent.
fn scorecard_token_section(doc: &str) -> Option<String> {
    let mut lines = doc.lines();
    lines.find(|l| l.trim_end() == SCORECARD_TOKEN_HEADING)?;
    Some(
        lines
            .take_while(|l| !l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Each fact of [`SCORECARD_TOKEN_DOC_FACTS`] that `doc`'s token section
/// does not state; every fact when the section is absent.
fn scorecard_token_doc_missing(doc: &str) -> Vec<&'static str> {
    let section = scorecard_token_section(doc).unwrap_or_default();
    SCORECARD_TOKEN_DOC_FACTS
        .iter()
        .filter(|(needle, _)| !section.contains(needle))
        .map(|(needle, _)| *needle)
        .collect()
}

#[test]
fn the_scorecard_workflow_passes_the_token_with_a_fallback() -> Result<(), TestError> {
    let body = std::fs::read_to_string(repo().join(".github/workflows/scorecard.yml"))
        .map_err(|e| format!("read scorecard.yml: {e}"))?;
    let problems = scorecard_token_problems(&body);
    assert!(
        problems.is_empty(),
        "scorecard.yml:\n  {}",
        problems.join("\n  ")
    );
    Ok(())
}

#[test]
fn the_ci_docs_state_the_scorecard_token_scope_and_renewal() -> Result<(), TestError> {
    let doc = std::fs::read_to_string(repo().join("docs/internals/build-ci-release.md"))
        .map_err(|e| format!("read build-ci-release.md: {e}"))?;
    let missing = scorecard_token_doc_missing(&doc);
    assert!(
        missing.is_empty(),
        "docs/internals/build-ci-release.md `{SCORECARD_TOKEN_HEADING}` does not \
         state: {missing:?}"
    );
    Ok(())
}

/// A workflow shaped like scorecard.yml, with the analysis step's `uses:`
/// line and `with:` block given.
fn scorecard_fixture(uses: &str, with: &str) -> String {
    format!(
        "name: OpenSSF Scorecard\n\
         on:\n  push:\n    branches: [main]\n\
         permissions: {{}}\n\
         jobs:\n  analysis:\n    runs-on: ubuntu-24.04\n    steps:\n\
         \x20     - name: Checkout\n\
         \x20       uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n\
         \x20     - name: Run analysis\n\
         \x20       {uses}\n\
         \x20       with:\n{with}\
         \x20     - name: Upload artifact\n\
         \x20       uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7\n"
    )
}

const SC_SHA: &str = "fa7117db83c52d787ae5a89f350999701505d78e";

fn sc_uses() -> String {
    format!("uses: ossf/scorecard-action@{SC_SHA} # v2.5.0")
}

fn sc_with(token: &str) -> String {
    format!(
        "          results_file: results.sarif\n\
         \x20         results_format: sarif\n\
         {token}\
         \x20         publish_results: true\n"
    )
}

fn sc_token() -> String {
    format!("          {SCORECARD_REPO_TOKEN}\n")
}

#[test]
fn scorecard_token_rule_accepts_every_safe_shape() {
    let canonical = scorecard_fixture(&sc_uses(), &sc_with(&sc_token()));
    let cases: Vec<(&str, String)> = vec![
        ("canonical", canonical.clone()),
        (
            "an extra input after the token",
            scorecard_fixture(
                &sc_uses(),
                &sc_with(&format!("{}          file_mode: git\n", sc_token())),
            ),
        ),
        (
            "the token as the first input",
            scorecard_fixture(&sc_uses(), &format!("{}{}", sc_token(), sc_with(""))),
        ),
        (
            "a header comment naming the secret",
            format!("# Reads secrets.SCORECARD_TOKEN when set.\n{canonical}"),
        ),
        (
            "a comment inside the with block",
            scorecard_fixture(
                &sc_uses(),
                &sc_with(&format!(
                    "          # SCORECARD_TOKEN: Administration read\n{}",
                    sc_token()
                )),
            ),
        ),
        (
            "a workflow_dispatch trigger",
            canonical.replace("  push:\n", "  workflow_dispatch:\n  push:\n"),
        ),
        (
            "another full SHA",
            scorecard_fixture(
                "uses: ossf/scorecard-action@0123456789abcdef0123456789abcdef01234567 # v2.6.0",
                &sc_with(&sc_token()),
            ),
        ),
        (
            "deeper indentation of the token",
            scorecard_fixture(
                &sc_uses(),
                &sc_with(&format!("              {SCORECARD_REPO_TOKEN}\n")),
            ),
        ),
        (
            "uses as the step's first key",
            canonical.replace("      - name: Run analysis\n        uses:", "      - uses:"),
        ),
        (
            "a trailing comment on the token line",
            scorecard_fixture(
                &sc_uses(),
                &sc_with(&format!("          {SCORECARD_REPO_TOKEN} # falls back\n")),
            ),
        ),
        (
            "a pull_request trigger (secrets are withheld from forks)",
            canonical.replace("  push:\n", "  pull_request:\n  push:\n"),
        ),
        ("CRLF line endings", canonical.replace('\n', "\r\n")),
    ];
    assert!(
        cases.len() >= 12,
        "at least 12 success cases, got {}",
        cases.len()
    );
    for (name, wf) in &cases {
        let problems = scorecard_token_problems(wf);
        assert!(
            problems.is_empty(),
            "{name}: expected no problem, got {problems:?}\n{wf}"
        );
    }
}

#[test]
fn scorecard_token_rule_refuses_every_unsafe_shape() {
    let canonical = scorecard_fixture(&sc_uses(), &sc_with(&sc_token()));
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "no repo_token",
            scorecard_fixture(&sc_uses(), &sc_with("")),
            "passes no repo_token",
        ),
        (
            "the secret with no fallback",
            scorecard_fixture(
                &sc_uses(),
                &sc_with("          repo_token: ${{ secrets.SCORECARD_TOKEN }}\n"),
            ),
            "no `|| github.token` fallback",
        ),
        (
            "a tag ref",
            scorecard_fixture("uses: ossf/scorecard-action@v2.5.0", &sc_with(&sc_token())),
            "not pinned",
        ),
        (
            "a short SHA",
            scorecard_fixture(
                "uses: ossf/scorecard-action@fa7117d # v2.5.0",
                &sc_with(&sc_token()),
            ),
            "not pinned",
        ),
        (
            "the secret in another step's env",
            format!(
                "{canonical}      - name: Leak\n        env:\n          T: ${{{{ secrets.SCORECARD_TOKEN }}}}\n        run: true\n"
            ),
            "reaches a step other than",
        ),
        (
            "a pull_request_target trigger",
            canonical.replace("  push:\n", "  pull_request_target:\n  push:\n"),
            "pull_request_target",
        ),
        (
            "two scorecard steps",
            format!(
                "{canonical}      - name: Again\n        {}\n        with:\n{}",
                sc_uses(),
                sc_with(&sc_token())
            ),
            "2 ossf/scorecard-action steps",
        ),
        (
            "no scorecard step",
            canonical.replace("ossf/scorecard-action", "ossf/other-action"),
            "0 ossf/scorecard-action steps",
        ),
        (
            "the default token only",
            scorecard_fixture(
                &sc_uses(),
                &sc_with("          repo_token: ${{ github.token }}\n"),
            ),
            "is not `repo_token",
        ),
        (
            "the fallback first, which always wins",
            scorecard_fixture(
                &sc_uses(),
                &sc_with("          repo_token: ${{ github.token || secrets.SCORECARD_TOKEN }}\n"),
            ),
            "is not `repo_token",
        ),
        (
            "another secret's name",
            scorecard_fixture(
                &sc_uses(),
                &sc_with("          repo_token: ${{ secrets.GH_PAT || github.token }}\n"),
            ),
            "is not `repo_token",
        ),
        (
            "the token given twice",
            scorecard_fixture(&sc_uses(), &sc_with(&format!("{0}{0}", sc_token()))),
            "2 repo_token lines",
        ),
    ];
    assert!(
        cases.len() >= 12,
        "at least 12 failure cases, got {}",
        cases.len()
    );
    for (name, wf, want) in &cases {
        let problems = scorecard_token_problems(wf);
        assert!(
            problems.iter().any(|p| p.contains(want)),
            "{name}: expected a problem containing {want:?}, got {problems:?}\n{wf}"
        );
    }
}

#[test]
fn scorecard_token_rule_edges() {
    let canonical = scorecard_fixture(&sc_uses(), &sc_with(&sc_token()));
    // (name, workflow, None = no problem, Some(text) = a problem containing it)
    let cases: Vec<(&str, String, Option<&str>)> = vec![
        (
            "an empty workflow",
            String::new(),
            Some("0 ossf/scorecard-action steps"),
        ),
        (
            "the secret named only in another step's comment",
            format!(
                "{canonical}      - name: Note\n        # SCORECARD_TOKEN is not read here\n        run: true\n"
            ),
            None,
        ),
        (
            "pull_request_target only in a comment",
            format!("# never add pull_request_target here\n{canonical}"),
            None,
        ),
        (
            "a 40-character ref that is not hex",
            scorecard_fixture(
                "uses: ossf/scorecard-action@ga7117db83c52d787ae5a89f350999701505d78e # v2.5.0",
                &sc_with(&sc_token()),
            ),
            Some("not pinned"),
        ),
        (
            "a 41-character hex ref",
            scorecard_fixture(
                &format!("uses: ossf/scorecard-action@{SC_SHA}0 # v2.5.0"),
                &sc_with(&sc_token()),
            ),
            Some("not pinned"),
        ),
        (
            "the token line commented out",
            scorecard_fixture(
                &sc_uses(),
                &sc_with(&format!("          # {SCORECARD_REPO_TOKEN}\n")),
            ),
            Some("passes no repo_token"),
        ),
        (
            "trailing blanks after the SHA",
            scorecard_fixture(
                &format!("uses: ossf/scorecard-action@{SC_SHA}   "),
                &sc_with(&sc_token()),
            ),
            None,
        ),
        (
            "a pinned scorecard step under a commented-out tag step",
            format!("#      - uses: ossf/scorecard-action@v2\n{canonical}"),
            None,
        ),
        (
            "a token line with trailing blanks",
            scorecard_fixture(
                &sc_uses(),
                &sc_with(&format!("          {SCORECARD_REPO_TOKEN}   \n")),
            ),
            None,
        ),
        (
            "an extra space inside the expression",
            scorecard_fixture(
                &sc_uses(),
                &sc_with("          repo_token: ${{  secrets.SCORECARD_TOKEN || github.token }}\n"),
            ),
            Some("is not `repo_token"),
        ),
        (
            "the secret in the job's env, outside any step",
            canonical.replace(
                "    runs-on: ubuntu-24.04\n",
                "    runs-on: ubuntu-24.04\n    env:\n      T: ${{ secrets.SCORECARD_TOKEN }}\n",
            ),
            Some("reaches a step other than"),
        ),
        (
            "no workflow-level trigger at all",
            canonical.replace("on:\n  push:\n    branches: [main]\n", ""),
            None,
        ),
    ];
    assert!(
        cases.len() >= 12,
        "at least 12 edge cases, got {}",
        cases.len()
    );
    for (name, wf, want) in &cases {
        let problems = scorecard_token_problems(wf);
        match want {
            None => assert!(
                problems.is_empty(),
                "{name}: expected no problem, got {problems:?}\n{wf}"
            ),
            Some(w) => assert!(
                problems.iter().any(|p| p.contains(w)),
                "{name}: expected a problem containing {w:?}, got {problems:?}\n{wf}"
            ),
        }
    }
}

#[test]
fn scorecard_token_doc_rule() {
    let full: String = SCORECARD_TOKEN_DOC_FACTS
        .iter()
        .map(|(needle, _)| format!("States {needle}.\n"))
        .collect();
    let section =
        |body: &str| format!("# Build\n\n{SCORECARD_TOKEN_HEADING}\n\n{body}\n### Next\n\nmore\n");
    let cases: Vec<(&str, String, Vec<&str>)> = vec![
        ("every fact present", section(&full), vec![]),
        (
            "no section",
            format!("# Build\n\n{full}"),
            SCORECARD_TOKEN_DOC_FACTS.iter().map(|f| f.0).collect(),
        ),
        (
            "an empty section",
            section(""),
            SCORECARD_TOKEN_DOC_FACTS.iter().map(|f| f.0).collect(),
        ),
        (
            "renewal missing",
            section(&full.replace("States regenerate the token.\n", "")),
            vec!["regenerate the token"],
        ),
        (
            "a fact only after the next heading",
            format!(
                "{SCORECARD_TOKEN_HEADING}\n\n{}### Next\n\nStates regenerate the token.\n",
                full.replace("States regenerate the token.\n", "")
            ),
            vec!["regenerate the token"],
        ),
        (
            "renewal named only as a word, not as the step",
            section(&full.replace("States regenerate the token.\n", "States the renewal.\n")),
            vec!["regenerate the token"],
        ),
        (
            "the heading at another level",
            format!("## Scorecard token\n\n{full}"),
            SCORECARD_TOKEN_DOC_FACTS.iter().map(|f| f.0).collect(),
        ),
    ];
    for (name, doc, want) in &cases {
        let missing = scorecard_token_doc_missing(doc);
        assert_eq!(&missing, want, "{name}: missing facts differ\n{doc}");
    }
}
