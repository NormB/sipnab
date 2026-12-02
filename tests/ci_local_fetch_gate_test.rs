// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Every system package a hosted CI job needs must come from a local cache
//! first, not from the Ubuntu archives on every run.
//!
//! Measured, not theorized. On 2026-08-20 the `Security audit` job of the
//! 0.5.118 CI run sat in `apt-get install -y libpcap-dev` for **15 minutes**
//! (`23:44:35Z` to `23:59:51Z`) and was canceled, which failed the aggregate
//! `CI success` job and blocked the release tag. Nothing was wrong with the
//! code: `azure.archive.ubuntu.com` simply did not answer. The same run lost
//! `Docker` to a second external fetch — Trivy's vulnerability DB download
//! from `mirror.gcr.io` — for a combined cost of two full re-run cycles.
//!
//! The guard that was supposed to prevent this exists and cannot fire. Every
//! apt step is written `dpkg -s <pkg> || need="$need <pkg>"`, which skips the
//! install when the package is already present. That was written when these
//! jobs ran on the self-hosted box, where `libpcap-dev` is installed once and
//! stays. On a GitHub-hosted runner the package is never present, so the guard
//! evaluates to "install everything" on every job of every run — seventeen
//! sites across five workflows, each one an unbounded network fetch.
//!
//! So the rule is not "guard the install". It is: **a hosted job must not
//! reach the archives on the common path at all.** The shared composite action
//! restores the `.deb` files from `actions/cache` and installs them with
//! `apt-get install --no-download`, which touches no network; the archives
//! are consulted only to
//! populate a cold cache, and even then under a bounded timeout so a stall
//! costs minutes rather than a canceled run.
//!
//! `release.yml` was deliberately NOT in scope when this file was written, and
//! that was not an oversight: its builds run inside pinned `bookworm` and
//! `cross` containers as root, where the package set is multiarch and
//! `actions/cache` has no meaning. **That half is still true and there is
//! still no `system-deps` in `release.yml`.**
//!
//! What the exclusion did not account for is that a RELEASE fetch failing is
//! strictly worse than a CI fetch failing, because a tag is already public by
//! the time it happens. Measured on 2026-08-21: the 0.5.120 release build died
//! on the netmap headers behind a bare `wget ... || exit 1` in the musl cross
//! image, `Create Release` and the Homebrew bump are `needs: build`, and so a
//! v0.5.120 tag existed with NOTHING behind it until the job was re-run by
//! hand. So the release path is now in scope for the properties that do not
//! need a cache — bound it, retry it, checksum it, and make the log name the
//! command that actually failed — under "The release path" at the bottom of
//! this file. Caching is what stayed out; ignoring the release path did not.

#[path = "../src/test_prereq.rs"]
mod test_prereq;

use std::path::Path;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// Repository root, taken from `CARGO_MANIFEST_DIR`.
fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Read a repo-relative file, panicking with the path on failure.
fn read(rel: &str) -> Result<String, TestError> {
    Ok(std::fs::read_to_string(repo().join(rel)).map_err(|e| format!("read {rel}: {e}"))?)
}

/// The workflows whose jobs run on GitHub-hosted runners without a container.
///
/// Derived rather than listed: any workflow that installs system packages and
/// never declares a `container:` is one of these by construction, so a new
/// workflow is covered the day it lands instead of the day someone remembers
/// to add it here. A gate that hardcodes its subjects cannot see a new one.
fn hosted_workflows_installing_packages() -> Result<Vec<String>, TestError> {
    let dir = repo().join(".github/workflows");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("yml") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("workflow file name")?
            .to_string();
        let text = std::fs::read_to_string(&path)?;
        // A workflow that never installs anything has nothing to convert.
        if !text.contains("apt-get install") && !text.contains("system-deps") {
            continue;
        }
        // Container jobs install as root against a pinned image; `actions/cache`
        // does not apply to them. See the module note on `release.yml`.
        if text.contains("container:") {
            continue;
        }
        out.push(name);
    }
    out.sort();
    Ok(out)
}

/// A hosted job must not shell out to `apt-get install` on the common path.
///
/// This is the failure that cost the 0.5.118 tag two re-run cycles. The
/// assertion is on the *absence of the fetch*, not on the presence of a
/// guard: the guard was already there and was structurally unable to fire.
#[test]
fn no_hosted_workflow_installs_system_packages_from_the_archives() -> Result<(), TestError> {
    let mut offenders: Vec<String> = Vec::new();
    for wf in hosted_workflows_installing_packages()? {
        let text = read(&format!(".github/workflows/{wf}"))?;
        for (i, line) in text.lines().enumerate() {
            // A comment that mentions the command is prose, not a fetch. Left
            // scanned-but-skipped rather than stripped, because the history of
            // WHY these steps look the way they do lives in those comments.
            if line.trim_start().starts_with('#') {
                continue;
            }
            if line.contains("apt-get install") {
                offenders.push(format!("{wf}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "these hosted CI steps fetch system packages from the Ubuntu archives \
         on every run, which is what hung for 15 minutes and canceled the \
         0.5.118 CI run.\nUse the shared local-first action instead:\n  \
         - uses: ./.github/actions/system-deps\n    with:\n      packages: \
         libpcap-dev libasound2-dev\n\n{}",
        offenders.join("\n")
    );
    Ok(())
}

/// No local action interpolates an expression into a shell script body.
///
/// `${{ ... }}` is substituted as TEXT before bash ever sees the script, so a
/// value containing `;` or `$(...)` becomes CODE rather than data. Passing it
/// through `env:` instead makes bash treat it as a value and nothing else.
///
/// Flagged on `.github/actions/system-deps/action.yml` by an external scanner
/// after it shipped, and the scanner was right even though nothing untrusted
/// can reach that input today -- the only callers are workflow files in this
/// repository. A composite action is reusable by definition, so "not currently
/// reachable" is a property of today's callers, not of the action. This gate
/// holds the pattern rather than the reachability argument, because the
/// reachability argument is the part that changes without anyone noticing.
#[test]
fn no_local_action_interpolates_an_expression_into_a_shell_script() -> Result<(), TestError> {
    // Tracked directories: their absence is a defect of the checkout.
    let dir = test_prereq::required(
        "tracked-file",
        test_prereq::path_exists(&repo().join(".github/actions")),
    )?;
    let mut offenders = Vec::new();
    let mut scanned = 0usize;

    for entry in std::fs::read_dir(&dir)? {
        let action = entry?.path().join("action.yml");
        if !action.exists() {
            continue;
        }
        scanned += 1;
        let name = action
            .strip_prefix(repo())
            .unwrap_or(&action)
            .display()
            .to_string();
        let text = std::fs::read_to_string(&action)?;

        // Walk the file tracking whether we are inside a `run: |` block. Only
        // those bodies execute; `env:`, `key:` and `if:` are evaluated by the
        // runner, where an expression is the intended mechanism.
        let mut in_run = false;
        let mut run_indent = 0usize;
        for (i, line) in text.lines().enumerate() {
            let indent = line.len() - line.trim_start().len();
            if in_run && !line.trim().is_empty() && indent <= run_indent {
                in_run = false;
            }
            if line.trim_start().starts_with("run: |") {
                in_run = true;
                run_indent = indent;
                continue;
            }
            if in_run && line.contains("${{") {
                offenders.push(format!("{name}:{}: {}", i + 1, line.trim()));
            }
        }
    }

    assert!(
        scanned > 0,
        "no action.yml files were scanned; this gate is checking nothing"
    );
    assert!(
        offenders.is_empty(),
        "these lines interpolate a workflow expression directly into a shell \
         script, where the value becomes code rather than data. Pass it through \
         the step's `env:` block and reference it as a shell variable:\n  \
         env:\n    PACKAGES: ${{{{ inputs.packages }}}}\n  run: |\n    \
         for p in $PACKAGES; do ...\n\n{}",
        offenders.join("\n")
    );
    Ok(())
}

/// The shared action must install from the cache without touching the network.
///
/// The negative control for the rule above. An action that merely wraps the
/// same `apt-get install` would satisfy the first test while changing nothing
/// about the failure it exists to prevent, so the cached `.deb` files are
/// asserted to be installed with `apt-get install --no-download`, which
/// cannot reach a network, and the cold path is asserted to be bounded by a
/// timeout.
///
/// Not `dpkg -i` over the whole closure: dpkg installs in the order it is
/// given and cannot satisfy a pre-dependency inside the set. On the
/// ubuntu-26.04 runner (2026-10-20) libpcap-dev's closure upgraded systemd,
/// which pre-depends on the same version of libsystemd-shared, and
/// `dpkg -i` refused it; apt orders the set.
#[test]
fn the_shared_action_installs_from_cache_and_bounds_the_cold_path() -> Result<(), TestError> {
    let action = read(".github/actions/system-deps/action.yml")?;

    assert!(
        action.contains("apt-get install -y --no-download"),
        "the cached .deb files must be installed with --no-download, which \
         performs no network access; without it the action is just apt-get \
         with extra steps:\n{action}"
    );
    assert!(
        !action.contains("sudo dpkg -i"),
        "dpkg -i cannot order a pre-dependency inside the cached closure; \
         apt-get must install it:\n{action}"
    );
    assert!(
        action.contains("actions/cache"),
        "the .deb files must be restored from actions/cache, or every run \
         repopulates them from the archives:\n{action}"
    );
    assert!(
        action.contains("timeout "),
        "the cold-cache path still reaches the archives, so it must be bounded \
         by a timeout -- an unbounded apt-get is exactly what consumed 15 \
         minutes before being canceled:\n{action}"
    );
    Ok(())
}

/// The image scanner's vulnerability DB must be cached, and must be able to
/// fall back when the download fails.
///
/// The second external fetch that failed on 2026-08-20. Trivy pulls a ~60 MB
/// DB from `mirror.gcr.io`; the download stalled, and the Docker job died with
/// the image already built and smoke-tested. A cache alone is not enough --
/// without `restore-keys` a cold key on a day the mirror is down leaves the
/// job in exactly the same position.
#[test]
fn the_image_scanner_caches_its_vulnerability_db_with_a_fallback() -> Result<(), TestError> {
    let docker = read(".github/workflows/docker.yml")?;

    assert!(
        docker.contains("TRIVY_CACHE_DIR"),
        "the scanner must be pointed at a cached DB directory, or it \
         re-downloads ~60 MB on every run:\n{docker}"
    );
    assert!(
        docker.contains("key: trivy-db-"),
        "the DB cache needs a key that changes over time; a fixed key is a \
         vulnerability DB that never refreshes, which is a scan that quietly \
         stops finding things"
    );
    assert!(
        docker.contains("restore-keys: trivy-db-"),
        "without restore-keys, the first run of a day on which the mirror is \
         down has no DB to fall back to and the job dies -- which is the exact \
         failure this cache exists to prevent"
    );
    Ok(())
}

/// A scan that never ran must not be reported as a scan that failed.
///
/// `if: always()` on the SARIF upload turned one infrastructure failure into
/// two: the DB download stalled, no report was written, and the upload failed
/// with `Path does not exist: trivy.sarif`. Uploading findings when the scan
/// FINDS something is the intent; uploading a file that was never created is
/// not.
#[test]
fn the_sarif_upload_does_not_fail_when_the_scan_wrote_nothing() -> Result<(), TestError> {
    let docker = read(".github/workflows/docker.yml")?;
    assert!(
        docker.contains("always() && hashFiles('trivy.sarif') != ''"),
        "the SARIF upload must be guarded on the report existing, or a scan \
         that died before writing one produces a second, misleading failure \
         that points at the upload rather than the download:\n{docker}"
    );
    Ok(())
}

/// Every converted workflow must actually reference the shared action.
///
/// Deleting an apt step passes the first test as surely as converting it does.
/// This asserts the dependency is still installed, by the intended route.
#[test]
fn converted_workflows_reference_the_shared_action() -> Result<(), TestError> {
    for wf in hosted_workflows_installing_packages()? {
        let text = read(&format!(".github/workflows/{wf}"))?;
        assert!(
            text.contains("./.github/actions/system-deps"),
            "{wf} needs system packages but does not use \
             ./.github/actions/system-deps -- if its dependency was simply \
             deleted, the job builds against whatever the runner happens to \
             carry"
        );
    }
    Ok(())
}

// ── The release path ────────────────────────────────────────────────────────
//
// Measured over one session on 2026-08-21, four builds failed on a fetch and
// none on the code. The one that mattered was the 0.5.120 RELEASE build: it
// died on the netmap headers pulled from `raw.githubusercontent.com` inside
// the musl cross image, so `Create Release` and the Homebrew bump -- both
// `needs: build` -- were skipped and the v0.5.120 tag existed, public, with no
// artefacts behind it until the job was re-run by hand.
//
// That is the asymmetry the gates below encode. A CI fetch failing costs a
// re-run; a RELEASE fetch failing costs a published tag that promises files
// nobody can download. The inputs are all fixed and versioned -- a commit, a
// release tarball -- so there is no reason for either to be fetched without a
// bound, a retry, and a checksum.

/// The cross-compilation images the musl release artifacts are built in.
///
/// Derived from the directory rather than listed, for the same reason
/// `hosted_workflows_installing_packages` is: a third musl target gets these
/// gates the day its Dockerfile lands, not the day someone remembers it.
fn cross_dockerfiles() -> Result<Vec<String>, TestError> {
    let dir = repo().join("docker/cross");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("file name")?
            .to_string();
        if name.starts_with("Dockerfile") {
            out.push(format!("docker/cross/{name}"));
        }
    }
    out.sort();
    Ok(out)
}

/// Join a Dockerfile's `\` continuations into one string per instruction.
///
/// Reading the file line by line is not how DOCKER reads it, and the
/// difference is the whole of the 0.5.120 defect: fetching and building were
/// ONE instruction, so the failure message quoted the entire `&&` chain and
/// led with `apt-get install` -- a command that had succeeded. Comment lines
/// are dropped mid-continuation, which is also what the Docker parser does.
fn dockerfile_instructions(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start = 0usize;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        if line.trim_start().starts_with('#') {
            continue;
        }
        if cur.is_empty() {
            if line.trim().is_empty() {
                continue;
            }
            start = i + 1;
        }
        let continued = line.ends_with('\\');
        cur.push_str(line.trim_end_matches('\\'));
        cur.push(' ');
        if !continued {
            out.push((start, cur.trim().to_string()));
            cur.clear();
        }
    }
    if !cur.trim().is_empty() {
        out.push((start, cur.trim().to_string()));
    }
    out
}

/// Is this line a `::error::` annotation rather than a command?
///
/// The whole point of these changes is that a failed fetch NAMES the command
/// that failed, so the messages say `apt-get` and `curl` on purpose. Without
/// this, the gates below would flag their own remedy: an error line reading
/// "curl could not download ..." is prose about curl, not an invocation of it.
fn is_annotation(line: &str) -> bool {
    line.contains("::error::") || line.contains("::warning::")
}

/// Every URL the cross images download is verified against a pinned checksum.
///
/// Not defensive padding: these inputs cannot vary. The netmap headers are
/// pinned to a commit and libpcap to a release tarball, so each host has
/// exactly one correct answer and until 0.5.120 nothing checked which one it
/// gave. A substituted or truncated header would have surfaced as a compiler
/// error deep inside libpcap rather than as "the download is wrong", which is
/// the confusing-build-error case a checksum turns into a clear one.
///
/// The count of checksums is compared against the count of URLs in the same
/// instruction, so adding a fourth download without a pin fails here rather
/// than appearing to inherit the previous one.
#[test]
fn every_download_in_the_cross_images_is_pinned_by_a_checksum() -> Result<(), TestError> {
    let files = cross_dockerfiles()?;
    assert!(
        !files.is_empty(),
        "no cross Dockerfiles were scanned; this gate is checking nothing"
    );
    let mut offenders = Vec::new();
    let mut pinned = 0usize;

    for f in &files {
        let text = read(f)?;
        assert!(
            text.contains("sha256sum -c"),
            "{f} downloads pinned inputs but never verifies one; a checksum \
             that is recorded and not checked is a comment"
        );
        for (line, instr) in dockerfile_instructions(&text) {
            let urls = instr.matches("https://").count() + instr.matches("http://").count();
            if urls == 0 {
                continue;
            }
            let sums = instr.matches("_SHA256}").count();
            if !instr.contains("fetch-pinned") || sums != urls {
                offenders.push(format!(
                    "{f}:{line}: {urls} download(s) but {sums} checksum(s)\n    {instr}"
                ));
            }
            pinned += sums;
        }
    }

    assert!(
        offenders.is_empty(),
        "these downloads in the release cross images are not pinned by a \
         checksum. Fetch them through the image's `fetch-pinned` helper, \
         passing the sha256 as its third argument:\n  fetch-pinned \"<url>\" \
         \"<dest>\" \"${{THING_SHA256}}\"\n\n{}",
        offenders.join("\n")
    );
    assert!(
        pinned >= 4,
        "expected at least the three netmap headers and the libpcap tarball \
         to be checksummed, found {pinned}; if a download was deleted rather \
         than pinned, the image builds against something else"
    );
    Ok(())
}

/// A stalled mirror costs minutes, not the job's whole 45.
///
/// The negative control for the checksum gate: a helper that verifies bytes it
/// waited forever for is no better than the bare `wget` it replaced. The
/// 0.5.118 CI failure was a fifteen-minute hang, not an error, and the fix
/// that worked there was a `timeout` -- the same shape `system-deps` uses on
/// its cold path.
///
/// Every assertion here is made against the INVOCATION line, never the file.
/// The first draft asserted `text.contains("--tries=")` over the whole file,
/// and mutation-testing caught it: deleting `--tries=5` from the wget call
/// left the comment block that explains `--tries=5` in place, and the gate
/// stayed green. These files document their own flags, so a whole-file search
/// is satisfied by prose ABOUT a retry rather than by a retry.
#[test]
fn every_download_in_the_cross_images_is_bounded_and_retried() -> Result<(), TestError> {
    for f in &cross_dockerfiles()? {
        let text = read(f)?;
        let mut wget_calls = 0usize;
        let mut apt_calls = 0usize;

        for line in text.lines() {
            if line.trim_start().starts_with('#') {
                continue;
            }

            // `wget -`, not `wget`: the apt line installs a PACKAGE called
            // wget, and matching the bare word would let that line answer for
            // a download it says nothing about.
            if line.contains("wget -") {
                wget_calls += 1;
                let w = line.find("wget -").ok_or("just matched")?;
                // `timeout` must precede wget to bound it. A `--timeout=`
                // flag bounds one stalled read inside wget; it does not bound
                // wget, and the fifteen-minute 0.5.118 hang was not an error.
                assert!(
                    matches!(line.find("timeout "), Some(t) if t < w),
                    "{f} runs wget without an outer `timeout`, so a host that \
                     accepts the connection and then trickles holds the \
                     release build until the job's timeout-minutes kills it \
                     with no useful message:\n  {}",
                    line.trim()
                );
                assert!(
                    line.contains("--tries="),
                    "{f} does not retry this download; a single dropped \
                     connection fails a build that has a public tag behind \
                     it:\n  {}",
                    line.trim()
                );
                assert!(
                    line.contains("--waitretry="),
                    "{f} retries this download without backing off, which \
                     turns one unavailable host into five requests in as many \
                     seconds and no more chance of success:\n  {}",
                    line.trim()
                );
            }

            if line.contains("apt-get ") {
                apt_calls += 1;
                assert!(
                    line.contains("Acquire::Retries"),
                    "{f} reaches the distribution archives without apt \
                     retries -- the archives are the host that hung for \
                     fifteen minutes on 2026-08-20:\n  {}",
                    line.trim()
                );
                assert!(
                    line.contains("timeout "),
                    "{f} reaches the distribution archives unbounded:\n  {}",
                    line.trim()
                );
            }
        }

        assert!(
            wget_calls > 0 && apt_calls > 0,
            "{f}: found {wget_calls} download(s) and {apt_calls} package \
             install(s); a step deleted rather than bounded builds the image \
             against something else"
        );
    }
    Ok(())
}

/// A failed fetch must not be quoted as a failed build.
///
/// THE defect from 0.5.120, stated as a property. Docker prints the whole
/// failing `RUN` instruction, so an instruction that both downloads and
/// compiles produces a message whose first command is `apt-get install` when
/// what actually failed was a `wget` forty lines later. Whoever reads it goes
/// looking at the package list.
///
/// Splitting them is the fix, and this is the gate that keeps them split.
#[test]
fn no_cross_image_instruction_mixes_a_download_with_a_build() -> Result<(), TestError> {
    // Commands that compile or link. If one of these shares an instruction
    // with a download, the log cannot say which half failed.
    const BUILD_COMMANDS: &[&str] = &["./configure", "make -j", "make install", "ar t "];
    let mut offenders = Vec::new();
    let mut scanned = 0usize;

    for f in &cross_dockerfiles()? {
        let text = read(f)?;
        for (line, instr) in dockerfile_instructions(&text) {
            if !instr.starts_with("RUN ") {
                continue;
            }
            scanned += 1;
            let downloads = instr.contains("fetch-pinned \"")
                || instr.contains("wget ")
                || instr.contains("curl ")
                || instr.contains("apt-get ");
            let builds = BUILD_COMMANDS.iter().any(|c| instr.contains(c));
            if downloads && builds {
                offenders.push(format!("{f}:{line}: {instr}"));
            }
        }
    }

    assert!(
        scanned > 0,
        "no RUN instructions were scanned; this gate is checking nothing"
    );
    assert!(
        offenders.is_empty(),
        "these RUN instructions both download and build. Docker quotes the \
         whole instruction when it fails, so the message names the first \
         command in the chain rather than the one that failed -- which is \
         exactly how the 0.5.120 release failure came to blame `apt-get` for \
         a `wget` that could not reach raw.githubusercontent.com. Put the \
         downloads in their own RUN.\n\n{}",
        offenders.join("\n")
    );
    Ok(())
}

/// Every package install in the release workflow is bounded by a timeout.
///
/// `release.yml` cannot adopt `system-deps`, and that part of the exclusion
/// recorded at the top of this file still holds: its builds run as root inside
/// pinned containers where the package set is multiarch and `actions/cache`
/// has no meaning. What did not survive contact with 0.5.120 is the idea that
/// the exclusion could simply wait. Bounding is available even where caching
/// is not, and a release fetch failing is strictly worse than a CI fetch
/// failing because the tag is already public by the time it happens.
#[test]
fn every_package_install_in_the_release_workflow_is_bounded() -> Result<(), TestError> {
    // Since 2026-11-16 the bounded wrapper lives in scripts/release-apt.sh,
    // which the release step sources, so both files are read.
    let workflow = read(".github/workflows/release.yml")?;
    let helper = read("scripts/release-apt.sh")?;
    assert!(
        workflow.contains(". scripts/release-apt.sh")
            && workflow.contains("apt_bounded 600 install"),
        "release.yml no longer installs anything through scripts/release-apt.sh; \
         if the dependency was deleted rather than bounded, the builds link \
         against whatever the container happens to carry"
    );
    let mut offenders = Vec::new();
    let mut apt_calls = 0usize;
    let lines = workflow
        .lines()
        .enumerate()
        .map(|(i, l)| ("release.yml", i, l))
        .chain(
            helper
                .lines()
                .enumerate()
                .map(|(i, l)| ("scripts/release-apt.sh", i, l)),
        );
    for (file, i, line) in lines {
        if line.trim_start().starts_with('#') || is_annotation(line) {
            continue;
        }
        // Every line that INVOKES apt-get, not only the ones naming a
        // subcommand. Mutation-testing caught the narrower version: the
        // bounded wrapper reads `timeout "$secs" apt-get ... "$@"`, so
        // deleting its `timeout` left a file whose only `apt-get install`
        // text was at a call site that goes through the wrapper, and the
        // gate stayed green while every install had become unbounded.
        //
        // `command -v apt-get` asks whether apt EXISTS. It reaches no
        // archive and cannot hang, so it is the one exemption.
        if !line.contains("apt-get ") || line.contains("command -v apt-get") {
            continue;
        }
        apt_calls += 1;
        if !line.contains("timeout ") || !line.contains("Acquire::Retries") {
            offenders.push(format!("{file}:{}: {}", i + 1, line.trim()));
        }
    }
    assert!(
        apt_calls > 0,
        "neither release.yml nor scripts/release-apt.sh runs apt-get; the \
         installs went some other way, unchecked by this gate"
    );
    assert!(
        offenders.is_empty(),
        "these release steps reach the distribution archives unbounded or \
         unretried. An \
         `apt-get install libpcap-dev` that hung for fifteen minutes is what \
         canceled the 0.5.118 CI run; the same call in a release job holds a \
         build that a public tag is waiting on. Wrap it:\n  timeout 600 \
         apt-get -o Acquire::Retries=5 install -y <pkgs>\n\n{}",
        offenders.join("\n")
    );
    Ok(())
}

/// Every direct download in the release workflow goes through the one
/// fetch rule, and its failure is named for what it was.
///
/// The bpf-linker tarball was verified against a recorded sha256 and fetched
/// with `curl --retry 5 --retry-delay 5`: about 25 s of retries. On
/// 2026-11-08 github.com answered release downloads with HTTP 504 for most of
/// an hour, and one dropped connection here fails a gnu build, and every gnu
/// artifact plus both packages ship from that job. It now runs
/// `scripts/fetch-pinned.sh` (CI-TOOL-DOWNLOAD-RESILIENCE), which verifies
/// the pin and retries for up to five minutes. No cache: a release runs on a
/// tag, a cache entry a tag run saves is readable only by that tag, and
/// nothing on `main` fetches bpf-linker, so a restore would always miss.
#[test]
fn every_direct_download_in_the_release_workflow_retries_and_is_checksummed()
-> Result<(), TestError> {
    let text = read(".github/workflows/release.yml")?;
    let mut offenders = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with('#') || is_annotation(line) {
            continue;
        }
        if line.contains("curl ") || line.contains("wget ") {
            offenders.push(format!("release.yml:{}: {}", i + 1, line.trim()));
        }
    }
    assert!(
        offenders.is_empty(),
        "these release downloads bypass scripts/fetch-pinned.sh, so they get \
         curl's own few seconds of retries instead of its five-minute \
         budget:\n{}",
        offenders.join("\n")
    );
    let fetches: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains("scripts/fetch-pinned.sh"))
        .collect();
    assert!(
        !fetches.is_empty(),
        "release.yml no longer fetches anything through scripts/fetch-pinned.sh; \
         if bpf-linker is now installed some other way, its bytes may be unchecked"
    );
    let call = text
        .find("bash scripts/fetch-pinned.sh")
        .map(|at| &text[at..text[at..].find("|| rc=$?").map_or(text.len(), |e| at + e)])
        .ok_or("release.yml runs no `bash scripts/fetch-pinned.sh ... || rc=$?`")?;
    assert!(
        call.contains("--sha256 \"${BPF_LINKER_SHA256}\""),
        "release.yml's fetch is not checked against BPF_LINKER_SHA256:\n{call}"
    );
    // Exit 3 is "the bytes do not match the pin", which a re-run cannot fix;
    // every other failure is the network's. The two messages must stay apart.
    assert!(
        text.contains("3) echo \"::error::FETCH corrupt, not a build failure")
            && text.contains("*) echo \"::error::FETCH failure, not a build failure"),
        "release.yml no longer tells a corrupt download (exit 3, do not re-run) \
         from a failed one (re-run)"
    );
    Ok(())
}

// ── Tool binaries: no release lookup at job time ─────────────────────────────
//
// CI-TRIVY-BINARY-LOOKUP-NETWORK. Docker run 46047562421 on main 6f717a557
// (2026-11-27) failed twice in "Scan the image for vulnerable OS packages".
// aquasecurity/trivy-action called aquasecurity/setup-trivy, whose binary
// cache missed (`Cache not found for input keys:
// trivy-binary-v0.70.0-Linux-X64`), so it ran Trivy's contrib/install.sh. That
// script resolves the release with `GET
// https://github.com/aquasecurity/trivy/releases/<tag>` and `Accept:
// application/json`; github.com answered 504, the log read `unable to find
// 'v0.70.0'`, and no scan ran. The DB was cached per day; the binary lookup
// was not. The checksum install.sh checks comes from the same release, so no
// pin in this repository ever named the bytes.
//
// The rule: a job gets its Trivy from `.github/actions/pinned-tool` (a fixed
// URL, a sha256 pinned in the repository and checked on a cache hit and a
// miss, by `scripts/fetch-pinned.sh`), and trivy-action runs with
// `skip-setup-trivy: true`, so it never installs one itself. No workflow or
// local action looks up a third-party tool's release at job time.
// tests/workflow_supply_chain_test.rs lists setup-trivy, setup-go and
// setup-node with the other actions that fetch their own tool, and requires
// the pinned-tool step in each job that runs one.

/// The action that scans the image, and the one it calls to install Trivy.
const TRIVY_ACTION: &str = "aquasecurity/trivy-action";
const SETUP_TRIVY: &str = "aquasecurity/setup-trivy";
/// The local action every pinned tool comes from.
const PINNED_TOOL: &str = "./.github/actions/pinned-tool";

/// Every `steps:` list in a workflow or composite action, each step as its
/// lines with comments dropped. One list is one job (or one action), so the
/// order of its steps is the order they run in.
fn step_lists(body: &str) -> Vec<Vec<String>> {
    let mut lists: Vec<Vec<String>> = Vec::new();
    // While inside a list: the indent of `steps:`, and of its items once seen.
    let mut open: Option<(usize, Option<usize>)> = None;
    for line in body.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if let Some((steps_indent, item_indent)) = open {
            let item = item_indent.unwrap_or(indent);
            // YAML lets the items sit at the key's own indent; anything else
            // at or left of the key ends the list.
            let inside = indent > steps_indent
                || (indent == steps_indent && item == steps_indent && trimmed.starts_with("- "));
            if inside {
                if item_indent.is_none() {
                    open = Some((steps_indent, Some(indent)));
                }
                if let Some(list) = lists.last_mut() {
                    if indent == item && trimmed.starts_with("- ") {
                        list.push(line.to_string());
                    } else if let Some(step) = list.last_mut() {
                        step.push('\n');
                        step.push_str(line);
                    }
                }
                continue;
            }
            open = None;
        }
        if trimmed == "steps:" {
            open = Some((indent, None));
            lists.push(Vec::new());
        }
    }
    lists
}

/// The action a step uses, without its `@ref`, or `None` for a `run:` step.
fn step_uses(step: &str) -> Option<&str> {
    step.lines().find_map(|l| {
        let t = l.trim_start().trim_start_matches("- ");
        let used = t.strip_prefix("uses:")?.trim();
        let used = used.split(" #").next().unwrap_or(used).trim();
        Some(used.split('@').next().unwrap_or(used))
    })
}

/// The value of one `with:` input of a step, quotes and comment removed.
fn step_input<'a>(step: &'a str, name: &str) -> Option<&'a str> {
    step.lines().find_map(|l| {
        let t = l.trim_start().trim_start_matches("- ");
        let v = t.strip_prefix(name)?.strip_prefix(':')?;
        let v = v.split(" #").next().unwrap_or(v).trim();
        Some(v.trim_matches(['\'', '"']))
    })
}

/// The repositories that are this one: a release lookup of our own latest
/// release is a reference by design (bench.yml measures against it, checked
/// against the release's own .sha256), not a pinned tool.
fn is_this_repository(repo: &str) -> bool {
    matches!(
        repo.trim_matches(['"', '\'']),
        "NormB/sipnab" | "$GITHUB_REPOSITORY" | "${GITHUB_REPOSITORY}" | "${{ github.repository }}"
    )
}

/// Why one step looks up a third-party tool's release at job time, or `None`.
///
/// A lookup is any request that asks GitHub which release a name means: a
/// release page or the releases API, `gh release`, or Trivy's install.sh,
/// which does the page lookup itself. A fixed `releases/download/<tag>/<file>`
/// URL is not a lookup; tests/workflow_supply_chain_test.rs holds that every
/// such download is checksum-checked.
fn release_lookup(step: &str) -> Option<String> {
    let code: String = step
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    if code.contains("contrib/install.sh") {
        return Some(
            "runs Trivy's contrib/install.sh, which looks up \
             github.com/aquasecurity/trivy/releases/<tag> at job time"
                .to_string(),
        );
    }
    for host in ["api.github.com/repos/", "github.com/", "gh api repos/"] {
        let mut rest = code.as_str();
        while let Some(at) = rest.find(host) {
            // `api.github.com/repos/` also contains `github.com/`; the path
            // after `github.com/` then starts with `repos/`, which the API
            // pass already judged.
            let path = &rest[at + host.len()..];
            rest = path;
            let mut parts = path.splitn(4, '/');
            let (Some(owner), Some(name), Some(kind)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if host == "github.com/" && owner == "repos" {
                continue;
            }
            if !kind.starts_with("releases") {
                continue;
            }
            let tail = parts.next().unwrap_or("");
            let kind_end = kind
                .find(|c: char| !c.is_ascii_alphanumeric())
                .unwrap_or(kind.len());
            if &kind[..kind_end] != "releases" {
                continue;
            }
            let fixed_download =
                host == "github.com/" && kind == "releases" && tail.starts_with("download/");
            let repo = format!("{owner}/{name}");
            if !fixed_download && !is_this_repository(&repo) {
                return Some(format!(
                    "looks up a release of {repo} through {host} at job time"
                ));
            }
        }
    }
    // `$(gh release ...)` and `(gh ...)` start the command after the bracket.
    let words: Vec<&str> = code
        .split_whitespace()
        .map(|w| w.rsplit(['(', '`']).next().unwrap_or(w))
        .collect();
    for (i, w) in words.iter().enumerate() {
        if *w != "gh" || words.get(i + 1) != Some(&"release") {
            continue;
        }
        let repo = words[i..]
            .iter()
            .take_while(|w| !w.ends_with(';') && **w != "&&" && **w != "|" && **w != "||")
            .zip(words[i + 1..].iter())
            .find(|(flag, _)| **flag == "-R" || **flag == "--repo")
            .map(|(_, r)| *r);
        match repo {
            Some(r) if is_this_repository(r) => {}
            Some(r) => return Some(format!("runs `gh release` against {r} at job time")),
            None => {
                return Some(
                    "runs `gh release` with no -R, so the repository it looks up is \
                     whatever the checkout's remote says"
                        .to_string(),
                );
            }
        }
    }
    None
}

/// Every reason one job's steps get Trivy other than through the one rule.
fn trivy_install_problems(steps: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let first = step.lines().next().unwrap_or("").trim();
        if let Some(why) = release_lookup(step) {
            out.push(format!("`{first}` {why}"));
        }
        if step.contains("aquasec/trivy") && !step.contains("aquasec/trivy@sha256:") {
            out.push(format!(
                "`{first}` runs the aquasec/trivy image by tag, not by digest: an unpinned binary"
            ));
        }
        match step_uses(step) {
            Some(SETUP_TRIVY) => out.push(format!(
                "`{first}` uses {SETUP_TRIVY}, which runs install.sh's release lookup on a \
                 cache miss and checks the binary against nothing this repository pins"
            )),
            Some(TRIVY_ACTION) => {
                if step_input(step, "skip-setup-trivy") != Some("true") {
                    out.push(format!(
                        "`{first}` lets {TRIVY_ACTION} install Trivy through {SETUP_TRIVY} \
                         (a release lookup on a cache miss, no pinned checksum); \
                         set `skip-setup-trivy: true`"
                    ));
                }
                if step_input(step, "version").is_some() {
                    out.push(format!(
                        "`{first}` passes `version:`, which {TRIVY_ACTION} ignores when it skips \
                         setup; the version scanned is TRIVY_VERSION in {PINNED_TOOL}"
                    ));
                }
                let pinned_before = steps[..i].iter().any(|s| {
                    step_uses(s) == Some(PINNED_TOOL) && step_input(s, "tool") == Some("trivy")
                });
                if !pinned_before {
                    out.push(format!(
                        "`{first}` runs whatever `trivy` is on PATH: no `uses: {PINNED_TOOL}` \
                         step with `tool: trivy` comes before it in this job"
                    ));
                }
            }
            _ => {}
        }
    }
    out
}

/// The pinned install, then the scan: what docker.yml does.
fn pinned_trivy_job(scan_with: &str) -> String {
    format!(
        "    steps:\n      - uses: actions/checkout@abc # v7\n      - name: Install the pinned Trivy\n        \
         uses: {PINNED_TOOL}\n        with:\n          tool: trivy\n      - name: Scan\n        \
         uses: {TRIVY_ACTION}@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0\n        \
         with:\n          image-ref: sipnab:smoke\n{scan_with}"
    )
}

/// One job's problems, from its YAML.
fn job_problems(yaml: &str) -> Vec<String> {
    step_lists(yaml)
        .iter()
        .flat_map(|s| trivy_install_problems(s))
        .collect()
}

/// The shapes the rule accepts: a pinned install before a scan that skips
/// setup, and steps that do not install Trivy at all.
#[test]
fn the_trivy_install_rule_accepts_the_pinned_install() {
    let skip = "          skip-setup-trivy: true\n";
    let cases: Vec<(&str, String)> = vec![
        ("pinned install, then skip", pinned_trivy_job(skip)),
        ("skip quoted with single quotes", pinned_trivy_job("          skip-setup-trivy: 'true'\n")),
        ("skip quoted with double quotes", pinned_trivy_job("          skip-setup-trivy: \"true\"\n")),
        ("skip with a trailing comment", pinned_trivy_job("          skip-setup-trivy: true # pinned-tool installs it\n")),
        ("skip after other inputs", pinned_trivy_job("          format: sarif\n          output: trivy.sarif\n          skip-setup-trivy: true\n")),
        ("a run step with no tool at all", "    steps:\n      - run: cargo build\n".to_string()),
        (
            "a fixed releases/download URL is not a lookup",
            "    steps:\n      - uses: ./.github/actions/pinned-download\n        with:\n          sha256: abc\n          url: https://github.com/aquasecurity/trivy/releases/download/v0.70.0/trivy_0.70.0_Linux-64bit.tar.gz\n".to_string(),
        ),
        (
            "our own latest release, as bench.yml reads it",
            "    steps:\n      - run: |\n          tag=$(gh release view -R \"$GITHUB_REPOSITORY\" --json tagName --jq .tagName)\n".to_string(),
        ),
        (
            "our own release page by name",
            "    steps:\n      - run: echo https://github.com/NormB/sipnab/releases/latest\n".to_string(),
        ),
        (
            "a lookup only in a comment",
            "    steps:\n      # was: bash ./trivy/contrib/install.sh -b bin v0.70.0\n      - run: trivy --version\n".to_string(),
        ),
        (
            "the image pinned by digest",
            format!("    steps:\n      - run: docker run --rm aquasec/trivy@sha256:{} image x\n", "a".repeat(64)),
        ),
        (
            "two jobs, each pinned",
            format!("jobs:\n  a:\n{}  b:\n{}", pinned_trivy_job(skip), pinned_trivy_job(skip)),
        ),
        (
            "a GitHub page that is not a release",
            "    steps:\n      - run: echo https://github.com/aquasecurity/trivy/issues/1\n".to_string(),
        ),
    ];
    assert!(
        cases.len() >= 12,
        "{} success cases; 12 is the floor",
        cases.len()
    );
    for (what, yaml) in &cases {
        let found = job_problems(yaml);
        assert!(found.is_empty(), "{what}: refused\n{yaml}\n{found:#?}");
    }
}

/// The shapes the rule refuses, each with the reason it names.
#[test]
fn the_trivy_install_rule_refuses_a_lookup_or_an_unpinned_binary() {
    let main_before = "    steps:\n      - name: Scan the image for vulnerable OS packages\n        uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0\n        with:\n          image-ref: sipnab:smoke\n";
    let cases: Vec<(&str, String, &str)> = vec![
        ("docker.yml on main 6f717a557: no skip", main_before.to_string(), "set `skip-setup-trivy: true`"),
        ("docker.yml on main 6f717a557: nothing pinned", main_before.to_string(), "whatever `trivy` is on PATH"),
        ("skip false", pinned_trivy_job("          skip-setup-trivy: false\n"), "set `skip-setup-trivy: true`"),
        ("skip yes is not true", pinned_trivy_job("          skip-setup-trivy: yes\n"), "set `skip-setup-trivy: true`"),
        ("pinned, no skip", pinned_trivy_job(""), "set `skip-setup-trivy: true`"),
        (
            "skip, but nothing pinned",
            format!("    steps:\n      - uses: {TRIVY_ACTION}@abc\n        with:\n          skip-setup-trivy: true\n"),
            "whatever `trivy` is on PATH",
        ),
        (
            "setup-trivy used directly",
            format!("    steps:\n      - uses: {SETUP_TRIVY}@3fb12ec12f41e471780db15c232d5dd185dcb514 # v0.2.6\n        with:\n          version: v0.70.0\n"),
            "uses aquasecurity/setup-trivy",
        ),
        (
            "install.sh run by hand",
            "    steps:\n      - run: bash ./trivy/contrib/install.sh -b bin -c setup-trivy v0.70.0\n".to_string(),
            "contrib/install.sh",
        ),
        (
            "the release page install.sh requests",
            "    steps:\n      - run: curl -H 'Accept: application/json' https://github.com/aquasecurity/trivy/releases/v0.70.0\n".to_string(),
            "looks up a release of aquasecurity/trivy",
        ),
        (
            "the latest release page",
            "    steps:\n      - run: curl -sI https://github.com/aquasecurity/trivy/releases/latest\n".to_string(),
            "looks up a release of aquasecurity/trivy",
        ),
        (
            "the releases API",
            "    steps:\n      - run: curl -s https://api.github.com/repos/aquasecurity/trivy/releases/latest\n".to_string(),
            "through api.github.com/repos/",
        ),
        (
            "gh api of the releases",
            "    steps:\n      - run: gh api repos/aquasecurity/trivy/releases/tags/v0.70.0 --jq .assets\n".to_string(),
            "through gh api repos/",
        ),
        (
            "gh release download of a third-party repo",
            "    steps:\n      - run: gh release download v0.70.0 -R aquasecurity/trivy -p '*Linux-64bit.tar.gz'\n".to_string(),
            "against aquasecurity/trivy",
        ),
        (
            "the image by tag",
            "    steps:\n      - run: docker run --rm aquasec/trivy:0.70.0 image sipnab:smoke\n".to_string(),
            "by tag, not by digest",
        ),
        (
            "a version input the skipped setup ignores",
            pinned_trivy_job("          skip-setup-trivy: true\n          version: v0.69.0\n"),
            "passes `version:`",
        ),
    ];
    assert!(
        cases.len() >= 12,
        "{} failure cases; 12 is the floor",
        cases.len()
    );
    for (what, yaml, reason) in &cases {
        let found = job_problems(yaml);
        assert!(
            found.iter().any(|p| p.contains(reason)),
            "{what}: not refused for `{reason}`\n{yaml}\nfound: {found:#?}"
        );
    }
}

/// Order, scope and parsing edges.
#[test]
fn the_trivy_install_rule_edges() {
    let skip = "          skip-setup-trivy: true\n";
    let scan = format!("      - uses: {TRIVY_ACTION}@abc\n        with:\n{skip}");
    let pin = format!("      - uses: {PINNED_TOOL}\n        with:\n          tool: trivy\n");
    // (what, yaml, expected number of problems)
    let cases: Vec<(&str, String, usize)> = vec![
        ("pin after the scan is too late", format!("    steps:\n{scan}{pin}"), 1),
        ("pin in another job does not count", format!("jobs:\n  a:\n    steps:\n{pin}  b:\n    steps:\n{scan}"), 1),
        (
            "pinned-tool for another tool does not count",
            format!("    steps:\n      - uses: {PINNED_TOOL}\n        with:\n          tool: cosign\n{scan}"),
            1,
        ),
        ("a pinned-download of trivy is not pinned-tool", format!("    steps:\n      - uses: ./.github/actions/pinned-download\n        with:\n          name: trivy\n{scan}"), 1),
        ("two scans after one pin", format!("    steps:\n{pin}{scan}{scan}"), 0),
        ("two scans, no pin, one problem each", format!("    steps:\n{scan}{scan}"), 2),
        ("composite action steps", format!("runs:\n  using: composite\n  steps:\n{pin}{scan}"), 0),
        ("a step whose first key is name", format!("    steps:\n{pin}      - name: Scan\n        uses: {TRIVY_ACTION}@abc\n        with:\n{skip}"), 0),
        ("an empty steps list", "    steps:\n  other: 1\n".to_string(), 0),
        ("no steps at all", "name: x\non: push\n".to_string(), 0),
        ("both a lookup and no skip in one step", format!("    steps:\n{pin}      - uses: {TRIVY_ACTION}@abc\n        env:\n          X: https://github.com/aquasecurity/trivy/releases/latest\n"), 2),
        ("gh release with no -R", "    steps:\n      - run: gh release view --json tagName\n".to_string(), 1),
        ("gh release after a chained command uses its own -R", "    steps:\n      - run: git fetch -R x && gh release view -R \"$GITHUB_REPOSITORY\"\n".to_string(), 0),
        ("a commented-out skip does not count", format!("    steps:\n{pin}      - uses: {TRIVY_ACTION}@abc\n        with:\n          # skip-setup-trivy: true\n          image-ref: x\n"), 1),
    ];
    assert!(
        cases.len() >= 12,
        "{} edge cases; 12 is the floor",
        cases.len()
    );
    for (what, yaml, want) in &cases {
        let found = job_problems(yaml);
        assert_eq!(found.len(), *want, "{what}:\n{yaml}\nfound: {found:#?}");
    }
}

/// Every workflow and local action gets Trivy through the one rule, and no
/// step looks up a third-party tool's release at job time.
#[test]
fn no_job_installs_trivy_through_a_release_lookup() -> Result<(), TestError> {
    let mut files: Vec<(String, String)> = Vec::new();
    for dir in [".github/workflows", ".github/actions"] {
        let dir =
            test_prereq::required("tracked-file", test_prereq::path_exists(&repo().join(dir)))?;
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            let path = if path.is_dir() {
                path.join("action.yml")
            } else {
                path
            };
            if path.extension().and_then(|e| e.to_str()) != Some("yml") || !path.exists() {
                continue;
            }
            let rel = path
                .strip_prefix(repo())
                .unwrap_or(&path)
                .display()
                .to_string();
            files.push((rel, std::fs::read_to_string(&path)?));
        }
    }
    files.sort();
    let mut scans = 0usize;
    let mut found = Vec::new();
    for (name, body) in &files {
        for steps in step_lists(body) {
            scans += steps
                .iter()
                .filter(|s| step_uses(s) == Some(TRIVY_ACTION))
                .count();
            for p in trivy_install_problems(&steps) {
                found.push(format!("{name}: {p}"));
            }
        }
    }
    assert!(
        files.iter().any(|(n, _)| n.ends_with("docker.yml")) && scans > 0,
        "no {TRIVY_ACTION} step found in {} files; docker.yml scans the image, so the scan stopped matching",
        files.len()
    );
    assert!(
        found.is_empty(),
        "these steps can fail on a GitHub outage, or run a Trivy no pin in this repository \
         names (CI-TRIVY-BINARY-LOOKUP-NETWORK). Install it first with\n  - uses: {PINNED_TOOL}\n    \
         with:\n      tool: trivy\nand give {TRIVY_ACTION} `skip-setup-trivy: true`:\n  {}",
        found.join("\n  ")
    );
    Ok(())
}
