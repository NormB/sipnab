// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Guards documentation against drift: every `--flag` README.md advertises
//! must actually exist in the CLI (clap) definition.
//!
//! Regression context: README once listed `--codec-asym`, `--ptime-asym`,
//! `--payload-asym`, `--duration-asym`, and `--late-media` as standalone
//! flags, but they are `--filter` DSL aliases only.
//!
//! Beyond flag drift, this crate also pins other doc-vs-reality contracts:
//! `--mcp` examples must pass `-N`/`--no-tui`, the Code of Conduct must keep
//! a working enforcement contact, the man page must match the crate version
//! and license, "current version" markers in install/benchmark docs must
//! match Cargo.toml, and the benchmark tables must stay identical between
//! the wiki source and the website copy. Gated on the `native` feature
//! because it introspects the real clap `Cli`.
#![cfg(feature = "native")]

#[path = "../src/test_scratch.rs"]
mod test_scratch;

use clap::CommandFactory;
use std::collections::BTreeSet;

#[path = "support/cli_flags.rs"]
mod cli_flags;
#[path = "support/howto_parts.rs"]
mod howto_parts;
#[path = "support/markdown.rs"]
mod markdown;

use markdown::tracked;
#[path = "support/mcp_reference.rs"]
mod mcp_reference;
#[path = "support/tool_counts.rs"]
mod tool_counts;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// Long flags mentioned in the docs that belong to OTHER tools (cargo, docker,
/// apt, editcap, systemctl, voipmonitor, `claude mcp add`), not to sipnab —
/// each scoped to the exact doc label(s) where it legitimately appears.
///
/// Scoping (rather than a flat global allowlist) keeps a foreign name from
/// masking a real sipnab-flag typo in an unrelated doc: e.g. `--target` is a
/// cargo/xcode flag excused only in the build/install docs, so a stray
/// `--target` written as if it were a sipnab flag in `docs/cli-reference.md`
/// would still fail this guard instead of being silently whitelisted. The
/// label is the first element of each `docs` tuple in `readme_long_flags_exist_in_cli`.
const FOREIGN_FLAGS: &[(&str, &[&str])] = &[
    // The commit-message rule (class I) names `git interpret-trailers --parse`
    // and `--no-divider`.
    (
        "parse",
        &[
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "no-divider",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // "Every platform's crates before the suite" names cargo's `--offline`
    // and `--target`.
    (
        "offline",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "target",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // "A job no runner took" names `scripts/rerun-not-acquired.py --run-id`
    // and `--apply`.
    (
        "run-id",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "apply",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // "The release train" names `scripts/release-train.py --retry-post`.
    (
        "retry-post",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // "Before the tag" (RELEASE-TRAIN-TAG-RACE) names
    // `scripts/release-train.py --proof-wait`, `scripts/tag-push-proof.py
    // --ready` and git's `checkout --detach`.
    (
        "proof-wait",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "ready",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "detach",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // "Advertising a release" names `scripts/pages-live.py verify --enforce`.
    (
        "enforce",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // The same section names `scripts/pages-live.py verify --artifact` and
    // `scripts/verify-site-advertises.sh --classify`.
    (
        "artifact",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "classify",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // "After a merge of main" names `scripts/check-changelog-merge.py --base`.
    (
        "base",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // "After the release" runs `scripts/post-release.py run --host`.
    (
        "host",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // "After the release" names `gh workflow run pages.yml --ref main`, the
    // deploy scripts/post-release.py dispatches.
    (
        "ref",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // The release how-to runs scripts/release-records.py (`--dest`,
    // `--ceiling-line`, `--uprobe-row`) and `gh release edit --prerelease`.
    (
        "ceiling-line",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "uprobe-row",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "dest",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "prerelease",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // The mutual-TLS how-to shows curl presenting a client certificate:
    // curl's `--cacert`, `--cert`, `--key` and `--data-binary`.
    ("cacert", &["docs/mtls.md", "website/content/docs/mtls.md"]),
    ("cert", &["docs/mtls.md", "website/content/docs/mtls.md"]),
    ("key", &["docs/mtls.md", "website/content/docs/mtls.md"]),
    (
        "data-binary",
        &["docs/mtls.md", "website/content/docs/mtls.md"],
    ),
    // The error-message reference quotes sipnab's messages exactly, and some
    // of them name another program's flags: cargo's `--features` ("rebuild
    // with --features mcp-http"), and eCapture's `--libssl` and `--pid` in
    // the keylog guidance that `--uprobe-list` and the TLS checks print.
    (
        "features",
        &["docs/errors.md", "website/content/docs/errors.md"],
    ),
    (
        "libssl",
        &["docs/errors.md", "website/content/docs/errors.md"],
    ),
    ("pid", &["docs/errors.md", "website/content/docs/errors.md"]),
    // The output-formats page shows the pcapng repair script's own options
    // and quotes sipnab's "rebuild with --features vcon" message (cargo's).
    (
        "dry-run",
        &[
            "docs/output-formats.md",
            "website/content/docs/output-formats.md",
        ],
    ),
    (
        "force",
        &[
            "docs/output-formats.md",
            "website/content/docs/output-formats.md",
        ],
    ),
    (
        "no-backup",
        &[
            "docs/output-formats.md",
            "website/content/docs/output-formats.md",
        ],
    ),
    (
        "features",
        &[
            "docs/output-formats.md",
            "website/content/docs/output-formats.md",
        ],
    ),
    // The estate guide runs its example client, whose options are `--node`
    // and `--call-id`.
    (
        "node",
        &["docs/mcp-estate.md", "website/content/docs/mcp-estate.md"],
    ),
    (
        "call-id",
        &["docs/mcp-estate.md", "website/content/docs/mcp-estate.md"],
    ),
    // The MCP design notes say why no CI job runs the MCP Inspector's
    // `inspector --cli ... --strict` check: the Inspector's flags.
    (
        "cli",
        &[
            "docs/internals/mcp.md",
            "website/content/docs/internals/mcp.md",
        ],
    ),
    (
        "strict",
        &[
            "docs/internals/mcp.md",
            "website/content/docs/internals/mcp.md",
        ],
    ),
    // The operator guide notes name the SBOM build, `cargo cyclonedx`
    // with `--features full,bpf`: cargo's flag.
    (
        "features",
        &[
            "docs/internals/operator-guide-notes.md",
            "website/content/docs/internals/operator-guide-notes.md",
        ],
    ),
    // The release section's note on the CLI reference's Since column:
    // `scripts/flag-since.py --write` rewrites the column after a release is
    // tagged, and `git fetch --tags` brings the tags the script reads. The
    // script's flag and git's, not sipnab's.
    (
        "write",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "tags",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            // git's `fetch --tags`, which the stability page's comparison
            // of two releases needs in an older clone.
            "docs/stability.md",
            "website/content/docs/stability.md",
        ],
    ),
    // scripts/contract-diff.py's `--kind openapi|schema`, which the
    // stability page runs: the script's flag, not sipnab's.
    (
        "kind",
        &["docs/stability.md", "website/content/docs/stability.md"],
    ),
    // `cargo clippy --no-default-features --lib -- -D warnings`, the
    // no-feature lint that CI and pre-push run: cargo's flag, not sipnab's.
    (
        "lib",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            // The regeneration command for .config/implies-no-tui.txt,
            // `cargo test --features full --lib -- the_implies_no_tui_file`.
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    // `dmesg --follow`, which derive-seccomp-allowlist.sh streams the kernel
    // log with when no audit daemon is connected.
    (
        "follow",
        &[
            "docs/least-privilege.md",
            "website/content/docs/least-privilege.md",
        ],
    ),
    // The feature-matrix entry: `scripts/check-feature-matrix.py --group I
    // --pool P` runs one group. The script's flags, not sipnab's.
    (
        "group",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "pool",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // The rows the pre-push hook lints: `scripts/check-feature-matrix.py
    // --hook-rows` prints them and `--lint-row FEATURES` runs one. The
    // script's flags, not sipnab's.
    (
        "hook-rows",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "lint-row",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    // PREPUSH-LINTS-3-OF-22-FEATURE-ROWS: `--push-rows` reads one pre-push
    // line and prints the rows that push lints. The script's flag, not sipnab's.
    (
        "push-rows",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    // The section on the suite in shards: `scripts/parallel-tests.py
    // --shard-index I --shard-count N` runs one shard, which hands cargo
    // `--test NAME` per target, and shard 0 `--lib --bins` and a `--doc` run.
    // The script's flags and cargo's, not sipnab's.
    (
        "bins",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // testing.md's nextest section names the same `--doc` run.
    (
        "doc",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    // `scripts/pin-gates.py --allow-untracked`, and `heavy-run --quick`, the
    // shared build host's queue the testing page says to run it through.
    // Flags of a repository script and of a host tool, not sipnab's.
    (
        "allow-untracked",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "quick",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    // `scripts/pin-gates.py --hook` and `--source-gates`, the testing page's
    // "The pre-check, before the hook". Flags of a repository script.
    (
        "hook",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "message",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "source-gates",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // `scripts/pin-gates.py --script-tests --shard I/N [--budget S]`, the
    // testing page's "The script tests in shards". Flags of a repository
    // script, not sipnab's.
    (
        "script-tests",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "shard",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "budget",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    // `scripts/hook-steps.py --runs N`, `--mean N` and `--log FILE`, in the
    // testing page's "Where a hook run spent its time". Flags of a
    // repository script, not sipnab's.
    (
        "runs",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "mean",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "log",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    // The suite runs as `cargo nextest run --profile suite`, and
    // `SIPNAB_TEST_JOBS` becomes nextest's `--test-threads`
    // (TEST-DEADLINE-NEXTEST-SIPNAB). nextest's flags, not sipnab's.
    (
        "profile",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "test-threads",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "test",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "shard-index",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "shard-count",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // `git commit --amend -S --no-edit` and
    // `git rebase --exec 'git commit --amend --no-edit -S' <base>`: how the
    // contributing guide and the build page say to re-sign a commit the
    // pre-push commit-signature gate refused. git's flags, not sipnab's.
    (
        "amend",
        &[
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "exec",
        &[
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "no-edit",
        &[
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // `scripts/clean-stale.py --apply --root <DIR> --min-age-days <N>
    // --reclaim-build-cache --disk-floor-gb <N>`, named by the stray-files
    // post-mortem: the cleaner's flags, not sipnab's.
    (
        "apply",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
            // `scripts/check-line-drift.py --apply`, the citation fixer the
            // cite-a-line walkthrough tells a contributor to run.
            "docs/internals/walkthroughs.md",
            "website/content/docs/internals/walkthroughs.md",
        ],
    ),
    (
        "root",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
        ],
    ),
    (
        "min-age-days",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
        ],
    ),
    (
        "reclaim-build-cache",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
        ],
    ),
    (
        "disk-floor-gb",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
        ],
    ),
    // `cargo test --features full --test <NAME> -- --test-threads=1`, named
    // by the MCP field-cap post-mortem. The test harness's flag; `--features`
    // and `--test` are scoped to the same page in their entries below.
    (
        "test-threads",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
        ],
    ),
    // `cargo install sipnab --features full`, the features page's
    // packaging list. cargo's flag.
    ("features", &["website/content/features.md"]),
    // `scripts/fetch-vcon-datasets.py --pins <FILE>`, named by the testing
    // page's "The corrected copy": which pins files the dataset fetch script
    // reads. The script's flag, not sipnab's.
    (
        "pins",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    // `curl --cacert <FILE>`, named by the REST API page's "API TLS" section,
    // the MCP page's "MCP TLS" and the metrics page's "Metrics TLS": how a
    // client trusts the CA behind `--api-tls-cert`, `--mcp-tls-cert` and
    // `--metrics-tls-cert`, and by the vCon page's "Name the chain by URL",
    // which fetches a published certificate chain back the way a reader
    // does. curl's flag, not sipnab's.
    (
        "cacert",
        &[
            // The fleet center how-to's `curl` heartbeat and members read.
            "docs/fleet.md",
            "website/content/docs/fleet.md",
            "docs/vcon.md",
            "website/content/docs/vcon.md",
            "docs/auth.md",
            "website/content/docs/auth.md",
            "docs/troubleshooting.md",
            "website/content/docs/troubleshooting.md",
            "docs/rest-api.md",
            "website/content/docs/api.md",
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "docs/prometheus-metrics.md",
            "website/content/docs/metrics.md",
        ],
    ),
    // `llvm-symbolizer --obj` and `dwarfdump --uuid`, named by the
    // troubleshooting page's "Send us a crash report", which shows how to
    // resolve a report's frames against the published symbol file.
    (
        "obj",
        &[
            "docs/troubleshooting.md",
            "website/content/docs/troubleshooting.md",
        ],
    ),
    // Also named by the release page's "Symbol files" section, for what the
    // `symbol-split` CI job checks on macOS.
    (
        "uuid",
        &[
            "docs/troubleshooting.md",
            "website/content/docs/troubleshooting.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // `cargo build --locked` and rustc's `--remap-path-prefix`, named by the
    // release page's "Reproducible builds" section: how the release build
    // holds its lockfile and keeps builder paths out of the binary. Cargo's
    // and rustc's flags, not sipnab's.
    // testing.md also names `cargo install cargo-nextest --locked --version
    // <pin>`, the command the hook's prerequisite check prints.
    (
        "locked",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "remap-path-prefix",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // `scripts/split-debuginfo.sh --cargo-config <target>` and
    // `--rustflags <target>`, named by the release page's "Symbol files"
    // section: the modes that print the flags the release build needs.
    // The script's flags, not sipnab's.
    (
        "cargo-config",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "rustflags",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // TypeScript's `tsc --noEmit`, named by the MCP deployment page's "Drive it
    // from TypeScript" section for how CI type-checks
    // clients/typescript/sipnab-mcp.ts. The compiler's flag, not sipnab's.
    (
        "noEmit",
        &["docs/mcp-deploy.md", "website/content/docs/mcp-deploy.md"],
    ),
    // restic's and Docker's, named by the Archives section, which ranks
    // sipnab's archive password sources against the tools operators already
    // know (`restic --password-command`, `docker login --password-stdin`).
    // Neither is a sipnab flag, and saying where a convention comes from must
    // not turn it into one.
    (
        "password-command",
        &["docs/cli-reference.md", "website/content/docs/cli.md"],
    ),
    (
        "password-stdin",
        &["docs/cli-reference.md", "website/content/docs/cli.md"],
    ),
    // `scripts/verify-bpf-load.sh`'s, named by the uprobe page's section on the
    // half the suite cannot reach. `--classify` is that script's mode for
    // judging a run's output without performing one -- the split that makes the
    // verdict testable. It is not a sipnab flag, and documenting the manual
    // verification must not turn it into one.
    (
        "classify",
        &[
            "docs/internals/uprobe-capture.md",
            "website/content/docs/internals/uprobe-capture.md",
        ],
    ),
    // jq's, named by the command-line triage tutorial. `--arg id "$CALL_ID"`
    // hands the shell variable to the jq program as `$id` rather than pasting
    // it into the program text. It is a jq flag, not a sipnab one.
    // The site mirror carries the same command, so it carries the exemption.
    (
        "arg",
        &[
            "docs/first-cli-triage.md",
            "website/content/docs/first-cli-triage.md",
        ],
    ),
    // sudo's, named by the REST API page's live-capture step.
    // `--preserve-env=SIPNAB_API_KEY` passes the key through sudo's cleared
    // environment, so the key never has to go on sipnab's command line where
    // `ps` shows it. It is a sudo flag, not a sipnab one.
    (
        "preserve-env",
        &["docs/rest-api.md", "website/content/docs/api.md"],
    ),
    // curl's, named by the REST API page's `POST /v1/vcon/validate` example.
    // `--data-binary` sends the JSON container's bytes exactly. It is a curl
    // flag, not a sipnab one, and documenting how to POST a container must not
    // turn it into one.
    (
        "data-binary",
        &[
            "docs/rest-api.md",
            "website/content/docs/api.md",
            // The fleet center how-to POSTs a heartbeat file with curl.
            "docs/fleet.md",
            "website/content/docs/fleet.md",
        ],
    ),
    // `cargo llvm-cov`'s, named by the coverage note that documents the CI
    // gate and the local rehearsal of it. `--fail-under-lines` is the floor
    // the workflow enforces and `--skip` names the two test groups the
    // instrumented run cannot host. Neither is a sipnab flag, and documenting
    // the gate must not turn them into one.
    (
        "fail-under-lines",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "skip",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // `cargo llvm-cov --branch` and `report --json --summary-only`, and
    // `scripts/branch-coverage.py --floor`, named by the release page's
    // "Branch coverage" section. cargo-llvm-cov's flags and the script's,
    // not sipnab's.
    (
        "branch",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "summary-only",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "floor",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // The MCP Inspector's, named by the schema-lint section of the MCP page.
    // `--strict` is a flag of `@modelcontextprotocol/inspector --cli`, not of
    // sipnab, and documenting how to lint sipnab's advertised schemas must not
    // turn it into one.
    ("strict", &["docs/mcp.md", "website/content/docs/mcp.md"]),
    // `tfps_ctl`'s, named by the `[tfps] db` row because that is exactly what
    // the key becomes: sipnab passes it through as `--db PATH` on every call
    // to the toll-fraud prevention peer. It is not a sipnab flag and must not
    // become one by being documented here.
    (
        "db",
        &["docs/config-reference.md", "website/content/docs/config.md"],
    ),
    // cargo's, quoted by the post-mortems that describe a gate or a build.
    // `--all-features`, `--all-targets`, `--workspace`, `--features`, `--fix`
    // and `--test` are cargo's; `--preserve` is `cp`'s, named while explaining
    // which spellings are GNU-only. Scoped per page, so the same name written
    // as if it were a sipnab flag anywhere else still fails.
    (
        "all-features",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
            "docs/uprobe-walkthrough.md",
            "website/content/docs/uprobe-walkthrough.md",
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    // cargo's too: the runnable-examples page builds sipnab and its examples
    // (`cargo build --all-features --bins --examples`) the way CI's Build step
    // does before the smoke run, and runs one with `cargo run --example`.
    (
        "bins",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "examples",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "example",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    // The operator-task programs' own options, which the runnable-examples
    // page documents: `--sipnab` names the sipnab binary a program runs, and
    // `--ttl` is how long `scanner_ban.py` asks TFPS to hold a ban (it
    // becomes `ttl_secs` in `POST /v1/tfps/ban`). Neither is a sipnab flag.
    (
        "sipnab",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "ttl",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    // `vcon_validate.py --schema` names the schema file the program reads;
    // the runnable-examples page passes it so the path it prints is relative.
    (
        "schema",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    // Not a flag: the tail of a real base64url `content_hash` in the
    // container docs/vcon.md shows in full. The digest happens to hold two
    // hyphens in a row, and the text after them reads like a long flag.
    (
        "zsLkac2IZWwJw3N-OOF0St7v9OypVrWg",
        &["docs/vcon.md", "website/content/docs/vcon.md"],
    ),
    // More of the example programs' own options, which the runnable-examples
    // page shows in the commands that try each program: `leg_correlate.py`
    // takes `--key-file`, `--proxy` and `--relay`, and `customer_export.py`
    // takes `--out`. None is a sipnab flag.
    (
        "key-file",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "proxy",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "relay",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "out",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    // The AI-task programs' own options (EX7): `--url` and `--token-file`
    // point `agent_triage.py` at a sipnab serving MCP over HTTP and at the
    // token it presents, `--file-root` and `--name` are where
    // `evidence_handoff.py` has sipnab write the package (it passes the root
    // on as `--mcp-file-root`), and `--max-bytes` is the budget
    // `aggregate_for_model.py` cuts its JSON to. None is a sipnab flag.
    (
        "url",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "token-file",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "file-root",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "name",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "max-bytes",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    (
        "all-targets",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
        ],
    ),
    (
        "workspace",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
        ],
    ),
    (
        "fix",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
            // `scripts/check-rustfmt.sh --fix`, the formatter's apply mode.
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    // ~/Development/bin/heavy-run's `--release-window`, the shared host's
    // release window, which the release flow opens and closes.
    (
        "release-window",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // scripts/tag-push-proof.py's `--tag-ci <commit>`, which prints the tag
    // CI gate's verdict on one commit without pushing.
    (
        "tag-ci",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // `cargo test --lib ... -- --ignored --nocapture`, the command that
    // records crossterm's events in "Updating code adapted from other projects".
    (
        "lib",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    (
        "ignored",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    (
        "nocapture",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // git's `rebase --signoff`, with which the contributing guide's section
    // "Signing off commits" adds the DCO line to every commit of a branch.
    (
        "signoff",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // git's `commit --amend --reset-author`, with which "Signing off commits"
    // moves a commit's author email to the GitHub noreply address.
    (
        "reset-author",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // git's `--no-verify`, which skips the commit-msg hook: the pre-push
    // message gate exists for a commit made that way.
    (
        "no-verify",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // cargo's `update --manifest-path fuzz/Cargo.toml -p <crate>@<v> --precise
    // <v>`, with which the contributing guide aligns fuzz/Cargo.lock to
    // Cargo.lock (scripts/check-lockfile-drift.py prints the same command).
    // `git push origin --delete <branch>`, in the guide's section on pushes
    // that only delete refs.
    (
        "delete",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    (
        "manifest-path",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    (
        "precise",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // git's `rev-parse --git-common-dir`, which names the directory every
    // worktree's pass stamps share.
    (
        "git-common-dir",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // `rustup toolchain install ... --component rustfmt`, the command that
    // installs the pinned rustfmt the format gate runs.
    (
        "component",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // `--features` and `--test` are cargo's in the contributor walkthroughs
    // too: `SIPNAB_BLESS_YANG=1 cargo test --features full --test
    // yang_module_test` is the one command that regenerates the YANG module,
    // so the finding-kind checklist cannot state the step without them.
    (
        "features",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
            "website/content/notes/the-tool-list-that-promised-what-the-build-lacked.md",
            "docs/internals/walkthroughs.md",
            "website/content/docs/internals/walkthroughs.md",
        ],
    ),
    // `--test` is cargo's: `SIPNAB_BLESS_OPENAPI=1 cargo test --features full
    // --test openapi_contract_test` is the one command that regenerates
    // `website/static/openapi.json`, and the walkthrough that adds a REST
    // route names it.
    (
        "test",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
            "docs/internals/walkthroughs.md",
            "website/content/docs/internals/walkthroughs.md",
        ],
    ),
    // `--lib` is cargo's: `SIPNAB_SETTINGS_APPLY=1 cargo test --features full
    // --lib settings` is the one command that rewrites the reference rows the
    // settings table owns, so the add-a-flag walkthrough names it.
    (
        "lib",
        &[
            "docs/internals/walkthroughs.md",
            "website/content/docs/internals/walkthroughs.md",
        ],
    ),
    // git's. Its ancestry check with `--is-ancestor` is how the cite-a-line
    // walkthrough checks that a pinned commit is on `main`.
    (
        "is-ancestor",
        &[
            "docs/internals/walkthroughs.md",
            "website/content/docs/internals/walkthroughs.md",
        ],
    ),
    // pyang's. `pyang --check-update-from` is the check that holds a new
    // revision of the YANG module to the published one (RFC 7950 section 11),
    // and the contributing guide, the build page and the contributor
    // walkthroughs name it when they say what the YANG gate runs.
    (
        "check-update-from",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            "docs/internals/walkthroughs.md",
            "website/content/docs/internals/walkthroughs.md",
        ],
    ),
    // `--yes` is npx's. The REST reference shows `npx --yes @redocly/cli` for
    // rendering and linting the published OpenAPI document; without `--yes`
    // the command stops on an interactive install prompt, so dropping it to
    // satisfy this gate would leave a fence that does not run unattended.
    ("yes", &["docs/rest-api.md", "website/content/docs/api.md"]),
    // curl's `--next`, in the early-refusal check of the REST API page: it
    // sends a second request on the same connection.
    ("next", &["docs/rest-api.md", "website/content/docs/api.md"]),
    (
        "preserve",
        &[
            "docs/internals/postmortems.md",
            "website/content/docs/internals/postmortems.md",
        ],
    ),
    // `--release` is cargo's. The uprobe walkthrough shows
    // `SIPNAB_BPF_REQUIRED=1 cargo build --release --features bpf`, which is
    // the build that carries the kernel programs rather than the placeholder,
    // so the page cannot state the rule without naming cargo's flag.
    (
        "release",
        &[
            "docs/uprobe-walkthrough.md",
            "website/content/docs/uprobe-walkthrough.md",
        ],
    ),
    // `--git` is cargo's. The build-and-release page carries the
    // `cargo install --git ... --tag` line the site-build gate prints when zola
    // is missing, because Zola publishes no aarch64 Linux binary and building
    // one is the only way to get it on such a machine.
    (
        "git",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // `--require-hashes` is pip's. The runnable-examples page installs the
    // clients' test dependencies the way CI does, from a requirements file
    // pinned by hash, so the documented command and CI's cannot drift apart.
    (
        "require-hashes",
        &[
            "docs/client-examples.md",
            "website/content/docs/examples.md",
        ],
    ),
    // `--audio` belongs to `clients/python/vcon_view.py`, the small reader the
    // capture-stack page uses to extract a stored container's WAV. It is a
    // harness client rather than sipnab, and naming it here is what keeps this
    // gate from reading every tool a page demonstrates as sipnab's own.
    (
        "audio",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
        ],
    ),
    // rtpengine's own flags. The capture-stack page shows how to start the
    // relay, and a media relay is not sipnab -- `--interface`, `--listen-ng`
    // and the port range are its command line, and `--homer*` is how it
    // mirrors the ng control plane where a separate sipnab can read it.
    // Scoped to the one page that stands the relay up.
    (
        "interface",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
        ],
    ),
    (
        "listen-ng",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
        ],
    ),
    (
        "port-min",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
        ],
    ),
    (
        "port-max",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
        ],
    ),
    (
        "homer",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
        ],
    ),
    (
        "homer-protocol",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
        ],
    ),
    (
        "homer-enable-ng",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
        ],
    ),
    // `--data-binary` is curl's. The cookbook and the vCon page pipe a
    // container straight into a conserver, and `--data-binary @-` is what
    // makes that a single runnable line rather than a file dance. Scoped to
    // the pages that show the POST.
    (
        "data-binary",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
            "docs/examples.md",
            "website/content/docs/cookbook.md",
        ],
    ),
    // `--example` is cargo's. The vCon page points at the committed
    // `export_vcon` example because a program that compiles with the tree
    // cannot drift from the API the way a fragment on a page can.
    ("example", &["docs/vcon.md", "website/content/docs/vcon.md"]),
    // `--keylogfile` is eCapture's, not sipnab's, and BOTH pages that name it
    // are legitimate: the cookbook's §7e tells the reader to run
    // `ecapture tls -m keylog --keylogfile=...` on the SIP host to lift secrets
    // out of a daemon that cannot be restarted, and the CLI reference names it
    // so the `--keylog-fd` example is a runnable whole. Scoped to those four
    // files: written anywhere else it would read as a sipnab flag and must
    // still fail this guard.
    // `--features` is cargo's, not sipnab's. The CLI reference names it because
    // the `bpf` backend needs a build that carries it, and a reader told to use
    // `--uprobe-backend bpf` has to know what produces such a binary. Scoped to
    // the two CLI pages: written anywhere else it would read as a sipnab flag
    // and must still fail this guard.
    (
        "features",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
            "docs/uprobe-walkthrough.md",
            "website/content/docs/uprobe-walkthrough.md",
            "docs/cli-reference.md",
            "website/content/docs/cli.md",
            // The plugins page tells a reader to BUILD a plugin, so the whole
            // cargo invocation has to be runnable as written.
            "docs/plugins.md",
            "website/content/docs/plugins.md",
            // The troubleshooting page answers "sipnab refuses --export-vcon"
            // with the cargo line that produces a binary carrying it. A remedy
            // a reader cannot run is not a remedy.
            "docs/troubleshooting.md",
            "website/content/docs/troubleshooting.md",
            // The TLS chooser names `--features bpf` because the method
            // "Plaintext and the peer address" needs a build that carries it,
            // exactly as the CLI reference does.
            "docs/tls-capture.md",
            "website/content/docs/tls-capture.md",
            // The library page's worked-examples section gives the cargo
            // invocations that RUN examples/*.rs. A library consumer builds
            // against this crate, so `--features native` is the one thing
            // between them and a compile error.
            "docs/library.md",
            "website/content/docs/library.md",
            // `vcon` is NON-DEFAULT, so a reader following the walkthrough has
            // no export at all without naming it. The whole point of the page
            // is a runnable sequence, and a stock binary silently lacking the
            // flag is the first thing that would stop them.
            "docs/vcon.md",
            "website/content/docs/vcon.md",
        ],
    ),
    // `--homer` and `--homer-enable-ng` are RTPENGINE's, named on the pages
    // that tell an operator how to configure a relay. They have to be written
    // as flags because the reader types them into rtpengine's config, and they
    // must never be mistaken for sipnab's own -- scoped to those four pages
    // (two sources and their generated mirrors), so the same spelling anywhere
    // else still fails this guard.
    (
        "homer",
        &[
            "docs/rtpengine.md",
            "website/content/docs/rtpengine.md",
            "docs/internals/rtpengine-control-plane.md",
            "website/content/docs/internals/rtpengine-control-plane.md",
        ],
    ),
    (
        "homer-enable-ng",
        &[
            "docs/rtpengine.md",
            "website/content/docs/rtpengine.md",
            "docs/internals/rtpengine-control-plane.md",
            "website/content/docs/internals/rtpengine-control-plane.md",
        ],
    ),
    // `--interface` is RTPENGINE's too, and the control-plane page has to name
    // it exactly: rtpengine allocates from ONE port range across every
    // `--interface`, which is the whole reason sipnab keys a relay-side socket
    // on address AND port. Keyed on the port alone, one interface's media gets
    // attributed to the other interface's call. Writing it without the dashes
    // would satisfy this guard and lose the fact that it is a real flag a
    // reader can go and look up. Scoped to that page and its generated mirror,
    // so the same spelling anywhere else still fails.
    (
        "interface",
        &[
            "docs/internals/rtpengine-control-plane.md",
            "website/content/docs/internals/rtpengine-control-plane.md",
        ],
    ),
    // `--wait` and `--pipe` are systemd-run's. The archives page runs sipnab
    // in a transient unit (`systemd-run --user --wait --pipe -p
    // LoadCredential=archive-password:...`) to show the systemd credential
    // source working, and those two flags keep the unit in the foreground and
    // hand its output back. Scoped to that page and its generated mirror.
    (
        "wait",
        &["docs/archives.md", "website/content/docs/archives.md"],
    ),
    (
        "pipe",
        &["docs/archives.md", "website/content/docs/archives.md"],
    ),
    // `--now` is systemd's, on `systemctl enable --now`. The cookbook's
    // "Run sipnab as a service" recipe gives a unit file and then the two
    // commands that install it, and `enable` without `--now` leaves the
    // service configured but not started -- which is precisely the outcome a
    // reader following a "run it as a service" recipe would report as broken.
    // Scoped to the cookbook and its generated mirror: written anywhere else
    // it would read as a sipnab flag and must still fail this guard.
    (
        "now",
        &[
            "docs/examples.md",
            "website/content/docs/cookbook.md",
            "docs/run-as-a-service.md",
            "website/content/docs/run-as-a-service.md",
        ],
    ),
    // `--data-urlencode` (with `-G`) is curl's. The REST page's `filter`
    // example uses it because a filter expression carries spaces and quotes
    // that must be URL-encoded, and a hand-encoded query string is not
    // something a reader can check by eye. Scoped to that page and its
    // generated mirror.
    (
        "data-urlencode",
        &[
            "docs/rest-api.md",
            "website/content/docs/api.md",
            "docs/auth.md",
            "website/content/docs/auth.md",
        ],
    ),
    // `--example` is cargo's, on `cargo run --example <name>`. It appears
    // only on the library page, which is the one page whose runnable
    // commands target `examples/*.rs` rather than the `sipnab` binary.
    // Scoped there: written anywhere else it would read as a sipnab flag
    // and must still fail this guard.
    (
        "example",
        &["docs/library.md", "website/content/docs/library.md"],
    ),
    // `--undefined-only` is binutils `nm`, and `--keylogfile` is eCapture's.
    // The TLS chooser names both because the commands it gives have to be
    // runnable as written: one finds which symbol a daemon actually calls,
    // the other lifts keys from a daemon nobody can restart.
    (
        "undefined-only",
        &["docs/tls-capture.md", "website/content/docs/tls-capture.md"],
    ),
    // `--libssl` and `--pid` are eCapture's. The TLS chooser names both because
    // getting them wrong is the commonest way a keylog comes back empty:
    // eCapture picks the TLS library to instrument by looking at curl, which
    // need not be the one the SIP daemon maps, and `--pid` pins it to a single
    // process while a forking daemon spreads connections across all its
    // workers. Scoped to the two TLS pages, as the others here are.
    (
        "libssl",
        &[
            "docs/tls-capture.md",
            "website/content/docs/tls-capture.md",
            // The TLS feature note names the same trap for the same reason:
            // an unqualified `ecapture tls -m keylog` instruments whatever
            // library curl maps, and a reader who cannot see the flag cannot
            // fix an empty keylog.
            "website/content/notes/reading-tls-without-a-certificate.md",
        ],
    ),
    (
        "pid",
        &["docs/tls-capture.md", "website/content/docs/tls-capture.md"],
    ),
    (
        "keylogfile",
        &[
            "docs/tls-capture.md",
            "website/content/docs/tls-capture.md",
            // The TLS feature note shows the pipe that keeps secrets off
            // disk, and a half-quoted `ecapture` line is not runnable.
            "website/content/notes/reading-tls-without-a-certificate.md",
        ],
    ),
    // `--release` and `--target` are cargo's too, and appear for the same
    // reason: `cargo build --release --target wasm32-unknown-unknown` is what
    // produces a loadable plugin, and a half-quoted command is not runnable.
    (
        "release",
        &[
            "docs/vcon-harness.md",
            "website/content/docs/vcon-harness.md",
            "docs/plugins.md",
            "website/content/docs/plugins.md",
            // The vCon walkthrough builds a release binary because the export
            // runs over a capture, and a debug build is slow enough on a real
            // one to read as a hang.
            "docs/vcon.md",
            "website/content/docs/vcon.md",
            // The troubleshooting page answers "sipnab refuses --export-vcon"
            // with the same cargo line, for the same reason.
            "docs/troubleshooting.md",
            "website/content/docs/troubleshooting.md",
        ],
    ),
    (
        "target",
        &["docs/plugins.md", "website/content/docs/plugins.md"],
    ),
    // `--undefined-only` is binutils' `nm`, not sipnab's. The cookbook names it
    // because a reader whose daemon calls `SSL_write_ex` rather than
    // `SSL_write` needs a way to find that out before choosing
    // `--uprobe-symbol`. Scoped to the cookbook, the uprobe walkthrough, their
    // mirrors, and the uprobe how-to note, which shows the same check.
    (
        "undefined-only",
        &[
            "docs/uprobe-walkthrough.md",
            "website/content/docs/uprobe-walkthrough.md",
            "docs/examples.md",
            "website/content/docs/cookbook.md",
            "website/content/notes/read-tls-without-a-key-or-a-restart.md",
        ],
    ),
    (
        "keylogfile",
        &[
            "docs/examples.md",
            "website/content/docs/cookbook.md",
            "docs/cli-reference.md",
            "website/content/docs/cli.md",
        ],
    ),
    // `demos/gen-mcp-examples.sh --check` re-runs the homepage's four MCP
    // examples and fails on any difference. It is that script's flag, not
    // sipnab's, and the testing page names it because a reader who has just
    // been told the examples are gated needs to know what runs the gate.
    // Scoped to that page alone: a bare `--check` written as a sipnab flag
    // anywhere else must still fail this guard.
    (
        "check",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    // `perf` and `cargo` flags in the profiling recipes. None of these is a
    // sipnab flag; they belong to the tools the page tells you to run.
    (
        "call-graph",
        &[
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    (
        "features",
        &[
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    (
        "no-children",
        &[
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    (
        "profile",
        &[
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    (
        "runs",
        &[
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    (
        "sort",
        &[
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    (
        "stdio",
        &[
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    // `rustc --print deployment-target`, in the macOS floor recipe. The floors
    // are the compiler's defaults, so the compiler is what the doc tells the
    // reader to ask — a copy of the number would be the thing this avoids.
    (
        "print",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    // `cargo install sipnab --features full --locked --force`, the cargo route
    // of the Upgrade section. `--force` is what replaces an installed binary,
    // and `--locked` builds against the lockfile the release was tested with.
    (
        "force",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    (
        "locked",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    // cargo / cross / xcode-select build & install recipes
    (
        "release",
        &[
            "README.md",
            "docs/install.md",
            "website/content/docs/install.md",
            "docs/mcp.md",
            "docs/rest-api.md",
            "website/content/docs/cookbook.md",
            "website/content/docs/api.md",
            "website/content/docs/build.md",
            "docs/examples.md",
            "website/content/docs/mcp.md",
        ],
    ),
    (
        "target",
        &[
            "docs/install.md",
            "website/content/docs/install.md",
            "website/content/docs/build.md",
        ],
    ),
    // `cargo install --path <dir> --bin sipnab`, in the source-install recipe.
    // --bin is load-bearing there, not decoration: without it cargo installs
    // every [[bin]] whose required-features are met, and gen_fixture's are.
    (
        "path",
        &[
            "docs/install.md",
            "website/content/docs/install.md",
            "website/content/docs/build.md",
        ],
    ),
    (
        "bin",
        &[
            "docs/install.md",
            "website/content/docs/install.md",
            "website/content/docs/build.md",
        ],
    ),
    // `rustc --cfg sipnab_tsan`, in the ThreadSanitizer section: the flag that
    // drops mimalloc for the sanitizer build. A rustc flag, not a sipnab one.
    (
        "cfg",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    // `sha256sum --ignore-missing` and `gh attestation verify --repo`, in the
    // download-verification recipes.
    (
        "ignore-missing",
        &[
            "SECURITY.md",
            "docs/install.md",
            "website/content/docs/install.md",
        ],
    ),
    (
        "repo",
        &[
            "SECURITY.md",
            "docs/install.md",
            "website/content/docs/install.md",
            // `gh attestation verify --repo`, in the fleet inventory's
            // signature note and its how-to.
            "docs/fleet.md",
            "website/content/docs/fleet.md",
            "docs/rest-api.md",
            "website/content/docs/api.md",
            "docs/mcp-tools-server.md",
            "website/content/docs/mcp-tools-server.md",
        ],
    ),
    // `cosign verify-blob --bundle --certificate-identity-regexp
    // --certificate-oidc-issuer` and `gh attestation verify --bundle`, which
    // check the release's signature and provenance files.
    (
        "bundle",
        &[
            "SECURITY.md",
            "docs/install.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/install.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "certificate-identity-regexp",
        &[
            "SECURITY.md",
            "docs/install.md",
            "website/content/docs/install.md",
        ],
    ),
    (
        "certificate-oidc-issuer",
        &[
            "SECURITY.md",
            "docs/install.md",
            "website/content/docs/install.md",
        ],
    ),
    // Alpine's package manager, in the musl/Alpine build recipes.
    ("no-cache", &["website/content/docs/build.md"]),
    // contrib/mcp/trace-call.py's own flags, in the "Drive it from a script"
    // section. That script is an MCP *client*: it never launches sipnab, so
    // these are argparse options belonging to the example, not sipnab's CLI.
    // Scoped to the two mcp-deploy surfaces so the same names anywhere
    // else still fail the gate.
    (
        "node",
        &["docs/mcp-deploy.md", "website/content/docs/mcp-deploy.md"],
    ),
    (
        "call-id",
        &["docs/mcp-deploy.md", "website/content/docs/mcp-deploy.md"],
    ),
    (
        "token-file",
        &["docs/mcp-deploy.md", "website/content/docs/mcp-deploy.md"],
    ),
    // bench/carrier.py and bench/scaling.sh flags, in the reproduce recipes.
    // These belong to the benchmark harness, not to sipnab's CLI.
    //
    // `--calls` and `--out` reach `internals/profiling.md` as well, which
    // gained the recipe for cutting one generated corpus into the rotated
    // members a MULTI-FILE `-I` needs — a different reader path from a single
    // file, and one no other page tells you how to measure. The page already
    // excuses `--runs` from the same harness.
    (
        "calls",
        &[
            "docs/benchmarks.md",
            "website/content/docs/benchmarks.md",
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    (
        "out",
        &[
            "docs/benchmarks.md",
            "website/content/docs/benchmarks.md",
            "docs/internals/profiling.md",
            "website/content/docs/internals/profiling.md",
        ],
    ),
    (
        "call-ids",
        &["docs/benchmarks.md", "website/content/docs/benchmarks.md"],
    ),
    (
        "stream-pairs",
        &["docs/benchmarks.md", "website/content/docs/benchmarks.md"],
    ),
    (
        "runs",
        &["docs/benchmarks.md", "website/content/docs/benchmarks.md"],
    ),
    (
        "features",
        &[
            "README.md",
            "docs/install.md",
            "docs/mcp.md",
            "docs/rest-api.md",
            "website/content/docs/cookbook.md",
            "website/content/docs/install.md",
            "website/content/docs/api.md",
            "website/content/docs/build.md",
            "website/content/docs/_index.md",
            "docs/examples.md",
            "website/content/docs/mcp.md",
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "no-default-features",
        &[
            "README.md",
            "docs/install.md",
            "website/content/docs/install.md",
            "docs/mcp.md",
            "website/content/docs/cookbook.md",
            "website/content/docs/build.md",
            "docs/examples.md",
            "website/content/docs/mcp.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    // useradd / systemctl / certbot / claude-cli, in the deployment scenarios
    // of the MCP walkthrough. That page was outside the old hand list entirely,
    // which is how it could have advertised a renamed --mcp-* flag on both the
    // wiki and the site with this suite green.
    (
        "system",
        &[
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "docs/examples.md",
            "website/content/docs/cookbook.md",
            "docs/run-as-a-service.md",
            "website/content/docs/run-as-a-service.md",
            "docs/auth.md",
            "website/content/docs/auth.md",
        ],
    ),
    (
        "home",
        &[
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "docs/examples.md",
            "website/content/docs/cookbook.md",
            "docs/run-as-a-service.md",
            "website/content/docs/run-as-a-service.md",
            "docs/auth.md",
            "website/content/docs/auth.md",
        ],
    ),
    (
        "shell",
        &[
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "docs/examples.md",
            "website/content/docs/cookbook.md",
            "docs/run-as-a-service.md",
            "website/content/docs/run-as-a-service.md",
            "docs/auth.md",
            "website/content/docs/auth.md",
        ],
    ),
    (
        "no-pager",
        &[
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "docs/run-as-a-service.md",
            "website/content/docs/run-as-a-service.md",
        ],
    ),
    // docker's `--cap-add`, on the pages that say how the image's non-root
    // user captures and when it cannot, and on the least-privilege page's row
    // for a bounding set without `CAP_NET_RAW`.
    (
        "cap-add",
        &[
            "docs/install.md",
            "website/content/docs/install.md",
            "docs/troubleshooting.md",
            "website/content/docs/troubleshooting.md",
            "docs/least-privilege.md",
            "website/content/docs/least-privilege.md",
            "docs/errors.md",
            "website/content/docs/errors.md",
        ],
    ),
    // docker's `--cap-drop` and `--security-opt`, on the install and
    // troubleshooting pages' lists of when a container run cannot capture,
    // and the error reference's NoNewPrivs entry.
    (
        "cap-drop",
        &[
            "docs/install.md",
            "website/content/docs/install.md",
            "docs/troubleshooting.md",
            "website/content/docs/troubleshooting.md",
        ],
    ),
    (
        "security-opt",
        &[
            "docs/install.md",
            "website/content/docs/install.md",
            "docs/troubleshooting.md",
            "website/content/docs/troubleshooting.md",
            "docs/errors.md",
            "website/content/docs/errors.md",
        ],
    ),
    // docker's `--name`, which the container capture steps use so the
    // verify step can `docker exec` into the same container.
    (
        "name",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    // docker's `--entrypoint`, on the page that says to start sipnab without
    // a shell in front of it.
    (
        "entrypoint",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    // cosign 2.x's `--new-bundle-format`, which the install page's signature
    // check needs there and cosign 3 does not.
    (
        "new-bundle-format",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    // `systemctl show --value`, in the service page's SIGHUP measurement.
    (
        "value",
        &[
            "docs/run-as-a-service.md",
            "website/content/docs/run-as-a-service.md",
        ],
    ),
    (
        "nginx",
        &["docs/mcp-estate.md", "website/content/docs/mcp-estate.md"],
    ),
    (
        "allowedTools",
        &["docs/mcp-deploy.md", "website/content/docs/mcp-deploy.md"],
    ),
    // The benchmark harness flags were excused for docs/benchmarks.md but not
    // for its hand-maintained site twin, which is deliberately not generated.
    // Developer-tree tool flags: cargo, npm, git, insta and the `--your-flag`
    // placeholder in the "add a CLI flag" walkthrough. docs/internals/ is in the
    // corpus because it is published (wiki + site nav), so a phantom sipnab flag
    // there is a real defect; these belong to other tools and are excused per page.
    // `scripts/check-cookbook.py --bless`, the first half of regenerating the
    // cookbook output goldens.
    (
        "bless",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "accept",
        &[
            "docs/internals/testing.md",
            "docs/internals/tui-testing.md",
            "website/content/docs/internals/testing.md",
            "website/content/docs/internals/tui-testing.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "all-features",
        &[
            "docs/internals/README.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/_index.md",
            "website/content/docs/internals/build-ci-release.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "all-targets",
        &[
            "docs/internals/README.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/_index.md",
            "website/content/docs/internals/build-ci-release.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "bin",
        &[
            "docs/internals/build-ci-release.md",
            "docs/internals/testing.md",
            "website/content/docs/internals/build-ci-release.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "calls",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "check",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "features",
        &[
            "docs/internals/build-ci-release.md",
            "docs/internals/testing.md",
            "docs/internals/tui-testing.md",
            "website/content/docs/internals/build-ci-release.md",
            "website/content/docs/internals/testing.md",
            "website/content/docs/internals/tui-testing.md",
        ],
    ),
    (
        "flag",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
        ],
    ),
    (
        "ignored",
        &[
            "docs/internals/build-ci-release.md",
            "docs/internals/tui-testing.md",
            "website/content/docs/internals/build-ci-release.md",
            "website/content/docs/internals/tui-testing.md",
        ],
    ),
    (
        "no-default-features",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "no-deps",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "out",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "package",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "path",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "profile",
        &[
            "docs/internals/testing.md",
            "website/content/docs/internals/testing.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "repo",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "runs",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "test",
        &[
            "docs/internals/testing.md",
            "docs/internals/tui-testing.md",
            "website/content/docs/internals/testing.md",
            "website/content/docs/internals/tui-testing.md",
            // CONTRIBUTING names the test binary that regenerates the man
            // page's generated regions.
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "tests",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            // CONTRIBUTING's pre-push table quotes the feature-matrix gate,
            // whose whole point is the `--tests` cargo flag: without it the
            // matrix compiles no test file and passes over nothing.
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        // Cargo's flag, not sipnab's. Every page here documents the clippy
        // command the hooks and CI run, which carries `--workspace` because
        // without it the lint stops at the main crate and the other workspace
        // members go unlinted.
        "workspace",
        &[
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
            "docs/internals/README.md",
            "website/content/docs/internals/_index.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    (
        "your-flag",
        &[
            "docs/internals/walkthroughs.md",
            "website/content/docs/internals/walkthroughs.md",
        ],
    ),
    // `cargo fmt --all -- --check`, the hook gate. Named in CONTRIBUTING's hook
    // tables and, since the check moved into pre-commit as gate 0, in the
    // build-and-CI internals page that enumerates those gates.
    (
        "all",
        &[
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    (
        "install",
        &[
            "README.md",
            "CONTRIBUTING.md",
            "website/content/docs/contributing.md",
        ],
    ),
    // cargo-audit's flag, not sipnab's. CONTRIBUTING's Dependencies section
    // quotes the exact `cargo audit` lines ci.yml runs — `--file` for the
    // separate fuzz lockfile — so a contributor reproduces the gate rather
    // than an approximation of it. dependency_policy_doc_test holds those
    // lines equal to ci.yml's.
    (
        "file",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // docker run flags (install docs)
    (
        "net",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    (
        "rm",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    // apt (noaudio .deb guidance)
    (
        "no-install-recommends",
        &["docs/install.md", "website/content/docs/install.md"],
    ),
    // editcap (`--strip-secrets` is sipnab's analog)
    (
        "discard-all-secrets",
        &["docs/cli-reference.md", "website/content/docs/cli.md"],
    ),
    // systemctl's, on `systemctl enable --now` (service management)
    (
        "now",
        &[
            "docs/install.md",
            "website/content/docs/install.md",
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "docs/mcp-estate.md",
            "website/content/docs/mcp-estate.md",
        ],
    ),
    // claude mcp add (http-transport client wiring), and the MCP Inspector,
    // which spells the same two flags the same way. `docs/mcp.md` shows both
    // clients being pointed at a listening sipnab, so it needs them too.
    (
        "transport",
        &[
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "docs/mcp-estate.md",
            "website/content/docs/mcp-estate.md",
            "docs/mcp.md",
            "website/content/docs/mcp.md",
        ],
    ),
    (
        "header",
        &[
            "docs/mcp-deploy.md",
            "website/content/docs/mcp-deploy.md",
            "docs/mcp-estate.md",
            "website/content/docs/mcp-estate.md",
            "docs/mcp.md",
            "website/content/docs/mcp.md",
        ],
    ),
    // The MCP Inspector's own flags, named by the one page that tells an
    // operator to point it at sipnab. Inspector is the protocol project's
    // reference client -- the MCP counterpart of the Scalar rendering the REST
    // page links -- so `docs/mcp.md` has to print its command lines verbatim
    // for them to be runnable. None of these is a sipnab flag, and scoping
    // them to that one page (plus its generated mirror) keeps the same
    // spellings failing this guard anywhere else.
    //
    // `--cli` selects Inspector's scriptable client; `--method`, `--tool-name`
    // and `--tool-arg` are the request it makes; `--format` chooses JSON over
    // the human rendering; `--server-url` names an HTTP target instead of a
    // command to spawn.
    ("cli", &["docs/mcp.md", "website/content/docs/mcp.md"]),
    ("method", &["docs/mcp.md", "website/content/docs/mcp.md"]),
    // Also `git log --format=%G?`, the letter the pre-push commit-signature
    // gate decides by, in the build page. git's flag, not sipnab's.
    (
        "format",
        &[
            "docs/mcp.md",
            "website/content/docs/mcp.md",
            "docs/internals/build-ci-release.md",
            "website/content/docs/internals/build-ci-release.md",
        ],
    ),
    ("tool-name", &["docs/mcp.md", "website/content/docs/mcp.md"]),
    ("tool-arg", &["docs/mcp.md", "website/content/docs/mcp.md"]),
    (
        "server-url",
        &["docs/mcp.md", "website/content/docs/mcp.md"],
    ),
    // useradd's, creating the system accounts the voice-stack guides run services as.
    (
        "system",
        &[
            "docs/vcon-server.md",
            "website/content/docs/vcon-server.md",
            "docs/tfps-sipnab.md",
            "website/content/docs/tfps-sipnab.md",
            "docs/rtpengine-relay.md",
            "website/content/docs/rtpengine-relay.md",
            "docs/rtpproxy-relay.md",
            "website/content/docs/rtpproxy-relay.md",
            "docs/homer.md",
            "website/content/docs/homer.md",
            "docs/prometheus.md",
            "website/content/docs/prometheus.md",
            "docs/opensips.md",
            "website/content/docs/opensips.md",
            "docs/asterisk.md",
            "website/content/docs/asterisk.md",
            "docs/freeswitch.md",
            "website/content/docs/freeswitch.md",
        ],
    ),
    // useradd's, creating the system accounts the voice-stack guides run services as.
    (
        "home-dir",
        &[
            "docs/vcon-server.md",
            "website/content/docs/vcon-server.md",
            "docs/tfps-sipnab.md",
            "website/content/docs/tfps-sipnab.md",
            "docs/rtpengine-relay.md",
            "website/content/docs/rtpengine-relay.md",
            "docs/rtpproxy-relay.md",
            "website/content/docs/rtpproxy-relay.md",
            "docs/homer.md",
            "website/content/docs/homer.md",
            "docs/prometheus.md",
            "website/content/docs/prometheus.md",
            "docs/opensips.md",
            "website/content/docs/opensips.md",
            "docs/asterisk.md",
            "website/content/docs/asterisk.md",
            "docs/freeswitch.md",
            "website/content/docs/freeswitch.md",
        ],
    ),
    // useradd's, creating the system accounts the voice-stack guides run services as.
    (
        "shell",
        &[
            "docs/vcon-server.md",
            "website/content/docs/vcon-server.md",
            "docs/tfps-sipnab.md",
            "website/content/docs/tfps-sipnab.md",
            "docs/rtpengine-relay.md",
            "website/content/docs/rtpengine-relay.md",
            "docs/rtpproxy-relay.md",
            "website/content/docs/rtpproxy-relay.md",
            "docs/homer.md",
            "website/content/docs/homer.md",
            "docs/prometheus.md",
            "website/content/docs/prometheus.md",
            "docs/opensips.md",
            "website/content/docs/opensips.md",
            "docs/asterisk.md",
            "website/content/docs/asterisk.md",
            "docs/freeswitch.md",
            "website/content/docs/freeswitch.md",
        ],
    ),
    // useradd's, creating the system accounts the voice-stack guides run services as.
    (
        "create-home",
        &["docs/tfps-sipnab.md", "website/content/docs/tfps-sipnab.md"],
    ),
    // systemctl's, on `systemctl enable --now` and `disable --now` in the
    // voice-stack guides. prometheus-sipnab.md left this list when its drop-in
    // step changed to `enable` then `restart`: `enable --now` left an already
    // running sipnab on its old flags.
    (
        "now",
        &[
            "docs/vcon-server.md",
            "website/content/docs/vcon-server.md",
            "docs/vcon-sipnab.md",
            "website/content/docs/vcon-sipnab.md",
            "docs/tfps.md",
            "website/content/docs/tfps.md",
            "docs/rtpengine-relay.md",
            "website/content/docs/rtpengine-relay.md",
            "docs/rtpproxy-relay.md",
            "website/content/docs/rtpproxy-relay.md",
            "docs/homer.md",
            "website/content/docs/homer.md",
            "docs/prometheus.md",
            "website/content/docs/prometheus.md",
            "docs/opensips.md",
            "website/content/docs/opensips.md",
            "docs/kamailio.md",
            "website/content/docs/kamailio.md",
            "docs/fail2ban.md",
            "website/content/docs/fail2ban.md",
            "docs/fail2ban-sipnab.md",
            "website/content/docs/fail2ban-sipnab.md",
            "docs/asterisk.md",
            "website/content/docs/asterisk.md",
            "docs/freeswitch.md",
            "website/content/docs/freeswitch.md",
            "docs/asterisk-sipnab.md",
            "website/content/docs/asterisk-sipnab.md",
        ],
    ),
    // fail2ban-client's, on `fail2ban-client get <jail> banip --with-time`,
    // which shows when each ban started and when it ends.
    (
        "with-time",
        &["docs/fail2ban.md", "website/content/docs/fail2ban.md"],
    ),
    // gpg's, reading the Kamailio project's signing key so the reader can
    // compare its fingerprint, and converting it for apt's keyring.
    (
        "dearmor",
        &["docs/kamailio.md", "website/content/docs/kamailio.md"],
    ),
    // gpg's, reading the Kamailio project's signing key so the reader can
    // compare its fingerprint, and converting it for apt's keyring.
    (
        "show-keys",
        &["docs/kamailio.md", "website/content/docs/kamailio.md"],
    ),
    // tfps and tfps_ctl's (TFPS, the XDP blocker the TFPS guides install).
    ("all", &["docs/tfps.md", "website/content/docs/tfps.md"]),
    // tfps and tfps_ctl's (TFPS, the XDP blocker the TFPS guides install).
    (
        "no-enforce",
        &["docs/tfps.md", "website/content/docs/tfps.md"],
    ),
    // tfps and tfps_ctl's (TFPS, the XDP blocker the TFPS guides install).
    ("ttl", &["docs/tfps.md", "website/content/docs/tfps.md"]),
    // tfps and tfps_ctl's (TFPS, the XDP blocker the TFPS guides install).
    ("why", &["docs/tfps.md", "website/content/docs/tfps.md"]),
    // apt-get's and dpkg's, installing the voice stack's build tools.
    (
        "no-install-recommends",
        &[
            "docs/vcon-server.md",
            "website/content/docs/vcon-server.md",
            "docs/rtpengine-relay.md",
            "website/content/docs/rtpengine-relay.md",
            "docs/rtpproxy-relay.md",
            "website/content/docs/rtpproxy-relay.md",
            "docs/homer.md",
            "website/content/docs/homer.md",
            "docs/prometheus.md",
            "website/content/docs/prometheus.md",
            "docs/opensips.md",
            "website/content/docs/opensips.md",
            "docs/asterisk.md",
            "website/content/docs/asterisk.md",
            "docs/freeswitch.md",
            "website/content/docs/freeswitch.md",
        ],
    ),
    // apt-get's and dpkg's, installing the voice stack's build tools.
    (
        "print-architecture",
        &[
            "docs/vcon-server.md",
            "website/content/docs/vcon-server.md",
            "docs/rtpengine-relay.md",
            "website/content/docs/rtpengine-relay.md",
            "docs/opensips.md",
            "website/content/docs/opensips.md",
            "docs/homer.md",
            "website/content/docs/homer.md",
            "docs/prometheus.md",
            "website/content/docs/prometheus.md",
            // The pages that install sipnab's package for this machine.
            "docs/asterisk-sipnab.md",
            "website/content/docs/asterisk-sipnab.md",
            "docs/fail2ban-sipnab.md",
            "website/content/docs/fail2ban-sipnab.md",
            "docs/freeswitch-sipnab.md",
            "website/content/docs/freeswitch-sipnab.md",
            "docs/homer-sipnab.md",
            "website/content/docs/homer-sipnab.md",
            "docs/kamailio-sipnab.md",
            "website/content/docs/kamailio-sipnab.md",
            "docs/opensips-sipnab.md",
            "website/content/docs/opensips-sipnab.md",
            "docs/prometheus-sipnab.md",
            "website/content/docs/prometheus-sipnab.md",
            "docs/rtpengine-sipnab.md",
            "website/content/docs/rtpengine-sipnab.md",
            "docs/rtpproxy-sipnab.md",
            "website/content/docs/rtpproxy-sipnab.md",
            "docs/tfps-sipnab.md",
            "website/content/docs/tfps-sipnab.md",
            "docs/vcon-sipnab.md",
            "website/content/docs/vcon-sipnab.md",
        ],
    ),
    // docker compose's and curl's, starting vcon-server and posting to it.
    (
        "build",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // docker compose's and curl's, starting vcon-server and posting to it.
    (
        "since",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // docker compose's and curl's, starting vcon-server and posting to it.
    (
        "tail",
        &[
            "docs/vcon-server.md",
            "website/content/docs/vcon-server.md",
            "docs/homer.md",
            "website/content/docs/homer.md",
            "docs/prometheus.md",
            "website/content/docs/prometheus.md",
        ],
    ),
    // docker compose's and curl's, starting vcon-server and posting to it.
    (
        "data-binary",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // valkey-server's and uvicorn's, in the vCon guide's compose file.
    (
        "save",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // valkey-server's and uvicorn's, in the vCon guide's compose file.
    (
        "notify-keyspace-events",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // valkey-server's and uvicorn's, in the vCon guide's compose file.
    (
        "appendonly",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // valkey-server's and uvicorn's, in the vCon guide's compose file.
    (
        "dir",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // valkey-server's and uvicorn's, in the vCon guide's compose file.
    (
        "host",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // valkey-server's and uvicorn's, in the vCon guide's compose file.
    (
        "port",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // vcon_forward.py's (clients/python), the spool forwarder the sipnab-to-vCon guide runs.
    (
        "spool",
        &["docs/vcon-sipnab.md", "website/content/docs/vcon-sipnab.md"],
    ),
    // vcon_forward.py's (clients/python), the spool forwarder the sipnab-to-vCon guide runs.
    (
        "url",
        &["docs/vcon-sipnab.md", "website/content/docs/vcon-sipnab.md"],
    ),
    // vcon_forward.py's (clients/python), the spool forwarder the sipnab-to-vCon guide runs.
    (
        "ingress-list",
        &["docs/vcon-sipnab.md", "website/content/docs/vcon-sipnab.md"],
    ),
    // psql's, in the Homer guide's database init script (CREATE DATABASE).
    (
        "username",
        &["docs/homer.md", "website/content/docs/homer.md"],
    ),
    (
        "dbname",
        &["docs/homer.md", "website/content/docs/homer.md"],
    ),
    // curl's, POSTing a PromQL query to Prometheus's API in the Prometheus guides.
    (
        "data-urlencode",
        &[
            "docs/prometheus.md",
            "website/content/docs/prometheus.md",
            "docs/prometheus-sipnab.md",
            "website/content/docs/prometheus-sipnab.md",
        ],
    ),
    // Prometheus's own (--storage.tsdb.retention.time), in the Prometheus guide's compose file.
    (
        "storage",
        &["docs/prometheus.md", "website/content/docs/prometheus.md"],
    ),
    // docker compose's, recreating the recorder after its URL changes in the
    // vCon server guide's own-machine section.
    (
        "force-recreate",
        &["docs/vcon-server.md", "website/content/docs/vcon-server.md"],
    ),
    // curl's, posting a rejected vCon by hand to read the server's reason.
    (
        "data-binary",
        &["docs/vcon-sipnab.md", "website/content/docs/vcon-sipnab.md"],
    ),
    // docs/freeswitch.md builds FreeSWITCH from source: git's `--depth`,
    // cloning one tag of sofia-sip and of spandsp, and pkg-config's
    // `--modversion`, printing the versions the build installed.
    (
        "depth",
        &["docs/freeswitch.md", "website/content/docs/freeswitch.md"],
    ),
    (
        "modversion",
        &["docs/freeswitch.md", "website/content/docs/freeswitch.md"],
    ),
    // `scripts/tests-for-paths.py --format chain`, in the contributing guide's
    // "Before you push". The script's flag, not sipnab's.
    (
        "format",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
    // `cargo install cargo-nextest --locked`, in the contributing guide's
    // hook prerequisites. cargo's flag, not sipnab's.
    (
        "locked",
        &["CONTRIBUTING.md", "website/content/docs/contributing.md"],
    ),
];

/// True when `flag` is a known foreign-tool flag excused in `doc` specifically.
/// A foreign flag mentioned in a doc outside its scope is NOT excused, so it
/// surfaces as drift.
fn is_foreign_flag(flag: &str, doc: &str) -> bool {
    FOREIGN_FLAGS
        .iter()
        .any(|(name, docs)| *name == flag && docs.contains(&doc))
}

/// All long flag names (including aliases) the real CLI accepts.
///
/// # Returns
/// The set of long option names, plus the implicit `help`/`version`.
fn cli_long_flags() -> BTreeSet<String> {
    let cmd = sipnab::cli::Cli::command();
    let mut flags = BTreeSet::new();

    // Flags that exist only under a non-default Cargo feature: without the
    // feature clap does not build them, and the docs still name them. Each
    // name must still be documented like any other flag.
    for f in cli_flags::FEATURE_GATED {
        flags.insert((*f).to_string());
    }

    for arg in cmd.get_arguments() {
        if let Some(long) = arg.get_long() {
            flags.insert(long.to_string());
        }
        if let Some(aliases) = arg.get_all_aliases() {
            for alias in aliases {
                flags.insert(alias.to_string());
            }
        }
    }
    // `sipnab g729 install|status` is a command of its own, with its own
    // clap definition; the pages that document it name its flags.
    let g729 = sipnab::cli::g729_args::G729Cli::command();
    for sub in std::iter::once(&g729).chain(g729.get_subcommands()) {
        for arg in sub.get_arguments() {
            if let Some(long) = arg.get_long() {
                flags.insert(long.to_string());
            }
        }
    }
    // `sipnab fleet inventory` likewise: its own clap definition, dispatched
    // on the first argument, documented in docs/fleet.md and the CLI reference.
    let fleet = sipnab::cli::fleet_args::FleetCli::command();
    for sub in std::iter::once(&fleet).chain(fleet.get_subcommands()) {
        for arg in sub.get_arguments() {
            if let Some(long) = arg.get_long() {
                flags.insert(long.to_string());
            }
        }
    }
    // clap provides these automatically; get_arguments() doesn't list them.
    flags.insert("help".to_string());
    flags.insert("version".to_string());
    flags
}

/// Extract `--flag-name` tokens from markdown. Requires a letter after the
/// dashes so table rules (`|----|`) and `--` used as an em-dash don't match.
///
/// # Returns
/// The distinct flag names found, without the leading dashes.
fn extract_long_flags(text: &str) -> Result<BTreeSet<String>, TestError> {
    // Strip markdown link targets first. GitHub-style heading anchors embed a
    // double hyphen wherever the heading had an em dash, so
    // `](#scenario-5--a-fleet-of-capture-hosts)` otherwise reads as a flag
    // named `--a-fleet-of-capture-hosts`. One page carries 19 of them.
    static LINK: std::sync::OnceLock<Result<regex::Regex, regex::Error>> =
        std::sync::OnceLock::new();
    let link = LINK
        .get_or_init(|| regex::Regex::new(r"\]\([^)]*\)"))
        .as_ref()
        .map_err(Clone::clone)?;
    let text = link.replace_all(text, "]");

    let re = regex::Regex::new(r"--([A-Za-z][A-Za-z0-9-]*)")?;
    Ok(re.captures_iter(&text).map(|c| c[1].to_string()).collect())
}

/// Every published markdown page, as `(repo-relative path, contents)`.
///
/// The published surface is everything a reader can reach: the repository root
/// pages, all of `docs/` including `docs/internals/`, and the Zola content
/// tree. Only the planning trees are excluded, for the same reason
/// `link_integrity_test` excludes them — they are a historical record, not
/// documentation anyone is pointed at, and editing them to satisfy a gate
/// corrupts them.
///
/// `docs/internals/` is in scope because it is PUBLISHED: `build-wiki.py` maps
/// all fourteen pages to `Internals-*` wiki pages and the site nav links the
/// mirrors. An earlier version of this excluded it, with a comment claiming it
/// was covered because "its own drift gates live in dev_docs_drift_test" —
/// true for links, symbols and mermaid, and false for flags, which that file
/// never checks. A phantom flag added there passed 82 tests while live on two
/// published pages.
fn published_markdown() -> Result<Vec<(String, String)>, TestError> {
    // Root pages a reader reaches. CONTRIBUTING.md is in: a phantom sipnab
    // flag there misleads a contributor, which is a real reader.
    //
    // Two root pages stay out, on principle rather than convenience:
    //   CHANGELOG.md — a historical record. An entry naming a flag that has
    //     since been renamed or removed is CORRECT, and gating it against the
    //     current CLI would force the history to be rewritten to stay green.
    //   THIRD-PARTY-NOTICES.md — generated from the dependency tree; its
    //     content is not authored here.
    const ROOT_PAGES: &[&str] = &["README.md", "SECURITY.md", "CONTRIBUTING.md"];
    const SKIP: &[&str] = &["docs/design/", "docs/research/"];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listed = tracked::ls_files(root, &["--", "*.md"])?;
    let mut pages: Vec<(String, String)> = listed
        .iter()
        .map(String::as_str)
        .filter(|rel| {
            if SKIP.iter().any(|d| rel.starts_with(d)) {
                return false;
            }
            let in_docs = rel.starts_with("docs/");
            in_docs || rel.starts_with("website/content/") || ROOT_PAGES.contains(rel)
        })
        .filter_map(|rel| {
            std::fs::read_to_string(root.join(rel))
                .ok()
                .map(|t| (rel.to_string(), t))
        })
        .collect();
    assert!(
        pages.len() >= 55,
        "only {} published markdown pages found — the derivation is reading \
         almost nothing and every gate built on it passes vacuously",
        pages.len()
    );
    pages.sort();
    Ok(pages)
}

/// Every `--flag` mentioned across the user-facing docs exists in the clap
/// CLI (or is a whitelisted foreign-tool flag); extraction is self-checked.
#[test]
fn readme_long_flags_exist_in_cli() -> Result<(), TestError> {
    // Derived from the tree, not hand-listed. The old list held 34
    // include_str! entries and missed three published pages:
    // docs/mcp-deploy.md carried 21 long-flag tokens and is rendered on
    // both the wiki and the site, so a renamed --mcp-* flag could ship live on
    // two surfaces with this suite green. Demonstrated: a phantom flag added
    // there passed 85 tests, while the same string in a listed page failed.
    //
    // include_str! bought a build error when a listed file was deleted. A
    // derived list is strictly better for that purpose: a renamed file is
    // still scanned under its new name, where before it silently left the
    // corpus.
    let corpus = published_markdown()?;
    let docs: Vec<(&str, &str)> = corpus
        .iter()
        .map(|(label, text)| (label.as_str(), text.as_str()))
        .collect();
    let docs = &docs[..];

    let known = cli_long_flags();
    let mut all_mentioned = BTreeSet::new();
    let mut failures = Vec::new();
    for (name, text) in docs {
        let mentioned = extract_long_flags(text)?;
        let phantom: Vec<&String> = mentioned
            .iter()
            .filter(|f| !known.contains(*f) && !is_foreign_flag(f, name))
            .collect();
        if !phantom.is_empty() {
            failures.push(format!("{name}: {phantom:?}"));
        }
        all_mentioned.extend(mentioned);
    }

    // Sanity: extraction must find known-good flags, so this test can never
    // pass vacuously on a broken regex or empty docs.
    assert!(
        all_mentioned.contains("problems") && all_mentioned.contains("from"),
        "flag extraction is broken: expected to find --problems and --from"
    );

    assert!(
        failures.is_empty(),
        "docs advertise flags that do not exist in src/cli.rs:\n  {}\n\
         If a name is a --filter DSL alias, document it as `--filter <alias>`, \
         not as a standalone flag. If it belongs to a foreign tool (cargo etc.), \
         add it to FOREIGN_FLAGS in tests/docs_drift_test.rs, scoped to this doc's label.",
        failures.join("\n  ")
    );
    Ok(())
}

/// README keeps the libasound runtime note and a --no-default-features headless recipe.
#[test]
fn readme_documents_audio_runtime_dependency_and_headless_recipe() -> Result<(), TestError> {
    // The `audio` default feature needs libasound at runtime; README must
    // keep saying so AND keep showing a no-audio recipe for headless hosts
    // (same warning build.rs emits — keep the two in sync).
    let readme = include_str!("../README.md");
    assert!(
        readme.contains("libasound"),
        "README must document the libasound runtime dependency of the audio feature"
    );
    assert!(
        readme.contains("--no-default-features"),
        "README must show a --no-default-features recipe to drop the audio feature"
    );
    Ok(())
}

/// The flag extractor skips table rules and spaced dashes but still flags `---triple` typos.
#[test]
fn extraction_ignores_table_rules_and_em_dashes() -> Result<(), TestError> {
    let md = "| a |\n|----|\n**Bold** -- prose with -- dashes\n`--real-flag` and ---triple";
    let got = extract_long_flags(md)?;
    assert_eq!(
        got,
        BTreeSet::from(["real-flag".to_string(), "triple".to_string()]),
        "extractor must skip table rules and spaced em-dashes (`---triple` \
         intentionally matches: a doc typo like `---flag` should be flagged, \
         and `triple` won't be a known flag)"
    );
    Ok(())
}

/// Split a markdown document into its fenced code blocks (``` ... ```).
///
/// # Returns
/// The body text of each fenced block, in document order.
fn fenced_blocks(md: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in md.lines() {
        if line.trim_start().starts_with("```") {
            match current.take() {
                Some(done) => blocks.push(done),
                None => current = Some(String::new()),
            }
            continue;
        }
        if let Some(buf) = current.as_mut() {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    blocks
}

/// Regression guard: every documented `--mcp` invocation once omitted the
/// mandatory `-N`/`--no-tui`, so copy-pasting ANY example hit a hard CLI
/// error ("--mcp implies non-interactive mode"). Any fenced example that
/// starts sipnab with `--mcp` must also pass `-N` or `--no-tui`.
///
/// One exception, on one page: `--mcp --mcp-transport http` without `-N`
/// opens the TUI beside the server, and the MCP guide's section on doing
/// that has to show it. Only `mcp.md` may carry such an example, so an HTTP
/// example that lost its `-N` anywhere else -- a deployment guide whose
/// server runs without a terminal -- still fails here.
///
/// Covers both the wiki-source docs (`docs/`) and the published website
/// (`website/content/docs/`) — the website's mcp.md carries its own copy of
/// these examples, so a broken example there must fail this test too.
#[test]
fn mcp_examples_always_pass_no_tui() -> Result<(), TestError> {
    let mut offenders = Vec::new();
    let doc_dirs = ["docs", "website/content/docs"];
    let mut entries = Vec::new();
    for dir in doc_dirs {
        for entry in std::fs::read_dir(dir).map_err(|e| format!("read doc dir {dir}: {e}"))? {
            entries.push(entry?.path());
        }
    }
    for path in entries {
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let md = std::fs::read_to_string(&path)?;
        for block in fenced_blocks(&md) {
            // Join backslash continuations so a multi-line command is
            // checked as one logical invocation.
            let mut logical: Vec<String> = Vec::new();
            let mut cont = String::new();
            for line in block.lines() {
                if let Some(head) = line.trim_end().strip_suffix('\\') {
                    cont.push_str(head);
                    cont.push(' ');
                    continue;
                }
                cont.push_str(line);
                logical.push(std::mem::take(&mut cont));
            }
            for line in logical {
                // A bare `--mcp` (not an `--mcp-*` option like
                // --mcp-transport).
                let has_bare_mcp = line
                    .match_indices("--mcp")
                    .any(|(i, _)| !matches!(line.as_bytes().get(i + 5), Some(b'-')));
                // No "sipnab" requirement: client-config lines like
                // `"args": ["--mcp", ...]` name the binary elsewhere.
                let tui_beside_http = path.file_name().and_then(|n| n.to_str()) == Some("mcp.md")
                    && line.contains("--mcp-transport http");
                if has_bare_mcp
                    && !tui_beside_http
                    && !(line.contains("-N") || line.contains("--no-tui"))
                {
                    offenders.push(format!("{}: {}", path.display(), line.trim()));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "--mcp examples missing -N/--no-tui (copy-paste would fail):\n{}",
        offenders.join("\n---\n")
    );
    Ok(())
}

/// The security policy must keep a reachable disclosure address.
///
/// The Code of Conduct has been guarded this way since its enforcement contact
/// was once deleted outright. SECURITY.md carries the more consequential
/// address of the two — it is where an unreported vulnerability goes — and had
/// no such guard, so the same edit that broke the CoC would have gone unnoticed
/// here. It also promises response times, which are worthless if the address
/// they attach to has quietly vanished.
#[test]
fn security_policy_has_a_reporting_contact() -> Result<(), TestError> {
    let sec = std::fs::read_to_string("SECURITY.md")?;

    let email = regex::Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")?;
    let found = email.find(&sec).map(|m| m.as_str().to_string());
    assert!(
        found.is_some(),
        "SECURITY.md names no email address — a vulnerability reporter has \
         nowhere to send a report, and the response-time table below promises \
         a reply to an address that does not exist"
    );

    assert!(
        !sec.to_ascii_uppercase().contains("[INSERT") && !sec.contains("TODO"),
        "SECURITY.md still carries a placeholder instead of a real contact"
    );

    // The instruction not to file publicly is the whole point of the private
    // channel; losing it sends reports to the issue tracker.
    assert!(
        sec.to_ascii_lowercase()
            .contains("do not open a public issue"),
        "SECURITY.md no longer tells reporters to avoid public issues"
    );

    // And the project must actually point people at the policy.
    let readme = std::fs::read_to_string("README.md")?;
    assert!(
        readme.contains("SECURITY.md"),
        "README does not link SECURITY.md, so the policy is unreachable from \
         the front door"
    );
    Ok(())
}

/// Regression guard: the Code of Conduct once shipped with the enforcement
/// contact deleted (the INSERT-CONTACT-METHOD placeholder removed rather
/// than filled), leaving no way to report an incident.
#[test]
fn code_of_conduct_has_enforcement_contact() -> Result<(), TestError> {
    let coc = std::fs::read_to_string("CODE_OF_CONDUCT.md")?;
    assert!(
        !coc.to_ascii_uppercase().contains("[INSERT"),
        "unfilled Contributor Covenant placeholder"
    );
    // Anchor on the exact heading — "## Enforcement Responsibilities"
    // comes first in the covenant and would otherwise win the split.
    let enforcement = coc
        .split("## Enforcement\n")
        .nth(1)
        .ok_or("Enforcement section present")?;
    assert!(
        enforcement.contains('@') && enforcement.contains("mailto:"),
        "Enforcement section must name a working contact (mailto link)"
    );
    // And the repo actually points people at it.
    let readme = std::fs::read_to_string("README.md")?;
    assert!(
        readme.contains("CODE_OF_CONDUCT.md"),
        "README must link the Code of Conduct"
    );
    Ok(())
}

/// The man page must track the crate: its .TH version and LICENSE section
/// once rotted to "0.4.18" / "GPL-3.0-only" while Cargo.toml said 0.5.2 /
/// "MIT OR Apache-2.0" — a licensing contradiction, not just staleness.
#[test]
fn man_page_version_and_license_match_cargo() -> Result<(), TestError> {
    let man = include_str!("../man/sipnab.1");
    let version = env!("CARGO_PKG_VERSION");
    assert!(
        man.contains(&format!("\"sipnab {version}\"")),
        "man/sipnab.1 .TH version must be the crate version {version}"
    );
    assert!(
        !man.contains("GPL"),
        "man/sipnab.1 license drifted: Cargo.toml says MIT OR Apache-2.0"
    );
    assert!(
        man.contains("MIT OR Apache-2.0"),
        "man/sipnab.1 must state the MIT OR Apache-2.0 license"
    );
    Ok(())
}

/// Every file a version CUT has to touch, and the pattern that finds its
/// marker in that file.
///
/// **The list is the deliverable.** Cutting a release means moving the crate
/// version in every one of these, and until this existed the set was
/// recoverable only by grepping the tree and hoping. 0.5.159 was cut with
/// `man/sipnab.1` left at the previous version, and it was `man_page_...`
/// above — a bespoke test for one file — that caught it. A file added later
/// with no bespoke test of its own would not have been caught by anything.
///
/// Deliberately NOT a tree-wide scan for `sipnab <semver>`. That shape is all
/// over the docs as HISTORY — `sipnab 0.5.97 node=proxy-1` in a worked
/// transcript, `Measured against sipnab 0.5.71` in a design note — and a gate
/// demanding those move would be demanding output no fixer can produce. An
/// explicit list of sites, each with the pattern that finds the CURRENT
/// marker in it, is the rule that can actually be satisfied.
const CUT_MARKER_SITES: &[(&str, &str)] = &[
    ("Cargo.toml", r#"(?m)^version = "(\d+\.\d+\.\d+)""#),
    ("website/config.toml", r#"(?m)^version = "(\d+\.\d+\.\d+)""#),
    (
        "man/sipnab.1",
        r#"\.TH SIPNAB 1 "[^"]*" "sipnab (\d+\.\d+\.\d+)""#,
    ),
    (
        "docs/install.md",
        r"(?m)^sipnab (\d+\.\d+\.\d+) \(<hash>\) features:",
    ),
    (
        "docs/mcp-deploy.md",
        r"(?m)^\s*sipnab (\d+\.\d+\.\d+) \(<hash>\) features:",
    ),
];

/// Whether every cut marker in `text` is `want`, and how many were found.
fn stale_cut_markers(
    text: &str,
    pattern: &str,
    want: &str,
) -> Result<(Vec<String>, usize), TestError> {
    let re = regex::Regex::new(pattern)?;
    let mut stale = Vec::new();
    let mut found = 0usize;
    for c in re.captures_iter(text) {
        found += 1;
        if &c[1] != want {
            stale.push(c[1].to_string());
        }
    }
    Ok((stale, found))
}

/// Every file a cut must touch carries the crate version.
///
/// **First of four tests owed** for the two gates 0.5.159 turned red. It turns
/// "which files does a cut move?" from a grep into a list, and fails the day
/// one of them is left behind.
#[test]
fn every_file_a_cut_must_touch_carries_the_crate_version() -> Result<(), TestError> {
    let version = env!("CARGO_PKG_VERSION");
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for (file, pattern) in CUT_MARKER_SITES {
        let text = std::fs::read_to_string(repo.join(file))
            .map_err(|e| format!("{file} is on the cut list and cannot be read: {e}"))?;
        let (stale, found) = stale_cut_markers(&text, pattern, version)?;
        assert!(
            found > 0,
            "{file} is on the cut list and its marker pattern matched nothing. \
             Either the file stopped carrying a version marker — in which case \
             take it off the list — or the pattern rotted, in which case this \
             gate has been checking nothing."
        );
        assert!(
            stale.is_empty(),
            "{file} still says {stale:?} where the crate says {version}. A cut \
             moves every marker on this list together."
        );
    }
    Ok(())
}

/// **Second of four.** The comparison can fail.
///
/// A scan reporting nothing is indistinguishable from one whose pattern never
/// matches — the failure mode `found > 0` above guards for the real tree, and
/// this guards the predicate itself, in both directions.
#[test]
fn the_cut_marker_scan_fires_on_a_stale_file() -> Result<(), TestError> {
    let man = "\
.TH SIPNAB 1 \"2026-09-08\" \"sipnab 0.5.158\" \"User Commands\"\n";
    let pattern = r#"\.TH SIPNAB 1 "[^"]*" "sipnab (\d+\.\d+\.\d+)""#;

    let (stale, found) = stale_cut_markers(man, pattern, "0.5.159")?;
    assert_eq!(found, 1, "the marker must be found before it can be judged");
    assert_eq!(
        stale,
        vec!["0.5.158".to_string()],
        "the miss must be reported"
    );

    let (clean, found) = stale_cut_markers(man, pattern, "0.5.158")?;
    assert_eq!(found, 1);
    assert!(clean.is_empty(), "a current marker must not be reported");

    let (none, found) = stale_cut_markers("no marker here at all\n", pattern, "0.5.159")?;
    assert_eq!(found, 0, "a file with no marker must report zero matches");
    assert!(none.is_empty());
    Ok(())
}

/// **Third of four.** No line is claimed by both rules.
///
/// The crate version and the published version are two different facts that
/// are equal only between a release and the next cut, and conflating them is
/// what `published_version` exists to prevent. A file may legitimately carry
/// both — `website/config.toml` does — but no single PATTERN may match a line
/// the other rule owns, or a cut and a publish would fight over it forever.
#[test]
fn no_cut_marker_pattern_also_matches_a_published_marker() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let published = r#"published_version = "0.4.1""#;
    let release_date = r#"release_date = "2026-01-01""#;
    let download = "curl -fsSL https://sipnab.com/install.sh | SIPNAB_VERSION=0.4.1 sh";
    let rpm = "sudo dnf install ./sipnab-0.4.1-1.x86_64.rpm";
    let image = "docker pull ghcr.io/normb/sipnab:0.4.1";
    for (file, pattern) in CUT_MARKER_SITES {
        let re = regex::Regex::new(pattern)?;
        for line in [published, release_date, download, rpm, image] {
            assert!(
                !re.is_match(line),
                "{file}'s cut pattern matches {line:?}, which is a PUBLISHED \
                 marker. Those move after the tag, not at the cut, and a \
                 pattern claiming both makes one of the two moves impossible."
            );
        }
        assert!(
            repo.join(file).exists(),
            "{file} is on the cut list and is not in the tree"
        );
    }
    Ok(())
}

/// **Fourth of four.** The list covers the sites that already had bespoke
/// gates, so those gates and this one cannot disagree about a file.
///
/// `man_page_version_and_license_match_cargo` and
/// `site_version_matches_crate_version` each police one file. Naming the same
/// files here is what makes this a superset rather than a fourth opinion: if a
/// bespoke gate is ever deleted, the file stays covered.
#[test]
fn the_cut_list_covers_every_file_a_bespoke_version_gate_already_polices() -> Result<(), TestError>
{
    let listed: Vec<&str> = CUT_MARKER_SITES.iter().map(|(f, _)| *f).collect();
    for already_policed in ["man/sipnab.1", "website/config.toml", "Cargo.toml"] {
        assert!(
            listed.contains(&already_policed),
            "{already_policed} has a gate of its own and is not on the cut \
             list; the two would disagree the day one of them is changed"
        );
    }
    assert!(
        listed.len() >= 5,
        "the cut list has shrunk to {} entries — a release moves more markers \
         than that",
        listed.len()
    );
    Ok(())
}

/// "Current version" strings sprinkled through the install/benchmark docs
/// must equal the crate version — they sit outside the pre-commit gate that
/// keeps website/config.toml in sync, so they rot on every release without
/// this guard. Historical references (e.g. the benchmark provenance
/// "0.4.16") are deliberately NOT matched.
/// The `sipnab --version` sample a doc shows for a build of this tree, which
/// must name the crate version.
const VERSION_LINE_SAMPLE: &str = r"sipnab (\d+\.\d+\.\d+) \(<hash>\) features:";

/// A `--version` line captured from a real build is provenance, not a sample.
///
/// `docs/install.md` shows what the installed 0.5.232 rpm printed on Fedora 42,
/// with that build's tag and commit in the parentheses. That line says which
/// build produced the output, so a cut must not move it, and the crate-version
/// marker must not demand it. The sample that follows the crate writes the
/// placeholder `<hash>`, as `CUT_MARKER_SITES` already requires.
#[test]
fn a_captured_version_line_is_not_a_crate_version_sample() -> Result<(), TestError> {
    let re = regex::Regex::new(VERSION_LINE_SAMPLE)?;
    let captured = "sipnab 0.5.232 (v0.5.232 a62a3ac2) features: native,tui,audio";
    assert!(
        !re.is_match(captured),
        "VERSION_LINE_SAMPLE matches real captured output '{captured}', so a cut \
         would have to rewrite the version of a build that was really run"
    );
    let sample = "   sipnab 0.5.233 (<hash>) features: native,tui,audio";
    let cap = re
        .captures(sample)
        .ok_or("VERSION_LINE_SAMPLE no longer matches the <hash> sample")?;
    assert_eq!(
        &cap[1], "0.5.233",
        "VERSION_LINE_SAMPLE must capture the version of the <hash> sample '{sample}'"
    );
    Ok(())
}

/// The Cargo features a gnu release build is compiled with, and so prints
/// in its `--version` line: the `full` set of `Cargo.toml` and `bpf`, which
/// `release.yml` adds to `full` for the gnu targets.
fn gnu_release_features() -> Result<BTreeSet<String>, TestError> {
    let full = include_str!("../Cargo.toml")
        .lines()
        .find(|line| line.starts_with("full = ["))
        .ok_or("Cargo.toml has no `full = [` line")?;
    let mut features: BTreeSet<String> = regex::Regex::new(r#""([a-z0-9-]+)""#)?
        .captures_iter(full)
        .map(|cap| cap[1].to_string())
        .collect();
    let release = include_str!("../.github/workflows/release.yml");
    assert!(
        release.contains(r#"features="full""#) && release.contains(r#"features="${features},bpf""#),
        "release.yml no longer builds the gnu targets with `full` and adds `bpf`: \
         gnu_release_features must follow it"
    );
    features.insert("bpf".to_string());
    Ok(features)
}

/// What is wrong with `listed`, the feature list of a `--version` sample,
/// for a build compiled with `built`, when a build prints the features in
/// `printed` in that order. `None` when nothing is.
///
/// `printed` is what the binary under test prints. It need not hold every
/// feature of `built`: the order is checked for the features both name.
fn version_sample_fault(
    listed: &str,
    built: &BTreeSet<String>,
    printed: &[&str],
) -> Option<String> {
    let names: Vec<&str> = listed.split(',').collect();
    let named: BTreeSet<&str> = names.iter().copied().collect();
    if named.len() != names.len() {
        return Some("names a feature twice".to_string());
    }
    if let Some(missing) = built
        .iter()
        .find(|feature| !named.contains(feature.as_str()))
    {
        return Some(format!(
            "lacks `{missing}`, which the gnu release build prints"
        ));
    }
    if let Some(extra) = names.iter().find(|name| !built.contains(**name)) {
        return Some(format!(
            "names `{extra}`, which the gnu release build does not hold"
        ));
    }
    let shown: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| printed.contains(name))
        .collect();
    let order: Vec<&str> = printed
        .iter()
        .copied()
        .filter(|name| named.contains(name))
        .collect();
    (shown != order).then(|| format!("has {shown:?} where a build prints {order:?}"))
}

/// A `--version` sample with `<hash>` is the line a gnu release build of
/// this tree prints, so it lists that build's features, each once, in the
/// order `sipnab --version` prints them.
///
/// The samples in `docs/install.md` and `docs/mcp-deploy.md` ended with
/// `g729` from 0.5.249, when `fleet-store` joined `full`, to 0.5.254: the
/// release cut moved their version and nothing read the list after it.
/// This reads `Cargo.toml` and the feature list of the binary under test,
/// not a release build.
#[test]
fn a_version_sample_lists_the_features_of_the_gnu_release_build() -> Result<(), TestError> {
    let re = regex::Regex::new(&format!(r"{VERSION_LINE_SAMPLE} (\S+)"))?;
    let built = gnu_release_features()?;
    let printed = sipnab::cli::compiled_features();
    let mut samples = 0;
    let mut faults = Vec::new();
    for path in scanned_markdown()? {
        let text = std::fs::read_to_string(&path)?;
        for (number, line) in text.lines().enumerate() {
            let Some(cap) = re.captures(line) else {
                continue;
            };
            samples += 1;
            if let Some(fault) = version_sample_fault(&cap[2], &built, &printed) {
                faults.push(format!("{}:{}: {fault}", path.display(), number + 1));
            }
        }
    }
    assert!(
        samples >= 2,
        "{samples} `--version` sample(s) with <hash> were found; docs/install.md and \
         docs/mcp-deploy.md each show one"
    );
    assert!(
        faults.is_empty(),
        "a `--version` sample does not list the features of the gnu release build (`full` in \
         Cargo.toml and `bpf`):\n{}",
        faults.join("\n")
    );
    Ok(())
}

#[test]
fn a_version_sample_fault_names_what_is_wrong_with_the_list() -> Result<(), TestError> {
    let built: BTreeSet<String> = ["native", "api", "g729", "fleet-store"]
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    let printed = ["native", "api", "g729", "fleet-store"];
    let fault = |listed: &str| version_sample_fault(listed, &built, &printed);
    assert_eq!(
        fault("native,api,g729,fleet-store"),
        None,
        "the list a build prints has no fault"
    );
    assert_eq!(
        fault("native,api,g729"),
        Some("lacks `fleet-store`, which the gnu release build prints".to_string()),
        "the list of 0.5.248, shown for a later release, lacks the store"
    );
    assert_eq!(
        fault("native,api,g729,fleet-store,wasm"),
        Some("names `wasm`, which the gnu release build does not hold".to_string()),
        "a feature the release build is not compiled with"
    );
    assert_eq!(
        fault("native,api,g729,g729,fleet-store"),
        Some("names a feature twice".to_string()),
        "a feature named twice"
    );
    let fault = fault("native,g729,api,fleet-store").ok_or("a list out of order has a fault")?;
    assert!(
        fault.starts_with("has [\"native\", \"g729\", \"api\", \"fleet-store\"] where a build"),
        "a list in another order than a build prints: {fault}"
    );
    // A test binary without `fleet-store` still demands it of the sample,
    // and checks the order of the features it does print.
    assert_eq!(
        version_sample_fault("native,api,g729,fleet-store", &built, &["native", "api"]),
        None,
        "the order is checked for the features the binary under test prints"
    );
    assert_eq!(
        version_sample_fault("native,api,g729", &built, &["native", "api"]),
        Some("lacks `fleet-store`, which the gnu release build prints".to_string()),
        "a binary without the store still demands it of the sample"
    );
    Ok(())
}

#[test]
fn docs_current_version_markers_match_cargo() -> Result<(), TestError> {
    let version = env!("CARGO_PKG_VERSION");

    // Markers that tell a reader WHICH VERSION TO DOWNLOAD track the last
    // PUBLISHED release, not the crate version in the tree. They are two
    // different facts, and this list used to conflate them exactly the way
    // `/download` did before `published_version` existed: a release commit
    // bumps `Cargo.toml`, this gate then demanded the docs say the new number,
    // and for the whole commit -> CI -> tag -> release-build window the
    // documented `SIPNAB_VERSION=x.y.z` named a release that did not exist. A
    // reader copying that line got a 404 from install.sh.
    //
    // `install.sh` itself is unaffected — with `SIPNAB_VERSION` unset it asks
    // the API for the latest release — so this only ever bit the person who
    // followed the documented pinned example.
    let published = regex::Regex::new(r#"(?m)^published_version = "([^"]+)""#)?
        .captures(include_str!("../website/config.toml"))
        .ok_or("website/config.toml has no published_version")?[1]
        .to_string();
    // The docs/install.md markers are scripts/download-markers.txt, the list
    // scripts/advertise-release.py moves when the advertised release changes
    // (pages.yml at deploy time, and the advertisement commit a release pull
    // request carries). One list, so the writer cannot move a line this gate
    // does not check, or miss one it does. The mirror's `e.g.` line stays
    // here: site_pages_mirror_is_current already holds the rest of the mirror
    // byte-for-byte to docs/install.md.
    let install = include_str!("../docs/install.md");
    let mut download_markers: Vec<(&str, &str, &str)> =
        include_str!("../scripts/download-markers.txt")
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .map(|pattern| ("docs/install.md", install, pattern))
            .collect();
    assert!(
        download_markers.len() >= 12,
        "scripts/download-markers.txt lists {} markers; install.md names the \
         release to download on more lines than that",
        download_markers.len()
    );
    download_markers.push((
        "website/content/docs/install.md",
        include_str!("../website/content/docs/install.md"),
        r"e\.g\. (\d+\.\d+\.\d+)",
    ));
    for (path, text, pattern) in &download_markers {
        let re = regex::Regex::new(pattern)?;
        let mut matched = false;
        for cap in re.captures_iter(text) {
            matched = true;
            assert_eq!(
                &cap[1], published,
                "{path}: download marker '{pattern}' names {} but the last \
                 PUBLISHED release is {published} — a reader copying this would \
                 fetch a version that does not exist yet. Download instructions \
                 track published_version, not Cargo.toml.",
                &cap[1]
            );
        }
        assert!(
            matched,
            "{path}: expected at least one '{pattern}' marker; the doc changed \
             — update the marker list"
        );
    }

    // (path, contents, marker regex whose capture 1 must be the CRATE version)
    let sources: &[(&str, &str, &str)] = &[
        (
            "docs/install.md",
            include_str!("../docs/install.md"),
            VERSION_LINE_SAMPLE,
        ),
        (
            "website/content/docs/install.md",
            include_str!("../website/content/docs/install.md"),
            VERSION_LINE_SAMPLE,
        ),
        // The benchmarks pages deliberately have NO current-version marker.
        //
        // They used to. Both carried "the current release X is N later", and
        // this list required X to equal the crate version — so every release
        // mechanically advanced it, and the sentence went on looking current
        // while the measurement behind it aged twenty-nine releases. The gate
        // was not merely failing to catch the staleness; it was manufacturing
        // the appearance of freshness.
        //
        // The pages now state the release they were MEASURED on, which is a
        // historical fact and must not track Cargo.toml. It is gated instead by
        // benchmark_pages_agree_on_what_was_measured, below.
        // The `sipnab X.Y.Z (…) features:` sample output was only gated in the
        // install pages; the MCP walkthroughs print it too.
        //
        // Scope note: this pattern only matches the form with a commit hash in
        // parentheses. A bare `sipnab 0.5.20 features:` line once slipped
        // through and sat stale for 23 releases. It is gone now, and the
        // remaining version mention in those pages is a deliberately historical
        // "verified at 0.5.20" — which does not rot — so there is nothing left
        // for a no-paren pattern to guard. Do not reintroduce a bare
        // `sipnab <version> features:` sample without gating it.
        (
            "docs/mcp-deploy.md",
            include_str!("../docs/mcp-deploy.md"),
            VERSION_LINE_SAMPLE,
        ),
        (
            "website/content/docs/mcp-deploy.md",
            include_str!("../website/content/docs/mcp-deploy.md"),
            VERSION_LINE_SAMPLE,
        ),
        // `website/content/docs/api.md` used to be gated here on an
        // `as of <version>` marker, and the entry is gone for the same reason
        // the benchmark pages lost theirs.
        //
        // The sentence it tracked said "as of <version> nothing in the capture
        // path records into sipnab_security_alerts_total", and this gate
        // advanced that version on every release. The recording call landed in
        // `AlertEngine::fire`, `firing_an_alert_moves_the_metric` stopped being
        // ignored, and the sentence became false — while this gate went on
        // dutifully renumbering it, which made a stale claim look freshly
        // checked. The gate was not failing to catch the rot. It was dressing
        // it up.
        //
        // The paragraph now describes what the metric does and dates the old
        // behavior as history ("up to 0.5.74"), which must NOT track
        // Cargo.toml. Nothing on that page names a current version any more, so
        // nothing there belongs in this list.
        // The `server_capabilities` sample in the diagnostic cookbook. It is
        // real captured output, so it names the build that produced it — which
        // is exactly why it needs gating rather than trusting: the recipes are
        // there to be recognized mid-incident, and a reader comparing their own
        // output against a version three releases stale has to work out whether
        // the difference matters.
        //
        // Distinct from the `sipnab X.Y.Z (` pattern above because this is a
        // JSON field rather than a `--version` line. It went in ungated and is
        // listed here rather than left to rot the way the bare
        // `sipnab 0.5.20 features:` sample did for 23 releases.
        //
        // `\s*` after the colon, and that is the third time this gate has been
        // caught by the same shape. A sample written as compact JSON --
        // `"version":"0.5.73"`, no space -- sat on THIS page, already in this
        // list, and drifted 50 releases because the pattern demanded a space
        // the line did not have. A gate that reads one spelling of the thing
        // it watches reports green on every other spelling.
        (
            "docs/mcp-deploy.md",
            include_str!("../docs/mcp-deploy.md"),
            r#""version":\s*"(\d+\.\d+\.\d+)""#,
        ),
        (
            "website/content/docs/mcp-deploy.md",
            include_str!("../website/content/docs/mcp-deploy.md"),
            r#""version":\s*"(\d+\.\d+\.\d+)""#,
        ),
        // The same server_capabilities sample appears in the MCP reference,
        // on the page for the `server` bundle that holds the tool.
        // Gating only the walkthrough left this one drifting: it still named
        // 0.5.69 after the crate moved to 0.5.70, in the same release that
        // added the gate. Two copies of one sample, one of them watched.
        //
        // Anchored on the `features` key that follows it, because the
        // reference also carries the `tfps_status` sample, whose `version` is
        // the toll-fraud prevention peer's own (0.1.0) and must never track
        // this crate. The bare pattern read that one as sipnab's and demanded
        // 0.5.147 of a program that is not sipnab.
        (
            "docs/mcp-tools-server.md",
            include_str!("../docs/mcp-tools-server.md"),
            r#""version":\s*"(\d+\.\d+\.\d+)",\s*"features""#,
        ),
        (
            "website/content/docs/mcp-tools-server.md",
            include_str!("../website/content/docs/mcp-tools-server.md"),
            r#""version":\s*"(\d+\.\d+\.\d+)",\s*"features""#,
        ),
    ];
    for (path, text, pattern) in sources {
        let re = regex::Regex::new(pattern)?;
        let mut matched = false;
        for cap in re.captures_iter(text) {
            matched = true;
            assert_eq!(
                &cap[1], version,
                "{path}: current-version marker '{pattern}' names {} but the crate \
                 is {version} — update the doc (or this marker list)",
                &cap[1]
            );
        }
        assert!(
            matched,
            "{path}: expected at least one '{pattern}' marker; the doc changed — \
             update the marker list"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The benchmarks page exists twice — docs/benchmarks.md (source of the GitHub
// Wiki) and website/content/docs/benchmarks.md (the site) — with deliberately
// different framing but the SAME measured data. A re-benchmark once landed
// only on the website (0.5.18 numbers) while the wiki kept publishing the
// 0.4.16 tables plus a perf claim the same PR had retracted. The prose may
// differ; the tables may not.
// ---------------------------------------------------------------------------

/// The markdown table rows of docs/benchmarks.md and the website benchmarks page are identical.
#[test]
fn benchmark_tables_match_between_docs_and_website() -> Result<(), TestError> {
    /// The markdown table rows (lines starting with `|`) of a document,
    /// trailing whitespace trimmed.
    fn rows(text: &str) -> Vec<&str> {
        text.lines()
            .filter(|l| l.starts_with('|'))
            .map(str::trim_end)
            .collect()
    }
    let docs = rows(include_str!("../docs/benchmarks.md"));
    let site = rows(include_str!("../website/content/docs/benchmarks.md"));
    assert_eq!(
        docs, site,
        "benchmark tables differ between docs/benchmarks.md (wiki source) and \
         website/content/docs/benchmarks.md — re-benchmarks must update BOTH \
         files in the same commit, or the wiki publishes stale numbers"
    );
    Ok(())
}

/// `response_class()` agrees with the classification in the reference page.
///
/// `docs/sip-response-codes.md` groups all 75 registry codes under seven class
/// headings, and `sipnab::sip::response_codes::response_class` decides the same
/// question in code. Two statements of one fact is the bug class this repository
/// keeps finding: the dialog state machine restated it a third way, as inline
/// ranges across four handlers, and two defects lived in the gaps.
///
/// Reads the page rather than a copy of it, so adding a code to the doc without
/// teaching the classifier fails here.
#[test]
fn response_class_matches_the_documented_table() -> Result<(), TestError> {
    use sipnab::sip::response_codes::{ResponseClass, response_class};

    let doc = include_str!("../docs/sip-response-codes.md");
    // Section heading -> class. The page titles them for a reader; map back.
    let heading_class = |h: &str| -> Option<ResponseClass> {
        match h {
            "1xx provisional" => Some(ResponseClass::Provisional),
            "2xx success" => Some(ResponseClass::Success),
            "3xx redirect" => Some(ResponseClass::Redirect),
            "Challenge" => Some(ResponseClass::Challenge),
            "Canceled" => Some(ResponseClass::Canceled),
            "Declined" => Some(ResponseClass::Declined),
            "Failure" => Some(ResponseClass::Failure),
            _ => None,
        }
    };
    let row = regex::Regex::new(r"(?m)^\| `(\d{3})` \|")?;
    let head = regex::Regex::new(r"(?m)^## (.+)$")?;

    let mut current: Option<ResponseClass> = None;
    let mut checked = 0usize;
    for line in doc.lines() {
        if let Some(c) = head.captures(line) {
            current = heading_class(c[1].trim());
            continue;
        }
        let Some(c) = row.captures(line) else {
            continue;
        };
        let Some(expected) = current else { continue };
        let code: u16 = c[1].parse()?;
        assert_eq!(
            response_class(code),
            expected,
            "docs/sip-response-codes.md files {code} under {expected:?}, but \
             response_class() says {:?}",
            response_class(code)
        );
        checked += 1;
    }
    assert_eq!(
        checked, 75,
        "checked {checked} codes against the page, expected all 75 — the table \
         shape changed and this gate is reading less than it claims"
    );
    Ok(())
}

/// Every `DialogState` value appears in the docs that enumerate them.
///
/// Three pages list the states as prose — the filter DSL's valid values, the
/// REST API's `state` query parameter, and the `sipnab_dialogs_total{state}`
/// metric — and a fourth enumeration lives in `config_wiring_test`. None of the
/// four is compiler-enforced, unlike the five `match` arms over the enum, which
/// cannot compile if a variant is missed.
///
/// That asymmetry is the whole reason this exists: adding `Redirected` broke
/// five matches loudly and would have left four lists quietly wrong. A filter
/// value nobody documents is a filter nobody uses.
#[test]
fn documented_dialog_states_cover_the_enum() -> Result<(), TestError> {
    // The enumeration, mirrored from `DialogState`. Adding a variant without
    // adding it here passes; adding it here without documenting it fails, which
    // is the direction that matters — the docs are what a reader has.
    const STATES: [&str; 13] = [
        "Trying",
        "Ringing",
        "InCall",
        "Completed",
        "Canceled",
        "Failed",
        "Redirected",
        "Registered",
        "Expired",
        "Pending",
        "Active",
        "Terminated",
        "Transferring",
    ];
    let pages: [(&str, &str); 2] = [
        ("docs/filter-dsl.md", include_str!("../docs/filter-dsl.md")),
        ("docs/rest-api.md", include_str!("../docs/rest-api.md")),
    ];
    for (path, text) in pages {
        for state in STATES {
            assert!(
                text.contains(&format!("`{state}`")),
                "{path} never mentions the `{state}` dialog state — a reader \
                 cannot filter on a value the page does not list"
            );
        }
    }
    Ok(())
}

/// Docs that state the fuzz-target count as current must match the tree.
///
/// `docs/fault-model.md` also names every target, so a new one added without
/// touching that list leaves the page describing a fuzz surface smaller than
/// the real one — a security-facing page understating security coverage.
/// Nothing checked either the number or the names.
#[test]
fn fuzz_target_count_and_names_match_the_tree() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    let mut actual: Vec<String> = std::fs::read_dir(repo.join("fuzz/fuzz_targets"))?
        .filter_map(|e| {
            let p = e.ok()?.path();
            if p.extension()? != "rs" {
                return None;
            }
            Some(p.file_stem()?.to_str()?.to_string())
        })
        .collect();
    actual.sort();

    let n = actual.len();
    for (path, text) in [
        (
            "docs/fault-model.md",
            include_str!("../docs/fault-model.md"),
        ),
        (
            "docs/architecture.md",
            include_str!("../docs/architecture.md"),
        ),
    ] {
        assert!(
            text.contains(&format!("{n} targets")) || text.contains(&format!("targets ({n})")),
            "{path} does not state the real fuzz-target count ({n}); a target was \
             added or removed without updating the docs that advertise it"
        );
    }

    // fault-model.md also enumerates them. The prose uses deliberate shorthand
    // (`sdp` for sdp_parser, `websocket` for websocket_frame), so matching
    // names one-to-one would be brittle and would rot the first time a target
    // is called something like `foo_decoder`. The durable invariant is that the
    // list is as long as the directory: that catches a target added with the
    // count bumped but the list left short, which is the realistic mistake.
    let fault = include_str!("../docs/fault-model.md");
    let listed = fault
        .split_once("targets:")
        .and_then(|(_, rest)| rest.split_once('.'))
        .map(|(list, _)| list.split(',').filter(|s| !s.trim().is_empty()).count())
        .ok_or("docs/fault-model.md no longer enumerates the fuzz targets after 'targets:'")?;
    assert_eq!(
        listed, n,
        "docs/fault-model.md names {listed} fuzz targets but {n} exist in \
         fuzz/fuzz_targets/ — the security-facing page is describing a smaller \
         fuzz surface than the tree actually has"
    );
    Ok(())
}

/// The ROOT `Cargo.lock` pins sipnab's own version and must match the crate.
///
/// The sibling gate below has covered `fuzz/Cargo.lock` since 0.5.48. This one
/// did not exist, and the asymmetry had exactly the effect you would predict:
/// the fuzz lockfile was caught at every release and the root lockfile was
/// caught by nobody. 0.5.120 shipped a tag naming 0.5.119 here, and 0.5.121
/// shipped a tag naming 0.5.120 — the second one AFTER the first was noticed,
/// because the only thing standing between it and the tag was somebody
/// remembering to look.
///
/// The artefacts are unaffected: cargo rewrites the lockfile during the build,
/// so the published binaries carry the right version. What ships wrong is the
/// tagged SOURCE — a tree whose `Cargo.toml` and `Cargo.lock` disagree about
/// what release it is, which is a thing anyone reproducing a build has to
/// explain to themselves.
///
/// It is the same failure mode the fuzz gate was written for, and the fix is
/// the same: `cargo update -p sipnab` (or any cargo command) and commit the
/// result with the bump.
#[test]
fn root_lockfile_pins_the_current_crate_version() -> Result<(), TestError> {
    let manifest = std::fs::read_to_string("Cargo.toml")?;
    let crate_version = manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = \""))
        .and_then(|v| v.split('"').next())
        .ok_or("Cargo.toml carries a version")?;

    // Read what GIT holds, never the working tree.
    //
    // Any cargo command rewrites Cargo.lock to match Cargo.toml, and a test
    // runs under cargo -- so by the time this line executes, the file on disk
    // has already been repaired and agrees with the manifest no matter what
    // was committed. A first version of this gate read the file and could not
    // fail: mutating the lockfile to the previous version left the test green,
    // because cargo had fixed it before the assertion ran.
    //
    // That self-healing is also WHY the defect ships. Locally everything looks
    // right; the staleness exists only in the committed bytes. So the index is
    // what gets checked, which is the content about to become a commit.
    //
    // The sibling fuzz gate below reads its file directly and is sound doing
    // so, for a reason worth stating: `cargo test` at the repository root
    // never touches `fuzz/Cargo.lock`, so nothing repairs it underfoot.
    let staged = std::process::Command::new("git")
        .args(["show", ":Cargo.lock"])
        .output()?;
    assert!(
        staged.status.success(),
        "could not read Cargo.lock from the git index: {}",
        String::from_utf8_lossy(&staged.stderr)
    );
    let lock = String::from_utf8(staged.stdout)?;
    let locked = lock
        .split("\n[[package]]\n")
        .find(|block| block.starts_with("name = \"sipnab\"\n"))
        .and_then(|block| block.lines().find_map(|l| l.strip_prefix("version = \"")))
        .and_then(|v| v.split('"').next())
        .ok_or("Cargo.lock carries a [[package]] entry for sipnab")?;

    assert_eq!(
        locked, crate_version,
        "the COMMITTED Cargo.lock pins sipnab {locked} but the crate is \
         {crate_version}. The file on disk is already correct -- cargo repairs \
         it -- so this is only ever fixed by STAGING it: `cargo update -p \
         sipnab && git add Cargo.lock`, with the version bump. Left behind, \
         the tag carries a tree whose manifest and lockfile disagree about \
         which release it is, which is what 0.5.120 and 0.5.121 both shipped."
    );
    Ok(())
}

/// `fuzz/Cargo.lock` pins sipnab's own version and must match the crate.
///
/// The fuzz workspace is separate, so a hand-edited version bump updates
/// `Cargo.toml`, `website/config.toml` and the man page — all of which are
/// gated — and silently leaves this one behind. It happened at 0.5.48, which
/// shipped with the lockfile still naming 0.5.47, and nothing anywhere noticed:
/// no hook, no workflow, no test looked at this file.
#[test]
fn fuzz_lockfile_pins_the_current_crate_version() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = std::fs::read_to_string(repo.join("fuzz/Cargo.lock"))?;

    // The [[package]] block whose name is sipnab; its `version` is the pin.
    let pinned = lock
        .split("[[package]]")
        .find(|block| block.contains("name = \"sipnab\""))
        .and_then(|block| {
            block
                .lines()
                .find_map(|l| l.trim().strip_prefix("version = "))
                .map(|v| v.trim().trim_matches('"').to_string())
        })
        .ok_or("no sipnab [[package]] entry in fuzz/Cargo.lock")?;

    assert_eq!(
        pinned,
        env!("CARGO_PKG_VERSION"),
        "fuzz/Cargo.lock pins sipnab {pinned} but the crate is {} — run \
         `cargo update -p sipnab --manifest-path fuzz/Cargo.toml` (or any cargo \
         command in fuzz/) and commit the result with the version bump",
        env!("CARGO_PKG_VERSION")
    );
    Ok(())
}

/// `bpf/Cargo.lock` pins `sipnab-bpf-types` and must match that crate's version.
///
/// The kernel programs are a separate workspace that reaches the shared types
/// through the symlink `bpf/sipnab-bpf-types`. Bumping the types crate updates
/// the root lockfile and leaves this one behind, and the release build runs
/// `--locked`: 0.5.226's pull request failed its reproducible build on
/// "cannot update the lock file bpf/Cargo.lock because --locked" after the cut
/// moved the crate to 0.1.3. `cargo test` at the root never touches this file,
/// so reading it from disk sees what is committed.
#[test]
fn bpf_lockfile_pins_the_current_bpf_types_version() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(repo.join("crates/sipnab-bpf-types/Cargo.toml"))?;
    let declared = manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = \""))
        .and_then(|v| v.split('"').next())
        .ok_or("crates/sipnab-bpf-types/Cargo.toml carries a version")?;
    let lock = std::fs::read_to_string(repo.join("bpf/Cargo.lock"))?;
    let pinned = lock
        .split("[[package]]")
        .find(|block| block.contains("name = \"sipnab-bpf-types\""))
        .and_then(|block| {
            block
                .lines()
                .find_map(|l| l.trim().strip_prefix("version = "))
                .map(|v| v.trim().trim_matches('"').to_string())
        })
        .ok_or("no sipnab-bpf-types [[package]] entry in bpf/Cargo.lock")?;
    assert_eq!(
        pinned, declared,
        "bpf/Cargo.lock pins sipnab-bpf-types {pinned} but the crate is {declared}; \
         run `cargo update -p sipnab-bpf-types --offline` in bpf/ and commit the \
         result with the version bump"
    );
    Ok(())
}

/// Both benchmark pages must name the same measured build and date, that build
/// must be one that exists, and it must be the build `bench/baseline.json`
/// records.
///
/// This replaces the old `current release X.Y.Z` marker, which required the
/// pages to name the crate version and so re-stamped them as current at every
/// release without anything being re-measured. What matters is not that the
/// page names today's version — it is that both trees agree on which build
/// produced the numbers.
///
/// **The attribution is a LOCAL RELEASE BUILD, not a published artifact, and
/// that changed on 2026-09-09 for a reason worth recording.** This gate used
/// to demand the phrase "released X.Y.Z artifact, checksum-verified" while
/// `bench/baseline.json` demanded the opposite in its own comment — "Measured
/// on a LOCAL release build of the recorded commit, not on a release artifact",
/// because the nightly throughput gate has to catch a regression the day it
/// lands rather than once it has shipped. Two gates asking for two different
/// binaries is how the page came to publish 3.23M while the baseline recorded
/// 3.25M: both were honest, and they were measuring different programs. One
/// binary now, named in one place.
#[test]
fn benchmark_pages_agree_on_what_was_measured() -> Result<(), TestError> {
    let re = regex::Regex::new(
        r"local release build of (\d+\.\d+\.\d+) \(`([0-9a-f]+)`\), (\d{4}-\d{2}-\d{2})",
    )?;

    let baseline: serde_json::Value = serde_json::from_str(include_str!("../bench/baseline.json"))?;
    let recorded = |k: &str| -> Result<String, TestError> {
        Ok(baseline["measured"][k]
            .as_str()
            .ok_or_else(|| format!("bench/baseline.json has no measured.{k}"))?
            .to_string())
    };
    let want = (recorded("version")?, recorded("commit")?, recorded("date")?);

    for (path, text) in [
        ("docs/benchmarks.md", include_str!("../docs/benchmarks.md")),
        (
            "website/content/docs/benchmarks.md",
            include_str!("../website/content/docs/benchmarks.md"),
        ),
    ] {
        let cap = re.captures(text).ok_or_else(|| {
            format!(
                "{path}: no 'local release build of X.Y.Z (`hash`), YYYY-MM-DD' \
                 statement. Every number on this page comes from one build on one \
                 day; if the page will not say which, the numbers are unattributable."
            )
        })?;
        let found = (cap[1].to_string(), cap[2].to_string(), cap[3].to_string());
        assert_eq!(
            found, want,
            "{path} says its tables were measured on {found:?} and \
             bench/baseline.json records {want:?}. The page and the throughput \
             gate must describe the same run — they came apart three times while \
             that was a convention rather than a test."
        );
    }

    // You cannot have measured a version that does not exist yet.
    let crate_version = env!("CARGO_PKG_VERSION");
    let parse = |v: &str| -> Result<Vec<u32>, TestError> {
        v.split('.')
            .map(|p| -> Result<_, TestError> { Ok(p.parse()?) })
            .collect::<Result<_, TestError>>()
    };
    assert!(
        parse(&want.0)? <= parse(crate_version)?,
        "benchmarks claim to be measured on {}, which is newer than the \
         crate version {crate_version}",
        want.0
    );
    Ok(())
}

/// The benchmark harness the benchmarks page cites must exist in the repo.
///
/// From 0.5.18 to 0.5.46 the page claimed "every number here is reproducible"
/// and called the listed commands "the full recipe", while the corpus generator
/// sat in an unpublished repository. Nobody could re-run a single number,
/// including on the reference host the methodology names. Nothing detected it
/// because nothing looked.
#[test]
fn benchmark_harness_is_published() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for f in [
        "bench/carrier.py",
        "bench/scaling.sh",
        "bench/compare.sh",
        "bench/README.md",
    ] {
        assert!(
            repo.join(f).is_file(),
            "{f} is missing, but docs/benchmarks.md tells readers to run it. \
             A reproducibility claim whose harness is absent is not a claim."
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["bench/scaling.sh", "bench/compare.sh"] {
            let mode = std::fs::metadata(repo.join(f))?.permissions().mode();
            assert!(
                mode & 0o111 != 0,
                "{f} is not executable, so the documented `bench/…` invocation fails"
            );
        }
    }
    Ok(())
}

/// The corpus figures quoted on the benchmarks page must be what the generator
/// actually produces.
///
/// The page names an exact composition — 535,000 packets, 35,000 SIP, 500,000
/// RTP, 93.5% — and readers use those to confirm they rebuilt the right corpus.
/// Generating the full 128 MB in a unit test would be wasteful, so this runs a
/// 1/100-scale corpus and requires it to scale exactly. Change the packet mix
/// and this fails rather than letting the page describe a corpus that no longer
/// exists.
#[test]
fn carrier_generator_produces_the_documented_corpus() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let scratch = test_scratch::ScratchDir::new("sipnab-carrier-")?;
    let tmp = scratch.join("carrier.pcap");

    let out = std::process::Command::new("python3")
        .arg(repo.join("bench/carrier.py"))
        .args(["--calls", "50", "--quiet", "--out"])
        .arg(&tmp)
        .current_dir(repo)
        .output()?;
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.status.success(),
        "bench/carrier.py failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 50 calls is exactly 1/100 of the documented corpus, so the sample's
    // composition must be the published one divided by 100.
    let summary = String::from_utf8_lossy(&out.stdout);
    let expected = "5350 packets (350 SIP, 5000 RTP = 93.5%), 50 calls";
    assert!(
        summary.contains(expected),
        "bench/carrier.py no longer produces the documented packet mix.\n  \
         expected to contain: {expected}\n  got: {}",
        summary.trim()
    );

    // …and the page must still quote the 100x figures that sample implies.
    for doc in [
        include_str!("../docs/benchmarks.md"),
        include_str!("../website/content/docs/benchmarks.md"),
    ] {
        for claim in ["535,000 packets", "35,000 SIP", "500,000 RTP", "93.5%"] {
            assert!(
                doc.contains(claim),
                "benchmarks page no longer states {claim:?}, but bench/carrier.py \
                 still produces it at --calls 5000 (100x the generated sample)"
            );
        }
    }
    Ok(())
}

/// Every capability an operator can choose must be findable on the HOMEPAGE.
///
/// The README table (below) proves a feature is *documented*. This proves it is
/// *discoverable*, which is a different thing and the one that failed: the eBPF
/// TLS capture shipped in 0.5.102 fully documented -- a developer page, two
/// cookbook recipes, six flags with runnable examples -- and the word "eBPF"
/// appeared ZERO times on the homepage and zero times on the internals index.
/// It was written up throughout as "uprobe" and "BPF", which is accurate and is
/// not the word anyone searches for. The owner could not find his own feature.
///
/// So each non-default, user-facing feature names the phrase a reader would
/// actually look for. The map is explicit rather than derived, because
/// `bpf` -> "eBPF" is a judgement about vocabulary that no rule can infer --
/// and adding a feature without deciding how a reader finds it fails here.
#[test]
fn the_homepage_names_every_capability_a_reader_would_search_for() -> Result<(), TestError> {
    let home = include_str!("../website/templates/index.html");
    // (cargo feature, the phrase a reader searches for)
    let must_appear: &[(&str, &str)] = &[
        ("tls", "TLS"),
        ("hep", "HEP"),
        ("mcp", "MCP"),
        ("metrics", "Prometheus"),
        ("plugins", "plugin"),
        ("wasm", "browser"),
        // The one this test exists for.
        ("bpf", "eBPF"),
    ];
    let manifest = include_str!("../Cargo.toml");
    let features_block = manifest
        .split("[features]")
        .nth(1)
        .ok_or("Cargo.toml has a [features] table")?
        .split("\n[")
        .next()
        .ok_or("features table terminates")?;

    let mut missing = Vec::new();
    for (feature, phrase) in must_appear {
        assert!(
            features_block.contains(&format!("{feature} = [")),
            "the map names a `{feature}` feature that Cargo.toml does not define"
        );
        if !home.contains(phrase) {
            missing.push(format!("`{feature}` -> no \"{phrase}\" on the homepage"));
        }
    }
    assert!(
        missing.is_empty(),
        "a capability a reader cannot find is not documented, however well it is \
         written up elsewhere:\n  {}",
        missing.join("\n  ")
    );
    Ok(())
}

/// Whether a markdown feature table has a ROW whose first cell is `name`.
///
/// Both tables spell the first cell the same way — a pipe, optional spaces, the
/// name in backticks — so one reader serves both.
fn has_feature_row(page: &str, name: &str) -> bool {
    let cell = format!("`{name}`");
    page.lines().any(|line| {
        line.trim_start()
            .strip_prefix('|')
            .is_some_and(|rest| rest.trim_start().starts_with(&cell))
    })
}

/// Every `[features]` key in Cargo.toml must appear in BOTH feature tables —
/// the README's and the install page's.
///
/// `metrics` is a DEFAULT feature that was absent from the README for several
/// releases, so a reader could not discover it existed. The install page then
/// repeated the failure with `vcon`: the gate covered README.md alone, so the
/// page a reader is SENT to for feature questions — `docs/library.md` answers
/// every one of them by pointing at `install.md#feature-flags` — was the one
/// place that denied the feature existed. A table a reader is routed to has to
/// be under the same gate as the one they might stumble on.
#[test]
fn feature_tables_cover_every_cargo_feature() -> Result<(), TestError> {
    let manifest = include_str!("../Cargo.toml");
    let readme = include_str!("../README.md");
    let install = include_str!("../docs/install.md");

    let features_block = manifest
        .split("[features]")
        .nth(1)
        .ok_or("Cargo.toml has a [features] section")?
        .split("\n[")
        .next()
        .ok_or("features section terminates")?;

    let mut missing = Vec::new();
    let mut seen = 0;
    for line in features_block.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, _)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name == "default" {
            continue;
        }
        seen += 1;
        // A ROW, not a mention. `contains("`vcon`")` passes on the `full`
        // row's "+ `vcon`" alone, so deleting the feature's own row leaves the
        // gate green while the reader loses the entry describing it. Verified
        // by mutation: the substring form survived that deletion.
        if !has_feature_row(readme, name) {
            missing.push(format!("README.md: {name}"));
        }
        if !has_feature_row(install, name) {
            missing.push(format!("docs/install.md: {name}"));
        }
    }

    // 14 -> 15: `archive`, password-protected ZIP input.
    // 15 -> 16: `opus`, Ogg Opus recordings in vCon containers.
    // 16 -> 17: `g729`, G.729 decoding with user-installed tables.
    // 17 -> 18: `fleet-store`, the fleet center's history store.
    assert_eq!(
        seen, 18,
        "feature extraction found {seen} features, expected 18. Bump when a \
         feature is added; a drop means the parser stopped reading Cargo.toml's \
         table and the comparison below narrowed."
    );
    assert!(
        missing.is_empty(),
        "a feature table is missing an entry: {}",
        missing.join(", ")
    );
    Ok(())
}

/// `Cargo.toml`'s `[features]` as name -> direct members, `dep:` prefixes
/// stripped. `default` is left out: it is a selection, not a feature.
fn cargo_features() -> Result<std::collections::BTreeMap<String, Vec<String>>, TestError> {
    let manifest: toml::Table = include_str!("../Cargo.toml").parse()?;
    let table = manifest
        .get("features")
        .and_then(toml::Value::as_table)
        .ok_or("Cargo.toml has a [features] table")?;
    let mut out = std::collections::BTreeMap::new();
    for (name, members) in table {
        if name == "default" {
            continue;
        }
        let members = members
            .as_array()
            .ok_or("a feature is a list")?
            .iter()
            .filter_map(toml::Value::as_str)
            .map(|m| m.strip_prefix("dep:").unwrap_or(m).to_string())
            .collect();
        out.insert(name.clone(), members);
    }
    Ok(out)
}

/// The rows of the feature table on `page`, as `(feature, second cell, third
/// cell)`, in page order.
fn feature_table_rows(page: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut in_table = false;
    for line in page.lines() {
        let trimmed = line.trim();
        // The install and build pages head it `Feature | Description`, the
        // README `Flag | What it adds`; the first cell is the feature either way.
        if trimmed.starts_with("| Feature | Description |")
            || trimmed.starts_with("| Flag | What it adds |")
        {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !trimmed.starts_with('|') {
            if !out.is_empty() {
                break;
            }
            continue;
        }
        let cells: Vec<&str> = trimmed.trim_matches('|').split(" | ").collect();
        let Some(name) = cells
            .first()
            .and_then(|c| c.trim().strip_prefix('`'))
            .and_then(|c| c.strip_suffix('`'))
        else {
            continue;
        };
        out.push((
            name.to_string(),
            cells
                .get(1)
                .map_or_else(String::new, |c| c.trim().to_string()),
            cells
                .get(2)
                .map_or_else(String::new, |c| c.trim().to_string()),
        ));
    }
    out
}

/// The backticked names in a table cell, outside any parenthesis.
///
/// `(plugin: \`rodio\`)` on the `audio` row names what the separate audio
/// plugin links, not a member of the feature.
fn backticked_outside_parens(cell: &str) -> std::collections::BTreeSet<String> {
    let mut depth = 0usize;
    let mut kept = String::new();
    for c in cell.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => kept.push(c),
            _ => {}
        }
    }
    kept.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

/// The install page's feature table states each feature's direct members, and
/// its `full` row lists exactly what `full` turns on.
///
/// The row check above proves a feature is NAMED. It cannot see a row that
/// names the feature and misstates it: the dependency cells of `api`,
/// `metrics` and `vcon` all omitted the `rustls` each one pulls in, and a
/// `full` row can drop a member while every feature keeps its own row.
#[test]
fn the_install_feature_table_states_what_cargo_toml_declares() -> Result<(), TestError> {
    let features = cargo_features()?;
    let mut wrong = Vec::new();
    for (page, text) in [
        ("README.md", include_str!("../README.md")),
        ("docs/install.md", include_str!("../docs/install.md")),
    ] {
        let rows = feature_table_rows(text);
        let full = rows
            .iter()
            .find(|(n, _, _)| n == "full")
            .ok_or_else(|| format!("{page} has a `full` row"))?;
        let listed = backticked_outside_parens(&full.1);
        let want: std::collections::BTreeSet<String> = features
            .get("full")
            .ok_or("Cargo.toml declares full")?
            .iter()
            .cloned()
            .collect();
        if listed != want {
            wrong.push(format!(
                "{page} `full` row lists {listed:?}; Cargo.toml's full is {want:?}"
            ));
        }
    }
    let rows = feature_table_rows(include_str!("../docs/install.md"));
    assert!(
        rows.len() >= 15,
        "read {} rows from docs/install.md's feature table: the reader stopped matching",
        rows.len()
    );
    for (name, _, deps) in &rows {
        if name == "full" {
            continue;
        }
        let Some(members) = features.get(name) else {
            wrong.push(format!(
                "docs/install.md has a row for `{name}`, which Cargo.toml does not declare"
            ));
            continue;
        };
        let want: std::collections::BTreeSet<String> = members.iter().cloned().collect();
        let listed = backticked_outside_parens(deps);
        if listed != want {
            wrong.push(format!(
                "docs/install.md `{name}` dependencies list {listed:?}; Cargo.toml declares {want:?}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "a feature table misstates Cargo.toml:\n  {}",
        wrong.join("\n  ")
    );
    Ok(())
}

/// The website's build page carries the install page's feature table, row for
/// row.
///
/// `website/content/docs/build.md` is a hand-kept page with no `docs/` source,
/// and its copy of the table fell behind: no `vcon` row, no `archive` row, and
/// a `full` row two members short. Held equal to the gated table above, it
/// cannot fall behind again without this failing.
#[test]
fn the_build_page_feature_table_is_the_install_page_table() -> Result<(), TestError> {
    let install = feature_table_rows(include_str!("../docs/install.md"));
    let build = feature_table_rows(include_str!("../website/content/docs/build.md"));
    assert!(!install.is_empty(), "docs/install.md has a feature table");
    let mut diffs = Vec::new();
    for (i, (want, got)) in install.iter().zip(build.iter()).enumerate() {
        if want != got {
            diffs.push(format!(
                "row {}: install {want:?}\n         build   {got:?}",
                i + 1
            ));
        }
    }
    if install.len() != build.len() {
        diffs.push(format!(
            "install has {} rows, build has {}: {:?} vs {:?}",
            install.len(),
            build.len(),
            install.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
            build.iter().map(|r| r.0.as_str()).collect::<Vec<_>>()
        ));
    }
    assert!(
        diffs.is_empty(),
        "website/content/docs/build.md's feature table differs from docs/install.md's:\n{}",
        diffs.join("\n")
    );
    Ok(())
}

/// The table reader splits cells, and the member reader skips parentheses.
#[test]
fn the_feature_table_readers_discriminate() {
    let page = "x\n\n| Feature | Description | Dependencies |\n|---|---|---|\n| `audio` | Plays | `libc` (plugin: `rodio`) |\n| `full` | All: `a` + `b` | all |\n\nprose\n| `stray` | not a row | of the table |\n";
    let rows = feature_table_rows(page);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].0, "audio");
    assert_eq!(
        backticked_outside_parens(&rows[0].2)
            .into_iter()
            .collect::<Vec<_>>(),
        ["libc"]
    );
    assert_eq!(
        backticked_outside_parens(&rows[1].1)
            .into_iter()
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
}

/// Every `[theme]` color slot must be documented in both theme guides, and the
/// slot count quoted in both config references must match `ThemeConfig`.
///
/// This closes a drift that shipped: `status_bg` is applied by
/// `tui::theme::apply_color` and has a dedicated round-trip test, yet both
/// theme guides told readers it was "not configurable", and the two config
/// references disagreed on the slot count (11 vs 10).
#[test]
fn theme_slots_are_documented_and_counted_correctly() -> Result<(), TestError> {
    let config_rs = include_str!("../src/config.rs");

    // Fields of `pub struct ThemeConfig` — the authoritative slot list.
    let block = config_rs
        .split("pub struct ThemeConfig {")
        .nth(1)
        .ok_or("ThemeConfig struct not found")?
        .split("\n}")
        .next()
        .ok_or("unterminated ThemeConfig struct")?;
    let slots: Vec<&str> = block
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub "))
        .filter_map(|l| l.split(':').next())
        .collect();

    assert_eq!(
        slots.len(),
        12,
        "ThemeConfig field extraction found {} slots, expected 12. Bump when a \
         slot is added; a drop means the parser stopped reading the struct and \
         the documentation comparison below narrowed with it.",
        slots.len()
    );

    // `highlight` is a legacy alias for `selected`, counted separately in prose.
    let semantic = slots.len() - 1;

    let guides: &[(&str, &str)] = &[
        (
            "docs/theme-guide.md",
            include_str!("../docs/theme-guide.md"),
        ),
        (
            "website/content/docs/theme.md",
            include_str!("../website/content/docs/theme.md"),
        ),
    ];
    let mut missing = Vec::new();
    for (name, text) in guides {
        for slot in &slots {
            if !text.contains(&format!("`{slot}`")) {
                missing.push(format!("{name}: `{slot}`"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "theme guides do not document every [theme] slot:\n  {}",
        missing.join("\n  ")
    );

    let refs: &[(&str, &str)] = &[
        (
            "docs/config-reference.md",
            include_str!("../docs/config-reference.md"),
        ),
        (
            "website/content/docs/config.md",
            include_str!("../website/content/docs/config.md"),
        ),
    ];
    let expected = format!("{semantic} semantic color slots");
    let mut wrong = Vec::new();
    for (name, text) in refs {
        if !text.contains(&expected) {
            wrong.push(name.to_string());
        }
    }
    assert!(
        wrong.is_empty(),
        "these config references do not say \"{expected}\" (ThemeConfig has \
         {} fields, one of which is the `highlight` alias): {}",
        slots.len(),
        wrong.join(", ")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Third-party notices: attribution is an obligation, and a stale file is a
// broken one.
// ---------------------------------------------------------------------------

/// `THIRD-PARTY-NOTICES.md` equals what the generator produces from the real
/// dependency graph today.
///
/// MIT and Apache-2.0 both require the notice to travel with the binary, and
/// libasound is LGPL-2.1-or-later, so this file is a license obligation rather
/// than a courtesy. Hand-maintained it would go stale on the first
/// `cargo update` with nothing to notice — the same shape as every other gap
/// this suite exists for, except the consequence is legal rather than cosmetic.
#[test]
fn third_party_notices_are_current() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let scratch = test_scratch::ScratchDir::new("sipnab-notices-")?;
    let tmp = scratch.join("notices.md");

    let out = std::process::Command::new("python3")
        .arg(repo.join("scripts/build-third-party-notices.py"))
        .arg(&tmp)
        .current_dir(repo)
        .output()?;
    assert!(
        out.status.success(),
        "build-third-party-notices.py failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let fresh = std::fs::read_to_string(&tmp)?;
    let committed =
        std::fs::read_to_string(repo.join("THIRD-PARTY-NOTICES.md")).unwrap_or_default();
    let _ = std::fs::remove_file(&tmp);

    assert_eq!(
        fresh.trim_end(),
        committed.trim_end(),
        "THIRD-PARTY-NOTICES.md is stale — the dependency graph changed. \
         Regenerate with `python3 scripts/build-third-party-notices.py` and commit."
    );
    Ok(())
}

/// The notices name every system library the released binaries link, with the
/// license that actually applies.
///
/// These are resolved by the host's package manager, never by cargo, so they
/// cannot be derived from the lockfile and cannot be caught by the currency
/// check above. libasound is the only copyleft component sipnab touches; if its
/// entry ever disappears, the notice obligation is silently unmet.
#[test]
fn third_party_notices_cover_system_libraries() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let notices = std::fs::read_to_string(repo.join("THIRD-PARTY-NOTICES.md"))?;

    for (lib, license) in [
        ("libpcap", "BSD-3-Clause"),
        ("libasound", "LGPL-2.1-or-later"),
    ] {
        assert!(
            notices.contains(lib),
            "THIRD-PARTY-NOTICES.md does not mention {lib}, which the released \
             binaries link at runtime"
        );
        assert!(
            notices.contains(license),
            "THIRD-PARTY-NOTICES.md does not state {license} (for {lib})"
        );
    }

    // The notices are worthless if they do not ship. Every release artifact
    // that carries LICENSE-MIT must carry these too.
    let release = std::fs::read_to_string(repo.join(".github/workflows/release.yml"))?;
    assert!(
        release.contains("THIRD-PARTY-NOTICES.md"),
        "release.yml does not package THIRD-PARTY-NOTICES.md — the notices would \
         exist in the repository and reach nobody who downloads a binary"
    );
    Ok(())
}

/// The rows of the notices' "Vendored files" table, keyed by repository path:
/// `(version, sha256)`.
fn vendored_notice_rows(
    notices: &str,
) -> Result<std::collections::BTreeMap<String, (String, String)>, TestError> {
    let section = notices
        .split("\n## Vendored files")
        .nth(1)
        .ok_or("THIRD-PARTY-NOTICES.md has no `## Vendored files` section")?;
    let section = section.split("\n## ").next().unwrap_or(section);
    Ok(section
        .lines()
        .filter(|l| l.starts_with("| `"))
        .map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            assert!(
                cells.len() >= 8,
                "vendored row has {} cells, expected File | Component | Version | \
                 Upstream | License | SHA-256: {l}",
                cells.len()
            );
            (
                cells[1].trim_matches('`').to_string(),
                (cells[3].to_string(), cells[6].trim_matches('`').to_string()),
            )
        })
        .collect())
}

/// A file under `website/static/js/` is someone else's minified code when its
/// name says `.min.` or any line is longer than a person writes. sipnab's own
/// scripts top out near 530 columns; the vendored bundles exceed 300,000.
fn is_vendored_minified(name: &str, text: &str) -> bool {
    name.contains(".min.") || text.lines().any(|l| l.len() > 1000)
}

/// Where a vendored bundle states its own version, as `(file name, pattern)`.
/// The first capture group is the version. Every vendored script must have an
/// entry, so adding a bundle forces someone to find its version marker.
const EMBEDDED_VERSION: &[(&str, &str)] = &[
    // Mermaid's `getVersion()` returns this object's field.
    ("mermaid.min.js", r#"\{version:"([0-9][^"]*)"\}"#),
    // Scalar logs its package and version to the console on load.
    (
        "scalar.min.js",
        r"console\.info\(`@scalar/api-reference@([0-9][^`]*)`\)",
    ),
];

/// `updateable_reused_components` (OpenSSF Silver): code copied into the tree
/// must say what it is and which version, or nobody can tell when it needs
/// updating. The two browser bundles and the vCon working group's schema sat
/// in the repository with no recorded version or source.
///
/// Every vendored script under `website/static/js/`, and the vendored schema,
/// has a row in the notices' "Vendored files" table. The row's SHA-256 is the
/// file on disk, so replacing the file without updating its row fails here,
/// and a script's recorded version is the one the bundle embeds.
#[test]
fn every_vendored_file_is_recorded_with_its_version() -> Result<(), TestError> {
    use sha2::{Digest, Sha256};

    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let notices = std::fs::read_to_string(repo.join("THIRD-PARTY-NOTICES.md"))?;
    let rows = vendored_notice_rows(&notices)?;

    let mut vendored: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(repo.join("website/static/js"))? {
        let path = entry?.path();
        let name = path
            .file_name()
            .ok_or("path.file_name() is None")?
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if is_vendored_minified(&name, &text) {
            vendored.push(format!("website/static/js/{name}"));
        }
    }
    assert!(
        vendored.len() >= 2,
        "found {} vendored scripts; the scan is not seeing mermaid and scalar",
        vendored.len()
    );
    vendored.push("tests/schemas/publisher/vcon_json_schema.json".to_string());
    // The schema sipnab's validator reads. An unmodified copy of the
    // publisher's file since draft-ietf-vcon-vcon-core-04, so it is
    // third-party content with a row of its own.
    vendored.push("tests/schemas/vcon.schema.json".to_string());

    for rel in &vendored {
        let (version, sha) = rows.get(rel).ok_or_else(|| {
            format!(
                "{rel} is vendored third-party code with no row in \
                 THIRD-PARTY-NOTICES.md's Vendored files table. Add it to \
                 VENDORED in scripts/build-third-party-notices.py and regenerate."
            )
        })?;
        assert!(!version.is_empty(), "{rel}: the recorded version is empty");
        let bytes = std::fs::read(repo.join(rel))?;
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            &digest, sha,
            "{rel} is not the file THIRD-PARTY-NOTICES.md records. An updated \
             vendored file needs its version and SHA-256 updated in VENDORED in \
             scripts/build-third-party-notices.py."
        );
        if rel.ends_with(".js") {
            let name = rel
                .rsplit('/')
                .next()
                .ok_or("rel.rsplit('/').next() is None")?;
            let pattern = EMBEDDED_VERSION
                .iter()
                .find(|(n, _)| *n == name)
                .ok_or_else(|| {
                    format!(
                        "{rel} has no entry in EMBEDDED_VERSION saying where it states its version"
                    )
                })?
                .1;
            let text = String::from_utf8_lossy(&bytes);
            let embedded = regex::Regex::new(pattern)?
                .captures(&text)
                .ok_or_else(|| format!("{rel}: no version marker matching {pattern}"))?[1]
                .to_string();
            assert_eq!(
                &embedded, version,
                "{rel} embeds version {embedded}, THIRD-PARTY-NOTICES.md records {version}"
            );
        }
    }
    for rel in rows.keys() {
        assert!(
            repo.join(rel).is_file(),
            "THIRD-PARTY-NOTICES.md records vendored file {rel}, which does not exist"
        );
    }
    Ok(())
}

/// The rows of THIRD-PARTY-NOTICES.md's "Adapted code" table: each file
/// with its version and license cells.
fn adapted_notice_rows(
    notices: &str,
) -> Result<std::collections::BTreeMap<String, (String, String)>, TestError> {
    let section = notices
        .split("\n## Adapted code")
        .nth(1)
        .ok_or("THIRD-PARTY-NOTICES.md has no `## Adapted code` section")?;
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut rows = std::collections::BTreeMap::new();
    for line in section.lines().filter(|l| l.starts_with("| `")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() < 7 {
            return Err(format!(
                "adapted row has {} cells, expected File | Adapted from | Version | \
                 Upstream | License: {line}",
                cells.len()
            )
            .into());
        }
        rows.insert(
            cells[1].trim_matches('`').to_string(),
            (cells[3].to_string(), cells[5].to_string()),
        );
    }
    Ok(rows)
}

/// A source file under `src/` whose header says it is adapted from another
/// project's code has a row in the notices' "Adapted code" table, and its
/// header names the version and commit the row records and carries that
/// project's license notice, so a reader of either can find the other and
/// tell when an update is due (TUI-SPINS-IN-CROSSTERM-READ-AFTER-TERMINAL-LOSS
/// brought the first, crossterm's input parser).
#[test]
fn every_adapted_file_keeps_its_origin_and_license() -> Result<(), TestError> {
    const MARK: &str = "// Adapted from ";
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let notices = std::fs::read_to_string(repo.join("THIRD-PARTY-NOTICES.md"))?;
    let rows = adapted_notice_rows(&notices)?;
    let mut adapted = Vec::new();
    for rel in tracked::ls_files(repo, &["--", "src/*.rs"])? {
        let text = std::fs::read_to_string(repo.join(&rel))?;
        let header: String = text.lines().take(40).collect::<Vec<_>>().join("\n");
        if header.lines().any(|l| l.starts_with(MARK)) {
            adapted.push((rel, header));
        }
    }
    assert!(
        !adapted.is_empty(),
        "no adapted file found under src/; the scan is not seeing src/tui/input_parse.rs"
    );
    for (rel, header) in &adapted {
        let (version, license) = rows.get(rel).ok_or_else(|| {
            format!(
                "{rel} says it is adapted from another project and has no row in \
                 THIRD-PARTY-NOTICES.md's Adapted code table. Add it to ADAPTED in \
                 scripts/build-third-party-notices.py and regenerate."
            )
        })?;
        assert!(
            header.contains(&format!("{license} License")),
            "{rel}: its header must carry the {license} License notice its row records"
        );
        for part in version.split(", commit ") {
            assert!(
                header.contains(part.trim()),
                "{rel}: its header must name `{}` from its row's version `{version}`",
                part.trim()
            );
        }
    }
    for rel in rows.keys() {
        assert!(
            adapted.iter().any(|(path, _)| path == rel),
            "THIRD-PARTY-NOTICES.md records adapted file {rel}, whose header does not \
             say `{MARK}`"
        );
    }
    Ok(())
}

/// The classifier above is what decides which scripts need a row, so it must
/// tell sipnab's own readable scripts from a minified bundle.
#[test]
fn the_vendored_script_classifier_discriminates() -> Result<(), TestError> {
    assert!(is_vendored_minified("x.min.js", "short"));
    assert!(is_vendored_minified("bundle.js", &"a".repeat(1001)));
    assert!(!is_vendored_minified(
        "analyze.js",
        "// sipnab\nlet x = 1;\n"
    ));
    Ok(())
}

/// `maintenance_or_update` (OpenSSF Silver): a user must be able to find how
/// to move to a newer release, by the same route they installed with. The
/// install page documented eight routes and said nothing about upgrading by
/// any of them, and its only `.rpm` recipe, `rpm -i`, refuses a package that
/// is already installed.
///
/// Each pair is an install route the page documents and the text its Upgrade
/// section must carry for it. The section also has to say how to check the
/// running version, where breaking changes are marked, and which releases are
/// supported.
#[test]
fn install_docs_say_how_to_upgrade_every_install_route() -> Result<(), TestError> {
    let doc = include_str!("../docs/install.md");
    let start = doc
        .find("\n## Upgrade sipnab\n")
        .ok_or("docs/install.md has no `## Upgrade sipnab` section")?;
    let rest = &doc[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    let section = &rest[..end];

    let routes: &[(&str, &str, &str)] = &[
        (
            "one-line installer",
            "curl -fsSL https://sipnab.com/install.sh | sh",
            "install.sh | sh",
        ),
        (
            "installer into a custom directory",
            "SIPNAB_INSTALL_DIR=",
            "SIPNAB_INSTALL_DIR=",
        ),
        (
            "release tarball",
            "sudo install -m 755",
            "sudo install -m 755",
        ),
        (
            ".deb with apt",
            "sudo apt install \"./sipnab_",
            "sudo apt install \"./sipnab_",
        ),
        (
            ".deb with dpkg",
            "sipnab_<version>_amd64.deb",
            "sudo dpkg -i",
        ),
        (".rpm", "sudo dnf install ./sipnab-", "sudo rpm -U"),
        (".rpm with dnf", "dnf", "sudo dnf upgrade"),
        (
            "Homebrew",
            "brew install NormB/tap/sipnab",
            "brew upgrade NormB/tap/sipnab",
        ),
        (
            "cargo",
            "cargo install sipnab --features full",
            "cargo install sipnab --features full --locked --force",
        ),
        (
            "source checkout",
            "scripts/install-from-source.sh",
            "git pull",
        ),
        (
            "Docker",
            "docker pull ghcr.io/normb/sipnab:0.",
            "docker pull ghcr.io/normb/sipnab:0.",
        ),
    ];
    for (route, installed_by, upgrade) in routes {
        assert!(
            doc.contains(installed_by),
            "docs/install.md no longer documents the {route} route ({installed_by}); \
             drop it from this list"
        );
        assert!(
            section.contains(upgrade),
            "the Upgrade section does not say how to upgrade a {route} install \
             (expected `{upgrade}`)"
        );
    }
    for (what, needle) in [
        ("how to check the running version", "sipnab --version"),
        ("where breaking changes are marked", "**Breaking:**"),
        ("the changelog", "CHANGELOG.md"),
        ("the support policy", "Only the latest release"),
        ("the capabilities a replaced binary loses", "--setup-caps"),
        (
            "that a running service keeps the old binary",
            "systemctl restart sipnab",
        ),
    ] {
        assert!(
            section.contains(needle),
            "the Upgrade section does not cover {what} (expected `{needle}`)"
        );
    }
    assert!(
        doc.contains("| Move to a newer release | [Upgrade sipnab](#upgrade-sipnab) |"),
        "the page's goal table does not point at the Upgrade section"
    );
    Ok(())
}

/// The MCP tool table must list every tool the server registers.
///
/// `docs/mcp.md`'s table listed seven; the server registers eleven. The three
/// missing ones — `search_messages`, `tail_dialogs`, `security_findings` —
/// were documented in the prose below it, so nothing was factually wrong and
/// no link was dead. A reader scanning the table for what MCP can do simply
/// would not have learned they exist. (`stats` was missing from both copies of
/// the page until the merge.)
///
/// Every `#[tool(name = "…")]` registered anywhere under `src/mcp/`.
///
/// NOT `server.rs` alone. Tool groups moved into their own modules once the
/// `rmcp` router became composable, and a scanner reading only `server.rs`
/// reports the old total while the new tools are live, undocumented and
/// unannotated. That is the exact shape of the defect these gates exist for --
/// a count derived from a narrower source than the surface it describes.
fn registered_mcp_sources() -> String {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(std::path::Path::new("src/mcp"), &mut files);
    files.sort();
    assert!(
        files.len() >= 2,
        "only {} file(s) under src/mcp; the walk is not reaching the module and \
         every count derived from it would be a floor rather than a total",
        files.len()
    );
    files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Ground truth is the `#[tool(name = "…")]` attributes, not a second list.
#[test]
fn mcp_tool_table_lists_every_registered_tool() -> Result<(), TestError> {
    let server = registered_mcp_sources();
    let registered: BTreeSet<String> = regex::Regex::new(r#"name = "([a-z0-9_]+)""#)?
        .captures_iter(&server)
        .map(|c| c[1].to_string())
        .collect();
    // Raised 29 -> 30 by `save_findings`, the first write verb on this surface.
    // Raised 31 -> 32 by `show_evidence`, which follows a frame pointer back
    // to the bytes it names — the half of #128 that makes a `frame_ref` on a
    // fact something a caller can actually check.
    // Raised 30 -> 31 by `find_correlated`, which exposes the multi-leg
    // correlation engine that had existed in DialogStore with no way to reach it.
    // LOWERED 32 -> 31 by folding `stats` into `capture_status`: the two shared
    // six identical fields, so orienting cost two calls for the same numbers.
    // A DECREASE here is normally suspicious; this one is a deliberate merge.
    // Raised 31 -> 32 by `media_diagnostics`, which reaches the media facts
    // sipnab already computed and no MCP caller could read: the QoS marking,
    // the grounding of the clock rate the jitter was derived from, the
    // provenance of the delay term behind the published MOS, silence and
    // comfort noise, and the RTCP a remote endpoint asserted.
    // Raised 32 -> 33 by `list_tls_libraries`, which answers whether SIP over
    // TLS on this host can be read at all without keys -- and, when it cannot,
    // whether that is a fact about the host or about this server's privilege.
    // Raised 33 -> 35 by `start_tls_capture` and `stop_tls_capture`: the first
    // tools on this surface that create KERNEL state, behind their own opt-in.
    // Raised 35 -> 36 by `get_capture_report` (MCPX5). `get_dialog_report` and
    // `render_ladder` both answer for one Call-ID, so everything `--report`
    // says about the capture as a whole -- orphaned media, STUN, ICMP evidence,
    // what the caps shed -- was reachable from the CLI and the REST API and
    // from no MCP tool. An agent could be handed a count it could not expand.
    // Raised 36 -> 37 by `capture_health`, the capture-path counters read twice.
    // Raised 37 -> 38 by `export_vcon` (VCON3), which hands one observed dialog
    // to a conversation-data pipeline in the interchange format that pipeline
    // already reads, rather than in a sipnab-shaped JSON nobody else parses.
    //
    // Raised 38 -> 39 by `timeline` (PA2), the first tool to live outside
    // `server.rs`. Its arrival is why this count and every prose count now read
    // the whole of `src/mcp/` through `registered_mcp_sources` -- reading one
    // file would have reported 38 while a 39th tool answered calls.
    // 39 -> 50 by the PA batch: twelve tools landed together across six
    // modules under src/mcp/tools/. That is also why every count in this file
    // now reads the whole of src/mcp/ rather than server.rs -- eleven of the
    // twelve live outside it, and a scanner reading one file reported 39 while
    // 50 answered calls.
    // 50 -> 51 by `top_talkers` (PB15), which ranks participants rather than
    // dialogs -- a dialog has two ends, and grouping dialogs forces a caller to
    // pick one and ignore the other.
    // 51 -> 53 by `explain_attribution` and `reconcile_orphans` (RV1, RV3).
    // 53 -> 55 by `decode_ng` and `query_relay` (RV4, RV2). Both are
    // read-only, so the `readOnlyHint` split moves 43-of-53 to 45-of-55 and
    // the ten write-capable tools are unchanged. `query_relay` is the first
    // tool with `openWorldHint: true`: it transmits.
    // Both are read-only, so the `readOnlyHint` split in `docs/mcp-protocol.md`
    // moves 41-of-51 to 43-of-53 and the ten write-capable tools are unchanged.
    // 55 -> 56 by `await_condition` (PB4, bounded form). Read-only, so the
    // `readOnlyHint` split moves 45-of-55 to 46-of-56 and the ten
    // write-capable tools are unchanged.
    // 56 -> 57 by `validate_vcon` (RV6), which checks a container against the
    // vendored schema. Read-only and it writes nothing, so the `readOnlyHint`
    // split moves 46-of-56 to 47-of-57 and the ten write-capable tools are
    // unchanged.
    // 57 -> 63 by the six TFPS tools in src/mcp/tools/tfps.rs: four reads
    // (`tfps_status`, `tfps_banned`, `tfps_dropped`, `tfps_labels`) and two
    // operator actions (`tfps_ban`, `tfps_unban`) relayed to the toll-fraud
    // prevention peer. The `readOnlyHint` split moves 47-of-57 to 51-of-63,
    // and the write-capable set grows from ten to twelve.
    // 63 -> 64 by `siprec_metadata`, which returns the SIPREC (RFC 7866)
    // recording metadata a call carried. Read-only, so the `readOnlyHint`
    // split moves 51-of-63 to 52-of-64 and the twelve write-capable tools are
    // unchanged.
    // 64 -> 65 by `runtime_stats` (OBS1-OBS7), which answers what sipnab is
    // doing and what it costs the host — the 32 Prometheus metrics were
    // unreachable over MCP, and the process and host figures did not exist at
    // all. Read-only, so the split moves 52-of-64 to 53-of-65 and the twelve
    // write-capable tools are unchanged.
    // 65 -> 66 by `find_in_captures` (MCPX3), which answers "which of these 40
    // rotated files holds Call-ID X" — a question that had no tool at all,
    // because the only way inside another file was `open_capture`, which
    // replaces every dialog and stream. Read-only, so the split moves
    // 53-of-65 to 54-of-66 and the twelve write-capable tools are unchanged.
    // 66 -> 68 by `relay_stats` and `relay_compare` (ST6), which bring relay
    // statistics to the agent surface: the relay's own counters, and its
    // per-call count beside sipnab's. Both read-only and both transmit, so the
    // split moves 54-of-66 to 56-of-68 and the twelve write-capable tools are
    // unchanged.
    // 68 -> 69 by `hep_senders` (src/mcp/tools/hep.rs), which answers who is
    // feeding this run's HEP listener, who went silent and who it refuses.
    // Read-only, so the split moves 56-of-68 to 57-of-69 and the twelve
    // write-capable tools are unchanged.
    // 69 -> 70 by `actions_revert` (src/mcp/tools/tfps.rs), which backs out a
    // ban sipnab placed, or every one it holds. It changes another system, so
    // the split stays 57 read-only, now of 70, and the write-capable tools
    // become thirteen.
    // 70 -> 72 by `find_in_captures_status` and `cancel_find_in_captures`,
    // which poll and stop the background job a `find_in_captures` sweep now
    // is. Both change no capture, store, file or other system, so the split
    // moves to 59 read-only of 72 and the thirteen write-capable tools are
    // unchanged.
    // 72 -> 73 by `vcon_spool_status` (src/mcp/tools/vcon.rs), which counts
    // the vCon export spool and reads each failed container's record. It
    // reads files and changes nothing, so the split moves to 60 read-only of
    // 73 and the thirteen write-capable tools are unchanged.
    // 72 -> 73 by `analyze_vcon` (src/mcp/tools/vcon.rs), on feat/vcon-input
    // before the 0.5.213 merge. 73 -> 74 when the two met: `analyze_vcon`
    // analyzes a stored vCon container handed over inline and is read-only,
    // so the split moves to 61 read-only of 74 and the thirteen write-capable
    // tools are unchanged.
    // 74 -> 75 by `fetch_vcon` (src/mcp/tools/vcon.rs), which reads one
    // container from the operator's vCon store behind --mcp-allow-vcon-fetch.
    // It writes no file and changes nothing, so the split moves to 62
    // read-only of 75 and the thirteen write-capable tools are unchanged.
    // 75 -> 76 when `vcon_directory_report` (src/mcp/tools/vcon.rs) met it
    // in the 0.5.221 batch: it reports the stored vCon containers in a
    // directory of the file root, reads files and changes nothing, so the
    // split moves to 63 read-only of 76 and the thirteen write-capable
    // tools are unchanged.
    // 76 -> 77 by `fleet_inventory` (src/mcp/tools/inventory.rs, #635), the
    // process's fleet inventory record, the same document as GET
    // /v1/inventory. It reads and changes nothing, so the split moves to 64
    // read-only of 77 and the thirteen write-capable tools are unchanged.
    // 77 -> 78 by `th_mappings` (src/mcp/tools/hep.rs, #636), which lists the
    // OpenSIPS topology-hiding mappings the store holds. It reads and changes
    // nothing, so the split moves to 65 read-only of 78 and the thirteen
    // write-capable tools are unchanged.
    // 78 -> 79 by `relay_stats_polled` (src/mcp/tools/relay.rs), which returns
    // the newest reading of this run's own --relay-stats-interval poll. It
    // sends nothing and changes nothing, so the split moves to 66 read-only
    // of 79 and the thirteen write-capable tools are unchanged.
    // 79 -> 80 by `list_named_filters` (src/mcp/tools/inspect.rs), which lists
    // the `[filters]` table the run read at startup. It reads and changes
    // nothing else, so the split moves to 67 read-only of 80 and the thirteen
    // write-capable tools are unchanged.
    assert_eq!(
        registered.len(),
        80,
        "found only {} #[tool(name = ...)] entries under src/mcp/ — the \
         attribute shape changed and this test is no longer reading the \
         registry: {registered:?}",
        registered.len()
    );

    let doc = std::fs::read_to_string("docs/mcp-tools.md")?;
    // The index was EIGHT tables, one per group, so the old slice -- from
    // the first header to the first blank line -- read the first group and
    // reported the other 41 tools missing. The tools now sit on one page per
    // bundle, and the index keeps one alphabetical lookup table naming every
    // tool. Read from its header to the next `## ` section heading.
    let table_start = doc
        .find("| Tool | Bundle | Returns |")
        .ok_or("docs/mcp-tools.md has no tool lookup table")?;
    let table_end = doc[table_start..]
        .find("\n## ")
        .map_or(doc.len(), |i| table_start + i);
    let table = &doc[table_start..table_end];
    // The name may be plain (`get_message`) or a link into its own section
    // ([`get_message`](#get_message)) — the table became a real index on
    // 2026-08-10, when every row gained a link to the tool's documentation
    // further down. Matching only the plain form made this gate report ALL 32
    // tools missing, which is a formatting change reading as a catastrophe:
    // the extraction was coupled to markup that has nothing to do with what
    // the gate is checking.
    let documented: BTreeSet<String> = regex::RegexBuilder::new(r"^\| \[?`([a-z0-9_]+)`")
        .multi_line(true)
        .build()?
        .captures_iter(table)
        .map(|c| c[1].to_string())
        .collect();

    // An extractor that matched nothing would report every tool missing and
    // an extractor that matched everything would report none — assert it saw
    // a plausible number of rows before trusting the comparison below.
    assert!(
        documented.len() >= 32,
        "the tool-table extractor found only {} rows — its pattern no longer \
         matches the table's markup, so the comparison below is meaningless: \
         {documented:?}",
        documented.len()
    );

    let missing: Vec<_> = registered.difference(&documented).collect();
    assert!(
        missing.is_empty(),
        "these MCP tools are registered but absent from the table in \
         docs/mcp-tools.md: {missing:?}"
    );
    let phantom: Vec<_> = documented.difference(&registered).collect();
    assert!(
        phantom.is_empty(),
        "docs/mcp-tools.md documents MCP tools the server does not register: \
         {phantom:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// One fenced shell block is one clipboard payload.
//
// Every surface that publishes these files puts a single copy button on a
// fence and hands over the whole body: the site does it in
// website/templates/page.html:98 (`code.innerText`), and GitHub does it for
// docs/**, README.md and the wiki with its own button. A repository cannot
// influence GitHub's — class, data-*, <button> and <script> are all stripped
// from rendered markdown — so the only lever with three-of-three reach is the
// bytes inside the fence.
//
// A block holding two independent recipes therefore hands the reader both.
// They asked for one, they get two, and they believe they ran one. That is
// merely untidy for a `sipnab --json | jq` pair; it is an incident when the
// extra command writes: `openssl rand -hex 32 > /etc/sipnab/mcp-token`
// destroys a live MCP bearer token, after which the server serves a secret no
// configured agent has.
// ---------------------------------------------------------------------------

const SHELL_LANGS: &[&str] = &["bash", "sh", "shell", "console", "zsh"];

// SCOPE, stated because the gap is real and a reader should not assume
// otherwise: this gate reads fences whose info string names a shell. The site
// attaches its copy button to every `pre` (website/templates/page.html:90), so
// an UNLABELED fence gets a button too, and 230 of those exist in the scanned
// corpus — 132 of them command-looking. They are not checked.
//
// Scanning them by heuristic was rejected: "starts with a command-looking
// word" also matches terminal transcripts and output samples, and a gate that
// cries wolf gets muted, which is worse than one with a stated limit. Closing
// this properly means labeling those fences, which is a remediation of its
// own, not a condition of this gate.

/// First line of a block that declares itself one ordered procedure.
const SEQUENCE_MARKER: &str = "# Run all of these, in order.";

/// `(1-based line of the opening fence, info word, body)` for every fenced
/// block, tracking fence character and length so a nested ```` ```markdown ````
/// sample does not corrupt the walk.
fn fenced_with_info(text: &str) -> Vec<(usize, String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim_start();
        let ch = if t.starts_with("```") {
            '`'
        } else if t.starts_with("~~~") {
            '~'
        } else {
            i += 1;
            continue;
        };
        let n = t.chars().take_while(|c| *c == ch).count();
        let info = t[n..].trim().to_string();
        // A closing fence carries no info string; an info string means opening.
        let start = i;
        let mut body = String::new();
        i += 1;
        while i < lines.len() {
            let c = lines[i].trim_start();
            if c.starts_with(&ch.to_string().repeat(n)) && c[n..].trim().is_empty() {
                break;
            }
            body.push_str(lines[i]);
            body.push('\n');
            i += 1;
        }
        i += 1;
        let word = info.split_whitespace().next().unwrap_or("").to_lowercase();
        out.push((start + 1, word, body));
    }
    out
}

/// The top-level command units in a shell fence body.
///
/// A line does not start a new unit when the previous one continues into it:
/// a trailing `\`, a quote left open across the newline, an open heredoc, or a
/// trailing `|`, `&&`, `||` or `&`. Blank and `#`-comment lines are not units.
///
/// Quote state is carried ACROSS physical lines, deliberately. Resetting it
/// per line reads the prose inside `git commit -m "…"` as separate commands,
/// which is the same mistake a blank-line heuristic makes — and a gate that
/// cries wolf gets muted, which is worse than no gate.
///
/// Heredocs are handled as prevention rather than a fix: the scanned corpus
/// contains none today, and they are the one construct that would otherwise
/// make this gate report a multi-line document body as many commands.
fn command_units(body: &str) -> Result<Vec<String>, TestError> {
    let mut starts = Vec::new();
    let mut pending = false;
    let mut here: Option<String> = None;
    let mut quote: Option<char> = None;

    for raw in body.lines() {
        if let Some(tag) = &here {
            if raw.trim() == tag.trim() {
                here = None;
            }
            continue;
        }
        let stripped = raw.trim();
        if quote.is_none() && !pending && (stripped.is_empty() || stripped.starts_with('#')) {
            continue;
        }
        if quote.is_none() && !pending {
            starts.push(raw.to_string());
        }

        // Rescan the line to carry quote state forward.
        let mut q = quote;
        let mut esc = false;
        let chars: Vec<char> = raw.chars().collect();
        for (idx, c) in chars.iter().enumerate() {
            if esc {
                esc = false;
                continue;
            }
            match q {
                None => {
                    if *c == '\\' {
                        esc = true;
                    } else if *c == '\'' || *c == '"' {
                        q = Some(*c);
                    } else if *c == '#' && (idx == 0 || chars[idx - 1].is_whitespace()) {
                        break;
                    }
                }
                Some('\'') => {
                    if *c == '\'' {
                        q = None;
                    }
                }
                Some(_) => {
                    if *c == '\\' {
                        esc = true;
                    } else if *c == '"' {
                        q = None;
                    }
                }
            }
        }
        quote = q;

        if quote.is_none() {
            let rt = raw.trim_end();
            // `<<<` is a herestring, not a heredoc: it takes no terminator, so
            // treating it as one would swallow the rest of the block.
            if !rt.contains("<<<")
                && let Some(caps) = heredoc_re()?.captures(rt)
            {
                here = Some(caps[1].to_string());
            }
            pending = rt.ends_with('\\')
                || rt.ends_with('|')
                || rt.ends_with("&&")
                || rt.ends_with("||")
                || rt.ends_with('&');
        } else {
            pending = false;
        }
    }
    Ok(starts)
}

fn heredoc_re() -> Result<&'static regex::Regex, TestError> {
    static RE: std::sync::OnceLock<Result<regex::Regex, regex::Error>> = std::sync::OnceLock::new();
    Ok(RE
        .get_or_init(|| regex::Regex::new(r#"<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)"#))
        .as_ref()
        .map_err(Clone::clone)?)
}

/// Markdown the gate scans: every **tracked** `*.md`, minus planning trees
/// and minus generated mirrors.
///
/// The file list comes from `git ls-files` rather than a directory walk, so
/// build output and scratch are excluded by definition instead of by a
/// hand-kept skip list. A walk initially reported 205 offenders against
/// `git`'s 135, the difference being `build/wiki/` — `scripts/build-wiki.py`'s
/// gitignored output — and later `.superpowers/`. Each would have been a new
/// entry in a list that only grows, and each double-reports a defect whose
/// only real fix is in `docs/`.
///
/// Mirrors are excluded rather than forgiven. Both site generators' `render()`
/// rewrites links and prepends front matter; fence bodies pass through
/// byte-identically, and that identity is gated by
/// `site_pages_mirror_is_current`. So fixing `docs/examples.md` and
/// regenerating is the only way the mirror can be green — coverage is
/// transitive and stricter than scanning it directly. Reporting the mirror
/// would point the author at a file whose own header says "do not edit".
fn scanned_markdown() -> Result<Vec<std::path::PathBuf>, TestError> {
    // Planning material, never published. Retro-editing a historical record to
    // satisfy a rendering gate would corrupt it. Same exclusion and reason as
    // link_integrity_test's docs-tree scan.
    const SKIP_DIRS: &[&str] = &["docs/design/", "docs/research/"];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    Ok(tracked::ls_files(root, &["--", "*.md"])?
        .iter()
        .map(String::as_str)
        .filter(|rel| !SKIP_DIRS.iter().any(|d| rel.starts_with(d)))
        .map(|rel| root.join(rel))
        .collect())
}

/// Agent planning documents are never committed.
///
/// `docs/superpowers/` held an AI agent's specs and implementation plans from
/// 2026-07-24 and 2026-07-25. They were tracked, so public on GitHub, until
/// 2026-10-06. Planning material belongs to the session that wrote it, not to
/// the project's published tree. `.superpowers/` is the same tool's scratch
/// directory, already gitignored; this keeps a forced `git add` from bringing
/// either back.
#[test]
fn agent_planning_documents_are_never_committed() -> Result<(), TestError> {
    const FORBIDDEN: &[&str] = &["docs/superpowers/", ".superpowers/"];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listed = tracked::ls_files(root, &[])?;
    let tracked: Vec<String> = listed
        .iter()
        .map(String::as_str)
        .filter(|rel| FORBIDDEN.iter().any(|d| rel.starts_with(d)))
        .map(str::to_string)
        .collect();
    assert!(
        tracked.is_empty(),
        "agent planning documents are tracked; remove them with `git rm`: {tracked:?}"
    );
    Ok(())
}

/// Open work is tracked in ONE file, and no second tracker appears.
///
/// That file is `docs/design/backlog.local.md`: gitignored, never pushed, and
/// the single list of every item in every state. `docs/design/backlog.md` is a
/// tracked stub describing the convention, so the links pointing at it keep
/// resolving. A clone without the local copy — CI, or a fresh checkout — can
/// still enforce the half that matters here: that nothing ELSE in this tree
/// becomes a second todo list. Everything else that carries `- [ ]`
/// today is a historical record — acceptance criteria and plan steps written
/// before the work shipped, and never ticked afterwards: `implementation-plan-v6`
/// has 851 unticked boxes and ZERO ticked ones, over items like "Live capture
/// from a device works with BPF filters" and "`sipnab --mcp` starts a Model
/// Context Protocol server using stdio transport", both of which shipped long
/// ago. Importing those into the backlog would bury its real items under
/// fifteen hundred false ones; retro-ticking them would corrupt the record, for
/// the same reason `scanned_markdown` skips these trees.
///
/// So they are named here, with the count each held when this gate was written,
/// and the gate fails when a file NOT on the list starts carrying open boxes.
/// That is the part that rots otherwise: a new plan document quietly becomes a
/// second todo list, and "where is the backlog" stops having one answer.
#[test]
fn only_the_backlog_tracks_open_work() -> Result<(), TestError> {
    // Historical planning records. The count is what each carried on
    // 2026-09-17; it may shrink as work is recorded elsewhere, and a file that
    // reaches zero should lose its entry rather than sit here at 0.
    const HISTORICAL: &[(&str, usize)] = &[
        ("docs/design/implementation-plan-v6.md", 851),
        ("docs/design/implementation-plan-phases-8-10.md", 515),
        ("docs/design/conditional-content-persistence.md", 19),
        ("docs/research/capture-performance.md", 14),
        ("docs/design/capture-tuning-tasks.md", 13),
    ];
    // A form the PR author ticks, not a tracker of open work.
    const FORMS: &[&str] = &[".github/PULL_REQUEST_TEMPLATE.md"];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listed = tracked::ls_files(root, &["--", "*.md"])?;

    let mut new_trackers: Vec<String> = Vec::new();
    let mut grown: Vec<String> = Vec::new();
    for rel in listed.iter().map(String::as_str) {
        let text = std::fs::read_to_string(root.join(rel)).unwrap_or_default();
        let open = text
            .lines()
            .filter(|l| l.trim_start().starts_with("- [ ] "))
            .count();
        if open == 0 || FORMS.contains(&rel) {
            continue;
        }
        if let Some((_, was)) = HISTORICAL.iter().find(|(f, _)| *f == rel) {
            if open > *was {
                grown.push(format!("{rel}: {open} open, was {was}"));
            }
        } else {
            new_trackers.push(format!("{rel}: {open} open"));
        }
    }

    // Where the local backlog exists, prove the scanner recognizes an item at
    // all: without this the gate could pass by matching nothing.
    if let Ok(local) = std::fs::read_to_string(root.join("docs/design/backlog.local.md")) {
        let open = local
            .lines()
            .filter(|l| l.trim_start().starts_with("- [ ] "))
            .count();
        assert!(
            open >= 5,
            "docs/design/backlog.local.md reports {open} open items — the scan is broken"
        );
    }
    assert!(
        new_trackers.is_empty(),
        "these files carry open checkbox items and are not the backlog:\n  {}\n\n\
         Open work belongs in the local docs/design/backlog.local.md, which is \
         historical plan whose boxes were never a tracker, add it to HISTORICAL \
         with its count and say why.",
        new_trackers.join("\n  ")
    );
    assert!(
        grown.is_empty(),
        "a historical planning record gained open items:\n  {}\n\n\
         These files are records of what was planned, not lists of what is left. \
         New work goes in the local backlog.",
        grown.join("\n  ")
    );
    Ok(())
}

/// A fenced shell block must hand the reader exactly one command, unless it
/// declares itself an ordered procedure.
#[test]
fn shell_fence_is_one_clipboard_payload() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    let mut offenders = Vec::new();
    let mut scanned = 0;

    for path in scanned_markdown()? {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.contains("Generated by scripts/build-site") {
            continue;
        }
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();
        for (line, info, body) in fenced_with_info(&text) {
            if !SHELL_LANGS.contains(&info.as_str()) {
                continue;
            }
            scanned += 1;
            let first = body.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            if first.trim() == SEQUENCE_MARKER {
                continue;
            }
            let units = command_units(&body)?;
            if units.len() > 1 {
                offenders.push(format!(
                    "{rel}:{line}: one copy button hands the reader {} commands:\n      {}",
                    units.len(),
                    units
                        .iter()
                        .map(|u| u.trim().to_string())
                        .collect::<Vec<_>>()
                        .join("\n      ")
                ));
            }
        }
    }

    assert!(
        scanned >= 300,
        "only {scanned} shell fences scanned (346 at the time of writing) — the \
         walk or the fence parser stopped matching, and this gate is reporting a \
         safety it is not providing"
    );
    assert!(
        offenders.is_empty(),
        "shell fences whose single copy button hands the reader more than one \
         command — the reader believes they ran one:\n  {}\n\n\
         Fix at the source:\n  \
         - alternatives  -> one fenced block each, so each gets its own copy button\n  \
         - one procedure -> add `{SEQUENCE_MARKER}` as the first line\n  \
         - dense catalog -> drop the fence; a markdown list with inline `code` \
         has no copy button on any surface\n  \
         (Never edit a website/content/docs page carrying the generator banner \
         — fix docs/ and re-run scripts/build-site-pages.py.)\n\n\
         Scope: this asserts the button hands over exactly ONE command. It does \
         NOT assert that command is correct or safe.",
        offenders.join("\n  ")
    );
    Ok(())
}

/// The corpus scan goes green the moment the docs are fixed, so these pin the
/// lexer itself against the defect that motivated it. Without them,
/// `command_units` could be softened to always return one unit and every gate
/// above would still pass.
#[test]
fn command_units_splits_the_shipped_two_command_block() -> Result<(), TestError> {
    // docs/troubleshooting.md:9 as published in v0.5.55 — the block whose
    // copy button handed the reader a --call-report that wrote report.md they
    // never asked for.
    let body = "\
# All failed calls: Call-ID + response code + reason per response message
sipnab -N -I capture.pcap --filter \"state == 'Failed'\" --json \\
  | jq -c 'select(.is_request == false) | {call_id, status_code, reason}'

# Detailed report for one call (Markdown, ready for a ticket)
sipnab -I capture.pcap --call-report \"abc123@host\" --markdown > report.md
";
    let units = command_units(body)?;
    assert_eq!(
        units.len(),
        2,
        "the shipped two-command block must read as 2 units, got {}: {units:#?}",
        units.len()
    );
    Ok(())
}

#[test]
fn command_units_joins_continuations_quotes_and_heredocs() -> Result<(), TestError> {
    // Trailing backslash.
    assert_eq!(
        command_units("sipnab -N \\\n  --json \\\n  -I x.pcap\n")?.len(),
        1
    );
    // Pipe into a continued expression.
    assert_eq!(
        command_units("sipnab -N --json |\n  jq .call_id\n")?.len(),
        1
    );
    // && chain.
    assert_eq!(command_units("cd /tmp &&\n  ls\n")?.len(), 1);
    // A quote left open across lines: the prose inside is NOT a command. This
    // is the case a blank-line heuristic gets wrong.
    assert_eq!(
        command_units("git commit -m \"line one\n\nline two\n\nline three\"\n")?.len(),
        1,
        "quote state must carry across newlines"
    );
    // Heredoc body is not a series of commands.
    assert_eq!(
        command_units("cat <<'EOF' > /tmp/f\nalpha\nbeta\nEOF\n")?.len(),
        1
    );
    // A herestring is not a heredoc.
    assert_eq!(command_units("jq . <<< \"$x\"\necho done\n")?.len(), 2);
    // Comments and blanks are not units.
    assert_eq!(command_units("# just a note\n\n# another\n")?.len(), 0);
    Ok(())
}

#[test]
fn sequence_marker_admits_a_declared_procedure() -> Result<(), TestError> {
    let body = format!(
        "{SEQUENCE_MARKER}\nmkdir -p /etc/sipnab\nopenssl rand -hex 32 > /etc/sipnab/mcp-token\nchmod 0600 /etc/sipnab/mcp-token\n"
    );
    assert!(
        command_units(&body)?.len() > 1,
        "the procedure genuinely holds several commands"
    );
    let first = body.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    assert_eq!(
        first.trim(),
        SEQUENCE_MARKER,
        "and the gate admits it on the strength of the declaration alone"
    );
    Ok(())
}

/// No documentation table repeats a row.
///
/// `THIRD-PARTY-NOTICES.md` listed `r-efi` twice under "Multi-licensed crates
/// and the license elected". The generator deduplicated with
/// `set((name, version, license))` and then emitted a row *without* the
/// version, so a crate vendored at two versions — r-efi at 5.3.0 and 6.0.0 —
/// passed the set as two distinct tuples and printed one identical row twice.
///
/// The shape generalises past that one file: a table row is a claim, and the
/// same claim made twice is either a copy-paste artifact or a key that dropped
/// the column distinguishing it. Neither is something a reader should have to
/// resolve, so this sweeps every tracked markdown file rather than the one
/// that happened to break.
///
/// Rows inside code fences are excluded — a fenced example may legitimately
/// show a repeated line.
#[test]
fn no_documentation_table_repeats_a_row() -> Result<(), TestError> {
    /// Tracked markdown files this walk expects to see.
    // 163 -> 164: `docs/design/testing-matrix.md`, the generated surface
    // coverage matrix. One file, and the only one this change adds --
    // `docs/design/` is repo-only, so it adds nothing to the website or to
    // llms-full.txt, which a 274-row table would otherwise bloat.
    // 164 -> 165: `docs/design/vcon.md`, the Phase 0 decision on emitting
    // vCon containers. One file. A design doc has no website mirror, so it
    // costs this counter one and not two, and the pointer it gained in
    // `docs/design/backlog.md` is a row in a table that already existed.
    // 165 -> 169: the vCon pages. Attributed by measurement against `main`,
    // which carries 164: this branch adds `docs/vcon.md`,
    // `docs/internals/vcon.md`, `docs/design/vcon.md` and the two generated
    // site mirrors of the first two. 164 + 5 = 169, and the 165 this replaces
    // had accounted for one of them.
    // 169 -> 170: the conditional-content-persistence design, which carries
    // its own implementation plan rather than splitting into a second file.
    // One file, and one is the whole delta: `docs/design/` is not a published
    // page, so it gains no site mirror and costs this counter no second entry.
    // 170 -> 172: the vCon capture-stack page. `docs/vcon-harness.md` plus its
    // generated `website/content/docs/vcon-harness.md` -- two files, and two
    // is the whole delta, attributed by
    // `git diff --diff-filter=A HEAD -- '*.md'` before the number moved. It is
    // a published page, so unlike the entry above it does cost a second entry.
    // 172 -> 175 by three engineering notes. Three files and not six: notes
    // are written for the website directly and have no `docs/` source, so
    // they gain no generated mirror -- the same shape the 154 -> 157 entry
    // above records. Attributed with
    // `git diff --diff-filter=A ddb05f3a fa870e30` before the number moved.
    // 175 -> 177 by two more engineering notes, a how-to and a feature
    // writeup. Two files, and two is the whole delta for the reason the
    // 172 -> 175 entry gives: notes are written for the website directly
    // and have no `docs/` source to mirror.
    // 177 -> 180: three markdown files added by the 0.5.131 batch, attributed
    // by name from `git diff --cached --diff-filter=A -- '*.md'`:
    // `docs/real-world-captures.md` (worked examples drawn from real traffic),
    // its generated site mirror `website/content/docs/real-world-captures.md`,
    // and `website/content/api-reference.md` (the OpenAPI page, which sits at
    // the top level rather than under docs/ because the docs-nav gate requires
    // every website/content/docs page to appear in both nav lists).
    // 180 -> 191: eleven engineering notes under `website/content/notes/`,
    // post-mortems drawn from this repository's own history. Attributed
    // against the staged diff: `--diff-filter=A` lists exactly eleven new
    // `.md` paths and every one is in that directory, so no other page was
    // added or removed.
    // 191 -> 205: fourteen more engineering notes -- eight how-tos and six
    // feature notes, rebalancing a section that was sixteen post-mortems
    // against one of each. Attributed against the staged diff:
    // `--diff-filter=A` lists exactly fourteen new `.md` paths and every one
    // is under `website/content/notes/`.
    // 205 -> 207 by two notes written for 0.5.152:
    // the-parser-that-worked-and-the-feature-that-was-dead.md and
    // two-tests-that-only-failed-on-macos.md. Two files, and this gate
    // counts TRACKED markdown, so a run before `git add` cannot see them.
    // 207 -> 208 by tests/pcap-samples/PROVENANCE.md, the record of where each
    // committed capture fixture came from and what it pins (LIVE2). ONE file:
    // it lives beside the fixtures rather than under docs/, so it has no
    // website mirror. Attributed against the staged diff -- `--diff-filter=A`
    // lists exactly one new `.md` path, and it is that one.
    // 208 -> 210 by the relay control-decoding page and its website mirror
    // (RP1). TWO and not one: this sweep counts both the `docs/internals/`
    // source and the generated `website/content/docs/internals/` copy, which
    // is the inverse of the docs-page walk in link_integrity_test that sees
    // only the first. Attributed against the staged diff -- `--diff-filter=A`
    // lists exactly those two new `.md` paths.
    // 210 -> 211 by docs/design/relay-statistics-inventory.md (ST-S2), the
    // inventory of what rtpengine and rtpproxy actually report, taken from three
    // running relays. ONE file: `docs/design/` has no website mirror, unlike
    // `docs/internals/`, so this adds the source and no generated copy.
    // Attributed against the staged diff -- `--diff-filter=A` lists exactly one
    // new `.md` path, and it is that one.
    // 211 -> 212 by docs/design/relay-statistics-vocabulary.md (ST-S1), the
    // three-tier vocabulary every statistic is published under. ONE file, for
    // the same reason as the line above: `docs/design/` has no website mirror.
    // Attributed against the staged diff -- `--diff-filter=A` lists exactly one
    // new `.md` path, and it is that one.
    // 212 -> 213 by docs/design/relay-statistics-surfaces.md (ST-S3), the
    // contract binding all four surfaces to one vocabulary. ONE file; no
    // website mirror, as with the two design pages above.
    // 213 -> 214 by docs/design/relay-statistics-failures.md (ST-S4), the
    // thirteen-condition catalog every surface's failure tests are drawn from.
    // ONE file; `docs/design/` has no website mirror.
    // 214 -> 216 by ST-S5 (relay-statistics-documentation.md) and PAR-S1
    // (surface-parity-definition.md), the last two gating specs. TWO files;
    // docs/design/ has no website mirror. Attributed against the staged diff:
    // --diff-filter=A lists exactly those two new .md paths.
    // 216 -> 217 by the TUI BPF-filter editing spec (tui-bpf-filter-editing.md).
    // One new file in docs/design/, no website mirror.
    // 217 -> 218 by the PAR1 surface-capability inventory
    // (surface-capability-inventory.md), generated by scripts/capability-matrix.py.
    // One new file in docs/design/, no website mirror.
    // 218 -> 219 by the PAR2 surface-capability matrix
    // (surface-capability-matrix.md), the authored capability-to-surface JOIN.
    // One new file in docs/design/, no website mirror.
    // 219 -> 220 by crates/sipnab-bpf-types/README.md, the crates.io page of
    // the published sipnab-bpf-types crate. `git diff --cached --diff-filter=A`
    // lists exactly that one new .md path. No website mirror.
    // 220 -> 223: docs/client-examples.md and its site mirror, plus the new
    // site mirror of docs/library.md. Measured by this gate on 2026-09-19.
    // 223 -> 224 by tests/PROVENANCE.md, the record of where every committed
    // capture outside tests/pcap-samples/ came from, which
    // `every_committed_capture_is_public_or_synthetic` reads. ONE file: it
    // lives beside the gate rather than under docs/, so it has no website
    // mirror. Attributed against the staged diff -- `--diff-filter=A` lists
    // exactly one new `.md` path, and it is that one.
    // 223 -> 225 by docs/glossary.md and docs/first-cli-triage.md.
    // `git diff --cached --diff-filter=A` lists exactly those two new .md
    // paths. No site mirrors yet: both pages are on the wiki, and their site
    // registration waits on the docs nav templates.
    // Merge of docs-readability with main: 223 +2 (glossary, first-cli-triage)
    // +1 (tests/PROVENANCE.md) = 226.
    // 226 -> 229 on site-readability: website/content/standards.md, the
    // /standards/ page the homepage's standards cards moved to (front matter
    // only; its body is the standards.html template), plus the site mirrors
    // of docs/glossary.md and docs/first-cli-triage.md, now registered in
    // build-site-pages.py PAGES and listed under "Start here" in the docs nav.
    // 229 -> 237: the four voice-stack guides (vcon-server, vcon-sipnab, tfps,
    // tfps-sipnab) under docs/ and their four generated site pages.
    // 237 -> 241: the two rtpengine guides (rtpengine-relay, rtpengine-sipnab)
    // under docs/ and their two generated site pages; the four added files.
    // 241 -> 245: the two Homer guides (homer, homer-sipnab) under docs/ and
    // their two generated site pages.
    // 245 -> 249: the two Prometheus guides (prometheus, prometheus-sipnab)
    // under docs/ and their two generated site pages.
    // 249 -> 257: the four SIP server guides (opensips, opensips-sipnab,
    // kamailio, kamailio-sipnab) under docs/ and their four generated site
    // pages.
    // 257 -> 258: docs/threat-model.md (wiki only, no site page).
    // 258 -> 259: docs/assurance-case.md (wiki only, no site page).
    // 259 -> 260: ROADMAP.md.
    // 260 -> 264: the two rtpproxy guides (rtpproxy-relay, rtpproxy-sipnab)
    // under docs/ and their two generated site pages.
    // 264 -> 268: the two fail2ban guides (fail2ban, fail2ban-sipnab) under
    // docs/ and their two generated site pages.
    // 268 -> 265: the three agent planning documents under docs/superpowers/
    // were removed (agent_planning_documents_are_never_committed).
    // 265 -> 267: docs/vcon-store.md and its generated site page.
    // 267 -> 268: website/content/docs/contrib.md, the generated site page
    // for contrib/README.md.
    // 268 -> 269: website/content/docs/contributing.md, the generated site
    // page for CONTRIBUTING.md.
    // 269 -> 273: the README.md of tests/fixtures/vcon-datasets/ and of its
    // three dataset directories.
    // 273 -> 276: the overview pages, website/content/features.md,
    // deployments.md and compare.md.
    // 276 -> 275: compare.md removed (Norm, 2026-10-10).
    // 275 -> 276: tests/fixtures/markdown-fences.md, the fence shapes
    // the_rust_and_python_fence_parsers_agree holds both parsers to.
    // 276 -> 284: the Asterisk and FreeSWITCH guides. docs/asterisk.md,
    // docs/asterisk-sipnab.md, docs/freeswitch.md and
    // docs/freeswitch-sipnab.md, and their four generated site pages.
    // 275 -> 295: the MCP tool reference split into one page per tool
    // bundle. Ten new pages, docs/mcp-tools-{core,signaling,captures,
    // security,media,relay,tfps,server,vcon,tls}.md, and their ten
    // generated mirrors under website/content/docs/. No file was removed.
    // 295 -> 297: the error-message reference, docs/errors.md, and its
    // generated mirror website/content/docs/errors.md. No file was removed.
    // 284 -> 306: the merge of docs/doc-improvements with the 0.5.213 batch.
    // The two histories above each start from 275. Measured on the merged
    // index: the ten docs/mcp-tools-<bundle>.md pages and their ten site
    // mirrors (+20), and docs/errors.md and its mirror (+2). No file removed.
    // 284 -> 285: docs/design/par5-cli-queries.md, the CLI query flag design.
    // A design doc has no site mirror, so one file.
    // 285 -> 307: merging docs/doc-improvements into land/2026-10-12c.
    // Measured on the merged index: the ten docs/mcp-tools-<bundle>.md pages
    // and their ten site mirrors (+20), and docs/errors.md and its mirror
    // (+2). No file removed.
    // 307 -> 308: tests/fixtures/g722/README.md, how the G.722 decoder's
    // fixtures were generated. A fixture README has no site mirror.
    // 308 -> 309: tests/fixtures/vcon-jose/README.md, where each encrypted
    // vCon fixture came from. A fixture README has no site mirror.
    // 309 -> 310: crates/g729/PROVENANCE.md, the G.729 decoder's
    // clean-room record. A crate's own record has no site mirror.
    // 310 -> 312: docs/g729.md and its website mirror.
    // 312 -> 313: crates/g729/README.md, the decoder crate's crates.io page.
    // 313 -> 314: crates/g729/CHANGELOG.md, the decoder crate's own changelog.
    // 314 -> 304: eleven post-mortem notes with no reader task removed from
    // website/content/notes/, and their record added as one page,
    // docs/internals/postmortems.md (its site mirror is generated separately
    // and counts when it is committed). Attributed against the staged diff:
    // `--diff-filter=D` lists those eleven notes and `--diff-filter=A` that one
    // page. FEWER here is the notes leaving, not the sweep narrowing.
    // 313 -> 320: the site mirrors of the seven new internals pages
    // (code-map, encapsulation-decoding, lint-rules, mcp,
    // metrics-and-output-notes, operator-guide-notes, postmortems) under
    // website/content/docs/internals/, generated by
    // scripts/build-site-internals.py. Attributed with
    // `git ls-files -o --exclude-standard` before they were staged.
    // 320 -> 321: website/brand/README.md, the logo's files and terms of use.
    // 321 -> 323: docs/fleet.md, the fleet inventory how-to, and its site
    // mirror website/content/docs/fleet.md.
    // Attributed against the staged diff: `--diff-filter=A` lists it as the
    // one markdown file added.
    // 321 -> 322: docs/integrations.md, the event-hook and alert page that
    // was hand-written for the site alone and is now its source. Attributed
    // against the staged diff: `--diff-filter=A` lists it as the one
    // markdown file added.
    // 322 -> 324 (#635): docs/fleet.md, the fleet inventory how-to, and its site
    // mirror website/content/docs/fleet.md.
    // 324 -> 328 (the media how-tos, #634): docs/relay-statistics.md and
    // docs/call-quality.md, and their generated site mirrors under
    // website/content/docs/. Attributed against the staged diff:
    // `--diff-filter=A` lists those four markdown files.
    // 328 -> 330 (#638): docs/run-as-a-service.md, the systemd service page,
    // and its generated site mirror website/content/docs/run-as-a-service.md.
    // 330 -> 336 (#640): the capture how-tos docs/hep.md, docs/archives.md and
    // docs/least-privilege.md, and their site mirrors under
    // website/content/docs/. Attributed against the staged diff:
    // `--diff-filter=A` lists those six.
    // 336 -> 342 (#641): docs/capture-queries.md, docs/follow-a-call.md and
    // docs/expectations.md, the query, multi-leg and expectation-suite
    // how-tos, and their three generated mirrors under website/content/docs/.
    // Attributed against the staged diff: `--diff-filter=A` lists those six
    // as the markdown files added.
    // 342 -> 344 (#664): docs/relay-engines.md and its generated mirror
    // website/content/docs/relay-engines.md.
    // 344 -> 346 (TOP3-MTLS): docs/mtls.md, the client-certificate how-to,
    // and its generated mirror website/content/docs/mtls.md.
    // 346 -> 347 (governance): GOVERNANCE.md, which has no site mirror.
    // Attributed against the staged diff: `--diff-filter=A` lists it as the
    // one markdown file added.
    // 347 -> 349 (WC2a): docs/stability.md, the stability how-to, and its
    // generated mirror website/content/docs/stability.md.
    // 349 -> 350 (TLA+ pilot): docs/design/formal-sip-dialog.md, a design
    // page with no site mirror. Attributed against the staged diff:
    // `--diff-filter=A` lists it as the one markdown file added.
    // 350 -> 351 (AI policy): AI_POLICY.md, which has no site mirror;
    // `--diff-filter=A` on the staged diff lists it as the one markdown
    // file added. (#989 counted 349 -> 350 on its own; train 3 holds both.)
    const EXPECTED_MARKDOWN_FILES: usize = 351;
    /// How many tables this gate expects to walk.
    ///
    /// Named rather than written twice. The count and the failure message
    /// used to be separate literals, and bumping the count left the message
    /// still naming the old number — so the gate that exists to catch a
    /// documentation value drifting from its source shipped exactly that.
    // Raised 604 -> 615 by the rtpengine pages. docs/rtpengine.md adds three
    // (method chooser, verification troubleshooting, the use-case set) and
    // docs/internals/rtpengine-control-plane.md adds two (module layout,
    // mutation results); both have generated mirrors, so ten. The eleventh is
    // the use-case table in docs/design/backlog.md, which has no mirror.
    // Attributed per file before the number moved.
    // Raised 615 -> 617 by the partial-export table in docs/examples.md
    // recipe "Export RTP audio as WAV", which maps each thing an exported WAV's note can say to what
    // happened and what to do about it. One table, doubled by the generated
    // cookbook mirror. Attributed per file before the number moved.
    // 617 -> 622: the five tables in the generated
    // `docs/design/testing-matrix.md` -- what each evidence tier claims,
    // the totals, and one table per surface (CLI flags, HTTP routes, MCP
    // tools). Attributed by measurement before the number moved: that file
    // holds exactly five and no other page gained one.
    // 622 -> 623: one table, the audited-verdict summary in the generated
    // `docs/design/testing-matrix.md`. It reports what a person found in the
    // 80 flags the generator could only call "referenced" -- 62 of them do
    // have a real behavior test, which a token search cannot see.
    // 623 -> 627: two hand-written tables and their two generated mirrors, both
    // about what a MOS is worth. `docs/mos-and-codecs.md` gained the per-surface
    // table (which door says a score is a placeholder, and how); `docs/rest-api.md`
    // gained the `mos_grounded`/`mos_grounding`/`mos_note` key table for
    // `GET /v1/streams`. `website/content/docs/{mos-and-codecs,api}.md` are the
    // generated copies. Attributed by measurement before the number moved: those
    // four files gained exactly one each and no other page gained any.
    // 627 -> 628: one table, in the generated `docs/design/testing-matrix.md`.
    // Its "what a tier claims" section described the CLI tiers only, while the
    // route and tool tables use two tiers of their own (`exercised`,
    // `defined only`) that the page never defined. Attributed by measurement
    // before the number moved: that file gained exactly one table separator and
    // no other page gained any, and design docs have no generated mirror.
    // 628 -> 634: three hand-written tables and their three generated mirrors,
    // all the same two-row table saying who asserted a stream's dialog --
    // `signaled` (a party's own SDP) against `media-relay` (an rtpengine relay
    // naming a port it allocated). One each in `docs/rtpengine.md`,
    // `docs/rest-api.md` and `docs/mcp-tools.md`, because the three readers
    // arrive at the fact from three different doors and none of them reads the
    // other two pages. Attributed by measurement before the number moved: those
    // six files gained exactly one table separator each and no other page
    // gained any.
    // 634 -> 638: two hand-written tables and their two generated mirrors, one
    // each in `docs/rest-api.md` and `docs/mcp-tools.md`, listing what the new
    // `caveats` block counts -- work sipnab DECLINED, as against the
    // `capture_quality` block beside it, which counts what the capture LOST.
    // Attributed by measurement before the number moved: those four files
    // gained exactly one table separator each and no other page gained any.
    // 638 -> 640: one hand-written table and its generated mirror, in
    // `docs/rest-api.md`, listing the four port-gate keys `/v1/stats` gained --
    // SIP and SIP-over-WebSocket the gate read, recognized and set aside, each
    // with the ports carrying it. Attributed by measurement before the number
    // moved: those two files gained exactly one table separator each and no
    // other page gained any.
    // 640 -> 641: one table, the four surface-parity gates and the bar each
    // holds, in the new SP section of `docs/design/backlog.md`. Attributed by
    // measurement before the number moved: that file gained exactly one table
    // separator, and design docs have no generated mirror.
    // 641 -> 644: three tables in the new `docs/design/vcon.md` -- the six
    // vCon decisions and the fact each turns on, the sipnab PARTIAL clause
    // against the vCon field that could carry it, and what is declined
    // outright. Attributed by measurement before the number moved: that file
    // holds exactly three table separators, no other page gained any (the
    // backlog's pointer is a row in a table that already existed), and design
    // docs have no generated mirror.
    // 644 -> 645: one table, the tagged VCON programme in
    // `docs/design/backlog.md` -- the ten items and their state. Attributed by
    // measurement before the number moved: that file gained exactly one table
    // separator and design docs have no generated mirror.
    // 645 -> 648: three tables. One hand-written and its generated mirror, in
    // `docs/mcp-tools.md` -- the `export_vcon` parameter table, which that
    // tool's new section needs like every other tool section on the page. One
    // more in `docs/design/vcon.md`, recording what a real vCon store measured
    // against what the draft says. Attributed by measurement before the number
    // moved: those three files gained exactly one table separator each, no
    // other page gained any, and design docs have no generated mirror.
    // 648 -> 650: one table and its generated mirror, in `docs/mcp-tools.md`
    // -- the four values `capture_completeness.media` can take, now that a
    // container may carry audio. The table exists because an absent
    // `recording` object has four quite different causes and an agent must not
    // have to infer which one from a missing key. Attributed by measurement
    // before the number moved: those two files gained exactly one table
    // separator each (47 -> 48), and no other page gained any.
    // 650 -> 664. Attributed per file by counting tables at `main` and here,
    // not by arithmetic on the gate's own number. `main` carries 643 and this
    // branch adds 21: the three new vCon pages (`docs/vcon.md` +4,
    // `docs/design/vcon.md` +4, `docs/internals/vcon.md` +2) and their site
    // mirrors (+4, +2), `docs/mcp-tools.md` +2 for the `export_vcon` rows and
    // its mirror +2, and `docs/design/backlog.md` +1 for the VCON backlog
    // table. 643 + 21 = 664; the 650 this replaces accounted for seven of them.
    // Then 664 -> 666 for the type-rule table `docs/vcon.md` gained when the
    // conserver interop audit changed how a Dialog Object is typed: one table
    // saying which `type` and `disposition` each kind of object carries, plus
    // its generated site mirror. Two files, one table each.
    // 666 -> 667: one table, in CONTRIBUTING.md, mapping each private-identity
    // class to what a writer should put instead. Attributed by measurement
    // before the number moved -- that file carried three table separators at
    // HEAD and carries four here, and no other page gained any. CONTRIBUTING.md
    // has no site mirror, so it costs one rather than two.
    // 671 -> 672: the generated status table at the top of backlog.md. One
    // table, in one file, attributed before this number moved.
    // 669 -> 671: one new table in docs/vcon.md naming the two fields that
    // report a deliberate absence, and its copy in the site mirror. Attributed
    // per file before this number was touched, because "fewer" is the alarm
    // this gate exists to raise.
    // 667 -> 669: two tables in the conditional-content-persistence design --
    // the precedence ladder, and the mutants Task 2 must die to. Attributed by
    // measurement: that file carries exactly two table separators and no other
    // page gained one. It is not a published page, so it costs no second entry
    // for a site mirror.
    // 733 -> 737: the audit-record field table in docs/mcp-protocol.md (PB10)
    // and `top_talkers`' parameter table in docs/mcp-tools.md (PB15). TWO
    // tables written, four counted: build-site-pages.py mirrors both pages, so
    // every documented table costs two here. An earlier attempt at this number
    // said 735 by counting each table once, which is the arithmetic this
    // comment exists to stop the next reader repeating.
    // 697 -> 733: the twelve PA tools documented in docs/mcp-tools.md. Each
    // carries one parameter table, and several carry a second for their metric
    // or response vocabulary; scripts/build-site-pages.py mirrors the page, so
    // every table written once is counted twice here. Plus the redaction flag
    // rows in docs/cli-reference.md and the rule table in docs/sip-lint-rules.md
    // from the nine new lint rules, both likewise mirrored.
    // 695 -> 697: the `timeline` tool's parameter table in docs/mcp-tools.md,
    // plus the generated copy of that page under website/content/docs/. One
    // table written once moves this by TWO, because scripts/build-site-pages.py
    // mirrors the page -- so every documented tool costs two rows here.
    // 694 -> 695: closing PERF1. One table, three rows, one per core count
    // measured (2, 4, 8) with the before and after throughput and the change.
    // A table because the CLAIM is the SHAPE across core counts -- large at
    // two, small at four, nothing at eight -- and that shape is what says the
    // digest was the bottleneck at low core counts rather than something else.
    // Three prose sentences would state the same numbers and hide the trend.
    // 693 -> 694: closing the wiki-mermaid item in the backlog. One table,
    // three rows, one per virtual-time-budget the headless render was measured
    // at (20 s, 45 s, 120 s) against the ready/failed counts. It is a table
    // because the CLAIM is the trend across budgets -- ready climbing 0, 1, 2
    // on nothing but added time is what distinguishes a cut-off render pipeline
    // from broken content, and prose would state the three readings without
    // making the monotonicity visible.
    // 692 -> 693: the REL1 closure in the backlog. One table, four rows, one
    // per external host the release build reaches -- netmap, libpcap,
    // bpf-linker and the apt archives -- recording how each is pinned,
    // verified and bounded. It is the whole evidence for the entry being
    // closed, so it is a table rather than prose: the claim is per-input and a
    // paragraph would let one of the four go unstated without looking wrong.
    // 672 -> 692: the vCon capture-stack page. Ten tables in
    // `docs/vcon-harness.md` and ten in its generated site mirror, counted
    // with `grep -c '^|---'` on each before the number moved. Twenty is the
    // whole delta, and a published page always costs this counter double.
    // 737 -> 755: the 0.5.131 batch. Attributed by differential measurement
    // against this gate rather than by counting pipes: with every changed
    // markdown file restored to HEAD the gate PASSES at 737, so the whole
    // delta belongs to files this batch touched, and nothing came from a
    // change in how tables are detected.
    //
    // By file, from the staged diff: docs/design/backlog.md +8 (the VAL, RV,
    // RP, HX and AS entries, none inside a fenced block -- checked, because a
    // separator inside a fence is not a table); docs/mcp-protocol.md +2 and
    // docs/rtpengine.md +1, each doubled by its generated site mirror; and
    // docs/real-world-captures.md +3, likewise mirrored.
    //
    // Those add to 20 separator lines while the gate counts 18 tables. The
    // gate's number is the authoritative one -- it counts tables, and two of
    // those separators evidently continue a table rather than opening one.
    // Recorded rather than smoothed over: an attribution that does not quite
    // add up is worth saying so about.
    // 755 -> 756: one table, the eight-group tool taxonomy in DOC16. A design
    // doc has no site mirror, so it counts once rather than twice -- which is
    // itself the check: a +2 here would mean the entry landed somewhere that
    // IS mirrored, and belonged in a different section.
    // 756 -> 770: fourteen, attributed per file against HEAD. The MCP tool
    // index became eight tables instead of one -- a flat list of 51 rows was
    // the first thing a reader met, and grouping the sections while leaving
    // the index flat fixed the half nobody looks at. That is +7 in
    // docs/mcp-tools.md and the same +7 in its website/content mirror.
    // 770 -> 774: the two verdict tables `reconcile_orphans` and
    // `explain_attribution` document, each counted twice because
    // `docs/mcp-tools.md` is mirrored into `website/content/docs/`.
    // 774 -> 776: the requirements table in `query_relay`, counted twice
    // because `docs/mcp-tools.md` is mirrored into `website/content/docs/`.
    // 776 -> 780: the two `await_condition` documents -- its parameter table
    // and the table naming what each `stopped_because` value means -- each
    // counted twice because `docs/mcp-tools.md` is mirrored into
    // `website/content/docs/`. Attributed per file: both new tables are in the
    // one section, and no other page gained one.
    // 780 -> 782: the `await_condition` reference section's two tables
    // (stopped_because values, and the clamp behaviour), each counted twice
    // because docs/mcp-tools.md is mirrored into website/content/docs/.
    // 782 -> 786: RV5/RV6 in docs/mcp-tools.md -- the `validate_vcon`
    // reference section's two tables, one of them the three-verdict list --
    // counted once in docs/ and once in the site mirror.
    // 786 -> 787: ONE table, in docs/design/backlog.md's GATE1 entry -- the
    // three measured clippy scopes and their wall clocks. The backlog is not
    // mirrored into the site, so it counts once. Attributed per file: no
    // other page gained or lost a table.
    // 787 -> 792: five tables, attributed per file against HEAD -- one in
    // docs/design/backlog.md (FLT1's measured exits) and one each in four
    // engineering notes: the clippy wall-clock comparison, the debug-info
    // split, the three-surfaces capture table, and the field-vs-container
    // byte counts. No page lost a table, and the notes are not mirrored into
    // the site, so each counts once.
    // 792 -> 797: five tables in four new notes, attributed per file against
    // HEAD -- two in the endpoint-provenance note (the delivery-trust ladder
    // and what each rung is worth), and one each in the completeness, vCon
    // verdict and no-media notes. No page lost a table.
    // 797 -> 798: one table, in docs/design/backlog.md's RDX2 entry -- the
    // three "implies non-interactive" flags and their exit codes. RDX1's
    // reproduction beside it is a `text` fence, not a table, so it adds none.
    // The backlog is not mirrored into the site, so this counts once.
    // 798 -> 808 by the TFPS surfaces, attributed by measurement before the
    // number moved: three parameter tables in docs/mcp-tools.md (`tfps_labels`,
    // `tfps_ban`, `tfps_unban`), the `[tfps]` table in docs/config-reference.md
    // and the `limit` query table under `GET /v1/tfps/labels` in
    // docs/rest-api.md -- five written tables, each doubled by its generated
    // site mirror, so ten counted.
    // 808 -> 812 by the `siprec_metadata` section in docs/mcp-tools.md: its
    // parameter table and its field table, each doubled by the generated site
    // mirror, so four counted.
    // 812 -> 828 by the 2026-09-06 documentation sweep, attributed per file by
    // measuring each against HEAD before the number moved: docs/mcp-tools.md
    // +4 (Returns tables for `timeline` and `top_talkers`, whose documented
    // shapes were wrong, plus the `get_capture_report` findings-row table and
    // the `rtp_stats` sweep table); docs/rest-api.md +1 (the four NAT keys
    // under /v1/stats); docs/prometheus-metrics.md +1 (which server fills which
    // series, after three families turned out to be `--api`-only);
    // docs/encapsulations.md +1 (Ethernet versus SLL walking, the difference
    // the default `any` device makes); docs/mcp-protocol.md +1 (the result
    // envelope, which `structuredContent` had never been documented in). Eight
    // written tables, each doubled by its generated site mirror, so sixteen.
    // 828 -> 830 by the quit-confirmation key table in docs/keybindings.md
    // and its site mirror: one written table, two pages. Attributed per file
    // against HEAD before the number moved, and the attribution caught a real
    // defect on the way — the first draft of that section landed BETWEEN the
    // Global table's Ctrl+C row and the six rows under it, splitting one table
    // into two on each page. That read as +4, and +4 was the alarm: a table
    // broken in half renders as two tables with a heading wedged inside.
    // 830 -> 832 by the `termination` field table under `triage_call` in
    // docs/mcp-tools.md and its site mirror: one written table, two pages.
    // Attributed per file against origin/main before the number moved --
    // docs/mcp-tools.md 90 -> 91 and website/content/docs/mcp-tools.md
    // 90 -> 91, and no other changed page's count moved at all, which is what
    // rules out a table split somewhere else in the same commit.
    // 832 -> 834 by the `stack` field table under `describe_endpoint` in
    // docs/mcp-tools.md and its site mirror: one written table, two pages.
    // Attributed per file against HEAD before the number moved --
    // docs/mcp-tools.md 91 -> 92 and website/content/docs/mcp-tools.md
    // 91 -> 92, and no other changed page moved at all.
    // 834 -> 836 by the `contact_rewrite` field table under
    // `describe_endpoint` in docs/mcp-tools.md and its site mirror: one
    // written table, two pages. Attributed per file against HEAD --
    // docs/mcp-tools.md 92 -> 93 and website/content/docs/mcp-tools.md
    // 92 -> 93, and no other changed page moved at all.
    // 836 -> 838 by the `ami_cleartext` field table under `capture_status` in
    // docs/mcp-tools.md and its site mirror: one written table, two pages.
    // Attributed per file against HEAD -- docs/mcp-tools.md 93 -> 94 and
    // website/content/docs/mcp-tools.md 93 -> 94, nothing else moved.
    // 838 -> 840 by the `contact_rewrite` field table under
    // `diagnose_registration` -- the observation lives on that tool and its
    // section documented none of it. One written table, two pages. Attributed
    // per file against HEAD: docs/mcp-tools.md 94 -> 95 and its mirror 94 ->
    // 95, nothing else moved.
    // 840 -> 842 by two written tables in docs/mcp-tools.md, each mirrored:
    // the `contact_rewrite` fields under `diagnose_registration` (AS5's
    // observation half, which that tool's own section documented nowhere) and
    // the `find_in_captures` parameters (MCPX3). Attributed per file against
    // HEAD: docs/mcp-tools.md 94 -> 96 and its mirror 94 -> 96, nothing else.
    // 842 -> 844 by ONE written table, mirrored: the three states of a quality
    // interval's `verdict` under `rtp_stats` (CMP2). The third state is the
    // reason the table exists -- `not_scorable` is not a shade of good or bad,
    // and a reader who takes it for one counts an unscoreable call as a clean
    // one. Attributed per file against HEAD: docs/mcp-tools.md 96 -> 97 and
    // its mirror 96 -> 97, nothing else moved.
    // 844 -> 846 by ONE written table, mirrored: the two amplitude findings and
    // the threshold behind each, under a new "Dead air and clipping" section
    // (CMP4). The thresholds are in the table because a finding whose threshold
    // lives only in the source is a finding nobody can argue with. Attributed
    // per file against HEAD: docs/troubleshooting.md 7 -> 8 and its mirror
    // 7 -> 8, nothing else moved.
    // 846 -> 847 by ONE written table, in docs/design/backlog.md rather than a
    // mirrored page: the two classes the MCP Inspector's strict lint reports
    // and what each one is. A count and a sentence per class is what makes the
    // fix-or-waive decision readable; the prose version was three paragraphs
    // nobody could compare. Attributed per file against HEAD:
    // docs/design/backlog.md 26 -> 27, nothing else moved.
    // 847 -> 849 by ONE written table, mirrored: the two AMR mode keys a
    // stream carries and what each means, under a new "AMR and AMR-WB: which
    // mode the sender used" section in the REST reference (CMP5). Two keys
    // whose readings interact -- both absent means the payloads could not be
    // read, one absent with the other above 1 means the sender switched mode
    // -- are a table rather than a paragraph for exactly that reason.
    // Attributed per file against HEAD by counting table starts in each
    // changed page: docs/rest-api.md +1 and its mirror
    // website/content/docs/api.md +1, nothing else moved. The delta is what
    // was measured; absolute per-file counts are not restated here, because a
    // count taken with a different walker than this gate's would read as
    // evidence it is not.
    // 849 -> 851 by ONE written table, mirrored: which of the two eCapture
    // recipes to reach for, in the new cookbook 7i (TK5). Three rows whose
    // whole point is the comparison -- live view, artifact to take away, real
    // wire bytes -- which is a table or it is nothing. Attributed per file
    // against HEAD by counting table starts: docs/examples.md +1 and its
    // mirror website/content/docs/cookbook.md +1; the troubleshooting pages
    // gained a symptom ROW in an existing table and moved by zero, which is
    // what confirms the +2 is the cookbook alone.
    // 851 -> 853 by ONE written table, mirrored: the three wideband MOS keys
    // an AMR-WB stream carries, in the REST reference (CMP6). A table because
    // the three interact -- a score with the listening context it was read in,
    // or a reason instead of a score -- and a reader has to see which
    // combinations exist. Attributed per file against HEAD by counting table
    // starts: docs/rest-api.md 17 -> 18 and its mirror
    // website/content/docs/api.md 17 -> 18, nothing else moved.
    // 853 -> 854 by ONE written table, NOT mirrored: the eBPF A/B in
    // docs/design/backlog.md -- the released binary against one built on the
    // host, and what each did. Two rows whose whole content is the contrast,
    // which is a table or it is a sentence nobody can scan. A design doc has
    // no website mirror, which is why this is +1 and not +2. Attributed per
    // file against HEAD by counting table starts: docs/design/backlog.md
    // 29 -> 30, nothing else moved.
    // 854 -> 856: two, the same table twice -- the eBPF load-verification
    // record added to `docs/internals/uprobe-capture.md` and the copy
    // `build-site-internals.py` generates under `website/content/`.
    //
    // 856 -> 858: two again, and the same shape -- the "where the wideband
    // score appears" table in `docs/mos-and-codecs.md` and the copy
    // `build-site-pages.py` generates beside it.
    //
    // 858 -> 861: three. The capture-backend table in `docs/install.md` and
    // its generated copy, plus the measurement table added to CT6 in
    // `docs/design/backlog.md`, which has no site copy.
    // 861 -> 863 by the two tables on the relay control-decoding page and its
    // website mirror (RP1): one table, counted once per copy, the same way the
    // markdown-file count above sees both.
    // 863 -> 867 by the four tables in docs/design/relay-statistics-inventory.md
    // (ST-S2): the relays and versions observed, rtpproxy's global counters
    // across two versions, rtpproxy's refusal codes, and rtpengine's statistics
    // sections. Counted once each and not twice -- `docs/design/` has no website
    // mirror, unlike `docs/internals/`.
    // 867 -> 869 by the two tables in docs/design/relay-statistics-vocabulary.md
    // (ST-S1): which same-tier aggregates are legal, and the three states a
    // statistic can be in on the wire. Counted once each, no website mirror.
    // 869 -> 876 by the seven tables in docs/design/relay-statistics-surfaces.md
    // (ST-S3): what the word "statistics" already means on each surface, the
    // five capabilities, and one spelling table per capability. Counted once
    // each, no website mirror.
    // 876 -> 880 by the four tables in docs/design/relay-statistics-failures.md
    // (ST-S4): the five classifications, the refusal codes of both relays, the
    // counters either side of a restart, and the three states a statistic can
    // be in. Counted once each, no website mirror.
    // 880 -> 883 by ST-S5 (one table: the cookbook recipes) and PAR-S1 (two:
    // the four surfaces, and the worked capability matrix). Counted once each,
    // no website mirror.
    // 883 -> 887 by ST6: the `relay_stats` and `relay_compare` sections in
    // docs/mcp-tools.md each add one parameter table, counted once in docs/ and
    // once in the site mirror -- two tables, two mirrored copies, four in all.
    // 887 -> 889 by ST8: the "Relay statistics" section in docs/keybindings.md
    // adds one key table, counted once in docs/ and once in its site mirror.
    // 889 -> 891 by ST-D1: recipe "Read a relay's loss beside the loss you measured" in the cookbook (docs/examples.md) adds one
    // three-tier "loss" table, counted once in docs/ and once in its site mirror.
    // 891 -> 952 by PAR2: the surface-capability matrix
    // (docs/design/surface-capability-matrix.md) has one `| Surface | Detail |`
    // table per capability, 61 in all. A design doc under docs/design/ has no
    // website mirror, so each is counted once, not twice.
    // 952 -> 924 by the backlog becoming local. `docs/design/backlog.md` is now
    // a tracked stub describing the convention; every item, and with them every
    // table of items, moved to the gitignored `docs/design/backlog.local.md`.
    // Attributed to that one file: it is the only markdown this change touches,
    // and it went from 31 table starts to 1. A DROP is normally the alarm this
    // gate exists for — the detection silently matching less — which is why the
    // count is stated here against the file that lost them.
    // 924 -> 925 by crates/sipnab-bpf-types/README.md, a new file with exactly
    // one table (what the crate contains).
    // 925 -> 927 by the crates.io trusted-publisher table in
    // docs/internals/build-ci-release.md, counted once in docs/ and once in
    // its site mirror.
    // 927 -> 932: the client-examples table and its site mirror, plus three
    // tables in the new library site mirror. Measured by this gate.
    // 932 -> 936: the RFC 7951 export. The encoding-differences table in
    // docs/output-formats.md and the `format` parameter table under
    // `GET /v1/report` in docs/rest-api.md, each counted once in docs/ and
    // once in its site mirror.
    // 932 -> 934: the "Operator notes" flag table (`--notes`,
    // `--write-annotated`) in docs/cli-reference.md and its site mirror: one
    // written table, two pages. Measured by this gate.
    // 934 -> 935: the "Operator notes on frames" capability in
    // docs/design/surface-capability-matrix.md, one `| Surface | Detail |`
    // table in a design doc with no site mirror. Measured by this gate.
    // 936 + 3 = 939: the operator-notes branch counted its three against 932
    // and merged after the RFC 7951 export.
    // 932 -> 941 by the HEP sender roster: the `HEP senders` row of the
    // surface-capability matrix (one table), the Capture health and HEP
    // senders key tables in docs/keybindings.md (two), the `hep_senders`
    // parameter table in docs/mcp-tools.md (one) and the refusal-reason table
    // in docs/troubleshooting.md (one), plus the site mirrors of the last
    // three pages (four). Attributed by counting table separators per file
    // against HEAD: exactly those seven files moved.
    // 939 + 9 = 948: the HEP sender roster branch counted its nine against 932
    // and merged after the RFC 7951 export and operator notes.
    // 948 -> 950: the "Can sipnab read my capture?" table that now opens
    // docs/encapsulations.md, and its site mirror.
    // 950 -> 966: the cookbook's goal table split into eight task groups (+7)
    // and the "Which output do I want?" table on the output-formats page (+1),
    // each counted again in its site mirror.
    // 948 -> 950: the password-protected archive flags' table in
    // docs/cli-reference.md's new Archives section, and its site mirror.
    // Attributed by counting table separators per file against HEAD: exactly
    // those two files moved.
    // 950 -> 952: the Archive password popup's key table in
    // docs/keybindings.md, and its site mirror. Attributed by counting table
    // separators per file against HEAD: exactly those two files moved.
    // Merge of archive-passwords with main: 966 +4 (the two tables above,
    // each with its mirror) = 970.
    // 970 -> 972: the HEP fake IP protocol table in docs/cli-reference.md's
    // "How --hep-listen reads the transport" section (issue #301), and its
    // site mirror. Attributed by counting table separators per file against
    // HEAD: exactly those two files moved.
    // 972 -> 974: the reference-page programs table in
    // docs/client-examples.md, which lists the Go, JavaScript and Python
    // client behind each REST and metrics example, and its site mirror
    // website/content/docs/examples.md. Attributed by measurement: with both
    // files swapped back to HEAD the gate reads 972.
    // 974 -> 976: the capability-examples table in docs/client-examples.md
    // and its site mirror website/content/docs/examples.md. Attributed by
    // counting table separator rows added per file: exactly those two.
    // 976 -> 978: the operator-tasks table in docs/client-examples.md and its
    // site mirror website/content/docs/examples.md (EX6). Attributed by
    // counting separator rows added per file in the staged diff: one in each
    // of those two, and one in website/static/llms-full.txt, which this gate
    // does not walk.
    // 978 -> 980: the AI-tasks table in docs/client-examples.md and its site
    // mirror website/content/docs/examples.md (EX7). Attributed by counting
    // separator rows added per file in the staged diff: one in each of those
    // two, one in website/static/llms-full.txt (not walked), none removed.
    // 980 -> 992: the four voice-stack guides add 6 tables (vcon-server 2,
    // vcon-sipnab 1, tfps 2, tfps-sipnab 1), each in docs/ and on the site.
    // 992 -> 994: the language-by-lifecycle table in docs/client-examples.md
    // and its site mirror website/content/docs/examples.md (EX1). Attributed
    // the same way: one separator row added in each, one in llms-full.txt
    // (not walked), none removed.
    // 994 -> 998: docs/rtpengine-relay.md's two tables (the parts, and the
    // versions it was tested on) and the same two on its site page;
    // docs/rtpengine-sipnab.md has none.
    // 998 -> 1002: docs/homer.md's two tables (the parts, and the versions it
    // was tested on) and the same two on its site page; homer-sipnab.md has none.
    // 1002 -> 1006: docs/prometheus.md's two tables (the parts, and the
    // versions it was tested on) and the same two on its site page;
    // prometheus-sipnab.md has none.
    // 1006 -> 1012: the SIP server guides. docs/opensips.md has two tables
    // (the versions it was tested on, and which module package each add-on
    // guide needs with the OpenSIPS packages), docs/kamailio.md one (the
    // versions); their site mirrors carry the same three. The add-on guides'
    // table counts held.
    // 1012 -> 1020 by actions and the journal: config-reference.md gains the
    // [actions], [action_limits] and [journal] key tables, and mcp-tools.md
    // the actions_revert parameter table; four tables, each in docs/ and its
    // generated site page.
    // 1020 -> 1021 by the "Back out sipnab's actions" capability in
    // docs/design/surface-capability-matrix.md, which has no site page.
    // 1021 -> 1032: docs/threat-model.md, one table per trust boundary (nine)
    // plus the asset table and the boundary overview.
    // 1032 -> 1036: the MCP tool-bundle table, the [mcp] config table, and
    // their website copies.
    // 1036 -> 1037: SECURITY.md's secrets table. Measured: with HEAD's
    // SECURITY.md the count is 1036.
    // 1037 -> 1038: README.md, attributed against HEAD (2 tables -> 3). The
    // runtime-library table went (its two rows became a paragraph), and two
    // came: "Other ways in" under Install, and "Where to read next". The
    // README has no site mirror, so each costs one.
    // 1038 -> 1040: the vendored-files tables. Measured against HEAD: with
    // HEAD's CONTRIBUTING.md the count is 1039 ("Updating vendored files"),
    // and with HEAD's THIRD-PARTY-NOTICES.md it is 1039 (its "Vendored files"
    // section). Neither page has a site mirror, so each costs one.
    // 1038 -> 1041: docs/assurance-case.md (the principles table and the CWE
    // Top 25 table) and the Silver table in docs/design/openssf-badge-answers.md.
    // 1038 -> 1039: the Gold-level table in
    // docs/design/openssf-badge-answers.md (code_review_standards,
    // require_2FA, secure_2FA). Measured: with HEAD's copy of that file the
    // count is 1038, and no other changed file adds a table.
    // Combined PR (upgrade docs + assurance case + code review/2FA): 1038 on
    // main -> 1044 measured, the six tables the three commits' comments above
    // attribute (2 + 3 + 1).
    // 1038 -> 1040: the [api] config table (allowed_hosts) in
    // docs/config-reference.md and its website copy; attributed per file
    // against HEAD, 20 -> 21 tables in each.
    // 1044 -> 1046 with the API Host allowlist: the [api] config table and
    // its site copy.
    // 1046 -> 1052 with the rtpproxy guides: docs/rtpproxy-relay.md's three
    // tables (the parts, the versions, the two relays' ports) and their site
    // copies; docs/rtpproxy-sipnab.md has none.
    // 1052 -> 1058: the fail2ban guides. docs/fail2ban.md has two tables (the
    // versions it was tested on, and the operate commands) and
    // docs/fail2ban-sipnab.md one (the operate commands); their site mirrors
    // carry the same three. Attributed by counting separator rows per added
    // file: 2, 1, 2, 1.
    // 1058 -> 1062: docs/config-reference.md's new [metrics] and [hep] key
    // tables, and their two copies in website/content/docs/config.md.
    // Attributed by counting added separator rows per file: 2, 2.
    // 1062 -> 1054: the docs/superpowers/ planning documents were removed.
    // Attributed by counting separator rows per removed file: 3, 0, 5.
    // 1054 -> 1056: rtp_stats' wideband field table in docs/mcp-tools.md and
    // its copy in website/content/docs/mcp-tools.md.
    // 1056 -> 1058: reconcile_orphans' relay_control field table in
    // docs/mcp-tools.md and its site copy (RP4). Attributed by counting
    // separator rows per file: +2 -1 each, the -1 being the Media Streams
    // table's separator widened for its MOS columns, not a removed table.
    // 1058 -> 1066: the vCon forwarder (VCON-FWD). Attributed by counting
    // added separator rows per file: docs/vcon.md 1, docs/vcon-store.md 2,
    // docs/cli-reference.md 1, and the same 1, 2, 1 in their site copies.
    // 1066 -> 1067: the site copy of contrib/README.md's one table,
    // website/content/docs/contrib.md. Attributed by counting separator rows
    // in the added file: 1.
    // 1067 -> 1072: the site copy of CONTRIBUTING.md's five tables,
    // website/content/docs/contributing.md. Attributed by counting separator
    // rows in the added file: 5.
    // 1072 -> 1076: the forwarder's settings. Attributed by counting added
    // separator rows per file: docs/config-reference.md 1 (`[vcon_forward]`),
    // docs/vcon.md 1 (the store kinds), and the same 1, 1 in their site
    // copies.
    // 1076 -> 1078: the `find_in_captures` ceilings table. Attributed by
    // counting added separator rows per file: docs/mcp-tools.md 1, and the
    // same 1 in its site copy website/content/docs/mcp-tools.md.
    // 1078 -> 1084: the `find_in_captures` job bounds table and the parameter
    // tables of `find_in_captures_status` and `cancel_find_in_captures`.
    // Attributed by counting added separator rows per file: docs/mcp-tools.md
    // 3, and the same 3 in website/content/docs/mcp-tools.md.
    // 1084 -> 1086: the core-03 to core-04 comparison in docs/design/vcon.md.
    // Attributed by counting added separator rows per file: docs/design/vcon.md
    // 2 (the moved-text table and the normative-changes table). Not mirrored.
    // 1086 -> 1088: the opt-ins refused beside the TUI. Attributed by counting
    // added separator rows per file: docs/mcp.md 1, and the same 1 in its
    // site copy website/content/docs/mcp.md.
    // 1088 -> 1096: the vCon fetcher's tables. Attributed by counting added
    // separator rows per file: docs/cli-reference.md 1,
    // docs/config-reference.md 1, docs/vcon.md 2, and the same 4 in their
    // site copies.
    // 1096 -> 1102: the public vCon datasets. docs/internals/testing.md 1 and
    // its site page 1, tests/fixtures/vcon-datasets/README.md 1, and the
    // README.md of each of its three dataset directories 1.
    // 1102 -> 1104: the corrected copy of the public vCon datasets.
    // docs/internals/testing.md 1 and its site page 1.
    // 1104 -> 1110: the overview pages. website/content/deployments.md 5 (the
    // topology summary and one "What runs where" per topology) and
    // website/content/compare.md 1 (the feature matrix).
    // 1110 -> 1109: compare.md's matrix, with the page (Norm, 2026-10-10).
    // 1109 -> 1111: the 2026-10-11 vcon.store measurements. docs/vcon-store.md
    // 1 and its site page 1.
    // 1111 -> 1113: the 2026-10-11 three-version table, in docs/benchmarks.md
    // and in website/content/docs/benchmarks.md.
    // 1113 -> 1136: the `%G?` verdict table for the pre-push commit-signature
    // gate, in docs/internals/build-ci-release.md and its site mirror, +2; and
    // the 2026-10-11 notes rewrite, +6, per file under
    // website/content/notes/: fifty-seven-tools-and-the-two-that-stay-off +2,
    // measure-the-field-not-the-container +1, one-filter-language-every-door
    // +1, reading-tls-without-a-certificate +1,
    // read-tls-without-a-key-or-a-restart +1,
    // the-invite-that-arrived-before-its-keys +1,
    // what-to-allow-when-an-agent-drives-sipnab +1,
    // an-observer-vcon-and-its-third-verdict -1,
    // three-surfaces-and-three-different-calls -1; and docs/mcp-tools.md +2
    // (the "Which tool finds calls" table and the Prompts table) and their
    // site page +2. The cursor-exceptions table was rewritten in place.
    // +2: the `reconcile_orphans` parameter table, in docs/mcp-tools.md and
    // its site page.
    // +4: the error-data member table and the reason-code table in
    // docs/mcp-tools.md's "Error data" section, and the same two in its
    // site mirror.
    // +5: `vcon_spool_status`'s parameter and Returns tables, in
    // docs/mcp-tools.md 2 and website/content/docs/mcp-tools.md 2, and the
    // vCon spool status row in docs/design/surface-capability-matrix.md.
    // 1136 -> 1156: ten key tables in docs/keybindings.md (the nine views the F1 help
    // documented and the page did not, and the capture filter editor) and
    // the same ten in its site mirror.
    // 1156 -> 1162: the Asterisk and FreeSWITCH guides: docs/asterisk.md 1,
    // docs/freeswitch.md 2, and the same in their site copies.
    // 1113 -> 1121: the MCP tool reference split into an index and one page
    // per tool bundle. Attributed per file against HEAD by counting table
    // separator lines outside fences: docs/mcp-tools.md 105 -> 6 (-99) and
    // the ten docs/mcp-tools-*.md pages +103 -- the 93 tables inside the
    // moved tool sections, plus one tool table at the top of each page.
    // The index lost its eight per-group tool tables and gained the bundle
    // table and the alphabetical lookup. Net +4, doubled by the generated
    // mirrors under website/content/docs/ to +8.
    // 1162 -> 1170: the merge of docs/doc-improvements with the 0.5.213
    // batch. Attributed per file against the batch's tree (cde39109) by
    // counting table separator lines outside fences: docs/mcp-tools.md
    // 112 -> 10 (-102), and the ten docs/mcp-tools-*.md pages +106 (signaling
    // 22, core 21, captures 14, security 14, vcon 9, media 8, server 6, relay
    // 5, tfps 5, tls 2). Net +4, doubled by the site mirrors to +8.
    // 1162 -> 1167: `analyze_vcon` and its capability row, from
    // feat/vcon-input, measured on the tree merged with the 0.5.213 batch.
    // Attributed by counting added separator rows per file: docs/mcp-tools.md
    // 2 (its parameters and its verdicts), the same 2 in
    // website/content/docs/mcp-tools.md, and
    // docs/design/surface-capability-matrix.md 1 (Analyze a stored vCon).
    // 1167 -> 1169: the whole-call audio budget: docs/config-reference.md 1
    // (the call-seconds table under Audio retention budget) and its site page 1.
    // 1169 -> 1175: the --since/--until time window and docs/design/par5-cli-queries.md:
    // par5-cli-queries.md 2, cli-reference.md 1, filter-dsl.md 1, and their
    // two site copies.
    // 1175 -> 1183: merging docs/doc-improvements into land/2026-10-12c.
    // Attributed per file against HEAD by counting table separator lines
    // outside fences: docs/mcp-tools.md 114 -> 10 (-104), and the ten
    // docs/mcp-tools-*.md pages +108 (signaling 22, core 21, captures 14,
    // security 14, vcon 11, media 8, server 6, relay 5, tfps 5, tls 2). Net
    // +4, doubled by the site mirrors to +8.
    // 1183 -> 1185: the [filters] table in docs/config-reference.md and its
    // site mirror website/content/docs/config.md.
    // 1185 -> 1187: the [pbx] table in docs/config-reference.md and its site
    // mirror.
    // 1187 -> 1191: the [[vcon.rule]] key tables in docs/vcon.md (Write calls
    // by rule) and docs/config-reference.md, and their site mirrors.
    // 1191 -> 1195: enrichment. The [[vcon.enrich]] key table in
    // docs/config-reference.md and the outcome table in docs/vcon.md (Enrich
    // a call before it is written), and their site mirrors.
    // 1195 -> 1197: live audio. The WebSocket message table in
    // docs/rest-api.md (GET /v1/calls/:call_id/audio) and its site mirror.
    // 1197 -> 1199: the [vcon] section's key table in
    // docs/config-reference.md and its site mirror.
    // 1199 -> 1200: the "Hear a call in progress" capability table in
    // docs/design/surface-capability-matrix.md (no site mirror).
    // 1200 -> 1201: the source table of tests/fixtures/vcon-jose/README.md.
    // 1201 -> 1203: the "Tools that write or act" table in docs/mcp.md and
    // its site mirror.
    // 1203 -> 1205: the "Trust a store's certificate" table of docs/vcon.md
    // and its website/content/docs/vcon.md mirror.
    // 1205 -> 1207: the `sealed_updates` values table in docs/vcon.md
    // ("When an encrypted call changes") and its site mirror.
    // 1207 -> 1209: the disposition mapping table in docs/vcon.md and its
    // site mirror.
    // 1209 -> 1211: the WAV against Ogg Opus budget table in docs/vcon.md
    // ("Audio as Ogg Opus") and its site mirror.
    // 1211 -> 1213: the `[vcon_input]` key table in docs/config-reference.md
    // and its website mirror, website/content/docs/config.md.
    // 1213 -> 1215: the "vCon archive" flag table in docs/cli-reference.md
    // and its website/content/docs/cli.md mirror.
    // 1215 -> 1223: `fetch_vcon` in docs/mcp-tools-vcon.md (parameters,
    // returns and refusals) and `GET /v1/vcon/fetch/:uuid` in
    // docs/rest-api.md (statuses), four tables, each with its website mirror.
    // 1223 -> 1224: the "Fetch a stored vCon" capability in
    // docs/design/surface-capability-matrix.md, which has no mirror.
    // 1224 -> 1226: the "vCon audio fetch" flag table in
    // docs/cli-reference.md and its website/content/docs/cli.md mirror.
    // 1226 -> 1230: the control message table and the leg object table in
    // docs/vcon.md ("Send a call's audio as RTP") and their site mirror.
    // 1230 -> 1232: the uuid layout table in docs/vcon.md ("The uuid under a
    // domain") and its website/content/docs/vcon.md mirror.
    // 1232 -> 1237: the `vcon_directory_report` parameter and row-field
    // tables in docs/mcp-tools-vcon.md and their website mirror, and the
    // "Report a directory of stored vCons" row of
    // docs/design/surface-capability-matrix.md.
    // 1237 -> 1239: docs/filter-dsl.md "Values" replaced its one syntax
    // table with the field-type table and the "When a value needs quotes"
    // table, in the page and its website/content/docs/filter-dsl.md mirror.
    // 1239 -> 1241: the two file-and-sha256 tables in
    // crates/g729/PROVENANCE.md ("Files read"), which has no site mirror.
    // 1241 -> 1243: the `[g729]` key table in docs/config-reference.md and
    // its website mirror.
    // 1243 -> 1245: the TableError and ImportError refusal tables in
    // crates/g729/README.md ("Getting the tables"), which has no site mirror.
    // 1245 -> 1248: the notes rewrite of 2026-10-16, per file against HEAD.
    // Removed notes -5: a-regression-behind-a-passing-gate 1,
    // measure-the-field-not-the-container 2, seventy-five-percent-of-a-test-
    // binary 1, the-assumption-nobody-timed 1. Added +8:
    // docs/internals/postmortems.md 6 (the five moved from those notes and the
    // earlier MCP tool-size table), the-container-that-said-every-call-failed
    // 1 (type and disposition) and the-popup-that-truncated-its-own-exit 1
    // (each popup's closing key). No other page's count moved.
    // 1248 -> 1271: the rest of the documentation rewrite. Counted with this
    // gate's rule (blocks of three or more `|` lines, fences blanked), which
    // reproduces 1245 at 16f7b0ea and 1271 on the staged tree. The six rewrite
    // commits take 1245 to 1256 (+11; the +3 entry above recorded part of
    // it): internals/postmortems.md 6, internals/profiling.md 3,
    // design/vcon-store-and-harness-notes.md 3, internals/code-map.md 2, and
    // one each in design/rtpengine-multi-hop-goal.md, fault-model.md,
    // filter-dsl.md, install.md, internals/lint-rules.md,
    // internals/operator-guide-notes.md, internals/testing.md,
    // internals/vcon.md, internals/walkthroughs.md and sip-lint-rules.md (+24);
    // benchmarks.md -3 and its site mirror -3, vcon-store.md -3,
    // rtpengine.md -1, and the notes -3 (five removed, two added) (-13).
    // Regenerating the site mirrors adds the other 15: internals/postmortems 6, profiling 3,
    // code-map 2, and one each for filter-dsl, install, internals/lint-rules,
    // operator-guide-notes, testing, vcon, walkthroughs and sip-lint-rules
    // (+19); rtpengine -1 and vcon-store -3 (-4).
    // 1271 -> 1273: docs/rest-api.md +1, the table of REST answers that do
    // not carry capture_identity, and its site mirror
    // website/content/docs/api.md +1.
    // 1273 -> 1274: docs/design/openssf-badge-answers.md +1, the Gold
    // license_per_file / copyright_per_file table.
    // 1274 -> 1275: docs/fault-model.md +1, the "A parser that panics" table
    // of what each contained input shows.
    // 1275 -> 1277: docs/cli-reference.md +1, the `## Queries` flag table
    // (`--timeline`), and its site mirror website/content/docs/cli.md +1.
    // 1277 -> 1278: website/brand/README.md +1, the table of the logo's files.
    // 1278 -> 1280: docs/mcp-tools-relay.md +1, the `query_relay` table of
    // the three failure classes, and its site mirror
    // website/content/docs/mcp-tools-relay.md +1.
    // 1280 -> 1283: the release signature and provenance files. SECURITY.md
    // +1, docs/install.md +1 and its site mirror
    // website/content/docs/install.md +1, each a table of the two files.
    // Measurement: with any one of the three swapped back to origin/main,
    // the walk reads 1282.
    // 1283 -> 1285: docs/errors.md +1, the `## Exit codes` list, and its site
    // mirror website/content/docs/errors.md +1. Attributed per file against
    // HEAD: no other changed page gained or lost a table.
    // 1285 -> 1287 (#617): docs/rest-api.md +1, the `th_mappings` keys of
    // `/v1/stats`, and its site mirror website/content/docs/api.md +1.
    // Attributed per file against origin/main 23eb5a0bc.
    // 1287 -> 1291 (#617, the mapping how-to): docs/opensips-sipnab.md +2,
    // the comparison of the three methods and the troubleshooting table, and
    // its site mirror website/content/docs/opensips-sipnab.md +2. Attributed
    // per file against origin/main e019a2d55: no other changed page gained or lost
    // a table.
    // 1291 -> 1293: docs/rest-api.md +1, the "When it does not answer" table
    // of the getting-started steps, and its site mirror
    // website/content/docs/api.md +1. Attributed per file against
    // origin/main ffd06bfb1: no other changed page gained or lost a table.
    // 1293 -> 1299: docs/vcon.md +3 and its site mirror
    // website/content/docs/vcon.md +3: the `--vcon-validate` exit codes, the
    // failures of `--vcon-audio-fetch` against a published URL, and the three
    // readers of an `x5u`-only container. Attributed per file against
    // origin/main ffd06bfb1: no other changed page gained or lost a table.
    // 1299 -> 1303: docs/mcp-deploy.md +1, the tool counts per `--mcp-tools`
    // value, and its site mirror website/content/docs/mcp-deploy.md +1;
    // docs/mcp.md +1, the answers to the resource and prompt requests, and
    // its site mirror website/content/docs/mcp.md +1. Attributed per file
    // against origin/main ffd06bfb1: no other changed page gained or lost a
    // table.
    // 1303 -> 1305: docs/prometheus-sipnab.md +1, the scrape errors of
    // "Scrape sipnab from another machine", and its site mirror
    // website/content/docs/prometheus-sipnab.md +1. Attributed per file
    // against origin/main ffd06bfb1: no other changed page gained or lost a
    // table.
    // 1305 -> 1311: docs/integrations.md +2, the event hooks and the alert
    // channels, and its site mirror website/content/docs/integrations.md +2,
    // which was a hand-written page with no table; docs/plugins.md +1, the
    // plugin load failures, and its site mirror website/content/docs/plugins.md
    // +1. Attributed per file against origin/main ffd06bfb1: no other changed
    // page gained or lost a table.
    // 1311 -> 1318 (the fleet inventory, #635): docs/fleet.md +3 (exit
    // status, host states, findings), its site mirror
    // website/content/docs/fleet.md +3, and
    // docs/design/surface-capability-matrix.md +1, the "Fleet inventory"
    // capability row. Attributed per file against origin/main.
    // 1318 -> 1325: the topology-hiding mapping listing (#636).
    // docs/rest-api.md +2 (`GET /v1/th-mappings` parameters, the `th_callid`
    // keys of `/v1/stats`) and its mirror website/content/docs/api.md +2;
    // docs/mcp-tools-signaling.md +1 (`th_mappings` parameters) and its
    // mirror +1; docs/design/surface-capability-matrix.md +1 (the
    // "Topology-hiding mappings" row), which has no mirror.
    // 1325 -> 1335 (the media how-tos, #634): docs/relay-statistics.md +4 (the
    // counters to read first, the six REST routes, the three MCP tools and the
    // TUI view's keys) and docs/call-quality.md +1 (the `--on-quality-exec`
    // variables), and their site mirrors under website/content/docs/ +4 and
    // +1. Attributed per file against origin/main 9124a6f08: no other changed
    // page gained or lost a table.
    // 1335 -> 1337 (#632): docs/mcp-estate.md +1, the HEP listener limits in
    // the sizing step, and its site mirror website/content/docs/mcp-estate.md
    // +1. No other changed page gained or lost a table, against origin/main
    // 9124a6f08.
    // 1337 -> 1361 (#638) by the operations pages, counted per file against
    // origin/main 9124a6f08: docs/run-as-a-service.md +4 (new),
    // docs/install.md +4 (installer failures, the audio plugin per artifact,
    // the image tags, source build failures), docs/auth.md +2 (the four
    // listeners, what a client sees), docs/troubleshooting.md +2 (live
    // capture causes, listener answers), and the site mirror of each, +4, +4,
    // +2 and +2. No other changed page gained or lost a table.
    // 1361 -> 1362: docs/design/surface-capability-matrix.md +1, the "Read
    // the latest polled relay reading" row, which has no mirror.
    // 1362 -> 1374 (#640, the capture how-tos, one change): docs/hep.md +2 (the
    // auth-mode table and the troubleshooting table), docs/least-privilege.md
    // +2 (the step table and the troubleshooting table), docs/archives.md +1
    // (the troubleshooting table) and docs/tls-capture.md +1 (the
    // `--pcap-export-mode` table), and each one's site mirror the same.
    // Attributed per file against origin/main 9124a6f08: no other changed page
    // gained or lost a table.
    // 1374 -> 1396 (#641): capture-queries.md +2, follow-a-call.md +3,
    // expectations.md +3, tui-walkthrough.md +1, examples.md +1 and
    // plugins.md +1, and the site mirror of each of those six pages the same
    // (+11). No other changed page gained or lost a table. Counted against
    // origin/main 9124a6f08.
    // 1396 -> 1397: bench/README.md gains the throughput gate's exit-code
    // table. It has no site mirror, and no other changed page gained or lost
    // a table.
    // 1397 -> 1399 (SG2 relay sessions): the verdict table in
    // docs/relay-statistics.md (+1) and its website mirror (+1).
    // 1399 -> 1407 (#664, engine selection): docs/relay-engines.md +3 (new:
    // where each question goes, the example engines, the four SDP bodies),
    // the `[relay]` table in docs/config-reference.md +1, and their site
    // mirrors website/content/docs/relay-engines.md +3 and config.md +1.
    // Counted per file against HEAD: no other changed page gained or lost a
    // table.
    // 1407 -> 1409 (#664 follow-up, engines from ng control traffic): the
    // "sipnab runs on" table in docs/relay-engines.md (+1) and its site
    // mirror website/content/docs/relay-engines.md (+1). Counted per file
    // against origin/main 88679170e: no other changed page gained or lost a
    // table.
    // 1409 -> 1413 (#664 follow-ups, every listed engine): the "What it
    // costs" and "OpenSIPS and Kamailio" tables in docs/relay-engines.md
    // (+2) and their site mirror website/content/docs/relay-engines.md (+2).
    // Counted per file against origin/main 86a902663: no other changed page
    // gained or lost a table.
    // 1413 -> 1414 (perf/hot-paths, source stamp): the `source_stamp` table in
    // the 2026-11-06 entry of benches/BASELINES.md (+1). Not mirrored to the
    // site. Counted per file against origin/main 62c121a2b: no other changed
    // page gained or lost a table.
    // 1414 -> 1415 (perf/tui-search-format): the `tui_derived` table in the
    // 2026-11-07 entry of benches/BASELINES.md (+1). Not mirrored to the
    // site. Counted per file against origin/main 520857987: no other changed
    // page gained or lost a table.
    // 1415 -> 1417 (fleet center P1): the heartbeat field table in
    // docs/fleet.md's "Run a fleet center" (+1) and its site mirror
    // website/content/docs/fleet.md (+1). Counted per file against
    // origin/main f8705d984.
    // 1417 -> 1421 (TOP3-MTLS): docs/mtls.md's table of the three modes and
    // its table of handshake refusals, and the two in its generated mirror.
    // 1421 -> 1425 (fleet member): the `## Fleet` flag table in
    // docs/cli-reference.md and the `[fleet]` key table in
    // docs/config-reference.md (+1 each), and their site mirrors
    // website/content/docs/cli.md and config.md (+1 each). Counted per file
    // against origin/main b5cb8b61c.
    // 1425 -> 1427 (ci/gate-speed): the cached-steps table in CONTRIBUTING.md's
    // "Pass stamps: what the hooks skip" (+1) and its site mirror
    // website/content/docs/contributing.md (+1). Counted per file against
    // origin/main 52ee95329: no other changed page gained or lost a table.
    // 1427 -> 1431 (LATEST-MESSAGE-AT): the field table of "Which dialog time
    // to read" in docs/output-formats.md and the test matrix in
    // docs/internals/testing.md (+1 each), and their site mirrors (+1 each).
    // Counted per file against origin/main c736934f3.
    // 1431 -> 1433 (PIPEFAIL-GREP-Q-SWEEP): the early-exit reader test matrix in
    // docs/internals/testing.md (+1) and its site mirror (+1). Counted per
    // file against origin/main 47f2630b5: CONTRIBUTING.md's new shell section has
    // no table.
    // 1433 -> 1437 (RELAY-ENGINE-FOLLOWUPS-2): the test matrix in
    // docs/internals/testing.md (+1), the dead-engine timing table in
    // docs/relay-engines.md (+1), and their site mirrors (+1 each). Counted
    // per file against origin/main 5dc6e5f5b.
    // 1437 -> 1439 (RELEASE-FAST B): the release timeline table in
    // docs/internals/build-ci-release.md (+1) and its site mirror (+1).
    // 1439 -> 1441 (RELAY-S0): the cap-rule table of "Choose how many held
    // calls one ask covers" in docs/relay-statistics.md (+1) and its site
    // mirror (+1). Counted per file against origin/main 14f97d93c: no other
    // page this branch changed gained or lost a table.
    // 1441 -> 1443 (CAP-4): the table of Landlock refusal reasons in
    // docs/least-privilege.md and its site mirror (+2).
    // 1443 -> 1445 (RELEASE-FAST D): the exit-status table of "After the
    // release" in docs/internals/build-ci-release.md and its site mirror.
    // 1445 -> 1449 (RELEASE-FAST E): the stage table and the exit-status
    // table of "The release train" in docs/internals/build-ci-release.md,
    // and their site mirror (+4).
    // 1449 -> 1451 (web console): the "When the console does not work" table
    // in docs/rest-api.md and in its site mirror, website/content/docs/api.md.
    // 1451 -> 1455 (TUI-CLEAR-CONFIRM, TUI-NARROW-COLUMNS): keybindings.md's
    // "Clear confirmation" key table and the call list's column-drop table,
    // and their site mirror (+4).
    // 1455 -> 1457 (PAGES-SAME-SHA-REDEPLOY-NOT-LIVE): the exit-status table
    // of the live check in docs/internals/build-ci-release.md and its site
    // mirror (+2).
    // 1457 -> 1460 (OPS batch 4): the "sipnab found" table of permission
    // hints in docs/troubleshooting.md's "Live capture says Permission
    // denied" and its site mirror (+2), and the "What the packages do to the
    // service" table in packaging/README.md, which has no mirror (+1).
    // 1460 -> 1464 (DOCS-HOWTO-GAP, second batch): the table of log lines in
    // docs/least-privilege.md's "Check that it worked" and the table of
    // failures in docs/g729.md's "When a run does not find the tables", each
    // with its site mirror (+4).
    // 1464 -> 1470 (DOCS-HOWTO-GAP, third batch): the table of changes on
    // the other system in docs/tls-capture.md's "Before you start", and the
    // troubleshooting tables of docs/tuning-capture.md and
    // docs/theme-guide.md, each with its site mirror (+6).
    // 1470 -> 1474 (DOCS-HOWTO-GAP, fourth batch): the table of changes on
    // each other system in docs/mcp-deploy.md's "Before you start" and the
    // troubleshooting table of docs/auth.md, each with its site mirror (+4).
    // 1474 -> 1476 (HEP-LISTEN-CONFIG-KEYS): the table of messages in
    // docs/hep.md's "When it does not work" under "Keep the listener in the
    // config file", with its site mirror (+2).
    // 1476 -> 1484 (DOCS-HOWTO-GAP, fifth batch): the troubleshooting tables
    // of docs/mcp.md, docs/mcp-estate.md and docs/integrations.md, and the
    // table of changes on each other system in docs/mcp-estate.md's "Before
    // you start", each with its site mirror (+8).
    // 1484 -> 1486 (fleet history store): the table of the parameters of
    // `GET /v1/fleet/calls` in docs/fleet.md's "Keep call history at the
    // center", with its site mirror (+2).
    // 1486 -> 1488 (DOCS-HOWTO-GAP, sixth batch): the table of export
    // failures in docs/vcon.md's "When an export does not work", with its
    // site mirror (+2).
    // 1488 -> 1490 (fleet heartbeat history): the table of the parameters of
    // `GET /v1/fleet/members/{id}/history` in docs/fleet.md's "Keep heartbeat
    // history at the center", with its site mirror (+2).
    // 1490 -> 1494 (MCP-SEARCH-REGEX): the limits table of "Regular
    // expressions in `search_messages`" in docs/mcp-tools-core.md and the
    // refusals table of "When a regex search does not work" in docs/mcp.md,
    // each with its site mirror (+4).
    // 1494 -> 1496 (fleet history compression): the table of file sizes
    // with and without zstd in docs/fleet.md's "Upgrade a center to
    // compressed history files", with its site mirror (+2).
    // 1496 -> 1498 (threads at the privilege drop): the start-path table of
    // "Threads that exist at the privilege drop" in
    // docs/internals/threading.md, with its site mirror (+2).
    // 1498 -> 1500 (CDN-REFUSED-RELEASE-CHECK-FROM-RUNNER): the table of
    // job summary lines in build-ci-release.md's "The daily advertisement
    // check", with its site mirror (+2).
    // 1500 -> 1502 (fleet history reads the selected rows): the table of
    // read times under "What the reads cost" in docs/fleet.md's "The files
    // of the history store", with its site mirror (+2).
    // 1502 -> 1504 (binary sizes of 0.5.254): the table of release build
    // sizes in docs/fleet.md's "Upgrade a center to compressed history
    // files", with its site mirror (+2).
    // 1504 -> 1506 (COMMANDS-KEEP-ROOT): the table of "Commands that do not
    // capture" in docs/least-privilege.md, with its site mirror (+2).
    // 1506 -> 1508 (`sipnab fleet verify`): the table of exit statuses in
    // docs/fleet.md's "Verify the history store", with its site mirror (+2).
    // 1508 -> 1510 (`sipnab fleet verify`, measured): the table of measured
    // pass times in the same section, with its site mirror (+2).
    // 1510 -> 1512 (the rebuild at start builds only the rows it can
    // restore): the table of the rebuild's time before and after in
    // docs/fleet.md's "The files of the history store", with its site
    // mirror (+2).
    // 1512 -> 1514 (G729-INSTALL-DOWNLOADS-AS-ROOT): the troubleshooting table
    // of docs/g729.md's "Install as root", with its site mirror (+2).
    // 1514 -> 1517 (TUI-SPINS-IN-CROSSTERM-READ-AFTER-TERMINAL-LOSS): the
    // table of adapted files in CONTRIBUTING.md's "Updating code adapted from
    // other projects", with its site mirror (+2), and the "Adapted code" table
    // of THIRD-PARTY-NOTICES.md (+1).
    // 1517 -> 1518 (governance): the roles table in GOVERNANCE.md, which has
    // no site mirror (+1).
    // 1518 -> 1519 (TUI-FILTER-EXPRESSION, #841): the table of the typed
    // expressions' rebuild times in benches/BASELINES.md's 2026-11-19 entry,
    // which has no site mirror (+1).
    // 1519 -> 1521 (named filters over REST and MCP): the parameter table of
    // `GET /v1/filters/validate` in docs/rest-api.md, with its site mirror
    // website/content/docs/api.md (+2).
    // 1521 -> 1522 (named filters over REST and MCP): the "List the named
    // filters" capability in docs/design/surface-capability-matrix.md, which
    // has no site mirror (+1).
    // 1522 -> 1524 (WC2a): the surfaces table of docs/stability.md and its
    // site mirror (+2).
    // 1524 -> 1532 (sngrep mode, #884): the four sngrep-mode key tables of
    // docs/keybindings.md and their site mirrors (+8).
    // 1532 -> 1534 (relay rates): the units table of "Read the rate media
    // arrives at" in docs/relay-statistics.md and its site mirror (+2).
    // 1534 -> 1538 (SIP torture tests): the verdict and coverage tables of
    // "IETF SIP torture tests" in docs/internals/testing.md and its site
    // mirror (+4).
    // 1538 -> 1540 (#969): the view-to-contents table of "Export a WAV from
    // the TUI" in docs/examples.md and its site mirror (+2).
    // 1540 -> 1542 (CSV-CONFIGURED-COLUMNS): the column table of "Save the
    // call list's columns as CSV" in docs/tui-walkthrough.md and its site
    // mirror (+2).
    // 1542 -> 1544 (EXIT-POPUP-NAVIGATION): the "Confirmation dialogs" table
    // of docs/keybindings.md and its site mirror (+2).
    // 1544 -> 1546 (TUI-RTP-JSON-SAVE-IGNORES-SELECTION): the view-to-contents
    // table of "Save stream quality numbers from the TUI" in
    // docs/examples.md and its site mirror (+2).
    // 1546 -> 1548 (AUDIO-EXPORT-ONE-STREAM): the stream-key table of
    // "Listen to one stream of a call" in docs/call-quality.md and its site
    // mirror (+2).
    // 1548 -> 1560 (TLA+ pilot): the twelve tables of
    // docs/design/formal-sip-dialog.md, which has no site mirror (+12; the
    // page has twelve `|---` separator rows).
    // 1560 -> 1553 (changelog outlines 0.5.164 down to 0.1.0-alpha): these
    // CHANGELOG.md tables become outline sub-bullets (-7): the 0.5.119
    // `--cores` throughput table; the 0.5.96 round-trip source table, the
    // 0.5.91 `--cores` table and the 0.5.88 P-Charging-Vector strategy
    // table; the 0.5.70 per-platform `-d` default table and the 0.5.53
    // output-error exit table; the 0.4.16 `--cores` before/after table.
    // 1553 -> 1554 (post-quantum key exchange): SECURITY.md's table of what
    // stays classical (+1).
    const EXPECTED_TABLES: usize = 1554;

    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = tracked::ls_files(repo, &["--", "*.md"])?;
    // Pinned. `>= 50` against a real 93 let the sweep lose nearly half the
    // tracked markdown without noticing, which for a duplicate-row check means
    // the duplicates it exists to find simply stop being looked for.
    // Raised 123 -> 124 by `docs/design/capture-tuning-tasks.md`, which two
    // tracked design docs already link to and so cannot stay untracked, and
    // 124 -> 125 by `website/content/docs/tuning-capture.md`, the site mirror
    // of the new tuning page.
    // 125 -> 127 by `CLA.md` (the Contributor License Agreement, also the gist
    // source) and `website/content/cla.md` (the sipnab.com/cla/ page).
    // Raised 130 -> 131 by `docs/design/icid-correlation.md`, the
    // P-Charging-Vector `icid-value` correlation spec. A design doc has no site
    // mirror, so it costs this counter one file and not two. The number is the
    // one this gate reported on a failing run, not one added up by hand.
    // Raised 131 -> 134 by the profiling work: docs/internals/profiling.md and
    // its site mirror (an internals page IS mirrored, so it costs two), plus
    // docs/design/packet-path-allocation.md, which is a design doc and costs
    // one. Also from a failing run.
    // Raised 148 -> 149 by `docs/design/documentation-pattern.md`, the record
    // of how prose docs are organized (split by task, depth in `<details>`).
    // A design doc, so one file and not two. Also from a failing run.
    // Raised 149 -> 153 by the MCP split: docs/mcp-walkthrough.md became
    // docs/mcp-deploy.md (a rename, no change), and docs/mcp.md shed its tool
    // reference and protocol contract into docs/mcp-tools.md and
    // docs/mcp-protocol.md. Two new operator pages, each mirrored, so four
    // files — and the page that was 3435 lines is now 112. Also from a
    // failing run.
    // Raised 153 -> 154 by docs/design/simultaneous-capture-sources.md, the
    // SRC1 design. One file, not two: a design doc has no website mirror. It
    // counts from the moment it is TRACKED rather than written, which is why
    // this fires at `git add` and not when the file appeared.
    // Raised 154 -> 157 by the engineering-notes section: website/content/
    // notes/_index.md and two posts. Three files and not six -- notes are
    // written for the website directly and have no docs/ source, which is the
    // mirror relationship inverted from every entry above.
    // Raised 157 -> 159 by splitting docs/mcp-deploy.md: the estate scenarios
    // (several SIP servers into one capture host, reaching it from outside,
    // many hosts under one agent, one call across an SBC and its PBXes) became
    // docs/mcp-estate.md. Two files and not one -- this page IS mirrored to the
    // site, unlike the notes above. mcp-deploy.md went 2386 -> 1840 lines.
    assert_eq!(
        files.len(),
        // Raised 159 -> 163 by the rtpengine pages: docs/rtpengine.md and
        // docs/internals/rtpengine-control-plane.md, each with its generated
        // website mirror. Two sources, two mirrors, attributed per file.
        //
        // The number was written twice, and raising it left the message still
        // naming 159 -- a gate reporting the wrong expectation to whoever it
        // fails next. One const now.
        EXPECTED_MARKDOWN_FILES,
        "found {} tracked markdown files, expected {EXPECTED_MARKDOWN_FILES}. \
         More is fine — bump \
         this. FEWER means the sweep stopped reading part of the tree and this \
         gate narrowed silently.",
        files.len()
    );

    let mut offenders = Vec::new();
    let mut tables = 0usize;
    for file in &files {
        let text = std::fs::read_to_string(repo.join(file)).unwrap_or_default();
        // Blank fenced blocks so an example that repeats a line is not a
        // finding, then walk consecutive `|` lines as one table.
        let scanned = markdown::blank_fences(&text);
        let lines: Vec<&str> = scanned.lines().collect();
        let mut table: Vec<(usize, &str)> = Vec::new();
        for (n, line) in lines
            .iter()
            .enumerate()
            .chain(std::iter::once((lines.len(), &"")))
        {
            let l = line.trim();
            if l.starts_with('|') {
                table.push((n + 1, l));
                continue;
            }
            if table.len() > 2 {
                tables += 1;
                for i in 0..table.len() {
                    // A separator row (`|---|---|`) legitimately repeats
                    // across tables but never within one.
                    if table[i].1.chars().all(|c| "|-: ".contains(c)) {
                        continue;
                    }
                    if let Some(j) = (0..i).find(|j| table[*j].1 == table[i].1) {
                        offenders.push(format!(
                            "{file}:{} duplicates line {}: {}",
                            table[i].0, table[j].0, table[i].1
                        ));
                    }
                }
            }
            table.clear();
        }
    }
    // Pinned. `>= 40` against a real 292 is the widest gap of the set: 250
    // tables could stop being walked and the gate would still report the
    // documentation as scanned.
    // Raised 437 -> 448 by the capture-tuning work, diffed file by file against
    // the merge base rather than guessed: `docs/tuning-capture.md` +4 and its
    // generated site mirror +4 (the same four pages twice, which is what a
    // mirrored page costs this counter),
    // `docs/design/process-isolation-and-hot-path-cost.md` +2 and
    // `docs/design/capture-tuning-tasks.md` +1. Nothing else moved: the pages
    // this cycle edited most heavily — `rest-api.md`, `mcp.md`,
    // `THIRD-PARTY-NOTICES.md` — grew ROWS inside tables that already existed,
    // which this gate does not count.
    // Raised 448 -> 454 by `docs/encapsulations.md`, counted rather than
    // guessed: three tables on the page (link types, EtherTypes, tunnels above
    // the link layer) and three in its generated site mirror — the same page
    // twice, which is what a mirrored page costs this counter, exactly as the
    // tuning-capture entry above records.
    // Raised 454 -> 460 by the `capture_health` MCP tool, counted rather than
    // guessed: three tables in its `docs/mcp.md` section (the parameter, the
    // `attachment` codes, the `undecodable_by_reason` codes) and three in the
    // generated site mirror — the same page twice, which is what a mirrored
    // page costs this counter, exactly as the two entries above record. The
    // tool-table row it also adds grew a table that already existed, which
    // this gate does not count.
    // Raised 460 -> 462 by the "three shapes" table in
    // `docs/mcp-deploy.md`, counted rather than guessed: one table there
    // and one in the generated site mirror — the same page twice, which is what
    // a mirrored page costs this counter, exactly as the entries above record.
    // It replaced a bullet list with a table so each shape could link to the
    // section that documents it, which is why this is +2 and not +1 per shape.
    // Raised 462 -> 464 by the four-strategy correlation table in
    // `docs/internals/domain-primer.md`: one table there and one in the
    // generated site mirror, the same page twice, as the entries above record.
    // Raised 464 -> 466 by `find_correlated`'s strategy table in docs/mcp.md:
    // one there and one in the site mirror, the same page twice.
    // Raised 466 -> 470 by the federated-tracing section in
    // docs/mcp-deploy.md: a strategy table and a federated-vs-centralised
    // table, each doubled by the site mirror.
    // Raised 470 -> 472 by the untrusted-capture-text section in docs/mcp.md
    // (#139): one fenced/verbatim table per surface, doubled by the site mirror.
    // Raised 472 -> 474 by the write-verb table in docs/mcp.md's "What the
    // write verbs do" section (#146): one table plus the site mirror.
    // Raised 475 -> 477 by the `show_evidence` status table (one per doc
    // mirror), which spells out that verified / unverified / unresolvable are
    // three different claims rather than degrees of the same one.
    // Raised 474 -> 475 by the "What shipped" table added to §2 of
    // docs/design/deferred-and-declined.md, which had been describing
    // save_findings and CaptureEtag as pending after both had shipped. That
    // page has no site mirror, so it counts once.
    //
    // The three entries above landed on two branches that were merged: the
    // first two on main, the third on the stale-documentation sweep. Neither
    // side's total was right for the merged tree, so this number was taken
    // from a clean run rather than added up.
    // Raised 479 -> 487 by the three design specs (live-fanout, syscall-sandbox,
    // mid-dialog-state-machine). Previously raised 477 -> 479 by the "I want to"
    // goal index added to the top of
    // docs/install.md, which the project's own task-first rule requires of
    // every how-to page. That page HAS a site mirror, so one authored table
    // counts twice.
    // Raised 487 -> 493 by the B2BUA-correlation and scripted-client work in
    // docs/mcp-deploy.md, taken from this gate's own count rather than
    // added up: three NEW tables (the four fields to read off `find_correlated`,
    // which responses carry `capture_identity`, and the HTTP-status decoder for
    // the script), each doubled by the site mirror. The strategy table on that
    // page grew a `via_branch` row and a fourth column, which is growth inside a
    // table that already existed and so does not count here.
    //
    // Raised again by docs/design/icid-correlation.md, the P-Charging-Vector
    // `icid-value` correlation spec: eight authored tables on one page (the five
    // existing strategies, the RFCs updating RFC 7315, what a plain icid match
    // means per hop, where the header is present per hop, the two proposed
    // reasons, the parameters that must never be surfaced, the files a new
    // strategy touches, and how a fixture denies each existing strategy). A
    // design doc has no site mirror, so each counts ONCE — unlike the mirrored
    // pages above, which cost two apiece.
    //
    // Those two landed on separate branches, and neither side's total was right
    // for the merged tree. As with the 479 entry above, this number was taken
    // from a clean run of this gate rather than added up.
    //
    // Raised 501 -> 502 by the 0.5.88 changelog entry, which tabulates the two
    // `P-Charging-Vector` strategies against what a match on each one actually
    // claims. CHANGELOG.md is walked by this gate and has no site mirror, so it
    // costs one. Worth knowing before writing a release entry: a table in the
    // changelog moves this ratchet exactly like a table in a doc page does.
    // Raised 502 -> 503 by PERF1's measurement table in docs/design/backlog.md,
    // which tabulates four builds against the throughput each one measured.
    // Same rule as the changelog entry above: that file is walked by this gate
    // and has no site mirror, so a table there costs one rather than two.
    // Raised 503 -> 504 by PERF1's bisect table, which records what each
    // commit measured with the digest zeroed. Same rule as the two entries
    // above: backlog.md has no site mirror, so a table there costs one.
    // Raised 504 -> 509 by the profiling work: the tool-selection table in
    // docs/internals/profiling.md, doubled by its site mirror, plus three in
    // docs/design/packet-path-allocation.md (the symbol profile, the driver
    // attribution, the targets) which count once because a design doc has no
    // mirror.
    // Raised 509 -> 510 by the measured-ceilings table in
    // docs/design/packet-path-allocation.md. A design doc has no site mirror,
    // so it costs one.
    // Raised 510 -> 511 by the consumer table in P1's blocker analysis
    // (docs/design/packet-path-allocation.md). Design doc, no mirror, costs one.
    // Raised 511 -> 512 by P2's measurement table in
    // docs/design/packet-path-allocation.md. Design doc, no mirror, costs one.
    // Raised 512 -> 513 by the 0.5.91 changelog's throughput table.
    // CHANGELOG.md is walked by this gate and has no site mirror, so it
    // costs one.
    // Raised 513 -> 514 by the surface-comparison table in
    // docs/design/i18n.md. Design doc, no mirror, costs one.
    // Raised 514 -> 516 by docs/design/positioning.md, which carries two: the
    // gap comparison and the verified-capability inventory. Design doc, no
    // mirror, so it costs two rather than four.
    //
    // LOWERED 516 -> 512 on 2026-08-10, which this gate normally treats as
    // suspicious and is not here: the tool-comparison tables were REMOVED from
    // both benchmarks copies (a head-to-head table and a memory table in each,
    // four in total). sipnab is not positioned against those tools -- see
    // docs/design/positioning.md -- and the pages now state what sipnab
    // reconstructs rather than how it ranks. If this count drops again without
    // a deletion named here, the detection broke.
    //
    // LOWERED 512 -> 494 on 2026-08-10, and again this is a repair rather than
    // a loss. Twelve rows in sip-header-fields.md were split across two lines
    // by the IANA-registry scrape; each break ENDED its table and the next row
    // opened a new one, so a single 136-row table was being walked as
    // fourteen. It is now two -- compact forms, and all header fields -- in
    // docs/ and in the site mirror, which is the 12 + 10 that disappeared.
    // Attributed per file before this number was touched, because "fewer" is
    // exactly the alarm this gate exists to raise.
    assert_eq!(
        // Raised 494 -> 496 by the new [media] config section: one table in
        // docs/config-reference.md and one in its site mirror.
        // Raised 496 -> 498: docs/auth.md gained two tables in the scoped-token
        // rewrite, and docs/mcp.md one. Attributed per file before the number
        // moved — every changed page was diffed against HEAD and each delta is
        // a table that was written, not a boundary that stopped being detected.
        // Raised 498 -> 502 by the threshold-wiring keys: a new `[diagnosis]`
        // table in docs/config-reference.md and a new "Diagnosis thresholds"
        // table in docs/cli-reference.md, each mirrored once under
        // website/content/docs/. Two written tables, four pages, and every
        // other page diffed against HEAD to confirm no boundary was lost.
        // Raised 502 -> 504 by the round-trip work: docs/rest-api.md gained a
        // table naming the two sources a latency figure can come from
        // (`xr_voip_metrics` vs `sender_report_echo`), and its site mirror
        // carries the same one. Attributed per file against HEAD before this
        // number moved — six .md files changed, and exactly two of them gained
        // a table.
        // Raised 504 -> 505 by the 0.5.96 CHANGELOG entry, which carries the
        // same round-trip source table the REST reference does — a reader
        // deciding whether to upgrade needs to know `sender_report_echo` is a
        // lower bound on most topologies, not just that latency "works now".
        // One file, one table, diffed against HEAD before the number moved.
        // Raised 505 -> 509 by the quality color bands, which take the same
        // shape the `[diagnosis]` wiring did at 498 -> 502: a new `[quality]`
        // table in docs/config-reference.md and a new "Quality color bands"
        // table in docs/cli-reference.md, each mirrored once under
        // website/content/docs/. Two written tables, four pages. Every staged
        // .md was diffed against HEAD first: exactly those four gained one
        // separator row each, and README.md and docs/design/backlog.md — both
        // also staged — held their table counts, so nothing here is a boundary
        // that stopped being detected.
        // Raised 509 -> 523 by the MCP tool-reference rewrite, which made every
        // parameter of every tool answerable: what it is, what values are
        // legal, what the tool does when you omit it, and what comes back.
        // Attributed per file against HEAD before this number moved. Exactly
        // two .md files changed — docs/mcp.md and its site mirror — and each
        // gained SEVEN tables, which is the +14:
        //   * FIVE parameter tables for tools that previously documented no
        //     parameters at all (find_correlated, show_evidence, export_audio,
        //     shutdown_server, save_findings). Every one of them accepts
        //     arguments the page never named.
        //   * ONE `Returns` table for get_dialog, whose five response fields
        //     had been a single prose sentence.
        //   * ONE table under "Response bounding" naming the four tools that do
        //     NOT report a total_matched, because the paragraph above it
        //     claimed every list-style tool does and two of them return a bare
        //     array with no total, no truncation flag and no cursor.
        // The other 14 parameter tables on the page grew from three columns to
        // four (`Legal values` and `If omitted` replacing `Description`), which
        // is growth inside a table that already existed and so does not count
        // here — the same rule the capture_health entry above records.
        // Raised 523 -> 527 by #113, which gave `search_messages` and
        // `security_findings` page objects: each gained ONE `Returns` table
        // documenting fields that had been prose, doubled by the site mirror
        // (2 tables x 2 pages). Attributed per file against HEAD before this
        // number moved — every other .md this change touched
        // (`docs/rest-api.md`, `docs/filter-dsl.md`,
        // `docs/mcp-deploy.md`, `CHANGELOG.md`, and their mirrors) held
        // its table count. The "Four tools are exceptions" table in
        // `docs/mcp.md` lost two ROWS and stayed a table, which this gate does
        // not count either way.
        // Raised 527 -> 528 by the syscall-sandbox posture table: §0 of
        // docs/design/syscall-sandbox.md now tabulates the hardening that IS
        // in place against what each control does not stop, so the page stops
        // reading as "sipnab runs unhardened". ONE table, and one page —
        // docs/design/ is deliberately not published to the wiki or the site
        // (scripts/build-wiki.py), so there is no mirror to double it.
        // Attributed against HEAD before the number moved: both staged .md
        // files were diffed, and exactly one `|---|` separator was added.
        // docs/design/backlog.md gained prose in the G5 entry and held its
        // table count, so nothing here is a boundary that stopped matching.
        // Raised 528 -> 532 by the `media_diagnostics` section: its parameter
        // table and its five-block table, each doubled by the site mirror.
        // Attributed per file against HEAD before the number moved — the two
        // separators are in docs/mcp.md and the two matching ones in
        // website/content/docs/mcp.md, which scripts/build-site-pages.py
        // regenerates. No other page changed a table boundary.
        // Raised 532 -> 534 by the `mos_grounding` table in docs/mcp.md, which
        // `[media.codec_ie]` made necessary: "grounded" now covers a published
        // G.113 value AND an operator-declared one, and a bare boolean cannot
        // say which. ONE table, doubled by the site mirror. The two increments
        // landed in separate branches, each correctly recording +4 and +2
        // against 528; merged, both apply.
        // Raised 535 -> 539 on 2026-08-15 by the aarch64 benchmark baseline in
        // benches/BASELINES.md: four tables, one per section (parser,
        // detection/decap, packet path and stores, TUI derived state). Not
        // mirrored to the site, so four and not eight.
        // Raised 534 -> 535 on 2026-08-14 by ONE table in docs/design/backlog.md:
        // the `TK` section's comparison of what the upstream eBPF commits changed
        // against what sipnab already does, so neither is rebuilt by mistake.
        // Not doubled by a site mirror — docs/design/ is not published.
        // Raised 573 -> 575 by the STUN/SDP evidence table in
        // docs/output-formats.md — the field-by-field reading of
        // `diagnosis.stun_sdp_mismatch` — doubled by its site mirror. ONE
        // written table, two pages.
        //
        // Raised 575 -> 577 by the "what STUN shows / what it means" table in
        // docs/troubleshooting.md, under "The SDP offered a private address".
        // Same arithmetic: one written table, doubled by its site mirror. It
        // replaced the claim that sipnab "cannot tell those apart from one
        // capture", which the STUN evidence made false.
        //
        // Raised 577 -> 579 by the two tables in
        // docs/design/documentation-pattern.md — the four page kinds, and the
        // MCP split. A design doc, so no site mirror doubles them; two written
        // tables, two counted. Worth noting for the next person: this gate
        // walks TRACKED files, so a new page's tables do not appear in the
        // count until it is `git add`ed, and a standalone run before staging
        // will pass while the pre-commit hook fails.
        // Every other changed .md was diffed against
        // HEAD first: cli-reference.md, prometheus-metrics.md and
        // troubleshooting.md gained rows and prose inside EXISTING tables, and
        // held their table counts.
        //
        // Raised 579 -> 581 by the ICE work: ONE written table, the fields of
        // the `--json-stun` `ice` record in docs/output-formats.md, doubled by
        // its site mirror. Attributed per file before the number moved:
        // prometheus-metrics.md and its mirror gained two ROWS in the existing
        // metrics table, and troubleshooting.md gained two prose sections with
        // no table in either, so all three held their counts.
        tables,
        // Raised 581 -> 583 by the two tables in
        // docs/design/simultaneous-capture-sources.md, the SRC1 design: one
        // mapping each capture source to what it can and cannot supply, and
        // one for the staged plan. A design doc has no site mirror, so two
        // tables and not four. Attributed against that file alone.
        //
        // Raised 583 -> 587 by two tables that DO have mirrors, so four:
        // docs/examples.md gained the kernel-buffer vs interface/driver
        // comparison in "Measure whether the loss is yours or the network's",
        // and docs/tuning-capture.md gained "Where the two numbers appear",
        // listing the four surfaces that report the same pair. The cookbook's
        // navigation table gained fourteen ROWS for the new recipes and is
        // still one table, so it does not move this count.
        //
        // Raised 587 -> 589 by two more tables in
        // docs/design/simultaneous-capture-sources.md when SRC1 stage 1
        // shipped: the F1 measurement (advertised vs observed media endpoints,
        // per tracer scope and topology) and the map from each test the design
        // asked for to the name it shipped under. A design doc has no site
        // mirror, so two and not four. Attributed per file against HEAD:
        // docs/examples.md gained recipe "Take signaling from HEP and media off the wire, in one process" and docs/cli-reference.md a
        // rewritten `--hep-listen` row, both PROSE and rows inside an existing
        // table, so both held their counts along with their mirrors.
        //
        // Raised 589 -> 590 by the PR1 before/after throughput table in the
        // 0.5.119 CHANGELOG entry. One table and not two: CHANGELOG.md has no
        // site mirror. It is a table rather than prose because the two- and
        // four-core rows are a REGRESSION, and a reader owed that number is
        // owed it beside the rows it is being traded against.
        //
        // Raised 590 -> 591 by SRC1 stage 2: the design-test-to-name table in
        // the stage-2 section of docs/design/simultaneous-capture-sources.md,
        // matching the one stage 1 already carries. One and not two — a design
        // doc has no site mirror. Attributed per file against HEAD:
        // docs/design/live-fanout.md gained a §2.3 of PROSE and every other
        // changed page only moved line anchors inside existing tables, so all
        // of those held their counts.
        //
        // Raised 591 -> 596 by the documentation sweep that followed the
        // 0.5.118 throughput regression. Five tables, attributed per file:
        // the late-keylog hold bounds in docs/tls-capture.md and its site
        // mirror, the mirror-vs-wire finding table in docs/examples.md and the
        // cookbook generated from it, and the answer-surface table in
        // docs/architecture.md, which has no site mirror.
        //
        // Raised 596 -> 597 by the release-comparison table in the engineering
        // note on the 0.5.118 regression. One and not two: a note is written
        // for the website directly and has no docs/ source to mirror.
        //
        // Raised 597 -> 599 by MCPX5's `get_capture_report`: its parameter
        // table in docs/mcp-tools.md, doubled by the generated site mirror.
        //
        // Raised 599 -> 601 by MCPX2's `aggregate_dialogs`, the same way: one
        // parameter table, doubled by the mirror.
        //
        // Raised 601 -> 603 by the response-class table in docs/filter-dsl.md,
        // which lists the six IANA classes against both the number and the
        // registry's own name. Doubled by the generated site mirror.
        // Raised 603 -> 604 by the worked-examples table in docs/library.md,
        // which lists the three programs in examples/ against what each one
        // demonstrates. One table, one file, no site mirror: library.md has
        // no site counterpart. Attributed per file before the number moved.
        EXPECTED_TABLES,
        "walked {tables} tables, expected {EXPECTED_TABLES}. More is fine — bump \
         this. FEWER means the table detection stopped matching and this gate is \
         checking less than it claims."
    );
    assert!(
        offenders.is_empty(),
        "documentation tables repeat a row — either a copy-paste artifact, or a \
         key that dropped the column telling the rows apart:\n  {}",
        offenders.join("\n  ")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Task-first headings (spec: docs/design/task-first-docs.md)
// ---------------------------------------------------------------------------

/// How-to headings must name the reader's goal, and the ratio may not fall.
///
/// A user looking for "sipnab on a remote server, Claude Code on my laptop"
/// could not find it, because the section was called "Scenario 2A —
/// SSH-launched stdio: ad-hoc, zero server configuration". Accurate, and
/// useless to anyone who did not already know that "SSH-launched stdio" was the
/// thing they wanted. Measured across the three how-to pages, task-first
/// headings ran 90% / 62% / 8% — so the repo knew how to do this everywhere
/// except the newest surface, whose docs were written from the implementation
/// outward.
///
/// A **ratchet, not a threshold**, and deliberately so. Some headings are
/// legitimately nouns — "Codex CLI", "Cursor", "VS Code" are a list of clients,
/// not tasks — so no honest fixed percentage exists. What must not happen is
/// backsliding, and that is exactly what a floor per page catches.
///
/// Raising a floor after improving a page is the intended workflow. Lowering
/// one is the thing to argue about in review.
///
/// The headings that open a how-to's fixed parts (prerequisites, check,
/// troubleshooting) are left out of the count. `howto_sections_test.rs`
/// requires them by name, and both tests read the same predicates in
/// `support/howto_parts.rs`: adding the required parts to the walkthrough
/// took it from 14 headings to 17 and under its floor until they were left out.
#[test]
fn how_to_headings_stay_task_first() -> Result<(), TestError> {
    /// Verbs a reader would use for their own goal. Extend freely — a missing
    /// verb only ever understates the score, which the ratchet tolerates.
    const GOAL_VERBS: &[&str] = &[
        "alert",
        "analyze",
        "analyze",
        "ask",
        "block",
        "browse",
        "check",
        "choose",
        "collect",
        "compare",
        "configure",
        "connect",
        "decrypt",
        "detect",
        "diagnose",
        "drive",
        "exchange",
        "export",
        "feed",
        "filter",
        "find",
        "fix",
        "follow",
        "generate",
        "graph",
        "inspect",
        "install",
        "keep",
        "let",
        "listen",
        "live",
        "look",
        "measure",
        "narrow",
        "open",
        "query",
        "reach",
        "read",
        "record",
        "register",
        "replay",
        "run",
        "save",
        "search",
        "send",
        "set",
        "start",
        "stream",
        "test",
        "trace",
        "triage",
        "understand",
        "use",
        "verify",
        "watch",
        "wire",
    ];

    // (page, floor) — the measured ratio at the time of writing, as a percent.
    const PAGES: &[(&str, usize)] = &[
        ("docs/tui-walkthrough.md", 90),
        ("docs/mcp-deploy.md", 64),
        ("docs/examples.md", 93),
    ];

    let strip = regex::Regex::new(
        r"(?i)^(\d+[a-z]?\.\s*|Scenario\s+\d+[A-Z]?\s*[—-]\s*|Step\s+\d+\s*[—-]\s*)",
    )?;
    let heading = regex::Regex::new(r"(?m)^#{2,3}[ \t]+(.+?)[ \t#]*$")?;

    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for (page, floor) in PAGES {
        let text =
            std::fs::read_to_string(repo.join(page)).map_err(|e| format!("read {page}: {e}"))?;
        let heads: Vec<String> = heading
            .captures_iter(&markdown::prose(&text))
            .map(|c| c[1].to_string())
            // "Before you start", "Check that it worked" and "When something
            // does not work" are the fixed parts `howto_sections_test.rs`
            // requires of a task page. They are not counted either way.
            .filter(|head| !howto_parts::is_part(head))
            .collect();
        assert!(
            !heads.is_empty(),
            "{page}: no headings found — did the page move?"
        );

        let task_first = heads
            .iter()
            .filter(|h| {
                let core = strip.replace(h, "");
                core.split_whitespace()
                    .next()
                    .map(|w| {
                        let w = w.to_lowercase();
                        let w = w.trim_end_matches([':', ',']);
                        GOAL_VERBS.contains(&w)
                    })
                    .unwrap_or(false)
            })
            .count();
        let pct = task_first * 100 / heads.len();

        assert!(
            pct >= *floor,
            "{page}: {task_first}/{} headings are task-first ({pct}%), below the \
             {floor}% floor. A how-to heading names the reader's GOAL, not the \
             mechanism — \"Connect Claude Code on your laptop to sipnab on a \
             server\", not \"SSH-launched stdio\". Put the mechanism in a \
             subtitle underneath. If you genuinely improved the page, raise the \
             floor; lowering it needs an argument.",
            heads.len()
        );
    }
    Ok(())
}

/// Omitting `-d` must be documented as platform-dependent, not "auto-detect".
///
/// On Linux the default is the `any` pseudo-device — **every** interface at
/// once, loopback included. On macOS/BSD it is libpcap's default: exactly
/// **one** interface. The reference previously said "auto-detects the default
/// interface", which reads as one interface everywhere and is wrong on Linux
/// in the direction that matters: a reader concludes they are missing loopback
/// when they are not, or on macOS that they are covered when they are not.
///
/// Both trees, because a reader lands on either.
#[test]
fn device_default_is_documented_per_platform() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for page in ["docs/cli-reference.md", "website/content/docs/cli.md"] {
        let text =
            std::fs::read_to_string(repo.join(page)).map_err(|e| format!("read {page}: {e}"))?;
        assert!(
            text.contains("`any` pseudo-device"),
            "{page}: must name the Linux default as the `any` pseudo-device"
        );
        assert!(
            text.contains("every interface at once"),
            "{page}: must say the Linux default covers every interface — \
             \"auto-detect\" reads as one"
        );
        assert!(
            text.contains("one interface"),
            "{page}: must say macOS/BSD gets a single interface, or a mac \
             reader assumes the Linux behavior"
        );
        assert!(
            !text.contains("Auto-detects the default interface"),
            "{page}: the old wording is back — it is wrong on Linux"
        );
    }

    // The CLI help is where most people actually look.
    let cli = std::fs::read_to_string(repo.join("src/cli.rs"))?;
    assert!(
        cli.contains("ALL interfaces at once"),
        "src/cli.rs: -d help must state the Linux default captures all interfaces"
    );
    Ok(())
}

/// The SIP parameter tables must stay consistent with what sipnab claims.
///
/// `docs/sip-parameters.md` is built from three IANA registries and carries a
/// "sipnab parses" column. Two ways that page can lie, and this covers both.
///
/// The first draft computed the column by grepping the source for each
/// parameter name and reported 41 of 204 — wrong and flattering, because `m`,
/// `code`, `alg` and `count` all occur in unrelated code. A substring match is
/// not evidence of parsing. The page now claims only what could be traced to a
/// real extraction site, and this test holds those three to their accessors:
/// if `top_via_branch` or `from_tag` were removed, the claim becomes false and
/// the build fails rather than the docs quietly overstating.
#[test]
fn sip_parameter_claims_match_the_parser() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(repo.join("docs/sip-parameters.md"))?;
    let msg = std::fs::read_to_string(repo.join("src/sip/message.rs"))?;
    // `registration_expiry` moved out of diagnosis.rs into the module root
    // when it gained a second reader: the dialog state machine needs it to
    // tell a registration from a de-registration, which is what made
    // `DialogState::Expired` reachable.
    let sip_mod = std::fs::read_to_string(repo.join("src/sip/mod.rs"))?;

    // (parameter, the accessor that justifies the claim, where it lives)
    for (param, accessor, source) in [
        ("branch", "fn top_via_branch", &msg),
        ("tag", "fn from_tag", &msg),
        ("expires", "fn registration_expiry", &sip_mod),
    ] {
        assert!(
            source.contains(accessor),
            "docs/sip-parameters.md claims sipnab parses `{param}`, but \
             `{accessor}` is gone. Either restore it or drop the claim — an \
             overstated support table sends someone looking for a field that \
             is not there."
        );
    }

    // The conservative-by-construction note must survive, because the number
    // is the part a future editor is most likely to "improve" back into a grep.
    assert!(
        page.contains("substring match is not evidence of parsing"),
        "the page must keep explaining why the support column is hand-verified; \
         without it, someone recomputes it by grep and reinflates it"
    );

    // Registry sizes, pinned. A drop means the build script stopped reading a
    // registry and the page silently shrank.
    for (heading, min) in [
        ("## SIP/SIPS URI parameters (", 30),
        ("## Header field parameters (", 190),
        ("## Option tags (", 30),
    ] {
        let at = page
            .find(heading)
            .ok_or_else(|| format!("missing section: {heading}"))?;
        let rest = &page[at + heading.len()..];
        let n: usize = rest
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap_or(0);
        assert!(
            n >= min,
            "{heading}{n}) is below {min} — a registry probably failed to load \
             and the table shipped short"
        );
    }
    Ok(())
}

/// Every registered MCP tool needs its own documented section with an example.
///
/// A sibling test already checks the tool TABLE lists every tool. That is an
/// index, not documentation, and the gap it left was real: `triage_call`,
/// `search_by_time`, `list_captures`, `export_capture` and `export_audio` all
/// shipped with a table row and no section. The table gate was green
/// throughout, which is why nobody noticed — a reader could see that a tool
/// existed and nothing about how to call it or how to read its answer.
///
/// So this gate asks for the two things a row cannot give: a heading naming the
/// tool, and a concrete example under it.
#[test]
fn every_mcp_tool_has_a_documented_section_with_an_example() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // WALK src/mcp, never `server.rs` alone. Reading one file made the 13
    // tools under `src/mcp/tools/` invisible to this gate, which is how a
    // fabricated `top_talkers` example shipped green: the tool was not in the
    // set, so nothing asked whether its section was real. The sibling gate
    // walks; this one did not, and the two disagreed silently.
    let mut server = String::new();
    let mut stack = vec![repo.join("src/mcp")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                server.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
                server.push('\n');
            }
        }
    }
    assert!(
        !server.is_empty(),
        "the walk over src/mcp read nothing; this gate would then certify a \
         page against an empty tool set"
    );
    // The reference is an index plus one page per tool bundle. Each page is
    // split on its own, so a section ends where its page does.
    let pages = mcp_reference::read_pages(repo)?;
    let name_re = regex::Regex::new(r#"name\s*=\s*"([a-z0-9_]+)""#)?;
    let tools: std::collections::BTreeSet<String> = name_re
        .captures_iter(&server)
        .map(|c| c[1].to_string())
        .collect();
    assert!(
        tools.len() >= 20,
        "found only {} registered tools — the attribute shape changed and this \
         gate is no longer reading the registry",
        tools.len()
    );

    // Split each page into h3 sections so an example can be attributed to the
    // tool whose heading it sits under, rather than merely existing somewhere.
    let heads_of = |page: &str| -> Vec<(usize, String)> {
        page.match_indices("\n### ")
            .map(|(i, _)| {
                let start = i + 1;
                let end = page[start..].find('\n').map_or(page.len(), |n| start + n);
                (start, page[start..end].to_string())
            })
            .collect()
    };
    let split: Vec<(&str, Vec<(usize, String)>)> = pages
        .iter()
        .map(|(_, page)| (page.as_str(), heads_of(page)))
        .collect();

    let mut missing_section = Vec::new();
    let mut missing_example = Vec::new();

    for tool in &tools {
        let needle = format!("`{tool}`");
        let Some((page, heads, idx)) = split.iter().find_map(|(page, heads)| {
            heads
                .iter()
                .position(|(_, h)| h.contains(&needle))
                .map(|idx| (*page, heads, idx))
        }) else {
            missing_section.push(tool.clone());
            continue;
        };
        let body_start = heads[idx].0;
        let body_end = heads.get(idx + 1).map_or(page.len(), |(next, _)| *next);
        let body = &page[body_start..body_end];
        // A fenced block under the heading: the call, its response, or both.
        if !body.contains("```") {
            missing_example.push(tool.clone());
        }
    }

    assert!(
        missing_section.is_empty(),
        "these MCP tools have no `### ` section in the MCP tool reference pages: \
         {missing_section:?}. \
         A table row says a tool exists; it does not say how to call it or how to \
         read the answer. Give each one a heading naming it."
    );
    assert!(
        missing_example.is_empty(),
        "these MCP tools have a section but no fenced example: {missing_example:?}. \
         Show real output — an operator reaching for a tool mid-incident needs to \
         recognize the answer, not infer its shape."
    );
    Ok(())
}

/// Every AMR-WB number printed in `docs/mos-and-codecs.md` must match the model.
///
/// Both columns are checked against `emodel_wb`, because both were wrong when
/// first written. The `Ie,WB` values were transcribed correctly from G.113, and
/// then five of the fifteen MOS figures beside them were computed by hand and
/// rounded wrong — 19.85, 18.25 and 8.85 monotic, 15.85 and 12.65 diotic. The
/// error was small enough to read as plausible and is exactly what this page
/// exists to warn against, so the page is now derived-checked rather than
/// trusted.
#[test]
fn the_published_amr_wb_tables_match_the_model() -> Result<(), TestError> {
    /// AMR-WB rows the codec table is expected to carry.
    ///
    /// 15: the nine AMR-WB modes plus the six bandwidth-extension rows the
    /// model derives. It has never moved, and if it does, name what changed --
    /// a codec table that shrinks silently is a table that stopped covering
    /// modes the model still scores.
    const EXPECTED_AMR_WB_ROWS: usize = 15;
    use sipnab::rtp::emodel_wb::{ListeningContext, amr_wb_ie, amr_wb_mos};

    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(repo.join("docs/mos-and-codecs.md"))?;

    // Rows look like: | 12.65 | 13 | 4.34 |
    let row = regex::Regex::new(r"(?m)^\| ([0-9.]+) \| ([0-9]+) \| ([0-9.]+) \|$")?;

    // The monotic table is the first of the two; split on its heading so a row
    // is attributed to the right listening context.
    let split = page
        .find("### Diotic")
        .ok_or("the diotic heading anchors the split")?;
    let sections = [
        (&page[..split], ListeningContext::Monotic),
        (&page[split..], ListeningContext::Diotic),
    ];

    let mut checked = 0;
    for (text, context) in sections {
        for c in row.captures_iter(text) {
            let kbps: f64 = c[1].parse()?;
            let ie: f64 = c[2].parse()?;
            let mos: f64 = c[3].parse()?;

            let real_ie = amr_wb_ie(kbps, context).ok_or_else(|| {
                format!("docs list {kbps} kbit/s for {context:?}, the model has no such row")
            })?;
            assert!(
                (real_ie - ie).abs() < f64::EPSILON,
                "{kbps} kbit/s {context:?}: docs say Ie,WB={ie}, model says {real_ie}"
            );

            let real_mos = amr_wb_mos(kbps, context, 0.0).ok_or("scorable at zero loss")?;
            assert!(
                (real_mos - mos).abs() < 5e-3,
                "{kbps} kbit/s {context:?}: docs say MOS={mos}, model says \
                 {real_mos:.6} (rounds to {real_mos:.2})"
            );
            checked += 1;
        }
    }

    // Nine monotic rows plus six diotic. Fewer means the regex stopped matching
    // the table and this gate silently checked nothing.
    assert_eq!(
        checked, EXPECTED_AMR_WB_ROWS,
        "expected {EXPECTED_AMR_WB_ROWS} AMR-WB rows in docs/mos-and-codecs.md, \
         matched {checked}. \
         More is fine — bump this. FEWER means the table shape changed and the \
         gate is no longer reading it."
    );
    Ok(())
}

/// Every alias the documentation spells out in full must expand to exactly what
/// `expand_alias` returns.
///
/// `problems` is the one alias documented verbatim, in `docs/examples.md` and
/// its site mirror `website/content/docs/cookbook.md`. That makes the quoted
/// expansion load-bearing, and it had drifted: both files
/// listed `OR rtp.orphaned == true`, a field withdrawn from the DSL, so the
/// docs promised a broader sweep than the code performs AND named a field that
/// `--filter` now refuses outright.
///
/// Nothing caught it. `rtp_orphaned_is_refused_with_a_reason` in `src/sip/dsl.rs`
/// pins the refusal and `expand_alias`'s own test pins that the alias does not
/// contain "orphaned", but neither reads the documentation. This does.
#[test]
fn a_documented_alias_expands_to_what_the_code_expands_it_to() -> Result<(), TestError> {
    let want =
        sipnab::sip::dsl::expand_alias("problems", &sipnab::sip::dsl::AliasThresholds::default())
            .ok_or("the problems alias exists")?;
    let normalize = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let want = normalize(&want);

    let mut checked = 0;
    for rel in ["docs/examples.md", "website/content/docs/cookbook.md"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("read {rel}: {e}"))?;

        // The expansion is quoted in backticks and is the only backticked span
        // in these files that opens with the alias's first predicate.
        let opener = want
            .split(" OR ")
            .next()
            .ok_or("the expansion has at least one predicate")?;
        let found = text
            .split('`')
            .find(|span| span.trim_start().starts_with(opener))
            .ok_or_else(|| {
                format!(
                    "{rel} no longer quotes the `problems` expansion (nothing \
                     backticked starts with {opener:?}). If the documentation \
                     stopped spelling the alias out, delete this gate rather \
                     than letting it pass by finding nothing."
                )
            })?;

        assert_eq!(
            normalize(found),
            want,
            "{rel} documents the `problems` alias as expanding differently from \
             `expand_alias`. A reader building on the quoted expression gets a \
             different set of dialogs than `--filter problems` returns."
        );
        checked += 1;
    }

    assert_eq!(checked, 2, "both the doc and its site mirror must be read");
    Ok(())
}

/// The benchmarks page names ONE measured release, and says so consistently.
///
/// This gate exists because a version bump broke it and nothing noticed. The
/// 0.5.105 bump ran a blanket `sipnab 0.5.104 (` -> `sipnab 0.5.105 (` sweep
/// across the docs to move the `--version` examples, and the benchmarks page
/// carries a line in exactly that shape:
///
/// ```text
/// - **Version:** sipnab 0.5.104 (release artifact). **Date:** 2026-08-17.
/// ```
///
/// So the page shipped claiming its tables came from a release that had not
/// existed when they were measured, while its own header still named the real
/// one. Every other version marker in this repo tracks the crate or the last
/// published release; this one tracks NEITHER. It records what a measurement
/// was taken against, which is a historical fact that a later release does not
/// change — the same reason the A/B table keeps its own date.
///
/// Asserts the page agrees with itself rather than with `Cargo.toml`, so the
/// gate stays right when the crate moves on and fails when a sweep drags this
/// line along with it.
#[test]
fn the_benchmarks_page_names_one_measured_release_throughout() -> Result<(), TestError> {
    let pages = [
        ("docs/benchmarks.md", include_str!("../docs/benchmarks.md")),
        (
            "website/content/docs/benchmarks.md",
            include_str!("../website/content/docs/benchmarks.md"),
        ),
    ];
    let ver = regex::Regex::new(r"(\d+\.\d+\.\d+)")?;
    for (name, doc) in pages {
        // Every sentence that states what was measured, by the phrasing each
        // copy actually uses.
        let claims: Vec<String> = doc
            .lines()
            .filter(|l| {
                l.contains("comes from one run")
                    || l.starts_with("on 0.5.")
                    || l.contains("Measured against")
                    || l.contains("Measured on the released")
                    || l.contains("Taken on the released")
                    // The 2026-09-09 attribution: a local release build, not a
                    // published artifact. See
                    // `benchmark_pages_agree_on_what_was_measured` for why the
                    // subject of the measurement changed.
                    || l.contains("Measured on a local release build")
                    || l.contains("Taken on a local release build")
                    || l.contains("**Version:** sipnab")
            })
            .filter_map(|l| ver.captures(l).map(|c| c[1].to_string()))
            .collect();
        assert!(
            claims.len() >= 2,
            "{name}: found {} version claim(s); the page must state the release \
             it measured in its header AND in its method block, or this gate is \
             checking nothing",
            claims.len()
        );
        let first = &claims[0];
        assert!(
            claims.iter().all(|c| c == first),
            "{name}: the page names more than one measured release {claims:?}. \
             A blanket version bump most likely dragged `**Version:** sipnab X` \
             along with the `--version` examples. This line records what the \
             tables were measured against, which a later release does not change."
        );
    }
    Ok(())
}

/// Statements of a tool count that are true of another time or of a subset,
/// each with why. A claim is excused only inside an occurrence of its phrase,
/// and a phrase found in no scanned file fails the gate, so the list cannot
/// keep an entry the docs no longer need.
const EXCUSED_TOOL_COUNTS: &[(&str, &str)] = &[
    (
        "There were 24 MCP tools when this analysis was written",
        "a dated design analysis, true of the surface it measured",
    ),
    (
        "the recipe said \"all 25 tools\"",
        "a quoted past wording, in the note that records its correction",
    ),
    (
        "Twenty-four tools are the exception",
        "a subset: the tools whose answer cannot move with the load",
    ),
    (
        "lists 76\ntools on sipnab 0.5.222 built with every feature",
        "a dated site note's measurement, true of the release it names",
    ),
];

/// Every count of the MCP tool surface, in every tracked text file, must
/// match what the server registers.
///
/// `homepage_mcp_tool_tile_matches_the_server` in `site_journey_test` holds
/// the homepage tile. This gate held a list: four named files and three
/// phrasings ("N MCP tools", "N Model Context Protocol tools", "N tools (").
/// That was the defect. The README and the design notes once said 31 while
/// the server registered 35; later `docs/mcp-deploy.md` said "all ten
/// bundles, 76 tools", and its table "not given | 76", while 80 were
/// registered. The page was in no list and the phrasing matched no pattern,
/// so the gate passed. The README's "66 only read" (67 are) had the same
/// cause: no gate read a read-only count at all.
///
/// The gate now reads every tracked `*.md`, `*.html` and `*.txt` file (the
/// site mirrors and `llms-full.txt` included) and finds a count by its shape
/// (`tests/support/tool_counts.rs`), so a new page or a new wording is read
/// without being listed. `CHANGELOG.md` is left out: its released entries
/// state the counts of their release. The numbers come from the registry: the
/// `name = "..."` registrations under `src/mcp`, which must agree with
/// `BUNDLES`, and each tool's `read_only_hint`.
#[test]
fn prose_mcp_tool_counts_match_the_server() -> Result<(), TestError> {
    let server = registered_mcp_sources();
    let server = server.as_str();
    let count = |pattern: &str| -> Result<usize, TestError> {
        Ok(regex::Regex::new(pattern)?.find_iter(server).count())
    };
    let registered = count(r#"(?m)^\s+name = "[a-z0-9_]+","#)?;
    assert!(
        registered >= tool_counts::TOTAL_FLOOR,
        "only {registered} MCP tool registrations found — the pattern stopped \
         matching, so this gate is comparing prose against nothing"
    );
    let bundled: std::collections::BTreeSet<&str> = sipnab::mcp_profile::BUNDLES
        .iter()
        .flat_map(|(_, tools)| tools.iter().copied())
        .collect();
    assert_eq!(
        bundled.len(),
        registered,
        "mcp_profile::BUNDLES holds {} tools and src/mcp registers {registered}; \
         the bundle table and the registrations must agree before prose can be \
         held to either",
        bundled.len()
    );
    let surface = tool_counts::Surface {
        total: registered,
        // `annotations(read_only_hint = true, ...)` on one line, or the hint on
        // a line of its own; a doc comment that names the hint is not a tool.
        read_only: count(r"(?m)^\s+(?:annotations\()?read_only_hint = true\b")?,
        write: count(r"(?m)^\s+(?:annotations\()?read_only_hint = false\b")?,
    };
    assert_eq!(
        surface.read_only + surface.write,
        registered,
        "{} read-only and {} write hints for {registered} tools: every tool \
         declares `read_only_hint` once",
        surface.read_only,
        surface.write
    );

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let files: Vec<String> = tracked::ls_files(root, &["--", "*.md", "*.html", "*.txt"])?
        .into_iter()
        .filter(|rel| rel != "CHANGELOG.md")
        .collect();
    for must in [
        "README.md",
        "docs/mcp-deploy.md",
        "website/content/docs/mcp-deploy.md",
        "website/templates/index.html",
        "website/static/llms-full.txt",
    ] {
        assert!(
            files.iter().any(|f| f == must),
            "{must} is not among the {} files scanned; the file list stopped \
             reaching the docs",
            files.len()
        );
    }
    let excused: Vec<&str> = EXCUSED_TOOL_COUNTS.iter().map(|(p, _)| *p).collect();
    let mut wrong = Vec::new();
    let mut excuse_used = vec![false; excused.len()];
    let mut tables = 0;
    for rel in &files {
        let text = String::from_utf8_lossy(&std::fs::read(root.join(rel))?).into_owned();
        for c in tool_counts::wrong_claims(&text, surface, &excused)? {
            wrong.push(format!(
                "{rel}:{}: \"{}\" states {} {:?}",
                c.line, c.text, c.value, c.kind
            ));
        }
        for (used, phrase) in excuse_used.iter_mut().zip(&excused) {
            *used |= text.contains(phrase);
        }
        let (found, rows) = tool_counts::wrong_listed_rows(&text, sipnab::mcp_profile::BUNDLES);
        tables += found;
        for r in rows {
            wrong.push(format!(
                "{rel}:{}: `--mcp-tools` {} lists {} tools; the bundles load {}",
                r.line,
                r.selection,
                r.stated,
                r.expected.map_or_else(
                    || "nothing (no such bundle or tool)".to_string(),
                    |n| n.to_string()
                )
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "these state a tool count the registry does not hold ({} tools, {} \
         read-only, {} write). Correct them, or drop a number the reader does \
         not need:\n  {}",
        surface.total,
        surface.read_only,
        surface.write,
        wrong.join("\n  ")
    );
    for ((phrase, why), used) in EXCUSED_TOOL_COUNTS.iter().zip(&excuse_used) {
        assert!(
            used,
            "EXCUSED_TOOL_COUNTS names {phrase:?} ({why}), which no scanned file \
             holds any more; remove the entry"
        );
    }
    assert!(
        tables >= 1,
        "no `{}` table found; docs/mcp-deploy.md's measured table was renamed \
         and this gate stopped reading it",
        tool_counts::LISTED_HEADER
    );

    // The security section states the split in WORDS, which the digit scan
    // above cannot see. It drifted to "All 32 ... Twenty-seven ... These five"
    // while the server registered 35 with 7 write verbs -- so an auditor
    // reading the write-verb table got a list that omitted `start_tls_capture`
    // and `stop_tls_capture`, the two that attach uprobes to another process.
    // A stale count in a security section is not a typo, so it is gated.
    // The HOMEPAGE stat card, which nothing checked until 0.5.130.
    //
    // It read "38 MCP tools" while 51 were registered. Every other surface in
    // this gate is prose in a markdown file; the card is an attribute plus a
    // text node in a Tera template, so it sat outside the scan and drifted by
    // thirteen. It is also the FIRST number a visitor sees, which makes it the
    // worst one to leave unchecked.
    {
        let home = include_str!("../website/templates/index.html");
        let card =
            regex::Regex::new(r#"data-count="(\d+)" data-suffix=" MCP tools">(\d+) MCP tools"#)?
                .captures(home)
                .ok_or(
                    "website/templates/index.html has no MCP tool stat card; if the \
                 card was renamed this gate stopped checking the number a \
                 visitor reads first",
                )?;
        for half in [1usize, 2] {
            assert_eq!(
                card[half].parse::<usize>().unwrap_or(0),
                registered,
                "the homepage stat card says {} MCP tools; the server registers \
                 {registered}. Both the data-count attribute and the text node \
                 carry the number and both must move",
                &card[half]
            );
        }
    }

    let protocol = include_str!("../docs/mcp-protocol.md");
    let writers = regex::Regex::new(r"read_only_hint = false")?
        .find_iter(server)
        .count();
    assert!(
        protocol.contains(&format!("All {registered} carry MCP annotations")),
        "docs/mcp-protocol.md does not say all {registered} tools carry annotations"
    );
    assert!(
        protocol.contains(&format!(
            "of the {registered} tools are `readOnlyHint: true`"
        )),
        "docs/mcp-protocol.md's write-verb section names a tool total other than \
         {registered}"
    );
    for tool in ["start_tls_capture", "stop_tls_capture"] {
        assert!(
            protocol.contains(&format!("| `{tool}` |")),
            "docs/mcp-protocol.md's write-verb table omits `{tool}`, which is \
             `readOnlyHint: false`. {writers} tools are write verbs and the \
             table must list every one of them."
        );
    }
    Ok(())
}

/// No parameter doc may state a row ceiling as a fixed number.
///
/// `--mcp-max-rows` exists because, in the CLI's own words, "the right ceiling
/// belongs to the CONSUMER, not to sipnab". Five parameter docs and eight
/// table rows nonetheless said `1..=1000` or "1 to 1000", and one section
/// called the bounds "hard-coded" outright -- which is false, and tells an
/// operator who raised the cap that their setting does nothing.
///
/// The failure mode is not a stale number. It is a document that overrules a
/// setting, so the gate is on the PHRASING rather than on the value: a doc may
/// name 1000 as the DEFAULT, and may not present it as the limit.
#[test]
fn no_parameter_doc_states_a_row_ceiling_as_a_fixed_number() -> Result<(), TestError> {
    let banned = [
        "1..=1000",
        "1 to 1000",
        "1-1000",
        "capped at 1000",
        "hard-coded to keep tool-call costs",
    ];
    let mut hits: Vec<String> = Vec::new();
    for (path, text) in [
        ("src/mcp/server.rs", include_str!("../src/mcp/server.rs")),
        ("docs/mcp-tools.md", include_str!("../docs/mcp-tools.md")),
        ("docs/mcp.md", include_str!("../docs/mcp.md")),
        (
            "website/content/docs/mcp-tools.md",
            include_str!("../website/content/docs/mcp-tools.md"),
        ),
        // The REST surface has the same shape and the same knob
        // (`--api-max-rows`), and it had the same defect: two rows said
        // "capped at 1000" where the ceiling is the operator's.
        ("docs/rest-api.md", include_str!("../docs/rest-api.md")),
        (
            "website/content/docs/api.md",
            include_str!("../website/content/docs/api.md"),
        ),
    ] {
        for phrase in banned {
            if text.contains(phrase) {
                hits.push(format!("{path}: {phrase:?}"));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "these state a row ceiling as a fixed number instead of naming \
         --mcp-max-rows, which an operator can raise: {hits:?}"
    );

    // A scan that matches nothing would pass whatever the docs said.
    let tools = include_str!("../docs/mcp-tools.md");
    assert!(
        tools.contains("--mcp-max-rows"),
        "docs/mcp-tools.md must name the knob somewhere, or this gate is \
         checking that a phrase is absent from a page it never read"
    );
    Ok(())
}

/// The tree spells in US English, and nothing held it there.
///
/// 0.5.105 made 2,904 replacements across 274 files for exactly this reason: a
/// repository that spells one word two ways teaches a reader that neither
/// spelling is meant, and a grep for either finds half the matches. That sweep
/// shipped with NO gate, so by 0.5.122 the tree had drifted back to 166
/// British spellings across 80 files -- including test function names.
///
/// The lesson is the one bench/baseline.json learned the hard way: a one-time
/// correction with nothing holding it is a correction with a half-life. This
/// is the thing that holds it.
///
/// CHANGELOG.md is exempt and that is not laziness: 0.5.105's entry QUOTES the
/// British spellings as examples of what it replaced, so "fixing" them would
/// leave the entry saying a word was replaced by itself. LICENSES/ and
/// THIRD-PARTY-NOTICES.md are other people's text, and website/static/llms*.txt
/// is generated.
#[test]
fn the_tree_spells_in_us_english() -> Result<(), TestError> {
    // WHOLE words, not stems. `aria-labeledby` is a standard HTML attribute
    // spelled that way by the spec and `analysis` is correct US English, so a
    // stem match flags both -- and a gate that cries wolf gets switched off.
    const BRITISH: &[&str] = &[
        "honour",
        "honours",
        "honoured",
        "honouring",
        "behaviour",
        "behaviours",
        "behavioural",
        "normalise",
        "normalised",
        "normalises",
        "normalising",
        "normalisation",
        "recognise",
        "recognised",
        "recognises",
        "recognising",
        "recognisable",
        "initialise",
        "initialised",
        "initialises",
        "initialising",
        "initialisation",
        "analyse",
        "analysed",
        // The plural of analysis is deliberately absent: it is spelled the
        // same as the British verb form, and GitHub's own endpoint is
        // code-scanning/analyses. A list cannot tell noun from verb; the
        // other verb forms carry the gate.
        "analysing",
        "catalogue",
        "catalogues",
        "catalogued",
        "cataloguing",
        "colour",
        "colours",
        "coloured",
        "colouring",
        "licence",
        "licences",
        "cancelled",
        "cancelling",
        "labelled",
        "labelling",
        "modelled",
        "modelling",
        "organise",
        "organised",
        "organises",
        "organising",
        "organisation",
        "authorise",
        "authorised",
        "authorises",
        "authorising",
        "authorisation",
        "optimise",
        "optimised",
        "optimises",
        "optimising",
        "optimisation",
        "serialise",
        "serialised",
        "serialises",
        "serialising",
        "serialisation",
        "summarise",
        "summarised",
        "summarises",
        "summarising",
        "signalling",
        "signalled",
        "travelled",
        "travelling",
        // Added 2026-09-07: the list is only as good as the words in it, and
        // `neighbours` shipped in a released changelog entry because nobody
        // had thought of it. Every word below was found the same way -- by a
        // reader, after the fact -- which is the argument for adding the whole
        // family rather than the one form that got caught.
        // `flavour` was exempt while `--uprobe-flavour` was an accepted alias.
        // The alias is gone as of 0.5.157, and with it the reason this list
        // had to carry a hole.
        "flavour",
        "flavours",
        "flavoured",
        "neighbour",
        "neighbours",
        "neighbouring",
        "neighbourhood",
        "favour",
        "favours",
        "favoured",
        "favouring",
        "favourite",
        "favourites",
        "defence",
        "defences",
        "offence",
        "offences",
        "pretence",
        "centre",
        "centres",
        "centred",
        "centring",
        "fibre",
        "fibres",
        "calibre",
        "endeavour",
        "endeavours",
        "rumour",
        "rumours",
        "humour",
        "armour",
        "vapour",
        "odour",
        "labour",
        "labours",
        "laboured",
        "paralyse",
        "paralysed",
        "paralyses",
        "fuelled",
        "fuelling",
        "specialise",
        "specialised",
        "specialises",
        "specialising",
        "prioritise",
        "prioritised",
        "prioritises",
        "prioritising",
        "utilise",
        "utilised",
        "utilises",
        "utilising",
        "realise",
        "realised",
        "realises",
        "realising",
    ];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listing = tracked::ls_files(root, &[])?.join("\n");

    // SPELL1. Word boundaries are not enough: `_` is a word character, so
    // `\bsignalling\b` never fires inside
    // `a_healthy_dialog_gets_no_signalling_section`, and four test names
    // carried British spellings while this gate reported the tree clean.
    // Tokenizing on non-alphabetic characters splits the identifier and finds
    // them.
    //
    // Two identifiers must survive that, for reasons that are not spelling:
    //
    // `cancelled_count` is a PUBLISHED REST key. Renaming it is a wire change
    // and belongs in a deprecation window, the way the `unanalysed_*` family
    // was handled — not in a spelling sweep.
    //
    // `aria-labeledby` is the HTML specification's own attribute name. It is
    // not sipnab's to spell.
    // Contracts and other people's spellings, removed from the text BEFORE
    // tokenizing. Stripping the context is what makes an exemption survive
    // tokenization: a token exemption cannot work once `-` and `_` are
    // separators, because the exempt name is no longer one token.
    //
    //   `cancelled_count`     a published REST key. Renaming it is a wire
    //                         change with a deprecation window, the way the
    //                         `unanalysed_*` family was handled.
    //   `aria-labeledby`     the HTML specification's own attribute.
    //   `uprobe-flavour`      an accepted flag alias since 0.5.104, and the
    //   `uprobe_flavour`      test names that exist to describe it.
    //   `"flavours"`          the MCP wire key the same alias covers.
    //   `"cancelled"`         GitHub Actions' own `conclusion` value, which
    //                         scripts/test-pre-push.sh's stubbed `gh run list`
    //                         output has to reproduce verbatim (GATE-DUP1).
    const EXEMPT_CONTEXTS: &[&str] = &[
        "cancelled_count",
        "aria-labelledby",
        "labelledby",
        "uprobe-flavour",
        "uprobe_flavour",
        "\"flavours\"",
        "\"cancelled\"",
    ];
    let british: std::collections::BTreeSet<String> =
        BRITISH.iter().map(|w| (*w).to_string()).collect();

    let mut hits: Vec<String> = Vec::new();
    let mut scanned = 0usize;
    for f in listing.split_whitespace() {
        if f.starts_with("target/")
            || f.starts_with("LICENSES/")
            || f.starts_with("website/static/")
            || f == "THIRD-PARTY-NOTICES.md"
            || f == "CHANGELOG.md"
            // This file LISTS every word it forbids, so it necessarily
            // contains all of them. Exempting it is not a loophole: the list
            // is the gate, and a gate cannot be its own violation.
            || f == "tests/docs_drift_test.rs"
            // VENDORED, and the words are the vendor's. `analyse` and
            // `organisation` are vcon.store's own spellings in their own
            // OpenAPI document, kept verbatim so the divergence tests measure
            // a real second consumer rather than an edited copy of one.
            // Named individually rather than exempting `tests/schemas/`,
            // which also holds schemas this project does author.
            || f == "tests/schemas/vcon-store-openapi.json"
            || f.ends_with(".lock")
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(f)) else {
            continue;
        };
        // Removed flags, quoted by name. `--uprobe-flavour` was accepted
        // through 0.5.156 and refused from 0.5.157, and the test that proves
        // the refusal has to type the name a script author typed — an error
        // message naming a different flag is a different bug report.
        //
        // The exemption is the TOKEN, not the file: `flavour` anywhere else in
        // `uprobe_cli_test.rs`, or this token in a page of prose, still fails.
        // Exempting whole files is how a gate stops covering the file it was
        // written for.
        let text = text
            .replace("uprobe-flavour", "")
            // The MCP `start_tls_capture` params keep their British-spelled
            // serde alias, for the reason stated at the field: serde drops an
            // unknown key silently, so removing it would widen an agent's
            // probe rather than tell it anything. The attribute is exempt; the
            // word is not.
            .replace("alias = \"flavours\"", "")
            // ...and the wire key itself, where a test sends it to prove the
            // alias still narrows an agent's probe. Quoted, so it matches the
            // JSON key and not the word in a sentence.
            .replace("\"flavours\"", "");
        scanned += 1;
        // Split on anything that is not a letter, so `_`, `-` and camelCase
        // boundaries all separate words.
        let mut scrubbed = text;
        for ctx in EXEMPT_CONTEXTS {
            scrubbed = scrubbed.replace(ctx, " ");
        }
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for raw in scrubbed.split(|c: char| !c.is_ascii_alphabetic()) {
            if raw.is_empty() {
                continue;
            }
            let lower = raw.to_ascii_lowercase();
            if british.contains(&lower) && seen.insert(lower.clone()) {
                hits.push(format!("{f}: {lower:?}"));
            }
        }
    }

    // A walk that read nothing would report a clean tree.
    assert!(
        scanned > 200,
        "only scanned {scanned} tracked files — the walk stopped early, so \
         this gate is reporting a clean tree it never looked at"
    );
    assert!(
        hits.is_empty(),
        "British spellings, {} of them. This tree is US English and 0.5.105 \
         already swept it once; without this gate it drifted back:\n  {}",
        hits.len(),
        hits.join("\n  ")
    );
    Ok(())
}

/// The British-spelling list is not empty.
///
/// The gate above counts the files it scanned, which catches a walk that
/// stopped early -- and says nothing about a word list that emptied. With no
/// words in it the scan reads every file and reports every one of them clean,
/// which is indistinguishable from a tree that is clean. The file count and
/// the list are two different ways for the same gate to prove nothing.
#[test]
fn the_british_spelling_list_is_not_empty() -> Result<(), TestError> {
    let src = include_str!("docs_drift_test.rs");
    let list = src
        .split("const BRITISH: &[&str] = &[")
        .nth(1)
        .ok_or("the spelling gate declares its list")?
        .split("];")
        .next()
        .ok_or("the list is terminated")?;
    let words = list.matches('"').count() / 2;
    assert!(
        words > 20,
        "the British-spelling list holds {words} word(s), which is too few to \
         be the list this gate was written with -- and an empty one passes on \
         every file in the tree"
    );
    for must in ["behaviour", "normalise", "recognised"] {
        assert!(
            list.contains(must),
            "`{must}` is a spelling this tree has actually drifted into and \
             must stay in the list"
        );
    }
    Ok(())
}

/// The contributing guide states the spelling rule.
///
/// Written after the gate caught `recognised` in a test file added the same
/// day. Nothing had told the writer, so the rule was met for the first time as
/// a rejected commit -- and the fix is a sentence, not a stricter gate.
#[test]
fn the_guide_states_the_us_english_rule() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let guide = std::fs::read_to_string(repo.join("CONTRIBUTING.md"))?.to_ascii_lowercase();
    assert!(
        guide.contains("us english"),
        "CONTRIBUTING.md does not state that prose is US English, so a \
         contributor learns it from a failed commit"
    );
    assert!(
        guide.contains("the_tree_spells_in_us_english"),
        "and it must name the gate, so the reader can see what checks it"
    );
    Ok(())
}

/// Every packet applier must carry SDP provenance, not just three of four.
///
/// There are four independent appliers -- single-threaded live, the `--cores`
/// shard, batch, and TUI file-open -- and a change made to some of them is the
/// defect class this codebase names most often. This is that class, caught in
/// the act: three called `link_to_dialog_with_sdp_from` and passed
/// `SdpProvenance::observed(..)`, while `app/batch.rs` called
/// `link_to_dialog_with_sdp`, which hardcodes `SdpProvenance::unknown()`.
///
/// The consequence was invisible because nothing errored. Provenance is what
/// lets a stale offer be aged out (F3) and what makes a binding that crossed
/// sources say so. With `unknown()`, `sdp_endpoint_expired` returns false for
/// every endpoint -- it refuses to guess an age it was never told -- so on the
/// `-N -I file` path, the most-used offline path there is, an offer stale
/// enough to belong to a PREVIOUS call on the same socket could still claim a
/// stream. And a comment in the TUI applier asserted parity with batch that
/// batch did not provide, which is why nobody noticed.
///
/// A source scan rather than a behavioural test on purpose: the failure is
/// "one of four call sites differs", and that is a property of the source.
#[test]
fn every_packet_applier_carries_sdp_provenance() -> Result<(), TestError> {
    const APPLIERS: &[&str] = &[
        "src/pipeline.rs",
        "src/parallel.rs",
        "src/app/batch.rs",
        "src/tui/controllers/file_open.rs",
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    let mut carrying = 0usize;
    let mut bare: Vec<&str> = Vec::new();
    for f in APPLIERS {
        let text = std::fs::read_to_string(root.join(f)).map_err(|e| format!("read {f}: {e}"))?;
        // The provenance-carrying call is a strict superset of the bare one's
        // name, so count the bare form only where it is NOT the `_from` call.
        let with = text.matches("link_to_dialog_with_sdp_from(").count();
        let total = text.matches("link_to_dialog_with_sdp").count();
        if with > 0 {
            carrying += 1;
        }
        // Every mention must be the `_from` form, discounting doc references.
        let bare_calls = total
            - with
            - text.matches("link_to_dialog_with_sdp`").count()
            - text.matches("link_to_dialog_with_sdp](").count();
        if bare_calls > 0 {
            bare.push(f);
        }
    }

    assert_eq!(
        carrying,
        APPLIERS.len(),
        "only {carrying} of {} appliers link SDP with provenance — the scan \
         may also have stopped matching, so check the call name before \
         raising this",
        APPLIERS.len()
    );
    assert!(
        bare.is_empty(),
        "these appliers call `link_to_dialog_with_sdp`, which hardcodes \
         SdpProvenance::unknown() and silently disables F3 stale-offer aging \
         on that surface: {bare:?}"
    );
    Ok(())
}

/// The documented pre-push gate count must match the hook.
///
/// Three documents carried hand-maintained copies of the hook's gate list and
/// all three were wrong, differently: `docs/internals/README.md` said four
/// where the hook has eight, `CONTRIBUTING.md` listed a WASM-bundle gate that
/// had been DELETED, and `docs/internals/testing.md` described that same dead
/// gate as live. Nothing compared the prose to `.githooks/*`, so the only way
/// to notice was to read both.
///
/// Derived from the hook's own `# -- Hard gate` markers rather than restated,
/// which is the difference between a number that stays true and a number that
/// was true once.
#[test]
fn documented_pre_push_gate_count_matches_the_hook() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let hook = std::fs::read_to_string(root.join(".githooks/pre-push"))?;
    let gates = hook.matches("\n# -- Hard gate").count();

    // A marker that stopped matching would report zero gates and agree with
    // nothing, which is indistinguishable from a hook that lost them all.
    assert!(
        gates >= 5,
        "found only {gates} `# -- Hard gate` markers — the marker shape \
         changed, so this gate is comparing prose against nothing"
    );

    let spelled = match gates {
        4 => "four",
        5 => "five",
        6 => "six",
        7 => "seven",
        8 => "eight",
        9 => "nine",
        10 => "ten",
        // Two arms ahead of the hook, deliberately.
        // `the_gate_count_spelling_table_covers_one_more_than_today` requires
        // the NEXT count to exist, so adding a gate is a documentation edit
        // rather than a panic about a missing match arm several minutes into
        // a CI run.
        11 => "eleven",
        12 => "twelve",
        13 => "thirteen",
        14 => "fourteen",
        15 => "fifteen",
        16 => "sixteen",
        17 => "seventeen",
        18 => "eighteen",
        19 => "nineteen",
        n => {
            return Err(format!(
                "no spelling for {n} gates; add one rather than dropping the check"
            )
            .into());
        }
    };

    for (path, text) in [
        ("CONTRIBUTING.md", include_str!("../CONTRIBUTING.md")),
        (
            "docs/internals/build-ci-release.md",
            include_str!("../docs/internals/build-ci-release.md"),
        ),
        (
            "docs/internals/README.md",
            include_str!("../docs/internals/README.md"),
        ),
    ] {
        // Each of these names a count of pre-push gates somewhere. Any OTHER
        // spelled number next to "hard gate" is the drift this catches.
        for wrong in [
            "four",
            "five",
            "six",
            "seven",
            "eight",
            "nine",
            "ten",
            "eleven",
            "twelve",
            "thirteen",
            "fourteen",
            "fifteen",
            "sixteen",
            "seventeen",
            "eighteen",
            "nineteen",
        ] {
            if wrong == spelled {
                continue;
            }
            let phrase = format!("{wrong} hard gates");
            assert!(
                !text.contains(&phrase),
                "{path} says \"{phrase}\" but .githooks/pre-push has {gates} \
                 (`# -- Hard gate` markers). Derive it or fix it — three \
                 documents already drifted here, in three different directions."
            );
        }
    }
    Ok(())
}

/// The deleted WASM-bundle gate must not be documented as live.
///
/// It guarded a committed binary that is no longer committed. It was described
/// as an active blocking gate in three prose files and their published
/// mirrors, long after the hook block became a comment explaining its own
/// removal — which is a documentation failure with a very long tail, because
/// a contributor reads it as a rule they are breaking.
#[test]
fn the_removed_wasm_bundle_gate_is_not_documented_as_live() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let hook = std::fs::read_to_string(root.join(".githooks/pre-commit"))?;
    // The hook keeps the reasoning as a comment; it must stay a comment.
    assert!(
        hook.contains("That gate is gone with the binary it guarded"),
        "the removal rationale left .githooks/pre-commit — if the gate came \
         back, delete this test and the one above it deliberately"
    );

    for (path, text) in [
        ("CONTRIBUTING.md", include_str!("../CONTRIBUTING.md")),
        (
            "docs/internals/testing.md",
            include_str!("../docs/internals/testing.md"),
        ),
    ] {
        assert!(
            !text.contains("without a rebuilt bundle")
                && !text.contains("without staging a rebuilt bundle"),
            "{path} describes the deleted WASM-bundle gate as live"
        );
    }
    Ok(())
}

/// CI's wasm check must compile for the wasm target.
///
/// `cargo check --features wasm` without `--target` compiles for the HOST,
/// where every `#[cfg(not(target_arch = "wasm32"))]` is inert. It then proves
/// the `wasm` feature compiles for Linux and nothing whatever about wasm.
///
/// ci.yml found that and fixed its own copy. The hook's copy was not fixed
/// alongside it, and the two disagreed silently until a module that compiled
/// fine on the host failed the real target in CI and blocked a website deploy.
/// Two copies of one rule, which is the shape this repo has been bitten by
/// before -- the codespell path list drifted the same way.
///
/// The hook's copy left on 2026-12-02 with the hook's other tree gates: one
/// copy now, CI's.
///
/// Pinned on the flag rather than on the whole command string, so reformatting
/// the file does not fail this, but dropping the target does.
#[test]
fn the_wasm_check_targets_wasm_in_ci_and_the_hook_runs_none() -> Result<(), TestError> {
    const TRIPLE: &str = "wasm32-unknown-unknown";
    let hook = include_str!("../.githooks/pre-push");
    let ci = include_str!("../.github/workflows/ci.yml");
    let hook_runs: Vec<&str> = hook
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains("cargo check"))
        .collect();
    assert!(
        hook_runs.is_empty(),
        "the pre-push hook runs a second copy of the wasm check again: {hook_runs:?}"
    );
    // CI's wasm check is the `wasm` combination, which ci.yml's feature jobs
    // run through scripts/check-feature-matrix.py since 2026-11-03. The
    // script writes the command as a list, one argument per string, in its
    // `if features == "wasm":` branch; joined back into a line here.
    assert!(
        ci.contains("python3 scripts/check-feature-matrix.py --group "),
        "ci.yml no longer runs the feature combinations, wasm among them, \
         through scripts/check-feature-matrix.py"
    );
    let script = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/check-feature-matrix.py"),
    )?;
    let branch = script
        .split_once(r#"if features == "wasm":"#)
        .and_then(|(_, rest)| rest.split_once("return "))
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(list, _)| list)
        .ok_or("scripts/check-feature-matrix.py has no wasm branch in lint_command()")?;
    let ci_check = branch
        .split(',')
        .map(|a| a.trim().trim_matches(['[', '"']))
        .map(|a| if a == "features" { "wasm" } else { a })
        .collect::<Vec<_>>()
        .join(" ");

    {
        let (label, text) = ("scripts/check-feature-matrix.py", ci_check);
        let text = text.as_str();
        // Anti-vacuity: a file that no longer runs a wasm check at all would
        // otherwise satisfy every assertion below by having nothing to check.
        let runs: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("cargo check") && l.contains("--features wasm"))
            .collect();
        assert!(
            !runs.is_empty(),
            "{label} no longer runs a wasm `cargo check` at all — either it was \
             removed (delete this gate too) or the line changed shape and this \
             gate is now checking nothing"
        );
        // `--target` and not the literal triple: the hook passes it through a
        // shell variable, so pinning the spelling would fail on a file that is
        // entirely correct. What must hold is that EVERY wasm check names a
        // target, and that the only target either file names is the wasm one.
        for run in &runs {
            assert!(
                run.contains("--target"),
                "{label} runs a wasm check with no `--target`, so it compiles \
                 for the HOST and proves nothing about wasm:\n  {run}"
            );
        }
        assert!(
            text.contains(TRIPLE),
            "{label} passes a `--target` that is never resolved to {TRIPLE}"
        );
    }
    Ok(())
}

/// Each prose gate's path list has ONE source, and all three runners read it.
///
/// There are two lists -- vale's and codespell's -- and each had three copies:
/// `.githooks/pre-push`, `scripts/preflight.sh` and
/// `.github/workflows/quality.yml`. The codespell copies had already drifted,
/// under a comment in the hook reading "CI invokes codespell over this exact
/// path list; keep them identical". They were not identical: the hook omitted
/// `bench`, the operator harness, so a misspelling there passed the gate that
/// exists to catch it and turned main red instead. Nothing checked the property
/// that comment asserted. The vale copies still agreed, which is not the same
/// as being kept in agreement.
///
/// That is the shape `.config/code-trees.txt` already exists to end, and its
/// header records what the same drift cost when that list was typed out five
/// times. This is the same fix for the other two lists.
///
/// The two lists are deliberately two FILES rather than one: vale does not lint
/// `.rs`, so codespell covers `src` and `examples` and vale must not. Merging
/// them would either silence codespell on Rust prose or hand vale trees it
/// cannot read.
#[test]
fn the_prose_gate_path_lists_have_one_source() -> Result<(), TestError> {
    /// The runners that must READ a list rather than restate it.
    ///
    /// `.githooks/pre-commit` joined them when the prose gates moved to where
    /// they are cheap to fix; it reaches the lists through the shared script,
    /// as the other two hooks now do.
    ///
    /// `.githooks/pre-push` was one until 2026-12-02, when it left the prose
    /// gates to CI's Docs job; `pushes_run_no_prose_gate` holds that.
    const RUNNERS: [&str; 3] = [
        ".githooks/pre-commit",
        "scripts/preflight.sh",
        ".github/workflows/quality.yml",
    ];
    /// The one place the runners resolve their tools and read the lists.
    const SHARED_SCRIPT: &str = "scripts/prose-gates.sh";
    /// (list file, the tool's own name, fewest entries a non-gutted list has).
    ///
    /// The tool name scopes the search below. A runner also invokes lychee and
    /// several cargo gates, and those carry path lists of their own that
    /// legitimately overlap this one -- lychee's
    /// `'docs/**/*.md' 'README.md' 'CONTRIBUTING.md' 'SECURITY.md'` shares three
    /// entries with codespell's list and is not a copy of it. Scanning the whole
    /// file rejected that line, so the search is confined to each tool's region.
    const LISTS: [(&str, &str, usize); 2] = [
        (".config/codespell-paths.txt", "codespell", 10),
        (".config/vale-paths.txt", "vale", 4),
    ];
    /// How far from a mention of the tool a line still counts as its region.
    const WINDOW: usize = 8;

    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    for (list_file, tool, floor) in LISTS {
        let raw = std::fs::read_to_string(repo.join(list_file)).map_err(|e| {
            format!(
                "{list_file} is missing ({e}). It is the single source for the \
                 paths {tool} runs over; all three runners read it."
            )
        })?;
        let paths: Vec<String> = raw
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();

        // Anti-vacuity. A gutted list satisfies everything below by naming
        // nothing, and both tools exit 0 over no paths -- a gate reporting
        // safety it is not providing.
        assert!(
            paths.len() >= floor,
            "{list_file} yielded only {} path(s) ({paths:?}), fewer than {floor} \
             -- the list or this parser is broken, and every {tool} run built on \
             it just went blind",
            paths.len()
        );

        // The shared script is where "one source" actually lives now, so it
        // has to read the file rather than merely be sourced. Without this the
        // gate would pass on three hooks sourcing a script that reads nothing.
        let shared = std::fs::read_to_string(repo.join(SHARED_SCRIPT))
            .map_err(|e| format!("cannot read {SHARED_SCRIPT}: {e}"))?;
        assert!(
            shared
                .lines()
                .any(|l| l.contains(list_file) && !l.trim_start().starts_with('#')),
            "{SHARED_SCRIPT} does not read {list_file}. It is what the hooks \
             source instead of reading the list themselves, so if it stops \
             reading the file nothing does."
        );

        // A path that is not there is a path the tool silently skips.
        for p in &paths {
            assert!(
                repo.join(p).exists(),
                "{list_file} names {p}, which is not in the repository"
            );
        }

        for runner in RUNNERS {
            let text = std::fs::read_to_string(repo.join(runner))
                .map_err(|e| format!("cannot read {runner}: {e}"))?;

            // On a line that RUNS, not merely one that mentions it. A comment
            // naming the file satisfied this while the code beside it carried a
            // hardcoded list -- found by mutation, not by reading.
            //
            // Reading it directly OR sourcing the script that does. The three
            // hooks stopped reading these files themselves when the tool
            // resolution moved into scripts/prose-gates.sh, and this assertion
            // failed all three -- correctly, against a definition of "reader"
            // that predated the shared script. What must stay true is that ONE
            // place reads the list; where that place sits is an implementation
            // detail this gate should not pin.
            let reads_directly = text
                .lines()
                .any(|l| l.contains(list_file) && !l.trim_start().starts_with('#'));
            let sources_shared = text
                .lines()
                .any(|l| l.contains(SHARED_SCRIPT) && !l.trim_start().starts_with('#'));
            assert!(
                reads_directly || sources_shared,
                "{runner} neither reads {list_file} nor sources {SHARED_SCRIPT}. \
                 The list has one source; a runner that only NAMES it and keeps \
                 its own copy is a second one."
            );

            let lines: Vec<&str> = text.lines().collect();
            let near: std::collections::BTreeSet<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, l)| l.to_lowercase().contains(tool))
                .flat_map(|(i, _)| i.saturating_sub(WINDOW)..=(i + WINDOW).min(lines.len() - 1))
                .collect();

            // If the gate were renamed or removed, every assertion below would
            // pass by examining nothing.
            assert!(
                !near.is_empty(),
                "{runner} no longer mentions {tool} at all -- either the gate was \
                 removed (drop it from LISTS here too) or it was renamed, and \
                 this check now examines nothing"
            );

            for n in near {
                let line = lines[n];
                // Comments are exempt, and only comments. A comment cannot hand
                // a stale list to a tool, and refusing prose that names three
                // trees would make this unsatisfiable for any file that explains
                // itself -- which every file here does, at length.
                if line.trim_start().starts_with('#') || line.contains(list_file) {
                    continue;
                }
                // Whole tokens, not substrings: `bench` occurs inside
                // `benchmarks.md`, so a line naming the two benchmark pages
                // scored three "entries" while restating nothing.
                // Quotes and `=` separate tokens as surely as a space does:
                // `CODESPELL_PATHS="src tests docs"` is three paths, and
                // splitting on whitespace alone saw `CODESPELL_PATHS="src` as
                // one unmatched token and scored it 2. Mutation caught that;
                // reading it did not.
                let normalised: String = line
                    .chars()
                    .map(|c| match c {
                        '"' | '\'' | '=' | '\\' | ',' | ';' | '(' | ')' => ' ',
                        other => other,
                    })
                    .collect();
                let hits = normalised
                    .split_whitespace()
                    .filter(|tok| paths.iter().any(|p| p == tok))
                    .count();
                assert!(
                    hits < 3,
                    "{runner}:{} restates {list_file} ({hits} of its entries on \
                     one line, inside the {tool} gate). Read the file instead:\n  {}",
                    n + 1,
                    line.trim()
                );
            }
        }
    }
    Ok(())
}

/// The vale version pin has ONE source, and the runners derive it.
///
/// The version is part of the check rather than a detail: Vale.Spelling
/// consults a vocabulary that resolves differently across binaries, so a run on
/// the wrong version is evidence about a different tool. `.githooks/pre-push`
/// says exactly that, and then carried `VALE_PIN='3.16.0'` as its own literal
/// while `scripts/preflight.sh` derived the same number from
/// `.github/workflows/quality.yml`. One of the three read the source and two
/// did not agree by construction.
///
/// A bump in CI would have left the hook comparing against a stale pin and
/// reporting NOT CHECKED for a correct binary -- a gate that turns itself off
/// and says so quietly, which is the shape the corpus and wasm gates were both
/// found in this week.
#[test]
fn the_vale_version_pin_has_one_source() -> Result<(), TestError> {
    const CI: &str = ".github/workflows/quality.yml";
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    let ci = std::fs::read_to_string(repo.join(CI))?;
    let pin = ci
        .lines()
        .find_map(|l| l.trim().strip_prefix("VALE_VERSION:"))
        .map(|v| v.trim().trim_matches('\'').to_string())
        .ok_or("quality.yml declares no VALE_VERSION — this gate now checks nothing")?;
    assert!(
        pin.split('.').all(|p| p.parse::<u32>().is_ok()),
        "{CI} VALE_VERSION is {pin:?}, which is not a version"
    );

    // The pin is derived in scripts/prose-gates.sh, which the hooks source.
    // It must genuinely read the workflow, or nothing does.
    const SHARED_SCRIPT: &str = "scripts/prose-gates.sh";
    let shared = std::fs::read_to_string(repo.join(SHARED_SCRIPT))
        .map_err(|e| format!("cannot read {SHARED_SCRIPT}: {e}"))?;
    // On a line that reads it. Mutation broke the derivation and this still
    // passed, because the path also appears in the comment explaining it --
    // `contains` proves the string is present, never that it is used.
    assert!(
        shared
            .lines()
            .any(|l| { l.contains(CI) && !l.trim_start().starts_with('#') && l.contains("grep") }),
        "{SHARED_SCRIPT} does not GREP {CI} for the vale version, and it is \
         where every hook now gets it. Naming the file in a comment is not \
         reading it."
    );

    for runner in [".githooks/pre-commit", "scripts/preflight.sh"] {
        let text = std::fs::read_to_string(repo.join(runner))
            .map_err(|e| format!("cannot read {runner}: {e}"))?;

        // Derived here, or derived by the script this sources. Either way the
        // literal must not appear: that is what "one source" means.
        assert!(
            text.contains(CI) || text.contains(SHARED_SCRIPT),
            "{runner} neither reads {CI} for the vale version nor sources \
             {SHARED_SCRIPT}. The pin has one source; a runner carrying its own \
             is a second one."
        );

        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with('#') || line.contains(CI) {
                continue;
            }
            assert!(
                !line.contains(&pin),
                "{runner}:{} hardcodes the vale version {pin}. Derive it from \
                 {CI} instead, as the other runner does:\n  {}",
                n + 1,
                line.trim()
            );
        }
    }
    Ok(())
}

/// No ratchet writes its expected value twice.
///
/// A ratchet carries a maintained count raised by hand as the repository grows,
/// and the idiom writes the number once as the assertion's expected value and
/// again in its own failure message. Raising one and not the other is a single
/// keystroke, produces no error, and leaves the gate telling whoever it fails
/// next to expect a number nobody expects.
///
/// Found three times in one day: the table-count ratchet, the packaging-path
/// ratchet, and `no_documentation_table_repeats_a_row`, where the value had
/// already been raised 159 -> 163 with the message still reading 159. It is the
/// defect the ratchets exist to catch -- a documented value drifting from what
/// produces it -- occurring inside the gates themselves, which is why finding it
/// by eye had not worked.
///
/// The checker is `scripts/check-ratchet-messages.py`, and it is the only
/// implementation: a Rust reimplementation would be a second rule that agrees
/// today and drifts tomorrow, which is the shape this whole area has spent the
/// week removing.
#[test]
fn no_ratchet_repeats_its_own_expected_value() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = repo.join("scripts/check-ratchet-messages.py");
    assert!(script.exists(), "missing {}", script.display());

    let out = std::process::Command::new("python3")
        .arg(&script)
        .current_dir(repo)
        .output()?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "a ratchet names its expected value in its own message.\n\
         Reproduce: python3 scripts/check-ratchet-messages.py\n\n{stdout}\n{stderr}"
    );

    // The checker reports what it read. A parser that stopped matching would
    // print a clean tree having examined nothing, which is the failure this
    // assertion -- and the checker's own floor -- exist to refuse.
    let scanned: u32 = stdout
        .split_whitespace()
        .skip_while(|w| *w != "checked")
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(
        scanned > 500,
        "the checker reported {scanned} assertions scanned, which is too few to \
         be the real tree -- it passed by reading almost nothing:\n{stdout}"
    );
    Ok(())
}

/// The prose gates resolve their tools in ONE place, and every runner uses it.
///
/// `vale` and `codespell` are each resolved the same way in more than one
/// runner: an env-var escape hatch (`VALE_BIN`, `CODESPELL_BIN`), a PATH
/// lookup, a version pin read from the workflow, and a skip-with-a-stated-
/// reason path that keeps a missing tool from reading as a pass. That is four
/// decisions, and every copy of them is a chance for one runner to be laxer
/// than another -- which is exactly what the path lists did before
/// `.config/vale-paths.txt` and `.config/codespell-paths.txt`.
///
/// It also blocked the fix for the gates' real problem. They ran only at
/// pre-push, so work that satisfied pre-commit met them at the push with the
/// commit already made, costing a full gate cycle each time. Adding them to
/// pre-commit by pasting the logic a third time would have bought that at the
/// price of the duplication above; `scripts/prose-gates.sh` is what makes the
/// third caller free.
#[test]
fn pushes_run_no_prose_gate() -> Result<(), TestError> {
    // Vale and codespell left the pre-push hook on 2026-12-02: the pre-commit
    // hook runs codespell, and CI's Docs job runs both on the exact tree. A
    // copy back in the hook would be the third runner this file once had.
    let hook = include_str!("../.githooks/pre-push");
    let code: Vec<&str> = hook
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter(|l| {
            l.contains("prose-gates.sh")
                || l.contains("prose_vale_run")
                || l.contains("prose_codespell_run")
        })
        .collect();
    assert!(
        code.is_empty(),
        "the pre-push hook runs a prose gate again: {code:?}"
    );
    Ok(())
}

#[test]
fn the_prose_gate_logic_has_one_source() -> Result<(), TestError> {
    const SHARED: &str = "scripts/prose-gates.sh";
    /// Every runner that must SOURCE the shared script rather than reimplement it.
    const RUNNERS: [&str; 2] = [".githooks/pre-commit", "scripts/preflight.sh"];
    /// Decisions that belong to the shared script alone.
    ///
    /// Resolution SYNTAX, not the env-var names. Every runner still tells a
    /// reader "point VALE_BIN at one" when the gate cannot run, and that advice
    /// is rendering, not resolution -- matching on the bare name rejected the
    /// printf that gives it.
    const TOOL_RESOLUTION: [&str; 4] = [
        "${VALE_BIN:-}",
        "${CODESPELL_BIN:-}",
        "command -v vale",
        "VALE_VERSION:",
    ];

    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let shared = std::fs::read_to_string(repo.join(SHARED)).map_err(|e| {
        format!("{SHARED} is missing ({e}); it is where the prose gates resolve their tools")
    })?;

    // Anti-vacuity: an empty stub would satisfy every assertion below.
    for needle in TOOL_RESOLUTION {
        assert!(
            shared.contains(needle),
            "{SHARED} does not mention {needle} -- the resolution it is supposed \
             to own has been moved back out, or this list is stale"
        );
    }

    for runner in RUNNERS {
        let text = std::fs::read_to_string(repo.join(runner))
            .map_err(|e| format!("cannot read {runner}: {e}"))?;

        // SOURCED, not mentioned. Mutation replaced the `.` line with a
        // hardcoded list and this passed, because the comment above it still
        // named the script.
        //
        // Two conditions rather than one literal `. path` line: scripts/
        // preflight.sh assigns the path to a variable first, so it can fall
        // back to a relative path when `git rev-parse` finds no repository,
        // and then sources the VARIABLE. Pinning the spelling of the source
        // line failed that file while it was entirely correct -- the same trap
        // the wasm gate hit, and the reason it pins `--target` and the triple
        // instead of a command string.
        let names_it = text
            .lines()
            .any(|l| !l.trim_start().starts_with('#') && l.contains(SHARED));
        let sources_something = text
            .lines()
            .any(|l| l.trim_start().starts_with(". ") && !l.trim_start().starts_with('#'));
        assert!(
            names_it && sources_something,
            "{runner} does not source {SHARED} in code (names it: {names_it}, \
             has a source line: {sources_something}). Naming it in a comment is \
             not using it. The prose gates run in the pre-commit hook and in \
             preflight, and resolve their tools in one place."
        );

        for needle in TOOL_RESOLUTION {
            for (n, line) in text.lines().enumerate() {
                if line.trim_start().starts_with('#') || line.contains(SHARED) {
                    continue;
                }
                assert!(
                    !line.contains(needle),
                    "{runner}:{} resolves the tool itself ({needle}). That \
                     decision belongs to {SHARED}:\n  {}",
                    n + 1,
                    line.trim()
                );
            }
        }
    }
    Ok(())
}

/// `llms.txt` and `llms-full.txt` are current with the pages they aggregate.
///
/// These two files had no gate at all. `site_internals_mirror_is_current`
/// compares `website/content/docs/internals` against `docs/internals` and stops
/// there, so the aggregate could drift from its own sources with every check
/// green — and did, through a full local hook and a green CI run.
///
/// The trap is which generator owns them. `build-site-pages.py` writes them
/// from ALL the published pages, `docs/internals/` included;
/// `build-site-internals.py` does not touch them. So editing an internals page
/// and running only the internals generator refreshes the mirror a gate DOES
/// check and leaves these two behind.
#[test]
fn llms_aggregates_are_current() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // pid and line, never a fixed path: two tests sharing one would race, and a
    // leftover from a killed run would be read as this run's output.
    let tmp =
        test_scratch::ScratchDir::new("sipnab-llms-").map_err(|e| format!("scratch dir: {e}"))?;

    // argv[2] keeps the generator off the committed files. Without it this
    // gate would OVERWRITE the very thing it is checking and always pass.
    let out = std::process::Command::new("python3")
        .arg(repo.join("scripts/build-site-pages.py"))
        .arg(tmp.join("pages"))
        .arg(tmp.join("static"))
        .current_dir(repo)
        .output()?;
    assert!(
        out.status.success(),
        "build-site-pages.py failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut stale = Vec::new();
    for name in ["llms.txt", "llms-full.txt"] {
        let fresh = std::fs::read_to_string(tmp.join("static").join(name))
            .map_err(|e| format!("the generator wrote no {name}: {e}"))?;
        let have =
            std::fs::read_to_string(repo.join("website/static").join(name)).unwrap_or_default();
        assert!(
            !fresh.is_empty(),
            "{name} generated EMPTY — an empty file would match an empty \
             committed one and this gate would pass on nothing"
        );
        if fresh != have {
            stale.push(name);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        stale.is_empty(),
        "website/static is stale — regenerate with \
         `python3 scripts/build-site-pages.py` and commit: {stale:?}"
    );
    Ok(())
}

/// Every function in the vCon modules carries its OWN doc comment.
///
/// Inserting a function immediately before an existing one splits that one's
/// doc block: the new function inherits documentation describing something
/// else, and the original is left with none. It happened four times in one
/// day's work on this module -- `Dialog::empty` took `Dialog::bare`'s docs,
/// `media_budget` took the first half of `export_vcon_selection`'s and left it
/// a dangling fragment, and twice more besides.
///
/// Clippy catches only the PUBLIC half of that, through `missing_docs`. A
/// private function that loses its documentation to a new neighbour is
/// invisible to it, and the new function looks documented because it is
/// wearing somebody else's comment.
///
/// The check is deliberately shallow: it asks whether a `fn` has any doc line
/// above it, not whether the words are right. A shallow check that fires on
/// the actual failure mode beats a clever one that cannot run.
#[test]
fn every_function_in_the_vcon_modules_has_its_own_doc_comment() -> Result<(), TestError> {
    // Modules where the vCon work concentrated, and where the splitting
    // actually happened. Not the whole tree: a gate that reports two hundred
    // pre-existing gaps is a gate somebody switches off.
    const MODULES: &[&str] = &["src/output/vcon.rs", "src/app/batch.rs"];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut undocumented: Vec<String> = Vec::new();
    let mut checked = 0usize;

    for module in MODULES {
        let text = std::fs::read_to_string(root.join(module))
            .map_err(|e| format!("read {module}: {e}"))?;
        let lines: Vec<&str> = text.lines().collect();
        let mut in_tests = false;

        for (n, line) in lines.iter().enumerate() {
            // The test module's helpers are exempt: they are read beside their
            // single call site, and requiring docs there would be noise.
            if line.trim_start().starts_with("mod tests") {
                in_tests = true;
            }
            if in_tests {
                continue;
            }
            let t = line.trim_start();
            let is_fn = (t.starts_with("fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("pub(crate) fn ")
                || t.starts_with("async fn "))
                && line.starts_with(['f', 'p', 'a']);
            if !is_fn {
                continue;
            }
            checked += 1;

            // Walk upward past attributes to whatever documents this item.
            let mut i = n;
            let mut documented = false;
            while i > 0 {
                i -= 1;
                let above = lines[i].trim_start();
                if above.starts_with("#[") || above.starts_with("#!") {
                    continue;
                }
                documented = above.starts_with("///") || above.starts_with("//!");
                break;
            }
            if !documented {
                let name = t.split('(').next().unwrap_or(t);
                undocumented.push(format!("{module}:{}: {name}", n + 1));
            }
        }
    }

    assert!(
        checked > 40,
        "the fn scan matched only {checked} functions, so it is checking far \
         less than these modules contain and would pass on an empty file"
    );
    assert!(
        undocumented.is_empty(),
        "these functions carry no doc comment of their own. The usual cause is \
         an insertion between an existing doc block and the item it described, \
         which leaves the newcomer wearing those docs and the original with \
         none:\n  {}",
        undocumented.join("\n  ")
    );
    Ok(())
}

/// A doc comment block is never separated from its item by a blank line.
///
/// The other half of the same defect. Removing a function that sat between a
/// doc block and its neighbour leaves the block orphaned -- attached to
/// nothing, describing something deleted. That happened when
/// `apply_deny_filter` came out: its documentation stayed behind, explaining
/// why `streams` is filtered alongside `dialogs`, with no function under it.
///
/// Clippy sees an orphaned block only as `empty_line_after_doc_comments`, and
/// only sometimes. This is the shape stated directly.
#[test]
fn no_doc_comment_block_is_orphaned_from_its_item() -> Result<(), TestError> {
    const MODULES: &[&str] = &["src/output/vcon.rs", "src/app/batch.rs"];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut orphaned: Vec<String> = Vec::new();
    let mut blocks = 0usize;

    for module in MODULES {
        let text = std::fs::read_to_string(root.join(module))
            .map_err(|e| format!("read {module}: {e}"))?;
        let lines: Vec<&str> = text.lines().collect();

        for (n, line) in lines.iter().enumerate() {
            if !line.trim_start().starts_with("///") {
                continue;
            }
            // Only the LAST line of a block matters: what follows it is what
            // the block documents.
            let next = lines.get(n + 1).map(|l| l.trim()).unwrap_or("");
            if next.starts_with("///") {
                continue;
            }
            blocks += 1;
            if next.is_empty() {
                orphaned.push(format!("{module}:{}", n + 1));
            }
        }
    }

    assert!(
        blocks > 40,
        "matched only {blocks} doc blocks, so this gate is reading almost \
         nothing and would pass on a file with no comments at all"
    );
    assert!(
        orphaned.is_empty(),
        "a doc comment block is followed by a blank line, so it documents \
         nothing. The usual cause is removing the function that sat beneath \
         it:\n  {}",
        orphaned.join("\n  ")
    );
    Ok(())
}

/// Every ratchet constant records why it moved, naming the value it moved to.
///
/// Four ratchets moved in one day's work -- markdown files 170 -> 172 -> 175,
/// tables 672 -> 692, the docs-page walk 49 -> 50, wiki links 501 -> 502. Each
/// one is a number somebody will raise again, and a raise with no attribution
/// is indistinguishable from a raise that papered over a real regression: the
/// gate's own message says "FEWER means the sweep stopped reading part of the
/// tree", and the only thing separating a legitimate bump from hiding that is
/// a sentence saying which files account for the difference.
///
/// The existing constants all carry that sentence. This makes it a rule rather
/// than a habit.
#[test]
fn every_ratchet_constant_records_the_value_it_moved_to() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let re = regex::Regex::new(r"(?m)^\s*const (EXPECTED_[A-Z_]+): usize = (\d+);")?;

    let mut checked = 0usize;
    let mut unattributed: Vec<String> = Vec::new();

    for file in ["tests/docs_drift_test.rs", "tests/link_integrity_test.rs"] {
        let text =
            std::fs::read_to_string(root.join(file)).map_err(|e| format!("read {file}: {e}"))?;
        let lines: Vec<&str> = text.lines().collect();

        for (n, line) in lines.iter().enumerate() {
            let Some(cap) = re.captures(line) else {
                continue;
            };
            let (name, value) = (&cap[1], &cap[2]);
            checked += 1;

            // The comment block immediately above must mention the new value.
            // Walking up rather than looking at one line: these constants
            // carry several releases of history, newest last.
            let mut mentions = false;
            let mut i = n;
            while i > 0 {
                i -= 1;
                let above = lines[i].trim_start();
                if !above.starts_with("//") {
                    break;
                }
                if above.contains(value) {
                    mentions = true;
                    break;
                }
            }
            if !mentions {
                unattributed.push(format!("{file}:{}: {name} = {value}", n + 1));
            }
        }
    }

    assert!(
        checked >= 4,
        "matched only {checked} ratchet constants; the naming convention \
         changed and this gate is reading almost nothing"
    );
    assert!(
        unattributed.is_empty(),
        "these ratchets moved without a comment naming the value they moved \
         to. Attribute the delta per file before raising one -- a number that \
         moved for reasons nobody wrote down cannot be told apart from one \
         that hid a regression:\n  {}",
        unattributed.join("\n  ")
    );
    Ok(())
}

/// No gate in this tree treats an empty scan as a pass.
///
/// The defect class behind more of one day's mistakes than any single bug: a
/// check whose FAILURE and whose INABILITY TO RUN look identical. A spelling
/// probe placed in an untracked file, which the gate reads from `git ls-files`
/// and therefore never saw. A mutation that did not compile, so the test binary
/// never built and the survivor looked like a passing test. A site monitor
/// grepping for `href="/notes/"` against HTML that escapes every slash, which
/// reported zero notes whatever was published.
///
/// Every scanning gate here already answers it the same way: count what you
/// looked at, and refuse to pass on zero. This asserts the convention holds, so
/// the next scanning gate cannot quietly skip it.
#[test]
fn every_scanning_gate_refuses_to_pass_on_an_empty_scan() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // Gates that walk a corpus: each must assert a floor on what it examined.
    const SCANNERS: &[(&str, &str)] = &[
        ("tests/docs_drift_test.rs", "checked"),
        ("tests/docs_drift_test.rs", "scanned"),
        ("tests/docs_drift_test.rs", "blocks"),
        ("tests/link_integrity_test.rs", "checked"),
    ];

    let mut proven = 0usize;
    for (file, counter) in SCANNERS {
        let text =
            std::fs::read_to_string(root.join(file)).map_err(|e| format!("read {file}: {e}"))?;
        // A counter is only meaningful if something bounds it below. Two
        // spellings qualify, and the second is the stronger one: an exact
        // `assert_eq!(counter, EXPECTED_N)` pins the corpus size rather than
        // merely refusing zero. The first draft of this gate recognized only
        // the floor form and reported a gate using the stricter one as
        // unguarded -- a check that is wrong about what counts as a check.
        let floor = regex::Regex::new(&format!(r"assert!\(\s*{counter}\s*>=?\s*\d+"))?;
        let exact = regex::Regex::new(&format!(r"assert_eq!\(\s*\n?\s*{counter},"))?;
        if floor.is_match(&text) || exact.is_match(&text) {
            proven += 1;
        }
    }

    assert_eq!(
        proven,
        SCANNERS.len(),
        "a scanning gate counts what it examined but never asserts a floor on \
         that count, so an empty corpus reads as a clean pass. Every entry in \
         SCANNERS must have an `assert!(<counter> > N, ...)` beside its loop."
    );
    Ok(())
}

/// Every refusal in `pre-push` sits inside a marked gate.
///
/// `documented_pre_push_gate_count_matches_the_hook` counts `# -- Hard gate`
/// markers and compares that number against three documents. It cannot see a
/// step that has no marker: one added without it leaves the count low, the
/// prose right, and the new gate invisible to the check meant to keep them in
/// step. The site build shipped exactly that way -- ten gates, a count of
/// nine, and three documents I had just corrected to "ten" turning CI red.
///
/// The invariant is containment, not a one-to-one count. A single gate refuses
/// for several distinct reasons: the feature-combo gate blocks for a bad combo
/// AND for a broken wasm build, and the tag gate blocks for a red run AND for
/// no runs at all. Counting `Push blocked` lines and expecting one per marker
/// was this test's first draft, and it reported the hook as broken when the
/// hook was right.
#[test]
fn every_refusal_in_pre_push_sits_inside_a_marked_gate() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let hook = std::fs::read_to_string(root.join(".githooks/pre-push"))?;

    let first_marker = hook
        .find("\n# -- Hard gate")
        .ok_or("pre-push has no `# -- Hard gate` markers at all")?;

    let markers = hook.matches("\n# -- Hard gate").count();
    let refusals = hook.matches("Push blocked").count();
    assert!(
        markers >= 5 && refusals >= markers,
        "found {markers} markers and {refusals} refusals -- one of these \
         shapes changed, and this gate is comparing nothing to nothing"
    );

    // Anything that can block before the first marker is a gate the count
    // cannot see.
    let orphans = hook[..first_marker].matches("Push blocked").count();
    assert_eq!(
        orphans, 0,
        "pre-push refuses a push {orphans} time(s) before its first \
         `# -- Hard gate` marker, so those gates are invisible to the count \
         the documents are checked against"
    );
    Ok(())
}

/// The spelling table covers every count the hook can currently reach.
///
/// `documented_pre_push_gate_count_matches_the_hook` panics with "no spelling
/// for N gates" rather than failing quietly, which is right — but it means
/// adding an eleventh gate turns a documentation check into a panic about a
/// missing match arm, several minutes into a CI run. Cheaper to say so here.
#[test]
fn the_gate_count_spelling_table_covers_one_more_than_today() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let hook = std::fs::read_to_string(root.join(".githooks/pre-push"))?;
    let gates = hook.matches("\n# -- Hard gate").count();

    let test_src = std::fs::read_to_string(root.join("tests/docs_drift_test.rs"))?;
    // The arm for the NEXT gate must already exist, so adding one is a doc
    // edit rather than a panic.
    let next = gates + 1;
    let spellings = [
        (4, "four"),
        (5, "five"),
        (6, "six"),
        (7, "seven"),
        (8, "eight"),
        (9, "nine"),
        (10, "ten"),
        (11, "eleven"),
        (12, "twelve"),
        (13, "thirteen"),
        (14, "fourteen"),
        (15, "fifteen"),
        (16, "sixteen"),
        (17, "seventeen"),
        (18, "eighteen"),
        (19, "nineteen"),
    ];
    let want = spellings
        .iter()
        .find(|(n, _)| *n == next)
        .map(|(_, s)| *s)
        .ok_or_else(|| format!("extend this table past {next}"))?;

    assert!(
        test_src.contains(&format!("=> \"{want}\"")),
        "pre-push has {gates} hard gates, so the next one makes {next}, and \
         the spelling table in \
         `documented_pre_push_gate_count_matches_the_hook` has no arm for \
         {next} (\"{want}\"). Adding a gate would panic there instead of \
         reporting a documentation mismatch."
    );
    Ok(())
}

/// Every `FOREIGN_FLAGS` entry still describes a document that carries it.
///
/// The list exempts a flag name from `readme_long_flags_exist_in_cli`, scoped
/// to the pages that legitimately show another tool's command line -- cargo's
/// `--release`, curl's `--data-binary`, rtpengine's `--listen-ng`. Every entry
/// is a hole in that gate, deliberately cut.
///
/// A hole outlives the text that justified it. Reword the paragraph, move the
/// example to another page, drop the command entirely, and the exemption stays
/// -- so a real sipnab flag with the same name could later be documented,
/// never implemented, and pass. Entries are cheap to add under deadline; this
/// is what makes them cost something to keep.
#[test]
fn no_foreign_flag_exemption_outlives_the_text_it_was_cut_for() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut stale: Vec<String> = Vec::new();
    let mut checked = 0usize;

    for (flag, scopes) in FOREIGN_FLAGS {
        for scope in *scopes {
            checked += 1;
            let path = root.join(scope);
            let Ok(text) = std::fs::read_to_string(&path) else {
                stale.push(format!("{scope}: file does not exist (exempts --{flag})"));
                continue;
            };
            if !text.contains(&format!("--{flag}")) {
                stale.push(format!("{scope}: no longer mentions --{flag}"));
            }
        }
    }

    assert!(
        checked >= 20,
        "walked only {checked} FOREIGN_FLAGS scopes -- the list shrank or its \
         shape changed, and this gate is checking almost nothing"
    );
    assert!(
        stale.is_empty(),
        "these FOREIGN_FLAGS exemptions no longer cover any text, so they are \
         holes in `readme_long_flags_exist_in_cli` protecting nothing:\n  {}",
        stale.join("\n  ")
    );
    Ok(())
}

/// A foreign-flag exemption never names a flag sipnab actually has.
///
/// The opposite rot, and the more dangerous one. If sipnab later grows a flag
/// whose name is already exempted for some page -- `--force`, `--output-dir`,
/// `--interface` are all plausible -- then that page can document it wrongly
/// and the gate stays silent, because the name is on the exemption list.
#[test]
fn no_foreign_flag_exemption_shadows_a_real_sipnab_flag() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cli = std::fs::read_to_string(root.join("src/cli.rs"))?;

    let mut shadowed: Vec<&str> = Vec::new();
    for (flag, _) in FOREIGN_FLAGS {
        if cli.contains(&format!("long = \"{flag}\"")) {
            shadowed.push(flag);
        }
    }

    assert!(
        !FOREIGN_FLAGS.is_empty(),
        "FOREIGN_FLAGS is empty -- this gate is asserting nothing"
    );
    assert!(
        shadowed.is_empty(),
        "these names are exempted as another tool's flags AND exist in \
         src/cli.rs as sipnab's own: {shadowed:?}. While the exemption stands, \
         a page can document sipnab's version of the flag incorrectly and \
         `readme_long_flags_exist_in_cli` will not notice."
    );
    Ok(())
}

/// Every `NOT CHECKED` in `pre-push` tells the operator what to do about it.
///
/// The hook reports a missing tool as `NOT CHECKED` rather than passing, which
/// is the right half of the rule: a gate that goes quiet when its tool is
/// absent claims a safety it is not providing. The other half is that the
/// operator now has a yellow line and a decision to make, and no basis for
/// making it — is this covered elsewhere, or did I just push unchecked?
///
/// Vale and codespell answer it ("CI runs it and it blocks", plus the install
/// line). The wasm target answers it. The feature-matrix and non-Linux
/// branches did NOT: they said a script was missing and stopped, so the one
/// message that admits a gap gave no way to close it.
///
/// Checked structurally rather than by wording, because the useful sentence
/// varies: sometimes it is an install command, sometimes it is which CI job
/// still covers you.
/// The `NOT CHECKED` announcements of a hook that name no next step, and how
/// many announcements it read.
fn silent_not_checked(hook: &str) -> (usize, Vec<String>) {
    let lines: Vec<&str> = hook.lines().collect();
    let mut silent: Vec<String> = Vec::new();
    let mut announcements = 0usize;

    for (n, line) in lines.iter().enumerate() {
        // The ANNOUNCEMENT, not the comments explaining the convention: only a
        // printf actually reaches an operator.
        if !(line.contains("NOT CHECKED") && line.contains("printf")) {
            continue;
        }
        announcements += 1;

        // The remedy must sit INSIDE the same branch. Scanning a fixed window
        // instead let the `else` arm's own progress line count as the remedy —
        // it happens to contain "CI" — so deleting the real remedy left this
        // test passing. Stop at the branch boundary.
        let follows_up = lines
            .iter()
            .skip(n + 1)
            .take_while(|l| {
                let t = l.trim();
                !(t == "else" || t == "fi" || t.starts_with("elif"))
            })
            .any(|l| l.contains("printf") && l.contains("'    "));
        if !follows_up {
            silent.push(format!("{}: {}", n + 1, line.trim()));
        }
    }
    (announcements, silent)
}

#[test]
fn every_not_checked_branch_in_pre_push_says_what_to_do() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let hook = std::fs::read_to_string(root.join(".githooks/pre-push"))?;
    // Since 2026-12-02 the hook has no optional-tool gate (Vale, codespell,
    // zola, YANG, tmux and the non-Linux check went to CI), so it may print
    // no `NOT CHECKED` at all; any it prints must still say what to do.
    let (_announcements, silent) = silent_not_checked(&hook);
    assert!(
        silent.is_empty(),
        "these `NOT CHECKED` branches leave the operator with a warning and no \
         next step. Say which CI job still covers it, or how to install the \
         tool:\n  {}",
        silent.join("\n  ")
    );
    Ok(())
}

/// The scan finds a silent announcement and passes one with a remedy, so a
/// hook with none to read cannot pass it vacuously.
#[test]
fn the_not_checked_scan_tells_a_silent_branch_from_one_with_a_remedy() -> Result<(), TestError> {
    let silent = "if x; then\n\tprintf '  tool ... NOT CHECKED -- absent\\n'\nfi\n";
    let helped = "if x; then\n\tprintf '  tool ... NOT CHECKED -- absent\\n'\n\tprintf '    CI runs it.\\n'\nfi\n";
    assert_eq!(
        silent_not_checked(silent).0,
        1,
        "the scan did not read the announcement"
    );
    assert_eq!(
        silent_not_checked(silent).1.len(),
        1,
        "a branch with no remedy passed"
    );
    assert_eq!(
        silent_not_checked(helped),
        (1, Vec::new()),
        "a branch with a remedy failed"
    );
    Ok(())
}

/// The OpenSIPS and Kamailio guides tell a reader on a freshly booted machine
/// what the dpkg lock error means and what to do.
///
/// A fresh Debian 13 VM, 39 minutes after boot, failed a guide's first
/// `apt-get install` with this error: the system's own timer-driven apt run
/// held the lock. Reproduced on Ubuntu 24.04 on 2026-10-06 by holding
/// `/var/lib/dpkg/lock-frontend` with `fcntl` as root and running
/// `apt-get install -y coreutils`: apt printed `E: Could not get lock
/// /var/lib/dpkg/lock-frontend. It is held by process <pid> (python3)` and
/// exited 100, and the same command run after the holder finished exited 0.
/// The quoted text must stay apt's own words, so a reader can match it.
#[test]
fn guides_explain_the_dpkg_lock_error_in_apts_own_words() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for guide in ["docs/opensips.md", "docs/kamailio.md"] {
        let text = std::fs::read_to_string(root.join(guide))?;
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains("Could not get lock /var/lib/dpkg/lock-frontend. It is held by process"),
            "{guide} no longer quotes apt's lock error"
        );
        assert!(
            flat.contains("Wait for it to finish, then run the block again."),
            "{guide} no longer says what to do about it"
        );
    }
    Ok(())
}

/// The English word for a small count, as the MCP reference spells counts.
#[cfg(feature = "mcp")]
fn count_word(n: usize) -> Option<&'static str> {
    [
        "Zero",
        "One",
        "Two",
        "Three",
        "Four",
        "Five",
        "Six",
        "Seven",
        "Eight",
        "Nine",
        "Ten",
        "Eleven",
        "Twelve",
        "Thirteen",
        "Fourteen",
        "Fifteen",
        "Sixteen",
        "Seventeen",
        "Eighteen",
        "Nineteen",
        "Twenty",
        "Twenty-one",
        "Twenty-two",
        "Twenty-three",
        "Twenty-four",
        "Twenty-five",
        "Twenty-six",
        "Twenty-seven",
        "Twenty-eight",
        "Twenty-nine",
        "Thirty",
    ]
    .get(n)
    .copied()
}

/// Backticked spans in `text`.
#[cfg(feature = "mcp")]
fn backticked(text: &str) -> Vec<&str> {
    text.split('`')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s)
        .collect()
}

/// The MCP reference's paragraph on source-independent tools names exactly
/// `SOURCE_INDEPENDENT_TOOLS`, and its counts are that list's counts.
///
/// The paragraph said "Seventeen" and named eighteen: it carried
/// `actions_revert`, which the code's list does not hold, so a reader was told
/// a tool omits `source_exhausted` when the code makes no such exception.
#[cfg(feature = "mcp")]
#[test]
fn the_source_independent_paragraph_names_the_codes_list() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("docs/mcp-tools.md"))?;
    let lead = " tools are the exception, because their answer cannot move with";
    let at = text
        .find(lead)
        .ok_or("the source-independent paragraph is on the page")?;
    let start = text[..at].rfind("\n\n").map_or(0, |p| p + 2);
    let end = text[at..].find("\n\n").map_or(text.len(), |p| at + p);
    let para = &text[start..end];
    let code = sipnab::mcp::completeness::SOURCE_INDEPENDENT_TOOLS;

    let named: BTreeSet<&str> = backticked(para).into_iter().collect();
    let want: BTreeSet<&str> = code.iter().copied().collect();
    assert_eq!(
        named, want,
        "docs/mcp-tools.md names a different set of source-independent tools \
         than src/mcp/completeness.rs SOURCE_INDEPENDENT_TOOLS"
    );
    let total = count_word(code.len()).ok_or("a count the table spells")?;
    assert!(
        para.starts_with(&format!("{total}{lead}")),
        "the paragraph should open with {total:?}: {para}"
    );

    // The two halves: tools that read something else, and tools that ask
    // another process. Each half's count word matches the names in it.
    let split = para
        .find("The other ")
        .ok_or("the paragraph has its second half")?;
    let (first, second) = para.split_at(split);
    let first_names = backticked(first).len();
    let second_names = backticked(second).len();
    let first_word = count_word(first_names).ok_or("first count")?;
    let second_word = count_word(second_names)
        .ok_or("second count")?
        .to_lowercase();
    assert!(
        first.contains(&format!(
            "{first_word} read something other than the capture store"
        )),
        "the first half names {first_names}: {first}"
    );
    assert!(
        second.starts_with(&format!("The other {second_word} ask another process")),
        "the second half names {second_names}: {second}"
    );
    Ok(())
}

/// The MCP reference documents every prompt, with the tools it calls and the
/// bundles those tools need, derived from `sipnab::mcp::prompts`.
#[cfg(feature = "mcp")]
#[test]
fn every_prompt_is_documented_with_its_tools_and_bundles() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // The prompts are documented on the reference's index page, not on a
    // bundle page: a prompt calls tools from several bundles.
    let text = std::fs::read_to_string(root.join(mcp_reference::INDEX))?;
    let at = text
        .find("\n## Prompts\n")
        .ok_or("docs/mcp-tools.md has a `## Prompts` section")?;
    let body = &text[at + 1..];
    let end = body[4..].find("\n#").map_or(body.len(), |p| p + 4);
    let section = &body[..end];
    let rows: Vec<&str> = section.lines().filter(|l| l.starts_with("| `")).collect();
    let workflows = sipnab::mcp::prompts::all();
    assert_eq!(
        rows.len(),
        workflows.len(),
        "one table row per prompt: {rows:#?}"
    );
    for w in workflows {
        let row = rows
            .iter()
            .find(|r| r.starts_with(&format!("| `{}` |", w.name)))
            .ok_or(format!("no row for prompt {}", w.name))?;
        let cells: Vec<&str> = row.split(" | ").collect();
        let tools_cell = cells.get(2).ok_or(format!("{}: a tools cell", w.name))?;
        let bundles_cell = cells.get(3).ok_or(format!("{}: a bundles cell", w.name))?;
        let needs = w.needs();
        assert_eq!(
            backticked(tools_cell),
            needs,
            "{}: the tools column lists the tools the prompt calls, in order",
            w.name
        );
        assert_eq!(
            backticked(bundles_cell),
            sipnab::mcp::prompts::bundles_holding(&needs),
            "{}: the bundles column lists the bundles those tools are in",
            w.name
        );
    }
    Ok(())
}

/// A SIP INVITE carrying `body`, with `content_type` when given, parsed the
/// way a capture's message is.
fn sdp_rule_invite(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<sipnab::sip::SipMessage, TestError> {
    let mut raw = String::from(
        "INVITE sip:b@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-sdp-rule\r\n\
         From: <sip:a@example.com>;tag=1\r\n\
         To: <sip:b@example.com>\r\n\
         Call-ID: sdp-rule@example.com\r\n\
         CSeq: 1 INVITE\r\n",
    )
    .into_bytes();
    if let Some(ct) = content_type {
        raw.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
    }
    raw.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    raw.extend_from_slice(body);
    let addr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    Ok(sipnab::sip::parser::parse_sip(
        &raw,
        chrono::Utc::now(),
        addr,
        addr,
        5060,
        5060,
        sipnab::capture::parse::TransportProto::Udp,
    )?)
}

/// `docs/output-formats.md` says which messages are marked `(SDP)`. The
/// paragraph names every case `SipMessage::carries_sdp` accepts, and each case
/// it names is one the code accepts: an `application/sdp` body, a
/// `multipart/*` body with an `application/sdp` part, and a body with no
/// `Content-Type` that starts `v=`; and that an empty or blank body is none.
#[test]
fn output_formats_names_every_case_of_the_sdp_rule() -> Result<(), TestError> {
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/output-formats.md"
    ))?;
    let start = page
        .find("A message that carries SDP has")
        .ok_or("output-formats.md has no paragraph on the (SDP) mark")?;
    let end = page[start..].find("\n\n").map_or(page.len(), |e| start + e);
    let paragraph = &page[start..end];
    for case in [
        "`application/sdp`",
        "`multipart/*`",
        "no `Content-Type`",
        "`v=`",
        "empty or blank body",
    ] {
        assert!(
            paragraph.contains(case),
            "the paragraph on the (SDP) mark does not name {case}:\n{paragraph}"
        );
    }

    let sdp: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\n\
                       t=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
    let mut multipart = b"--B\r\nContent-Type: application/sdp\r\n\r\n".to_vec();
    multipart.extend_from_slice(sdp);
    multipart.extend_from_slice(b"\r\n--B--\r\n");
    for (content_type, body) in [
        (Some("application/sdp"), sdp),
        (Some("multipart/mixed;boundary=B"), &multipart[..]),
        (None, sdp),
    ] {
        let msg = sdp_rule_invite(content_type, body)?;
        assert_eq!(msg.label(), "INVITE (SDP)", "{content_type:?}");
    }
    // Negative control: a body declared as another type is that type.
    assert_eq!(sdp_rule_invite(Some("text/plain"), sdp)?.label(), "INVITE");
    // An empty or blank body is no session description, whatever its type.
    assert_eq!(
        sdp_rule_invite(Some("application/sdp"), b"")?.label(),
        "INVITE",
        "an empty application/sdp body is no session description"
    );
    assert_eq!(
        sdp_rule_invite(Some("application/sdp"), b"\r\n")?.label(),
        "INVITE",
        "a blank application/sdp body is no session description"
    );
    Ok(())
}

/// Every dead-link pass that excludes this repository's own GitHub URLs
/// excludes both forms the docs use: `blob/` for a page and `raw/` for a
/// download.
///
/// A file added on a branch 404s at either URL until the branch merges, which
/// is after the pass has to succeed, and `repo_paths_in_docs_are_clickable`
/// requires the link. The Markdown pass excluded `(blob|raw)` while the
/// built-site pass excluded `blob` alone, so the guide's `raw/main` link to a
/// capture added in the same pull request (#622) failed the built-site pass.
/// `dev_docs_drift_test::linked_code_targets_exist` and `doc_link_hygiene_test`
/// still check those targets against the working tree.
#[test]
fn every_dead_link_pass_excludes_both_own_url_forms() -> Result<(), TestError> {
    const WORKFLOW: &str = ".github/workflows/quality.yml";
    const OWN: &str = r"--exclude '^https://github\.com/NormB/sipnab/";
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(repo.join(WORKFLOW))
        .map_err(|e| format!("cannot read {WORKFLOW}: {e}"))?;
    let excludes: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with(OWN))
        .collect();
    assert!(
        excludes.len() >= 2,
        "{WORKFLOW} has {} exclusion(s) of this repository's URLs, fewer than \
         the two dead-link passes: {excludes:?}",
        excludes.len()
    );
    for line in excludes {
        let rest = line.strip_prefix(OWN).unwrap_or(line);
        assert!(
            rest.starts_with("(blob|raw)/"),
            "{WORKFLOW}: `{line}` must exclude both `blob/` and `raw/`, written \
             `(blob|raw)/`, as the other dead-link pass does"
        );
    }
    Ok(())
}
