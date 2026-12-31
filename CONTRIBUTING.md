# Contributing to sipnab

## Orientation

Start with [docs/internals/code-map.md](docs/internals/code-map.md). It has the module
map, the data flow, and the "where to add things" table.

Then read the **[developer index](docs/internals/README.md)**. It is the
reading order for everything below the codemap:

- the SIP/RTP [domain primer](docs/internals/domain-primer.md),
- the [subsystem guide](docs/internals/subsystem-guide.md) (one packet, wire
  to screen),
- the [invariants](docs/internals/invariants.md) that must not break,
- the [test tiers](docs/internals/testing.md),
- ordered [walkthroughs](docs/internals/walkthroughs.md) for common changes,
- [build/CI/release](docs/internals/build-ci-release.md).

The threading topology and lock discipline live in
[docs/internals/threading.md](docs/internals/threading.md).

By participating in this project you agree to abide by the
[Code of Conduct](CODE_OF_CONDUCT.md).

[GOVERNANCE.md](GOVERNANCE.md) says who holds which role, how someone becomes
a committer and how the project makes decisions.

[AI_POLICY.md](AI_POLICY.md) says how AI coding agents take part in the project
and who is responsible for their work.

## Your first change

- The
  [`good first issue` list](https://github.com/NormB/sipnab/labels/good%20first%20issue)
  holds issues a maintainer has marked as small and self-contained.
- A starter issue says what to change, where in the code, how to test it and
  what a reviewer checks. The
  [starter task form](.github/ISSUE_TEMPLATE/starter_task.yml)
  (`.github/ISSUE_TEMPLATE/starter_task.yml`) asks for those four things.
- Comment on the issue before you start, so two people do not make the same
  change.
- Then follow [Pull request process](#pull-request-process).

## Contributor license agreement

The project retired the [Contributor License Agreement](CLA.md). It no longer
collects signatures, and no check asks for one. Sign off your commits instead,
as [Signing off commits](#signing-off-commits) describes.
[MAINTAINERS.md](MAINTAINERS.md#the-contributor-agreement) says what changed.

## Signing off commits

Every commit of a pull request carries a
[Developer Certificate of Origin](https://developercertificate.org/) (DCO)
sign-off, and branch protection on `main` requires the `DCO` check that reads
it.

**What a sign-off is.** It is one line at the end of the commit message, with
your name and the author email of the commit, which must be your GitHub
noreply address:

```text
Signed-off-by: Your Name <your GitHub noreply address>
```

By adding it you state that you have the right to submit the change under the
project's license, as the DCO text says. The line stays in the history of
`main` for anyone to read, so it names GitHub's alias for you, never a
personal mailbox. The `DCO` check refuses a sign-off that names any other
address.

No other trailer carries an email address. A commit carries an address only
in its author and committer fields. The `commit-msg` hook and CI refuse a
trailer that names any address except a GitHub noreply alias, a reserved one
such as `example.com` included (class I in
[Never publish a machine, an account, or a network](#never-publish-a-machine-an-account-or-a-network)).
Name a co-author or a reviewer by name alone, or by the person's noreply
alias.

**Before you start.**

- On GitHub, open Settings, then Emails. Turn on "Keep my email addresses
  private" and copy the noreply address the page shows: `ID+login` followed
  by `@users.noreply.github.com`.
- In your clone, run `git config user.email` with that address, so git
  writes it as the author email and into the sign-off.

**How to add it.**

- `git commit -s` adds the line for you, from `user.name` and `user.email`.
- To sign off every commit already on your branch, run
  `git rebase --signoff origin/main`, then push again. If those commits carry
  another author email, also run
  `git rebase --exec 'git commit --amend --no-edit --reset-author' origin/main`
  first, after setting `user.email`.
- The `commit-msg` hook warns, without refusing the commit, when your author
  email is not a noreply address or the message has no sign-off that names it.

**Verify.** `git log -1` shows the noreply address on the `Author:` line, and
the message ends with the `Signed-off-by:` line naming that address. On the
pull request, the `DCO` check passes.

**What checks it.** The `DCO` job in `.github/workflows/pr-text.yml` runs
`scripts/check-dco.py` on every commit of a pull request, merge commits
included. The line must name a name and the author email of the commit, and
that email must be a GitHub noreply address. Two kinds of commits need no
sign-off:

- a commit by a GitHub bot account, such as Dependabot, when GitHub has
  verified its signature.
- a commit that the repository owner authored and committed, when GitHub has
  verified its signature. The owner holds the rights to that work already.

**Troubleshoot.** Each failing commit has one line in the `DCO` check's log:

- `no Signed-off-by line`: sign the commit off as above.
- `the author email is not a GitHub noreply address`: set `user.email`, reset
  the author of the commit and sign it off again, as above.
- `no Signed-off-by line names the author email`: the line names another
  address, has no name, or has text after the address. Sign off again with
  `git commit --amend -s` or `git rebase --signoff origin/main`.

## Prerequisites

- Rust 1.99+ (edition 2024)
- libpcap headers
  - macOS: `xcode-select --install`
  - Debian/Ubuntu: `apt install libpcap-dev`
  - Fedora/RHEL: `dnf install libpcap-devel`
- For fuzzing only: a nightly toolchain and `cargo-fuzz`
  (`rustup toolchain install nightly && cargo install cargo-fuzz`).

## Build from source

```bash
# Run all of these, in order.
git clone https://github.com/NormB/sipnab.git
cd sipnab
cargo build
```

## Running tests

The default feature set, which is the fast pass:

```bash
cargo test
```

Every feature-gated path, which is what CI gates on. The default build
(`native`, `tui`, `audio`, `metrics`) leaves out every other feature, among
them `tls`, `hep`, `api`, `mcp`, `vcon` and `wasm`, so their tests do not run
above:

```bash
cargo test --all-features
```

These commands run:

- the unit tests,
- the integration tests,
- the **property tests** (`tests/property_test.rs`, proptest). They cover
  SIP/SDP build→parse round-trips and the filter-DSL total-function invariant.
- the always-on smoke-fuzz gate (`tests/smoke_fuzz_test.rs`, no nightly
  needed).

The TUI has three test tiers:

- insta snapshots,
- headless state-machine tests,
- a PTY end-to-end suite.

See [docs/internals/tui-testing.md](docs/internals/tui-testing.md). It
includes the `cargo insta test --accept` flow for updating snapshots.

## Fuzzing

The `fuzz/` crate holds 28 libFuzzer targets (nightly + `cargo-fuzz`).

Run one from the repository root against its seed corpus.

- `cargo-fuzz` passes the corpus argument to the fuzz binary verbatim.
- It never changes its directory.
- So from `fuzz/`, the argument resolves to `fuzz/fuzz/corpus/sip_parser`.
- Then libFuzzer exits with `ERROR: The required directory
  "fuzz/corpus/sip_parser" does not exist` before it fuzzes anything.

```bash
cargo +nightly fuzz run fuzz_sip_parser fuzz/corpus/sip_parser
```

- CI compile-checks every target on each push (`fuzz-check`).
- The `.github/workflows/fuzz.yml` workflow runs the full 28-target matrix:
  - weekly (Mondays 05:17 UTC),
  - and on demand (`gh workflow run Fuzz -f max_total_time=300`).
- Crash/timeout reproducers land in `fuzz/artifacts/` (git-ignored). CI
  uploads them as artifacts.
- Minimize one into `fuzz/corpus/<parser>/` to turn it into a regression seed.

## Running benchmarks

```bash
cargo bench --profile profiling
```

Plain `cargo bench` builds: the release profile and the bench units both
unwind. `--profile profiling` adds full symbols, for running a benchmark
under a profiler.

The profiling profile is release codegen with `panic = "unwind"`.

## Git hooks

This repo ships hooks in `.githooks/`. Enable them once per clone:

```bash
git config core.hooksPath .githooks
```

In each new clone or worktree, install the cargo-nextest version
`.config/nextest.toml` pins. The pre-commit hook runs its source gates with
it:

```bash
cargo install cargo-nextest --locked --version <the pinned version>
```

The pre-commit hook checks it before anything else. A missing or other
version stops the hook within seconds, with the command that fixes it.
To run the suite or Vale by hand, as CI does, also fetch the inputs git does
not carry:

```bash
# Run all of these, in order.
python3 scripts/fetch-g729-vectors.py   # the G.729 test vectors the suite reads
vale sync                               # the Vale style package Vale reads
```

**What the hooks leave to CI.** Since 2026-12-02 neither hook runs a gate
that CI runs on the exact tree a pull request holds: the suite and its
doctests, the script tests, Vale, rustdoc, the fuzz and BPF lints, the
feature-matrix rows, the wasm32, x86_64 and non-Linux builds, YANG, the TUI
tests and the site build. A pull request lands only when they pass. Measured
in the step logs of three worktrees to 2026-12-02, the suite took a mean of
590 to 671 seconds of every commit, the script tests 351 to 622 and Vale 60
to 69. To run any of them before a push, see
[Before you push](#before-you-push).

**`pre-commit`** runs these steps, in order. Each prints its name as it
starts:

- Formatting: `scripts/check-rustfmt.sh`, the pinned nightly rustfmt over
  every `.rs` file.
- Codespell.
- Clippy (CI's exact scope), which runs clippy (`--workspace --all-features --all-targets`, `-D warnings`).
  Every crate root turns on clippy's `unwrap_used`,
  `expect_used` and `panic` lints, so this step also refuses an abort in
  production code.
- Source gates: `python3 scripts/pin-gates.py --source-gates`, the tests that
  count tracked files and every test binary that reads the tree without
  running sipnab.
- sipnab-bpf-types and sipnab-common tests and doctests.
- sipnab-message-check tests.
- Generated files staged with their inputs.
- Features declare their modules' imports.
- Privilege drop intact.
- Fuzz lockfile matches Cargo.lock.
- WASM exports in sync with the site's JS.
- Backlog status, only when the gitignored local backlog exists.
- RFC citations linked.
- CHANGELOG as the base has it.
- Python clients, only when the commit stages a file under `clients/python/`.
- Homepage test count generated rather than written into the template.
- Site version matches crate (`Cargo.toml`).
- No TODO stubs.
- Developer-docs coupling, an advisory notice.

What each step does with a finding:

- The No TODO stubs step prints `WARN: N TODO/FIXME comments` and falls
  through. It is a count, not a veto.
- The Developer-docs coupling step only prints `REVIEW` and a file list.
- Every other step blocks the commit.

Formatting runs first because it is cheap: 2.2 to 2.6 s over three runs of
`scripts/check-rustfmt.sh` on 2026-12-18.

- So an unformatted tree fails in seconds, not after clippy.
- `pre-push` checks formatting again. That copy is what guarantees nothing
  unformatted reaches the remote.
- But it cannot catch the mistake early. A formatting slip that only surfaces
  at push time costs a full commit-and-push cycle to undo.

[Pass stamps](#pass-stamps-what-the-hooks-skip) skip the steps whose inputs
did not change. The Homepage test count step checks that the count is still generated
at deploy time. You do not edit a count.

**`commit-msg`** runs after `pre-commit`. It refuses a commit message that
names any of these:

- the lab's development host,
- one of its machines,
- its DNS domain,
- an address on its LAN,
- a path under an account's home directory.

It also refuses a message that credits an AI assistant as an author, an
email address at a domain somebody owns, and an email address in a trailer.

- These are classes A to E and G to I of
  [Never publish a machine, an account, or a network](#never-publish-a-machine-an-account-or-a-network).
- The rules are the same predicates `tests/private_identity_test.rs` scans the
  tracked files with, in `tests/support/message_identity.rs`. The script
  `scripts/check-message-identity.sh` runs them through the small
  `crates/sipnab-message-check` binary, which builds in seconds and never
  builds sipnab.
- The hook checks every line of the message, including lines that start with
  `#`.
  - git removes those only from a message written in an editor.
  - `git commit -m` or `-F` keeps them.
- Checking stops at the scissors line that `git commit -v` writes above the
  diff.
  - It stops there only for a message you wrote in an editor, where git cuts it.
  - A message given with `-m`, `-F` or `-C` keeps the lines after a scissors
    line, so the hook reads that message whole.
- The hook runs the `sipnab-message-check` program. Cargo builds it first when
  it is missing or out of date.

CI checks the same rules again on every pull request
(`.github/workflows/pr-text.yml`). It checks:

- the title and every commit message in the pull request, read in full,
  scissors line included,
- the description, as an advisory warning.

It runs when you open the pull request, on every push, and on every edit of
the title or description.

The workflow runs on `pull_request_target`.

- So the copies of the workflow, the script and the test on `main` judge your
  pull request.
- CI reads your pull request's commits as data. It never checks them out or
  runs them.
- A change you make to any of those three files takes effect only after it
  reaches `main`.

**`pre-push`** runs the gates only a push can run. Any of them blocks the
push:

| Gate | Why only a push can run it |
|---|---|
| `scripts/commit-signature-check.sh` on every pushed commit, before any other gate | Branch protection on `main` requires signed commits, and GitHub applies that only at merge time: a pull request with an unsigned commit shows every check green and stays blocked with no reason given. The gate refuses a commit without a good signature, names it, and prints the command that re-signs it. A good signature from a key that `.github/allowed_signers` does not list passes with a note, because GitHub checks the key against the GitHub account that owns the committer email of the commit. Nothing in `cargo test` sees the commits a push carries. |
| `scripts/commit-message-check.sh` on every pushed commit, after the signature gate | The commit-msg hook judges a message when you write it. A commit made with `--no-verify`, or before the hook knew a form, still leaves the machine unless something reads its stored message again. This gate does: the same class rules, a private identity or an AI credit, over the whole message. |
| `scripts/check-rustfmt.sh` | Formatting is never checked by a build. The pre-commit hook checks it too; this copy guarantees nothing unformatted reaches the remote. |
| `cargo test --features full --test release_delivery_test` | It compares the tree with the last tag: whether code changed since it, and whether the changelog says so. At commit time the commit does not exist yet, so the test cannot answer. |
| `python3 scripts/deny-yanked-probe.py` | A crate's maintainers can yank a version from crates.io after it lands, on a tree that has not changed. The gate runs cargo-deny's advisories check on both lock files and proves that a yanked version fails. It runs on every push, a tag push included, and is never skipped as passed before. |
| `scripts/check-test-claim.sh` on every pushed commit | The gate compares a test count in a commit message ("Seventeen tests") with the diff of that commit. |
| `scripts/tag-signature-check.sh` and the tag CI check on every pushed `v*` tag | A release tag carries the name of the maintainer who publishes it. The tag must be an annotated tag with a good SSH signature from a key in `.github/allowed_signers`, on a commit whose CI is green. Nothing in `cargo test` sees a tag. |
| `scripts/scheduled-runs.py` on a push of a `v*` tag | A scheduled workflow gates no pull request. The gate refuses the tag while one fails on `main`, or while GitHub does not answer. On any other push it only prints the report. |
| The private capture corpus, when `SIPNAB_CORPUS` names a readable directory | The captures carry personal data and never leave the machine that recorded them, so CI can never run this gate. |

CI's full feature matrix is not in the hook. That matrix is every combination
`.github/feature-combos.txt` lists, linted with clippy under CI's
`RUSTFLAGS=-Dwarnings`.

- The Features job lints and tests it on GitHub's aarch64 runners on every
  pull request from a branch of this repository, and on a push to `main` that
  no pull request proved.
- To see it before you push, run `python3 scripts/check-feature-matrix.py`.
  It reads the combos and the flags out of `ci.yml` rather than restating
  them.
- `printf '%s\n' "<pre-push line>" | python3 scripts/check-feature-matrix.py
  --push-rows` names the rows a change most likely breaks: the rows marked
  `hook`, and the rows a change behind a feature gate compiles in. Lint one
  with `python3 scripts/check-feature-matrix.py --lint-row <features>`.

`SKIP_FMT_HOOK=1 git push` bypasses every pre-push gate.

- It is an emergency valve, not a formatting-only escape.
- CI runs its gates anyway.
- Verify the hooks themselves with `scripts/test-pre-commit.sh` and
  `scripts/test-pre-push.sh`.

### Before you push

The hooks no longer run CI's long gates, so a change meets them in the pull
request's CI. To meet them first, in the shared host's quick slot:

- `bash scripts/preflight.sh`: Vale and codespell at CI's pinned versions,
  both site-mirror generators and the documentation ratchets, in about a
  minute.
- `python3 scripts/tests-for-paths.py --format chain <the changed paths>`:
  every test binary that reads a changed file, and the script tests.
- `python3 scripts/pin-gates.py --script-tests --shard I/3` for I = 1, 2, 3:
  the script tests in shards that each fit the quick slot.
- `cargo clippy` and `RUSTDOCFLAGS=-D warnings cargo doc --no-deps
  --all-features --workspace` for a Rust change, and
  `python3 scripts/check-feature-matrix.py --lint-row <features>` for a change
  behind a feature gate.

To meet all of them, once, before you open the pull request:

- `python3 scripts/before-pr.py`: the jobs that GitHub starts for a pull
  request, one after another, on the commit at `HEAD`.
  `--list` names each job, and the reason for each one that only GitHub runs.
- `python3 scripts/before-pr.py audit`: one job, by its name in the workflow.

See [The pull request's jobs, before the pull request](docs/internals/build-ci-release.md#the-pull-requests-jobs-before-the-pull-request).

### Pass stamps: what the hooks skip

The pre-commit hook records a stamp when a slow step passes, and skips that
step on a later run whose inputs are identical. The pre-push hook stamps
nothing since 2026-12-02: what it runs judges the pushed commits, the tags or
the lock files against crates.io, which a key cannot hold. `scripts/gate-cache.py` computes the
keys and keeps the stamps. The comment at the top of that script states the
full rule.

**Why.** In the shared host's heavy-run log from 2026-11-06T13:04Z to
2026-11-07T22:14Z, hook runs were 112 of 187 jobs in the main slot and 631 of
their 1,128 minutes of run time. Nine times, the next job from a directory
where a hand run of the pre-commit hook had just passed was `git commit`, which
ran the hook again: 40.4 minutes in all.

**Prerequisites.** None beyond the hooks themselves: `python3`, and
`core.hooksPath` set to `.githooks`. No other system changes.

**The cached steps.**

| Hook | Steps with a stamp | What the key covers |
|---|---|---|
| `pre-commit` | the whole hook; clippy; the source gates; the `sipnab-bpf-types` and `sipnab-common` tests; the `sipnab-message-check` tests | The whole hook, the source gates and the `sipnab-message-check` tests: every file. The other two: the build inputs only. |
| `pre-push` | none | |

Every key also covers:

- the hook file, and every file under `scripts/` and `.config/`;
- `Cargo.lock`;
- `rustc -Vv`, and the versions of cargo-nextest, Python, `pytest` and
  codespell;
- the `RUST*`, `CARGO_*`, `NEXTEST_*` and `SIPNAB_*` variables, and the tool
  overrides such as `CODESPELL_BIN`.

"Every file" means:

- every tracked and untracked path, with its content;
- the ignored files outside `target/`, by content;
- the index tree, `HEAD` and the tags.

The build inputs are the paths that can change what cargo compiles:

- everything outside `docs/`, `website/` and `man/`, except the top-level
  `*.md` files;
- any file under those roots that a Rust file includes with `include_str!`,
  `include_bytes!` or `include!`, such as `docs/library.md`, `CHANGELOG.md`
  and `README.md`;
- any `*.rs`, `Cargo.*`, `build.rs` or toolchain file, wherever it is.

**Documentation-only changes.**

- The source gates never skip a documentation change. Several of them read
  every tracked file: `tests/repo_hygiene_test.rs`,
  `tests/private_identity_test.rs` and `tests/source_file_headers_test.rs`.
- What a documentation change skips is clippy and the `sipnab-bpf-types`
  and `sipnab-common` tests at commit time. Codespell still runs.
- To see how the rule classifies paths, run `python3 scripts/gate-cache.py
  classify`, followed by the paths. Without paths, it classifies the staged
  paths.

**Release-only commits.** A commit that is exactly a release bump runs the
release gates, not the source gates. The release pull request runs the whole
suite in CI on the same tree, and that run is the one the tag gate accepts.
`scripts/release-only.py` holds the rule. A change is release-only when:

- the version in the `[package]` table of `Cargo.toml` moves forward.
- every changed file changes in place. The change adds, deletes or renames no
  file, changes no binary file and sets no new mode.
- every changed file is one a release bump changes: the manifests and lock
  files, `website/config.toml`, the man page, `CHANGELOG.md`, `llms-full.txt`
  and the Markdown under `docs/` and `website/content/docs/`.
- every changed line is the old line with the version moved, or a Since cell
  of the CLI reference moving from `Unreleased` to the new version.
- `website/config.toml` moves `version` alone. `published_version` moves once
  the assets exist.
- `CHANGELOG.md` changes one line: `## [Unreleased]` becomes
  `## [<version>] - YYYY-MM-DD`.

On such a commit the pre-commit hook prints one line naming both versions and
skips clippy, the source gates and the `sipnab-bpf-types` and `sipnab-common` tests. It runs the release test targets in their place:
`python3 scripts/release-only.py tests` prints them. Every other step runs.
The pre-push hook skips its tree gate (formatting) for a push whose every
new commit is release-only, and still runs the signature, message and test-count gates and
the release-delivery test. The corpus gate does not run on such a push, since
no parser input changed. Anything else, or anything the rule cannot read, runs
every gate. `SIPNAB_GATE_NO_CACHE=1` runs every gate too.

**Delete-only pushes.** A push that only deletes refs, such as
`git push origin --delete <branch>`, sends no commit, so the pre-push hook
runs no gate and prints the refs it deletes. A push that deletes one ref and
sends another runs every gate.

**Tag-only pushes.** A push that updates tags and nothing else skips the tree
gate (formatting) when GitHub already proved the tagged commit:

- every pushed ref is under `refs/tags/`;
- every tagged commit is on `main`, by GitHub's compare API;
- every check that `main` requires concluded `success` on that commit, or on
  the head of the merged pull request it merges, when GitHub reports the same
  tree for both. The PR-text checks, `DCO` among them, run only on a pull
  request's head.

The hook then prints one line naming the commit, the number of required checks
and `origin/main`, for example:

```text
tag-only push: b255c4f28 (merge of PR #694, head 8ae7313e2, same tree) is on origin/main and passed all 3 required checks (CI success, Commit messages and PR title name no private identity, DCO) on GitHub; the tree gates are skipped
```

- Still run on a tag-only push: the signature and message gates, the
  release-delivery test, the tag's signature, CI and code-scanning checks, the
  scheduled-workflows check,
  the commit test-count check, and the corpus gate, whose captures CI never
  sees.
- If `gh` is missing or offline, a call fails, or a check is missing, pending,
  `neutral`, `skipped` or failed, the hook says why and runs every gate.
- `SIPNAB_GATE_NO_CACHE=1` also runs every gate.
- The rule is `decide` in `scripts/tag-push-proof.py`.

**Which copy of the proof judges a tag push.** The release train checks out
the merge commit before it pushes the tag. For a push that holds a tag, the
hook runs `origin/main`'s copy of `scripts/tag-push-proof.py`, so a fix to the
proof merged after the release merge still judges that release's tag:

- The hook uses `origin/main`'s copy when `origin/main` resolves to a commit,
  every tagged commit is on it, and the file there is a regular, non-empty
  file. It writes the copy to the git directory and removes it when the hook
  exits.
- Otherwise the hook uses this checkout's copy and prints one line that says
  why (the example below). Run `git fetch origin main` and push the tag again
  to use `origin/main`'s copy.
- The copy it names gives the verdict. A refusal from `origin/main`'s copy
  blocks the push.
- This applies only to a tag whose tagged commit holds this hook. The hook of
  an older commit runs the copy of that commit.
- To see the choice without pushing, run `sh scripts/pick-tag-proof.sh
  scripts/tag-push-proof.py <copy path>` with one pre-push line on standard
  input. The first line it prints is the copy the hook would run. When that is
  `<copy path>`, delete that file afterwards.

```text
  tag proof: this checkout's scripts/tag-push-proof.py judges this push: the tagged commit 1a2b3c4d5e6f is not on origin/main 0f1e2d3c4b5a (a stale origin/main? run: git fetch origin main)
```

**The tag CI gate and the merged pull request's head.** The CI check of a
tag passes when every workflow run on the tagged commit succeeded. It also
passes while the runs on the merge commit are still going, when the head of the
merged pull request proves the same tree:

- the tagged commit is on `main`.
- GitHub reports the same tree for the commit and the head.
- every check that `main` requires concluded `success` on the head.
- every workflow run on the head succeeded: the newest of each name, with
  scheduled runs set aside. So a job that `CI success` leaves out still gates
  the release. Nothing of macOS is a part of this: the macOS files of a release
  follow the Linux ones once the macOS tests passed on its tree, and of the run
  of `release.yml` on the head only `Release build success` counts. The check
  leaves out three skipped runs, here and on the tagged commit: the
  `pull_request` run of `release.yml`, which skips every job of an ordinary
  pull request, the one of
  `.github/workflows/pr-closed.yml`, which skips its only job when a pull
  request merges, and the `workflow_run` run of
  `.github/workflows/rerun-not-acquired.yml`, which skips its only job when
  the CI run it watches succeeded. The script reads the workflow file from
  GitHub's run record, so a workflow of another file with the same name still
  counts. A canceled, failed or pending run of those workflows counts too.
- no run on the tagged commit itself concluded `failure`, `timed_out`,
  `action_required` or `startup_failure`.

The hook then prints the pull request, its head and the counts, and does not
wait for the runs on the merge commit. Under that proof, exit 2 from the code
scanning check (no analysis of this commit yet) passes too. The reason: `CI
success` on the head needs the `code-scanning-clean` job, which judged the same
tree. Open alerts still block. When the hook cannot read an answer, the runs on
the tagged commit decide, as before. The rule is `tag_ci` in
`scripts/tag-push-proof.py`. To see the verdict without pushing, run
`python3 scripts/tag-push-proof.py --tag-ci <commit>`. It exits 0 (the runs on
the commit are green), 10 (the head proves it), 3 (no runs), 4 (not green) or
5 (`gh` gave no answer).

**Never cached.**

- The prerequisite check, formatting and the other checks that take seconds.
  Each one runs on every commit that is not skipped whole.
- Every gate of `pre-push`.

**What a skipped run prints.** A whole pre-commit run on identical inputs
prints one line and exits:

```text
pre-commit: PASSED before on these exact inputs; no check re-run (stamp 3f44e53ce2de, written 2026-11-07T22:01:13Z). Full run: SIPNAB_GATE_NO_CACHE=1
```

A single step prints `CACHED (passed on these inputs: stamp <id>, <time>)`
in place of `OK`.

**Force a full run.** Set `SIPNAB_GATE_NO_CACHE=1`. Every step then runs. A
step that passes still writes its stamp. For a commit:

```bash
SIPNAB_GATE_NO_CACHE=1 git commit
```

For a push:

```bash
SIPNAB_GATE_NO_CACHE=1 git push
```

**Clear the stamps.** This removes the stamps of every worktree of the clone,
because they share one directory:

```bash
python3 scripts/gate-cache.py clear
```

The command removes the directory `sipnab-gate-pass` under the path that
`git rev-parse --git-common-dir` prints. Deleting that directory by hand does
the same.

**Verify.**

1. `python3 scripts/gate-cache.py list` prints each stamp with its hook,
   step, key prefix and time. A lookup ignores a stamp that is not valid, and
   `list` prints such a stamp as `INVALID (ignored)`.
2. Run the pre-commit hook twice on an unchanged tree. The second run prints
   the one `PASSED before` line.
3. Edit any tracked file and run it again. That run is a full run.
4. The tests of the mechanism: `cd scripts && python3 -m pytest
   tests/test_gate_cache.py tests/test_gate_cache_hooks.py
   tests/test_tag_push_proof.py`.
5. For a tag, `python3 scripts/tag-push-proof.py` reads pre-push's input on
   standard input and prints the decision without pushing anything. Give it
   one line: `refs/tags/<tag> <tag object> refs/tags/<tag>`, then 40 zeros.

**Where the stamps are, and how long they last.**

- Stamps are in `<common git dir>/sipnab-gate-pass/`, one directory that
  every worktree of the clone shares. A new worktree, such as the one the
  release flow makes for each release, reuses the stamps of a tree that
  passed elsewhere. The key covers the whole tree, so the hook uses a stamp
  from another worktree only for identical inputs.
- Two worktrees can write at once: each stamp is a temporary file renamed
  into place, so a reader sees a whole stamp or none.
- The key identifies an ignored file by its content, so a copy of the G.729
  vectors with other file times gives the same key. A cache of their hashes,
  `sipnab-gate-hashes.json` in each worktree's own git directory, spares
  reading a file whose size, times and inode have not changed.
- The failed-test record stays in each worktree's own git directory.
- A stamp older than seven days is not used.
- Each write keeps the newest 256 stamps and removes the rest.

**Troubleshooting.**

- The hook says that pass stamps are `NOT USED` because
  `scripts/gate-cache.py` could not read the inputs: the script exited with an
  error, and its message is above that line. Every step runs, so the hook
  skips nothing.
- `No pass stamp for <step>: its inputs changed while it ran`: an input changed
  during the run, so the run cannot vouch for the tree as it is now. The next
  run checks it. The text in parentheses names what changed: `files` or
  `ignored` (a file changed), `index_tree` (the index changed), `head` (a
  commit), `tags` (someone created or moved a tag), `env.NAME` (an environment
  variable), `tools.NAME` (a tool version) or `hook_scripts` (the hook or a
  script under `scripts/` or `.config/`). `its inputs at the start were not
  recorded` means the start-of-run record was missing or unreadable.
- A step you expected to skip ran: something in its key differed. Common
  causes are an untracked file, a different `RUSTFLAGS`, a rebuilt toolchain,
  or a file that a tool or test rewrote under `docs/` or `website/data/`.
- A test that reads state outside the repository, such as another worktree,
  can change its verdict without changing the key. Run with
  `SIPNAB_GATE_NO_CACHE=1` to check again at once.

## Code style

This project enforces consistent style through tooling and convention:

- **Style:** all Rust follows the
  [Google Rust Style Guide](https://google.github.io/styleguide/rustguide.html),
  the [Rust Style Guide](https://doc.rust-lang.org/nightly/style-guide/) and
  the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/), read
  together. The Google guide defers to the other two except where it says
  otherwise.
- **Format:** `scripts/check-rustfmt.sh --fix` before every commit.
  - It runs rustfmt with `rustfmt.toml` over every `.rs` file git knows of,
    `fuzz/` and `bpf/` included.
  - The rustfmt is the dated nightly named in `.rustfmt-toolchain`, because
    the guide's rustfmt options are unstable and a stable rustfmt ignores
    them. Install it once with
    `rustup toolchain install "$(cat .rustfmt-toolchain)" --profile minimal --component rustfmt`.
  - Only rustfmt runs on that nightly. sipnab builds and tests on stable,
    with no unstable language features.
- **Rules no lint sees:** `tests/rust_style_test.rs` enforces them. It covers
  glob imports, `SAFETY:` comments on `unsafe` code, `# Safety` sections on
  `unsafe fn`, a reason on every `#[rustfmt::skip]` and `catch_unwind`, no
  reaching into a poisoned lock, and no code before `main`.
- **Lint:** `cargo clippy -- -D warnings` must pass with zero warnings.
- **No `.unwrap()` on external input.**
  - The library surface returns typed `thiserror` errors (`Error`,
    `ParseError`, `CaptureError` in `src/error.rs`).
  - `anyhow` is for binary/`app/` orchestration only.
  - Every crate root turns on `clippy::unwrap_used`, `expect_used`, `panic`,
    `unreachable`, `todo` and `unimplemented`, and `-D warnings` makes each an
    error on production paths. Tests are exempt through `clippy.toml`.
  - A site that no input can reach keeps the call only under
    `#[expect(clippy::<lint>, reason = "<why no input reaches it>")]`.
- **Rustdoc on public types.** Every `pub fn`, `pub struct`, and `pub enum` must have a `///` doc comment.
- **No `unsafe` without justification.** Look for a safe form in `std`, `rustix` or `socket2` first. Where code needs `unsafe`, add a `// SAFETY:` comment that explains the invariant and says why no safe form does.

### Shell and `pipefail`

Under `set -o pipefail` (also `set -euo pipefail`, and a workflow step with
`shell: bash`), never pipe into a reader that can stop before the writer
finishes: `grep -q`, `grep -m`, `grep -l`, `grep -L`, `head`, `awk` with `exit`,
`sed` with `q`, `read`, or a `while read` loop that breaks.

- **Why:** the reader exits at its match, the writer's next write gets SIGPIPE,
  the writer dies with status 141, and `pipefail` fails the pipeline although
  the reader found what it looked for. With a short output the script loses
  the race rarely (one run in 2400, measured on a loaded host on 2026-11-08); with more
  output than a pipe holds it loses every time.
- **Safe forms:**
  - a here-string: `grep -q pattern <<<"$out"`;
  - a file operand: `grep -q pattern file`, `grep -m1 pattern file`;
  - capture first, then search: `out=$(cmd) && grep -q pattern <<<"$out"`,
    which also keeps `cmd`'s own failure;
  - a reader that reads to the end: `sed -n 1p` for `head -1`,
    `sed -n '1,20p'` for `head -20`, `awk '/re/ && !f { print; f = 1 }'` for
    `awk '/re/ { print; exit }'`, and `grep` without `-q` or `-m` followed by
    `${v%%$'\n'*}` for the first match.
- **Do not** add `|| true`: it hides the writer's real failures as well.
  Do not rely on `grep >/dev/null` or `grep -c`: GNU grep reads to the end for
  both, but other greps do not.
- **When stopping the writer is the point,** because it would otherwise print
  millions of lines for a diagnostic, run that one pipeline without `pipefail`
  and say why: `(set +o pipefail; cmp -l "$a" "$b" | head -10)`.
- **The gate:** [`tests/pipefail_early_exit_test.rs`](tests/pipefail_early_exit_test.rs)
  scans every tracked shell script, git hook and workflow `run:` block with
  the matcher in [`tests/support/pipefail_scan.rs`](tests/support/pipefail_scan.rs)
  and names the file and line of each site. A site that is provably safe goes
  in its `ALLOWED` list with the reason; the list starts empty.

## Never publish a machine, an account, or a network

This repository is public.

- A private name that reaches `main` becomes public the moment someone pushes
  it.
- Removing it later leaves it in the history.
- It is also, every time, worse documentation.
  - A reader cannot resolve your hostname or reach your LAN.
  - So the example fails for them in a way that looks like a fault in the
    tool.

Write what a reader can act on:

| Instead of | Write | Why |
|---|---|---|
| a hostname (invented here: `buildbox-7`, `sbc-east-2`) | what the machine IS -- `the aarch64 self-hosted runner`, `Jetson AGX Thor, 14 cores` | A benchmark needs the hardware; it never needs the box's name. |
| an address on your LAN (`192.0.2.40` stands in for one here) | [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737.html) -- `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | Reserved for documentation, and a reader can tell at a glance it is an example. |
| a global IPv6 address | [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849.html) -- `2001:db8::/32` | Same reason. |
| a real domain (`corp.example-isp.com`) | [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606.html) -- `example.com`, or a `.test` / `.invalid` name | An address at a real domain reaches a real person. |
| `/home/you/pcaps` | `$HOME`, `/srv/pcaps`, or a path relative to the repo | An absolute home path names your account and runs on one machine. |
| a gate log or a scratch file | nothing -- do not commit it, and add the pattern to `.gitignore` | A transcript carries the paths of the machine that produced it. |

`tests/private_identity_test.rs` enforces all of it.

- It tells you exactly which line to change.
- It has no exceptions.
- A workflow reaches the self-hosted runner by its hardware label,
  `runs-on: [self-hosted, jetson]`, never by the machine's name.

The same file also refuses AI attribution (class H). It checks tracked files
and commit messages, in any letter case and behind a leading `#`. The
commit-msg hook, the pre-push hook and CI's pull-request check all run it. It
refuses:

- a `Co-Authored-By:`, `Assisted-By:` or `Generated-By:` trailer that names an
  AI assistant or the company that makes it, Claude, Copilot, ChatGPT, Gemini,
  Codex, Cursor and the others `tests/support/ai_attribution.rs` lists,
- a "Generated with" or "Generated by" line that names one,
- the assistant's no-reply address,
- a session-link trailer.

`git commit -m` keeps a line that starts with `#` and everything below a
scissors line, so the commit-msg hook reads those too. It stops at a scissors
line only for a message git opens in an editor, which git cuts there.

Naming an MCP client is not attribution. These are all accepted:

- "connect Claude Code to sipnab's MCP server",
- Claude Desktop,
- a `claude mcp add` command,
- a model name in an MCP example.

A commit carries an email address only in its author and committer fields,
never in the message. The commit-msg hook, the pre-push hook and CI's
pull-request check refuse:

- an address in a trailer (class I), even a reserved one such as
  `someone@example.com`. A trailer is a line that
  `git interpret-trailers --parse` reads as one: a `Key: value` line in the
  last paragraph, a folded line included. `Signed-off-by:`,
  `Co-Authored-By:`, `Reported-by:` and `Cc:` are trailers.
- an address at a domain somebody owns in the body (class G), the address
  of the maintainer included.

The checks accept:

- a GitHub noreply alias, `ID+login` followed by `@users.noreply.github.com`,
  in a trailer or the body. A DCO sign-off takes this form.
- the GitHub support address that Dependabot signs its commits with.
- a reserved address in the body: `alice@example.com`, or a `.test` or
  `.invalid` name.
- a trailer with a name and no address: `Reviewed-by: A Reviewer`.

The rule is the same for every commit, by the maintainer or by a contributor,
in the commit-msg hook, the pre-push hook and CI. The noreply alias a trailer
may name is exactly the one the `DCO` check accepts: the test reads it from
`_NOREPLY` in `scripts/check-dco.py`. Sign off with your GitHub noreply
address, never another one.

A commit the repository owner authored and committed needs no sign-off, so it
needs no trailer that names an address. The commits on `main` from before
2026-11-25 that carry an address in a sign-off stay. The checks read new
messages only.

The one file exempt from the tracked-file scan is
`tests/no_commit_attribution_test.rs`, the gate over recent commit messages.
It is exempt because its controls are the forbidden forms written out.

Commit messages and pull request descriptions become public too. They are not
tracked files, so the scan above does not read them.

- The `commit-msg` hook checks each commit message.
- A squash merge here takes the commit title from the commit when the branch
  has one commit. Otherwise it takes it from the pull request title.
- It takes the commit body from the branch's commit messages.
- CI checks the title and each commit message. A finding fails the check.
- The pull request description does not reach `main`.
  - It stays on the pull request page.
  - It is public there from the moment you open the pull request.
  - CI reports a finding in it as a warning. But by then the text is already
    public.

Check the description before you post it:

```bash
scripts/check-message-identity.sh pr-body.md
```

- The script exits 0 and prints nothing when the file is clean.
- It exits 1 and prints each line that names a private identity. Each line
  comes with its line number, its class and what to write instead.
- It exits 2 when it could not check the file.

Capture corpora are the same rule one layer down.

- The captures that prove this project carry real signaling.
  - They live outside the tree.
  - Nobody commits them.
  - Pages do not say where they are.
- A capture that IS in the tree is one of two kinds:
  - public, with a source and a license,
  - or synthetic, with the generator that writes it.
- It says which:
  - in `tests/pcap-samples/PROVENANCE.md` for that directory,
  - in `tests/PROVENANCE.md` for everything else.
- `every_committed_capture_is_public_or_synthetic` finds captures by their
  leading bytes, not their names. It refuses a staged one with no entry.

## Documentation
**Prose is US English.** `behavior`, `normalize`, `recognize`, `analyze`.
`the_tree_spells_in_us_english` checks whole words across every tracked file.
That includes test files, which is where it usually catches one.


**`docs/` is the source of truth. Edit there.** The generators build every
operator page on [sipnab.com](https://sipnab.com) from it:

| Tree | Source of truth for | Published by |
|---|---|---|
| `docs/` | The in-repo docs. Read directly on GitHub. | `scripts/build-wiki.py` → the GitHub wiki, via `wiki-sync.yml` on push to `main`. |
| `website/content/docs/` | Zola content for the site. Mostly **generated** — do not hand-edit a page carrying the "Generated by" banner. | `pages.yml` on push to `main`. |

Regenerate after any docs change, and commit the result:

```bash
# Run all of these, in order.
python3 scripts/build-site-pages.py
python3 scripts/build-site-internals.py
```

`site_pages_mirror_is_current` re-runs both.

- It fails if a committed mirror is stale. So CI catches a forgotten
  regeneration rather than shipping it.
- It also fails if a page carrying the banner is no longer written by the
  generator.
  - Dropping a page from `PAGES` leaves its mirror on disk.
  - The mirror is still stamped "do not edit".
  - It is quietly a hand-maintained copy again.

**The filenames differ.** That is why two places declare the mapping. They
must agree:

- `PAGES` in `scripts/build-site-pages.py` (what the generator writes),
- `DOCS_TO_SITE` in `scripts/build-site-internals.py` (how a link to that page
  is rewritten).

| `docs/` | `website/content/docs/` |
|---|---|
| `cli-reference.md` | `cli.md` |
| `examples.md` | `cookbook.md` |
| `rest-api.md` | `api.md` |
| `config-reference.md` | `config.md` |
| `theme-guide.md` | `theme.md` |
| `tui-walkthrough.md` | `tui.md` |

The asymmetries are deliberate:

- `fault-model.md` has **no site counterpart**.
- `api-clients.md` and `build.md` are **site-only** and
  hand-maintained.

Two pages outside `docs/` publish to the site the same way.
`scripts/build-site-pages.py` writes them:

- `website/content/docs/contributing.md` from this file,
- `website/content/docs/contrib.md` from `contrib/README.md`.

`contributor_docs_are_generated_site_pages` fails if either page is missing.
Edit the source, then regenerate.

The man page, `man/sipnab.1`, is partly generated.

- Its OPTIONS section comes from the clap definitions in `src/cli.rs`.
- Its ENVIRONMENT section comes from the `ENVIRONMENT` table in the same file
  (the list `--help` prints).
- Its EXIT STATUS section comes from the exit-code table in
  `docs/cli-reference.md`.

`tests/man_page_test.rs` fails when any of the three is stale. Regenerate them
with:

```bash
SIPNAB_MAN_APPLY=1 cargo test --features full --test man_page_test
```

The rest of the page is hand-written. The same test checks three things:

- it names only flags sipnab has,
- it names every environment variable sipnab reads,
- `groff -man -ww` formats it without a warning.

The files under `tests/fixtures/pcap-writer-golden/` are byte-for-byte goldens
of what the capture writer writes. The `tests::golden` tests in
`src/capture/writer.rs` fail when one byte of the writer's output changes.
Rewrite them only for an intended change of the file format, say so in the
commit, and update their hashes in `tests/PROVENANCE.md`:

```bash
SIPNAB_GOLDEN_APPLY=1 cargo test --features full --lib capture::writer::tests::golden::
```

`docs/internals/` *does* publish to the site.

- It publishes twenty-one pages under `website/content/docs/internals/`.
- [`scripts/build-site-internals.py`](scripts/build-site-internals.py) renders
  them.
- `every_internals_page_is_published_to_the_site` and
  `site_internals_mirror_is_current` in `tests/dev_docs_drift_test.rs` gate
  them.
- (Corrected 2026-08-05: this paragraph used to list "all of `docs/internals/`"
  among the pages with no site counterpart. It used to call the developer docs
  "wiki-only by design". That contradicted the instruction twenty lines above
  it to run `build-site-internals.py`.)

A generator writes every site copy of a docs page. `benchmarks.md` was the
one exception until 2026-12-11.

- Contributors edited its two copies by hand, and a test compared only their
  tables. A measured paragraph reached `docs/` and not the site, and the two
  copies held different figures.
- `build-site-pages.py` now writes it, and refuses to run while a
  `DOCS_TO_SITE` entry names a site page no generator writes.
- `site_pages_mirror_is_current` runs that generator, so the same refusal
  fails the gate.

Both trees are in the flag-drift corpus in `tests/docs_drift_test.rs`. Both are
in the link corpus in `tests/link_integrity_test.rs`. So the gates check each
one *on its own* for phantom flags and dead links.

They are also checked against **each other**. The check is a byte comparison.

- `site_pages_mirror_is_current` in `tests/dev_docs_drift_test.rs` re-runs
  [`scripts/build-site-pages.py`](scripts/build-site-pages.py) into a temporary
  directory.
- It fails on any page whose committed output differs from a fresh render.
- So the site copies in the table above are **generated artifacts** —
  edit the `docs/` source and re-run the generator.
- The next render reverts a hand edit to `website/content/docs/cli.md`.
- Forgetting to regenerate fails CI rather than passing it.

*Corrected 2026-08-05: this section used to read "Nothing checks them against
**each other** — documenting a new flag in `docs/cli-reference.md` and
forgetting `website/content/docs/cli.md` passes every gate. That parity is yours
to keep." Both sentences were false. The advice they gave was to hand-maintain
the generated side. That was the opposite of the workflow.*

### Citing code from the developer docs

Pages under `docs/internals/` link into the source tree, and
`tests/dev_docs_drift_test.rs` enforces the form:

```markdown
the [`classify_packet()`](../../src/pipeline.rs) router
```

- **Relative paths only.**
  - An absolute URL that starts `github.com/NormB/sipnab/blob/main/` pins a
    branch and goes stale silently.
  - `build-wiki.py` rewrites the relative form into a blob URL when
    publishing.
- **Never `file:line`.**
  - Line numbers are stale within a commit.
  - A path plus a `()`-suffixed symbol in the link text survives a refactor.
  - The drift test checks that the path exists *and* that the symbol still has
    a definition.
- **Diagrams are mermaid `sequenceDiagram`, each preceded by a prose line**
  carrying the same point.
  - So the page still reads where mermaid does not render.
  - No markdown links inside a fence. `build-wiki.py` rewrites links with no
    fence awareness and would corrupt the diagram.
- **Register a new page** in `PAGES` *and* `GROUPS` in
  `scripts/build-wiki.py`. Otherwise it never publishes to the wiki.
- **Add a new top-level directory to `.config/code-trees.txt`.** That file is
  the one list of trees a documentation link may point into.
  - The wiki and site generators build their link-rewriting pattern from it.
  - The fixer `scripts/link-repo-paths.py` decides from it what it may link
    under `docs/internals/`.
  - The Rust gates read it with `include_str!`.
  - `code_tree_list_matches_the_repository` fails until the file names the new
    directory. A tree missing from it is one whose links nothing rewrites and
    nothing checks.

**The coupling rule: a change to linked code updates the page that links it, in
the same pull request.**

- The pre-commit hook's Developer-docs coupling step prints a `REVIEW` list when you stage a cited
  file without touching `docs/internals/`.
- It is advisory, because only you can tell whether the prose is still true.
- The hard gate is `dev_docs_drift_test`. It catches only the mechanical half:
  a link that no longer resolves.
- Nothing catches prose that has quietly become wrong.

## Dependencies

A dependency is a crate that sipnab's code pulls in from someone else. Each one
is code that runs with sipnab's privileges. So adding one is a review decision,
not a convenience.

### Choosing a new crate

Before you add a crate, check it against these rules. `cargo deny check`
enforces the first four. It reads [`deny.toml`](deny.toml) and fails the pull
request when a crate breaks one. The `[graph]` table of that file tells it to
read every feature, so a crate that only an optional feature brings in gets the
same check.

- **Its license is on the allow list.**
  - sipnab's own license is `MIT OR Apache-2.0`.
  - `[licenses]` in [`deny.toml`](deny.toml) lists the licenses a dependency
    may carry.
  - The list allows no GPL, LGPL or AGPL license. A dual-licensed crate that
    offers one of them as an alternative passes on its other license.
  - Adding a license to that list takes its own reviewed change, with the
    reason written next to it.
- **It comes from crates.io.**
  - `[sources]` in [`deny.toml`](deny.toml) rejects git dependencies and any
    other registry.
  - That also rules out swapping in a patched fork of a crate. Fix the problem
    upstream instead.
- **It has no open security advisory.**
  - The advisories come from the [RustSec database](https://rustsec.org/).
  - The project accepts an advisory that does not apply to sipnab only with a
    written reason, next to the entry in [`deny.toml`](deny.toml) or
    [`osv-scanner.toml`](osv-scanner.toml).
- **Its version is not yanked from crates.io.**
  - `[advisories]` in [`deny.toml`](deny.toml) sets `yanked = "deny"`.
  - [`scripts/deny-yanked-probe.py`](scripts/deny-yanked-probe.py) checks
    both lock files and proves that a yanked version fails. CI and the
    pre-push hook run it.
  - A crate's maintainers can yank a version after it lands, so a push of an
    unchanged tree can fail here. Move off it with the `cargo update -p <crate>` that
    cargo-deny prints.

The reviewer checks the rest:

- **Prefer what you already have.** Use the standard library or a crate
  already in [`Cargo.lock`](Cargo.lock) before adding a new one.
  `cargo deny check` warns when two versions of the same crate end up in the
  build.
- **Take only the features you need.**
  - When a crate's default features bring in more than sipnab uses, set
    `default-features = false`. Then list the features you need. Several
    entries in [`Cargo.toml`](Cargo.toml) do this.
  - If only one sipnab feature needs the crate, mark it `optional = true`. Let
    that feature turn it on.
- **Someone still maintains it.** Look for recent releases and answered
  issues. Say in the pull request why you chose this crate over the
  alternatives.

### Tracking the crates you have

- **The repository commits its lock files.** [`Cargo.lock`](Cargo.lock) pins
  the exact version of every crate in the build. The fuzz targets form a
  separate workspace with their own [`fuzz/Cargo.lock`](fuzz/Cargo.lock),
  also committed.
- **Dependabot opens update pull requests weekly** for both lock files.
  [`.github/dependabot.yml`](.github/dependabot.yml) sets this up. One entry
  lists both directories, so it groups minor and patch updates into
  one pull request for both lock files. The two lock
  files must agree on the crates they share; see
  [Keeping fuzz/Cargo.lock aligned with Cargo.lock](#keeping-fuzzcargolock-aligned-with-cargolock).
- **Dependabot does not rebase an open pull request by itself.** When main has moved,
  comment `@dependabot rebase` on it.
- **CI scans every pull request to `main`.**
  - The `Security audit` job in
    [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `cargo audit`
    on both lock files. It runs `cargo deny check` on the build.
  - A failure turns the required `CI success` check red, which blocks the
    merge.
- **OSV-Scanner checks every lock file** on each pull request, each push to
  `main`, and every Wednesday.
  - It runs from
    [`.github/workflows/osv-scanner.yml`](.github/workflows/osv-scanner.yml).
  - It uses the [osv.dev](https://osv.dev/) database, which covers more than
    Rust crates.
  - It reports findings as code scanning alerts.
  - [`osv-scanner.toml`](osv-scanner.toml) lists the accepted advisories, each
    with its reason.
  - OSV-Scanner and OpenSSF Scorecard read only the `osv-scanner.toml` in a
    lock file's own directory. So each directory with a lock file holds an
    exact copy of the root file. Edit the root file, then copy it over each
    copy. [`tests/osv_config_copies_test.rs`](tests/osv_config_copies_test.rs)
    fails on a missing, changed or stray copy.

When you add or update a dependency, run the same checks CI runs before you
push. Install the tools once with `cargo install cargo-audit cargo-deny`.

```bash
# Run all of these, in order.
cargo audit
cargo audit --file fuzz/Cargo.lock
cargo deny check
python3 scripts/deny-yanked-probe.py
python3 scripts/check-lockfile-drift.py
```

### Keeping fuzz/Cargo.lock aligned with Cargo.lock

**Purpose.** The fuzz targets build the sipnab crate as a path dependency,
against their own [`fuzz/Cargo.lock`](fuzz/Cargo.lock). Every crate sipnab
uses is therefore resolved twice. When the two lock files pick different
versions, the fuzz targets test dependency code that the binary does not
ship. On 2026-11-08, 39 of the 214 crates in both files differed, among them
`clap` 4.6.7 against 4.6.3 and `cc` 1.4.0 against 1.2.59.

**The rule.** [`scripts/check-lockfile-drift.py`](scripts/check-lockfile-drift.py)
holds it. The pre-commit hook and the `Security audit` job in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) run it.

- For each crate that both lock files list, every version in
  `fuzz/Cargo.lock` must also be in `Cargo.lock`.
- `Cargo.lock` may hold more versions of a crate than the fuzz tree. The main
  crate has more dependents, so it can need several semver-incompatible
  versions of one crate, such as `hashbrown` 0.15, 0.16 and 0.17.
- A crate that only one file lists passes, such as `libfuzzer-sys`.
- A version that both files list must come from the same source with the
  same checksum.
- An exception goes in `EXCEPTIONS` in the script. It names the crate, the
  exact `fuzz/Cargo.lock` versions it allows, and the reason. The script
  reports an exception that no longer matches any drift as stale.

**Prerequisites.** Python 3.11 or later, for `tomllib`. To align the files you
also need `cargo`.

**Steps.** Dependabot updates the two lock files in one pull request, the
`cargo-minor-patch` group for `/` and `/fuzz`. It resolves each lock file on
its own, so the pull request can still fail this check: a crate that one file
holds back stays at a version the other file left. An update outside the
group, such as a major version, can move one file only. Until 2026-11-10 each
directory had an entry and a pull request of its own, and each failed this
check whenever it moved a crate that both files share.

1. Put the root and fuzz updates in one branch, if they are not.
   - Take the root update first. That is the version that ships.
   - If you regenerate `THIRD-PARTY-NOTICES.md`, do it after the root
     update: `python3 scripts/build-third-party-notices.py`.
2. Run `python3 scripts/check-lockfile-drift.py`. Each line names the crate,
   both version sets, and the command that aligns it, for example:

   ```bash
   cargo update --manifest-path fuzz/Cargo.toml -p clap@4.6.7 --precise 4.6.3
   ```

3. Run the commands it names, then run the check again. Moving one crate can
   move the crates that depend on it, so repeat until it reports no lines.
4. If a dependency that only the fuzz tree has needs a version that
   `Cargo.lock` lacks, there are two choices:
   - move `Cargo.lock` to that version with `cargo update -p <crate>`, and
     regenerate `THIRD-PARTY-NOTICES.md`;
   - or add an exception to `EXCEPTIONS` that gives the reason.

**Verify.**

1. Run the check. It exits 0 and prints one `ok:` line.

   ```bash
   python3 scripts/check-lockfile-drift.py
   # ok: 210 crates in both lockfiles, every fuzz/Cargo.lock version is one Cargo.lock has (0 exceptions)
   ```

2. Build the fuzz targets with the aligned versions. This is CI's
   `Clippy the fuzz targets` step.

   ```bash
   (cd fuzz && cargo clippy --all-targets -- -D warnings)
   ```

**Troubleshooting.**

- **A line says `Cargo.lock has no N.x line`.** No `--precise` target exists
  on that semver-compatible line. A crate in the fuzz tree pulls in a
  release line that the main crate does not use. One example is `shlex` 2,
  which `cc` 1.4 pulls in. Align the crate that pulls it in, which is `cc`
  here. The line for that crate is in the same output. Then run the check
  again.
- **`NOT CHECKED` and exit status 2.** A lock file is missing, does not parse,
  or lists no packages, or an exception lacks a crate, versions or a
  reason. The message names which one. A check that did not run is not a pass.
- **A line says `stale exception`.** The drift that the exception allowed is
  gone. Remove the exception from `EXCEPTIONS`.
- **`cargo update --precise` refuses the version.** Another crate in the fuzz
  tree requires a newer release. Run
  `cargo tree --manifest-path fuzz/Cargo.toml -i <crate>@<version>` to find
  it, and align that crate first.

### Updating vendored files

A few files come from other projects' releases. The repository holds copies
of them, rather than fetching them with a package manager.

- Dependabot and `cargo audit` do not see them.
- So nothing tells you when a new version comes out.
- Each one has a row in the "Vendored files" table of
  [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md). The row names its
  version, where it came from, its license and its SHA-256.

| File | What it is | Where a new version comes from |
|---|---|---|
| [`website/static/js/mermaid.min.js`](website/static/js/mermaid.min.js) | Mermaid, which draws the site's diagrams | `dist/mermaid.min.js` in the `mermaid` package on the `npm` registry |
| [`website/static/js/scalar.min.js`](website/static/js/scalar.min.js) | Scalar, which renders the REST API reference | `dist/browser/standalone.js` in the `@scalar/api-reference` package on the `npm` registry |
| [`tests/schemas/publisher/vcon_json_schema.json`](tests/schemas/publisher/vcon_json_schema.json) | The vCon working group's JSON schema, a test fixture | `vcon_json_schema.json` at a commit of [draft-ietf-vcon-vcon-core](https://github.com/ietf-wg-vcon/draft-ietf-vcon-vcon-core) |

To update one:

- Download the new release and copy the file over the old one unchanged.
  - For a package on the `npm` registry, `npm pack <package>@<version>`
    downloads the release tarball without installing anything.
- In `VENDORED` in
  [`scripts/build-third-party-notices.py`](scripts/build-third-party-notices.py),
  change the file's version and SHA-256.
  - `sha256sum <file>` prints the new hash.
- Regenerate the notices with `python3 scripts/build-third-party-notices.py`.
  Commit both files.
- For the vCon schema, also change `VCON_PUBLISHER_COMMIT` and
  `VCON_PUBLISHER_SHA256` in
  [`tests/json_schema_test.rs`](tests/json_schema_test.rs).
  - A test there then checks that sipnab's own
    `tests/schemas/vcon.schema.json` still differs from the new file only
    where it documents a deviation.

`every_vendored_file_is_recorded_with_its_version` in
[`tests/docs_drift_test.rs`](tests/docs_drift_test.rs) fails in these cases:

- a file's hash is not the one recorded,
- a script's recorded version is not the one the script itself contains,
- a new minified script under `website/static/js/` has no row yet.

### Updating code adapted from other projects

One source file adapts another project's code, and sipnab compiles it. It
keeps that project's license and copyright notice in its header,
and has a row in the "Adapted code" table of
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

| File | What it is | Where it came from |
|---|---|---|
| [`src/tui/input_parse.rs`](src/tui/input_parse.rs) | crossterm's Unix input parser, which turns the bytes the TUI reads from its terminal into key, mouse and paste events | `src/event/sys/unix/parse.rs` and the `Parser` of `src/event/source/unix/mio.rs` in [crossterm](https://github.com/crossterm-rs/crossterm) 0.29.0 |

When `Cargo.lock` moves crossterm to a new version:

- Compare the two crossterm files of the new version with the old ones, and
  carry each change into `src/tui/input_parse.rs`.
- Record crossterm's events again, then paste the table the run prints over
  `CROSSTERM_0_29` in `src/tui/input_parse.rs`:

  ```bash
  cargo test --features tui --lib record_crossterm_events -- --ignored --nocapture
  ```

- Change the version and commit in the file's header and in `ADAPTED` in
  [`scripts/build-third-party-notices.py`](scripts/build-third-party-notices.py),
  then regenerate the notices.

`every_adapted_file_keeps_its_origin_and_license` in
[`tests/docs_drift_test.rs`](tests/docs_drift_test.rs) fails when a file
under `src/` says `Adapted from` in its header and has no row, or when its
header does not carry the row's license notice, version and commit.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) format:

```text
feat: add --nat-issues diagnostic alias
fix: handle empty Contact header without panic
docs: update CLI reference with new output flags
refactor: extract SDP parser into its own module
test: add pcap round-trip tests for IPv6
```

## Pull request process

<!-- The OpenSSF badge answer for test_policy quotes the fourth item verbatim, and
tests/openssf_badge_test.rs holds the quote to this line, so its wording stays. -->
<!-- vale sipnab.Substitutions = NO -->

- Fork the repository and create a feature branch from `main`.
- Keep changes focused -- one logical change per PR.
- Ensure the CI gate passes locally. Beyond `scripts/check-rustfmt.sh` and
  `cargo test --all-features`, CI enforces:
  - `cargo clippy --workspace --all-features --all-targets -- -D warnings`
  - a reduced-feature matrix that must pass
    `cargo clippy --no-default-features --features <combo> --tests -- -D warnings`
    for every combination the `features` job of `.github/workflows/ci.yml`
    lists, the default features among them (`wasm` gets a wasm32
    `cargo check`)
  - a docs gate
    (`RUSTDOCFLAGS=-D warnings cargo doc --no-deps --all-features`)
  - `cargo audit` + `cargo deny`
  - `fuzz-check` (the fuzz targets must compile on nightly)
- Add or update tests for new functionality.
- Update documentation if you add or change CLI flags or config keys.
- Describe the "why" in the PR body, not just the "what".

<!-- vale sipnab.Substitutions = YES -->

## Code review

A change to `main` goes through a review and the required checks before it
merges. The reviewer can be an AI coding agent. This section says:

- who reviews it,
- how,
- what the review checks,
- what a change needs before it can merge.

Where a setting or a file enforces a rule rather than a person, the rule names
it.

### Who reviews

- **AI coding agents** review each other's work, as
  [AI_POLICY.md](AI_POLICY.md) says.
- **The maintainer** listed in [MAINTAINERS.md](MAINTAINERS.md) does not read
  every change before it reaches `main`. The maintainer sets the rules and the
  quality standards, decides what the project builds, and takes full
  responsibility for everything merged.

Every change goes through the same pull request, the same checklist and the
same required checks, whoever wrote it.

- [`.github/CODEOWNERS`](.github/CODEOWNERS) assigns the whole tree
  (`*  @NormB`). So GitHub requests a review from the maintainer when a pull
  request opens. That request does not block the merge.
- Branch protection on `main` requires zero approving reviews. sipnab has one
  maintainer today, and requiring one would block every change the only
  maintainer makes.
- When a second maintainer joins (see
  [Getting commit access](MAINTAINERS.md#getting-commit-access)), the
  requirement becomes one approving review from someone other than the author.

### How a review works

- **Through a pull request only.**
  - Branch protection on `main` requires a pull request. It applies to
    administrators too.
  - So nobody pushes to `main` directly.
  - `tests/branch_protection_drift_test.rs` fails if that setting and this
    documentation disagree.
- **Against the checklist.** The reviewer works through the checklist in
  [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) and
  the points below.
- **In the pull request's conversation.**
  - Questions and requested changes go in review comments.
  - Branch protection requires someone to resolve every conversation before
    the pull request merges.
  - A new push dismisses an earlier approval. So an approval always covers the
    code that merges.

### What the reviewer checks

- **Correctness, with tests.** The change does what its description says. It
  comes with a test that fails without the change and passes with it.
- **Documentation.** The change updates the docs for any new or changed flag,
  config key or behavior, as [Documentation](#documentation) describes.
- **Security impact.** The reviewer asks two questions:
  - Which trust boundary in the [threat model](docs/threat-model.md) does the
    change touch? Examples are capture input, HEP senders, API clients or
    plugins.
  - Does it weaken the checks listed there?
  - A change that moves a boundary updates that page.
- **Dependencies.** A new or updated crate meets the rules in
  [Dependencies](#dependencies). `cargo deny check` enforces some of them. The
  reviewer checks the rest.
- **No secrets and no private names.**
  - Nothing in the diff is a token, a password, or a private hostname, address
    or path.
  - The repository has GitHub secret scanning with push protection turned on.
  - `tests/private_identity_test.rs` enforces the rules in
    [Never publish a machine, an account, or a network](#never-publish-a-machine-an-account-or-a-network).
- **Public claims match the code.** Anything the change says in the README,
  the site or the docs is true of the code as merged.
- **A changelog entry.** A user-visible change adds an entry under
  `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md), in
  [the format of an entry](docs/internals/build-ci-release.md#the-format-of-an-entry).
- **The sign-off.** Every commit carries a DCO sign-off, as
  [Signing off commits](#signing-off-commits) describes.

### What a change needs before it can merge

A pull request is acceptable when all of these hold:

- **The required checks are green.**
  - Branch protection on `main` requires `CI success`, `Commit messages and PR
    title name no private identity` and `DCO`.
  - It requires the branch to be up to date with `main` before it merges.
  - `CI success` passes only when every CI job it depends on passes.
  - `DCO` passes when every commit of the branch carries a sign-off, or needs
    none.
- **Every commit carries a signature.**
  - Branch protection on `main` requires signed commits. So GitHub refuses a
    merge that contains an unsigned or unverified one.
  - The `pre-push` hook refuses an unsigned commit before it leaves your
    machine.
  - To re-sign the last commit, run `git commit --amend -S --no-edit`.
  - To re-sign every commit since `<base>`, run
    `git rebase --exec 'git commit --amend --no-edit -S' <base>`.
- **No review conversation stays open.** Branch protection blocks the merge
  until someone marks each one resolved.
- **The reviewer agrees** that the change meets the pull request template
  checklist and the points under
  [What the reviewer checks](#what-the-reviewer-checks).
  - The contributor says so in the template checklist.
  - The reviewer confirms it.

## Reporting bugs

Open a GitHub issue with:
- sipnab version (`sipnab --version`)
- OS and architecture
- Steps to reproduce
- Expected vs. actual behavior
- A pcap or SIP trace if applicable (sanitize credentials first)

## Security vulnerabilities

Do **not** open a public issue. See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.
