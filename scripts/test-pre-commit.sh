#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

# BDD test for .githooks/pre-commit's homepage-test-count logic.
#
# Regression under test: the hook used to run `cargo test --features full`
# a SECOND time (in the count step) after step 2 already ran it. That second
# run could race a concurrent cargo on the target dir, abort a binary's
# compile, drop its `test result:` line, and silently undercount the homepage
# assertion — producing a false FAIL that self-heals on retry.
#
# SCENARIOS:
#   1. The hook runs the source gates exactly ONCE, and no doctest: the suite
#      runs in CI since 2026-12-02.
#   2. A literal count in the homepage template, or a template that stopped
#      loading the generated count, is rejected.
#   3. A non-zero test exit is rejected at step 2 (fails "retry"), so a
#      truncated run can never reach the count comparison.
#   4. Gate 8 advises and never blocks.
#   (5, 6 and 6b tested the unwrap scanner, removed: clippy's abort lints,
#   denied by -D warnings, replaced it.)
#
# The hook is EXECUTED, in a throwaway git repo with `cargo` stubbed onto PATH.
# It used to be grepped instead, and the greps are what let two of the exact
# regressions this file names slip back in -- see the sandbox comment below.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)
HOOK="$REPO_ROOT/.githooks/pre-commit"

# Every git command below must act on a throwaway repository, never on the one
# whose hook (or whose GIT_DIR-carrying shell) runs this script: see
# scripts/lib-git-sandbox.sh. Cleared once, here, for the whole script and the
# hooks it runs.
. "$REPO_ROOT/scripts/lib-git-sandbox.sh"
clear_git_env

PASS=0
FAIL=0
# A scenario whose ASSERTION is only true on one platform. Counted separately
# and printed in the summary, because the alternative -- quietly not running it
# -- is the "green means nothing" shape this whole file exists to prevent. SKIP
# is never a pass and never a failure; it is the harness saying which coverage
# this host did not provide, so `0 skipped` on Linux is the real total.
SKIP=0
ok()   { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1"; }
skip() { SKIP=$((SKIP + 1)); printf 'SKIP: %s\n' "$1"; }

# ── The sandbox: run the REAL hook against a stubbed cargo ─────────────────
# Built by scripts/lib-hook-sandbox.sh, which says why the hook is executed
# rather than grepped. scripts/tests/test_gate_cache_hooks.py builds the same
# sandbox, so the two harnesses run the hook against one fixture.
. "$REPO_ROOT/scripts/lib-hook-sandbox.sh"

# Sets HOOK_OUT and HOOK_RC. Deliberately does NOT echo: a caller writing
# `OUT=$(run_hook "$D")` would run it in a subshell, where the assignment to
# HOOK_RC is discarded and the parent reads a STALE exit code from an earlier
# run. The first draft of this file did exactly that and reported gate 8 as
# blocking when the hook had returned 0 -- the same "success you did not
# observe" shape these scenarios exist to catch, in the test itself.
HOOK_OUT=""
HOOK_RC=0
run_hook() { # run_hook <sandbox-dir>
	set +e
	# SIPNAB_HOOK_ANY_TREE=1: the repository's hook, run against a sandbox,
	# is the "hook from another checkout" shape its first check refuses;
	# Scenario 0 proves that it does.
	HOOK_OUT=$(cd "$1" && PATH="$1/bin:$PATH" SIPNAB_HOOK_ANY_TREE=1 bash "$HOOK" 2>&1)
	HOOK_RC=$?
	set -e
}

# ── Scenario 0: a hook from another checkout refuses to gate this one ──────
# `core.hooksPath` was an absolute path into one checkout, so every worktree
# ran that checkout's branch's hooks: on 2026-09-29 that was a branch whose
# pre-commit lacked the sipnab-bpf-types step, and commits on main went
# through without it, silently. The hook now checks it is the tree's own.
D=$(sandbox 1)
set +e
FOREIGN_OUT=$(cd "$D" && PATH="$D/bin:$PATH" env -u SIPNAB_HOOK_ANY_TREE bash "$HOOK" 2>&1)
FOREIGN_RC=$?
set -e
if [ "$FOREIGN_RC" -ne 0 ] && printf '%s' "$FOREIGN_OUT" | grep -qF 'core.hooksPath .githooks'; then
	ok "a hook from another checkout blocks and says how to point git at this tree's"
else
	bad "a hook from another checkout gated this tree (rc=$FOREIGN_RC): $FOREIGN_OUT"
fi
# ...and the same file installed as the tree's OWN hook gets past that check.
mkdir -p "$D/.githooks"
cp "$HOOK" "$D/.githooks/pre-commit"
set +e
OWN_OUT=$(cd "$D" && PATH="$D/bin:$PATH" env -u SIPNAB_HOOK_ANY_TREE bash .githooks/pre-commit 2>&1)
set -e
if printf '%s' "$OWN_OUT" | grep -qF 'Formatting' \
	&& ! printf '%s' "$OWN_OUT" | grep -qF 'core.hooksPath .githooks'; then
	ok "the tree's own hook passes the same-checkout check"
else
	bad "the tree's own hook was refused as foreign: $OWN_OUT"
fi
rm -rf "$D"

# ── Scenario 1: exactly one source-gate invocation, measured by running it ─
D=$(sandbox 264 1600 974)
run_hook "$D"
# `cargo test -p sipnab-bpf-types` is a separate, deliberate run of another
# package and is not what this counts.
RUNS=$(grep -c '^nextest run --profile suite --features full' "$D/cargo-invocations" || true)
if [ "$RUNS" -eq 1 ]; then
	ok "hook ran the source gates exactly once (counted $RUNS actual invocations)"
else
	bad "hook must run the source gates exactly once, it ran them $RUNS times: $(cat "$D/cargo-invocations")"
fi
if grep -q '^nextest run --profile suite .*--test sandbox_gate_test' "$D/cargo-invocations" \
	&& ! grep -q -- '--test sandbox_suite_test' "$D/cargo-invocations"; then
	ok "hook ran the source gate and left the binary that runs sipnab to CI"
else
	bad "hook did not run exactly the source gates: $(cat "$D/cargo-invocations")"
fi
DOCS=$(grep -c -- '--doc' "$D/cargo-invocations" || true)
if [ "$DOCS" -eq 0 ]; then
	ok "hook runs no doctest: CI's suite runs them"
else
	bad "hook ran the doctests $DOCS times: $(cat "$D/cargo-invocations")"
fi

# ── Scenario 1b: the suite runs under nextest, with a deadline per test ────
# `cargo test` bounds no single test, so one hung test held the hook until
# its 30-minute watchdog (TEST-DEADLINE-NEXTEST-SIPNAB). The hook must run the
# suite through scripts/parallel-tests.py, whose `suite` nextest profile
# stops a test past its slow-timeout.
if grep -q '^nextest run --profile suite ' "$D/cargo-invocations"; then
	ok "hook runs the suite under nextest's suite profile"
else
	bad "hook ran the suite without nextest's suite profile: $(cat "$D/cargo-invocations")"
fi

# ── Scenario 1c: the suite runs without the private capture corpus ────────
# The pool used to inherit the shell's SIPNAB_CORPUS, so every corpus binary
# replayed the real captures in a DEBUG build on every commit: in the
# 2026-10-23 log the 15 slowest corpus binaries took 1,158.7 s of the
# suite's 1,882.7 s. pre-push runs the same binaries against the corpus under
# the optimized `corpus` profile, so the pool is started without
# SIPNAB_CORPUS and SIPNAB_VCON_DATASETS. Read from what the suite's cargo
# was handed, not from the hook's text.
#
# pool_env <sandbox> <SIPNAB_CORPUS value> <SIPNAB_VCON_DATASETS value>
# Runs the hook with both variables set (to the given values, empty allowed)
# plus a probe variable the hook has no reason to touch.
pool_env() {
	rm -f "$1/pool-env"
	set +e
	HOOK_OUT=$(cd "$1" && PATH="$1/bin:$PATH" SIPNAB_HOOK_ANY_TREE=1 \
		SIPNAB_CORPUS="$2" SIPNAB_VCON_DATASETS="$3" SIPNAB_HOOK_ENV_PROBE=kept \
		bash "$HOOK" 2>&1)
	HOOK_RC=$?
	set -e
}
# Its own sandbox: Scenario 2 below reuses Scenario 1's $D.
E=$(sandbox 1)
mkdir -p "$E/corpus" "$E/vcon"
pool_env "$E" "$E/corpus" "$E/vcon"
if [ ! -f "$E/pool-env" ]; then
	bad "the suite never ran, so its environment could not be read (rc=$HOOK_RC): $HOOK_OUT"
elif ! grep -qx 'SIPNAB_HOOK_ENV_PROBE=kept' "$E/pool-env"; then
	# Negative control: without it, an empty pool-env (a stub that recorded
	# nothing) would pass the two checks below.
	bad "the suite did not see a variable the hook leaves alone, so pool-env proves nothing: $(cat "$E/pool-env")"
else
	ok "the suite inherits the hook's environment (probe variable seen)"
fi
if [ -f "$E/pool-env" ] && ! grep -q '^SIPNAB_CORPUS=' "$E/pool-env"; then
	ok "the suite runs without SIPNAB_CORPUS"
else
	bad "the suite was handed SIPNAB_CORPUS, so every corpus binary replays it in a debug build: $(cat "$E/pool-env" 2>/dev/null)"
fi
if [ -f "$E/pool-env" ] && ! grep -q '^SIPNAB_VCON_DATASETS=' "$E/pool-env"; then
	ok "the suite runs without SIPNAB_VCON_DATASETS"
else
	bad "the suite was handed SIPNAB_VCON_DATASETS: $(cat "$E/pool-env" 2>/dev/null)"
fi
# Edge: set but EMPTY. tests/support/corpus.rs reads an empty SIPNAB_CORPUS as
# a corpus at "" (Some), not as unset, so blanking the variable is not
# removing it; only unsetting it is.
pool_env "$E" "" ""
if [ -f "$E/pool-env" ] && grep -qx 'SIPNAB_HOOK_ENV_PROBE=kept' "$E/pool-env" \
	&& ! grep -qE '^SIPNAB_(CORPUS|VCON_DATASETS)=' "$E/pool-env"; then
	ok "an empty SIPNAB_CORPUS or SIPNAB_VCON_DATASETS is removed, not passed on blank"
else
	bad "an empty corpus variable reached the suite (rc=$HOOK_RC): $(cat "$E/pool-env" 2>/dev/null)"
fi
rm -rf "$E"

# ── Scenario 2: the hook's count gate, exercised end to end ────────────────
# The hook runs no suite since 2026-12-02, so the gate checks the mechanism
# only: the template loads the generated count and states no literal one.
# CI's test-results job applies scripts/published-test-count.py to CI's run.
run_hook "$D"
if printf '%s' "$HOOK_OUT" | grep -q 'Homepage test count generated\.\.\. .*OK'; then
	ok "hook passes a template that loads the generated count"
else
	bad "hook did not pass a template that loads the generated count; output was: $HOOK_OUT"
fi

# And it must FAIL when a literal count comes back into the template --
# otherwise the above proves only that the gate is quiet, not that it checks.
# The hand-set number is what made every pair of test-adding pull requests
# conflict. Every platform blocks: nothing here depends on the host's suite.
#
# Write-to-temp-and-move rather than `sed -i`. `sed -i EXPR FILE` is the GNU
# spelling; BSD sed takes the backup SUFFIX as -i's argument, so on macOS it
# read the expression as the suffix and the filename as the script, and
# answered `sed: 1: "/var/folders/...": invalid command code f` (measured
# 2026-08-19, macOS 26.5.2/aarch64). Under `set -eu` that aborted the whole
# harness mid-run. The portable form has no `-i` to disagree about.
sed 's/{{ suite.automated_tests }} automated tests/9999 automated tests/' \
	"$D/website/templates/index.html" >"$D/index.html.new"
mv "$D/index.html.new" "$D/website/templates/index.html"
run_hook "$D"
if [ "$HOOK_RC" -ne 0 ] && printf '%s' "$HOOK_OUT" | grep -q 'literal test count: 9999 automated tests'; then
	ok "hook rejects a literal test count in the homepage template"
else
	bad "hook accepted a literal '9999 automated tests' (rc=$HOOK_RC): $HOOK_OUT"
fi
rm -rf "$D"

# ...and a template that stopped loading the generated file.
D=$(sandbox 5)
sed 's/load_data(path="data\/test-count.toml", required=false)/false/' \
	"$D/website/templates/index.html" >"$D/index.html.new"
mv "$D/index.html.new" "$D/website/templates/index.html"
run_hook "$D"
if [ "$HOOK_RC" -ne 0 ] && printf '%s' "$HOOK_OUT" | grep -q 'no longer loads data/test-count.toml'; then
	ok "hook rejects a template that no longer loads the generated count"
else
	bad "hook accepted a template that does not load data/test-count.toml (rc=$HOOK_RC): $HOOK_OUT"
fi
rm -rf "$D"

# ── Scenario 2b: gate 4 derives the export list from src/wasm.rs ───────────
# The list used to be twelve hand-kept names in the hook and twelve more in
# tests/wasm_exports_test.rs, while src/wasm.rs exported sixteen. Adding an
# export to the Rust source and not to the glue is precisely the "stale WASM
# build" the gate claims to catch, and a hand-kept list cannot: a NEW function
# is by definition not on it.
D=$(sandbox 10)
echo '    pub fn brand_new_export(&self) -> u8 { 1 }' >> "$D/src/wasm.rs"
run_hook "$D"
if [ "$HOOK_RC" -ne 0 ] && printf '%s' "$HOOK_OUT" | grep -q 'brand_new_export'; then
	ok "gate 4 catches a new src/wasm.rs export missing from the glue"
else
	bad "gate 4 missed a new export absent from the glue; output: $HOOK_OUT"
fi
rm -rf "$D"

# ── Scenario 2c: RETIRED with gate 7 ───────────────────────────────────────
# Gate 7 demanded a rebuilt sipnab_bg.wasm beside any src/wasm.rs change, and
# this scenario proved it could not be satisfied by touching the glue alone.
# Both are gone: the binary is no longer committed (it is built at deploy time
# and tripped OpenSSF Scorecard's Binary-Artifacts check), so a gate demanding
# it be restaged would block every src/wasm.rs commit forever. The export
# guard that DOES still work is exercised by tests/wasm_exports_test.rs and
# scripts/check-wasm-exports.py, both of which read the committed glue.

# ── Scenario 3: the step-2 gate rejects a non-zero (partial) run ────────────
COMPLETE=$(printf '%s\n' \
	'test result: ok. 264 passed; 0 failed; 0 ignored' \
	'test result: ok. 1600 passed; 0 failed' \
	'test result: ok. 974 passed; 0 failed')
# Mirrors the hook's guard: [ "$TEST_RC" -ne 0 ] || grep -q "FAILED\|error["
gate() { # args: rc, output
	if [ "$1" -ne 0 ] || printf '%s' "$2" | grep -q "FAILED\|error\["; then
		echo "reject"
	else
		echo "proceed"
	fi
}
[ "$(gate 0 "$COMPLETE")" = "proceed" ] \
	&& ok "clean run (rc=0) proceeds to the count" \
	|| bad "clean run should proceed"
[ "$(gate 101 "$COMPLETE")" = "reject" ] \
	&& ok "compile-aborted run (rc=101) is rejected before counting" \
	|| bad "non-zero exit must be rejected at step 2"

# ── Scenario 4: gate 8 (developer-docs coupling) is advisory ───────────────
# The gate flags staged files that docs/internals/ cites, so a contributor is
# reminded to check the prose. It must NEVER block a commit: hard-failing on
# every edit to a cited file would fire on routine typo fixes and train people
# to bypass the hook. The blocking check is dev_docs_drift_test.
if grep -q 'Developer-docs coupling' "$HOOK"; then
	ok "hook carries the developer-docs coupling gate"
else
	bad "hook is missing the developer-docs coupling gate"
fi

# Advisory means "a commit with a cited file staged still succeeds" — so stage
# one and see whether the hook lets it through.
#
# This replaced two stacked proxies. The block was located with
# `awk '/8\. Developer docs cite code/,/All pre-commit checks passed/'`, so
# rewording a COMMENT made GATE8 the empty string and the check vacuous; and
# absence of the literal word "exit" stood in for "cannot block a commit",
# though the hook runs under `set -e`, where a bare `false` blocks with no
# "exit" anywhere. Rewording the header and adding `exit 1` left this reporting
# "gate 8 contains no exit" while a real commit of a cited file was REFUSED.
D=$(sandbox 10)
printf 'See [pipeline](../../src/lib.rs).\n' > "$D/docs/internals/x.md"
( cd "$D" && git add -A && git commit -qm docs )
printf 'pub fn prod() -> u8 { 2 }\n' > "$D/src/lib.rs"
( cd "$D" && git add src/lib.rs )
run_hook "$D"
if [ "$HOOK_RC" -eq 0 ]; then
	ok "a commit staging a cited file is allowed through (gate 8 is advisory)"
else
	bad "gate 8 BLOCKED a commit staging a cited file — it must only advise; output: $HOOK_OUT"
fi
if printf '%s' "$HOOK_OUT" | grep -q 'REVIEW'; then
	ok "gate 8 still prints REVIEW for a staged cited file"
else
	bad "gate 8 did not notice a staged cited file at all; output: $HOOK_OUT"
fi
rm -rf "$D"

# The cited-file set the gate matches against, built from the real pages so a
# broken regex or sed pipeline shows up here.
CITED=$(grep -rhoE '\]\((\.\./)+[a-zA-Z0-9_./-]+\)' "$REPO_ROOT"/docs/internals/*.md 2>/dev/null \
	| sed -E 's/^\]\(//; s/\)$//; s#(\.\./)+##' | sort -u)
if printf '%s\n' "$CITED" | grep -qx 'src/pipeline.rs'; then
	ok "cited-file extraction resolves ../../src/pipeline.rs to src/pipeline.rs"
else
	bad "cited-file extraction failed — gate 8 would match nothing"
fi

# Mirrors the hook's decision: skip entirely when docs/internals/ is staged,
# else REVIEW when a staged path is cited.
CITED_FILE=$(mktemp)
trap 'rm -f "$CITED_FILE" "$STAGED_FILE"' EXIT
printf '%s\n' "$CITED" > "$CITED_FILE"
STAGED_FILE=$(mktemp)

coupling() { # arg: newline-separated staged paths
	if printf '%s\n' "$1" | grep -q '^docs/internals/'; then
		echo "OK"
		return
	fi
	printf '%s\n' "$1" | sort -u > "$STAGED_FILE"
	if [ -n "$(comm -12 "$STAGED_FILE" "$CITED_FILE")" ]; then
		echo "REVIEW"
	else
		echo "OK"
	fi
}

[ "$(coupling 'src/pipeline.rs')" = "REVIEW" ] \
	&& ok "a staged cited file yields REVIEW" \
	|| bad "staged src/pipeline.rs should yield REVIEW"
[ "$(coupling 'docs/internals/README.md
src/pipeline.rs')" = "OK" ] \
	&& ok "staging docs/internals/ alongside a cited file is quiet" \
	|| bad "a staged docs/internals/ change must skip the notice"
[ "$(coupling 'Cargo.lock')" = "OK" ] \
	&& ok "an uncited staged file is quiet" \
	|| bad "Cargo.lock is not cited and should be quiet"

# ── Scenario 7: a prose gate that FINDS something says what it found ───────
# The regression: `set -e` is on, `prose_vale_run` is a simple command, and the
# CONTRACT in scripts/prose-gates.sh has it return 1 for "the tool ran and found
# something". `set -e` therefore killed the hook on that return -- BEFORE the
# `case $?` written to render it -- and before the `rm -f "$PROSE_OUTPUT"` that
# would at least have left the findings on disk. What an operator saw was the
# literal string `  Vale... ` and exit 1: no findings, no file names, no
# "Commit blocked" line, and nothing to distinguish a prose failure from a hook
# that crashed. Measured 2026-08-24 against the real hook.
#
# Both gates are exercised, because they are two copies of one shape and the
# first fix touched only one of them.
prose_sandbox() { # prose_sandbox <vale-exit> <codespell-exit>; echoes the dir
	_p=$(sandbox 100)
	mkdir -p "$_p/.github/workflows" "$_p/.config"
	cp "$REPO_ROOT/scripts/prose-gates.sh" "$_p/scripts/"
	# The pin the stub below must match. prose_vale_pin() reads it from here,
	# and a mismatch is return 2 (NOT CHECKED), which is neither arm under test.
	printf "env:\n  VALE_VERSION: '9.9.9'\n" > "$_p/.github/workflows/quality.yml"
	# The same for codespell: prose_codespell_pin() reads the version from the
	# requirements file, and the stub below reports it.
	echo 'codespell==9.9.9 --hash=sha256:0' > "$_p/scripts/requirements-codespell.txt"
	echo 'docs' > "$_p/.config/vale-paths.txt"
	echo 'docs' > "$_p/.config/codespell-paths.txt"
	mkdir -p "$_p/docs"
	echo 'Some prose.' > "$_p/docs/page.md"

	cat > "$_p/bin/vale" <<-EOF
		#!/bin/sh
		case "\$1" in --version) echo "vale version 9.9.9"; exit 0 ;; esac
		echo "docs/page.md:1:1  error  A findable prose problem  Some.Rule"
		exit $1
	EOF
	cat > "$_p/bin/codespell" <<-EOF
		#!/bin/sh
		case "\$1" in --version) echo "9.9.9"; exit 0 ;; esac
		echo "docs/page.md:1: a findable spelling problem"
		exit $2
	EOF
	chmod +x "$_p/bin/vale" "$_p/bin/codespell"
	( cd "$_p" && git add -A && git commit -qm prose )
	echo "$_p"
}

# Vale left the hook on 2026-12-02 (CI's Docs job runs it): a vale that
# would find something is never asked.
D=$(prose_sandbox 1 0)
run_hook "$D"
if [ "$HOOK_RC" -eq 0 ] && ! printf '%s' "$HOOK_OUT" | grep -q 'A findable prose problem'; then
	ok "the hook runs no vale, so a vale finding does not block the commit"
else
	bad "the hook ran vale (rc=$HOOK_RC): $HOOK_OUT"
fi
rm -rf "$D"

D=$(prose_sandbox 0 1)
run_hook "$D"
if printf '%s' "$HOOK_OUT" | grep -q 'a findable spelling problem'; then
	ok "a codespell finding reaches the operator instead of dying with set -e"
else
	bad "codespell found something and the hook printed nothing about it: $HOOK_OUT"
fi
if [ "$HOOK_RC" -ne 0 ] && printf '%s' "$HOOK_OUT" | grep -q 'Commit blocked'; then
	ok "a codespell finding blocks the commit, and says so"
else
	bad "a codespell finding must block and name itself; rc=$HOOK_RC out: $HOOK_OUT"
fi
rm -rf "$D"

# The clean arm, so the two above are not passing because the hook prints
# everything unconditionally: with both tools silent the gate must say OK and
# carry on to the gates after it.
D=$(prose_sandbox 0 0)
run_hook "$D"
if printf '%s' "$HOOK_OUT" | grep -q 'Codespell... .*OK'; then
	ok "a clean tree passes the prose gates rather than reporting a finding"
else
	bad "a clean prose run must render OK: $HOOK_OUT"
fi
rm -rf "$D"

# ── Scenario P: the gitignored inputs are checked before anything runs ────
# A fresh worktree has none of them. The hook used to discover the G.729
# test vectors missing 25 minutes into the suite, on 52 failing tests. It now
# refuses at once, naming the command for each missing input, before any gate
# runs: the stub cargo logs every call, and it must not have been called.
# Since 2026-12-02 the one input it needs is the pinned cargo-nextest, which
# runs the source gates.
prereq_sandbox() { # echoes a sandbox holding every prerequisite
	_p=$(sandbox 1)
	mkdir -p "$_p/crates/g729" "$_p/.vale/styles/Google"
	printf '[package]\nname = "sipnab-g729"\n' > "$_p/crates/g729/Cargo.toml"
	cp "$REPO_ROOT/.vale.ini" "$_p/.vale.ini"
	printf '#!/bin/sh\nexit 0\n' > "$_p/bin/vale"
	chmod +x "$_p/bin/vale"
	# A placeholder at every path the fetcher writes, read from its own pins.
	python3 -I -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("fetch", sys.argv[1])
fetch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch)
for entry in {**fetch.ALL_PINS, **fetch.G7291_PINS}:
    path = fetch.destination(sys.argv[2], entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x")
' "$REPO_ROOT/scripts/fetch-g729-vectors.py" "$_p/crates/g729/test-vectors"
	echo "$_p"
}

# refused_at_once <case> <command...>: after run_hook, the hook must have
# refused, printed each command, run no gate and called no cargo, in seconds.
refused_at_once() {
	_case=$1
	shift
	_why=""
	[ "$HOOK_RC" -ne 0 ] || _why="$_why exit 0;"
	for _cmd in "$@"; do
		printf '%s' "$HOOK_OUT" | grep -qF "run: $_cmd" || _why="$_why no 'run: $_cmd';"
	done
	! printf '%s' "$HOOK_OUT" | grep -qF 'Formatting' || _why="$_why a gate ran;"
	[ ! -s "$D/cargo-invocations" ] || _why="$_why cargo ran;"
	[ "$PREREQ_SECONDS" -le 10 ] || _why="$_why took ${PREREQ_SECONDS}s;"
	if [ -z "$_why" ]; then
		ok "$_case: refused at once with the command that fixes it"
	else
		bad "$_case:$_why out: $HOOK_OUT"
	fi
}

timed_hook() {
	: > "$D/cargo-invocations"
	_t0=$(date +%s)
	run_hook "$D"
	PREREQ_SECONDS=$(( $(date +%s) - _t0 ))
}

D=$(prereq_sandbox)
timed_hook
if [ "$HOOK_RC" -eq 0 ] && printf '%s' "$HOOK_OUT" | grep -qF 'Prerequisites... OK' \
	&& [ -s "$D/cargo-invocations" ]; then
	ok "with every prerequisite in place the hook checks them and goes on to the gates"
else
	bad "a provisioned tree must pass the prerequisite check and run the gates (rc=$HOOK_RC): $HOOK_OUT"
fi
rm -rf "$D"

# The G.729 vectors (read by the suite) and the Vale style package (read by
# Vale) are no prerequisite since 2026-12-02: the hook runs neither the suite
# nor Vale. A tree without them goes on to the gates.
D=$(prereq_sandbox)
rm -rf "$D/crates/g729/test-vectors" "$D/.vale/styles/Google"
timed_hook
if [ "$HOOK_RC" -eq 0 ] && printf '%s' "$HOOK_OUT" | grep -qF 'Prerequisites... OK' \
	&& ! printf '%s' "$HOOK_OUT" | grep -qF 'run: python3 scripts/fetch-g729-vectors.py' \
	&& ! printf '%s' "$HOOK_OUT" | grep -qF 'run: vale sync' && [ -s "$D/cargo-invocations" ]; then
	ok "a tree without the G.729 vectors or the Vale package is not refused, and its gates run"
else
	bad "a tree without the G.729 vectors or the Vale package was refused (rc=$HOOK_RC): $HOOK_OUT"
fi
rm -rf "$D"

# cargo-nextest runs the suite, at the version .config/nextest.toml pins.
NEXTEST_PIN=$(sed -n 's/^nextest-version = { required = "\(.*\)" }$/\1/p' "$REPO_ROOT/.config/nextest.toml")
D=$(prereq_sandbox)
rm -f "$D/nextest-version"
timed_hook
refused_at_once "cargo-nextest not installed" "cargo install cargo-nextest --locked --version $NEXTEST_PIN"
rm -rf "$D"

D=$(prereq_sandbox)
echo 0.0.1 > "$D/nextest-version"
timed_hook
refused_at_once "another cargo-nextest version installed" "cargo install cargo-nextest --locked --version $NEXTEST_PIN"
rm -rf "$D"

# A tree from before the check (no scripts/check-hook-prerequisites.py) is
# not refused for lacking it: the hook says it did not check, the way the
# prose gate does for a missing scripts/prose-gates.sh, and runs its gates.
D=$(sandbox 1)
rm -f "$D/scripts/check-hook-prerequisites.py"
timed_hook
if printf '%s' "$HOOK_OUT" | grep -qF 'Prerequisites... NOT CHECKED' \
	&& [ -s "$D/cargo-invocations" ]; then
	ok "a tree without the checker is told it was not checked, and its gates run"
else
	bad "a tree without the checker must be NOT CHECKED, not refused (rc=$HOOK_RC): $HOOK_OUT"
fi
rm -rf "$D"

# ── Scenario 9: a release-only commit runs the release gates, not the suite ─
# The 0.5.238 release commit spent 14 minutes in this hook running the whole
# suite on a version bump. scripts/release-only.py decides; these drive the
# REAL hook on a sandbox with a CHANGELOG and watch which cargo runs it makes.
#
# release_sandbox: a sandbox whose base commit has a CHANGELOG under
# [Unreleased], then the version 9.9.9 -> 9.9.10 and the heading staged.
release_sandbox() {
	_rd=$(sandbox 1)
	printf '# Changelog\n\n## [Unreleased]\n\n- a change\n' >"$_rd/CHANGELOG.md"
	( cd "$_rd" && git add CHANGELOG.md && git commit -qm changelog )
	sed -i.bak 's/^version = "9.9.9"$/version = "9.9.10"/' "$_rd/Cargo.toml" && rm -f "$_rd/Cargo.toml.bak"
	sed -i.bak 's/^## \[Unreleased\]$/## [9.9.10] - 2026-11-08/' "$_rd/CHANGELOG.md" && rm -f "$_rd/CHANGELOG.md.bak"
	( cd "$_rd" && git add Cargo.toml CHANGELOG.md )
	: >"$_rd/cargo-invocations"
	echo "$_rd"
}
D=$(release_sandbox)
run_hook "$D"
if [ "$HOOK_RC" -eq 0 ] && printf '%s' "$HOOK_OUT" | grep -qF 'release-only: 9.9.9 -> 9.9.10'; then
	ok "a staged release bump passes and the hook names the release-only proof"
else
	bad "a staged release bump was not handled as release-only (rc=$HOOK_RC): $HOOK_OUT"
fi
if ! grep -q '^nextest run' "$D/cargo-invocations" && ! grep -q '^clippy' "$D/cargo-invocations"; then
	ok "a release-only commit runs neither the source gates nor clippy"
else
	bad "a release-only commit still ran the suite or clippy: $(cat "$D/cargo-invocations")"
fi
if grep -q '^test --features full --color never --test cli_flag_since_test .*--test docs_drift_test .*--test release_delivery_test' "$D/cargo-invocations"; then
	ok "a release-only commit runs the release test targets"
else
	bad "a release-only commit did not run the release test targets: $(cat "$D/cargo-invocations")"
fi
if printf '%s' "$HOOK_OUT" | grep -q 'Homepage test count generated\.\.\. .*OK'; then
	ok "a release-only commit still checks the homepage count mechanism"
else
	bad "the homepage count step did not run on the release-only commit: $HOOK_OUT"
fi
rm -rf "$D"

# A failing release test target blocks the commit.
D=$(release_sandbox)
: >"$D/fail-test"
run_hook "$D"
if [ "$HOOK_RC" -ne 0 ] && printf '%s' "$HOOK_OUT" | grep -qF '(the release test targets)' \
	&& printf '%s' "$HOOK_OUT" | grep -qF 'test stub_fails ... FAILED'; then
	ok "a failing release test target blocks a release-only commit"
else
	bad "a failing release test target did not block the release-only commit (rc=$HOOK_RC): $HOOK_OUT"
fi
rm -rf "$D"

# The same bump with a source change beside it is an ordinary commit.
D=$(release_sandbox)
echo 'pub fn prod() -> u8 { 2 }' >"$D/src/lib.rs"
( cd "$D" && git add src/lib.rs )
run_hook "$D"
if grep -q '^nextest run --profile suite' "$D/cargo-invocations" \
	&& ! printf '%s' "$HOOK_OUT" | grep -qF 'release-only:'; then
	ok "a release bump with a source change runs the source gates"
else
	bad "a release bump with a source change skipped the source gates: $(cat "$D/cargo-invocations")"
fi
rm -rf "$D"

# SIPNAB_GATE_NO_CACHE=1 runs every step, even on a release bump.
D=$(release_sandbox)
set +e
HOOK_OUT=$(cd "$D" && PATH="$D/bin:$PATH" SIPNAB_HOOK_ANY_TREE=1 SIPNAB_GATE_NO_CACHE=1 bash "$HOOK" 2>&1)
HOOK_RC=$?
set -e
if grep -q '^nextest run --profile suite' "$D/cargo-invocations"; then
	ok "SIPNAB_GATE_NO_CACHE=1 runs the source gates on a release bump"
else
	bad "SIPNAB_GATE_NO_CACHE=1 did not run the suite on a release bump: $(cat "$D/cargo-invocations")"
fi
rm -rf "$D"

# A tree without scripts/release-only.py (an older branch) runs every step.
D=$(release_sandbox)
rm -f "$D/scripts/release-only.py"
run_hook "$D"
if grep -q '^nextest run --profile suite' "$D/cargo-invocations"; then
	ok "a tree without the classifier runs the source gates"
else
	bad "a tree without the classifier skipped the suite: $(cat "$D/cargo-invocations")"
fi
rm -rf "$D"

# ── Scenario S: the hook runs no script test ───────────────────────────────
# The hook ran scripts/tests on every commit until 2026-12-02 (a mean of 351
# to 622 s in three worktrees' step logs). CI's Check job runs them on the
# exact tree a pull request holds, so the hook left them to CI. These drive
# the REAL hook on a sandbox with a scripts/tests directory whose one test
# appends a line to a file outside the tree each time it runs, and holds that
# it never runs, a failing one included.
#
# script_sandbox <test-body>: a sandbox whose base commit holds
# scripts/tests/test_marker.py with that body; echoes the directory. The
# marker file is "<dir>.mark".
script_sandbox() {
	_sd=$(sandbox 1)
	mkdir -p "$_sd/scripts/tests"
	printf 'import os\n\n\ndef test_marker():\n    with open(os.environ["SIPNAB_SCRIPT_MARK"], "a") as f:\n        f.write("ran\\n")\n%s\n' "$1" \
		>"$_sd/scripts/tests/test_marker.py"
	( cd "$_sd" && git add scripts/tests/test_marker.py && git commit -qm script-tests )
	echo "$_sd"
}
# Sets HOOK_OUT, HOOK_RC and SCRIPT_RUNS (how many times the test ran).
run_script_hook() { # run_script_hook <sandbox-dir>
	rm -f "$1.mark"
	set +e
	HOOK_OUT=$(cd "$1" && PATH="$1/bin:$PATH" SIPNAB_HOOK_ANY_TREE=1 SIPNAB_SCRIPT_MARK="$1.mark" bash "$HOOK" 2>&1)
	HOOK_RC=$?
	set -e
	SCRIPT_RUNS=0
	[ -f "$1.mark" ] && SCRIPT_RUNS=$(grep -c '^ran$' "$1.mark")
	rm -f "$1.mark"
	return 0
}
# A docs-only commit, a source-only commit and a commit under scripts/.
for _what in docs src scripts; do
	D=$(script_sandbox "")
	case $_what in
	docs) mkdir -p "$D/docs" && echo 'an install page' >"$D/docs/install.md" && ( cd "$D" && git add docs/install.md ) ;;
	src) echo 'pub fn prod() -> u8 { 3 }' >"$D/src/lib.rs" && ( cd "$D" && git add src/lib.rs ) ;;
	scripts) echo '# a comment' >>"$D/scripts/tests/test_marker.py" && ( cd "$D" && git add scripts/tests/test_marker.py ) ;;
	esac
	run_script_hook "$D"
	if [ "$HOOK_RC" -eq 0 ] && [ "$SCRIPT_RUNS" -eq 0 ] \
		&& ! printf '%s' "$HOOK_OUT" | grep -q 'Script tests'; then
		ok "a commit that stages $_what runs no script test"
	else
		bad "a $_what commit ran the script tests or named the step (rc=$HOOK_RC runs=$SCRIPT_RUNS): $HOOK_OUT"
	fi
	rm -rf "$D"
done

# A failing script test does not block the commit: CI's Check job holds it.
D=$(script_sandbox "$(printf '\n\ndef test_fails():\n    assert False\n')")
mkdir -p "$D/docs"
echo 'an install page' >"$D/docs/install.md"
( cd "$D" && git add docs/install.md )
run_script_hook "$D"
if [ "$HOOK_RC" -eq 0 ] && [ "$SCRIPT_RUNS" -eq 0 ]; then
	ok "a failing script test does not block a commit"
else
	bad "a failing script test blocked the commit or ran (rc=$HOOK_RC runs=$SCRIPT_RUNS): $HOOK_OUT"
fi
rm -rf "$D"

# ── Scenario W: the hook waits for the source gates without polling ────────
# Until 2026-12-02 the hook ran the suite in the background and polled for
# its end, and Scenario W held that poll to 0.1 s. The source gates run in
# the foreground, so the hook asks for no sleep at all, however long they
# take. A `sleep` on PATH records what the hook asks for.
D=$(sandbox 1)
SLEEP_BIN=$(command -v sleep)
printf '#!/bin/sh\necho "$1" >>"%s/sleep-invocations"\nexec "%s" "$@"\n' "$D" "$SLEEP_BIN" >"$D/bin/sleep"
chmod +x "$D/bin/sleep"
: >"$D/sleep-invocations"
echo 1 >"$D/sleep-nextest"
echo 'pub fn prod() -> u8 { 4 }' >"$D/src/lib.rs"
( cd "$D" && git add src/lib.rs )
run_hook "$D"
LOOKS=$(grep -c . "$D/sleep-invocations" || true)
if [ "$HOOK_RC" -eq 0 ] && grep -q '^nextest run --profile suite' "$D/cargo-invocations" && [ "$LOOKS" -eq 1 ]; then
	ok "the hook asks for no sleep while the source gates take a second (the one sleep is the stub's)"
else
	bad "the hook slept $LOOKS times around a one-second source-gate run (rc=$HOOK_RC): $(tr '\n' ' ' <"$D/sleep-invocations")"
fi
rm -rf "$D"

printf '\n%d passed, %d failed, %d skipped (host: %s)\n' \
	"$PASS" "$FAIL" "$SKIP" "$(uname -s)"
if [ "$SKIP" -ne 0 ]; then
	printf 'A SKIP is coverage this host could not provide, not coverage that\n'
	printf 'passed. Run on Linux for the full set.\n'
fi
[ "$FAIL" -eq 0 ]
