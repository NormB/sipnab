#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# The macOS tests, one rule for the two places that run them.
#
# Usage: scripts/mac-check.sh check              lints, crate and terminal tests
#        scripts/mac-check.sh test [I N]         the suite, or shard I (from 0) of N
#        scripts/mac-check.sh symbol-split       the release's symbol split
#        scripts/mac-check.sh root               the test files that need root
#        scripts/mac-check.sh all RECORD.json    the first three, without root,
#                                                and what came of them
#
# GitHub gives an account five macOS jobs at a time and its macOS runners are
# short of capacity: in December 2026 about one job in three got no runner. So
# the tests run on a Mac of the maintainer's before a release pull request
# (`all`, started by scripts/mac-record.py), and .github/workflows/macos.yml
# runs the first three at night, by hand, and after a release that has no record;
# macos-part.yml runs one of them for a release pull request.
# When the macOS files of a release are published:
# docs/internals/build-ci-release.md, "The macOS files".
#
# `all` runs as an ordinary user and never uses root: that Mac is somebody's
# own. The tests that need root skip there, each with a line that says so, and
# run on a GitHub runner on the tagged tree (`root`, a job of release.yml).
#
# RECORD.json names the commit, its tree, the time, the macOS version, the
# result, what each part came to, and each test that did not run with what it
# needs. `all` refuses a checkout with changes: the record would name a tree
# that was not tested.
#
# The system bash of macOS is 3.2, so this file uses nothing newer.
#
# Exit: 0 passed, 1 a test failed, 2 usage, 3 this machine cannot run them.

set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
	sed -n 's/^# Usage: /usage: /p; s/^#        scripts/       scripts/p' "$0" >&2
	exit 2
}
cannot() {
	printf 'mac-check: %s\n' "$*" >&2
	exit 3
}

# As CI's Linux jobs: a warning is an error.
export RUSTFLAGS="${RUSTFLAGS:--Dwarnings}"

# The test files that run on macOS and hold a test that needs root.
# scripts/tests/test_mac_record.py holds the list to the sources.
ROOT_TESTS="g729_install_drop_test privilege_drop_test"

check() {
	command -v tmux >/dev/null 2>&1 || cannot "tmux is missing: brew install tmux"
	cargo build --all-features --bins --examples
	cargo test -p sipnab-g729 --features std --test examples
	cargo test -p sipnab-bpf-types -p sipnab-common --features sipnab-common/fleet --no-fail-fast
	cargo test -p sipnab-message-check --no-fail-fast
	cargo clippy --workspace --all-features --all-targets -- -D warnings
	cargo clippy --no-default-features --lib -- -D warnings
	# The real TUI in a tmux terminal; #[ignore] keeps it out of the suite.
	cargo test --features tui --test tui_e2e_test -- --ignored
	# What is left of the TUI after each way it can lose its terminal
	# (MACOS-TUI-NOT-ENDING-AFTER-TMUX-KILL). Up to six minutes.
	cargo test --features tui --test tui_terminal_loss_test -- --ignored --nocapture --test-threads=1
}

suite() {
	# What a Mac here has: a test that needs one of these fails when it is
	# missing, and does not skip (src/test_prereq.rs). `all` has no root.
	needs=non-root,ca-bundle,non-loopback-address,git-checkout,git-dir,release-history
	[ -n "${MAC_CHECK_WITHOUT_ROOT:-}" ] || needs="sudo,$needs"
	export SIPNAB_REQUIRE_PREREQS="$needs"
	# Every platform's crates: release_pipeline_gate_test reads them offline.
	cargo fetch --locked
	if [ $# -eq 0 ]; then
		python3 scripts/parallel-tests.py -- --all-features
	else
		out=$(mktemp -d)
		python3 scripts/parallel-tests.py --shard-index "$1" --shard-count "$2" \
			--manifest "$out/shard.json" -- --all-features
	fi
}

# The whole files: a test in them that needs root fails here without it.
root() {
	set --
	for name in $ROOT_TESTS; do set -- "$@" --test "$name"; done
	SIPNAB_REQUIRE_PREREQS=sudo,non-root cargo nextest run --all-features --no-fail-fast "$@"
}

# scripts/split-debuginfo.sh checks the pairing itself; this looks again with
# the platform's own tools, and at a binary that still runs: an arm64 binary
# whose signature the strip broke is killed on launch.
symbol_split() {
	target=aarch64-apple-darwin
	RUSTFLAGS="$RUSTFLAGS $(bash scripts/split-debuginfo.sh --rustflags "$target")" \
		cargo build --release --target "$target" --no-default-features --features native --bin sipnab
	bin="${CARGO_TARGET_DIR:-target}/$target/release/sipnab"
	stem="$(mktemp -d)/sipnab-$target"
	bash scripts/split-debuginfo.sh "$bin" "$stem"
	"$bin" --version || { echo "::error::$bin does not run after the split"; return 1; }
	[ -s "$stem.dSYM.zip" ] || { echo "::error::no $stem.dSYM.zip after the split"; return 1; }
	of() { dwarfdump --uuid "$1" | awk '/^UUID:/ && !f { print $2; f = 1 }'; }
	uuid=$(of "$bin")
	symbols=$(of "$bin.dSYM")
	if [ -z "$uuid" ] || [ "$uuid" != "$symbols" ]; then
		echo "::error::UUID mismatch: $bin is '$uuid', $bin.dSYM is '$symbols'"
		return 1
	fi
	echo "macOS split OK: UUID $uuid"
}

all() {
	record=$1
	[ "$(uname -s)/$(uname -m)" = Darwin/arm64 ] || cannot "this is not a Mac with Apple silicon"
	[ -z "$(git status --porcelain)" ] || cannot "this checkout has changes, so its record would name another tree"
	[ "$(id -u)" -ne 0 ] || cannot "run this as an ordinary user, not as root"
	command -v tmux >/dev/null 2>&1 || cannot "tmux is missing"
	python3 scripts/fetch-g729-vectors.py
	# No test may become root on somebody's own Mac, whatever this account may
	# do: a `sudo` that refuses stands before the real one.
	kept=$(mktemp -d)
	printf '#!/bin/sh\necho "sudo: refused by scripts/mac-check.sh" >&2\nexit 1\n' > "$kept/sudo"
	chmod +x "$kept/sudo"
	export PATH="$kept:$PATH" MAC_CHECK_WITHOUT_ROOT=1
	# Each test that skips writes its line here (src/test_prereq.rs).
	export SIPNAB_PREREQ_SKIP_LEDGER="$kept/skipped.tsv"
	: > "$SIPNAB_PREREQ_SKIP_LEDGER"
	parts=""
	# Each part in a shell of its own: a failure ends the part and not the
	# others, so one run says everything that is red.
	for part in check test symbol-split; do
		echo "== $part"
		status=0
		bash scripts/mac-check.sh "$part" || status=$?
		[ "$status" -ne 3 ] || cannot "no record: $part could not run"
		if [ "$status" -eq 0 ]; then parts="$parts $part=passed"; else parts="$parts $part=failed"; fi
	done
	MACOS=$(sw_vers -productVersion) PARTS="$parts" python3 - "$record" <<'PY'
import datetime, json, os, subprocess, sys

def git(name):
    return subprocess.run(["git", "rev-parse", name], capture_output=True, text=True, check=True).stdout.strip()

parts = dict(p.split("=") for p in os.environ["PARTS"].split())
with open(os.environ["SIPNAB_PREREQ_SKIP_LEDGER"], encoding="utf-8") as f:
    skipped = sorted({tuple(line.rstrip("\n").split("\t")[:3]) for line in f if line.strip()})
for binary, test, needs in skipped:
    print(f"NOT RUN here: {binary} {test}: needs {needs}")
record = {
    "commit": git("HEAD"),
    "tree": git("HEAD^{tree}"),
    "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "macos": os.environ["MACOS"],
    "result": "failed" if "failed" in parts.values() else "passed",
    "parts": {**parts, "root": "not run"},
    "not_run": [{"test": f"{binary} {test}", "needs": needs} for binary, test, needs in skipped],
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(record, f, indent=2)
    f.write("\n")
print(json.dumps(record))
PY
	rm -rf "$kept"
	case "$parts" in *=failed*) return 1 ;; esac
}

case "${1:-}" in
check) [ $# -eq 1 ] || usage; check ;;
test)
	case $# in
	1) suite ;;
	3) suite "$2" "$3" ;;
	*) usage ;;
	esac
	;;
symbol-split) [ $# -eq 1 ] || usage; symbol_split ;;
root) [ $# -eq 1 ] || usage; root ;;
all) [ $# -eq 2 ] || usage; all "$2" ;;
*) usage ;;
esac
