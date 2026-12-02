#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Check one commit message or pull request description for the lab's private
# identities: the development host, the lab's machines, its DNS domain, its LAN
# and account paths. It also refuses AI attribution (class H): a co-author
# trailer naming an AI assistant, a "Generated with" line, the assistant's
# noreply address and a session-link trailer.
#
#   scripts/check-message-identity.sh <file>
#
# Exit 0: nothing found, and nothing is printed.
# Exit 1: something was found; each line is printed with its class and what to
#         write instead.
# Exit 2: the check could not run (no file, or the checker did not build, did
#         not run, or ran without saying it checked the message).
#
# The commit-msg hook runs this on every commit. .github/workflows/pr-text.yml
# runs it on every pull request: over the title and each commit message in the
# pull request (what a merge puts on main), and over the description, which is
# public from the moment the pull request is opened. Run it by hand on a
# description before posting it.
#
# # One rule in one place
#
# The rules are tests/support/message_identity.rs. tests/private_identity_test.rs
# compiles that file and scans the tracked files with the same predicates;
# crates/sipnab-message-check compiles it into the binary this script runs.
# This script holds no pattern of its own.
#
# The binary needs only `regex`, so a check never builds sipnab. Until
# COMMIT-MSG-HOOK-BUILDS-CARGO this script ran an `#[ignore]`d test of
# tests/private_identity_test.rs; an integration test links the whole library,
# so every `git commit` or `git merge` in a new worktree built sipnab (105 s
# and a 3.4 GiB target, measured 2026-11-27) outside the build slots.
#
# SIPNAB_MESSAGE_WHOLE=1 reads the whole message, past a scissors line. The
# hook leaves it unset: git removes a scissors line and what follows it from a
# message written in an editor. CI sets it: a message read back from git, or a
# pull request's text, is published as it stands. The variable reaches the
# binary through the environment; it refuses any value other than 1.
#
# SIPNAB_MESSAGE_CHECK_BIN, when set, names an already-built
# `sipnab-message-check` to run instead of `cargo run`. The crate's own tests
# use it. A binary that is missing, fails to start, exits with a status the
# protocol lacks, or exits 0 without its clean line has checked nothing, and
# the message is NOT CHECKED (exit 2), never passed.

set -euo pipefail

CLEAN='sipnab-message-check: clean'

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <message-file>" >&2
	exit 2
fi
if [ ! -r "$1" ] || [ -d "$1" ]; then
	echo "$0: cannot read the message file '$1'" >&2
	exit 2
fi

# Absolute, because the checker is run from the repository root.
MESSAGE="$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd -P)/$(basename -- "$1")"
ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)"
cd "$ROOT"

if [ -n "${SIPNAB_MESSAGE_CHECK_BIN:-}" ]; then
	OUT=$("$SIPNAB_MESSAGE_CHECK_BIN" --root "$ROOT" "$MESSAGE" 2>&1) && rc=0 || rc=$?
else
	OUT=$(cargo run --locked --quiet -p sipnab-message-check -- --root "$ROOT" "$MESSAGE" 2>&1) \
		&& rc=0 || rc=$?
fi

# The captured output is read from here-strings, never through a pipe. Under
# `set -o pipefail` a pipe into a reader that stops early -- `grep -q` at its
# first match -- kills the writer with SIGPIPE when it still has output to
# write, and the pipeline then fails although the reader found what it looked
# for.
case "$rc" in
0)
	# A run that exits 0 without its clean line checked nothing: the wrong
	# program, or a checker that never read the message.
	if grep -q "^$CLEAN " <<<"$OUT"; then
		exit 0
	fi
	echo "$0: the checker exited 0 without saying it checked the message, so the message is NOT CHECKED:" >&2
	;;
1)
	if grep -q 'names a private identity' <<<"$OUT"; then
		printf '%s\n' "$OUT"
		exit 1
	fi
	echo "$0: the checker failed without a report, so the message is NOT CHECKED:" >&2
	;;
*)
	echo "$0: the checker could not run (exit $rc), so the message is NOT CHECKED:" >&2
	;;
esac
printf '%s\n' "$OUT" | tail -n 30 >&2
exit 2
