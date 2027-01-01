#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Start the macOS tests of a branch on GitHub, each job in a run of its own
# (.github/workflows/macos-part.yml says why).
#
# Usage: scripts/start-macos-parts.sh BRANCH [OWNER/NAME]
#
# The parts are read from the workflow's own list. Exit 0 when each one was
# started; 1 when one was not, with its name; 2 for a usage error.
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ] || [ -z "$1" ]; then
	echo "usage: scripts/start-macos-parts.sh BRANCH [OWNER/NAME]" >&2
	exit 2
fi
branch=$1
repo=${2:-NormB/sipnab}
file=$(dirname "$0")/../.github/workflows/macos-part.yml

parts=$(sed -n '/^        options:$/,/^$/s/^          - //p' "$file")
[ -n "$parts" ] || {
	echo "start-macos-parts: no parts in $file" >&2
	exit 1
}
failed=0
while IFS= read -r part; do
	if gh workflow run macos-part.yml --repo "$repo" --ref "$branch" -f "part=$part" </dev/null; then
		echo "started: $part"
	else
		echo "start-macos-parts: not started: $part" >&2
		failed=1
	fi
done <<<"$parts"
exit "$failed"
