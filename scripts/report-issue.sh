#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# One open issue for one problem, so that a problem that stops nothing is still
# seen: a red macOS night (macos.yml), a release without its macOS files
# (release.yml), or outside links that do not answer (links.yml).
#
# Usage: scripts/report-issue.sh open TITLE BODY    a new issue, or a comment on
#                                                  the open one of that title
#        scripts/report-issue.sh close TITLE BODY   closes it with a comment, if open
#
# Reads GITHUB_REPOSITORY; needs gh with `issues: write`.

set -euo pipefail

[ $# -eq 3 ] || { sed -n 's/^# Usage: /usage: /p' "$0" >&2; exit 2; }
what=$1 title=$2 body=$3

number=$(TITLE=$title gh issue list --repo "$GITHUB_REPOSITORY" --state open --limit 200 \
	--json number,title --jq '[.[] | select(.title == env.TITLE) | .number][0] // empty')
case "$what" in
open)
	if [ -n "$number" ]; then
		gh issue comment "$number" --repo "$GITHUB_REPOSITORY" --body "$body"
	else
		gh issue create --repo "$GITHUB_REPOSITORY" --title "$title" --body "$body"
	fi
	;;
close)
	if [ -n "$number" ]; then
		gh issue close "$number" --repo "$GITHUB_REPOSITORY" --comment "$body"
	fi
	;;
*)
	echo "report-issue: open or close, not $what" >&2
	exit 2
	;;
esac
