#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Wait until a GitHub release is published.
#
#   wait-for-release.sh <tag> <seconds> <created>
#
# release.yml's crates.io job starts beside the job that makes the release, so
# that it does not queue for a runner a second time, and a version on
# crates.io can never be replaced. So the job waits here before it asks for a
# token: a release that was refused leaves crates.io untouched. A draft is not
# published. <created> is when the workflow run was created
# (YYYY-MM-DDTHH:MM:SSZ): a release published before it is not this run's. It
# belongs to an earlier run of a tag that was moved since, so the upload would
# not be what that release holds. Exit 0 once the release is there, 1 when it
# is an older one or the time is over, 2 for a usage error. An answer that cannot be read is asked for again.
set -euo pipefail

if [ $# -ne 3 ] || ! [[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || ! [[ $2 =~ ^[0-9]+$ ]] ||
	! [[ $3 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; then
	echo "usage: wait-for-release.sh <vX.Y.Z> <seconds> <YYYY-MM-DDTHH:MM:SSZ>" >&2
	exit 2
fi
end=$((SECONDS + $2))
while :; do
	got=$(gh release view "$1" --repo "${GITHUB_REPOSITORY:?}" --json isDraft,publishedAt \
		--jq '"\(.isDraft) \(.publishedAt)"' 2>/dev/null || true)
	if [[ $got =~ ^false\ ([0-9T:-]+Z)$ ]]; then
		published=${BASH_REMATCH[1]}
		# Both times have one form, so the order of the text is their order.
		if [[ $published < $3 ]]; then
			echo "::error::$1 was published at $published, before this run was created at $3: it is the release of an earlier run, so nothing was uploaded to crates.io."
			exit 1
		fi
		echo "$1 is published, at $published"
		exit 0
	fi
	if [ "$SECONDS" -ge "$end" ]; then
		echo "::error::$1 is not published after $2 seconds, so nothing was uploaded to crates.io. Run this job again once the release exists."
		exit 1
	fi
	sleep "${RELEASE_POLL_SECS:-15}"
done
