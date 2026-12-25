#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Deploy the site for a published release, and wait for that deploy.
#
#   advertise-site.sh <version>
#
# release.yml runs it twice at most: in the job that made the release, and in
# the job `advertise` when that first try did not succeed. By hand it does the
# same, and `gh workflow run pages.yml --ref main -f expect=<version>` is the
# dispatch alone.
#
# Needs GH_TOKEN with `actions: write`, and GITHUB_REPOSITORY. Exit 0 when
# the deploy succeeded, 1 when it failed or no run of it appeared, 2 for a
# usage error.
set -euo pipefail

if [ $# -ne 1 ] || ! [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "usage: advertise-site.sh <x.y.z>" >&2
	exit 2
fi
version=$1
repo=${GITHUB_REPOSITORY:?}
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
gh workflow run pages.yml --repo "$repo" --ref main -f expect="$version"
run=""
for _ in $(seq 1 30); do
	# The oldest dispatch created since ours went out is ours.
	run=$(gh run list --repo "$repo" --workflow pages.yml --event workflow_dispatch \
		-L 20 --json databaseId,createdAt \
		--jq "[.[] | select(.createdAt >= \"$since\")] | last | .databaseId // empty")
	[ -n "$run" ] && break
	sleep "${ADVERTISE_POLL_SECS:-10}"
done
if [ -z "$run" ]; then
	echo "::error::pages.yml has no workflow_dispatch run created since $since; the site does not advertise $version"
	exit 1
fi
echo "Waiting for pages.yml run $run (expect=$version)"
if ! gh run watch "$run" --repo "$repo" --exit-status --interval 30; then
	echo "::error::pages.yml run $run failed, so the site is not known to advertise $version. If its 'live' job failed (scripts/pages-live.py), the deploy reported success and the site is stale or could not be read; its annotations say which. Run the job 'Advertise the release on the site' again."
	exit 1
fi
