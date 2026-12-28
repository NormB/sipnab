#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Fetch a release's aarch64 binary that bench/regression-gate.sh measures the
# candidate against: the latest release, or the fixed point that
# bench/baseline.json names.
#
# Usage: bench/fetch-reference.sh DIR [fixed-point]
#
# DIR is emptied first. The archive's checksum is checked before anything in it
# runs. Prints the path of the binary, and in a workflow sets
# SIPNAB_BENCH_REFERENCE, or SIPNAB_BENCH_FIXED_POINT, for the steps after it.
# Reads GITHUB_REPOSITORY.

set -euo pipefail

usage="usage: fetch-reference.sh DIR [fixed-point]"
dir=${1:?$usage}
case "${2:-}" in
"")
	var=SIPNAB_BENCH_REFERENCE
	tag=$(gh release view -R "$GITHUB_REPOSITORY" --json tagName --jq .tagName)
	;;
fixed-point)
	var=SIPNAB_BENCH_FIXED_POINT
	tag=v$(jq -er .fixed_point.version "$(dirname "$0")/baseline.json")
	;;
*) echo "$usage" >&2; exit 2 ;;
esac
name="sipnab-${tag#v}-aarch64-unknown-linux-gnu"
rm -rf "$dir"
mkdir -p "$dir"
cd "$dir"
gh release download "$tag" -R "$GITHUB_REPOSITORY" -p "$name.tar.gz" -p "$name.tar.gz.sha256"
sha256sum -c "$name.tar.gz.sha256" >&2
tar xzf "$name.tar.gz"
echo "$PWD/$name/sipnab"
if [ -n "${GITHUB_ENV:-}" ]; then
	echo "$var=$PWD/$name/sipnab" >> "$GITHUB_ENV"
fi
