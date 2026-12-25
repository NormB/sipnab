#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Measure the published x86_64-musl binary of a release for the ceiling record.
#
#   record-release-size.sh <version> <output directory>
#
# Downloads the tarball and SHA256SUMS.txt that users get, and writes
# <output directory>/ceiling-line.txt with `release-records.py ceiling`, which
# checks the tarball against the list first. release.yml runs it in the job
# that made the release, and in the job `records` when that did not succeed.
#
# Needs GH_TOKEN with `contents: read`, and GITHUB_REPOSITORY.
set -euo pipefail

if [ $# -ne 2 ] || ! [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "usage: record-release-size.sh <x.y.z> <output directory>" >&2
	exit 2
fi
version=$1
out=$2
tarball="sipnab-${version}-x86_64-unknown-linux-musl.tar.gz"
got=$(mktemp -d)
trap 'rm -rf "$got"' EXIT
gh release download "v$version" --repo "${GITHUB_REPOSITORY:?}" \
	--pattern "$tarball" --pattern SHA256SUMS.txt --dir "$got"
# Into a variable first, so a refusal leaves no file for the upload.
line=$(python3 "$(dirname "$0")/release-records.py" ceiling --version "$version" \
	--tarball "$got/$tarball" --sums "$got/SHA256SUMS.txt" --config "$(dirname "$0")/../website/config.toml")
mkdir -p "$out"
printf '%s\n' "$line" | tee "$out/ceiling-line.txt"
