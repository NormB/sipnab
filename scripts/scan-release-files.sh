#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Refuse release files that hold ITU-T G.729 table values (docs/g729.md).
#
# Usage: scripts/scan-release-files.sh DIR
#
# Reads every file in DIR and what the .deb and .rpm packages in it hold. The
# rule is scripts/no-itu-values.py; the values it looks for are imported from
# the fetched ITU-T package by the sipnab-g729 crate's own importer.

set -euo pipefail
shopt -s nullglob

dir=${1:?usage: scan-release-files.sh DIR}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cargo run --locked -p sipnab-g729 --features std --example import_tables -- \
	crates/g729/test-vectors/itu-source "$work/tables.bin"
mkdir "$work/unpacked"
for deb in "$dir"/*.deb; do
	dpkg-deb -x "$deb" "$work/unpacked/$(basename "$deb")"
done
for rpm in "$dir"/*.rpm; do
	dest="$work/unpacked/$(basename "$rpm")"
	mkdir "$dest"
	rpm2cpio "$rpm" | (cd "$dest" && cpio -idm --quiet)
done
python3 scripts/no-itu-values.py --tables "$work/tables.bin" "$dir" "$work/unpacked"
