#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

# Emit the "which download do I want" table for a release body.
#
# Usage: ops/release/platform-table.sh <artifacts-dir> [<target that follows>]
#
# The second argument names a target whose archive is added to the release later
# (the macOS one, release.yml). Its row says so, and stays true once the file is
# there.
#
# Rows are derived from the artifacts that ACTUALLY EXIST in the directory, not
# from a hand-kept list, so the table cannot advertise a build that failed or
# omit one that was added. An artifact whose platform this script does not
# recognize is a hard error rather than a blank row: a silently unmapped target
# would publish a table that looks complete while missing a platform.
#
# It exists because `x86_64-unknown-linux-gnu` is not self-explanatory. The
# `unknown` in it is the VENDOR field of the Rust target triple -- the canonical
# value meaning "no specific vendor", which is why the macOS artifacts say
# `apple` in the same position. It is not a failed detection, and the filenames
# are deliberately left as the canonical triple: they match `rustc -vV`, they are
# what SHA256SUMS.txt and the provenance attestation cover, and install.sh
# constructs them. What was missing was the explanation, not a rename.

set -uo pipefail

DIR=${1:?usage: platform-table.sh <artifacts-dir> [<target that follows>]}
FOLLOWS=${2:-}

if [ ! -d "$DIR" ]; then
  echo "platform-table: $DIR is not a directory" >&2
  exit 1
fi

# Describe a tarball from its filename components. Keyed on the same target
# triples the release matrix builds, so adding a target to the matrix without
# adding it here fails loudly below.
describe() {
  case "$1" in
  *-x86_64-unknown-linux-gnu.tar.gz) echo "Linux · Intel/AMD 64-bit|glibc 2.36+ (Debian 12+, Ubuntu 23.04+), libpcap required" ;;
  *-aarch64-unknown-linux-gnu.tar.gz) echo "Linux · ARM 64-bit|glibc 2.36+, libpcap required" ;;
  *-x86_64-unknown-linux-musl.tar.gz) echo "Linux · Intel/AMD 64-bit|static — any distro, any glibc; no TUI audio" ;;
  *-aarch64-unknown-linux-musl.tar.gz) echo "Linux · ARM 64-bit|static — any distro, any glibc; no TUI audio" ;;
  # No Intel macOS row: releases after 0.5.293 build no x86_64-apple-darwin
  # archive (release.yml's matrix comment says why), so one found here is an
  # unmapped artifact, and the footer tells an Intel Mac what to do instead.
  *-aarch64-apple-darwin.tar.gz) echo "macOS · Apple silicon|" ;;
  *) return 1 ;;
  esac
}

rows=""
unmapped=""
for path in "$DIR"/*.tar.gz; do
  [ -e "$path" ] || continue
  file=$(basename "$path")
  if desc=$(describe "$file"); then
    rows="${rows}| ${desc%%|*} | \`${file}\` | ${desc#*|} |"$'\n'
  else
    unmapped="${unmapped}  ${file}"$'\n'
  fi
done

# The name comes from an archive that is here: the version is not an argument.
if [ -n "$FOLLOWS" ] && [ -n "$rows" ]; then
  one=$(printf '%s' "$rows" | sed -n '1s/.*`\(sipnab-[0-9][0-9.]*\)-.*/\1/p')
  file="${one}-${FOLLOWS}.tar.gz"
  if [ -n "$one" ] && desc=$(describe "$file"); then
    rows="${rows}| ${desc%%|*} | \`${file}\` | follows the Linux files, once the macOS tests have passed on this commit; while it is not in the list below, macOS and Homebrew stay at the version before |"$'\n'
  else
    unmapped="${unmapped}  ${FOLLOWS}"$'\n'
  fi
fi

if [ -n "$unmapped" ]; then
  echo "platform-table: no description for these artifacts:" >&2
  printf '%s' "$unmapped" >&2
  echo "add them to describe() — a release table that silently omits a platform is worse than none" >&2
  exit 1
fi

if [ -z "$rows" ]; then
  echo "platform-table: no .tar.gz artifacts found in $DIR — nothing to describe" >&2
  exit 1
fi

cat <<'HEADER'
### Which download do I want?

| Platform | File | Notes |
|----------|------|-------|
HEADER
printf '%s' "$rows"
cat <<'FOOTER'

`.deb` and `.rpm` packages are attached as well, and
`curl -fsSL https://sipnab.com/install.sh | sh` picks the right one for you.

There is no archive for Intel Macs: 0.5.293 is the last release with one. On an
Intel Mac, build this release with `cargo install sipnab --locked`.

<sub>The `unknown` in `x86_64-unknown-linux-gnu` is the <em>vendor</em> field of
the Rust target triple — the canonical value for "no specific vendor", which is
why the macOS files say `apple` in the same position. It is part of the platform
name, not a failed detection.</sub>

Verify a download against `SHA256SUMS.txt`, or with
`gh attestation verify <file> --repo NormB/sipnab`.
`SHA256SUMS.txt.sigstore.json` is a Sigstore signature over the
checksum list, and `sipnab-<version>.intoto.jsonl` is the build provenance as
a file. SECURITY.md gives the commands that check both.
FOOTER
