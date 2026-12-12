#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# ci-rust-toolchain.sh: the body of .github/actions/rust-toolchain.
#
# Installs one Rust toolchain on a CI runner, with every download retried
# through scripts/rustup-retry.sh (CI-TOOLCHAIN-DOWNLOAD-NO-RETRY), and makes it
# the default. It replaces dtolnay/rust-toolchain, whose install retried only a
# checksum mismatch during an update of the release server: on 2026-11-19 one
# HTTP 503 from static.rust-lang.org failed a step before any test ran.
#
# Inputs, from the action's `with:` through env:
#   INPUT_TOOLCHAIN   a rustup toolchain name: 1.99.0, nightly, nightly-2026-08-10
#   INPUT_COMPONENTS  components, separated by commas, e.g. "clippy, rustfmt"
#   INPUT_TARGETS     target triples, separated by commas
# Each name is letters, digits, dots, underscores and hyphens, and does not
# start with a hyphen; anything else is refused before rustup runs.
#
# What the jobs read from dtolnay/rust-toolchain is kept, in the same form:
#   - the minimal profile, `--no-self-update` and `--force-non-host`;
#   - `--allow-downgrade` for the floating `nightly` with components, so a
#     nightly that lacks a component today falls back to the newest that has it;
#   - `rustup default`, whose failure does not fail the step
#     (dtolnay/rust-toolchain#127);
#   - the outputs `cachekey` (the commit date without dashes and the commit
#     hash, cut to 12 characters: the cargo cache keys hold it, so the same
#     value keeps the caches main saved) and `name` (the toolchain);
#   - CARGO_HOME, and CARGO_INCREMENTAL=0 and CARGO_TERM_COLOR=always when the
#     job has not set them, in GITHUB_ENV.
# It does not install rustup: every runner the workflows name has it, and a
# runner without it fails here with that message.
#
# Tested by scripts/tests/test_rust_toolchain_action.py with rustup and rustc
# stubs.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

die() {
  echo "ci-rust-toolchain: $*" >&2
  exit 1
}

: "${GITHUB_OUTPUT:?ci-rust-toolchain: GITHUB_OUTPUT is not set}"
: "${GITHUB_ENV:?ci-rust-toolchain: GITHUB_ENV is not set}"

NAME_RE='^[A-Za-z0-9._][A-Za-z0-9._-]*$'

toolchain=${INPUT_TOOLCHAIN:-}
[[ $toolchain =~ $NAME_RE ]] || die "toolchain '$toolchain' is not a toolchain name"

# The items of a comma-separated list, one a line, each checked.
items() {
  local list=$1 kind=$2 item
  local IFS=,
  for item in $list; do
    item=${item#"${item%%[![:space:]]*}"}
    item=${item%"${item##*[![:space:]]}"}
    [ -n "$item" ] || continue
    [[ $item =~ $NAME_RE ]] || die "$kind '$item' is not a name"
    printf '%s\n' "$item"
  done
}

args=(toolchain install "$toolchain")
components=$(items "${INPUT_COMPONENTS:-}" component) || exit 1
targets=$(items "${INPUT_TARGETS:-}" target) || exit 1
for t in $targets; do args+=(--target "$t"); done
for c in $components; do args+=(--component "$c"); done
args+=(--profile minimal --no-self-update --force-non-host)
if [ "$toolchain" = nightly ] && [ -n "$components" ]; then
  args+=(--allow-downgrade)
fi

# rustup-retry.sh refuses, with exit status 127, a runner without rustup.
RUSTUP_PERMIT_COPY_RENAME=1 bash "$here/rustup-retry.sh" -- "${args[@]}"
rustup default "$toolchain" --force-non-host || echo "ci-rust-toolchain: rustup default $toolchain failed; continuing"

verbose=$(rustc "+$toolchain" --version --verbose)
printf '%s\n' "$verbose"
date=$(printf '%s\n' "$verbose" | sed -n 's/^commit-date: \([0-9]\{4\}\)-\([0-9]\{2\}\)-\([0-9]\{2\}\)$/\1\2\3/p')
hash=$(printf '%s\n' "$verbose" | sed -n 's/^commit-hash: //p')
[ -n "$date" ] && [ -n "$hash" ] || die "rustc +$toolchain printed no commit date and hash"
key="$date$hash"

{
  echo "cachekey=${key:0:12}"
  echo "name=$toolchain"
} >>"$GITHUB_OUTPUT"
{
  echo "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}"
  [ -n "${CARGO_INCREMENTAL+set}" ] || echo "CARGO_INCREMENTAL=0"
  [ -n "${CARGO_TERM_COLOR+set}" ] || echo "CARGO_TERM_COLOR=always"
} >>"$GITHUB_ENV"
