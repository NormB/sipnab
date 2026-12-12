#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# rustup-retry.sh: run rustup, and retry a download that failed.
#
#   rustup-retry.sh [--budget S] [--first-delay S] [--max-delay S] [--] RUSTUP-ARGUMENTS...
#   rustup-retry.sh --print-schedule [--budget S] [--first-delay S] [--max-delay S]
#
# THE ONE RULE (CI-TOOLCHAIN-DOWNLOAD-NO-RETRY). Every step in a workflow or
# action that downloads a Rust toolchain, component or target runs rustup
# through this script, either directly or through .github/actions/rust-toolchain
# (scripts/ci-rust-toolchain.sh). scripts/tests/test_rustup_retry.py fails a
# step under .github/ that runs a downloading rustup command any other way.
#
# On 2026-11-19 the step "Install the pinned rustfmt (Linux)" of run
# 44439626369 failed on one HTTP 503 for
# https://static.rust-lang.org/dist/2026-08-10/channel-rust-nightly.toml, before
# any test ran. rustup makes one request for a channel manifest and does not
# retry it (rustup 1.29.2, measured against a local server answering 503, with
# RUSTUP_MAX_RETRIES=3: one request, exit 1). dtolnay/rust-toolchain, which
# installed the toolchain in the other steps, retried only a checksum mismatch.
#
# What it does: run `rustup RUSTUP-ARGUMENTS...`. When it fails, wait the next
# delay of the schedule and run it again, until it succeeds or the schedule
# ends. The schedule is scripts/fetch-pinned.sh's (--print-schedule), the
# backoff rule for the other CI downloads: by default 5, 10, 20, 40, 60, 60
# and 60 s, 8 attempts. A failure whose output shows an answer that will not
# change is not retried: HTTP 404 or 410 (as fetch-pinned.sh), and "no release
# found", which rustup prints for a dated nightly that does not exist. Every
# other failure is retried, so a message rustup words differently is retried
# rather than missed.
#
# Options are read only before the first argument that is not one of them, or
# up to `--`; everything after goes to rustup as it is.
#
# Exit status: 0 when rustup succeeded; rustup's own status of the last attempt
# when every attempt failed or a failure was permanent; 2 for options that are
# wrong or no rustup arguments; 127 when rustup is not on PATH.
#
# Runs under bash 3.2 (macOS) as well as bash 5.
# Tested by scripts/tests/test_rustup_retry.py with a rustup stub.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)

usage() {
  echo "usage: rustup-retry.sh [--budget S] [--first-delay S] [--max-delay S] [--] RUSTUP-ARGUMENTS..." >&2
  exit 2
}

schedule=()
print_only=0
while [ $# -gt 0 ]; do
  case $1 in
    --budget | --first-delay | --max-delay)
      [ $# -ge 2 ] || usage
      schedule+=("$1" "$2")
      shift 2
      ;;
    --print-schedule)
      print_only=1
      shift
      ;;
    --)
      shift
      break
      ;;
    --*) usage ;;
    *) break ;;
  esac
done

# The delays, one a line, from fetch-pinned.sh, which also checks the options.
if ! delays=$(bash "$here/fetch-pinned.sh" --print-schedule ${schedule[@]+"${schedule[@]}"}); then
  echo "rustup-retry: the retry options were refused" >&2
  exit 2
fi
if [ "$print_only" = 1 ]; then
  printf '%s\n' "$delays"
  exit 0
fi
[ $# -gt 0 ] || usage

if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup-retry: rustup is not on PATH" >&2
  exit 127
fi

# shellcheck disable=SC2206 # the delays are numbers, one a line
delay_list=($delays)
attempts=$((${#delay_list[@]} + 1))

log=$(mktemp "${TMPDIR:-/tmp}/rustup-retry.XXXXXX")
trap 'rm -f "$log"' EXIT

# Whether a failed attempt's output shows an answer that will not change.
is_permanent() {
  grep -Eq 'status code: (404|410)([^0-9]|$)|no release found for ' "$1"
}

attempt=1
while :; do
  rustup "$@" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  if [ "$status" -eq 0 ]; then
    exit 0
  fi
  if is_permanent "$log"; then
    echo "rustup-retry: attempt $attempt of $attempts failed (exit $status) with an answer that will not change; not retried"
    exit "$status"
  fi
  if [ "$attempt" -ge "$attempts" ]; then
    echo "rustup-retry: attempt $attempt of $attempts failed (exit $status); giving up"
    exit "$status"
  fi
  delay=${delay_list[$((attempt - 1))]}
  echo "rustup-retry: attempt $attempt of $attempts failed (exit $status); trying again in $delay s"
  sleep "$delay"
  attempt=$((attempt + 1))
done
