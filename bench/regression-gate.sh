#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Fail when offline reconstruction throughput falls well below its recorded
# baseline.
#
# # Why this exists
#
# A 40% `--cores` regression shipped in 0.5.84 and survived four releases. The
# only thing that would have caught it was `docs/benchmarks.md`, which is
# re-measured by hand and had gone 41 releases stale. Nothing in CI measured
# speed at all, so the drop was invisible until someone re-ran the page and
# bisected it.
#
# # Why it is a nightly with a wide band, and not a tight per-PR check
#
# The reference host is a single self-hosted runner that also serves CI. Two
# jobs on it measure their own contention, not the tool -- so a per-PR gate on
# wall clock would be flaky in the direction that trains people to ignore it,
# which is worse than no gate.
#
# So: nightly, and a band wide enough that only a real regression trips it. The
# regression this exists to catch was 40%. Run-to-run spread on an idle host is
# ~2%, and ~10% when something else is running. A 20% floor sits clear of both.
# It will not notice a 5% erosion; noticing that reliably needs a quieter host
# than this project has, and a gate that cries wolf gets muted, at which point
# it catches nothing at all.
#
# The measurement is the 4-CORE figure, deliberately. It is the most
# reproducible point on the curve -- `site_journey_test` already records that a
# clean-clone re-run held it within 0.5% while the 2-core peak spanned
# 2.32-2.36M across replicates.
#
# # Baseline
#
# `bench/baseline.json`, committed. Raising it is a deliberate act in a commit,
# the same as the documentation ratchets. Do NOT lower it to make a red run go
# away -- that converts the gate into a record of whatever happened last.
#
# # Against a reference, in the same run
#
# The nightly passes `--reference <last release's binary>`. The host is shared
# with three other runners and the local gates, and a figure measured alone
# reads their load as a regression: 30.7% of baseline on 2026-10-15, 34.7% on
# 2026-10-28 and 54.5% on 2026-11-04, each for a commit an interleaved A/B on
# the same host measured level with its predecessor. With a reference the
# gate measures both binaries alternately, SIPNAB_BENCH_ROUNDS rounds (default
# 5), prints the load average beside every round, and judges the median
# candidate/reference ratio. scripts/bench-verdict.py holds the rule: a
# reference under floor_pct of the baseline means the host is too loaded to
# judge (exit 3, distinct from a regression's exit 1), when the load beside the
# rounds says so: a median of one per core or more. On a freer host it means that
# the reference itself is slow, which fails like a regression. Without --reference
# the gate judges the candidate against the baseline alone, as it always did.
#
# # On a machine the baseline says nothing about
#
# A release pull request measures on a GitHub-hosted runner, whose speed no
# figure in this repository describes (release.yml, "Speed against the last
# release"). `--ratio-only` judges the ratio alone there. Without the baseline
# nothing says that the machine was too loaded, so noise has to be answered by
# the measurement itself:
#
# - rounds: one round's ratio is noisy, the median of 9 is much less so. The
#   floor is the baseline file's ratio_floor_pct, 90;
# - a second try: a verdict under the floor is measured once more in full, and
#   only two in a row fail. A real regression is under the floor both times;
# - --fixed-point: the reference moves with every release, so losses inside the
#   floor add up unseen. The candidate has to hold the same floor against the
#   release that bench/baseline.json names as the fixed point;
# - a second corpus, SIP only with a Call-ID per call, by a second run of this
#   script (--sip-only). The first is 93.5% RTP and hides what signaling loses.
#   It refuses nothing until a release measured against itself on that runner
#   has shown how far apart two equal binaries come out: a ratio under the
#   floor, a broken measurement and one that does not end are warnings. A corpus
#   that the command line names is measured alone, unless it names both.
#
# Usage: bench/regression-gate.sh [--ratio-only [--sip-only] [--fixed-point <binary>]] [--reference <ref-binary>] <sipnab-binary> [corpus.pcap [sip-only.pcap]]
# Exit:  0 pass, 1 regression, slow reference or broken measurement, 2 usage, 3 too loaded to judge.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

USAGE="usage: regression-gate.sh [--ratio-only [--sip-only] [--fixed-point <binary>]] [--reference <ref-binary>] <sipnab-binary> [corpus.pcap [sip-only.pcap]]"
RATIO_ONLY=""
TRIES=1
if [ "${1:-}" = "--ratio-only" ]; then
    RATIO_ONLY="--ratio-only"
    TRIES=2
    shift
fi
SIP_ONLY=""
if [ -n "$RATIO_ONLY" ] && [ "${1:-}" = "--sip-only" ]; then
    SIP_ONLY=1
    TRIES=1
    shift
fi
FIXED=""
if [ -n "$RATIO_ONLY" ] && [ "${1:-}" = "--fixed-point" ]; then
    FIXED="${2:?$USAGE}"
    shift 2
fi
REF=""
if [ "${1:-}" = "--reference" ]; then
    REF="${2:?$USAGE}"
    shift 2
fi
BIN="${1:?$USAGE}"
CORPUS="${2:-$(mktemp -d)/corpus.pcap}"
SIP_CORPUS="${3:-}"
AND_SIP=""
if [ -n "$RATIO_ONLY" ] && [ -z "$SIP_ONLY" ] && { [ -z "${2:-}" ] || [ -n "$SIP_CORPUS" ]; }; then
    AND_SIP=1
fi
# Seconds for all of the SIP part. It takes about one minute.
SIP_LIMIT="${SIPNAB_BENCH_SIP_LIMIT:-300}"
ROUNDS="${SIPNAB_BENCH_ROUNDS:-5}"
# SIPNAB_BENCH_BASELINE_FILE names another baseline file, for the gate's own
# tests: with the committed baseline, a stand-in on a loaded host can trip the
# "too loaded to judge" refusal before the ratio is judged. Empty or unset reads
# the committed file.
BASELINE_FILE="${SIPNAB_BENCH_BASELINE_FILE:-bench/baseline.json}"
# Another file for the load average, for the same tests.
LOADAVG="${SIPNAB_BENCH_LOADAVG:-/proc/loadavg}"
# Read from the baseline file, where the twelve lines of reasoning for this
# number already live. It used to be a literal 80 here with an env override,
# so `floor_pct` in bench/baseline.json was a knob nothing read: editing the
# number next to its own justification changed nothing. The env var still
# wins, for a one-off run.
FLOOR_PCT="${SIPNAB_PERF_FLOOR_PCT:-}"

[ -x "$BIN" ] || { echo "not executable: $BIN"; exit 2; }
[ -z "$REF" ] || [ -x "$REF" ] || { echo "not executable: $REF"; exit 2; }
[ -z "$FIXED" ] || [ -x "$FIXED" ] || { echo "not executable: $FIXED"; exit 2; }
[ -z "$RATIO_ONLY" ] || [ -n "$REF" ] || { echo "--ratio-only needs --reference"; exit 2; }
[ -r "$BASELINE_FILE" ] || { echo "missing $BASELINE_FILE"; exit 2; }

# Regenerate rather than store: the generator is deterministic and a 128 MB
# fixture has no business in git. Same parameters the benchmarks page uses.
if [ -n "$SIP_ONLY" ]; then
    NAME="SIP only"
    PACKETS=70000
    SHAPE="--calls 10000 --call-ids 0 --stream-pairs 0 --rtp-per-call 0"
else
    NAME="RTP and SIP"
    PACKETS=535000
    SHAPE="--calls 5000"
fi
if [ ! -r "$CORPUS" ]; then
    echo "generating corpus at $CORPUS"
    # SHAPE is several words.
    # shellcheck disable=SC2086
    python3 bench/carrier.py $SHAPE --out "$CORPUS" -q || exit 2
fi
# The path is an argument, never text inside the python code.
BASE=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['cores_4_pkts_per_s'])" "$BASELINE_FILE")
if [ -z "$FLOOR_PCT" ]; then
	KEY=floor_pct
	[ -z "$RATIO_ONLY" ] || KEY=ratio_floor_pct
	FLOOR_PCT=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$BASELINE_FILE" "$KEY") || exit 2
fi
FLOOR=$(python3 -c "print($BASE * $FLOOR_PCT / 100)")

if [ -n "$RATIO_ONLY" ]; then
    echo "floor     ${FLOOR_PCT}% of each reference; the baseline is another machine's"
else
    echo "baseline  ${BASE} pkts/s @ 4 cores"
    echo "floor     ${FLOOR} pkts/s (${FLOOR_PCT}% of baseline)"
fi

# Measure on a quiet host if one comes within the budget. The wait reports the
# host's state; it never decides the result.
python3 scripts/bench-quiet.py
QUIET_RC=$?

# One 4-core figure, median-of-5 after a warmup, in whole pkts/s. It comes from
# the seconds: the speed is printed in steps of 0.01M, 3% of SIP alone.
measure() {
    bench/scaling.sh "$1" "$CORPUS" "$PACKETS" --cores 4 --runs 5 2>&1 \
        | awk -v packets="$PACKETS" '$1=="4" && $3>0 { printf "%d", packets/$3 }'
}

broken() {
    echo "FAIL: the harness produced no 4-core figure for $1."
    echo "That is a broken measurement, not a fast one -- refusing to report a pass."
    exit 1
}

advice() {
    cat <<EOF

This is the shape of the 0.5.84 regression: a change that is correct, passes
every test, and costs a large fraction of the packet path. Before touching the
baseline, find out what moved --

  git log --oneline <last-good>..HEAD -- src/
  bench/scaling.sh <old-binary> $CORPUS $PACKETS --cores 4 --runs 5

and bisect across release artifacts, which is cheaper than building each
candidate. Lowering the baseline to make this pass records the regression as
the new normal, which is exactly how the last one survived four releases.
EOF
}

# Measure the binaries on the corpus, in turns, and judge the ratios.
compare() {
    local try rc i load order first which r c f PAIRS FIXED_PAIRS
    echo "== $NAME"
    try=1
    while :; do
        PAIRS=""
        FIXED_PAIRS=""
        i=1
        while [ "$i" -le "$ROUNDS" ]; do
            load=$(cut -d' ' -f1 "$LOADAVG")
            # Change the places of the binaries, so none always meets the
            # warmer or the colder moment of a round.
            if [ -n "$FIXED" ]; then
                case $((i % 3)) in
                    1) order="ref cand fixed" ;;
                    2) order="cand fixed ref" ;;
                    *) order="fixed ref cand" ;;
                esac
            elif [ $((i % 2)) -eq 1 ]; then
                order="ref cand"
            else
                order="cand ref"
            fi
            first=${order%% *}
            f=""
            for which in $order; do
                case $which in
                    ref) r=$(measure "$REF") ;;
                    cand) c=$(measure "$BIN") ;;
                    fixed) f=$(measure "$FIXED") ;;
                esac
            done
            [ -n "$r" ] || broken "the reference"
            [ -n "$c" ] || broken "the candidate"
            if [ -n "$FIXED" ]; then
                [ -n "$f" ] || broken "the fixed point"
                FIXED_PAIRS="${FIXED_PAIRS}${f} ${c}
"
            fi
            echo "round $i  load $load  first $first  ref $r  cand $c${f:+  fixed $f}"
            PAIRS="${PAIRS}${r} ${c} ${load}
"
            i=$((i + 1))
        done
        # RATIO_ONLY is empty or one flag.
        # shellcheck disable=SC2086
        printf '%s' "$PAIRS" | python3 scripts/bench-verdict.py $RATIO_ONLY "$BASE" "$FLOOR_PCT"
        rc=$?
        # The same rule against the fixed point: small losses, each within the
        # floor of the release before, must not add up.
        if [ -n "$FIXED" ] && [ "$rc" -eq 0 ]; then
            echo "against the fixed point:"
            printf '%s' "$FIXED_PAIRS" | python3 scripts/bench-verdict.py --ratio-only "$BASE" "$FLOOR_PCT"
            rc=$?
        fi
        if [ "$rc" -ne 1 ] || [ "$try" -ge "$TRIES" ]; then break; fi
        try=$((try + 1))
        echo "under the floor: measured once more, all $ROUNDS rounds"
    done
    if [ -n "$SIP_ONLY" ] && [ "$rc" -eq 1 ]; then
        echo "::warning::SIP only: under ${FLOOR_PCT}% of the reference named last, in one measurement. This refuses nothing."
        return 0
    fi
    case $rc in
        0) echo "OK"; return 0 ;;
        1) echo "FAIL: throughput is below ${FLOOR_PCT}% of the reference named last on the $NAME corpus, measured in the same run."
           advice; return 1 ;;
        3) cat <<EOF

Not judged. The reference binary itself measured under ${FLOOR_PCT}% of the
baseline at a load of one per core or more, so the host was too busy for the
ratio to mean anything -- see the load beside each round. Re-run the workflow;
do not lower the baseline.
EOF
           return 3 ;;
        4) cat <<EOF

FAIL: the reference binary itself measured under ${FLOOR_PCT}% of the baseline, and
the load beside each round says that the host was free. The last release is
slow, which is a regression that shipped, or the host changed. Measure that
release against the commit in bench/baseline.json; do not lower the baseline.
EOF
           return 1 ;;
        *) return 2 ;;
    esac
}

if [ -n "$REF" ]; then
    echo "reference $("$REF" --version 2>&1 | sed -n 1p)"
    [ -z "$FIXED" ] || echo "fixed     $("$FIXED" --version 2>&1 | sed -n 1p)"
    echo "candidate $("$BIN" --version 2>&1 | sed -n 1p)"
    compare
    RC=$?
    if [ -n "$AND_SIP" ]; then
        # The wait for a quiet host is over: this run had it.
        SIPNAB_BENCH_QUIET_WAIT=0 timeout -k 10 "$SIP_LIMIT" \
            bash bench/regression-gate.sh --ratio-only --sip-only ${FIXED:+--fixed-point "$FIXED"} \
            --reference "$REF" "$BIN" ${SIP_CORPUS:+"$SIP_CORPUS"}
        SIP_RC=$?
        case $SIP_RC in
            0) ;;
            124 | 137) echo "::warning::SIP only: not measured, no end within $SIP_LIMIT seconds. This refuses nothing." ;;
            *) echo "::warning::SIP only: not measured (exit $SIP_RC), the lines above say why. This refuses nothing." ;;
        esac
    fi
    exit "$RC"
fi

MEASURED=$(measure "$BIN")
[ -n "$MEASURED" ] || broken "the candidate"

echo "measured  ${MEASURED} pkts/s"
PCT=$(python3 -c "print(f'{$MEASURED / $BASE * 100:.1f}')")
echo "ratio     ${PCT}% of baseline"

if python3 -c "import sys; sys.exit(0 if $MEASURED >= $FLOOR else 1)"; then
    echo "OK"
    exit 0
fi

echo "FAIL: throughput is ${PCT}% of baseline, below the ${FLOOR_PCT}% floor."
if [ "$QUIET_RC" -ne 0 ]; then
    cat <<EOF

This figure was measured while the host was busy (see the host line above),
so it may be contention rather than the tool. Re-run the workflow on a quiet
host before bisecting, and do not lower the baseline either way.
EOF
fi
advice
exit 1
