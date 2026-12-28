#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""Judge a candidate's throughput against a reference measured in the same run.

bench/regression-gate.sh --reference measures the last release's binary and
the candidate alternately, round by round, and pipes one line per round,
"<reference pkts/s> <candidate pkts/s> <load average>", to this script.

Why a reference. The gate's host is shared with three other runners and the
local gates, so a figure measured alone reads load as a regression: 30.7% of
baseline on 2026-10-15, 34.7% on 2026-10-28 and 54.5% on 2026-11-04, each for
a commit an interleaved A/B on the same host measured level with its
predecessor. Load slows both binaries of a round; a regression slows only the
candidate. So the ratio is what is judged.

The rule, one place:

* The reference's median must reach floor_pct of the committed baseline.
  Below that, the load of the rounds says why. A median load average of at
  least one per core: the host is too loaded for the ratio to mean anything
  (on 2026-10-28 at load 26-32 the same binary measured 0.18 to 0.65M), and
  the verdict is "too-loaded", exit 3: a refusal to judge, not a pass and not
  a regression. Any less: the host was free, and the reference release itself
  is slow, or the figure is not this host's any more. That is
  "slow-reference", exit 4, a failure like any other. Exit 3 refuses no tag
  (scripts/scheduled-runs.py), so without this split a release that lost
  enough speed would end every later night as "too loaded", unseen.
* Otherwise the median of the per-round candidate/reference ratios must reach
  floor_pct. Below that the verdict is "regression", exit 1.
* Otherwise "ok", exit 0.

With --ratio-only the first point is left out: the rounds are from a machine
that the baseline was not measured on (bench/regression-gate.sh says how noise
is answered there).

Usage: bench-verdict.py [--ratio-only] <baseline pkts/s> <floor pct>   (rounds on stdin)
"""

import os
import statistics
import sys
from dataclasses import dataclass


@dataclass
class Verdict:
    status: str  # "ok", "regression", "too-loaded" or "slow-reference"
    exit_code: int
    ratio: float  # median candidate/reference, 0.0 when not computed
    reference: float  # median reference pkts/s
    candidate: float  # median candidate pkts/s


def judge(rounds, baseline, floor_pct, loads=(), cores=1):
    """Judge rounds of (reference, candidate) pkts/s. See the module doc.
    LOADS are the load averages beside the rounds, on a host with CORES; without
    them nothing says that it was loaded. A BASELINE of None is --ratio-only."""
    if not rounds:
        raise ValueError("no rounds were measured")
    ref = statistics.median(r for r, _ in rounds)
    cand = statistics.median(c for _, c in rounds)
    if baseline is not None and ref < baseline * floor_pct / 100 or any(r <= 0 for r, _ in rounds):
        if loads and statistics.median(loads) >= cores:
            return Verdict("too-loaded", 3, 0.0, ref, cand)
        return Verdict("slow-reference", 4, 0.0, ref, cand)
    ratio = statistics.median(c / r for r, c in rounds)
    if ratio * 100 < floor_pct:
        return Verdict("regression", 1, ratio, ref, cand)
    return Verdict("ok", 0, ratio, ref, cand)


def main(argv):
    ratio_only = argv[1:2] == ["--ratio-only"]
    if ratio_only:
        argv = [argv[0], *argv[2:]]
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    baseline, floor_pct = float(argv[1]), float(argv[2])
    rounds, loads, cores = [], [], os.cpu_count() or 1
    for line in sys.stdin:
        parts = line.split()
        if len(parts) in (2, 3):
            rounds.append((float(parts[0]), float(parts[1])))
            loads += map(float, parts[2:])
    try:
        v = judge(rounds, None if ratio_only else baseline, floor_pct, loads, cores)
    except ValueError as e:
        print(f"FAIL: {e}; refusing to report a pass.")
        return 2
    of_baseline = "" if ratio_only else f" ({v.reference / baseline * 100:.1f}% of baseline)"
    print(f"reference {v.reference:.0f} pkts/s median{of_baseline}")
    print(f"candidate {v.candidate:.0f} pkts/s median")
    if v.status in ("too-loaded", "slow-reference"):
        load = f"median load {statistics.median(loads):g}" if loads else "no load given"
        why = "host too loaded to judge" if v.status == "too-loaded" else "the reference is slow on a host that is not loaded"
        print(f"verdict   {why} ({load}, {cores} cores): the reference reached "
              f"{v.reference / baseline * 100:.1f}% of baseline, under the "
              f"{floor_pct:g}% it needs.")
        return v.exit_code
    print(f"ratio     {v.ratio * 100:.1f}% of the reference "
          f"(median of {len(rounds)} rounds)")
    print("verdict   " + ("OK" if v.status == "ok" else "regression"))
    return v.exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
