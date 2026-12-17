#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Has a commit passed the tiers of CI that branch protection does not require?

    tier-gate.py --repo OWNER/NAME --sha COMMIT [--check NAME ...]
                 [--wait-secs S] [--poll-secs S]

CI has three tiers (docs/internals/build-ci-release.md, "Three tiers"). Branch
protection requires tier 1 (`CI success`) only, so a commit on main can lack
tier 3 (`CI full success`, ci-full.yml), and a tag pushed outside
scripts/release-train.py, which requires tiers 2 and 3 on the release pull
request's head, would ship it. release.yml's preflight runs this on the tagged
commit before any build.

THE RULE (`decide`). Every --check (default: `CI full success`) concluded
`success`, the latest check run of that name:

* on the commit itself; or
* on the head of the merged pull request the commit is the merge commit of,
  when GitHub reports the SAME TREE for both. A release is tagged on the merge
  commit seconds after the merge, when the merge commit's own tier-3 run has
  only started, and the release pull request's head ran every tier. This is
  the head rule of scripts/tag-push-proof.py, read from there.

`skipped`, `neutral` and a missing check fail it. While the commit's own check
is not complete (pending or missing) and no head proves it, the answer may
still come: the script asks again every --poll-secs for at most --wait-secs,
then fails. A failed GitHub read fails closed.

Exit 0 and one line naming the proof; exit 1 and one line per unmet check.
"""

from __future__ import annotations

import argparse
import importlib.util
import pathlib
import sys
import time

SCRIPTS = pathlib.Path(__file__).resolve().parent

# The tag gate's readers and its head rule. Read, not copied.
_spec = importlib.util.spec_from_file_location("tag_push_proof_for_tier_gate", SCRIPTS / "tag-push-proof.py")
_proof = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _proof
_spec.loader.exec_module(_proof)

DEFAULT_CHECKS = ("CI full success",)

# A check's verdict that a later read can change: the run has not completed,
# or GitHub lists no run of that name yet.
STILL_COMING = {"queued", "in_progress", "waiting", "requested", "pending", "missing"}


def decide(commit: str, own, heads: list, head_checks: dict, checks) -> tuple[str, list[str]]:
    """("pass" | "wait" | "fail", lines). `own` is the commit's Checks (None:
    unreadable), `heads` read_pr_heads' (number, head, same tree) list and
    `head_checks` each head's Checks."""
    if own is None:
        return "fail", [f"tier gate: the check runs of {commit[:9]} could not be read"]
    checks = list(checks)
    unmet = _proof._unmet(own, checks)
    if not unmet:
        return "pass", [f"tier gate: {', '.join(checks)} passed on {commit[:9]}"]
    proving = _proof._proving_heads(heads, head_checks, checks)
    if proving:
        n, head = proving[0]
        return "pass", [f"tier gate: {', '.join(checks)} passed on {head[:9]}, the head of pull request "
                        f"#{n}, which has the same tree as {commit[:9]}"]
    lines = [f"tier gate: {commit[:9]} {line}" for line in unmet]
    for n, head, same_tree in heads:
        if not same_tree:
            lines.append(f"tier gate: pull request #{n}'s head {head[:9]} has another tree")
            continue
        got = _proof._unmet(head_checks.get(head), checks)
        said = "unreadable" if got is None else ", ".join(got)
        lines.append(f"tier gate: pull request #{n}'s head {head[:9]}: {said}")
    coming = all(line.rsplit(": ", 1)[-1] in STILL_COMING for line in unmet)
    return ("wait" if coming else "fail"), lines


def read(repo: str, commit: str, gh) -> tuple:
    own = _proof.read_checks(repo, commit, gh)
    heads = _proof.read_pr_heads(repo, commit, gh)
    head_checks = {h: _proof.read_checks(repo, h, gh) for _, h, same_tree in heads if same_tree}
    return own, heads, head_checks


def gate(repo: str, commit: str, checks, wait_s: float, poll_s: float, gh,
         sleep=time.sleep, clock=time.monotonic) -> int:
    deadline = clock() + wait_s
    while True:
        verdict, lines = decide(commit, *read(repo, commit, gh), checks)
        if verdict == "wait" and clock() + poll_s <= deadline:
            print(lines[0] + f" (asking again in {poll_s:.0f} s)", flush=True)
            sleep(poll_s)
            continue
        for line in lines:
            print(line, flush=True)
        if verdict == "wait":
            print(f"::error::tier gate: {', '.join(checks)} did not pass on {commit[:9]} "
                  f"within {wait_s:.0f} s", flush=True)
        elif verdict == "fail":
            print(f"::error::tier gate: {', '.join(checks)} did not pass on {commit[:9]}", flush=True)
        return 0 if verdict == "pass" else 1


def main(argv=None, gh=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--repo", required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--check", action="append", dest="checks")
    p.add_argument("--wait-secs", type=float, default=0)
    p.add_argument("--poll-secs", type=float, default=60)
    a = p.parse_args(argv)
    return gate(a.repo, a.sha, tuple(a.checks or DEFAULT_CHECKS), a.wait_secs, a.poll_secs, gh or _proof.gh_api)


if __name__ == "__main__":
    sys.exit(main())
