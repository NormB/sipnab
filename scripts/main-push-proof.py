#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Has a merged pull request already run this workflow on the tree of this push?

    main-push-proof.py --repo OWNER/NAME --sha COMMIT --workflow FILE.yml
                       [--wait-secs S] [--poll-secs S]

Each push to main started every workflow again on a tree that the pull
request had just proved: 0.6.0 had 49 jobs on its pull request and 60 more on
main, and the account runs 20 at a time. The first job of a workflow,
`main-proof`, runs this script on a push to main. When the answer is `proven`,
the workflow's other jobs are skipped.

THE RULE (`decide`). A push is proven for one workflow file when all of these
hold:

* the commit is the merge commit, or the squash commit, of a merged pull
  request, as GitHub lists it;
* the head of that pull request has the SAME TREE as the commit;
* that head holds the main it was merged into: it is not behind the commit's
  first parent. Its checks ran on the merge of the head and main, so only then
  did they run on this tree. Branch protection asks for an up-to-date branch
  as well; the proof does not rest on that setting;
* every check that main requires concluded `success` on that head;
* the newest run of this workflow file for the pull request on that head
  concluded `success`, and no newer run of the file on that head, started any
  other way, failed or is still going.

Only runs that this repository started for the pull request's own branch
count: a pull request from a fork can have the same head, runs fewer jobs, and
its newer green run would hide a red one. So the merge of a fork's pull
request is never proven, and runs everything.

The tree and the checks are the head rule of scripts/tag-push-proof.py, read
from there. The last is asked for one workflow at a time, so a workflow that the
pull request skipped (ci-full.yml on a branch that is not `release/`, or
ci-extended.yml on a fork) runs on main, and the others need not.

FAIL SAFE. Everything else is `not proven`, and the workflow runs as it always
did: a direct push, another tree, a missing, skipped, canceled, red or
unfinished run, an answer GitHub does not give or that cannot be read. The
jobs ask for the word `true`, so they run as well when this job fails or gets
no runner.

What the pull request did not run is not proven by it: coverage always, and
the macOS jobs and the benchmarks unless it is a release's, a `release/`
branch. Those jobs run at night or once a week on main, and
scripts/scheduled-runs.py refuses a release tag while the newest such run is
red. scripts/tests/test_main_push_proof_workflows.py holds each job to a pull
request or a schedule.

GitHub lists the pull request of a merge commit some time after the merge
(RELEASE-TRAIN-TAG-RACE), so the script asks again every --poll-secs for at
most --wait-secs while none is listed.

Prints one line that names the proof or the reason. With GITHUB_OUTPUT set it
writes `proven=true` or `proven=false` there, and with GITHUB_STEP_SUMMARY set
the line. Exit 0 either way: a push that is not proven is no failure. Exit 2
for a usage error.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import re
import sys
import time

SCRIPTS = pathlib.Path(__file__).resolve().parent

# The tag gate's readers and its head rule. Read, not copied.
_spec = importlib.util.spec_from_file_location("tag_push_proof_for_main_push", SCRIPTS / "tag-push-proof.py")
_proof = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _proof
_spec.loader.exec_module(_proof)

WAIT_SECS = 180
POLL_SECS = 15


def newest_pull_run(runs: list | None, head: str):
    """The newest run of the pull request on `head`, None without one."""
    mine = [r for r in runs or [] if r.head_sha == head and r.event == "pull_request"]
    return max(mine, key=lambda r: r.id, default=None)


def workflow_unmet(runs: list | None, head: str) -> str | None:
    """Why the runs of one workflow file do not prove `head`; None when they
    do. The pull request's newest run has to have succeeded, and so has the
    newest of each other event that is not older than it: a run by hand starts
    more jobs than a pull request does, and a red one of those is news."""
    if runs is None:
        return "its runs could not be read"
    newest: dict[str, object] = {}
    for r in runs:
        if r.head_sha == head and (r.event not in newest or r.id > newest[r.event].id):
            newest[r.event] = r
    pull = newest_pull_run(runs, head)
    if pull is None:
        return "it has no run for the pull request"
    for r in [pull] + [r for r in newest.values() if r.id > pull.id]:
        if r.status != "completed" or r.conclusion != "success":
            return f"its {r.event} run {r.id} is {r.status}/{r.conclusion or '-'}"
    return None


def decide(commit: str, workflow: str, required: list | None, heads: list, checks: dict, runs: dict, current: dict):
    """(proven, line, pending): `judge` without the pull request."""
    pull, line, pending = judge(commit, workflow, required, heads, checks, runs, current)
    return pull is not None, line, pending


def judge(commit: str, workflow: str, required: list | None, heads: list, checks: dict, runs: dict, current: dict):
    """(pull, line, pending). `pull` is the (number, head) that proves the
    commit, None when none does. `heads` is read_pr_heads' (number, head, same
    tree) list; `checks` and `runs` map a head to its Checks and to the runs
    of `workflow` on it, and `current` to whether it holds the main it was
    merged into, None where unreadable. `pending` is true while
    GitHub lists no merged pull request, the one refusal that waiting cures."""
    short = commit[:9]

    def no(why, pending=False):
        return None, f"not proven, so {workflow} runs on {short}: {why}", pending

    if required is None:
        return no("the checks that main requires could not be read")
    if not required:
        return no("main requires no checks, so no pull request proves anything")
    if not heads:
        return no("GitHub lists no merged pull request for it", True)
    same = [(n, h) for n, h, same_tree in heads if same_tree]
    if not same:
        return no("no merged pull request head is known to have its tree")
    good = _proof._proving_heads(heads, checks, required)
    reasons = []
    for n, h in same:
        if (n, h) not in good:
            bad = _proof._unmet(checks.get(h), required)
            reasons.append(f"PR #{n} head {h[:9]}: " + ("its checks could not be read" if bad is None else ", ".join(bad)))
            continue
        if current.get(h) is not True:
            reasons.append(f"PR #{n} head {h[:9]}: " + (
                "it was behind main when it was merged" if current.get(h) is False
                else "could not tell whether it was behind main when it was merged"))
            continue
        why = workflow_unmet(runs.get(h), h)
        if why is None:
            line = (f"{workflow} did not run on {short}: proven by PR #{n}, head {h}, which has the same tree "
                    f"and passed all {len(required)} required checks and {workflow}")
            return (n, h), line, False
        reasons.append(f"PR #{n} head {h[:9]}, {workflow}: {why}")
    return no("; ".join(reasons))


def read_required(repo: str, gh) -> list | None:
    """What main requires: its rulesets, and the summary of its branch
    protection that the branch itself carries. The protection endpoint
    answers an administrator only, and a workflow's token is not one."""
    rc, rules = gh(
        f"repos/{repo}/rules/branches/{_proof.MAIN}",
        '.[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context',
        True,
    )
    if rc != 0:
        return None
    rc, text = gh(f"repos/{repo}/branches/{_proof.MAIN}", ".protection")
    if rc != 0:
        return None
    try:
        contexts = json.loads(text)["required_status_checks"]["contexts"]
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(contexts, list) or not all(isinstance(c, str) for c in contexts):
        return None
    return sorted({line for line in rules.splitlines() if line.strip()} | set(contexts))


def holds_main(repo: str, commit: str, head: str, gh) -> bool | None:
    """Whether `head` holds the commit's first parent, which is the main it
    was merged into. None when GitHub does not say."""
    rc, parent = gh(f"repos/{repo}/git/commits/{commit}", ".parents[0].sha")
    if rc != 0 or not re.fullmatch(r"[0-9a-f]{40}", parent.strip()):
        return None
    rc, behind = gh(f"repos/{repo}/compare/{parent.strip()}...{head}", ".behind_by")
    if rc != 0 or not behind.strip().isdigit():
        return None
    return int(behind) == 0


def read_workflow_runs(repo: str, workflow: str, number: int, head: str, gh) -> list | None:
    """The runs of one workflow FILE on `head`, for the branch of pull request
    `number`: by file, because any workflow can take any name."""
    ref = _proof.read_head_ref(repo, number, gh)
    if ref is None:
        return None
    rc, text = gh(
        f"repos/{repo}/actions/workflows/{workflow}/runs?head_sha={head}&per_page=100",
        _proof.RUNS_JQ,
        True,
    )
    return _proof.runs_of(_proof.parse_runs(text), repo, ref) if rc == 0 else None


def gather(repo: str, commit: str, workflow: str, gh):
    """Read what `decide` needs, then apply it."""
    pull, line, pending = _gather(repo, commit, workflow, gh)
    return pull is not None, line, pending


def proving_pull(repo: str, commit: str, workflow: str, gh=None) -> tuple | None:
    """The (number, head) of the pull request that proves `commit` for one
    workflow file, None when none does or GitHub does not say. For the scripts
    that look for a result of `workflow` on a commit where the proof skipped
    it: code-scanning-clean.py and scheduled-runs.py.

    `commit` is the merge commit, or the merged head itself, which a release is
    tagged on: a pull request's CodeQL analysis is recorded on neither."""
    gh = gh or _proof.gh_api
    return _gather(repo, commit, workflow, gh)[0] or _own_pull(repo, commit, workflow, gh)


def _own_pull(repo: str, commit: str, workflow: str, gh) -> tuple | None:
    """`proving_pull` for a commit that is the head of a merged pull request.
    A head that was behind main ran the workflow on another tree than its own;
    the caller compares the trees."""
    number = _proof.read_merged_head(repo, commit, gh)
    if number is None:
        return None
    checks = {commit: _proof.read_checks(repo, commit, gh)}
    runs = {commit: read_workflow_runs(repo, workflow, number, commit, gh)}
    return judge(commit, workflow, read_required(repo, gh), [(number, commit, True)], checks, runs, {commit: True})[0]


def _gather(repo: str, commit: str, workflow: str, gh):
    heads = _proof.read_pr_heads(repo, commit, gh)
    if not heads:
        return judge(commit, workflow, ["unread"], [], {}, {}, {})
    required = read_required(repo, gh)
    same = [(n, h) for n, h, same_tree in heads if same_tree]
    checks = {h: _proof.read_checks(repo, h, gh) for _n, h in same}
    runs = {h: read_workflow_runs(repo, workflow, n, h, gh) for n, h in same}
    current = {h: holds_main(repo, commit, h, gh) for _n, h in same}
    return judge(commit, workflow, required, heads, checks, runs, current)


def wait_for(repo, commit, workflow, gh, wait_secs, poll_secs, sleep=time.sleep, clock=time.monotonic):
    """`gather`, asked again while GitHub lists no pull request."""
    end = clock() + wait_secs
    while True:
        proven, line, pending = gather(repo, commit, workflow, gh)
        if not pending or clock() + poll_secs > end:
            return proven, line
        sleep(poll_secs)


def _append(variable: str, text: str) -> None:
    path = os.environ.get(variable)
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")


def main(argv=None, gh=None, sleep=time.sleep, clock=time.monotonic) -> int:
    p = argparse.ArgumentParser(prog="main-push-proof.py")
    p.add_argument("--repo", required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--workflow", required=True)
    p.add_argument("--wait-secs", type=int, default=WAIT_SECS)
    p.add_argument("--poll-secs", type=int, default=POLL_SECS)
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 2
    if not re.fullmatch(r"[0-9a-f]{40}", args.sha) or not re.fullmatch(r"[A-Za-z0-9._-]+\.yml", args.workflow):
        print("main-push-proof: --sha is a full commit id and --workflow a file name", file=sys.stderr)
        return 2
    try:
        proven, line = wait_for(args.repo, args.sha, args.workflow, gh or _proof.gh_api,
                                args.wait_secs, args.poll_secs, sleep, clock)
    except Exception as e:  # noqa: BLE001 -- whatever broke here, the workflow has to run
        proven, line = False, f"not proven, so {args.workflow} runs on {args.sha[:9]}: the proof failed ({type(e).__name__})"
    print(f"::notice title=main push proof::{line}")
    _append("GITHUB_OUTPUT", f"proven={'true' if proven else 'false'}")
    _append("GITHUB_STEP_SUMMARY", line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
