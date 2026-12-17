# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""scripts/tier-gate.py: release.yml refuses a tag whose commit lacks a passed
`CI full success` (tier 3 of CI), unless the merged release pull request's
head with the same tree has it. Branch protection requires tier 1 only, so
nothing else stops a tag pushed outside scripts/release-train.py.

GitHub is a fake `gh api` here, answering the queries the tag gate's own
readers make (scripts/tag-push-proof.py)."""

import pytest
from conftest import load

tg = load("tier-gate")

REPO = "NormB/sipnab"
MERGE = "m" * 40
HEAD = "h" * 40
TREE = "t" * 40


class GitHub:
    """Check runs per commit as (name, completed_at or None, conclusion or
    status) rows; the merged pull request of MERGE, if any; trees per commit."""

    def __init__(self, own=(), head=(), pr=True, head_tree=TREE):
        self.runs = {MERGE: list(own), HEAD: list(head)}
        self.pr = pr
        self.trees = {MERGE: TREE, HEAD: head_tree}
        self.fail = set()

    def __call__(self, path, jq=None, paginate=False):
        for bad in self.fail:
            if bad in path:
                return 1, "HTTP 502"
        if "/check-runs" in path:
            sha = path.split("/commits/")[1].split("/")[0]
            return 0, "".join(f"{n}\t{t or '~'}\t{c}\n" for n, t, c in self.runs[sha])
        if path.endswith("/status"):
            return 0, ""
        if path.endswith("/pulls"):
            return 0, f"1072\t{HEAD}\n" if self.pr else ""
        if "/git/commits/" in path:
            return 0, self.trees[path.rsplit("/", 1)[1]] + "\n"
        raise AssertionError(path)


DONE = "2026-12-17T10:00:00Z"
LATER = "2026-12-17T11:00:00Z"


def run(gh, wait_s=0, poll_s=60):
    clock = {"t": 0.0}

    def sleep(s):
        clock["t"] += s

    return tg.gate(REPO, MERGE, tg.DEFAULT_CHECKS, wait_s, poll_s, gh, sleep=sleep, clock=lambda: clock["t"])


def test_success_the_commits_own_run_passed(capsys):
    assert run(GitHub(own=[("CI full success", DONE, "success")], pr=False)) == 0
    assert "passed on mmmmmmmmm" in capsys.readouterr().out


def test_success_the_release_pull_requests_head_with_the_same_tree_passed(capsys):
    # The tag lands seconds after the merge: the merge commit's run has only started.
    gh = GitHub(own=[("CI full success", None, "in_progress")], head=[("CI full success", DONE, "success")])
    assert run(gh) == 0
    assert "head of pull request #1072" in capsys.readouterr().out


@pytest.mark.parametrize("conclusion", ["skipped", "neutral", "failure", "cancelled"])
def test_failure_a_check_that_concluded_other_than_success_fails(conclusion, capsys):
    gh = GitHub(own=[("CI full success", DONE, conclusion)], head=[("CI full success", DONE, conclusion)])
    assert run(gh, wait_s=600) == 1
    out = capsys.readouterr().out
    assert f"CI full success: {conclusion}" in out and "::error::" in out


def test_failure_a_head_with_another_tree_proves_nothing(capsys):
    gh = GitHub(own=[("CI full success", DONE, "failure")], head=[("CI full success", DONE, "success")],
                head_tree="u" * 40)
    assert run(gh) == 1
    assert "has another tree" in capsys.readouterr().out


def test_failure_tier_one_alone_is_not_tier_three():
    gh = GitHub(own=[("CI success", DONE, "success")], pr=False)
    assert run(gh) == 1


def test_success_the_latest_run_of_the_name_counts():
    gh = GitHub(own=[("CI full success", DONE, "failure"), ("CI full success", LATER, "success")], pr=False)
    assert run(gh) == 0


def test_success_a_run_still_going_is_waited_for_until_it_passes():
    gh = GitHub(own=[("CI full success", None, "in_progress")], pr=False)
    asks = []
    real = gh.__call__

    def later(path, jq=None, paginate=False):
        if "/check-runs" in path:
            asks.append(path)
            if len(asks) == 3:
                gh.runs[MERGE] = [("CI full success", DONE, "success")]
        return real(path, jq, paginate)

    assert run(later, wait_s=600, poll_s=60) == 0
    assert len(asks) == 3


def test_failure_a_run_still_going_past_the_wait_fails(capsys):
    gh = GitHub(own=[("CI full success", None, "queued")], pr=False)
    assert run(gh, wait_s=120, poll_s=60) == 1
    assert "within 120 s" in capsys.readouterr().out


def test_failure_a_missing_check_with_no_wait_fails_at_once():
    assert run(GitHub(pr=False), wait_s=0) == 1


def test_failure_an_unreadable_commit_fails_closed(capsys):
    gh = GitHub(own=[("CI full success", DONE, "success")])
    gh.fail.add(f"commits/{MERGE}/check-runs")
    assert run(gh, wait_s=600) == 1
    assert "could not be read" in capsys.readouterr().out


def test_failure_a_finished_failure_is_not_waited_for():
    # A failed own run cannot turn green by waiting; a re-run is a new answer.
    gh = GitHub(own=[("CI full success", DONE, "failure")], pr=False)
    asks = []
    real = gh.__call__

    def count(path, jq=None, paginate=False):
        if "/check-runs" in path:
            asks.append(path)
        return real(path, jq, paginate)

    assert run(count, wait_s=600) == 1
    assert len(asks) == 1
