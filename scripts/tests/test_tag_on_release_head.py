# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""The pre-push hook takes a tag on the head of the merged release pull request.

release.yml builds the release files on that head, so the tag belongs there.
0.6.3's could not go there: the hook asks three questions about the tagged
commit, and each looked for the pull request by its merge commit alone. These
tests ask the three of one GitHub that answers as it did for that head.
"""

import json

import pytest
from conftest import load

tp = load("tag-push-proof")
scan = load("code-scanning-clean")

HEAD, MERGE, TESTED, MAIN_BEFORE = "9" * 40, "3" * 40, "4" * 40, "0" * 39 + "1"
REQUIRED = ["CI success", "DCO"]
RUNS = [
    # (id, name, workflow file, event, conclusion), as listed for 0.6.3's head
    (1, "CI", "ci.yml", "pull_request", "success"),
    (2, "CI extended", "ci-extended.yml", "pull_request", "success"),
    (3, "CI full", "ci-full.yml", "pull_request", "success"),
    (4, "CodeQL Advanced", "codeql.yml", "pull_request", "success"),
    (5, "Release", "release.yml", "pull_request", "success"),
    (6, "Pull request text", "pr-text.yml", "pull_request_target", "success"),
    (7, "Binary size", "binary-size.yml", "pull_request", "skipped"),
    (8, "Cancel CI of a closed pull request", "pr-closed.yml", "pull_request", "skipped"),
]


class GitHub:
    def __init__(self, runs=RUNS, tested_tree="t1", alerts=(), merged=True, required="success"):
        self.runs = {r[0]: r for r in runs}
        self.trees = {HEAD: "t1", MERGE: "t1", TESTED: tested_tree}
        self.alerts, self.merged, self.required = list(alerts), merged, required

    def listed(self, only=None):
        return json.dumps([
            {"databaseId": i, "headSha": HEAD, "status": "completed", "conclusion": end, "name": name, "event": event,
             "headBranch": "release/1.2.3", "headRepo": "o/r"}
            for i, name, file, event, end in self.runs.values() if only in (None, file)])

    def answer(self, path, jq=""):
        """What `gh api` prints for the reads the hook's scripts make."""
        end = path.split("repos/o/r/", 1)[1]
        if end == f"commits/{HEAD}/pulls":
            # The pull request's merge commit is another one than its head.
            return "" if "merge_commit_sha" in jq or not self.merged else "7\n"
        if end.startswith("actions/workflows/codeql.yml/runs"):
            return self.listed("codeql.yml")
        if end.startswith("actions/runs/"):
            return f".github/workflows/{self.runs[int(end.rsplit('/', 1)[1])][2]}\n"
        if end.startswith("git/commits/"):
            sha = end.rsplit("/", 1)[1]
            made = {"tree": self.trees[sha], "parents": [MAIN_BEFORE, HEAD]}
            return self.trees[sha] if jq == ".tree.sha" else json.dumps(made)
        checks = [*((c, self.required) for c in REQUIRED), ("CI extended success", "success"), ("CI full success", "success")]
        return {
            "rules/branches/main": "\n".join(REQUIRED),
            "branches/main": json.dumps({"enabled": True, "required_status_checks": {"contexts": []}}),
            "branches/main/protection": "",
            f"compare/main...{HEAD}": "behind",
            "pulls/7": "release/1.2.3",
            f"commits/{HEAD}/check-runs?per_page=100": "\n".join(f"{n}\tt\t{end}" for n, end in checks),
            f"commits/{HEAD}/status": "",
            "code-scanning/analyses?ref=refs/heads/main&per_page=100": "[]",
            "code-scanning/analyses?ref=refs/pull/7/merge&per_page=100":
                json.dumps([{"commit_sha": TESTED, "category": "/language:rust"}]),
            "code-scanning/alerts?state=open&ref=refs/pull/7/merge&per_page=100": json.dumps(self.alerts),
            "code-scanning/alerts?state=open&ref=refs/heads/main&per_page=100": "[]",
        }[end]

    def gh(self, path, jq=None, paginate=False):
        return 0, self.answer(path, jq or "")

    def run(self, argv, **_kw):
        path = next(a for a in argv if a.startswith("repos/"))
        jq = argv[argv.index("--jq") + 1] if "--jq" in argv else ""
        out = json.dumps([{"id": 4, "status": "completed", "conclusion": "success"}]) if jq == ".workflow_runs" \
            else self.answer(path, jq)
        return type("P", (), {"returncode": 0, "stdout": out, "stderr": ""})


def ready(github):
    return tp.ready("o/r", HEAD, {}, github.gh, lambda _sha: (0, github.listed()))


def scanned(github, monkeypatch, capsys):
    """The hook's `code-scanning-clean.py --sha HEAD`: its exit status and text."""
    monkeypatch.setattr(scan, "subprocess", type("S", (), {"run": staticmethod(github.run)}))
    monkeypatch.setattr(scan.sys, "argv", ["x", "--repo", "o/r", "--sha", HEAD, "--settle-secs", "0", "--poll-secs", "0",
                                          "--alerts-attempts", "1"])
    with pytest.raises(SystemExit) as done:
        scan.main()
    return done.value.code, capsys.readouterr().out


def test_the_hook_takes_a_tag_on_the_head_of_the_release_pull_request(monkeypatch, capsys):
    ok, lines = ready(GitHub())
    assert ok, lines
    rc, out = scanned(GitHub(), monkeypatch, capsys)
    assert rc == 0 and "PR #7 ran it on the same tree" in out, out


def test_a_check_skipped_there_for_no_known_reason_still_refuses():
    ok, lines = ready(GitHub([*RUNS, (9, "Docker", "docker.yml", "pull_request", "skipped")]))
    assert not ok and "Docker" in lines[1], lines


def test_a_red_size_check_still_refuses():
    red = [r if r[0] != 7 else (*r[:4], "failure") for r in RUNS]
    assert not ready(GitHub(red))[0]


@pytest.mark.parametrize("github,code", [
    (GitHub(tested_tree="t2"), 2),
    (GitHub(merged=False), 2),
    (GitHub(required="failure"), 2),
    (GitHub([r if r[0] != 4 else (*r[:4], "failure") for r in RUNS]), 2),
    (GitHub(alerts=[{"state": "open", "rule": {"id": "rust/x"}, "most_recent_instance": {"commit_sha": TESTED}}]), 1),
], ids=["it was behind main", "not merged", "a required check failed", "CodeQL failed", "an open alert"])
def test_code_scanning_still_refuses_that_head(github, code, monkeypatch, capsys):
    assert scanned(github, monkeypatch, capsys)[0] == code
