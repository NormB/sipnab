# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""code-scanning-clean.py on a commit of main that a pull request proved.

scripts/main-push-proof.py skips CodeQL on such a push, so the commit has no
analysis of its own. After 0.6.1's merge a run of ci.yml by hand waited for
one and failed, and the red night it was to clear stayed red. The analysis of
the pull request on the same tree is judged in its place.
"""

import json

import pytest
from conftest import SCRIPTS, load

scan = load("code-scanning-clean")

SHA, HEAD, MERGE, OLD = "3" * 40, "2" * 40, "8" * 40, "f" * 40
CAT, PULL_REF = "/language:rust", "refs/pull/9/merge"


def analysis(commit, category=CAT):
    return {"commit_sha": commit, "category": category}


def alert(commit):
    return {"state": "open", "rule": {"id": "rust/x"}, "most_recent_instance": {
        "commit_sha": commit, "location": {"path": "src/a.rs", "start_line": 3}, "message": {"text": "found"}}}


class GitHub:
    """`gh` as the script calls it: the reads it knows, and a record of all."""

    def __init__(self, main=(), pull=None, alerts=(), trees=None):
        self.asked = []
        self.lists = {
            "analyses?ref=refs/heads/main": list(main),
            f"analyses?ref={PULL_REF}": [analysis(MERGE)] if pull is None else pull,
            f"alerts?state=open&ref={PULL_REF}": list(alerts),
            "alerts?state=open&ref=refs/heads/main": [],
        }
        self.trees = {SHA: ("t1", [OLD, HEAD]), MERGE: ("t1", [OLD, HEAD])} | (trees or {})

    def run(self, argv, **_kw):
        path = next(a for a in argv if a.startswith("repos/"))
        self.asked.append(path)
        rc, out = 0, ""
        for known, answer in self.lists.items():
            if f"/code-scanning/{known}" in path:
                rc, out = (1, "") if answer == "FAIL" else (0, json.dumps(answer))
        if "/git/commits/" in path:
            tree, parents = self.trees[path.rsplit("/", 1)[-1]]
            out = tree if ".tree.sha" in argv else json.dumps({"tree": tree, "parents": parents})
        if "/actions/workflows/" in path:
            out = json.dumps([{"id": 1, "status": "completed", "conclusion": "success", "created_at": "x"}])
        return type("P", (), {"returncode": rc, "stdout": out, "stderr": ""})


def judge(monkeypatch, capsys, gh, proof=(9, HEAD), ref="refs/heads/main", *more):
    def proving_pull(repo, commit, workflow, _gh):
        assert (repo, commit, workflow) == ("o/r", SHA, "codeql.yml")
        if isinstance(proof, Exception):
            raise proof
        return proof

    monkeypatch.setattr(scan, "subprocess", type("S", (), {"run": staticmethod(gh.run)}))
    monkeypatch.setattr(scan, "_load_proof", lambda: type("M", (), {"proving_pull": staticmethod(proving_pull)}))
    monkeypatch.setattr(scan.sys, "argv", ["x", "--repo", "o/r", "--sha", SHA, "--ref", ref, "--settle-secs", "0",
                                          "--poll-secs", "0", "--alerts-attempts", "1", *more])
    with pytest.raises(SystemExit) as done:
        scan.main()
    return done.value.code, capsys.readouterr().out


def test_the_pull_requests_analysis_on_the_same_tree_is_judged(monkeypatch, capsys):
    gh = GitHub()
    rc, out = judge(monkeypatch, capsys, gh)
    assert rc == 0 and "PR #9 ran it on the same tree" in out and "clean" in out, out
    assert not any("/actions/workflows/" in p for p in gh.asked), "there is no analysis to wait for"


def test_an_alert_open_on_the_pull_request_refuses(monkeypatch, capsys):
    rc, out = judge(monkeypatch, capsys, GitHub(alerts=[alert(MERGE)]))
    assert rc == 1 and "src/a.rs:3" in out, out


def test_an_alert_not_yet_seen_on_that_merge_commit_is_no_verdict(monkeypatch, capsys):
    assert judge(monkeypatch, capsys, GitHub(alerts=[alert(OLD)]))[0] == 2


def test_the_commits_own_analysis_comes_first(monkeypatch, capsys):
    gh = GitHub(main=[analysis(SHA)])
    rc, out = judge(monkeypatch, capsys, gh, proof=AssertionError("asked for a proof"))
    assert rc == 0 and "PR #" not in out, out
    assert sum("analyses?ref=refs/heads/main" in p for p in gh.asked) == 1, "main's many pages are read once"


@pytest.mark.parametrize("gh,proof", [
    (GitHub(), None),
    (GitHub(), RuntimeError("no gh")),
    (GitHub(pull=[]), (9, HEAD)),
    (GitHub(pull="FAIL"), (9, HEAD)),
    (GitHub(pull=[analysis(MERGE, "/language:actions")]), (9, HEAD)),
    (GitHub(trees={MERGE: ("t2", [OLD, HEAD])}), (9, HEAD)),
    (GitHub(trees={MERGE: ("t1", [OLD, "4" * 40])}), (9, HEAD)),
], ids=["no proof", "the proof fails", "no analysis there", "unreadable", "another language", "another tree", "another head"])
def test_without_that_analysis_there_is_no_verdict_as_before(gh, proof, monkeypatch, capsys):
    rc, out = judge(monkeypatch, capsys, gh, proof)
    assert rc == 2 and "no CodeQL analysis" in out, out


def test_an_older_push_of_the_pull_request_is_passed_over(monkeypatch, capsys):
    gh = GitHub(pull=[analysis("5" * 40), analysis(MERGE)], trees={"5" * 40: ("t0", [OLD, "6" * 40])})
    assert judge(monkeypatch, capsys, gh)[0] == 0


def test_a_pull_request_never_asks_for_a_proof(monkeypatch, capsys):
    rc, _out = judge(monkeypatch, capsys, GitHub(), AssertionError("asked"), "refs/pull/9/merge")
    assert rc == 2


def test_codeql_can_be_started_by_hand():
    text = (SCRIPTS.parent / ".github/workflows/codeql.yml").read_text()
    assert "\n  workflow_dispatch:\n" in text[: text.index("\njobs:")]
