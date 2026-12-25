# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""scripts/main-push-proof.py: a push to main skips a workflow only when the
merged pull request ran it on the same tree. Everything else runs."""

import json

import pytest
from conftest import load

mp = load("main-push-proof")
tp = mp._proof

C, H, H2, P = "c" * 40, "8" * 40, "9" * 40, "a" * 40
REQ = ["CI success", "DCO"]
WF = "ci.yml"


def run(rid=11, event="pull_request", status="completed", conclusion="success", sha=H):
    return tp.Run(id=rid, name="CI", status=status, conclusion=conclusion, event=event, head_sha=sha)


def checks(**changed):
    got = {"CI success": "success", "DCO": "success"} | {k.replace("_", " "): v for k, v in changed.items()}
    return tp.Checks(runs=[(k, "t", v) for k, v in got.items() if v], statuses=[])


def decide(required=REQ, heads=((7, H, True),), got=None, runs=None, current=None):
    return mp.decide(C, WF, required, list(heads), {H: checks()} if got is None else got, {H: [run()]} if runs is None else runs,
                     {H: True, H2: True} if current is None else current)


# ── SUCCESS ────────────────────────────────────────────────────────────────


def test_the_merge_of_a_green_pull_request_with_the_same_tree_is_proven():
    proven, line, pending = decide()
    assert proven and not pending
    assert f"proven by PR #7, head {H}" in line and "did not run" in line, line


def test_a_run_by_hand_that_passed_after_the_pull_request_run_keeps_the_proof():
    assert decide(runs={H: [run(11), run(12, "workflow_dispatch")]})[0]


def test_an_older_failed_run_of_the_pull_request_is_replaced_by_the_newest():
    assert decide(runs={H: [run(12), run(11, conclusion="failure")]})[0]


def test_a_second_pull_request_with_the_tree_can_prove_what_the_first_does_not():
    heads = ((7, H, True), (8, H2, True))
    assert decide(heads=heads, got={H: checks(DCO=None), H2: checks()}, runs={H: [run()], H2: [run(sha=H2)]})[0]


# ── FAILURE: whatever is not proven runs ───────────────────────────────────


@pytest.mark.parametrize(
    "case,why",
    [
        (dict(required=None), "could not be read"),
        (dict(required=[]), "requires no checks"),
        (dict(heads=()), "no merged pull request"),
        (dict(heads=((7, H, False),)), "its tree"),
        (dict(got={H: None}), "checks could not be read"),
        (dict(got={}), "checks could not be read"),
        (dict(got={H: checks(DCO=None)}), "DCO: missing"),
        (dict(got={H: checks(CI_success="skipped")}), "CI success: skipped"),
        (dict(got={H: checks(CI_success="failure")}), "CI success: failure"),
        (dict(got={H: checks(CI_success="in_progress")}), "CI success: in_progress"),
        (dict(got={H: checks(CI_success="neutral")}), "CI success: neutral"),
        (dict(current={H: False}), "was behind main"),
        (dict(current={H: None}), "could not tell whether it was behind main"),
        (dict(current={}), "could not tell whether it was behind main"),
        (dict(runs={H: None}), "runs could not be read"),
        (dict(runs={}), "runs could not be read"),
        (dict(runs={H: []}), "no run for the pull request"),
        (dict(runs={H: [run(sha=H2)]}), "no run for the pull request"),
        (dict(runs={H: [run(event="workflow_dispatch")]}), "no run for the pull request"),
        (dict(runs={H: [run(conclusion="skipped")]}), "completed/skipped"),
        (dict(runs={H: [run(conclusion="cancelled")]}), "completed/" "cancelled"),
        (dict(runs={H: [run(conclusion="failure")]}), "completed/failure"),
        (dict(runs={H: [run(status="in_progress", conclusion=None)]}), "in_progress/-"),
        (dict(runs={H: [run(11), run(12, conclusion="failure")]}), "completed/failure"),
        (dict(runs={H: [run(11), run(12, "workflow_dispatch", conclusion="failure")]}), "workflow_dispatch run 12"),
        (dict(runs={H: [run(11), run(12, "workflow_dispatch", "queued", None)]}), "queued/-"),
    ],
)
def test_anything_unproven_runs_and_says_why(case, why):
    proven, line, _pending = decide(**case)
    assert not proven and why in line and f"{WF} runs on" in line, line


def test_only_a_pull_request_not_listed_yet_is_worth_waiting_for():
    assert decide(heads=())[2]
    assert not decide(heads=((7, H, False),))[2]
    assert not decide(runs={H: []})[2]


# ── What GitHub answers ────────────────────────────────────────────────────


def world(**changed):
    """gh's answers for a proven merge, one of them replaced by name."""
    answers = {
        "pulls": (f"commits/{C}/pulls", 0, f"7\t{H}\n"),
        "tree_c": (f"git/commits/{C}", 0, "t1\n"),
        "ref": ("pulls/7", 0, "topic\n"),
        "compare": (f"compare/{P}...{H}", 0, "0\n"),
        "tree_h": (f"git/commits/{H}", 0, "t1\n"),
        "rules": ("rules/branches/main", 0, ""),
        "branch": ("branches/main", 0, json.dumps({"required_status_checks": {"contexts": REQ}})),
        "check_runs": (f"commits/{H}/check-runs", 0, "CI success\tt\tsuccess\nDCO\tt\tsuccess\n"),
        "statuses": (f"commits/{H}/status", 0, ""),
        "runs": (f"actions/workflows/{WF}/runs?head_sha={H}", 0, json.dumps([
            {"databaseId": 11, "headSha": H, "status": "completed", "conclusion": "success", "name": "CI", "event": "pull_request",
             "headBranch": "topic", "headRepo": "o/r"}])),
    }
    for name, (rc, text) in changed.items():
        answers[name] = (answers.get(name, ("the parent",))[0], rc, text)
    asked = []

    def gh(path, jq=None, paginate=False):
        asked.append(path)
        if jq == ".parents[0].sha":
            return answers.get("parent", ("", 0, P + "\n"))[1:]
        for prefix, rc, text in answers.values():
            if path.startswith(f"repos/o/r/{prefix}"):
                return rc, text
        raise AssertionError(f"an unexpected read: {path}")

    return gh, asked


def ask(gh, capsys, monkeypatch, tmp_path, *more):
    out, summary = tmp_path / "out", tmp_path / "summary"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    clock = iter(range(0, 10_000, 5))
    rc = mp.main(["--repo", "o/r", "--sha", C, "--workflow", WF, *more], gh=gh, sleep=lambda s: None, clock=lambda: next(clock))
    return rc, out.read_text(), summary.read_text(), capsys.readouterr().out


def test_a_proven_push_writes_true_and_names_the_proof(capsys, monkeypatch, tmp_path):
    gh, _ = world()
    rc, out, summary, said = ask(gh, capsys, monkeypatch, tmp_path)
    assert (rc, out) == (0, "proven=true\n")
    assert f"PR #7, head {H}" in summary and f"PR #7, head {H}" in said


@pytest.mark.parametrize("name", ["pulls", "tree_c", "tree_h", "rules", "branch", "check_runs", "statuses", "runs", "ref", "parent", "compare"])
def test_one_failed_read_and_the_workflow_runs(name, capsys, monkeypatch, tmp_path):
    gh, _ = world(**{name: (1, "HTTP 502")})
    rc, out, _summary, _said = ask(gh, capsys, monkeypatch, tmp_path)
    assert (rc, out) == (0, "proven=false\n"), name


@pytest.mark.parametrize("name", ["branch", "check_runs", "runs", "parent", "compare"])
@pytest.mark.parametrize("text", ["<html>", "null", "[1]", "{}"])
def test_an_answer_of_another_shape_and_the_workflow_runs(name, text, capsys, monkeypatch, tmp_path):
    gh, _ = world(**{name: (0, text)})
    rc, out, _summary, _said = ask(gh, capsys, monkeypatch, tmp_path)
    assert (rc, out) == (0, "proven=false\n"), (name, text)


def test_an_exception_and_the_workflow_runs(capsys, monkeypatch, tmp_path):
    def gh(path, jq=None, paginate=False):
        raise RuntimeError("no gh")

    rc, out, summary, _said = ask(gh, capsys, monkeypatch, tmp_path)
    assert (rc, out) == (0, "proven=false\n") and "RuntimeError" in summary


def test_the_pull_request_that_github_lists_late_is_asked_for_again(capsys, monkeypatch, tmp_path):
    gh, _ = world()
    late = []

    def slow(path, jq=None, paginate=False):
        if path.endswith("/pulls") and len(late) < 3:
            late.append(path)
            return 0, ""
        return gh(path, jq, paginate)

    assert ask(slow, capsys, monkeypatch, tmp_path)[1] == "proven=true\n" and len(late) == 3


def test_a_direct_push_runs_once_the_wait_is_over(capsys, monkeypatch, tmp_path):
    gh, asked = world(pulls=(0, ""))
    assert ask(gh, capsys, monkeypatch, tmp_path, "--wait-secs", "60", "--poll-secs", "15")[1] == "proven=false\n"
    assert 1 < len(asked) < 20, asked


@pytest.mark.parametrize("argv", [
    [], ["--repo", "o/r"], ["--repo", "o/r", "--sha", "abc", "--workflow", WF],
    ["--repo", "o/r", "--sha", C, "--workflow", "../ci.yml"], ["--repo", "o/r", "--sha", C, "--workflow", "ci"],
])
def test_a_wrong_command_line_is_refused(argv, capsys):
    assert mp.main(argv) == 2


def test_the_rulesets_count_beside_the_branch_protection():
    gh, _ = world(rules=(0, "Extra\n"))
    assert mp.read_required("o/r", gh) == ["CI success", "DCO", "Extra"]


def two_runs(ours, branch, repo):
    """Our run 11 on the head, and a newer green one of another pull request."""
    status, conclusion = ours
    return json.dumps([
        {"databaseId": 11, "headSha": H, "status": status, "conclusion": conclusion, "name": "CI", "event": "pull_request",
         "headBranch": "topic", "headRepo": "o/r"},
        {"databaseId": 12, "headSha": H, "status": "completed", "conclusion": "success", "name": "CI", "event": "pull_request",
         "headBranch": branch, "headRepo": repo}])


@pytest.mark.parametrize("ours", [("completed", "failure"), ("in_progress", None)])
@pytest.mark.parametrize("branch,repo", [("topic", "fork/r"), ("other", "o/r"), ("topic", None)])
def test_a_green_run_of_a_fork_on_the_same_head_does_not_hide_ours(ours, branch, repo, capsys, monkeypatch, tmp_path):
    gh, _ = world(runs=(0, two_runs(ours, branch, repo)))
    _rc, out, summary, _said = ask(gh, capsys, monkeypatch, tmp_path)
    assert out == "proven=false\n" and "pull_request run 11" in summary, summary


def test_a_pull_request_from_a_fork_proves_nothing(capsys, monkeypatch, tmp_path):
    gh, _ = world(runs=(0, two_runs(("completed", "success"), "topic", "fork/r").replace('"o/r"', '"fork/r"')))
    assert ask(gh, capsys, monkeypatch, tmp_path)[1] == "proven=false\n"


def test_a_head_behind_the_main_it_was_merged_into_proves_nothing(capsys, monkeypatch, tmp_path):
    # Its checks ran on a merge with an older main, so on another tree.
    gh, asked = world(compare=(0, "2\n"))
    _rc, out, summary, _said = ask(gh, capsys, monkeypatch, tmp_path)
    assert out == "proven=false\n" and "behind main" in summary, summary
    assert f"repos/o/r/compare/{P}...{H}" in asked
