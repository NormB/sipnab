# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""A red scheduled workflow on main is seen before a release ships over it.

Scheduled workflows gate no pull request, and a scheduled run that failed was
seen by nobody: in October 2026 one was red every week for three weeks
(SCHEDULED-FAILURES-UNSEEN). scripts/scheduled-runs.py reads which workflows
run on a schedule from .github/workflows, asks GitHub for the newest finished
scheduled or manual run of each on main, and names each red one with its run
and the date it went red. The pre-push hook refuses a v* tag push on that
answer and prints it as a warning on any other push.

Since 2026-12-14 no pull request runs ci.yml's macOS jobs (GitHub's macOS
runners held up every merge). For a scheduled workflow with such a job the
push runs on main are read too, so a macOS failure on main holds the next tag.

GitHub is never asked here: every run list comes from a fake `runner` or a
file, which is the injected source the script takes (`--runs-file`).
"""

import json
import pathlib
import subprocess

import pytest
from conftest import load

sr = load("scheduled-runs")

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
REPO = "example/sipnab"

SCHEDULED = """name: Nightly
on:
  schedule:
    - cron: '17 5 * * 1'
  workflow_dispatch:
jobs:
  a:
    runs-on: ubuntu-24.04
"""

# A scheduled workflow with a job no pull request runs, as ci.yml is.
PUSH_READ = """name: CI
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '52 0 * * *'
  workflow_dispatch:
jobs:
  linux:
    if: github.event_name != 'schedule'
    runs-on: ubuntu-24.04
  mac:
    if: github.event_name != 'pull_request'
    runs-on: macos-26
"""

NOT_SCHEDULED = """name: CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  a:
    runs-on: ubuntu-24.04
"""


def run(path, conclusion, created, *, event="schedule", branch="main", status="completed", rid=None, name="Nightly"):
    """One entry of GitHub's `actions/runs` list."""
    return {
        "id": rid if rid is not None else int(created.replace("-", "").replace("T", "").replace(":", "").rstrip("Z")),
        "name": name,
        "path": path,
        "event": event,
        "head_branch": branch,
        "status": status,
        "conclusion": conclusion,
        "created_at": created,
        "html_url": f"https://github.com/{REPO}/actions/runs/{rid or created}",
    }


N = ".github/workflows/nightly.yml"
W = ".github/workflows/weekly.yml"


def tree(tmp_path, files):
    """A workflows directory holding FILES ({name: text})."""
    d = tmp_path / "workflows"
    d.mkdir()
    for name, text in files.items():
        (d / name).write_text(text, encoding="utf-8")
    return d


def answer(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class Runner:
    """A stand-in for subprocess.run: it answers each gh call in turn and
    records the arguments."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(a, BaseException):
            raise a
        return a


def page(*runs):
    return json.dumps({"total_count": len(runs), "workflow_runs": list(runs)})


def main_with(tmp_path, runs, capsys, extra=()):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED, "ci.yml": NOT_SCHEDULED})
    f = tmp_path / "runs.json"
    f.write_text(json.dumps(runs), encoding="utf-8")
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--runs-file", str(f), *extra])
    return rc, capsys.readouterr()


# ── success ─────────────────────────────────────────────────────────────


def test_success_a_schedule_key_under_on_is_scheduled():
    assert sr.scheduled(SCHEDULED), "a block `on:` with `schedule:` is scheduled"


def test_success_the_list_is_every_scheduled_file_sorted(tmp_path):
    d = tree(tmp_path, {"weekly.yml": SCHEDULED, "ci.yml": NOT_SCHEDULED, "nightly.yml": SCHEDULED})
    assert sr.scheduled_workflows(d) == [N, W], "two scheduled files, by name"


def test_success_a_green_newest_run_is_green():
    (v,) = sr.verdicts([N], [run(N, "success", "2026-12-10T05:17:00Z")])
    assert v.state == "green", f"the newest run passed: {v}"


def test_success_all_green_exits_0_and_names_each(tmp_path, capsys):
    rc, out = main_with(tmp_path, [run(N, "success", "2026-12-10T05:17:00Z")], capsys)
    assert rc == 0, f"every scheduled workflow is green: {out}"
    assert "nightly.yml" in out.out, f"the workflow is named: {out.out}"


def test_success_a_manual_run_after_a_red_scheduled_run_clears_it():
    runs = [
        run(N, "failure", "2026-12-09T05:17:00Z"),
        run(N, "success", "2026-12-10T09:00:00Z", event="workflow_dispatch"),
    ]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "green", f"a manual run on main after the fix speaks for it: {v}"


def test_success_fetch_asks_for_scheduled_and_manual_runs_on_the_branch():
    r = Runner(answer(page(run(N, "success", "2026-12-10T05:17:00Z"))), answer(page()))
    runs = sr.fetch(REPO, "main", runner=r, delays=())
    assert len(r.calls) == 2, f"one read per event: {r.calls}"
    joined = [" ".join(c) for c in r.calls]
    assert any("event=schedule" in c for c in joined), f"scheduled runs asked: {joined}"
    assert any("event=workflow_dispatch" in c for c in joined), f"manual runs asked: {joined}"
    assert all("branch=main" in c and "per_page=100" in c for c in joined), f"main, 100 a page: {joined}"
    assert all(c[:2] == ["gh", "api"] for c in r.calls), f"gh api reads: {r.calls}"
    assert len(runs) == 1, f"the runs of both answers: {runs}"


def test_success_main_reads_the_runs_from_gh_when_no_file_is_given(tmp_path, capsys):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED})
    r = Runner(answer(page(run(N, "success", "2026-12-10T05:17:00Z"))), answer(page()))
    rc = sr.main(["--repo", REPO, "--workflows", str(d)], runner=r)
    assert rc == 0, f"green from gh: {capsys.readouterr()}"
    assert any(REPO in " ".join(c) for c in r.calls), f"the repository is asked: {r.calls}"


def test_success_a_quoted_on_key_is_read():
    text = SCHEDULED.replace("on:", '"on":', 1)
    assert sr.scheduled(text), "`\"on\":` is the same key"


def test_success_a_flow_mapping_on_is_read():
    assert sr.scheduled("name: x\non: {schedule: [{cron: '1 1 * * *'}], push: {}}\njobs: {}\n"), "flow form"


def test_success_the_repository_list_matches_its_workflow_files():
    derived = sr.scheduled_workflows(WORKFLOWS)
    # An independent reading: a `schedule:` key two spaces in, the indent
    # every workflow here gives the keys of `on:`.
    by_line = sorted(
        f".github/workflows/{p.name}"
        for p in WORKFLOWS.glob("*.yml")
        if any(line.rstrip() == "  schedule:" for line in p.read_text(encoding="utf-8").splitlines())
    )
    assert derived == by_line, f"derived {derived} against {by_line}"
    assert ".github/workflows/quality.yml" in derived, "quality.yml runs weekly"
    assert ".github/workflows/ci.yml" in derived, "ci.yml runs its macOS jobs nightly"


CI = ".github/workflows/ci.yml"


def test_success_the_workflows_with_jobs_no_pull_request_runs_have_their_push_runs_read():
    assert sr.push_read_workflows(WORKFLOWS) == [".github/workflows/ci-full.yml", ".github/workflows/quality.yml"], (
        "tier 3 and coverage; fuzz.yml has such a job and starts on no push")


def test_success_a_job_condition_that_skips_pull_requests_is_found():
    assert sr.skips_pull_requests(PUSH_READ)
    assert not sr.skips_pull_requests(SCHEDULED)


def test_failure_a_red_push_run_holds_a_push_read_workflow():
    runs = [
        run(CI, "success", "2026-12-14T00:52:00Z"),
        run(CI, "failure", "2026-12-14T09:00:00Z", event="push"),
    ]
    (v,) = sr.verdicts([CI], runs, push=[CI])
    assert v.state == "red", f"a macOS failure on a push to main holds the next tag: {v}"


def test_success_a_later_green_run_clears_a_red_push_run():
    for event in ("schedule", "workflow_dispatch"):
        runs = [
            run(CI, "failure", "2026-12-14T09:00:00Z", event="push"),
            run(CI, "success", "2026-12-14T10:00:00Z", event=event),
        ]
        (v,) = sr.verdicts([CI], runs, push=[CI])
        assert v.state == "green", f"{event}: the newest finished run decides: {v}"


def test_failure_a_green_push_run_does_not_hide_a_red_night():
    # A push whose tree its pull request proved is green and ran no macOS job
    # (scripts/main-push-proof.py).
    for before in ("schedule", "push"):
        runs = [
            run(CI, "failure", "2026-12-14T09:00:00Z", event=before),
            run(CI, "success", "2026-12-14T10:00:00Z", event="push"),
        ]
        (v,) = sr.verdicts([CI], runs, push=[CI])
        assert v.state == "red", f"{before}: {v}"


def test_success_a_job_behind_the_main_push_proof_is_still_known():
    text = "jobs:\n  a:\n    if: ${{ " + sr.PROOF_GUARD + "github.event_name != 'pull_request' }}\n"
    assert sr.skips_pull_requests(text)
    release = text.replace(sr.NO_PULL_REQUEST.removeprefix("if: "), sr.RELEASE_PULL_REQUEST.removeprefix("if: "))
    assert sr.skips_pull_requests(release), "a release pull request runs it, and no other"
    longer = text.replace(" }}", " && github.ref == 'x' }}")
    assert not sr.skips_pull_requests(longer), "only that condition and no more"


def test_edge_a_push_run_still_going_leaves_the_red_one_before_it_deciding():
    # The release case: the tagged commit's own run has not finished, and
    # the run of the commit before it failed.
    runs = [
        run(CI, "failure", "2026-12-14T09:00:00Z", event="push"),
        run(CI, None, "2026-12-14T10:00:00Z", event="push", status="in_progress"),
    ]
    (v,) = sr.verdicts([CI], runs, push=[CI])
    assert v.state == "red", v


def test_edge_a_pull_request_run_never_counts():
    runs = [
        run(CI, "success", "2026-12-14T09:00:00Z", event="schedule"),
        run(CI, "failure", "2026-12-14T10:00:00Z", event="pull_request"),
    ]
    (v,) = sr.verdicts([CI], runs, push=[CI])
    assert v.state == "green", v


def test_success_fetch_reads_the_push_runs_of_a_push_read_workflow():
    r = Runner(answer(page()), answer(page()), answer(page(run(CI, "failure", "2026-12-14T09:00:00Z", event="push"))))
    runs = sr.fetch(REPO, "main", push=[CI], runner=r, delays=())
    assert len(r.calls) == 3, f"one more read: {r.calls}"
    last = " ".join(r.calls[-1])
    assert "actions/workflows/ci.yml/runs?" in last and "event=push" in last and "branch=main" in last, last
    assert len(runs) == 1, runs


def test_failure_main_refuses_over_a_red_push_run_of_a_push_read_workflow(tmp_path, capsys):
    d = tree(tmp_path, {"ci.yml": PUSH_READ})
    f = tmp_path / "runs.json"
    f.write_text(json.dumps([run(CI, "failure", "2026-12-14T09:00:00Z", event="push", name="CI")]), encoding="utf-8")
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--runs-file", str(f)])
    out = capsys.readouterr().out
    assert rc == 1 and "RED    ci.yml" in out, out


def test_edge_a_step_condition_is_not_a_job_condition():
    text = PUSH_READ.replace("    if: github.event_name != 'pull_request'\n", "    steps:\n      - if: github.event_name != 'pull_request'\n        run: true\n")
    assert not sr.skips_pull_requests(text)


def test_edge_a_longer_condition_is_not_the_rule():
    text = PUSH_READ.replace("!= 'pull_request'", "!= 'pull_request' && github.ref == 'refs/heads/main'")
    assert not sr.skips_pull_requests(text), "only the exact condition is read"


def test_success_a_runs_file_may_hold_the_api_object(tmp_path, capsys):
    rc, out = main_with(tmp_path, {"workflow_runs": [run(N, "success", "2026-12-10T05:17:00Z")]}, capsys)
    assert rc == 0, f"the API's own answer is read: {out}"


def test_success_runs_on_other_branches_are_not_read():
    runs = [run(N, "success", "2026-12-09T05:17:00Z"), run(N, "failure", "2026-12-10T05:17:00Z", branch="topic")]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "green", f"a branch run does not speak for main: {v}"


def test_failure_a_manual_run_on_another_branch_does_not_clear_main():
    # A fix proven by a manual run on its own branch has not reached main.
    runs = [
        run(N, "failure", "2026-12-09T05:17:00Z"),
        run(N, "success", "2026-12-10T09:00:00Z", event="workflow_dispatch", branch="fix/branch-coverage-nightly"),
    ]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "red", f"only a run on main speaks for main: {v}"


def test_failure_a_scheduled_failure_after_a_manual_success_is_red_again():
    runs = [
        run(N, "success", "2026-12-10T09:00:00Z", event="workflow_dispatch"),
        run(N, "failure", "2026-12-11T05:17:00Z"),
    ]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "red", f"the newest run on main decides, whatever started it: {v}"


def test_success_push_runs_are_not_read():
    runs = [run(N, "success", "2026-12-09T05:17:00Z"), run(N, "failure", "2026-12-10T05:17:00Z", event="push")]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "green", f"a push run is CI's, not the schedule's: {v}"


def test_success_the_report_of_green_runs_says_so():
    rc, lines = sr.report(sr.verdicts([N], [run(N, "success", "2026-12-10T05:17:00Z")]))
    assert rc == 0, f"green: {lines}"
    assert any("green" in line for line in lines), f"the state is printed: {lines}"


# ── failure ─────────────────────────────────────────────────────────────


def test_failure_a_failed_newest_run_is_red():
    (v,) = sr.verdicts([N], [run(N, "failure", "2026-12-10T05:17:00Z")])
    assert v.state == "red", f"the newest run failed: {v}"


def test_failure_a_red_workflow_exits_1_and_names_its_run(tmp_path, capsys):
    rc, out = main_with(tmp_path, [run(N, "failure", "2026-12-10T05:17:00Z", rid=987654321)], capsys)
    assert rc == 1, f"red: {out}"
    assert "nightly.yml" in out.out and "987654321" in out.out, f"workflow and run named: {out.out}"


def test_failure_the_date_it_went_red_follows_the_last_green_run():
    runs = [
        run(N, "success", "2026-11-20T05:17:00Z"),
        run(N, "failure", "2026-11-27T05:17:00Z"),
        run(N, "failure", "2026-12-04T05:17:00Z"),
    ]
    (v,) = sr.verdicts([N], runs)
    assert (v.since, v.since_exact) == ("2026-11-27", True), f"red since the first failure after green: {v}"


def test_failure_a_timed_out_run_is_red():
    (v,) = sr.verdicts([N], [run(N, "timed_out", "2026-12-10T05:17:00Z")])
    assert v.state == "red", f"a time-out is a failure: {v}"


def test_failure_a_startup_failure_is_red():
    (v,) = sr.verdicts([N], [run(N, "startup_failure", "2026-12-10T05:17:00Z")])
    assert v.state == "red", f"a workflow that could not start is red: {v}"


def test_failure_no_gh_cannot_check(tmp_path, capsys):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED})
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--no-retry"], runner=Runner(FileNotFoundError("gh")))
    out = capsys.readouterr()
    assert rc == 3, f"no gh: cannot check: {out}"
    assert "could not" in out.err, f"says it could not check: {out.err}"


def test_failure_a_gh_refusal_cannot_check_and_shows_why(tmp_path, capsys):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED})
    r = Runner(answer("", 1, "gh: API rate limit exceeded (HTTP 403)"))
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--no-retry"], runner=r)
    out = capsys.readouterr()
    assert rc == 3, f"an error answer: cannot check: {out}"
    assert "rate limit" in out.err, f"gh's reason is shown: {out.err}"


def test_failure_a_gh_that_hangs_cannot_check(tmp_path, capsys):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED})
    r = Runner(subprocess.TimeoutExpired(["gh"], 20))
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--no-retry"], runner=r)
    assert rc == 3, f"a hang ends as cannot check: {capsys.readouterr()}"


def test_failure_gh_output_that_is_not_json_cannot_check(tmp_path, capsys):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED})
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--no-retry"], runner=Runner(answer("<html>")))
    assert rc == 3, f"not JSON: {capsys.readouterr()}"


def test_failure_an_unreadable_runs_file_cannot_check(tmp_path, capsys):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED})
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--runs-file", str(tmp_path / "absent.json")])
    assert rc == 3, f"no file: {capsys.readouterr()}"


def test_failure_a_missing_workflows_directory_cannot_check(tmp_path, capsys):
    f = tmp_path / "runs.json"
    f.write_text("[]", encoding="utf-8")
    rc = sr.main(["--repo", REPO, "--workflows", str(tmp_path / "none"), "--runs-file", str(f)])
    assert rc == 3, f"no workflows directory: {capsys.readouterr()}"


def test_failure_two_red_workflows_are_both_named(tmp_path, capsys):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED, "weekly.yml": SCHEDULED})
    f = tmp_path / "runs.json"
    f.write_text(json.dumps([run(N, "failure", "2026-12-10T05:17:00Z"), run(W, "failure", "2026-12-09T05:17:00Z")]))
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--runs-file", str(f)])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "nightly.yml" in out and "weekly.yml" in out, f"both red workflows named: {out}"


def test_failure_unknown_arguments_exit_2(capsys):
    assert sr.main(["--frobnicate"]) == 2, "usage"
    assert "usage" in capsys.readouterr().err, "the usage is printed"


def test_failure_an_api_object_without_runs_cannot_check(tmp_path, capsys):
    rc, out = main_with(tmp_path, {"message": "Not Found"}, capsys)
    assert rc == 3, f"an answer with no run list: {out}"


def test_failure_the_red_report_says_red_and_the_date():
    runs = [run(N, "success", "2026-11-20T05:17:00Z"), run(N, "failure", "2026-11-27T05:17:00Z")]
    rc, lines = sr.report(sr.verdicts([N], runs))
    assert rc == 1, f"red: {lines}"
    assert any("red since 2026-11-27" in line for line in lines), f"the date is printed: {lines}"


# ── edge ────────────────────────────────────────────────────────────────


def test_edge_a_schedule_input_of_another_trigger_is_not_a_schedule():
    text = "on:\n  workflow_dispatch:\n    inputs:\n      schedule:\n        type: string\njobs: {}\n"
    assert not sr.scheduled(text), "an input named schedule is not a trigger"


def test_edge_a_commented_out_schedule_is_not_a_schedule():
    text = "on:\n  # schedule:\n  #   - cron: '1 1 * * *'\n  push:\njobs: {}\n"
    assert not sr.scheduled(text), "a comment is not a trigger"


def test_edge_an_on_line_with_a_comment_keeps_its_block():
    text = "on: # triggers\n  schedule:\n    - cron: '1 1 * * *'\njobs: {}\n"
    assert sr.scheduled(text), "a comment after `on:` leaves the block"


def test_edge_a_file_with_no_on_key_is_not_scheduled():
    assert not sr.scheduled("name: x\njobs:\n  schedule:\n    runs-on: x\n"), "a job named schedule is not a trigger"


def test_edge_a_run_still_going_is_passed_over():
    runs = [run(N, "failure", "2026-12-09T05:17:00Z"), run(N, None, "2026-12-10T05:17:00Z", status="in_progress")]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "red", f"the newest finished run decides: {v}"


def test_failure_a_night_that_was_cut_short_is_red_and_says_so():
    # A job that reaches its time limit ends its run as "cancelled".
    runs = [run(N, "success", "2026-12-09T05:17:00Z"), run(N, "cancelled", "2026-12-10T05:17:00Z")]
    found = sr.verdicts([N], runs)
    assert found[0].state == "red" and found[0].unfinished and found[0].since == "2026-12-10", found
    status, lines = sr.report(found)
    assert status == 1 and "canceled before it finished" in lines[0], lines


def test_success_a_later_green_run_clears_a_night_that_was_cut_short():
    for event in ("schedule", "workflow_dispatch"):
        runs = [run(N, "cancelled", "2026-12-09T05:17:00Z"), run(N, "success", "2026-12-10T05:17:00Z", event=event)]
        assert sr.verdicts([N], runs)[0].state == "green", event


def test_edge_a_canceled_run_by_hand_is_passed_over():
    runs = [run(N, "success", "2026-12-09T05:17:00Z"), run(N, "cancelled", "2026-12-10T05:17:00Z", event="workflow_dispatch")]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "green", f"a canceled run says nothing about the code: {v}"


def test_edge_no_finished_run_is_none_and_passes(tmp_path, capsys):
    rc, out = main_with(tmp_path, [], capsys)
    assert rc == 0, f"a workflow that has not run yet is not red: {out}"
    assert "no finished" in out.out, f"and the report says so: {out.out}"


def test_edge_a_streak_to_the_end_of_the_window_says_at_or_before():
    runs = [run(N, "failure", "2026-11-27T05:17:00Z"), run(N, "failure", "2026-12-04T05:17:00Z")]
    (v,) = sr.verdicts([N], runs)
    assert (v.since, v.since_exact) == ("2026-11-27", False), f"no green run seen before it: {v}"
    rc, lines = sr.report([v])
    assert any("at or before" in line for line in lines), f"the report says so: {lines}"


def test_edge_a_path_with_a_ref_suffix_matches():
    (v,) = sr.verdicts([N], [run(N + "@refs/heads/main", "failure", "2026-12-10T05:17:00Z")])
    assert v.state == "red", f"`path@ref` is the same workflow: {v}"


def test_edge_a_yaml_extension_is_read(tmp_path):
    d = tree(tmp_path, {"other.yaml": SCHEDULED})
    assert sr.scheduled_workflows(d) == [".github/workflows/other.yaml"], ".yaml counts too"


def test_edge_runs_of_the_same_second_order_by_id():
    runs = [
        run(N, "success", "2026-12-10T05:17:00Z", rid=1),
        run(N, "failure", "2026-12-10T05:17:00Z", rid=2),
    ]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "red", f"the later id is the newer run: {v}"


def test_edge_a_list_form_on_naming_schedule_is_read():
    assert sr.scheduled("on:\n  - push\n  - schedule\njobs: {}\n"), "list form"


def test_edge_no_scheduled_workflow_passes_and_says_so(tmp_path, capsys):
    d = tree(tmp_path, {"ci.yml": NOT_SCHEDULED})
    f = tmp_path / "runs.json"
    f.write_text("[]", encoding="utf-8")
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--runs-file", str(f)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "no workflow" in out, f"the empty list is stated: {out}"


def test_edge_an_action_required_run_is_passed_over():
    runs = [run(N, "success", "2026-12-09T05:17:00Z"), run(N, "action_required", "2026-12-10T05:17:00Z")]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "green", f"a run waiting for approval has not run: {v}"


def test_edge_a_top_level_key_after_on_ends_its_block():
    text = "on:\n  push:\njobs:\n  schedule:\n    runs-on: x\n"
    assert not sr.scheduled(text), "`jobs:` ends the triggers"


def test_success_each_workflow_has_one_report_line():
    runs = [run(N, "success", "2026-12-10T05:17:00Z"), run(W, "success", "2026-12-10T05:17:00Z")]
    rc, lines = sr.report(sr.verdicts([N, W], runs))
    assert rc == 0 and len(lines) == 2, f"one line each: {lines}"


def test_success_the_default_repository_is_this_one():
    assert sr.DEFAULT_REPO == "NormB/sipnab", "the hook runs it with no --repo"


def test_failure_a_red_run_behind_a_canceled_one_stays_red():
    runs = [run(N, "failure", "2026-12-09T05:17:00Z"), run(N, "cancelled", "2026-12-10T05:17:00Z")]
    (v,) = sr.verdicts([N], runs)
    assert v.state == "red", f"a cancel does not clear a failure: {v}"


def test_failure_each_gh_call_is_bounded_in_time():
    seen = []

    def runner(argv, **kwargs):
        seen.append(kwargs.get("timeout"))
        return answer(page())

    sr.fetch(REPO, "main", runner=runner, delays=())
    assert seen and all(t is not None and 0 < t <= 60 for t in seen), f"every call has a time limit: {seen}"


def test_edge_an_empty_page_is_no_runs():
    r = Runner(answer(page()), answer(page()))
    assert sr.fetch(REPO, "main", runner=r, delays=()) == [], "no runs at all"


def test_edge_a_comment_at_the_margin_inside_on_does_not_end_it():
    text = "on:\n# the triggers\n  schedule:\n    - cron: '1 1 * * *'\njobs: {}\n"
    assert sr.scheduled(text), "a comment line is not a top-level key"


def test_edge_a_key_that_only_starts_with_schedule_is_not_one():
    assert not sr.scheduled("on:\n  scheduled_report:\n  push:\njobs: {}\n"), "the key is `schedule` exactly"


def test_failure_no_retry_on_the_command_line_makes_one_read(tmp_path, capsys):
    d = tree(tmp_path, {"nightly.yml": SCHEDULED})
    r = Runner(answer("", 1, "HTTP 502"), answer(page()))
    rc = sr.main(["--repo", REPO, "--workflows", str(d), "--no-retry"], runner=r)
    assert rc == 3 and len(r.calls) == 1, f"an offline push must not wait on retries: {r.calls} {capsys.readouterr()}"


def test_edge_retries_are_off_with_no_retry():
    r = Runner(answer("", 1, "gh: connection refused"))
    with pytest.raises(sr.CannotCheck):
        sr.fetch(REPO, "main", runner=r, delays=())
    assert len(r.calls) == 1, f"no retry: {r.calls}"


def test_edge_a_transient_error_is_retried_through_gh_retry():
    r = Runner(answer("", 1, "HTTP 502"), answer(page()), answer(page()))
    slept = []
    sr.fetch(REPO, "main", runner=r, delays=(1,), sleep=slept.append)
    assert slept == [1] and len(r.calls) == 3, f"one retry after a 502: {r.calls} {slept}"


# ── A red night and the pull request that made main's newest commit ────────
#
# 0.6.1: no macOS runner took a job of the night. The release pull request ran
# the same jobs green on the very tree of main, and its merge ran nothing
# again, so nothing could clear the night.

TIP, PRHEAD = "c" * 40, "8" * 40
RED_RUN = {**run(CI, "failure", "2026-12-25T07:05:04Z"), "id": 500}


class Proof:
    """scripts/main-push-proof.py's answers: a proof by PR #9, and its run."""

    def __init__(self, pull=(9, PRHEAD), run_id=900):
        self.pull, self.run_id, self.asked = pull, run_id, []

    def proving_pull(self, repo, commit, workflow, gh):
        self.asked.append((commit, workflow))
        return self.pull

    def read_workflow_runs(self, repo, workflow, number, head, gh):
        return []

    def newest_pull_run(self, runs, head):
        return None if self.run_id is None else type("R", (), {"id": self.run_id})


def world(red=None, mine=None, created="2026-12-25T19:28:13Z", **changed):
    red = {"mac 1": "cancelled", "mac 2": "success", "linux": "skipped"} if red is None else red
    mine = {"mac 1": "success", "mac 2": "success", "linux": "success"} if mine is None else mine

    def listed(jobs):
        return json.dumps({"total": len(jobs), "jobs": list(jobs.items())})

    answers = {"runs/500/jobs": (0, listed(red)), "runs/900/jobs": (0, listed(mine)), "commits/main": (0, TIP + "\n"),
               "runs/900": (0, created + "\n"), **changed}

    def gh(path, jq=None, paginate=False):
        tail = path.split("?")[0].split("/actions/")[-1].removeprefix(f"repos/{REPO}/")
        return answers[tail]

    return gh


def cleared(gh, proof=None, runs=(RED_RUN,)):
    (v,) = sr.clear_red(REPO, "main", sr.verdicts([CI], list(runs)), gh, proof or Proof())
    return v


def test_success_a_pull_request_on_the_tree_of_main_clears_the_jobs_it_passed():
    proof = Proof()
    v = cleared(world(), proof)
    assert v.state == "green" and proof.asked == [(TIP, "ci.yml")], (v, proof.asked)
    status, lines = sr.report([v])
    assert status == 0 and "cleared by PR #9" in lines[0] and "mac 1" in lines[0], lines


@pytest.mark.parametrize("why,gh,proof", [
    ("no pull request proves main", world(), Proof(pull=None)),
    ("the proof has no run", world(), Proof(run_id=None)),
    ("the pull request does not run the job", world(mine={"linux": "success"}), Proof()),
    ("it skipped the job", world(mine={"mac 1": "skipped", "mac 2": "success"}), Proof()),
    ("it failed the job", world(mine={"mac 1": "failure", "mac 2": "success"}), Proof()),
    ("it ran before the night", world(created="2026-12-25T07:05:03Z"), Proof()),
    ("it ran at the same second", world(created="2026-12-25T07:05:04Z"), Proof()),
    ("the night has no failed job to answer for", world(red={"mac 1": "success"}), Proof()),
    ("the night's jobs cannot be read", world(**{"runs/500/jobs": (1, "HTTP 502")}), Proof()),
    ("the night's jobs are not JSON", world(**{"runs/500/jobs": (0, "<html>")}), Proof()),
    ("the night has more jobs than were read", world(**{"runs/500/jobs": (0, '{"total": 3, "jobs": [["mac 1", "failure"]]}')}), Proof()),
    ("two jobs have one name", world(**{"runs/900/jobs": (0, '{"total": 2, "jobs": [["mac 1", "failure"], ["mac 1", "success"]]}')}), Proof()),
    ("main's commit cannot be read", world(**{"commits/main": (1, "HTTP 502")}), Proof()),
    ("the time of its run cannot be read", world(**{"runs/900": (1, "")}), Proof()),
], ids=lambda x: x if isinstance(x, str) else "")
def test_failure_everything_else_leaves_the_night_red(why, gh, proof):
    assert cleared(gh, proof).state == "red", why


def test_failure_each_red_run_since_the_last_green_one_has_to_be_answered():
    # The first night failed another job, which the newest one did not run to.
    older = {**run(CI, "failure", "2026-12-24T07:05:04Z"), "id": 400}
    gh = world(**{"runs/400/jobs": (0, '{"total": 1, "jobs": [["mac 3", "failure"]]}')})
    assert cleared(gh, runs=(older, RED_RUN)).state == "red"
    also = world(mine={"mac 1": "success", "mac 3": "success"}, **{"runs/400/jobs": (0, '{"total": 1, "jobs": [["mac 3", "failure"]]}')})
    assert cleared(also, runs=(older, RED_RUN)).state == "green"


def test_edge_a_green_workflow_asks_github_nothing_more():
    def gh(*_a, **_k):
        raise AssertionError("asked")

    (v,) = sr.clear_red(REPO, "main", sr.verdicts([CI], [run(CI, "success", "2026-12-25T07:05:04Z")]), gh, Proof())
    assert v.state == "green" and v.cleared_by is None


# ── A night that no runner took ────────────────────────────────────────────
#
# 0.6.2: the machine of the nightly throughput measurement was off, its runs
# ended canceled after a day in the queue, and the tag was refused for 5.5
# hours over a measurement nobody had made.

BENCH = ".github/workflows/bench.yml"
SPEED = sr.TREE_CHECKS["bench.yml"]


class HeadRules:
    """The head rules of scripts/tag-push-proof.py: PR #9 made main's tip."""

    def __init__(self, checks, same_tree=True):
        self.checks, self.same_tree = checks, same_tree
        self._proof = self

    def read_pr_heads(self, repo, commit, gh):
        return [(9, PRHEAD, self.same_tree)]

    def read_checks(self, repo, commit, gh):
        return self.checks.get(commit, {})

    def _unmet(self, got, required):
        return [c for c in required if (got or {}).get(c) != "success"]


def night(*jobs, path=BENCH, checks=None, same_tree=True, answer=0):
    """The verdict of one canceled night with JOBS, as (conclusion, steps,
    names of the steps that did not pass)."""
    def gh(path, jq=None, paginate=False):
        if path.endswith("/commits/main"):
            return 0, TIP + "\n"
        # `_jobs` asks for names; its answer is not the one of `judged_nothing`.
        return (answer, json.dumps([[*job, []][:3] for job in jobs])) if "steps" in jq else (1, "")
    red = {**run(path, "cancelled", "2026-12-26T10:29:08Z"), "id": 500}
    rules = HeadRules({PRHEAD: {SPEED: "success"}} if checks is None else checks, same_tree)
    (v,) = sr.clear_red(REPO, "main", sr.verdicts([path], [red]), gh, rules)
    return v


def test_success_a_night_no_runner_took_is_answered_by_the_pull_request_that_measured_the_tree():
    v = night(["cancelled", 0])
    status, lines = sr.report([v])
    assert v.state == "green" and status == 0
    assert "no runner took it" in lines[0] and SPEED in lines[0] and "PR #9" in lines[0], lines


LOADED = sr.NOT_JUDGED["bench.yml"]
MEASURE = "Measure against the reference and the committed baseline"


def test_success_a_night_too_loaded_to_judge_is_answered_by_the_pull_request_that_measured_the_tree():
    v = night(["failure", 9, [LOADED]])
    status, lines = sr.report([v])
    assert v.state == "green" and status == 0
    assert "its machine was too loaded to judge" in lines[0] and SPEED in lines[0], lines


@pytest.mark.parametrize("why,v", [
    ("a measured regression", night(["failure", 9, [MEASURE]])),
    ("another step failed too", night(["failure", 9, [LOADED, "Record what was measured"]])),
    ("a job failed without a step that did", night(["failure", 9, []])),
    ("another job failed", night(["failure", 9, [LOADED]], ["failure", 9, [MEASURE]])),
    ("too loaded, and the pull request did not measure", night(["failure", 9, [LOADED]], checks={PRHEAD: {SPEED: "failure"}})),
    ("a workflow with no such step", night(["failure", 9, [LOADED]], path=".github/workflows/ci.yml", checks={PRHEAD: {"CI success": "success"}})),
    ("a job had begun", night(["cancelled", 3])),
    ("a job failed", night(["cancelled", 0], ["failure", 5])),
    ("no job says why it is red", night(["success", 5])),
    ("the jobs cannot be read", night(["cancelled", 0], answer=1)),
    ("the pull request did not measure", night(["cancelled", 0], checks={PRHEAD: {SPEED: "skipped"}})),
    ("it measured another tree", night(["cancelled", 0], same_tree=False)),
    ("no pull request asks what this workflow asks", night(["cancelled", 0], path=".github/workflows/fuzz.yml")),
], ids=lambda x: x if isinstance(x, str) else "")
def test_failure_every_other_red_night_stays_red(why, v):
    assert v.state == "red" and sr.report([v])[0] == 1, why


@pytest.mark.parametrize("path", [".github/workflows/macos.yml", ".github/workflows/links.yml"])
def test_success_a_red_night_that_only_opens_an_issue_is_named_and_refuses_nothing(path):
    status, lines = sr.report(sr.verdicts([path], [run(path, "failure", "2026-12-26T01:00:00Z")]))
    assert status == 0 and lines[0].startswith("RED") and "refuses no tag" in lines[0], lines


def test_edge_each_named_check_and_workflow_exists():
    text = "".join(p.read_text() for p in WORKFLOWS.glob("*.yml"))
    for name, check in sr.TREE_CHECKS.items():
        assert (WORKFLOWS / name).exists() and f"\n    name: {check}\n" in text, (name, check)
    assert all((WORKFLOWS / name).exists() for name in sr.REPORTED)


# ── Workflows whose runs do not all start the same jobs ────────────────────

FUZZ = ".github/workflows/clusterfuzzlite.yml"


def by_job(*runs):
    """The verdict of clusterfuzzlite.yml from RUNS, newest first, each as
    (conclusion, {job: conclusion}) or (conclusion, None) for unreadable jobs."""
    made, listed, asked = [], {}, []
    for i, (end, jobs) in enumerate(runs):
        made.append({**run(FUZZ, end, f"2026-12-{26 - i:02}T05:00:00Z"), "id": 900 - i})
        listed[900 - i] = jobs

    def gh(path, jq=None, paginate=False):
        rid = int(path.split("/runs/")[1].split("/")[0])
        asked.append(rid)
        jobs = listed[rid]
        return (1, "") if jobs is None else (0, json.dumps({"total": len(jobs), "jobs": list(jobs.items())}))

    (v,) = sr.verdicts([FUZZ], made)
    return sr.by_job(REPO, v, gh), asked


def did(**ends):
    names = {"batch": "Batch fuzzing", "prune": "Corpus pruning", "coverage": "Coverage report"}
    return {name: ends.get(key, "skipped") for key, name in names.items()}


def test_failure_a_green_run_that_skipped_the_failed_job_clears_nothing():
    v, _ = by_job(("success", did(prune="success")), ("failure", did(batch="failure")), ("success", did(batch="success")))
    status, (line,) = sr.report([v])
    assert v.state == "red" and v.owed == ("Batch fuzzing",) and status == 1, v
    assert "Batch fuzzing" in line and "gh workflow run clusterfuzzlite.yml --ref main -f mode=batch" in line, line


def test_failure_a_red_job_behind_another_ones_red_and_green_still_counts():
    v, _ = by_job(("success", did(batch="success")), ("failure", did(batch="failure")), ("success", did(prune="success")),
                  ("failure", did(coverage="failure")))
    assert v.state == "red" and v.owed == ("Coverage report",), v


def test_success_a_later_run_that_passed_the_failed_job_clears_it():
    v, asked = by_job(("success", did(prune="success")), ("success", did(batch="success")), ("failure", did(batch="failure")))
    assert v.state == "green", v


def test_success_a_green_push_run_answers_for_the_jobs_it_ran():
    # Coverage failed on a push on 2026-12-21, passed on 21 pushes after it, and
    # no night runs it.
    path = ".github/workflows/quality.yml"
    made = [{**run(path, end, at), "event": event, "id": i} for i, end, at, event in (
        (1, "failure", "2026-12-21T23:24:04Z", "push"), (2, "success", "2026-12-22T00:26:35Z", "push"),
        (3, "success", "2026-12-23T11:39:54Z", "schedule"))]

    def after(ran):
        jobs = {1: "failure", 2: ran, 3: "skipped"}
        gh = lambda path, jq=None: (0, json.dumps({"total": 1, "jobs": [["Coverage", jobs[int(path.split("/runs/")[1][0])]]]}))
        (v,) = sr.verdicts([path], made, push=[path])
        return sr.by_job(REPO, v, gh).state
    assert after("success") == "green" and after("skipped") == "red"


def test_success_a_job_that_the_workflow_no_longer_has_owes_nothing():
    v, _ = by_job(("success", did(batch="success")), ("failure", {"Check (macos-26)": "failure"}))
    assert v.state == "green", v


def test_edge_jobs_that_cannot_be_read_are_owed_and_a_file_that_did_not_parse_is_not():
    green = ("success", did(prune="success"))
    assert by_job(green, ("failure", None))[0].state == "red"
    assert by_job(green, ("startup_failure", None))[0].state == "green"


def test_edge_the_reading_stops_once_each_job_that_tests_is_judged():
    every = {**did(batch="success", prune="success", coverage="success"), "Main push proof (Fuzz)": "skipped"}
    assert by_job(("success", every), ("failure", did(batch="failure")))[1] == [900]
    assert any(f"    name: {sr.PROOF_JOB}" in p.read_text() for p in WORKFLOWS.glob("*.yml"))


def test_edge_no_red_run_asks_github_nothing():
    v, asked = by_job(("success", did(prune="success")), ("success", did(batch="success")))
    assert v.state == "green" and asked == []


def test_edge_a_red_run_older_than_the_window_is_not_read():
    old = [("success", did(prune="success"))] * (sr.WINDOW_DAYS + 1)
    assert by_job(*old, ("failure", did(batch="failure")))[1] == []


def test_edge_the_partial_workflows_and_their_inputs_are_read_from_the_files():
    some = {p.rsplit("/", 1)[-1] for p in sr.partial(WORKFLOWS)}
    assert {"ci.yml", "quality.yml", "clusterfuzzlite.yml"} <= some and "bench.yml" not in some, some
    for name, modes in sr.INPUTS.items():
        text = (WORKFLOWS / name).read_text()
        for job, mode in modes.items():
            assert f"    name: {job}\n" in text and f"inputs.mode == '{mode}'" in text, (name, job, mode)


def test_success_each_red_line_names_the_command_that_clears_it():
    _, (line,) = sr.report(sr.verdicts([CI], [RED_RUN]))
    assert "gh workflow run ci.yml --ref main" in line, line
