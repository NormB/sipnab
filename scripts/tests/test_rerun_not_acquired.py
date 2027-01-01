# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""A job that no hosted runner took is re-run; any other failure is left.

scripts/rerun-not-acquired.py decides, from the jobs and annotations GitHub
reports for one attempt of a workflow run, whether the run failed only because
jobs never started. .github/workflows/rerun-not-acquired.yml asks it when a CI
or Release run completes.

GitHub's API is not reachable from a test, and a real run must not be
canceled to make one. The decision is a pure function, tested against two
captured responses (tests/fixtures/rerun_not_acquired: the first attempt of
the Release run for v0.5.249 and the annotations of its job that never
started) and against responses built here in the same shape. The command is
tested with `gh` replaced by a stub on PATH that answers from files.
"""

import copy
import json
import os
import pathlib
import re
import stat
import subprocess
import sys

import pytest

from conftest import load

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / "scripts/rerun-not-acquired.py"
WORKFLOW = REPO / ".github/workflows/rerun-not-acquired.yml"
FIXTURES = REPO / "tests/fixtures/rerun_not_acquired"

rerun = load("rerun-not-acquired")

MESSAGE = "The job was not acquired by Runner of type hosted even after multiple attempts"
NOTICE = (
    "Due to capacity constraints, jobs targeting macOS arm64 runners may "
    "experience longer queue times."
)


def fixture(name):
    return json.loads((FIXTURES / name).read_text())


def run(conclusion="failure", attempt=1, status="completed"):
    # Twenty minutes from creation to the last update: inside the time limit,
    # which the tests at the end of this file hold.
    return {
        "id": 500,
        "name": "CI",
        "event": "push",
        "status": status,
        "conclusion": conclusion,
        "run_attempt": attempt,
        "created_at": "2026-11-24T17:04:36Z",
        "updated_at": "2026-11-24T17:24:36Z",
    }


def step(number=1, conclusion="success"):
    return {"name": f"step {number}", "status": "completed", "conclusion": conclusion, "number": number}


def job(job_id, conclusion="success", steps=3, status="completed", name=None):
    return {
        "id": job_id,
        "name": name or f"job {job_id}",
        "status": status,
        "conclusion": conclusion,
        "steps": [step(n + 1) for n in range(steps)] if isinstance(steps, int) else steps,
    }


def never_ran(job_id, name=None):
    return job(job_id, conclusion="cancelled", steps=0, name=name)


def annotation(message=MESSAGE, level="failure"):
    return {"path": ".github", "annotation_level": level, "title": "", "message": message}


def acquired_never(*job_ids):
    """Annotations as GitHub gives them for jobs no runner took."""
    return {i: [annotation(), annotation(NOTICE, "notice")] for i in job_ids}


def action(run_, jobs, annotations, **kw):
    return rerun.decide(run_, jobs, annotations, **kw)[0]


# ---------------------------------------------------------------------------
# Success: the run failed only because jobs never started.
# ---------------------------------------------------------------------------


def test_the_captured_release_run_is_rerun():
    jobs = fixture("release_run_attempt_1_jobs.json")["jobs"]
    never = [j for j in jobs if j["conclusion"] == "cancelled"]
    assert [j["name"] for j in never] == ["Build (x86_64-apple-darwin)"]
    annotations = {never[0]["id"]: fixture("not_acquired_annotations.json")}
    verdict, reason = rerun.decide(fixture("release_run_attempt_1.json"), jobs, annotations)
    assert verdict == "rerun", reason
    assert "Build (x86_64-apple-darwin)" in reason


def test_the_captured_job_never_started():
    jobs = fixture("release_run_attempt_1_jobs.json")["jobs"]
    never = next(j for j in jobs if j["conclusion"] == "cancelled")
    assert rerun.never_started(never, fixture("not_acquired_annotations.json")) is True


def test_the_captured_annotations_hold_the_message_the_script_looks_for():
    messages = [a["message"] for a in fixture("not_acquired_annotations.json")]
    assert rerun.NOT_ACQUIRED in messages
    assert rerun.NOT_ACQUIRED == MESSAGE


def test_one_job_no_runner_took_among_successes_is_rerun():
    jobs = [job(1), job(2), never_ran(3), job(4)]
    assert action(run(), jobs, acquired_never(3)) == "rerun"


def test_the_second_attempt_is_rerun_too():
    jobs = [job(1), never_ran(3)]
    assert action(run(attempt=2), jobs, acquired_never(3)) == "rerun"


def test_two_jobs_no_runner_took_are_rerun():
    jobs = [job(1), never_ran(3, "Check (macos-latest)"), never_ran(4, "Symbol split")]
    verdict, reason = rerun.decide(run(), jobs, acquired_never(3, 4))
    assert verdict == "rerun"
    assert "Check (macos-latest)" in reason and "Symbol split" in reason


def test_jobs_skipped_because_their_need_never_started_do_not_block():
    jobs = [job(1), never_ran(3), job(5, "skipped", 0), job(6, "skipped", 0)]
    assert action(run(), jobs, acquired_never(3)) == "rerun"


@pytest.mark.parametrize("name", rerun.AGGREGATORS)
def test_the_summary_that_failed_for_a_job_no_runner_took_does_not_block(name):
    jobs = [job(1), never_ran(3, "Symbol split (aarch64-apple-darwin)"), job(9, "failure", 3, name=name)]
    verdict, reason = rerun.decide(run(), jobs, acquired_never(3))
    assert verdict == "rerun", reason
    assert "Symbol split" in reason and name not in reason


def test_a_failed_summary_alone_is_left():
    verdict, reason = rerun.decide(run(), [job(1), job(9, "failure", 3, name="CI full success")], {})
    assert verdict == "leave"
    assert "CI full success" in reason


def test_a_failed_summary_beside_a_real_failure_is_left():
    jobs = [never_ran(3), job(4, "failure", 5, name="Test"), job(9, "failure", 3, name="CI full success")]
    verdict, reason = rerun.decide(run(), jobs, acquired_never(3))
    assert verdict == "leave"
    assert "Test" in reason


@pytest.mark.parametrize("name", ["CI full success (aarch64)", "ci full success", "Release success", None])
def test_only_the_exact_name_is_a_summary(name):
    failed = job(9, "failure", 3)
    failed["name"] = name
    assert action(run(), [never_ran(3), failed], acquired_never(3)) == "leave"


@pytest.mark.parametrize("conclusion", ["cancelled", "timed_out", "startup_failure"])
def test_a_summary_that_ended_otherwise_than_failed_blocks(conclusion):
    jobs = [never_ran(3), job(9, conclusion, 3, name="CI full success")]
    assert action(run(), jobs, acquired_never(3)) == "leave"


def test_the_summaries_are_the_ones_the_workflows_name():
    names = []
    for workflow in ("ci.yml", "ci-extended.yml", "ci-full.yml"):
        text = (REPO / ".github/workflows" / workflow).read_text()
        names += re.findall(r"^    name: (CI(?: \w+)? success)$", text, re.M)
    assert sorted(names) == sorted(rerun.AGGREGATORS)


def test_the_message_is_found_after_the_notices():
    notes = {3: [annotation(NOTICE, "notice"), annotation(NOTICE, "notice"), annotation()]}
    assert action(run(), [job(1), never_ran(3)], notes) == "rerun"


def test_a_run_github_concluded_canceled_is_rerun_when_its_jobs_never_started():
    assert action(run("cancelled"), [job(1), never_ran(3)], acquired_never(3)) == "rerun"


def test_a_run_of_one_job_that_never_started_is_rerun():
    assert action(run(), [never_ran(3)], acquired_never(3)) == "rerun"


def test_annotations_keyed_by_the_job_id_as_text_are_found():
    assert action(run(), [job(1), never_ran(3)], {"3": [annotation()]}) == "rerun"


def test_whitespace_around_the_message_is_not_a_different_message():
    notes = {3: [annotation("  " + MESSAGE + "\n")]}
    assert action(run(), [job(1), never_ran(3)], notes) == "rerun"


@pytest.mark.parametrize("attempt", [1, 2])
def test_every_attempt_below_the_limit_is_rerun(attempt):
    assert attempt < rerun.MAX_ATTEMPTS
    assert action(run(attempt=attempt), [never_ran(3)], acquired_never(3)) == "rerun"


def test_the_attempt_backstop_is_twenty_five_attempts():
    assert rerun.MAX_ATTEMPTS == 25


# ---------------------------------------------------------------------------
# Failure: something ran, or nothing shows that no runner took the job.
# ---------------------------------------------------------------------------


def test_a_job_that_failed_beside_one_that_never_started_blocks_the_rerun():
    jobs = [job(1), job(2, "failure", 4), never_ran(3)]
    verdict, reason = rerun.decide(run(), jobs, acquired_never(3))
    assert verdict == "leave"
    assert "job 2" in reason


def test_a_canceled_job_that_ran_a_step_is_left():
    jobs = [job(1), job(3, "cancelled", 1)]
    assert action(run(), jobs, acquired_never(3)) == "leave"


def test_a_canceled_job_without_the_annotation_is_left():
    # What a person's "Cancel run" leaves for a job still in the queue.
    assert action(run("cancelled"), [job(1), never_ran(3)], {3: []}) == "leave"


def test_a_canceled_job_with_only_the_capacity_notice_is_left():
    notes = {3: [annotation(NOTICE, "notice")]}
    assert action(run(), [job(1), never_ran(3)], notes) == "leave"


def test_a_canceled_job_with_no_annotations_entry_is_left():
    assert action(run(), [job(1), never_ran(3)], {}) == "leave"


def test_the_twenty_fifth_attempt_is_left():
    verdict, reason = rerun.decide(run(attempt=25), [never_ran(3)], acquired_never(3))
    assert verdict == "leave"
    assert "attempt 25" in reason


def test_a_twenty_sixth_attempt_is_left():
    assert action(run(attempt=26), [never_ran(3)], acquired_never(3)) == "leave"


def test_a_successful_run_is_left():
    assert action(run("success"), [job(1), job(2)], {}) == "leave"


def test_a_run_that_has_not_completed_is_left():
    assert action(run(None, status="in_progress"), [never_ran(3)], acquired_never(3)) == "leave"


@pytest.mark.parametrize("status", ["queued", "in_progress", "requested", "waiting", "pending", None])
def test_a_run_whose_status_is_not_completed_is_left_whatever_its_conclusion(status):
    verdict, reason = rerun.decide(run("failure", status=status), [never_ran(3)], acquired_never(3))
    assert verdict == "leave"
    assert "not completed" in reason


def test_one_job_canceled_after_it_started_blocks_the_others():
    jobs = [never_ran(3), job(4, "cancelled", 2)]
    assert action(run("cancelled"), jobs, acquired_never(3, 4)) == "leave"


def test_a_timed_out_job_blocks_the_rerun():
    jobs = [job(2, "timed_out", 6), never_ran(3)]
    assert action(run(), jobs, acquired_never(3)) == "leave"


def test_a_self_hosted_runner_that_did_not_take_the_job_is_left():
    other = MESSAGE.replace("type hosted", "type self-hosted")
    assert action(run(), [never_ran(3)], {3: [annotation(other)]}) == "leave"


def test_a_run_with_no_jobs_is_left():
    verdict, reason = rerun.decide(run(), [], {})
    assert verdict == "leave"
    assert "lists no jobs" in reason


def test_a_failed_run_whose_jobs_all_passed_or_were_skipped_is_left():
    jobs = [job(1), job(2, "skipped", 0)]
    assert action(run(), jobs, {}) == "leave"


def test_one_of_two_canceled_jobs_without_the_annotation_blocks_both():
    jobs = [never_ran(3), never_ran(4)]
    assert action(run("cancelled"), jobs, acquired_never(3)) == "leave"


@pytest.mark.parametrize(
    "conclusion",
    ["success", "timed_out", "startup_failure", "action_required", "neutral", "skipped", "stale", None],
)
def test_only_a_failed_or_canceled_run_is_considered(conclusion):
    assert action(run(conclusion), [never_ran(3)], acquired_never(3)) == "leave"


@pytest.mark.parametrize("conclusion", ["failure", "timed_out", "neutral", "action_required", "stale", None])
def test_a_job_with_zero_steps_and_another_conclusion_is_left(conclusion):
    jobs = [job(1), job(3, conclusion, 0)]
    assert action(run(), jobs, acquired_never(3)) == "leave"


# ---------------------------------------------------------------------------
# Edge cases.
# ---------------------------------------------------------------------------


def test_the_limit_counts_the_attempt_that_would_be_started():
    # Attempt 2 may start attempt 3; attempt 3 may not start a fourth.
    assert action(run(attempt=2), [never_ran(3)], acquired_never(3), max_attempts=3) == "rerun"
    assert action(run(attempt=3), [never_ran(3)], acquired_never(3), max_attempts=3) == "leave"


def test_a_limit_of_one_attempt_never_reruns():
    assert action(run(attempt=1), [never_ran(3)], acquired_never(3), max_attempts=1) == "leave"


@pytest.mark.parametrize("attempt", [None, "1", 0, -1, True, 1.0])
def test_an_attempt_number_that_is_not_a_positive_integer_is_left(attempt):
    assert action(run(attempt=attempt), [never_ran(3)], acquired_never(3)) == "leave"


def test_a_longer_message_that_contains_the_text_is_not_the_message():
    notes = {3: [annotation(MESSAGE + ". The step log follows.")]}
    assert action(run(), [never_ran(3)], notes) == "leave"


def test_the_message_in_the_title_and_not_the_message_field_is_left():
    note = annotation("")
    note["title"] = MESSAGE
    assert action(run(), [never_ran(3)], {3: [note]}) == "leave"


@pytest.mark.parametrize("notes", [None, "text", {"message": MESSAGE}, [None], [MESSAGE], [{"message": None}]])
def test_annotations_of_another_shape_are_left(notes):
    assert action(run(), [never_ran(3)], {3: notes}) == "leave"


def test_a_job_without_a_steps_list_is_not_taken_as_zero_steps():
    broken = never_ran(3)
    del broken["steps"]
    assert action(run(), [broken], acquired_never(3)) == "leave"
    broken["steps"] = None
    assert action(run(), [broken], acquired_never(3)) == "leave"


def test_a_canceled_job_whose_one_step_was_skipped_still_has_a_step():
    jobs = [job(3, "cancelled", [step(1, "skipped")])]
    assert action(run(), jobs, acquired_never(3)) == "leave"


def test_a_skipped_job_that_lists_steps_is_left():
    jobs = [never_ran(3), job(5, "skipped", 2)]
    assert action(run(), jobs, acquired_never(3)) == "leave"


def test_a_job_without_an_id_is_left():
    nameless = never_ran(3)
    del nameless["id"]
    assert action(run(), [nameless], acquired_never(3)) == "leave"


def test_a_job_still_queued_in_a_completed_run_is_left():
    jobs = [job(3, None, 0, status="queued")]
    assert action(run(), jobs, acquired_never(3)) == "leave"


def test_a_canceled_job_that_is_not_completed_is_left():
    jobs = [job(3, "cancelled", 0, status="in_progress")]
    assert action(run(), jobs, acquired_never(3)) == "leave"


@pytest.mark.parametrize("jobs", [None, "jobs", [None], ["job"], [[]]])
def test_jobs_of_another_shape_are_left(jobs):
    assert action(run(), jobs, {}) == "leave"


@pytest.mark.parametrize("run_", [None, [], "run", {}])
def test_a_run_of_another_shape_is_left(run_):
    assert action(run_, [never_ran(3)], acquired_never(3)) == "leave"


def test_the_decision_does_not_change_what_it_is_given():
    jobs = [job(1), never_ran(3)]
    notes = acquired_never(3)
    before = copy.deepcopy((jobs, notes))
    rerun.decide(run(), jobs, notes)
    assert (jobs, notes) == before


def test_the_annotation_of_one_job_does_not_cover_another():
    jobs = [never_ran(3), never_ran(33)]
    assert action(run(), jobs, {3: [annotation()], 33: []}) == "leave"


def test_every_job_name_that_blocks_is_in_the_reason():
    jobs = [job(2, "failure", 4, name="Clippy"), job(4, "cancelled", 2, name="Test"), never_ran(3)]
    reason = rerun.decide(run(), jobs, acquired_never(3))[1]
    assert "Clippy" in reason and "Test" in reason


# ---------------------------------------------------------------------------
# The command, with `gh` answered from files.
# ---------------------------------------------------------------------------


def _stub_gh(tmp_path, run_, pages, annotations):
    """A `gh` that answers the run, jobs and annotations reads from files.

    `pages` is the list of jobs pages. A file named `fail` holds a text;
    a call whose arguments contain it exits 1, writing the text of the file
    `fail_message` (default "HTTP 502: stub failure") to stderr. A file
    `fail_times` holding N limits that to the first N such calls.
    """
    (tmp_path / "run.json").write_text(json.dumps(run_))
    for n, page in enumerate(pages, start=1):
        (tmp_path / f"jobs_{n}.json").write_text(json.dumps(page))
    for job_id, notes in annotations.items():
        (tmp_path / f"annotations_{job_id}.json").write_text(json.dumps(notes))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    gh = bindir / "gh"
    gh.write_text(
        f"""#!{sys.executable}
import pathlib, re, sys
d = pathlib.Path({str(tmp_path)!r})
a = sys.argv[1:]
line = " ".join(a)
(d / "calls.log").open("a").write(line + "\\n")
fail = d / "fail"
if fail.exists() and fail.read_text() in line:
    times = d / "fail_times"
    left = int(times.read_text()) if times.exists() else -1
    if left != 0:
        if left > 0:
            times.write_text(str(left - 1))
        message = d / "fail_message"
        sys.stderr.write((message.read_text() if message.exists() else "HTTP 502: stub failure") + "\\n")
        sys.exit(1)
if a[0] != "api":
    sys.exit("unexpected gh call: " + line)
if a[1:3] == ["-X", "POST"]:
    if not a[3].endswith("/rerun-failed-jobs"):
        sys.exit("unexpected POST: " + line)
    # GitHub answers 201 with no body.
    sys.exit(0)
path = a[1]
m = re.search(r"/attempts/(\\d+)/jobs\\?per_page=100&page=(\\d+)$", path)
n = re.search(r"/check-runs/(\\d+)/annotations\\?per_page=100&page=(\\d+)$", path)
if m:
    page = d / f"jobs_{{m.group(2)}}.json"
    print(page.read_text() if page.exists() else '{{"total_count": 0, "jobs": []}}')
elif n:
    notes = d / f"annotations_{{n.group(1)}}.json"
    print(notes.read_text() if notes.exists() and n.group(2) == "1" else "[]")
elif re.search(r"/actions/runs/\\d+$", path):
    print((d / "run.json").read_text())
else:
    sys.exit("unexpected gh call: " + line)
"""
    )
    gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
    return bindir


def _page(jobs, total=None):
    return {"total_count": len(jobs) if total is None else total, "jobs": jobs}


def _cli(tmp_path, bindir, *args):
    env = dict(os.environ, PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}")
    env.pop("GITHUB_OUTPUT", None)
    out = subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", "example/project", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    log = tmp_path / "calls.log"
    calls = log.read_text().splitlines() if log.exists() else []
    return out, calls


def _posts(calls):
    return [c for c in calls if "POST" in c]


def test_the_command_reruns_the_failed_jobs_once_when_told_to_apply(tmp_path):
    bindir = _stub_gh(tmp_path, run(), [_page([job(1), never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == ["api -X POST repos/example/project/actions/runs/500/rerun-failed-jobs"]
    assert "decision: rerun" in out.stdout


def test_the_command_without_apply_changes_nothing(tmp_path):
    bindir = _stub_gh(tmp_path, run(), [_page([job(1), never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == []
    assert "decision: rerun" in out.stdout
    assert "not applied" in out.stdout


def test_the_command_leaves_a_run_with_a_real_failure(tmp_path):
    jobs = [job(2, "failure", 4), never_ran(3)]
    bindir = _stub_gh(tmp_path, run(), [_page(jobs)], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == []
    assert "decision: leave" in out.stdout


def test_the_command_reads_every_page_of_jobs(tmp_path):
    first = [job(n) for n in range(1, 101)]
    second = [job(n) for n in range(101, 150)] + [never_ran(900)]
    pages = [_page(first, 150), _page(second, 150)]
    bindir = _stub_gh(tmp_path, run(), pages, acquired_never(900))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply")
    assert out.returncode == 0, out.stderr
    assert len(_posts(calls)) == 1
    assert any("page=2" in c for c in calls)


def test_a_failure_on_the_second_page_is_seen(tmp_path):
    first = [job(n) for n in range(1, 100)] + [never_ran(900)]
    second = [job(101, "failure", 3)]
    pages = [_page(first, 101), _page(second, 101)]
    bindir = _stub_gh(tmp_path, run(), pages, acquired_never(900))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == []
    assert "decision: leave" in out.stdout


def test_fewer_jobs_than_github_counted_is_an_error(tmp_path):
    bindir = _stub_gh(tmp_path, run(), [_page([never_ran(3)], 7)], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply")
    assert out.returncode == 1
    assert _posts(calls) == []
    assert "7" in out.stderr


def test_annotations_are_read_only_for_canceled_jobs_with_no_steps(tmp_path):
    jobs = [job(1), job(2, "skipped", 0), never_ran(3)]
    bindir = _stub_gh(tmp_path, run(), [_page(jobs)], acquired_never(3))
    _, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1")
    read = [c for c in calls if "/annotations" in c]
    assert read == ["api repos/example/project/check-runs/3/annotations?per_page=100&page=1"]


def test_the_command_reads_the_jobs_of_the_attempt_it_was_given(tmp_path):
    bindir = _stub_gh(tmp_path, run(attempt=2), [_page([never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "2", "--apply")
    assert out.returncode == 0, out.stderr
    assert any("/actions/runs/500/attempts/2/jobs?" in c for c in calls)
    assert len(_posts(calls)) == 1


def test_a_run_that_moved_on_to_a_later_attempt_is_left(tmp_path):
    # The event names attempt 1; by the time it is handled, attempt 2 exists.
    bindir = _stub_gh(tmp_path, run(attempt=2), [_page([never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == []
    assert "decision: leave" in out.stdout
    assert "attempt 2" in out.stdout


def test_without_an_attempt_the_command_takes_the_runs_latest(tmp_path):
    bindir = _stub_gh(tmp_path, run(attempt=2), [_page([never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500")
    assert out.returncode == 0, out.stderr
    assert any("/attempts/2/jobs?" in c for c in calls)
    assert "decision: rerun" in out.stdout


def test_the_last_attempt_is_left_and_a_person_is_told(tmp_path):
    # Past the limit the jobs are still read, so that a run lost only to
    # "not acquired" carries a warning for a person to re-run it.
    bindir = _stub_gh(tmp_path, run(attempt=25), [_page([never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "25", "--apply")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == []
    assert any("/jobs?" in c for c in calls), calls
    assert "decision: leave" in out.stdout
    assert "::warning::" in out.stdout, out.stdout


def test_past_the_limit_a_real_failure_carries_no_warning(tmp_path):
    bindir = _stub_gh(tmp_path, run(attempt=25), [_page([job(1, conclusion="failure"), never_ran(3)])],
                      acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "25", "--apply")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == []
    assert "decision: leave" in out.stdout
    assert "::warning::" not in out.stdout, f"a run with a real failure asks for a re-run:\n{out.stdout}"


def test_past_the_limit_a_moved_on_run_is_not_read(tmp_path):
    bindir = _stub_gh(tmp_path, run(attempt=26), [_page([never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "25", "--apply")
    assert out.returncode == 0, out.stderr
    assert not any("/jobs?" in c for c in calls), calls
    assert "moved on from attempt 25 to attempt 26" in out.stdout, out.stdout
    assert "::warning::" not in out.stdout, out.stdout


@pytest.mark.parametrize("failing", ["/actions/runs/500 ", "/jobs?", "/annotations", "POST"])
def test_a_failed_api_call_is_an_error_and_not_a_decision(tmp_path, failing):
    bindir = _stub_gh(tmp_path, run(), [_page([never_ran(3)])], acquired_never(3))
    (tmp_path / "fail").write_text(failing.strip())
    out, calls = _cli(
        tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply", "--retry-delays", "0,0"
    )
    assert out.returncode == 1
    assert "decision:" not in out.stdout or failing == "POST"
    assert "stub failure" in out.stderr
    hits = [c for c in calls if failing.strip() in c]
    # A read that keeps answering 502 is tried once and retried twice; the
    # POST is never retried, because a 502 does not say it was not taken.
    assert len(hits) == (1 if failing == "POST" else 3), calls
    if failing != "POST":
        assert _posts(calls) == []


@pytest.mark.parametrize(
    "args",
    [
        ["--run-id", "abc"],
        ["--run-id", "5;id"],
        ["--run-id", "-5"],
        ["--run-id", "500", "--attempt", "x"],
        ["--run-id", "500", "--attempt", "0"],
        [],
    ],
)
def test_arguments_that_are_not_numbers_are_refused(tmp_path, args):
    bindir = _stub_gh(tmp_path, run(), [_page([never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, *args, "--apply")
    assert out.returncode == 2
    assert calls == []


@pytest.mark.parametrize("repo", ["project", "a/b/c", "a/b?x=1", "../b", "a b/c", ""])
def test_a_repository_that_is_not_owner_and_name_is_refused(tmp_path, repo):
    bindir = _stub_gh(tmp_path, run(), [_page([never_ran(3)])], acquired_never(3))
    env = dict(os.environ, PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}")
    out = subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", repo, "--run-id", "500", "--apply"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert out.returncode == 2
    assert not (tmp_path / "calls.log").exists()


def test_the_captured_run_through_the_command(tmp_path):
    jobs = fixture("release_run_attempt_1_jobs.json")
    never = next(j for j in jobs["jobs"] if j["conclusion"] == "cancelled")
    notes = {never["id"]: fixture("not_acquired_annotations.json")}
    bindir = _stub_gh(tmp_path, fixture("release_run_attempt_1.json"), [jobs], notes)
    out, calls = _cli(tmp_path, bindir, "--run-id", "43270479515", "--attempt", "1", "--apply")
    assert out.returncode == 0, out.stderr
    assert len(_posts(calls)) == 1
    assert "Build (x86_64-apple-darwin)" in out.stdout


# ---------------------------------------------------------------------------
# The workflow that asks.
# ---------------------------------------------------------------------------


def _workflow():
    return WORKFLOW.read_text()


def _code(text):
    """The workflow without its comment lines."""
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


def _workflow_name(path):
    first = (REPO / ".github/workflows" / path).read_text().splitlines()[0]
    assert first.startswith("name: ")
    return first[len("name: ") :].strip()


def test_the_workflow_watches_every_ci_tier_and_release_by_the_names_they_carry():
    names = re.search(r"^    workflows: \[(.*)\]$", _code(_workflow()), re.M)
    assert names, "no `workflows:` list under workflow_run"
    watched = [n.strip().strip("'\"") for n in names.group(1).split(",")]
    assert watched == [_workflow_name(f) for f in ("ci.yml", "ci-extended.yml", "ci-full.yml", "macos.yml", "macos-part.yml", "release.yml")]


def test_the_workflow_watches_exactly_the_workflows_the_script_names():
    # scripts/release-train.py reads WORKFLOWS to judge whether a canceled
    # job will be re-run (RELEASE-TRAIN-STOPS-ON-NOT-ACQUIRED); a second
    # list in the workflow file would drift from it.
    names = re.search(r"^    workflows: \[(.*)\]$", _code(_workflow()), re.M)
    assert names, "no `workflows:` list under workflow_run"
    watched = tuple(n.strip().strip("'\"") for n in names.group(1).split(","))
    assert watched == rerun.WORKFLOWS, f"workflow {watched} and script {rerun.WORKFLOWS} differ"


# ---------------------------------------------------------------------------
# rerun_coming: the same rule, for one job, read by the release train.
# ---------------------------------------------------------------------------


def job_of(attempt=1, steps=0, conclusion="cancelled", status="completed"):
    j = job(7, conclusion=conclusion, steps=steps, status=status)
    j["run_attempt"] = attempt
    return j


@pytest.mark.parametrize("attempt", [1, 2, 3, 24])
def test_attempts_left_below_the_limit(attempt):
    assert rerun.attempts_left(attempt) is True, f"attempt {attempt} of {rerun.MAX_ATTEMPTS} is re-run"


@pytest.mark.parametrize("attempt", [25, 26, 0, -1, True, 1.0, "1", None])
def test_attempts_left_refuses_the_limit_and_what_is_not_a_count(attempt):
    assert rerun.attempts_left(attempt) is False, f"{attempt!r} must not be re-run"


@pytest.mark.parametrize("workflow", ["CI", "Release"])
def test_rerun_coming_for_a_job_no_runner_took(workflow):
    assert rerun.rerun_coming(workflow, run("failure", 1, "in_progress"), job_of(), [annotation()]) is True


def test_rerun_coming_on_the_second_attempt():
    assert rerun.rerun_coming("CI", run("failure", 2), job_of(attempt=2), [annotation()]) is True


RERUN_NOT_COMING = [
    ("a workflow it does not watch", "CodeQL", run(), job_of(), [annotation()]),
    ("the last attempt", "CI", run(attempt=25), job_of(attempt=25), [annotation()]),
    ("a job of an earlier attempt", "CI", run(attempt=2), job_of(attempt=1), [annotation()]),
    ("a job that ran a step", "CI", run(), job_of(steps=1), [annotation()]),
    ("a cancel with no such message", "CI", run(), job_of(), [annotation(NOTICE, "notice")]),
    ("a failed job", "CI", run(), job_of(conclusion="failure"), [annotation()]),
    ("a job still running", "CI", run(), job_of(status="in_progress"), [annotation()]),
    ("a run that passed", "CI", run("success"), job_of(), [annotation()]),
    ("a run that is not a dict", "CI", None, job_of(), [annotation()]),
    ("a job with no attempt number", "CI", run(), {**job_of(), "run_attempt": None}, [annotation()]),
    ("no workflow name", None, run(), job_of(), [annotation()]),
    ("a self-hosted runner's message", "CI", run(), job_of(),
     [annotation("The job was not acquired by Runner of type self-hosted even after multiple attempts")]),
]


@pytest.mark.parametrize("kind,workflow,run_,job_,notes", RERUN_NOT_COMING,
                         ids=[r[0] for r in RERUN_NOT_COMING])
def test_rerun_not_coming(kind, workflow, run_, job_, notes):
    assert rerun.rerun_coming(workflow, run_, job_, notes) is False, kind


def test_rerun_coming_and_decide_agree_on_the_captured_release_run():
    jobs = fixture("release_run_attempt_1_jobs.json")["jobs"]
    never = next(j for j in jobs if j["conclusion"] == "cancelled")
    notes = fixture("not_acquired_annotations.json")
    run_ = fixture("release_run_attempt_1.json")
    assert rerun.decide(run_, jobs, {never["id"]: notes})[0] == "rerun"
    assert rerun.rerun_coming(run_["name"], run_, never, notes) is True, "the two readings disagree"


def test_the_workflow_runs_when_a_watched_run_completes():
    code = _code(_workflow())
    assert re.search(r"^  workflow_run:\n    workflows: .*\n    types: \[completed\]$", code, re.M)


def test_the_workflow_grants_actions_write_to_its_one_job_and_nothing_else():
    code = _code(_workflow())
    assert re.search(r"^permissions: \{\}$", code, re.M), "the workflow-level grant is not empty"
    blocks = re.findall(r"^    permissions:\n((?:      .*\n)+)", code, re.M)
    assert blocks == ["      actions: write\n"]
    assert len(re.findall(r"^  [a-z][a-z0-9_-]*:$", code.split("\njobs:\n")[1], re.M)) == 1


def test_the_workflow_checks_out_the_default_branch_and_no_other_ref():
    code = _code(_workflow())
    assert "actions/checkout@" in code
    assert not re.search(r"^\s+ref:", code, re.M), "a ref would run code the event names"
    assert "persist-credentials: false" in code


def test_the_workflow_hands_event_values_to_the_shell_through_env_only():
    code = _code(_workflow())
    in_run = False
    indent = 0
    for line in code.splitlines():
        stripped = line.lstrip()
        here = len(line) - len(stripped)
        if in_run and stripped and here <= indent:
            in_run = False
        if in_run:
            assert "${{" not in line, f"an expression inside a run script: {line.strip()}"
        if stripped.startswith("run:"):
            in_run = True
            indent = here
            assert "${{" not in line, f"an expression inside a run script: {line.strip()}"


def test_the_workflows_first_filter_only_keeps_a_run_that_passed_out():
    # Which conclusions are looked into is RERUN_CONCLUSIONS in the script;
    # the workflow names none of them, so there is no second list to drift.
    code = _code(_workflow())
    assert re.findall(r"github\.event\.workflow_run\.conclusion (\S+ '[a-z_]+')", code) == [
        "!= 'success'"
    ]
    assert "success" not in rerun.RERUN_CONCLUSIONS


def test_the_workflow_states_no_attempt_limit_of_its_own():
    # The limit is MAX_ATTEMPTS in the script; a second copy here would drift.
    code = _code(_workflow())
    assert "run_attempt <" not in code and "run_attempt >" not in code
    assert "--max-attempts" not in code


def test_only_the_run_completed_event_applies_the_decision():
    code = _code(_workflow())
    assert code.count("--apply") == 1
    assert re.search(r'if \[ "\$EVENT_NAME" = workflow_run \]', code)


def test_the_workflow_runs_the_script_under_test():
    ran = re.findall(r"python3 (\S+)", _code(_workflow()))
    assert ran == ["scripts/rerun-not-acquired.py", "scripts/rerun-not-acquired.py"]


# ---------------------------------------------------------------------------
# RERUN-NOT-ACQUIRED-NO-API-RETRY: a read that GitHub answers with 5xx, or
# that never reaches GitHub, is retried a bounded number of times.
#
# Run 46920485127 of the rerun-not-acquired workflow failed on 2026-12-02:
# one `gh api .../runs/<id>/attempts/2/jobs` read answered HTTP 502, the
# script exited 1 on it, and attempt 3 of the run it watched never started.
# A 4xx is an answer about the request, so it is never retried. The POST that
# starts a re-run is never retried either: a 502 does not say the re-run was
# not started, and a second POST could start another attempt. The rule itself
# is scripts/gh-retry.py's, and scripts/tests/test_gh_retry.py holds it; these
# tests hold that this script's calls go through it.
# ---------------------------------------------------------------------------


class _Gh:
    """A runner for gh_api: answers from a list of (returncode, stdout, stderr)."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        code, out, err = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return subprocess.CompletedProcess(cmd, code, out, err)


def test_gh_api_retries_a_502_and_returns_the_answer():
    gh, slept = _Gh((1, "", "HTTP 502: Bad Gateway"), (0, '{"ok": 1}', "")), []
    assert rerun.gh_api("repos/o/r", delays=(5, 15), sleep=slept.append, runner=gh) == '{"ok": 1}'
    assert len(gh.calls) == 2
    assert slept == [5]


def test_gh_api_waits_each_delay_in_turn_before_it_gives_up():
    gh, slept = _Gh((1, "", "HTTP 503: Service Unavailable")), []
    with pytest.raises(rerun.ApiError, match="HTTP 503"):
        rerun.gh_api("repos/o/r", delays=(5, 15, 45), sleep=slept.append, runner=gh)
    assert len(gh.calls) == 4
    assert slept == [5, 15, 45]


def test_gh_api_does_not_retry_a_404():
    gh, slept = _Gh((1, "", "HTTP 404: Not Found")), []
    with pytest.raises(rerun.ApiError, match="HTTP 404"):
        rerun.gh_api("repos/o/r", delays=(5, 15), sleep=slept.append, runner=gh)
    assert len(gh.calls) == 1
    assert slept == []


def test_gh_api_does_not_retry_a_403():
    gh, slept = _Gh((1, "", "HTTP 403: Resource not accessible by integration")), []
    with pytest.raises(rerun.ApiError):
        rerun.gh_api("repos/o/r", delays=(5,), sleep=slept.append, runner=gh)
    assert len(gh.calls) == 1


def test_gh_api_retries_a_connection_reset():
    gh, slept = _Gh((1, "", "read: connection reset by peer"), (0, "[]", "")), []
    assert rerun.gh_api("repos/o/r", delays=(2,), sleep=slept.append, runner=gh) == "[]"
    assert slept == [2]


def test_gh_api_stops_retrying_when_the_answer_turns_to_a_4xx():
    gh, slept = _Gh((1, "", "HTTP 502: Bad Gateway"), (1, "", "HTTP 404: Not Found")), []
    with pytest.raises(rerun.ApiError, match="HTTP 404"):
        rerun.gh_api("repos/o/r", delays=(5, 15, 45), sleep=slept.append, runner=gh)
    assert len(gh.calls) == 2
    assert slept == [5]


def test_gh_api_with_no_delays_tries_once():
    gh, slept = _Gh((1, "", "HTTP 502: Bad Gateway")), []
    with pytest.raises(rerun.ApiError):
        rerun.gh_api("repos/o/r", delays=(), sleep=slept.append, runner=gh)
    assert len(gh.calls) == 1


def test_gh_api_names_each_retry_on_stderr(capsys):
    gh = _Gh((1, "", "HTTP 502: Bad Gateway"), (0, "{}", ""))
    rerun.gh_api("repos/o/r", delays=(5,), sleep=lambda s: None, runner=gh)
    err = capsys.readouterr().err
    assert "HTTP 502" in err and "retrying in 5 s" in err, err


def test_the_default_retry_delays_are_bounded():
    # The workflow job must end well inside its timeout: three retries,
    # 5 + 15 + 45 s of waiting at most.
    assert rerun.RETRY_DELAYS == (5, 15, 45)


def test_a_502_on_the_jobs_read_is_retried_and_the_run_is_rerun(tmp_path):
    # Run 46920485127: one jobs read answered 502 and no attempt 3 started.
    bindir = _stub_gh(tmp_path, run(attempt=2), [_page([job(1), never_ran(3)])], acquired_never(3))
    (tmp_path / "fail").write_text("/jobs?")
    (tmp_path / "fail_times").write_text("1")
    out, calls = _cli(
        tmp_path, bindir, "--run-id", "500", "--attempt", "2", "--apply", "--retry-delays", "0,0"
    )
    assert out.returncode == 0, out.stderr
    assert len([c for c in calls if "/jobs?" in c]) == 2, calls
    assert _posts(calls) == ["api -X POST repos/example/project/actions/runs/500/rerun-failed-jobs"]
    assert "decision: rerun" in out.stdout


def test_a_502_on_the_run_read_is_retried(tmp_path):
    bindir = _stub_gh(tmp_path, run(), [_page([job(1), never_ran(3)])], acquired_never(3))
    (tmp_path / "fail").write_text("/actions/runs/500")
    (tmp_path / "fail_times").write_text("2")
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--retry-delays", "0,0")
    assert out.returncode == 0, out.stderr
    assert "decision: rerun" in out.stdout


def test_a_404_on_the_jobs_read_is_an_error_after_one_try(tmp_path):
    bindir = _stub_gh(tmp_path, run(), [_page([job(1), never_ran(3)])], acquired_never(3))
    (tmp_path / "fail").write_text("/jobs?")
    (tmp_path / "fail_message").write_text("HTTP 404: Not Found")
    out, calls = _cli(
        tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply", "--retry-delays", "0,0"
    )
    assert out.returncode == 1
    assert len([c for c in calls if "/jobs?" in c]) == 1, calls
    assert _posts(calls) == []


def test_a_502_on_the_post_is_not_retried(tmp_path):
    bindir = _stub_gh(tmp_path, run(), [_page([job(1), never_ran(3)])], acquired_never(3))
    (tmp_path / "fail").write_text("POST")
    (tmp_path / "fail_times").write_text("1")
    out, calls = _cli(
        tmp_path, bindir, "--run-id", "500", "--attempt", "1", "--apply", "--retry-delays", "0,0"
    )
    assert out.returncode == 1
    assert len(_posts(calls)) == 1, calls


@pytest.mark.parametrize("delays", ["x", "5,-1", "5,,15", "1,2,3,4,5,6,7,8,9", "5;id"])
def test_retry_delays_that_are_not_a_short_list_of_seconds_are_refused(tmp_path, delays):
    bindir = _stub_gh(tmp_path, run(), [_page([job(1)])], {})
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--retry-delays", delays)
    assert out.returncode == 2, out.stderr
    assert calls == []


def test_the_workflow_uses_the_default_retry_delays():
    assert "--retry-delays" not in _code(_workflow())


# ---------------------------------------------------------------------------
# The limit is time, not three attempts (MACOS-RERUN-CAP-EXHAUSTED).
#
# Main's CI run 45444463083 (2026-11-24) lost "Test (macos-26, shard 1)" to "not
# acquired" on three attempts. Each such loss is a job that waited about 15
# minutes in GitHub's queue (job 138657231057: started 17:54:21Z, canceled
# 18:09:22Z, no steps), so three attempts spent about an hour of a shortage
# that lasted longer, and the script left the run at "attempt 3 of at most 3".
# The run was red, it held the 0.5.271 release, and a person re-ran it. The
# limit is now the time since the run was created, MAX_ELAPSED_S, read from the
# run's own `created_at` and `updated_at`, with MAX_ATTEMPTS a backstop above
# what that time allows.
#
# The incident's fixtures: the jobs of attempt 3 and the annotations of its job
# that never started, as GitHub's API answered on 2026-12-12; the run as the
# runs endpoint answered when attempt 3 completed: `created_at` from that
# endpoint (it keeps the first attempt's time), `updated_at` from attempt 3.
# ---------------------------------------------------------------------------

INCIDENT_RUN = {
    "id": 45444463083,
    "name": "CI",
    "event": "push",
    "head_branch": "main",
    "status": "completed",
    "conclusion": "failure",
    "run_attempt": 3,
    "created_at": "2026-11-24T17:04:36Z",
    "updated_at": "2026-11-24T18:11:02Z",
}

SIX_HOURS = 6 * 3600


def timed_run(attempt=1, created="2026-11-24T17:04:36Z", updated="2026-11-24T17:24:36Z", **kw):
    r = run(attempt=attempt, **kw)
    r["created_at"] = created
    r["updated_at"] = updated
    return r


def after(seconds, created="2026-11-24T17:04:36Z"):
    """A run created at `created` whose last update came `seconds` later."""
    import datetime

    start = datetime.datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    end = start + datetime.timedelta(seconds=seconds)
    return end.strftime("%Y-%m-%dT%H:%M:%SZ")


def incident_jobs():
    return fixture("ci_run_45444463083_attempt_3_jobs.json")["jobs"]


def incident_notes():
    return {138657231057: fixture("ci_run_45444463083_job_138657231057_annotations.json")}


# Success.


def test_the_run_that_held_0_5_271_is_rerun_on_its_third_attempt():
    verdict, reason = rerun.decide(INCIDENT_RUN, incident_jobs(), incident_notes())
    assert verdict == "rerun", f"run 45444463083 attempt 3 was left: {reason}"
    assert "Test (macos-26, shard 1)" in reason, reason


def test_the_incident_fixture_has_one_job_that_never_started():
    jobs = incident_jobs()
    never = [j for j in jobs if j["conclusion"] != "success"]
    assert [j["id"] for j in never] == [138657231057], "the fixture is not the incident's attempt 3"
    assert rerun.never_started(never[0], incident_notes()[138657231057]), "the captured job reads as started"


@pytest.mark.parametrize("attempt", [3, 4, 5, 10, 24])
def test_attempts_past_three_are_rerun_within_the_time(attempt):
    r = timed_run(attempt=attempt, updated=after(attempt * 14 * 60))
    verdict, reason = rerun.decide(r, [job(1), never_ran(3)], acquired_never(3))
    assert verdict == "rerun", f"attempt {attempt} was left: {reason}"


@pytest.mark.parametrize("seconds", [0, 60, 66 * 60, 2 * 3600, SIX_HOURS - 1])
def test_a_run_younger_than_the_limit_is_rerun(seconds):
    r = timed_run(attempt=2, updated=after(seconds))
    verdict, reason = rerun.decide(r, [never_ran(3)], acquired_never(3))
    assert verdict == "rerun", f"a run {seconds} s old was left: {reason}"


@pytest.mark.parametrize("attempt", [3, 24])
def test_rerun_coming_past_three_attempts(attempt):
    r = timed_run(attempt=attempt, updated=after(3600), status="in_progress")
    assert rerun.rerun_coming("CI", r, job_of(attempt=attempt), [annotation()]) is True, (
        f"attempt {attempt}, one hour in, is not taken as re-run"
    )


def test_the_command_reruns_a_third_attempt(tmp_path):
    bindir = _stub_gh(tmp_path, INCIDENT_RUN, [_page(incident_jobs())], incident_notes())
    out, calls = _cli(tmp_path, bindir, "--run-id", "45444463083", "--attempt", "3", "--apply")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == ["api -X POST repos/example/project/actions/runs/45444463083/rerun-failed-jobs"], calls
    assert "decision: rerun" in out.stdout, out.stdout


# Failure.


@pytest.mark.parametrize("attempt", [25, 26, 100])
def test_the_attempt_backstop_still_holds(attempt):
    r = timed_run(attempt=attempt, updated=after(60))
    verdict, reason = rerun.decide(r, [never_ran(3)], acquired_never(3))
    assert verdict == "leave", f"attempt {attempt} was re-run"
    assert f"attempt {attempt} of at most {rerun.MAX_ATTEMPTS}" in reason, reason


@pytest.mark.parametrize("seconds", [SIX_HOURS, SIX_HOURS + 1, 12 * 3600, 3 * 86400])
def test_a_run_at_or_past_the_limit_is_left(seconds):
    r = timed_run(attempt=2, updated=after(seconds))
    verdict, reason = rerun.decide(r, [never_ran(3)], acquired_never(3))
    assert verdict == "leave", f"a run {seconds} s old was re-run"
    assert "since it was created" in reason, reason


TIMES_NOT_READABLE = [
    ("no created_at", None, "2026-11-24T17:24:36Z"),
    ("no updated_at", "2026-11-24T17:04:36Z", None),
    ("a created_at that is a number", 1795000000, "2026-11-24T17:24:36Z"),
    ("a created_at that is words", "yesterday", "2026-11-24T17:24:36Z"),
    ("a time without its zone", "2026-11-24T17:04:36", "2026-11-24T17:24:36Z"),
    ("an update before the creation", "2026-11-24T17:04:36Z", "2026-11-24T17:04:35Z"),
    ("a date that does not exist", "2026-02-30T17:04:36Z", "2026-03-01T17:24:36Z"),
]


@pytest.mark.parametrize("kind,created,updated", TIMES_NOT_READABLE, ids=[t[0] for t in TIMES_NOT_READABLE])
def test_a_run_whose_times_cannot_be_read_is_left(kind, created, updated):
    r = timed_run(attempt=1, created=created, updated=updated)
    if created is None:
        del r["created_at"]
    if updated is None:
        del r["updated_at"]
    verdict, reason = rerun.decide(r, [never_ran(3)], acquired_never(3))
    assert verdict == "leave", f"{kind}: re-run"
    assert "time" in reason, f"{kind}: the reason does not name the times: {reason}"


def test_rerun_not_coming_past_the_time():
    r = timed_run(attempt=2, updated=after(SIX_HOURS), status="in_progress")
    assert rerun.rerun_coming("CI", r, job_of(attempt=2), [annotation()]) is False, (
        "a run six hours old is still taken as re-run"
    )


def test_the_command_warns_when_the_time_is_spent(tmp_path):
    r = timed_run(attempt=9, updated=after(SIX_HOURS + 60))
    bindir = _stub_gh(tmp_path, r, [_page([never_ran(3)])], acquired_never(3))
    out, calls = _cli(tmp_path, bindir, "--run-id", "500", "--attempt", "9", "--apply")
    assert out.returncode == 0, out.stderr
    assert _posts(calls) == [], calls
    assert "decision: leave" in out.stdout, out.stdout
    assert "::warning::" in out.stdout and "re-run it by hand" in out.stdout, (
        f"no warning that a person must re-run the run:\n{out.stdout}"
    )


# Edge.


def test_the_time_boundary_is_exact():
    assert action(timed_run(attempt=2, updated=after(SIX_HOURS - 1)), [never_ran(3)], acquired_never(3)) == "rerun"
    assert action(timed_run(attempt=2, updated=after(SIX_HOURS)), [never_ran(3)], acquired_never(3)) == "leave"


def test_the_attempt_boundary_is_exact():
    assert action(timed_run(attempt=24, updated=after(60)), [never_ran(3)], acquired_never(3)) == "rerun"
    assert action(timed_run(attempt=25, updated=after(60)), [never_ran(3)], acquired_never(3)) == "leave"


def test_the_limits_are_six_hours_and_twenty_five_attempts():
    # 6 h of 15-minute losses is 24 of them; the first attempt makes 25.
    assert rerun.MAX_ELAPSED_S == SIX_HOURS
    assert rerun.MAX_ATTEMPTS == 25
    assert rerun.MAX_ATTEMPTS - 1 >= rerun.MAX_ELAPSED_S // (15 * 60), "the backstop binds before the time"


def test_a_shorter_time_limit_can_be_given():
    r = timed_run(attempt=2, updated=after(120))
    assert action(r, [never_ran(3)], acquired_never(3), max_elapsed=60) == "leave"
    assert action(r, [never_ran(3)], acquired_never(3), max_elapsed=121) == "rerun"


def test_created_and_updated_at_the_same_second_is_rerun():
    r = timed_run(attempt=1, updated="2026-11-24T17:04:36Z")
    assert action(r, [never_ran(3)], acquired_never(3)) == "rerun"


@pytest.mark.parametrize("created,updated", [
    ("2026-12-31T23:00:00Z", "2027-01-01T01:00:00Z"),
    ("2028-02-28T23:00:00Z", "2028-02-29T01:00:00Z"),
])
def test_elapsed_time_across_a_year_and_a_leap_day(created, updated):
    r = timed_run(attempt=2, created=created, updated=updated)
    assert rerun.elapsed_seconds(r) == 7200, f"{created} to {updated} is not two hours"
    assert action(r, [never_ran(3)], acquired_never(3)) == "rerun"


@pytest.mark.parametrize("stamp", ["2026-11-24T17:04:36.123Z", "2026-11-24T17:04:36+00:00", " 2026-11-24T17:04:36Z",
                                   "2026-11-4T17:04:36Z"])
def test_only_githubs_own_time_format_is_read(stamp):
    r = timed_run(attempt=1, created=stamp)
    assert rerun.elapsed_seconds(r) is None, f"{stamp!r} was read"
    assert action(r, [never_ran(3)], acquired_never(3)) == "leave"


def test_the_decision_does_not_read_the_clock(monkeypatch):
    import time as clock

    monkeypatch.setattr(clock, "time", lambda: 4102444800.0)  # 2100-01-01
    assert rerun.decide(INCIDENT_RUN, incident_jobs(), incident_notes())[0] == "rerun", (
        "the decision changed with the clock; it must read only the run's own times"
    )


def test_the_reason_names_the_time_spent_and_the_limit():
    r = timed_run(attempt=2, updated=after(SIX_HOURS + 30 * 60))
    reason = rerun.decide(r, [never_ran(3)], acquired_never(3))[1]
    assert "6 h 30 min" in reason and "at most 6 h 0 min" in reason, reason


def test_the_captured_release_run_carries_its_times():
    run_ = fixture("release_run_attempt_1.json")
    assert rerun.elapsed_seconds(run_) == 41 * 60 + 52, "the 2026-11-12 run's times are not the captured ones"


def test_the_workflow_names_the_time_limit_and_not_three_attempts():
    text = _workflow()
    assert "third attempt" not in text, "the workflow still documents a limit of three attempts"
    assert "six hours" in text, "the workflow does not name the time limit"
