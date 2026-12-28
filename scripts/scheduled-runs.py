#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Names each workflow on main whose newest scheduled run failed.

    scheduled-runs.py [--repo OWNER/NAME] [--branch NAME] [--workflows DIR]
                      [--runs-file PATH] [--no-retry]

A scheduled workflow gates no pull request. In October 2026 one failed every
week for three weeks and nobody saw it (SCHEDULED-FAILURES-UNSEEN). This
script is the one rule for "is a scheduled workflow red":

- The workflows are every file in DIR (.github/workflows) whose `on:` names
  `schedule`. The list is read from the files on every run, so a new
  scheduled workflow is covered without a list to edit.
- The runs are GitHub's `actions/runs` for the branch (main), event
  `schedule` and event `workflow_dispatch`, the newest 100 of each: two
  `gh api` reads through scripts/gh-retry.py. A manual run counts, so a fix
  is proven by `gh workflow run <file> --ref main` without waiting a week
  for the next scheduled run.
- A scheduled workflow with a job that an ordinary pull request does not run
  (a job whose `if:` is `github.event_name != 'pull_request'`, or that with a
  release pull request let in, beside the condition of
  scripts/main-push-proof.py; ci-full.yml's jobs) has its
  push runs on the branch read too: one more read, of that workflow's newest
  100 push runs. Only a RED push run counts. A push of a tree that its pull
  request proved skips those jobs and its run is green, so a green push run
  must not hide a red night. A red one is cleared as a red night is: by the
  next green scheduled run, or by a run by hand.
- For each workflow the newest FINISHED run decides: `success` is green;
  `failure`, `timed_out` and `startup_failure` are red, and so is a scheduled
  run that ended `"cancelled"`: a job that reaches its time limit, or that no
  runner takes, ends its run so, and that night checked nothing. A run by
  hand or a push that was canceled, a run still going, `skipped`, `neutral`,
  `stale` and `action_required` say nothing about the code and are passed
  over. A workflow with no deciding
  run in the window passes and the report says so.
- A green run says nothing of a job it skipped. The runs of some workflows do
  not all start the same jobs (`partial`: a job's `if:` asks for the schedule or
  for the run's `mode`), so for those each job of the newest run is judged by the
  newest run that started it (`by_job`), and one that failed there keeps the
  workflow red. The daily pruning of the fuzz corpus must not hide a crash that
  the night's fuzzing found three hours before it. A green push run counts here,
  for the jobs it ran. It reads back WINDOW_DAYS, more
  than two of the longest interval, a week, and only when a run in them is red.
- A red night is also cleared by the pull request that made main's newest
  commit, when scripts/main-push-proof.py proves that commit for the workflow
  (this repository, the pull request's branch, the same tree) and its run is
  younger than the red one. That run has to have passed every job that failed
  in the red runs, by name: a job that the pull request does not run it does not clear.
  Without this a release whose own jobs had passed on the very tree of main
  waited for them to run there again (0.6.1).
  Whatever cannot be read clears nothing.
- A night that no runner took has measured nothing, good or bad: each job of
  the run that is not green was canceled before its first step. Neither has a
  night whose machine was too loaded to judge, by the load average beside its
  rounds (scripts/bench-verdict.py): its only failed step is the one
  that NOT_JUDGED names. When every red
  run since the last green one is such a night, and TREE_CHECKS names a check
  that asks the same of a release pull request, that check passed on the tree
  of main's newest commit clears it, and the report says so. The night of the
  throughput measurement runs on a machine that is not always on, and the tag
  of 0.6.2 was refused for 5.5 hours over it. A night that failed in any other
  way, such as a measured regression, is never cleared so.
- A workflow in REPORTED is named when it is red and refuses nothing: no macOS
  file is published before the macOS tests passed on its tree (release.yml,
  `release-macos`), so a red night of them holds up no Linux release. The
  outside links (links.yml) say nothing of the code. Each opens an issue.
- A red workflow is named with the command that clears it, its run's address and
  the date it went red:
  the first failure after its newest green run, or "at or before" the
  oldest run in the window when no green run is in it.

Exit status: 0 when no scheduled workflow is red but one in REPORTED, 1 when one
is (each named on standard output), 2 for a usage error, 3 when the answer could not be had
(gh missing, an error answer, a read that took longer than READ_TIMEOUT_S,
output that is not the expected JSON, a workflows directory or a runs file
that cannot be read). The pre-push hook refuses a v* tag push on any status
but 0 and prints the report on any other push without refusing it.

--runs-file PATH reads the runs from PATH (GitHub's answer object, or a list
of its runs) instead of GitHub. --no-retry makes each read once, so an
offline push does not wait out gh-retry.py's retries.
"""

import importlib.util
import itertools
import json
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

DEFAULT_REPO = "NormB/sipnab"
USAGE = (
    "usage: scheduled-runs.py [--repo OWNER/NAME] [--branch NAME] [--workflows DIR] "
    "[--runs-file PATH] [--no-retry]"
)
ROOT = pathlib.Path(__file__).resolve().parent.parent
EVENTS = ("schedule", "workflow_dispatch")
# The job condition that keeps a job off every pull request.
NO_PULL_REQUEST = "if: github.event_name != 'pull_request'"
# The one that lets a release pull request run it and no other.
RELEASE_PULL_REQUEST = (
    "if: (github.event_name != 'pull_request' || startsWith(github.head_ref, 'release/')"
    " && github.event.pull_request.head.repo.full_name == github.repository)"
)
# What each job of a workflow with a `main-proof` job asks first
# (scripts/main-push-proof.py).
PROOF_GUARD = "!cancelled() && needs.main-proof.outputs.proven != 'true' && "
GREEN = frozenset({"success"})
RED = frozenset({"failure", "timed_out", "startup_failure"})
# What a night that did not finish ends in.
UNFINISHED = "cancelled"
# The check of a release pull request that asks what a workflow's night asks, by
# workflow file. bench.yml's is the ratio against the last release, measured on a
# hosted runner; the others are the gates of the same tiers of CI.
TREE_CHECKS = {
    "bench.yml": "Speed against the last release",
    "ci.yml": "CI success",
    "ci-full.yml": "CI full success",
}
# The step that fails, alone, when the machine of a night was too loaded to judge.
NOT_JUDGED = {"bench.yml": "Fail a night that was too loaded to judge"}
# Red here is reported and refuses no tag.
REPORTED = frozenset({"links.yml", "macos.yml"})
# The most seconds one gh read may take. gh sets no limit of its own.
READ_TIMEOUT_S = 30
PER_PAGE = 100
WINDOW_DAYS = 15
# The job that asks whether a pull request proved the tree of a push. It tests
# nothing, and no night starts it.
PROOF_JOB = "Main push proof ("
# What a run by hand has to be told so that it starts a job (`inputs.mode`).
INPUTS = {
    "clusterfuzzlite.yml": {"Batch fuzzing": "batch", "Corpus pruning": "prune", "Coverage report": "coverage"},
}


def _load_gh_retry():
    """scripts/gh-retry.py, the one rule for retrying a gh call."""
    path = pathlib.Path(__file__).resolve().parent / "gh-retry.py"
    spec = importlib.util.spec_from_file_location("gh_retry", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, mod)
    spec.loader.exec_module(mod)
    return mod


GH = _load_gh_retry()


class CannotCheck(Exception):
    """The runs or the workflows could not be read."""


@dataclass(frozen=True)
class Verdict:
    """What the runs say of one scheduled workflow."""

    path: str
    state: str  # "green", "red" or "none"
    url: str | None = None
    since: str | None = None
    since_exact: bool = True
    unfinished: bool = False
    # The red runs since the last green one, newest first, as GitHub gave them.
    streak: tuple = ()
    # The finished runs, newest first, back to the oldest red one of WINDOW_DAYS.
    history: tuple = ()
    # The jobs whose newest run failed (`by_job`).
    owed: tuple = ()
    cleared_by: str | None = None


_ON = re.compile(r"""^(on|"on"|'on')\s*:(.*)$""")
_KEY = re.compile(r"""^(-\s*)?["']?([A-Za-z_][\w-]*)["']?\s*(:|$)""")


def _uncommented(line):
    """LINE without a ` #` comment, for a line holding no quoted `#`."""
    if line.lstrip().startswith("#"):
        return ""
    cut = line.find(" #")
    return line if cut < 0 else line[:cut]


def scheduled(text):
    """Whether the workflow TEXT has a `schedule` trigger: a key `schedule`
    one level under the top-level `on:` key, an item `schedule` of a list
    under it, or `schedule` in a flow value written on the `on:` line."""
    lines = text.splitlines()
    for i, raw in enumerate(lines):
        m = _ON.match(_uncommented(raw).rstrip())
        if not m:
            continue
        inline = m.group(2).strip()
        if inline:
            return re.search(r"\bschedule\b", inline) is not None
        indent = None
        for raw_child in lines[i + 1 :]:
            line = _uncommented(raw_child).rstrip()
            if not line.strip():
                continue
            depth = len(line) - len(line.lstrip(" "))
            if depth == 0:
                return False
            if indent is None:
                indent = depth
            if depth != indent:
                continue
            key = _KEY.match(line.strip())
            if key and key.group(2) == "schedule":
                return True
        return False
    return False


def scheduled_workflows(directory):
    """`.github/workflows/<file>` for each scheduled workflow in DIRECTORY,
    sorted. CannotCheck when the directory cannot be read."""
    directory = pathlib.Path(directory)
    try:
        files = sorted(p for p in directory.iterdir() if p.suffix in (".yml", ".yaml") and p.is_file())
        return [f".github/workflows/{p.name}" for p in files if scheduled(p.read_text(encoding="utf-8"))]
    except (OSError, UnicodeDecodeError) as error:
        raise CannotCheck(f"cannot read the workflows in {directory}: {error}") from error


def _own_condition(line):
    """A job's `if:` LINE without the condition of the main push proof."""
    return line.strip().replace(PROOF_GUARD, "", 1).removesuffix(" }}").replace("if: ${{ ", "if: ", 1)


def skips_pull_requests(text):
    """Whether the workflow TEXT has a job that an ordinary pull request does
    not run: a job-level `if:` (four spaces in) that is NO_PULL_REQUEST or
    RELEASE_PULL_REQUEST and no more, the main push proof's condition aside."""
    return any(
        raw.startswith("    ")
        and not raw.startswith("     ")
        and _own_condition(_uncommented(raw)) in (NO_PULL_REQUEST, RELEASE_PULL_REQUEST)
        for raw in text.splitlines()
    )


def push_read_workflows(directory):
    """The scheduled workflows in DIRECTORY that start on a push and whose push
    runs count too, as
    `.github/workflows/<file>`, sorted. CannotCheck as scheduled_workflows."""
    directory = pathlib.Path(directory)
    try:
        return [
            path
            for path in scheduled_workflows(directory)
            if skips_pull_requests(text := (directory / path.rsplit("/", 1)[-1]).read_text(encoding="utf-8"))
            and re.search(r"(?m)^  push:", text)
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise CannotCheck(f"cannot read the workflows in {directory}: {error}") from error


def partial(directory):
    """The scheduled workflows in DIRECTORY whose runs do not all start the same
    jobs: a job-level `if:` names the schedule or an input. As
    `.github/workflows/<file>`, sorted."""
    directory = pathlib.Path(directory)
    try:
        return [
            path
            for path in scheduled_workflows(directory)
            if re.search(r"(?m)^    if:.*(schedule\b|\binputs\.)", (directory / path.rsplit("/", 1)[-1]).read_text(encoding="utf-8"))
        ]
    except (OSError, UnicodeDecodeError) as error:
        raise CannotCheck(f"cannot read the workflows in {directory}: {error}") from error


def _red(run):
    """Whether RUN counts as failed: a night that was cut short does."""
    return run.get("conclusion") in RED or run.get("conclusion") == UNFINISHED and run.get("event") == "schedule"


def _order(run):
    return (str(run.get("created_at") or ""), int(run.get("id") or 0))


def verdicts(workflows, runs, branch="main", push=()):
    """One Verdict for each path in WORKFLOWS, from RUNS (GitHub's run
    objects), reading only runs on BRANCH started by a schedule or by hand,
    and for a path in PUSH the red ones started by a push as well."""
    out = []
    for path in workflows:
        events = (*EVENTS, "push") if path in push else EVENTS
        own = sorted(
            (
                r
                for r in runs
                if str(r.get("path") or "").split("@", 1)[0] == path
                and r.get("head_branch") == branch
                and r.get("event") in events
                and r.get("status") == "completed"
                and (_red(r) or r.get("conclusion") in GREEN and r.get("event") != "push")
            ),
            key=_order,
            reverse=True,
        )
        if not own:
            out.append(Verdict(path, "none"))
            continue
        newest = own[0]
        oldest = (datetime.fromisoformat(newest["created_at"]) - timedelta(days=WINDOW_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        # A green push run decides nothing by itself, and what a job of it did counts.
        ended = own if path not in push else sorted(
            own + [r for r in runs if str(r.get("path") or "").split("@", 1)[0] == path and r.get("head_branch") == branch
                   and r.get("event") == "push" and r.get("conclusion") in GREEN], key=_order, reverse=True)
        reds = [i for i, r in enumerate(ended) if _red(r) and r["created_at"] >= oldest]
        history = tuple(ended[:reds[-1] + 1]) if reds else ()
        if newest.get("conclusion") in GREEN:
            out.append(Verdict(path, "green", newest.get("html_url"), history=history))
            continue
        streak = tuple(itertools.takewhile(_red, own))
        exact = len(streak) < len(own)
        since = str(streak[-1].get("created_at") or "")[:10]
        out.append(Verdict(path, "red", newest.get("html_url"), since, exact, newest.get("conclusion") == UNFINISHED,
                           streak, history))
    return out


def _load_proof():
    """scripts/main-push-proof.py, the one rule for a tree a pull request
    proved."""
    path = pathlib.Path(__file__).resolve().parent / "main-push-proof.py"
    spec = importlib.util.spec_from_file_location("main_push_proof", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, mod)
    spec.loader.exec_module(mod)
    return mod


def _jobs(repo, run_id, gh):
    """{job name: conclusion} of the newest attempt of a run; None when it
    cannot be read, when two jobs have one name, or when GitHub lists more
    jobs than one page holds."""
    rc, text = gh(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page={PER_PAGE}",
                  "{total: .total_count, jobs: [.jobs[] | [.name, .conclusion]]}")
    if rc != 0:
        return None
    answer = json.loads(text)
    jobs = dict(answer["jobs"])
    # Two jobs of one name could stand for each other.
    if not jobs or answer["total"] != len(jobs):
        return None
    return jobs


def by_job(repo, verdict, gh):
    """VERDICT of a `partial` workflow, judged by the newest run that started
    each job of its newest run. A job whose newest result is not `success` makes
    it red. A run whose jobs cannot be read makes it red too, but one that never
    had a job (a workflow file that does not parse): its later runs answer."""
    left, owed, runs = None, set(), []
    for run in verdict.history:
        jobs = _jobs(repo, run["id"], gh)
        if jobs is None and run.get("conclusion") == "startup_failure":
            continue
        if jobs is None:
            owed.add(f"the jobs of run {run['id']}, which could not be read")
            runs.append(run)
            break
        left = {job for job in jobs if not job.startswith(PROOF_JOB)} if left is None else left
        ran = {job for job in left if jobs.get(job, "skipped") != "skipped"}
        bad = {job for job in ran if jobs[job] != "success"}
        if bad:
            owed |= bad
            runs.append(run)
        left -= ran
        if not left:
            break
    if not owed:
        return verdict
    streak = tuple(sorted({r["id"]: r for r in (*verdict.streak, *runs)}.values(), key=_order, reverse=True))
    if verdict.state == "red":
        return replace(verdict, streak=streak, owed=tuple(sorted(owed)))
    return replace(verdict, state="red", url=runs[0].get("html_url"), since=str(runs[-1]["created_at"])[:10],
                   unfinished=runs[0].get("conclusion") == UNFINISHED, streak=streak, owed=tuple(sorted(owed)))


def judged_nothing(repo, run_id, name, gh):
    """Why the run of the workflow file NAME says nothing of the code, or None:
    each job that is not green or skipped was canceled before it had a step, or
    failed in the step that NOT_JUDGED names and in no other."""
    rc, text = gh(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page={PER_PAGE}",
                  "[.jobs[] | [.conclusion, (.steps | length), "
                  "[.steps[]? | select(.conclusion != \"success\" and .conclusion != \"skipped\") | .name]]]")
    if rc != 0:
        return None
    left = [job for job in json.loads(text) if job[0] not in ("success", "skipped")]
    if left and all(end == UNFINISHED and steps == 0 for end, steps, _bad in left):
        return "no runner took it"
    if left and name in NOT_JUDGED and all(end == "failure" and bad == [NOT_JUDGED[name]] for end, _steps, bad in left):
        return "its machine was too loaded to judge"
    return None


def cleared_by_tree(repo, branch, verdict, gh, proof=None):
    """What clears a VERDICT whose every red run judged nothing
    (`judged_nothing`), as text for the report, or None: the check TREE_CHECKS names, passed on
    BRANCH's newest commit or on the head of the merged pull request with the
    same tree."""
    name = verdict.path.rsplit("/", 1)[-1]
    check = TREE_CHECKS.get(name)
    if check is None:
        return None
    whys = [judged_nothing(repo, red["id"], name, gh) for red in verdict.streak]
    if not all(whys):
        return None
    rules = (proof or _load_proof())._proof
    rc, tip = gh(f"repos/{repo}/commits/{branch}", ".sha")
    if rc != 0:
        return None
    tip = tip.strip()
    heads = [(None, tip, True), *rules.read_pr_heads(repo, tip, gh)]
    for number, head, same_tree in heads:
        if same_tree and rules._unmet(rules.read_checks(repo, head, gh), [check]) == []:
            where = f"PR #{number}, {head[:9]}, the tree of {branch}" if number else f"{head[:9]}"
            return f"since {verdict.since}: {', '.join(sorted(set(whys)))}; `{check}` passed on {where}"
    return None


def cleared_by_pull(repo, branch, verdict, gh, proof=None):
    """What clears the red VERDICT, as text for the report, or None: the pull
    request that proves BRANCH's newest commit for this workflow, when its
    run is younger than each red run and passed every job they failed."""
    proof = proof or _load_proof()
    name = verdict.path.rsplit("/", 1)[-1]
    failed = set()
    for red in verdict.streak:
        jobs = _jobs(repo, red["id"], gh)
        if jobs is None:
            return None
        bad = {job for job, end in jobs.items() if end not in ("success", "skipped")}
        if not bad:
            # Red without a job that says why, such as a workflow file that
            # does not parse: no job of another run answers for it.
            return None
        failed |= bad
    rc, tip = gh(f"repos/{repo}/commits/{branch}", ".sha")
    if rc != 0 or not failed:
        return None
    pull = proof.proving_pull(repo, tip.strip(), name, gh)
    if pull is None:
        return None
    number, head = pull
    run = proof.newest_pull_run(proof.read_workflow_runs(repo, name, number, head, gh), head)
    if run is None:
        return None
    rc, created = gh(f"repos/{repo}/actions/runs/{run.id}", ".created_at")
    if rc != 0 or not created.strip() or any(created.strip() <= str(red["created_at"]) for red in verdict.streak):
        return None
    passed = _jobs(repo, run.id, gh)
    if passed is None or any(passed.get(job) != "success" for job in failed):
        return None
    return (f"cleared by PR #{number}, run {run.id} on {head[:9]}, the tree of {branch}: it passed "
            f"{', '.join(sorted(failed))}")


def clear_red(repo, branch, found, gh, proof=None):
    """FOUND with each red verdict that a pull request clears made green. An
    answer that cannot be read, of whatever kind, clears nothing."""
    out = []
    for v in found:
        why = None
        for clears in (cleared_by_pull, cleared_by_tree) if v.state == "red" else ():
            try:
                why = why or clears(repo, branch, v, gh, proof)
            except Exception:  # noqa: BLE001 -- the red stands, and the report names it
                pass
        out.append(v if why is None else replace(v, state="green", cleared_by=why))
    return out


def repair(verdict):
    """The command that clears a red VERDICT once its cause is gone."""
    name = verdict.path.rsplit("/", 1)[-1]
    modes = [mode for job, mode in INPUTS.get(name, {}).items() if job in verdict.owed]
    return f"gh workflow run {name} --ref main" + (f" -f mode={modes[0]}" if modes else "")


def report(found):
    """(exit status, lines) for the verdicts FOUND."""
    if not found:
        return 0, ["no workflow in .github/workflows runs on a schedule"]
    lines = []
    for v in found:
        name = v.path.rsplit("/", 1)[-1]
        if v.state == "red":
            when = v.since if v.since_exact else f"{v.since} (at or before)"
            cut = " (canceled before it finished: a time limit, or no runner)" if v.unfinished else ""
            no_gate = "; it refuses no tag" if name in REPORTED else ""
            owed = f"; no later run passed {', '.join(v.owed)}" if v.owed else ""
            lines.append(f"RED    {name}: red since {when}; newest run {v.url}{cut}{owed}{no_gate}; "
                         f"when the cause is gone: {repair(v)}")
        elif v.state == "green":
            lines.append(f"green  {name}: {v.url}" + (f" ({v.cleared_by})" if v.cleared_by else ""))
        else:
            lines.append(f"--     {name}: no finished run that counts on the branch in the newest {PER_PAGE}")
    refuses = any(v.state == "red" and v.path.rsplit("/", 1)[-1] not in REPORTED for v in found)
    return (1 if refuses else 0), lines


def _runs_of(answer, where):
    """The run list of one answer: GitHub's object or a bare list."""
    if isinstance(answer, list):
        return answer
    if isinstance(answer, dict) and isinstance(answer.get("workflow_runs"), list):
        return answer["workflow_runs"]
    raise CannotCheck(f"{where} holds no run list")


def fetch(repo, branch, *, push=(), runner=subprocess.run, delays=None, sleep=None):
    """The scheduled and manual runs of REPO on BRANCH, newest PER_PAGE of
    each, and the newest PER_PAGE push runs of each workflow path in PUSH,
    through gh-retry.py. DELAYS () makes each read once."""

    def bounded(argv, **kwargs):
        return runner(argv, timeout=READ_TIMEOUT_S, **kwargs)

    query = f"branch={branch}&per_page={PER_PAGE}"
    reads = [(event, f"repos/{repo}/actions/runs?{query}&event={event}") for event in EVENTS]
    for path in push:
        name = path.rsplit("/", 1)[-1]
        reads.append((f"{name} push", f"repos/{repo}/actions/workflows/{name}/runs?{query}&event=push"))
    runs = []
    for event, address in reads:
        args = ["api", address]
        try:
            extra = {} if sleep is None else {"sleep": sleep}
            text = GH.gh(args, read=True, delays=delays, runner=bounded, **extra)
        except GH.GhError as error:
            raise CannotCheck(f"could not read the {event} runs: {error.stderr or error}") from error
        except subprocess.TimeoutExpired as error:
            raise CannotCheck(f"could not read the {event} runs: no answer in {READ_TIMEOUT_S} s") from error
        except OSError as error:
            raise CannotCheck(f"could not read the {event} runs: cannot run gh: {error}") from error
        try:
            runs.extend(_runs_of(json.loads(text), f"gh's answer for the {event} runs"))
        except json.JSONDecodeError as error:
            raise CannotCheck(f"could not read the {event} runs: gh's answer is not JSON") from error
    return runs


def _arguments(argv):
    options = {"--repo": DEFAULT_REPO, "--branch": "main", "--workflows": None, "--runs-file": None}
    flags = {"--no-retry": False}
    given = set()
    k = 0
    while k < len(argv):
        a = argv[k]
        if a in flags:
            flags[a] = True
            k += 1
        elif a in options and a not in given and k + 1 < len(argv):
            options[a] = argv[k + 1]
            given.add(a)
            k += 2
        else:
            return None
    return options, flags


def main(argv, runner=subprocess.run):
    parsed = _arguments(argv)
    if parsed is None:
        print(USAGE, file=sys.stderr)
        return 2
    options, flags = parsed
    directory = pathlib.Path(options["--workflows"] or ROOT / ".github" / "workflows")
    try:
        workflows = scheduled_workflows(directory)
        push = push_read_workflows(directory)
        if options["--runs-file"] is not None:
            path = options["--runs-file"]
            try:
                runs = _runs_of(json.loads(pathlib.Path(path).read_text(encoding="utf-8")), path)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                raise CannotCheck(f"cannot read {path}: {error}") from error
        elif workflows:
            runs = fetch(
                options["--repo"], options["--branch"], push=push, runner=runner, delays=() if flags["--no-retry"] else None
            )
        else:
            runs = []
    except CannotCheck as why:
        print(f"scheduled-runs: could not check: {why}", file=sys.stderr)
        return 3
    found = verdicts(workflows, runs, options["--branch"], push)
    if options["--runs-file"] is None:

        def gh(path, jq=None, paginate=False):
            argv = ["gh", "api", path] + (["--paginate"] if paginate else []) + (["--jq", jq] if jq else [])
            done = runner(argv, capture_output=True, text=True, timeout=READ_TIMEOUT_S)
            return done.returncode, done.stdout if done.returncode == 0 else done.stderr

        some = partial(directory)
        found = [by_job(options["--repo"], v, gh) if v.path in some else v for v in found]
        found = clear_red(options["--repo"], options["--branch"], found, gh)
    status, lines = report(found)
    for line in lines:
        print(line)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
