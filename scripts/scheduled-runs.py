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
  scripts/main-push-proof.py; ci.yml's macOS jobs since 2026-12-14) has its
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
- A red night is also cleared by the pull request that made main's newest
  commit, when scripts/main-push-proof.py proves that commit for the workflow
  (this repository, the pull request's branch, the same tree) and its run is
  younger than the red one. That run has to have passed every job that failed
  in the red runs, by name: an ordinary pull request runs no macOS job, so it
  clears no macOS night. Without this a release whose own macOS jobs had
  passed on the very tree of main waited for them to run there again (0.6.1).
  Whatever cannot be read clears nothing.
- A red workflow is named with its run's address and the date it went red:
  the first failure after its newest green run, or "at or before" the
  oldest run in the window when no green run is in it.

Exit status: 0 when no scheduled workflow is red, 1 when one is (each named
on standard output), 2 for a usage error, 3 when the answer could not be had
(gh missing, an error answer, a read that took longer than READ_TIMEOUT_S,
output that is not the expected JSON, a workflows directory or a runs file
that cannot be read). The pre-push hook refuses a v* tag push on any status
but 0 and prints the report on any other push without refusing it.

--runs-file PATH reads the runs from PATH (GitHub's answer object, or a list
of its runs) instead of GitHub. --no-retry makes each read once, so an
offline push does not wait out gh-retry.py's retries.
"""

import importlib.util
import json
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass, replace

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
# The most seconds one gh read may take. gh sets no limit of its own.
READ_TIMEOUT_S = 30
PER_PAGE = 100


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
        if newest.get("conclusion") in GREEN:
            out.append(Verdict(path, "green", newest.get("html_url")))
            continue
        streak = []
        for r in own:
            if not _red(r):
                break
            streak.append(r)
        exact = len(streak) < len(own)
        since = str(streak[-1].get("created_at") or "")[:10]
        out.append(Verdict(path, "red", newest.get("html_url"), since, exact, newest.get("conclusion") == UNFINISHED,
                           tuple(streak)))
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
        if v.state == "red":
            try:
                why = cleared_by_pull(repo, branch, v, gh, proof)
            except Exception:  # noqa: BLE001 -- the red stands, and the report names it
                why = None
        out.append(v if why is None else replace(v, state="green", cleared_by=why))
    return out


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
            lines.append(f"RED    {name}: red since {when}; newest run {v.url}{cut}")
        elif v.state == "green":
            lines.append(f"green  {name}: {v.url}" + (f" ({v.cleared_by})" if v.cleared_by else ""))
        else:
            lines.append(f"--     {name}: no finished run that counts on the branch in the newest {PER_PAGE}")
    return (1 if any(v.state == "red" for v in found) else 0), lines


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

        found = clear_red(options["--repo"], options["--branch"], found, gh)
    status, lines = report(found)
    for line in lines:
        print(line)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
