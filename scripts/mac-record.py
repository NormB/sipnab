#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Did the macOS tests pass on the tree of a commit? The record, and who asks.

    mac-record.py run --on USER@HOST [--dir NAME] --record FILE [COMMIT]
    mac-record.py post --repo OWNER/NAME --record FILE COMMIT
    mac-record.py state --repo OWNER/NAME --sha COMMIT [--refuse-failed]

`run` tests COMMIT (default: HEAD) on a Mac over ssh, before its pull request
is opened: it pushes the commit and the tags into the directory NAME in the
account's home there, checks the commit out, runs `scripts/mac-check.sh all`
and copies the record back. That runs as an ordinary user and never uses root:
the record lists each test that did not run. The Mac is no GitHub runner: this
repository is public, and a runner would run what a pull request from outside
brings.

`post` writes the record to GitHub as the commit status STATUS on COMMIT, whose
tree must be the tree of the record. Only an account that may push to the
repository can write a status. It says `success` or `failure`, and its text
holds the tree, the time, the macOS version and how many tests did not run.

`state` is what release.yml asks before it publishes a release's macOS files.
It prints `passed`, `failed`, `github` or `none`, and writes `macos=...` to
GITHUB_OUTPUT.
THE RULE (`state_of`): the status on the commit itself decides; without one, the
status on the head of the merged pull request with the same tree
(scripts/tag-push-proof.py's head rule). Unless that says `failed`, a run of
macos.yml that passed on the commit itself makes it `github`, and so do the runs
of macos-part.yml, one for each job (`tested_on_github`).
After the Linux release:

- `none` starts all the macOS tests on GitHub, and so does an answer that cannot
  be read;
- `passed` starts only the tests that need root, which no record covers
  (`scripts/mac-check.sh root`), on the tagged tree;
- `github` starts nothing, and the macOS files are published: that was all
  the macOS tests, the ones that need root too;
- `failed` starts nothing, and no macOS file is published.

`state --refuse-failed` is asked before a tag publishes anything (release.yml,
docker.yml), and once more before the upload to crates.io, which cannot be taken
back: exit 1 for `failed`, and when the commit's statuses cannot be read. A
record that is missing stops nothing. It does not ask for the runs on GitHub,
which cannot refuse a tag. scripts/release-train.py asks the same of
the pull request before it lands it.

Exit 0 when it did what it was asked, and for `run` when the tests passed; 1
when they failed, or the record is not of COMMIT's tree; 2 for a usage error; 3
when the Mac could not run them: then there is no record, and GitHub tests.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys

SCRIPTS = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("tag_push_proof_for_mac_record", SCRIPTS / "tag-push-proof.py")
_proof = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _proof
_spec.loader.exec_module(_proof)

STATUS = _proof.MACOS_STATUS
RERUN = f"gh run rerun {os.environ.get('GITHUB_RUN_ID', '<run>')} --failed"
WORDS = {"success": "passed", "failure": "failed", "error": "failed"}
WORKFLOW = ".github/workflows/macos.yml"
# The same jobs, each in a run of its own.
PARTS = ".github/workflows/macos-part.yml"
# How a run counts: started in this repository, by someone who may push to it.
EVENTS = ("push", "workflow_dispatch")
# The jobs of WORKFLOW that test, and the parts of PARTS. A run can end green with one of them skipped.
JOBS = frozenset({"Check (macos-26)", "Test (macos-26, shard 1)", "Test (macos-26, shard 2)",
                  "Symbol split (aarch64-apple-darwin)"})


def runner(argv, **kwargs):
    return subprocess.run(argv, text=True, check=False, **kwargs)


def git(run, *args) -> str:
    done = run(["git", *args], capture_output=True)
    if done.returncode != 0:
        raise SystemExit(f"mac-record: git {' '.join(args)}: {done.stderr.strip()}")
    return done.stdout.strip()


def test_on(host: str, directory: str, commit: str, record: pathlib.Path, run=runner) -> int:
    """Run the tests of COMMIT on HOST and write RECORD."""
    there = shlex.quote(directory)
    # Beside the checkout: a file in it would be a change to it.
    kept = shlex.quote(directory + ".json")
    record.unlink(missing_ok=True)
    for argv in (
        ["ssh", host, f"rm -f {kept} && git init --quiet {there}"],
        ["git", "push", "--quiet", "--force", "--tags", f"{host}:{directory}", f"{commit}:refs/heads/mac-check"],
        ["ssh", host, f"cd {there} && git checkout --quiet --force --detach {commit}"],
    ):
        if run(argv).returncode != 0:
            print(f"mac-record: {' '.join(argv)} failed", file=sys.stderr)
            return 3
    # A login shell: cargo and brew are on the account's PATH, not on ssh's.
    inner = f"cd {there} && scripts/mac-check.sh all ../{kept}"
    tested = run(["ssh", host, f"$SHELL -lc {shlex.quote(inner)}"]).returncode
    got = run(["ssh", host, f"cat {kept}"], capture_output=True)
    if got.returncode != 0:
        print(f"mac-record: no record, exit status {tested}; GitHub tests this release", file=sys.stderr)
        return 3
    record.write_text(got.stdout, encoding="utf-8")
    print(got.stdout, end="")
    return 0 if json.loads(got.stdout)["result"] == "passed" else 1


def status_of(record: dict, tree: str) -> dict:
    """The commit status for RECORD; ValueError when it is not one of TREE."""
    if record.get("tree") != tree:
        raise ValueError(f"the record is of the tree {record.get('tree')}, and the commit has {tree}")
    if record.get("result") not in ("passed", "failed"):
        raise ValueError(f"the record has the result {record.get('result')!r}")
    text = f"tree {tree}, {record['date']}, macOS {record['macos']}"
    text += f", tests not run: {len(record['not_run'])}"
    failed = [part for part, end in record["parts"].items() if end == "failed"]
    if failed:
        text += f", failed: {' '.join(failed)}"
    # GitHub keeps 140 characters.
    return {"context": STATUS, "state": "success" if record["result"] == "passed" else "failure",
            "description": text[:140]}


def post(repo: str, commit: str, record: pathlib.Path, run=runner) -> int:
    try:
        status = status_of(json.loads(record.read_text(encoding="utf-8")), git(run, "rev-parse", f"{commit}^{{tree}}"))
    except (OSError, ValueError, KeyError) as e:
        print(f"mac-record: not posted: {e}", file=sys.stderr)
        return 1
    argv = ["gh", "api", "--method", "POST", f"repos/{repo}/statuses/{commit}", "--silent"]
    for key, value in status.items():
        argv += ["-f", f"{key}={value}"]
    if run(argv).returncode != 0:
        return 1
    print(f"{STATUS} on {commit}: {status['state']}, {status['description']}")
    return 0


def state_of(own, heads: list, head_checks: dict) -> str:
    """`passed`, `failed` or `none`. `own` is the commit's Checks and
    `head_checks` maps a pull request head to its Checks; None is unreadable."""
    for checks in [own, *(head_checks.get(h) for _n, h, same_tree in heads if same_tree)]:
        for context, state in checks.statuses if checks else []:
            if context == STATUS and state in WORDS:
                return WORDS[state]
    return "none"


def state(repo: str, commit: str, gh) -> str:
    own = _proof.read_checks(repo, commit, gh)
    heads = _proof.read_pr_heads(repo, commit, gh)
    return state_of(own, heads, {h: _proof.read_checks(repo, h, gh) for _n, h, same_tree in heads if same_tree})


def _runs_of(repo: str, commit: str, workflow: str, gh):
    """The runs of the file WORKFLOW on COMMIT as (number, facts); None when
    they cannot be read."""
    rc, out = gh(
        f"repos/{repo}/actions/workflows/{workflow.rsplit('/', 1)[1]}/runs?head_sha={commit}&per_page=100",
        ".workflow_runs[] | [.id, .head_sha, .path, .repository.full_name, .head_repository.full_name, "
        ".event, .status, .conclusion] | map(tostring) | @tsv",
        True,
    )
    rows = [line.split("\t") for line in out.splitlines() if line.strip()] if rc == 0 else None
    if rows is None or any(len(row) != 8 or not row[0].isdigit() for row in rows):
        return None
    return [(int(row[0]), row[1:]) for row in rows]


def tested_on_github(repo: str, commit: str, gh) -> bool:
    """Whether the macOS tests passed on COMMIT itself: the newest run of
    WORKFLOW, if there is one, and every run of PARTS, and between them each job
    of JOBS. Anything else is False, and so is an answer that cannot be read:
    then all the tests run."""
    whole, parts = (_runs_of(repo, commit, path, gh) for path in (WORKFLOW, PARTS))
    if whole is None or parts is None:
        return False
    ends = {}
    for path, (number, facts) in [(WORKFLOW, r) for r in sorted(whole)[-1:]] + [(PARTS, r) for r in parts]:
        if facts not in [[commit, path, repo, repo, event, "completed", "success"] for event in EVENTS]:
            return False
        rc, out = gh(
            f"repos/{repo}/actions/runs/{number}/jobs?filter=latest&per_page=100",
            ".jobs[] | [.name, .head_sha, .conclusion] | map(tostring) | @tsv",
            True,
        )
        if rc != 0:
            return False
        for line in out.splitlines():
            name, _, end = line.partition("\t")
            ends.setdefault(name, set()).add(end)
    return all(ends.get(name) == {f"{commit}\tsuccess"} for name in JOBS)


def main(argv=None, run=runner, gh=None) -> int:
    p = argparse.ArgumentParser(prog="mac-record.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--on", required=True)
    r.add_argument("--dir", default="sipnab-mac-check")
    r.add_argument("--record", required=True, type=pathlib.Path)
    r.add_argument("commit", nargs="?", default="HEAD")
    w = sub.add_parser("post")
    w.add_argument("--repo", required=True)
    w.add_argument("--record", required=True, type=pathlib.Path)
    w.add_argument("commit")
    s = sub.add_parser("state")
    s.add_argument("--repo", required=True)
    s.add_argument("--sha", required=True)
    s.add_argument("--refuse-failed", action="store_true")
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 2
    if a.cmd == "run" and not re.fullmatch(r"[A-Za-z0-9._-]+", a.dir):
        print("mac-record: --dir is a name in the account's home there", file=sys.stderr)
        return 2
    if a.cmd == "state":
        gh = gh or _proof.gh_api
        if a.refuse_failed and _proof.read_checks(a.repo, a.sha, gh) is None:
            print("::error::the statuses of this commit could not be read, so nothing says that its macOS tests did "
                  "not fail. " + RERUN)
            return 1
        said = state(a.repo, a.sha, gh)
        if not a.refuse_failed and said != "failed" and tested_on_github(a.repo, a.sha, gh):
            said = "github"
        print(said)
        output = os.environ.get("GITHUB_OUTPUT")
        if output:
            with open(output, "a", encoding="utf-8") as f:
                f.write(f"macos={said}\n")
        if a.refuse_failed and said == "failed":
            print("::error::the macOS tests failed on this tree, and it is not published. "
                  "A fault of the code: release the next version. A fault of the Mac: test again, post the record "
                  "(scripts/mac-record.py), then: " + RERUN)
            return 1
        return 0
    commit = git(run, "rev-parse", f"{a.commit}^{{commit}}")
    if a.cmd == "run":
        return test_on(a.on, a.dir, commit, a.record, run)
    return post(a.repo, commit, a.record, run)


if __name__ == "__main__":
    sys.exit(main())
