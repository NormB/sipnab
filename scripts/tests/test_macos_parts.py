# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""macos-part.yml runs each job of macos.yml in a run of its own, and the same
tests: the parts are its jobs, and each starts the command its job starts."""

import os
import pathlib
import subprocess

import pytest
import workflow_yaml
from conftest import load

REPO = pathlib.Path(__file__).resolve().parents[2]
mr = load("mac-record")
tp = load("tag-push-proof")
TEXT = {n: (REPO / ".github/workflows" / f"{n}.yml").read_text(encoding="utf-8") for n in ("macos", "macos-part")}
FLOW = {n: workflow_yaml.read(t) for n, t in TEXT.items()}
PART = ".github/workflows/macos-part.yml"
PARTS = [line[12:] for line in TEXT["macos-part"].split("        options:\n")[1].split("\n\n")[0].splitlines()]


def job():
    jobs = FLOW["macos-part"]["jobs"]
    assert list(jobs) == ["part"], "one job in a run, or a part waits for another again"
    return jobs["part"]


def commands():
    """Job name of macos.yml -> the mac-check.sh command it runs."""
    found = {}
    for key, one in FLOW["macos"]["jobs"].items():
        runs = [s["run"] for s in one["steps"] if "mac-check.sh" in s.get("run", "")]
        if key == "report":
            continue
        assert len(runs) == 1, (key, runs)
        shards = one.get("strategy", {}).get("matrix", {}).get("shard", [None])
        for at, shard in enumerate(shards):
            name = one["name"].replace("${{ matrix.shard }}", str(shard))
            found[name] = (runs[0].replace("${{ strategy.job-index }}", str(at))
                           .replace("${{ strategy.job-total }}", str(len(shards))))
    return found


def start(tmp_path, part):
    """Run the step of PART with a mac-check.sh that says how it was called."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/mac-check.sh").write_text('echo "bash scripts/mac-check.sh $*"\n')
    step = job()["steps"][-1]
    assert step["env"] == {"PART": "${{ inputs.part }}"}, step
    return subprocess.run(["bash", "-c", step["run"]], cwd=tmp_path, env={**os.environ, "PART": part},
                          capture_output=True, text=True, check=False)


def test_the_parts_are_the_jobs_that_have_to_pass():
    assert sorted(PARTS) == sorted(mr.JOBS) == sorted(commands())
    assert job()["name"] == "${{ inputs.part }}", "the checks keep the names of macos.yml"


@pytest.mark.parametrize("part", PARTS)
def test_each_part_runs_the_command_of_its_job(part, tmp_path):
    done = start(tmp_path, part)
    assert (done.returncode, done.stdout.strip()) == (0, commands()[part]), done.stderr


def test_a_part_that_does_not_exist_is_red(tmp_path):
    assert start(tmp_path, "Test (macos-26, shard 3)").returncode != 0


def test_a_part_gets_the_runner_and_the_time_of_its_job_and_cannot_be_left_out():
    part = job()
    for key, one in FLOW["macos"]["jobs"].items():
        if key != "report":
            assert part["runs-on"] == one["runs-on"], key
            assert int(part["timeout-minutes"]) >= int(one["timeout-minutes"]), key
    assert FLOW["macos-part"]["env"] == FLOW["macos"]["env"], "the same warnings are errors"
    assert not {"if", "continue-on-error"} & (set(part) | set(part["steps"][-1]))


def runs(*ends, **other):
    return [tp.Run(**{"id": i, "name": "macOS part", "status": "completed", "conclusion": end, "event": "workflow_dispatch",
                      "head_sha": "a" * 40, "path": PART, **other}) for i, end in enumerate(ends)]


@pytest.mark.parametrize("ends,want", [
    (("success",) * 4, "green"),
    (("failure", "success", "success", "success"), "not_green"),
    (("success", "cancelled", "success", "success"), "not_green"),
])
def test_a_green_part_hides_no_red_one_from_the_tag(ends, want):
    assert PART in tp.EVERY_RUN_COUNTS and (REPO / PART).is_file()
    # Under any name, without a number, and when GitHub names no file.
    for other in ({}, {"name": "renamed"}, {"id": 0}, {"path": ""}):
        assert tp.runs_verdict(runs(*ends, **other), "a" * 40)[0] == want, other


@pytest.mark.parametrize("refused,code", [("", 0), ("Symbol", 1)])
def test_the_script_starts_every_part_and_says_which_it_could_not(tmp_path, refused, code):
    gh = tmp_path / "gh"
    gh.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$LOG"\ncase "$*" in *"part=$REFUSED"*) [ -z "$REFUSED" ] || exit 1;; esac\n')
    gh.chmod(0o755)
    log = tmp_path / "log"
    done = subprocess.run(["bash", str(REPO / "scripts/start-macos-parts.sh"), "release/1.2.3", "o/r"], capture_output=True, text=True,
                          env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "LOG": str(log), "REFUSED": refused}, check=False)
    assert done.returncode == code, done.stderr
    want = [f"workflow run macos-part.yml --repo o/r --ref release/1.2.3 -f part={p}" for p in PARTS]
    assert log.read_text().splitlines() == want, "one refusal keeps no other part back"
    assert (refused in done.stderr) if refused else not done.stderr
