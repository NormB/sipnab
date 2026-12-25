# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""The scripts of release.yml's steps after the build, run with a `gh` that
answers from files: wait-for-release.sh, advertise-site.sh and
record-release-size.sh."""

import os
import pathlib
import subprocess

import pytest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]


def run(tmp_path, gh, script, *args, **env):
    """`script` with `gh`, a shell body that sees its arguments in "$*"."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "gh"
    fake.write_text(f'#!/usr/bin/env bash\necho "$*" >> "{tmp_path}/asked"\n{gh}\n')
    fake.chmod(0o755)
    r = subprocess.run(
        ["bash", str(SCRIPTS / script), *args], capture_output=True, text=True, cwd=tmp_path, timeout=60,
        env={"PATH": f"{bin_dir}:{os.environ['PATH']}", "GITHUB_REPOSITORY": "o/r", "RELEASE_POLL_SECS": "0",
             "ADVERTISE_POLL_SECS": "0", "HOME": str(tmp_path), **env})
    asked = tmp_path / "asked"
    return r, asked.read_text() if asked.exists() else ""


CREATED = "2026-01-02T09:00:00Z"


@pytest.mark.parametrize("published,code", [
    ("2026-01-02T08:59:59Z", 1), ("2025-12-31T23:59:59Z", 1), (CREATED, 0), ("2026-01-02T09:07:00Z", 0), ("2026-01-05T00:00:00Z", 0),
])
def test_only_a_release_this_run_published_lets_the_upload_go(tmp_path, published, code):
    # An older one is that of an earlier run, whose tag was moved since. The
    # last row is a re-run of the job alone, days after the release.
    r, asked = run(tmp_path, f'echo "false {published}"', "wait-for-release.sh", "v1.2.3", "30", CREATED)
    assert r.returncode == code and asked.count("release view") == 1, r
    assert code == 0 or "an earlier run" in r.stdout, r


def test_the_wait_ends_when_the_release_is_published(tmp_path):
    # Not there, then a draft, then published.
    gh = 'n=$(wc -l < asked); case $n in 1) exit 1 ;; 2) echo "true null" ;; *) echo "false 2026-01-02T10:00:00Z" ;; esac'
    r, asked = run(tmp_path, gh, "wait-for-release.sh", "v1.2.3", "30", CREATED)
    assert r.returncode == 0 and asked.count("release view v1.2.3") == 3, r


@pytest.mark.parametrize("gh", ["exit 1", "echo true null", "echo '<html>'", "echo false null"])
def test_a_release_that_never_comes_stops_the_upload(tmp_path, gh):
    r, _ = run(tmp_path, gh, "wait-for-release.sh", "v1.2.3", "0", CREATED)
    assert r.returncode == 1 and "nothing was uploaded" in r.stdout, r


WATCHED = 'case "$*" in "run list"*) echo 77 ;; "run watch"*) exit {} ;; esac'


def test_the_site_deploy_is_started_on_main_and_waited_for(tmp_path):
    r, asked = run(tmp_path, WATCHED.format(0), "advertise-site.sh", "1.2.3")
    assert r.returncode == 0, r
    assert "workflow run pages.yml --repo o/r --ref main -f expect=1.2.3" in asked and "run watch 77" in asked, asked


@pytest.mark.parametrize("gh,why", [(WATCHED.format(1), "run 77 failed"), ("true", "no workflow_dispatch run"), ("exit 1", "")])
def test_a_site_that_is_not_deployed_fails_the_step(tmp_path, gh, why):
    r, _ = run(tmp_path, gh, "advertise-site.sh", "1.2.3")
    assert r.returncode == 1 and why in r.stdout, r


def test_a_size_that_cannot_be_read_leaves_no_record(tmp_path):
    for gh in ("exit 1", "true"):
        r, _ = run(tmp_path, gh, "record-release-size.sh", "1.2.3", "out")
        assert r.returncode != 0 and not (tmp_path / "out").exists(), r


@pytest.mark.parametrize("script,args", [
    ("wait-for-release.sh", ["1.2.3", "5", CREATED]), ("wait-for-release.sh", ["v1.2.3", "5"]),
    ("wait-for-release.sh", ["v1.2.3", "x", CREATED]), ("wait-for-release.sh", ["v1.2.3", "5", ""]),
    ("wait-for-release.sh", ["v1.2.3-beta", "5", CREATED]),
    ("advertise-site.sh", []), ("advertise-site.sh", ["v1.2.3"]), ("record-release-size.sh", ["1.2.3"]),
])
def test_a_wrong_command_line_asks_github_nothing(tmp_path, script, args):
    r, asked = run(tmp_path, "true", script, *args)
    assert r.returncode == 2 and asked == "", r
