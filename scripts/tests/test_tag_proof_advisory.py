# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""An advisory workflow does not hold up the tag proof.

`Contract` (.github/workflows/contract.yml) goes red when a pull request breaks
a surface of the newest release. docs/stability.md says that this names the
change and does not block the merge. scripts/tag-push-proof.py counted the red
run on the pull request's head as "not green" all the same and threw the head
proof away, so a release with an intended breaking change waited for the whole
CI of main.

The rule is `advisory`: a run whose workflow FILE is in ADVISORY, from that
file's event, does not count in any state. Every other workflow still does, and
so does a check that main requires.
"""

import pathlib
import re

import pytest
from conftest import load
from test_tag_proof_skipped_by_design import C, H, REQ, gh_world, head_green, pending_own, run, tag_ci

tp = load("tag-push-proof")

REPO = pathlib.Path(__file__).resolve().parents[2]
CONTRACT = ".github/workflows/contract.yml"
STATES = [("completed", "failure"), ("completed", "cancelled"), ("completed", "skipped"),
          ("completed", "success"), ("in_progress", None), ("queued", None)]


def contract(status="completed", conclusion="failure", path=CONTRACT, event="pull_request", name="Contract"):
    return run(40, name, status=status, conclusion=conclusion, path=path, event=event)


def gather(head_runs, paths):
    gh, runs, asked = gh_world(pending_own(), head_runs, paths=paths)
    return tp.gather_tag_ci("o/r", C, gh, runs), [p for p in asked if "/actions/runs/" in p]


@pytest.mark.parametrize("status,conclusion", STATES)
def test_the_head_proves_the_commit_whatever_contract_says(status, conclusion):
    v = tag_ci({H: head_green() + [contract(status, conclusion)]})
    assert v.state == "head", v
    assert f"all {len(head_green())} workflow runs" in v.line, v.line


def test_github_names_the_file_of_the_red_run():
    v, asked = gather(head_green() + [contract(path=None)], {40: CONTRACT})
    assert v.state == "head", v
    assert asked == ["repos/o/r/actions/runs/40"], asked


@pytest.mark.parametrize("name", ["CI", "Quality", "CodeQL", "Pull request text"])
def test_every_other_red_workflow_still_refuses(name):
    red = run(50, name, conclusion="failure", path=".github/workflows/other.yml")
    v = tag_ci({H: head_green() + [contract(), red]})
    assert v.state == "not_green" and f"completed/failure/{name}" in v.line, v


def test_the_name_alone_excuses_nothing():
    other = ".github/workflows/ci.yml"
    assert tag_ci({H: head_green() + [contract(path=other)]}).state == "not_green"
    assert tag_ci({H: head_green() + [contract(event="push")]}).state == "not_green"
    for paths in ({40: other}, {}):
        v, _asked = gather(head_green() + [contract(path=None)], paths)
        assert v.state == "not_green", (paths, v)


def test_contract_alone_proves_nothing():
    assert "workflow runs none" in tag_ci({H: [contract(conclusion="success")]}).line


def test_a_required_contract_check_still_has_to_pass():
    checks = tp.Checks(runs=[(name, "t", "success") for name in REQ] + [("Contract", "t", "failure")], statuses=[])
    v = tp.tag_ci(C, pending_own(), True, [*REQ, "Contract"], [(822, H, True)], {H: checks},
                  {H: head_green() + [contract()]})
    assert v.state != "head" and "Contract" in v.line, v


def test_the_listed_workflow_says_that_it_is_advisory():
    assert list(tp.ADVISORY) == [CONTRACT], tp.ADVISORY
    for path, (event, name) in tp.ADVISORY.items():
        text = (REPO / path).read_text(encoding="utf-8")
        assert re.search(rf"^name: {re.escape(name)}$", text, re.M), path
        assert re.search(rf"^  {event}:", text, re.M), path
        assert "# Advisory: branch protection requires" in text, path
        assert "Branch protection does not require the\njob" in (REPO / "docs/stability.md").read_text(encoding="utf-8")
