# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""scripts/release-train.py: a red advisory workflow does not stop the train.

The train counted every failed check as `ci-failed`, `Contract` too, which
docs/stability.md calls advisory. A release that breaks a surface on purpose
could not land. The rule is the tag proof's own (`advisory` in
scripts/tag-push-proof.py), on the run's workflow file and event as GitHub
names them.
"""

import json

import pytest
from conftest import load
from test_release_train import T0
from test_release_train_not_acquired import cfg, item, passed, rollup_world  # noqa: F401

rt = load("release-train")

RUN_ID = 777
CONTRACT = {"path": ".github/workflows/contract.yml", "event": "pull_request", "status": "completed",
            "conclusion": "failure"}


def contract(**kw):
    url = f"https://github.com/NormB/sipnab/actions/runs/{RUN_ID}/job/1"
    return item(**{"name": "Contract", "workflow": "Contract", "conclusion": "FAILURE", "url": url, **kw})


def facts(cfg, items, answer=CONTRACT, rc=0):
    world, asked = rollup_world(items), []

    def call(argv, timeout):
        if argv[:3] == ["gh", "api", f"repos/NormB/sipnab/actions/runs/{RUN_ID}"]:
            asked.append(argv[2])
            return rt.Result(rc, json.dumps(answer))
        return world(argv, timeout)

    return rt.read_facts(cfg, call, T0), asked


def test_a_red_contract_check_is_not_ci_failed(cfg):
    f, asked = facts(cfg, [contract(), passed()])
    assert (f.failed, f.pending, len(asked)) == ((), 0, 1), (f, asked)
    assert rt.stage_of(f) != "ci-failed", rt.stage_of(f)


def test_another_failed_check_beside_it_still_stops_the_train(cfg):
    f, _ = facts(cfg, [contract(), item(name="Quality", workflow="Quality", conclusion="FAILURE")])
    assert f.failed == ("Quality",) and rt.stage_of(f) == "ci-failed", f


@pytest.mark.parametrize("change", [{"path": ".github/workflows/ci.yml"}, {"event": "push"}, {"path": None}])
def test_the_name_alone_excuses_nothing(cfg, change):
    f, _ = facts(cfg, [contract(), passed()], {**CONTRACT, **change})
    assert f.failed == ("Contract",), f


def test_a_run_that_cannot_be_read_is_a_failed_read(cfg):
    with pytest.raises(rt.ReadError):
        facts(cfg, [contract(), passed()], rc=1)


def test_a_contract_check_still_running_is_waited_for(cfg):
    f, asked = facts(cfg, [contract(status="IN_PROGRESS", conclusion=""), passed()])
    assert f.pending == 1 and asked == [], (f, asked)


def test_the_rule_is_the_tag_proofs_own():
    text = (rt.SCRIPTS / "release-train.py").read_text(encoding="utf-8")
    assert "contract.yml" not in text, "the workflow is named in tag-push-proof.py alone"
