# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""scripts/release-train.py: a canceled check that a later run replaced is no failure.

On the 0.5.303 release an edit of the pull request beside a push started a
workflow twice. Its concurrency group canceled the first run, the second waited
for a runner, and the train stopped at ci-failed.
"""

import pytest
from conftest import load
from test_release_train import MIN, T0, iso

rt = load("release-train")

# GitHub's own conclusion value, in its spelling.
GONE = "cancelled".upper()


def check(conclusion, since=T0, name="DCO", workflow="DCO"):
    return {"name": name, "workflowName": workflow, "startedAt": iso(since), "conclusion": conclusion,
            "status": "COMPLETED" if conclusion else "QUEUED"}


@pytest.mark.parametrize("later", ["", "SUCCESS", "FAILURE"])
def test_a_canceled_check_gives_way_to_the_later_run(later):
    new = check(later, T0 + MIN)
    assert rt.without_superseded([check(GONE), new]) == [new]
    assert rt.without_superseded([new, check(GONE)]) == [new]


@pytest.mark.parametrize("items", [
    [check(GONE)],
    [check("SUCCESS"), check(GONE, T0 + MIN)],
    [check("FAILURE"), check("SUCCESS", T0 + MIN)],
    [check(GONE), check("SUCCESS", T0 + MIN, name="Other")],
    [check(GONE), check("SUCCESS", T0 + MIN, workflow="Other")],
], ids=["alone", "the later one", "a failure", "another name", "another workflow"])
def test_every_other_check_stays(items):
    assert rt.without_superseded(items) == items
