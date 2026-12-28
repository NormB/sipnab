# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""workflow_yaml.py reads the forms the workflows use, and refuses others."""

import pathlib

import pytest
from workflow_yaml import WorkflowError, read

REPO = pathlib.Path(__file__).resolve().parents[2]

TEXT = """\
name: "A # b"   # a comment
on:
  schedule:
    # why
    - cron: '1 2 * * *'
  push:
    branches: [ "main", x ]
    paths: &p
      - 'a/**'
      - b.rs
  pull_request:
    paths: *p
jobs:
  one:
    if: ${{ github.ref == 'x' }}
    needs: [a,
            b]
    steps:
      - uses: x@1 # v1
        with: { k: v }
      - name: Run
        run: |
          echo "a: b" # kept
          if x; then

            y
          fi
"""


def test_the_forms_the_workflows_use():
    got = read(TEXT)
    assert got["name"] == "A # b"
    assert got["on"]["schedule"] == [{"cron": "1 2 * * *"}]
    assert got["on"]["push"] == {"branches": ["main", "x"], "paths": ["a/**", "b.rs"]}
    assert got["on"]["pull_request"]["paths"] == ["a/**", "b.rs"]
    one = got["jobs"]["one"]
    assert one["if"] == "${{ github.ref == 'x' }}" and one["needs"] == ["a", "b"]
    assert one["steps"][0] == {"uses": "x@1", "with": {"k": "v"}}
    assert one["steps"][1]["run"] == 'echo "a: b" # kept\nif x; then\n\n  y\nfi\n'


@pytest.mark.parametrize("text", ["a: 1\n   b: 2\n", "a: [x\n", "just words\n", "a:\n    b: 1\n  c: 2\n"])
def test_another_form_is_refused(text):
    with pytest.raises(WorkflowError):
        read(text)


@pytest.mark.parametrize("path", sorted((REPO / ".github/workflows").glob("*.yml")), ids=lambda p: p.name)
def test_every_workflow_has_a_trigger_and_jobs_with_a_runner(path):
    flow = read(path.read_text())
    assert flow["on"] and flow["jobs"]
    for name, job in flow["jobs"].items():
        # A job that calls a workflow has the runners and steps of that file.
        called = job.get("uses", "").removeprefix("./")
        assert (REPO / called).is_file() if called else "runs-on" in job and job["steps"], (path.name, name)
