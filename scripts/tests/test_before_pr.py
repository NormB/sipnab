# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""scripts/before-pr.py runs here what GitHub runs for a pull request."""

import os
import re

import pytest
from conftest import load

bp = load("before-pr")

FLOWS = bp.workflows()
KNOWN = bp.context("ci/some-branch", "a" * 40)
LOCAL = bp.here([])


def starts(flow, job):
    return bp.holds(FLOWS[flow]["jobs"][job].get("if"), {**KNOWN, "needs.test.result": "success"})


def test_every_job_that_a_pull_request_starts_is_listed():
    listed = {name: jobs for name, jobs in bp.JOBS.items()}
    assert set(listed) == {name for name, flow in FLOWS.items() if bp.for_pull_requests(flow)}
    for flow, jobs in listed.items():
        if isinstance(jobs, dict):
            assert set(jobs) == {job for job in FLOWS[flow]["jobs"] if starts(flow, job)}, flow


def test_each_job_that_does_not_run_here_has_a_reason():
    for jobs in bp.JOBS.values():
        for where in jobs.values() if isinstance(jobs, dict) else [jobs]:
            assert where == bp.HERE or where.startswith("only GitHub: "), where


@pytest.mark.parametrize("flow,name", LOCAL)
def test_it_can_read_every_step_that_it_runs(flow, name):
    job = FLOWS[flow]["jobs"][name]
    for case in bp.cases(job):
        known = {**KNOWN, **case, "secrets.GITHUB_TOKEN": "x"}
        for step in job["steps"]:
            bp.holds(step.get("if"), known)
            for text in (step.get("run", ""), *(step.get("env") or {}).values()):
                assert "${{" not in bp.fill(text, known)
            uses = step.get("uses", "./.github/actions/").split("@")[0]
            assert uses in bp.NOTHING | {"actions/upload-artifact"} or uses.startswith("./.github/actions/"), uses


@pytest.mark.parametrize("action", sorted(p.name for p in (bp.ROOT / ".github/actions").iterdir()))
def test_it_can_read_the_actions_of_this_repository(action):
    flow = bp.workflow_yaml.read((bp.ROOT / ".github/actions" / action / "action.yml").read_text())
    known = {**KNOWN, **{f"inputs.{name}": "" for name in flow.get("inputs") or {}}}
    for step in flow["runs"]["steps"] if f"./.github/actions/{action}" not in bp.NOTHING else []:
        bp.holds(step.get("if"), known)
        given = {} if step.get("uses", "").startswith("actions/") else step.get("with") or {}
        for text in (step.get("run", ""), *(step.get("env") or {}).values(), *given.values()):
            assert "${{" not in bp.fill(text, known)


def test_no_step_that_runs_here_installs_a_debian_package():
    for flow, name in LOCAL:
        for step in FLOWS[flow]["jobs"][name]["steps"]:
            assert not re.search(r"apt(-get)? +install", step.get("run", "")), (flow, name)


@pytest.mark.parametrize("expression,want", [
    ("matrix.group == 0", True), ("matrix.group != 0", False), ("!cancelled() && a.b == 'x'", True),
    ("a.b == 'y' || startsWith(a.b, 'x')", True), ("a.b == 'x' && 'full' || ''", "full"), ("'it''s'", "it's"),
    ("format('{0}/{1}', a.b, 'y')", "x/y"),
    ("needs.other.outputs.proven != 'true'", True), ("env.NOT_SET", ""),
])
def test_an_expression_has_the_value_that_github_gives_it(expression, want):
    assert bp.evaluate(expression, {"a.b": "x", "matrix.group": "0"}) == want


@pytest.mark.parametrize("expression", ["github.actor", "hashFiles('x')", "a[0]", "'open", "a.b =="])
def test_an_expression_that_it_does_not_know_is_refused(expression):
    with pytest.raises(bp.Refused):
        bp.evaluate(expression, {"a.b": "x"})


@pytest.mark.parametrize("condition,failed,want", [
    (None, False, True), (None, True, False), ("a.b == 'x'", True, False), ("${{ always() }}", True, True),
    ("failure()", True, True), ("failure()", False, False), ("success() || failure()", True, True),
])
def test_after_a_failure_only_the_steps_that_ask_for_it_run(condition, failed, want):
    assert bp.holds(condition, {"a.b": "x"}, failed) is want


def job(tmp_path):
    return bp.Job({"PATH": os.environ["PATH"]}, {}, tmp_path)


def test_a_step_hands_its_variables_path_and_outputs_to_the_next(tmp_path):
    (tmp_path / "bin").mkdir()
    tool = tmp_path / "bin/its-tool"
    tool.write_text("#!/bin/sh\necho tool\n")
    tool.chmod(0o755)
    one = job(tmp_path)
    assert one.run([
        {"id": "first", "run": f'echo "A=1" >> "$GITHUB_ENV"\necho "{tmp_path}/bin" >> "$GITHUB_PATH"\necho "o=2=3" >> "$GITHUB_OUTPUT"'},
        {"if": "env.A == '1'", "env": {"O": "${{ steps.first.outputs.o }}"},
         "run": f'test "$A$O$(its-tool)" = "12=3tool"\ntouch {tmp_path}/ran'},
    ])
    assert (tmp_path / "ran").exists()


def test_a_step_that_fails_fails_the_job_and_stops_the_steps_after_it(tmp_path):
    one = job(tmp_path)
    assert not one.run([{"run": f"false\ntouch {tmp_path}/no"}, {"run": f"touch {tmp_path}/no"},
                        {"if": "always()", "run": f"touch {tmp_path}/yes"}])
    assert (tmp_path / "yes").exists() and not (tmp_path / "no").exists()


@pytest.mark.parametrize("shell,want", [({}, True), ({"shell": "bash"}, False)])
def test_a_failure_in_a_pipe_counts_only_where_github_counts_it(tmp_path, shell, want):
    assert job(tmp_path).run([{"run": "false | true", **shell}]) is want


def demands(flow, name):
    """Each list of prerequisites that a job names, as the step holds it."""
    for step in FLOWS[flow]["jobs"][name]["steps"]:
        text = f'{step.get("run", "")} {(step.get("env") or {}).get(bp.DEMANDS, "")}'
        yield from re.findall(r"[\w-]+(?:,[\w-]+){5,}", text)


@pytest.mark.parametrize("lacks", [[], ["landlock"], ["git-dir"], ["landlock", "git-dir"]])
@pytest.mark.parametrize("flow,name", [("ci.yml", "test"), ("ci-extended.yml", "features")])
def test_the_suite_demands_all_but_what_is_absent(tmp_path, monkeypatch, flow, name, lacks):
    monkeypatch.setattr(bp, "absent", lambda: lacks)
    asked = list(demands(flow, name))
    assert asked and all({"landlock", "git-dir"} <= set(one.split(",")) for one in asked)
    for names in asked:
        said = tmp_path / "said"
        for step in ({"run": f'export {bp.DEMANDS}={names}\necho "${bp.DEMANDS}" > {said}'},
                     {"run": f'echo "${bp.DEMANDS}" > {said}', "env": {bp.DEMANDS: "${{ '0' == '0' && '" + names + "' || '' }}"}}):
            assert job(tmp_path).run([step])
            assert said.read_text().strip().split(",") == [one for one in names.split(",") if one not in lacks]


def test_a_linked_worktree_has_no_git_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(bp, "ROOT", tmp_path)
    (tmp_path / ".git").write_text("gitdir: elsewhere\n")
    assert "git-dir" in bp.absent()
    (tmp_path / ".git").unlink()
    (tmp_path / ".git").mkdir()
    assert "git-dir" not in bp.absent()


def test_a_step_that_may_fail_does_not_fail_the_job(tmp_path):
    assert job(tmp_path).run([{"run": "false", "continue-on-error": "true"}])


def test_an_action_that_it_does_not_know_fails_the_job(tmp_path):
    assert not job(tmp_path).run([{"uses": "someone/something@v1"}])


def test_a_tool_of_another_version_is_refused(tmp_path, monkeypatch):
    tool = tmp_path / "zola"
    tool.write_text("#!/bin/sh\necho zola 0.19.20\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    bp.on_path("zola", "0.19.20")
    with pytest.raises(bp.Refused):
        bp.on_path("zola", "0.19.2")


def test_the_shards_are_one_and_every_other_case_runs():
    assert [c["matrix.shard"] for c in bp.cases(FLOWS["ci.yml"]["jobs"]["test"])] == ["1"]
    assert [c["matrix.group"] for c in bp.cases(FLOWS["ci-extended.yml"]["jobs"]["features"])] == ["0", "1", "2", "3", "4"]


def test_what_a_job_leaves_is_gone_for_the_next_and_nothing_else_is(tmp_path, monkeypatch):
    bp.subprocess.run(["git", "init", "-q", tmp_path], check=True)
    for name in (".venv-mcp/lib/a.py", "notes/mine.txt", "src/.venv-x/b.py"):
        (tmp_path / name).parent.mkdir(parents=True)
        (tmp_path / name).write_text("x")
    (tmp_path / "test-output.txt").write_text("x")
    monkeypatch.setattr(bp, "ROOT", tmp_path)
    bp.clean()
    left = {str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file() and ".git" not in p.parts}
    assert left == {"notes/mine.txt", "src/.venv-x/b.py"}
    assert not (tmp_path / ".venv-mcp").exists()


def test_a_second_run_finds_nothing_of_the_first_but_the_pinned_archives(tmp_path):
    temp = tmp_path / "temp"
    for name in ("sipnab-pinned/go/go.tar.gz", "yang-exports/cli.json", "shards/all/shard.json", "summary.md"):
        (temp / name).parent.mkdir(parents=True, exist_ok=True)
        (temp / name).write_text("x")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept").write_text("x")
    (temp / "link").symlink_to(outside)
    bp.empty(temp)
    assert [str(p.relative_to(temp)) for p in temp.rglob("*") if p.is_file()] == ["sipnab-pinned/go/go.tar.gz"]
    assert sorted(p.name for p in temp.iterdir()) == ["sipnab-pinned"]
    assert (outside / "kept").exists()
    bp.empty(tmp_path / "new")
    assert (tmp_path / "new").is_dir()


def test_a_job_that_fails_fails_the_whole(monkeypatch, capsys):
    said = {"status": "", "merge-base": ""}
    monkeypatch.setattr(bp, "answer", lambda *c: said.get(c[1], "ci/x" if c[1] == "symbolic-ref" else "b" * 40))
    monkeypatch.setattr(bp.subprocess, "run", lambda *_, **__: bp.subprocess.CompletedProcess([], 0))
    monkeypatch.setattr(bp, "run_job", lambda flow, name, *_: name != "audit")
    # Not for real: this test runs inside the run whose directory it is.
    emptied = []
    monkeypatch.setattr(bp, "empty", emptied.append)
    assert bp.main([]) == 1
    assert emptied == [bp.ROOT / "target/before-pr"]
    assert "FAILED: audit\n" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["--push", "audit"], ["no-such-job"]])
def test_it_refuses_a_record_for_a_part_and_a_name_that_is_no_job(argv, capsys):
    assert bp.main(argv) == 2
    assert "before-pr: " in capsys.readouterr().err
