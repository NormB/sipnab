# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""The macOS tests run on a Mac of the maintainer's, and a commit status says so
(scripts/mac-record.py, scripts/mac-check.sh, scripts/report-issue.sh)."""

import json
import os
import pathlib
import re
import shutil
import subprocess

import pytest
import workflow_yaml
from conftest import load

mr = load("mac-record")

REPO = pathlib.Path(__file__).resolve().parents[2]
C, H, TREE = "c" * 40, "8" * 40, "e" * 40
RECORD = {"commit": H, "tree": TREE, "date": "2026-12-27T20:00:00Z", "macos": "26.1", "result": "passed",
          "parts": {"check": "passed", "test": "passed", "symbol-split": "passed", "root": "not run"},
          "not_run": [{"test": "privilege_drop_test drops_root", "needs": "sudo"}]}
FAILED = {**RECORD, "result": "failed", "parts": {**dict.fromkeys(("check", "test", "symbol-split"), "failed"), "root": "not run"}}


def said(*statuses):
    return mr._proof.Checks(runs=[], statuses=list(statuses))


@pytest.mark.parametrize("own,head,want", [
    ([(mr.STATUS, "success")], [], "passed"),
    ([(mr.STATUS, "failure")], [(mr.STATUS, "success")], "failed"),
    ([], [(mr.STATUS, "success")], "passed"),
    ([], [(mr.STATUS, "error")], "failed"),
    ([(mr.STATUS, "pending")], [], "none"),
    ([("other", "success")], [("license/cla", "success")], "none"),
])
def test_the_status_on_the_commit_decides_and_then_the_heads(own, head, want):
    assert mr.state_of(said(*own), [(9, H, True)], {H: said(*head)}) == want


def test_a_head_with_another_tree_and_an_unreadable_answer_say_nothing():
    assert mr.state_of(None, [(9, H, False)], {H: said((mr.STATUS, "success"))}) == "none"
    assert mr.state_of(None, [(9, H, True)], {H: None}) == "none"


def github(record="success", broken=""):
    """`gh api` with RECORD as the commit's status."""
    def gh(path, jq=None, paginate=False):
        if broken and broken in path:
            return 1, "HTTP 502"
        if path.split("?")[0].endswith("/status"):
            return 0, f"{mr.STATUS}\t{record}\n" if record else ""
        return 0, ""
    return gh


@pytest.mark.parametrize("gh,code,says", [
    (github("success"), 0, ""),
    (github(""), 0, ""),
    (github("failure"), 1, "release the next version"),
    (github(broken="/status"), 1, "could not be read"),
])
def test_only_a_failed_or_unreadable_record_stops_a_release(gh, code, says, capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    assert mr.main(["state", "--repo", "o/r", "--sha", C, "--refuse-failed"], gh=gh) == code
    out = capsys.readouterr().out
    assert says in out and ("--failed" in out) == bool(code)
    assert mr.main(["state", "--repo", "o/r", "--sha", C], gh=gh) == 0, "the macOS jobs ask without it"


def test_each_state_starts_its_jobs_and_both_halves_have_to_be_green():
    jobs = mr_flow("release.yml")
    assert "outputs.macos == 'passed'" in jobs["macos-root"]["if"]
    assert "outputs.macos == 'none'" in jobs["macos-tests"]["if"]
    assert ("(needs.macos-record.outputs.macos == 'github' || needs.macos-record.outputs.macos == 'passed' && needs.macos-root.result == 'success' || "
            "needs.macos-tests.result == 'success')") in jobs["release-macos"]["if"]
    assert jobs["macos-root"]["steps"][-1]["run"] == "bash scripts/mac-check.sh root"
    steps = [s.get("name") for s in jobs["crates-io"]["steps"]]
    at = steps.index("Refuse a tree whose macOS tests failed")
    assert steps[at - 1] == "Wait for the GitHub release" and steps[at + 1] == "Authenticate with crates.io"


RUN = [7, C, mr.WORKFLOW, "o/r", "o/r", "workflow_dispatch", "completed", "success"]
PASSED = {name: (C, "success") for name in mr.JOBS}
FOUR = [(name, "success", {}) for name in sorted(mr.JOBS)]


def actions(runs=(RUN,), jobs=None, record="", broken="", parts=()):
    """`gh api` with RUNS of macos.yml, the JOBS of run 7, RECORD, and PARTS:
    (job, its end, the facts that differ) for each run of macos-part.yml."""
    def gh(path, jq=None, paginate=False):
        if broken and broken in path:
            return 1, "HTTP 502"
        if "/workflows/macos.yml/runs?" in path:
            return 0, "".join("\t".join(map(str, r)) + "\n" for r in runs)
        if "/workflows/macos-part.yml/runs?" in path:
            return 0, "".join("\t".join(map(str, {**dict(enumerate(RUN)), 0: 100 + i, 2: mr.PARTS, 7: end, **other}.values())) + "\n"
                              for i, (_, end, other) in enumerate(parts))
        if (at := re.search(r"/actions/runs/10(\d)/jobs", path)):
            name, end, other = parts[int(at[1])]
            return 0, f"{name}\t{other.get(1, C)}\t{end}\n"
        if "/actions/runs/7/jobs" in path:
            return 0, "".join(f"{n}\t{sha}\t{end}\n" for n, (sha, end) in (PASSED if jobs is None else jobs).items())
        return github(record)(path, jq, paginate)
    return gh


def run_with(at, value):
    return [value if i == at else v for i, v in enumerate(RUN)]


@pytest.mark.parametrize("gh,want", [
    (actions(), "github"),
    (actions([run_with(5, "push")]), "github"),
    (actions(record="success"), "github"),
    (actions(record="failure"), "failed"),
    # Another commit, workflow or repository, a fork, another event, not green.
    *((actions([run_with(at, value)]), "none") for at, value in (
        (1, H), (2, ".github/workflows/other.yml"), (3, "x/r"), (4, "x/r"), (5, "pull_request"), (5, "schedule"),
        (6, "in_progress"), (7, "failure"), (7, "null"))),
    # The newest run decides, whatever the order of the answer.
    (actions([RUN, [8, *RUN[1:7], "failure"]]), "none"),
    (actions([[6, *RUN[1:7], "failure"], RUN]), "github"),
    (actions([]), "none"),
    (actions([["not", "a run"]]), "none"),
    *((actions(jobs={**PASSED, name: (C, "skipped")}), "none") for name in sorted(mr.JOBS)),
    (actions(jobs={**PASSED, "Check (macos-26)": (H, "success")}), "none"),
    (actions(jobs=dict(list(PASSED.items())[1:])), "none"),
    (actions(broken="/workflows/macos.yml/runs"), "none"),
    (actions(broken="/actions/runs/7/jobs"), "none"),
    (actions(record="success", broken="/actions/"), "passed"),
    # Each job in a run of its own, macos-part.yml.
    (actions([], parts=FOUR), "github"),
    (actions([], parts=FOUR, record="failure"), "failed"),
    *((actions([], parts=FOUR[:i] + FOUR[i + 1:]), "none") for i in range(4)),
    *((actions([], parts=[*FOUR[:i], (FOUR[i][0], end, {}), *FOUR[i + 1:]]), "none") for i in range(4)
      for end in ("failure", "cancelled", "skipped", "null")),
    (actions([], parts=[*FOUR[:3], (FOUR[3][0], "success", {1: H})]), "none"),
    (actions([], parts=[*FOUR[:3], (FOUR[3][0], "success", {5: "pull_request"})]), "none"),
    (actions([], parts=[*FOUR[:3], (FOUR[3][0], "success", {6: "in_progress"})]), "none"),
    # Every run counts: a green part hides no red one, before or after it.
    (actions([], parts=[(FOUR[0][0], "failure", {}), *FOUR]), "none"),
    (actions([], parts=[*FOUR, (FOUR[0][0], "failure", {})]), "none"),
    (actions(parts=[(FOUR[0][0], "failure", {})]), "none"),
    (actions([run_with(7, "failure")], parts=FOUR), "none"),
    (actions(parts=FOUR), "github"),
    (actions([], parts=FOUR, broken="/workflows/macos-part.yml/runs"), "none"),
    (actions([], parts=FOUR, broken="/actions/runs/102/jobs"), "none"),
])
def test_a_green_run_of_the_same_commit_counts_and_nothing_else_does(gh, want, capsys, monkeypatch, tmp_path):
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    assert mr.main(["state", "--repo", "o/r", "--sha", C], gh=gh) == 0
    assert capsys.readouterr().out.strip() == want and output.read_text() == f"macos={want}\n"


def test_the_look_before_a_tag_publishes_does_not_ask_for_the_run(capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    assert mr.main(["state", "--repo", "o/r", "--sha", C, "--refuse-failed"], gh=actions()) == 0
    assert capsys.readouterr().out.strip() == "none"


def test_the_jobs_that_have_to_pass_are_the_test_jobs_of_the_workflow():
    names = set()
    for key, job in mr_flow("macos.yml").items():
        shards = job.get("strategy", {}).get("matrix", {}).get("shard", [None])
        if key != "report":
            names |= {job["name"].replace("${{ matrix.shard }}", str(s)) for s in shards}
    assert names == mr.JOBS
    assert mr_flow("release.yml")["macos-record"]["permissions"]["actions"] == "read"


def mr_flow(name):
    return workflow_yaml.read((REPO / ".github/workflows" / name).read_text(encoding="utf-8"))["jobs"]


def test_a_status_names_the_tree_the_time_and_what_failed():
    ok = mr.status_of(RECORD, TREE)
    assert ok["context"] == mr.STATUS and ok["state"] == "success"
    assert all(w in ok["description"] for w in (TREE, RECORD["date"], "26.1", "tests not run: 1")) and "failed" not in ok["description"]
    bad = mr.status_of(FAILED, TREE)
    assert bad["state"] == "failure" and "symbol-split" in bad["description"] and len(bad["description"]) <= 140


@pytest.mark.parametrize("change", [{"tree": "f" * 40}, {"tree": None}, {"result": "skipped"}, {"result": None}])
def test_a_record_of_another_tree_or_without_a_result_is_not_posted(tmp_path, change):
    path = tmp_path / "r.json"
    path.write_text(json.dumps({**RECORD, **change}))
    calls = []

    def run(argv, **_kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, TREE + "\n", "")
    assert mr.post("o/r", H, path, run) == 1
    assert not [c for c in calls if c[0] == "gh"]
    path.write_text(json.dumps(RECORD))
    assert mr.post("o/r", H, path, run) == 0
    (sent,) = [c for c in calls if c[0] == "gh"]
    assert f"repos/o/r/statuses/{H}" in sent and "state=success" in sent


@pytest.mark.parametrize("fails,record,code", [
    (None, RECORD, 0),
    (None, FAILED, 1),
    ("git push", RECORD, 3),
    ("checkout", RECORD, 3),
    ("cat ", None, 3),
])
def test_a_run_without_a_record_is_no_pass(tmp_path, fails, record, code):
    path = tmp_path / "r.json"
    path.write_text("of the run before")

    def run(argv, **_kw):
        line = " ".join(argv)
        broken = fails is not None and fails in line
        return subprocess.CompletedProcess(argv, int(broken), json.dumps(record), "")
    assert mr.test_on("me@mac", "sipnab-mac-check", H, path, run) == code
    assert path.exists() == (code != 3), "an old record is not taken for this run's"


# ── scripts/mac-check.sh ───────────────────────────────────────────────────


def check(*args, **kw):
    return subprocess.run(["bash", str(REPO / "scripts/mac-check.sh"), *args], capture_output=True, text=True, timeout=60, **kw)


@pytest.mark.parametrize("args", [(), ("nothing",), ("check", "x"), ("test", "1"), ("all",), ("root", "x")])
def test_a_wrong_call_is_a_usage_error(args):
    r = check(*args)
    assert r.returncode == 2 and "usage: scripts/mac-check.sh" in r.stderr, r


@pytest.mark.skipif(os.uname().sysname == "Darwin", reason="a Mac can run it")
def test_another_machine_writes_no_record(tmp_path):
    r = check("all", str(tmp_path / "r.json"))
    assert r.returncode == 3 and not (tmp_path / "r.json").exists(), r


def test_the_root_list_is_every_macos_test_file_that_asks_for_sudo():
    listed = re.search(r'^ROOT_TESTS="(.*)"$', (REPO / "scripts/mac-check.sh").read_text(), re.M)[1].split()
    asks = [p.stem for p in (REPO / "tests").glob("*_test.rs")
            if "root_run::SUDO_REASON" in (text := p.read_text(encoding="utf-8"))
            and not re.search(r'^#!\[cfg\((all\()?target_os = "linux"', text, re.M)]
    assert sorted(asks) == listed
    # No unit test of the library asks for it, so the files are all there is.
    assert not [p for p in (REPO / "src").rglob("*.rs") if p.name != "test_prereq.rs" and re.search(r'(present|check)\(\s*"sudo"', p.read_text(encoding="utf-8"))]


@pytest.fixture
def mac(tmp_path):
    """A checkout with the real mac-check.sh on a Mac of stand-ins, whose own
    `sudo` works and writes down that somebody used it."""
    repo, bin_, log = tmp_path / "repo", tmp_path / "bin", tmp_path / "log"
    (repo / "scripts").mkdir(parents=True)
    bin_.mkdir()
    shutil.copy(REPO / "scripts/mac-check.sh", repo / "scripts/mac-check.sh")
    (repo / ".gitignore").write_text("target\n")
    (repo / "scripts/fetch-g729-vectors.py").write_text("")
    (repo / "scripts/parallel-tests.py").write_text(
        "import os, subprocess, sys\n"
        "with open(os.environ['LOG'], 'a') as f: f.write('needs ' + os.environ['SIPNAB_REQUIRE_PREREQS'] + '\\n')\n"
        "if subprocess.run(['sudo', '-n', 'true']).returncode:\n"
        "    with open(os.environ['SIPNAB_PREREQ_SKIP_LEDGER'], 'a') as f:\n"
        "        f.write('privilege_drop_test\\tdrops_root\\tsudo\\twhy\\n')\n"
        "sys.exit(int(os.environ.get('SUITE', '0')))\n")
    (repo / "scripts/split-debuginfo.sh").write_text('[ "$1" = --rustflags ] || echo z > "$2.dSYM.zip"\n')
    stubs = {
        "uname": 'case "$1" in -s) echo Darwin ;; -m) echo arm64 ;; esac', "sw_vers": "echo 26.1", "tmux": "",
        "dwarfdump": 'echo "UUID: AAAA (arm64) $2"', "sudo": 'echo "used sudo" >> "$LOG"',
        "id": 'echo "${UID_IS:-501}"',
        "cargo": 'echo "cargo $*" >> "$LOG"\n[ -z "$CARGO_FAILS" ] || case "$*" in *"$CARGO_FAILS"*) exit 1 ;; esac\nd=target/aarch64-apple-darwin/release; mkdir -p $d\nprintf "#!/bin/sh\\n" > $d/sipnab; chmod +x $d/sipnab',
    }
    for name, body in stubs.items():
        (bin_ / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_ / name).chmod(0o755)
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path), "LOG": str(log), "GIT_CONFIG_GLOBAL": "/dev/null"}
    for argv in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
        subprocess.run(["git", *argv], cwd=repo, env=env, check=True)

    def run(*args, **more):
        log.write_text("")
        record = tmp_path / "r.json"
        record.unlink(missing_ok=True)
        r = subprocess.run(["bash", "scripts/mac-check.sh", *(args or ("all", str(record)))], cwd=repo, capture_output=True, text=True,
                           env={**env, **more}, timeout=60)
        return r, json.loads(record.read_text()) if record.exists() else None, log.read_text()
    return run


def test_the_run_on_a_mac_of_our_own_never_uses_root_and_says_what_did_not_run(mac):
    r, record, log = mac()
    assert r.returncode == 0, r
    assert "used sudo" not in log and "sudo" not in re.search("^needs (.*)$", log, re.M)[1]
    assert record["result"] == "passed" and record["parts"] == RECORD["parts"]
    assert record["not_run"] == [{"test": "privilege_drop_test drops_root", "needs": "sudo"}]
    assert "NOT RUN here: privilege_drop_test drops_root: needs sudo" in r.stdout
    assert mr.status_of(record, record["tree"])["state"] == "success"


def test_a_failed_part_is_in_the_record_and_fails_the_run(mac):
    r, record, _ = mac(SUITE="1")
    assert r.returncode == 1 and record["result"] == "failed"
    assert record["parts"] == {**RECORD["parts"], "test": "failed"}


def test_root_itself_may_not_run_it(mac):
    r, record, log = mac(UID_IS="0")
    assert r.returncode == 3 and record is None and log == "", r


@pytest.mark.parametrize("name", ["tui_e2e_test", "tui_terminal_loss_test"])
def test_the_check_part_runs_the_terminal_tests_and_fails_with_them(mac, name):
    # Both are #[ignore]d, so the suite skips them. On a Mac only this part runs them.
    r, _, log = mac("check")
    assert r.returncode == 0, r.stderr
    assert f"\ncargo test --features tui --test {name} -- --ignored" in log, log
    assert mac("check", CARGO_FAILS=f"--test {name} ")[0].returncode == 1


def test_github_requires_root_and_runs_the_listed_files(mac):
    _, _, log = mac("test")
    assert re.search("^needs sudo,", log, re.M) and "used sudo" in log
    r, _, log = mac("root")
    assert r.returncode == 0
    assert "cargo nextest run --all-features --no-fail-fast --test g729_install_drop_test --test privilege_drop_test" in log


# ── scripts/report-issue.sh ─────────────────────────────────────────────────


@pytest.fixture
def issue(tmp_path):
    gh = tmp_path / "gh"
    gh.write_text('#!/bin/sh\necho "$1 $2 $3" >> "$LOG"\n[ "$2" = list ] && printf %s "$OPEN"\nexit 0\n')
    gh.chmod(0o755)

    def run(what, open_one=""):
        log = tmp_path / "log"
        log.write_text("")
        r = subprocess.run(["bash", str(REPO / "scripts/report-issue.sh"), what, "title", "body"], capture_output=True, text=True,
                           env={"PATH": f"{tmp_path}:/usr/bin:/bin", "LOG": str(log), "OPEN": open_one, "GITHUB_REPOSITORY": "o/r"})
        return r.returncode, [line for line in log.read_text().splitlines() if not line.startswith("issue list")]
    return run


def test_one_issue_for_one_problem(issue):
    assert issue("open") == (0, ["issue create --repo"])
    assert issue("open", "12") == (0, ["issue comment 12"])
    assert issue("close", "12") == (0, ["issue close 12"])
    assert issue("close") == (0, [])
    assert issue("else")[0] == 2
