# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""The workflows that ask scripts/main-push-proof.py, held to its rule.

A skipped job is only honest when something else runs it, and a proof only
fails safe when each job reads it the right way round. These tests read every
workflow file, so a new workflow or job is held too.
"""

import json
import pathlib
import re
import subprocess

import pytest
import workflow_yaml
from conftest import load

REPO = pathlib.Path(__file__).resolve().parents[2]
DIR = REPO / ".github/workflows"
TEXT = {p.name: p.read_text() for p in sorted(DIR.glob("*.yml"))}
FLOWS = {name: workflow_yaml.read(text) for name, text in TEXT.items()}
PROVED = sorted(n for n, f in FLOWS.items() if "main-proof" in f["jobs"])
GATES = {"ci-success", "ci-extended-success", "ci-full-success", "report"}
UNPROVEN = "needs.main-proof.outputs.proven != 'true'"

# A push to main whose jobs all run, proven or not, and why.
OWN_PURPOSE = {
    "docker.yml": "the edge image is main's",
    "osv-scanner.yml": "one job, as many as its proof would take, and main's alert list is made from it",
    "pages.yml": "the site is deployed from main",
    "scorecard.yml": "it scores the repository, on main",
    "wiki-sync.yml": "the wiki is made from main",
    "cert-expiry.yml": "it reads the live site, not the tree",
}


def on(flow):
    return FLOWS[flow]["on"]


def condition(flow, job):
    return str(FLOWS[flow]["jobs"][job].get("if", "")).removeprefix("${{ ").removesuffix(" }}")


def triggers(flow):
    t = on(flow)
    return set(t) if isinstance(t, (dict, list)) else {t}


def pushes_main(flow):
    t = on(flow)
    return isinstance(t, dict) and "main" in ((t.get("push") or {}).get("branches") or [])


def others(flow):
    return [j for j in FLOWS[flow]["jobs"] if j != "main-proof"]


def holds(cond, event, schedule="", head_ref="feat/x"):
    """Whether a job condition of these files is true. It knows the few forms
    they use and refuses any other."""
    text = cond
    for old, new in [
        ("!cancelled()", "True"), ("always()", "True"),
        ("needs.prebuilt.result", "'skipped'"), ("needs.prebuilt.outputs.prebuilt", "''"),
        ("needs.main-proof.outputs.proven", "''"), ("needs.test.result", "'success'"), ("needs.mutants.result", "'success'"),
        ("github.event.pull_request.head.repo.full_name", "'o/r'"), ("github.repository", "'o/r'"),
        ("startsWith(github.ref, 'refs/tags/v')", "False"), ("!startsWith(", "not startsWith("),
        ("startsWith(github.head_ref, 'release/')", str(event == "pull_request" and head_ref.startswith("release/"))),
        ("github.event.schedule", repr(schedule)), ("github.event_name", repr(event)), ("github.ref", "'refs/heads/main'"),
        ("&&", " and "), ("||", " or "),
    ]:
        text = text.replace(old, new)
    assert re.fullmatch(r"(True|False|and|or|not|'[^']*'|==|!=|[()\s])*", text), f"a condition this test cannot read: {cond}"
    return bool(eval(text, {"__builtins__": {}})) if text.strip() else True  # noqa: S307 -- the forms above only


def skipped_whole(flow, head_ref):
    """Whether a pull request from `head_ref` starts `flow` and none of its jobs."""
    conditions = [condition(flow, job) for job in FLOWS[flow]["jobs"]]
    return all(conditions) and not any(holds(c, "pull_request", head_ref=head_ref) for c in conditions)


def test_the_tag_gate_excuses_each_workflow_a_release_pull_request_skips_whole():
    # 0.6.3: binary-size.yml was skipped on the release pull request, the tag
    # gate did not know it, and the tag could not go on the built commit.
    opened = [n for n in FLOWS if "pull_request" in triggers(n)
              and (not isinstance(on(n), dict) or (on(n)["pull_request"] or {}).get("types") != ["closed"])]
    skipped = {n for n in opened if skipped_whole(n, "release/1.2.3")}
    assert skipped == {"binary-size.yml"}, skipped
    excused = load("tag-push-proof").SKIPPED_BY_DESIGN
    assert all(excused.get(f".github/workflows/{n}") == "pull_request" for n in skipped), excused
    assert not skipped_whole("binary-size.yml", "feat/x"), "any other pull request measures the binary there"
    assert not skipped_whole("release.yml", "release/1.2.3"), "the release pull request measures it here"


def test_every_push_to_main_is_proven_or_has_a_reason_of_its_own():
    pushed = {n for n in FLOWS if pushes_main(n)}
    assert pushed == set(PROVED) | set(OWN_PURPOSE), pushed ^ (set(PROVED) | set(OWN_PURPOSE))


@pytest.mark.parametrize("flow", PROVED)
def test_the_proof_job_is_small_reads_only_and_asks_for_its_own_file(flow):
    job = FLOWS[flow]["jobs"]["main-proof"]
    assert job["if"] == "github.event_name == 'push'"
    assert set(job["permissions"].values()) == {"read"}, job["permissions"]
    assert job["outputs"] == {"proven": "${{ steps.proof.outputs.proven }}"}
    asked = [s for s in job["steps"] if s.get("id") == "proof"]
    assert len(asked) == 1 and asked[0]["run"].endswith(f"--workflow {flow}"), asked
    assert "continue-on-error" not in str(job) and len(job["steps"]) == 2, job


@pytest.mark.parametrize("flow", PROVED)
def test_every_other_job_runs_unless_the_answer_is_true(flow):
    for name in others(flow):
        job = FLOWS[flow]["jobs"][name]
        needs = [job["needs"]] if isinstance(job["needs"], str) else job["needs"]
        assert "main-proof" in needs, (flow, name)
        # `!cancelled()` runs a job whose need failed or was skipped: the
        # proof job fails, or is skipped on a pull request, and the job runs.
        start = "always()" if name in GATES else "!cancelled()"
        assert condition(flow, name).startswith(f"{start} && {UNPROVEN}"), (flow, name, condition(flow, name))


@pytest.mark.parametrize("flow", PROVED)
def test_what_a_proven_push_skips_runs_on_a_pull_request_or_on_a_schedule(flow):
    crons = [c["cron"] for c in (on(flow).get("schedule") or [])]
    for name in others(flow):
        if name in GATES:
            continue
        cond = condition(flow, name)
        nightly = any(holds(cond, "schedule", c) for c in crons)
        on_pr = "pull_request" in triggers(flow) and holds(cond, "pull_request")
        assert on_pr or nightly, f"{flow}: nothing but a push to main runs {name}"


def test_a_job_no_pull_request_runs_is_read_by_the_tag_gate_at_night():
    sr = load("scheduled-runs")
    scheduled = {p.rsplit("/", 1)[-1] for p in sr.scheduled_workflows(DIR)}
    for flow in PROVED:
        for name in others(flow):
            if name not in GATES and not ("pull_request" in triggers(flow) and holds(condition(flow, name), "pull_request")):
                assert flow in scheduled, (flow, name)


@pytest.mark.parametrize("flow", ["proofs.yml", "sanitizers.yml", "memcheck.yml", "mutants.yml", "fuzz.yml"])
def test_the_heavy_checks_run_on_a_schedule_by_hand_and_for_the_code_they_check(flow):
    t = on(flow)
    assert {"schedule", "workflow_dispatch", "pull_request"} <= set(t), t
    paths = t["pull_request"]["paths"]
    assert f".github/workflows/{flow}" in paths and "src/**" not in paths, paths
    if "push" in t:
        assert t["push"]["paths"] == paths
    for p in paths:
        assert list(REPO.glob(p)) or (REPO / p).exists(), f"{flow}: {p} names nothing"


def test_the_every_change_round_holds_no_heavy_check():
    for flow in ("ci.yml", "ci-extended.yml", "ci-full.yml", "quality.yml"):
        for word in ("cargo kani", "cargo miri", "cargo mutants", "cargo fuzz run", "valgrind", "sanitizer="):
            assert word not in TEXT[flow], (flow, word)


def _listed(path):
    return any((REPO / path).match(p.replace("/**", "/*")) or path.startswith(p.removesuffix("**"))
               for p in on("proofs.yml")["pull_request"]["paths"] if p.endswith("**") or p == path)


def test_the_proofs_run_for_each_file_with_a_harness_and_each_module_under_miri():
    out = subprocess.run(["git", "grep", "-l", "kani::proof", "--", "src"], cwd=REPO, capture_output=True, text=True, check=True)
    files = [f for f in out.stdout.split() if re.search(r"(?m)^\s*#\[kani::proof\]", (REPO / f).read_text())]
    assert files
    for line in (REPO / "ops/miri/unit-tests.txt").read_text().splitlines():
        if not line.strip() or line.startswith(("#", "--")):
            continue
        parts = [p for p in line.strip().split("::") if p and p != "tests"]
        base = REPO / "src" / "/".join(parts)
        found = [p for p in (base.with_suffix(".rs"), base / "mod.rs") if p.exists()]
        assert found, line
        files.append(str(found[0].relative_to(REPO)))
    missing = [f for f in files if not _listed(f)]
    assert not missing, f"proofs.yml's paths lack {missing}"


@pytest.mark.parametrize("flow,job", [("ci.yml", "ci-success"), ("ci-extended.yml", "ci-extended-success")])
@pytest.mark.parametrize("results,code", [
    ({"main-proof": "skipped", "a": "success", "b": "success"}, 0),
    ({"main-proof": "failure", "a": "success"}, 0),
    ({"main-proof": "skipped", "a": "success", "b": "failure"}, 1),
    ({"main-proof": "skipped", "a": "skipped"}, 1),
    ({"main-proof": "success", "a": "cancelled"}, 1),
    ({"main-proof": "success"}, 1),
])
def test_the_gate_judges_each_job_but_the_proof(flow, job, results, code, tmp_path):
    (step,) = FLOWS[flow]["jobs"][job]["steps"]
    needs = json.dumps({k: {"result": v, "outputs": {}} for k, v in results.items()})
    r = subprocess.run(["bash", "-e", "-c", step["run"]], env={"PATH": "/usr/bin:/bin", "NEEDS": needs}, capture_output=True, text=True)
    assert r.returncode == code, r.stdout + r.stderr


@pytest.mark.parametrize("split,code", [("success", 0), ("skipped", 1), ("failure", 1), ("cancelled", 1)])
def test_tier_three_passes_only_with_the_symbol_split(split, code):
    (step,) = FLOWS["ci-full.yml"]["jobs"]["ci-full-success"]["steps"]
    env = {"PATH": "/usr/bin:/bin", "EVENT": "pull_request", "CRATE_PACKAGE": "success", "SYMBOL_SPLIT": split}
    r = subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True)
    assert r.returncode == code, r.stdout + r.stderr


def preflight(name):
    return next(s for s in FLOWS["release.yml"]["jobs"]["preflight"]["steps"] if s.get("name") == name)


@pytest.mark.parametrize("tag,code", [("v1.2.3", 0), ("v1.2.3-beta", 1), ("v1.2.3-rc.1", 1), ("v1.2", 1), ("vX", 1)])
def test_a_tag_that_is_no_release_stops_before_the_builds(tag, code):
    step = preflight("Refuse a tag that is not vX.Y.Z")
    r = subprocess.run(["bash", "-e", "-c", step["run"]], env={"PATH": "/usr/bin:/bin", "GITHUB_REF_NAME": tag}, capture_output=True, text=True)
    assert r.returncode == code and (code == 0 or "is not a release tag" in r.stdout), r
    assert FLOWS["release.yml"]["jobs"]["build"]["needs"] == "preflight"


def test_the_upload_takes_only_a_release_of_its_own_run():
    jobs = FLOWS["release.yml"]["jobs"]
    assert jobs["preflight"]["outputs"]["created"] == "${{ steps.run.outputs.created }}"
    assert "actions/runs/$GITHUB_RUN_ID" in preflight("Note when this run was created")["run"]
    wait = next(s for s in jobs["crates-io"]["steps"] if "wait-for-release.sh" in s.get("run", ""))
    assert wait["env"]["CREATED"] == "${{ needs.preflight.outputs.created }}" and wait["run"].endswith('"$CREATED"')
