# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""The release files are built once, on the release pull request, and a tag
publishes those and no others (scripts/release-build.py, release.yml)."""

import json
import pathlib
import subprocess

import pytest
import workflow_yaml
from conftest import load

rb = load("release-build")
tp = load("tag-push-proof")
rt = load("release-train")

REPO = pathlib.Path(__file__).resolve().parents[2]
C, TREE, TAG, OWNER = "c" * 40, "e" * 40, "v1.2.3", "o/r"


def flow(name):
    return workflow_yaml.read((REPO / ".github/workflows" / name).read_text(encoding="utf-8"))["jobs"]


RELEASE = flow("release.yml")


def rows(job):
    return [r["target"] + (f"-{r['variant']}" if r.get("variant") else "") for r in job["strategy"]["matrix"]["include"]]


def names(job):
    """The names GitHub shows for a job of release.yml."""
    if "strategy" not in job:
        return [job["name"]]
    return [f"Build ({b})" for b in rows(job)]


# ── The workflow the script speaks of ──────────────────────────────────────


def test_the_builds_are_the_rows_of_the_two_build_jobs():
    assert sorted(rb.BUILDS["linux"]) == sorted(rows(RELEASE["build"]))
    assert list(rb.BUILDS["macos"]) == rows(RELEASE["build-macos"])
    assert RELEASE["build"]["steps"] == RELEASE["build-macos"]["steps"], "one list of steps"


def test_the_gate_waits_for_every_job_of_a_release_pull_request_but_the_macos_build():
    gate = next(j for j in RELEASE.values() if j.get("name") == rb.GATE)
    on_pull = {k for k, j in RELEASE.items() if "github.event_name == 'push'" not in j.get("if", "") and j is not gate}
    assert set(gate["needs"]) == on_pull - {"build-macos"}


@pytest.mark.parametrize("result,code", [("success", 0), ("failure", 1), ("skipped", 1), ("cancelled", 1), ("", 1)])
def test_the_gate_passes_only_when_each_job_did(result, code):
    gate = next(j for j in RELEASE.values() if j.get("name") == rb.GATE)
    (step,) = [s for s in gate["steps"] if "run" in s]
    assert {v for v in step["env"].values()} == {f"${{{{ needs.{n}.result }}}}" for n in gate["needs"]}
    for changed in step["env"]:
        env = {**dict.fromkeys(step["env"], "success"), changed: result}
        r = subprocess.run(["bash", "-e", "-c", step["run"]], env={"PATH": "/usr/bin:/bin", **env}, capture_output=True, text=True)
        assert r.returncode == code, (changed, r.stdout + r.stderr)


def test_every_reader_names_the_same_gate_and_the_same_macos_build():
    assert tp.RELEASE_WORKFLOW == (rb.WORKFLOW, "Release", rb.GATE)
    assert rb.GATE in rt.TIER_CHECKS
    assert names(RELEASE["build-macos"])[0] in tp.MACOS_CHECKS


def test_the_train_waits_for_the_linux_jobs_of_the_release_and_for_no_macos_job():
    macos = {"build-macos", "macos-record", "macos-root", "macos-tests", "release-macos", "macos-held"}
    for key, job in RELEASE.items():
        for name in names(job):
            assert bool(rt.MACOS_JOBS.fullmatch(name)) == (key in macos), name
    assert rt.MACOS_JOBS.fullmatch("macOS tests / Check (macos-26)")
    assert set(rt.RELEASE_JOBS) == {RELEASE["release"]["name"], RELEASE["crates-io"]["name"]}


def test_no_job_that_gets_a_secret_or_publishes_runs_on_a_pull_request():
    for key, job in RELEASE.items():
        if "github.event_name == 'push'" in job.get("if", ""):
            continue
        assert "secrets." not in json.dumps(job), key
        granted = {**workflow_yaml.read((REPO / rb.WORKFLOW).read_text())["permissions"], **job.get("permissions", {})}
        assert "write" not in granted.values(), (key, granted)


def test_the_image_comes_from_the_job_that_checked_it():
    docker = flow("docker.yml")
    source = rb.SOURCES["image"]
    assert docker[source.gate].get("name") is None and "docker" in docker[source.gate]["needs"]
    arches = [r["arch"] for r in docker["docker"]["strategy"]["matrix"]["include"]]
    assert list(source.artifacts) == [f"image-{a}" for a in arches]
    # An unnamed matrix job is called by its key and the row's values.
    rows = [f"docker ({', '.join(r.values())})" for r in docker["docker"]["strategy"]["matrix"]["include"]]
    assert "name" not in docker["docker"] and all(r.startswith(j) for r, j in zip(rows, source.artifacts.values()))
    steps = [s.get("name") for s in docker["docker"]["steps"]]
    assert steps.index("Upload the image") > steps.index("Smoke test the image"), "a file is left only by a job that passed"


def test_a_build_leaves_its_files_after_its_last_check():
    assert RELEASE["build"]["steps"][-1]["name"] == "Upload artifact"


# ── describe and check ─────────────────────────────────────────────────────


@pytest.fixture
def files(tmp_path):
    for build in rb.BUILDS["linux"]:
        own = tmp_path / build
        own.mkdir()
        (own / f"{build}.tar.gz").write_text(build)
        (own / rb.MANIFEST.format(build)).write_text(json.dumps(rb.describe(build, C, TREE, TAG, own)))
        for f in own.iterdir():
            f.rename(tmp_path / f.name)
        own.rmdir()
    return tmp_path


def problems(files):
    return rb.problems("linux", C, TREE, TAG, files)


def test_files_as_the_builds_left_them_are_published(files):
    assert problems(files) == []


def test_a_changed_file_is_refused(files):
    (files / f"{rb.BUILDS['linux'][0]}.tar.gz").write_text("other")
    (one,) = problems(files)
    assert "has the sha256" in one


def test_a_refusal_names_the_command_that_repairs_it(files, monkeypatch, capsys):
    monkeypatch.setattr(rb, "git", lambda *_a: TREE)
    argv = ["check", "--sha", C, "--tag", TAG, "--platform", "linux", "--run", "77", str(files)]
    assert rb.main(argv) == 0 and "gh run rerun" not in capsys.readouterr().out
    (files / f"{rb.BUILDS['linux'][0]}.tar.gz").write_text("other")
    assert rb.main(argv) == 1 and "gh run rerun 77" in capsys.readouterr().out


def test_a_missing_file_an_extra_file_and_a_missing_manifest_are_refused(files):
    first, second = rb.BUILDS["linux"][:2]
    (files / f"{first}.tar.gz").unlink()
    (files / "extra.deb").write_text("x")
    (files / rb.MANIFEST.format(second)).unlink()
    said = "\n".join(problems(files))
    assert f"{first}.tar.gz is listed and not there" in said
    assert "extra.deb is there and no build lists it" in said
    assert f"{rb.MANIFEST.format(second)} cannot be read" in said


@pytest.mark.parametrize("key", ["build", "commit", "tree", "tag"])
def test_a_manifest_of_another_build_commit_tree_or_tag_is_refused(files, key):
    path = files / rb.MANIFEST.format(rb.BUILDS["linux"][0])
    m = json.loads(path.read_text())
    path.write_text(json.dumps({**m, key: "other"}))
    (one,) = problems(files)
    assert f"names the {key} other" in one


def test_a_manifest_that_lists_nothing_is_refused(files):
    build = rb.BUILDS["linux"][0]
    path = files / rb.MANIFEST.format(build)
    path.write_text(json.dumps({**json.loads(path.read_text()), "files": {}}))
    said = problems(files)
    assert f"{path.name} lists no file" in said and f"{build}.tar.gz is there and no build lists it" in said


# ── find ───────────────────────────────────────────────────────────────────


def world(*runs):
    """`gh api` for runs given as (id, changes to the run, jobs, artifacts)."""
    def ask(path, _jq):
        if "/workflows/" in path:
            return [{"id": i, "path": rb.WORKFLOW, "event": "pull_request", "head_sha": C, "repo": OWNER, "branch": "release/1.2.3", **change}
                    for i, change, _j, _a in runs]
        rid = int(path.split("/runs/")[1].split("/")[0])
        (_, _, jobs, artifacts), = [r for r in runs if r[0] == rid]
        return jobs if "/jobs" in path else artifacts
    return ask


START, MADE, END, LATER = (f"2026-12-27T0{h}:00:00Z" for h in (1, 2, 3, 4))
BUILT = [[job, "success", START, END] for p in rb.BUILDS for job in rb.built(p).values()]
GATED = [rb.GATE, "success", END, END]
GREEN = [*BUILT, GATED]
LINUX = [[name, False, MADE] for name in rb.built("linux")]
MACOS = [[name, False, MADE] for name in rb.built("macos")]


def find(*runs, what="files"):
    return rb.find(rb.SOURCES[what], OWNER, C, world(*runs))[:2]


def test_the_newest_usable_run_is_taken():
    assert find((1, {}, GREEN, LINUX + MACOS), (2, {}, GREEN, LINUX)) == (2, False)
    assert find((1, {}, GREEN, LINUX + MACOS)) == (1, True)
    assert find((1, {}, GREEN, LINUX), (2, {}, [*BUILT, [rb.GATE, "failure", END, END]], LINUX)) == (1, False)


def test_a_macos_archive_counts_only_from_a_build_that_passed():
    failed = [*BUILT[:-1], [BUILT[-1][0], "failure", START, END], GATED]
    assert find((1, {}, failed, LINUX + MACOS)) == (1, False)


def test_files_of_an_earlier_attempt_are_not_those_of_the_job_that_passed():
    # Every job was started again, and passed; one left no file of its own.
    again = [[name, end, END, LATER] for name, end, _, _ in GREEN]
    new = [[name, False, LATER] for name, _, _ in LINUX]
    assert find((1, {}, again, LINUX + new)) == (1, False), "the newest of a name is the one a download takes"
    assert find((1, {}, again, LINUX + new[1:])) == (None, False)
    # The failed jobs alone were started again: the others keep their times.
    assert find((1, {}, GREEN[:-1] + [[rb.GATE, "success", LATER, LATER]], LINUX)) == (1, False)


@pytest.mark.parametrize("change,jobs,artifacts", [
    ({"event": "workflow_dispatch"}, GREEN, LINUX),
    ({"path": ".github/workflows/other.yml"}, GREEN, LINUX),
    ({"head_sha": "d" * 40}, GREEN, LINUX),
    ({"repo": "fork/r"}, GREEN, LINUX),
    ({"repo": None}, GREEN, LINUX),
    ({"branch": "fix/x"}, GREEN, LINUX),
    ({"branch": None}, GREEN, LINUX),
    ({}, [*BUILT, [rb.GATE, "failure", END, END]], LINUX),
    ({}, [*BUILT, [rb.GATE, "skipped", END, END]], LINUX),
    ({}, BUILT, LINUX),
    ({}, GREEN[1:], LINUX),
    ({}, [[BUILT[0][0], "skipped", START, END], *GREEN[1:]], LINUX),
    ({}, GREEN, LINUX[1:]),
    ({}, GREEN, [*LINUX[1:], [LINUX[0][0], True, MADE]]),
])
def test_a_run_that_did_not_build_these_files_here_is_not_taken(change, jobs, artifacts):
    assert find((1, change, jobs, artifacts)) == (None, False)


@pytest.mark.parametrize("state,code", [("behind", 0), ("identical", 0), ("ahead", 1), ("diverged", 1), (None, 1)])
def test_only_a_commit_of_main_is_released(state, code, capsys):
    asked = []

    def ask(path, _jq):
        asked.append(path)
        if state is None:
            raise OSError("no gh")
        return {"status": state}
    assert rb.main(["on-main", "--repo", OWNER, "--sha", C], ask=ask) == code
    assert asked == [f"repos/{OWNER}/compare/main...{C}?per_page=1"]
    said = capsys.readouterr().out
    assert ("gh run rerun" in said or "git push origin :" in said) == bool(code), said


def test_both_workflows_of_a_tag_ask_for_main_and_the_mac_record_first():
    for job in (RELEASE["preflight"], flow("docker.yml")["prebuilt"]):
        runs = [s.get("run", "") for s in job["steps"]]
        find = next(i for i, r in enumerate(runs) if "release-build.py find" in r)
        for asks in ("release-build.py on-main", "mac-record.py state --repo \"$GITHUB_REPOSITORY\" --sha \"$GITHUB_SHA\" --refuse-failed"):
            assert next(i for i, r in enumerate(runs) if asks in r) < find
        assert {job["permissions"].get(p) for p in ("checks", "statuses", "pull-requests")} == {"read"}


def test_both_workflows_of_a_tag_refuse_it_for_the_same_reasons():
    """Each step of `preflight` that can refuse a tag is in `prebuilt` too, in
    the same order. A new one there has to be named here or copied."""
    other = {"Note when this run was created", "Name the tag the files are for", "Find the run that built this commit"}
    want = [s["run"] for s in RELEASE["preflight"]["steps"] if "run" in s and s["name"] not in other]
    got = [s["run"] for s in flow("docker.yml")["prebuilt"]["steps"] if "run" in s]
    assert len(want) == 6 and got[:-1] == want and "release-build.py find" in got[-1]


def test_a_refused_tag_builds_no_image():
    """A failed `prebuilt` has no output, as one that found no run has none, so
    the legs ask for its result; the manifest needs the legs or the output."""
    jobs = flow("docker.yml")
    assert jobs["docker"]["if"] == ("${{ !cancelled() && (needs.prebuilt.result == 'success' || needs.prebuilt.result == 'skipped') && "
                                    "needs.prebuilt.outputs.prebuilt == '' }}")
    assert jobs["manifest"]["if"] == "${{ !cancelled() && (needs.docker.result == 'success' || needs.prebuilt.outputs.prebuilt != '') }}"


# ── The signed list, half replaced ─────────────────────────────────────────


@pytest.fixture
def add_list(tmp_path):
    """The step that adds the macOS files to the list, run with stand-ins:
    PUBLISHED is what the release holds, SIGNED and ATTESTED what verifies."""
    (step,) = [s for s in RELEASE["release-macos"]["steps"] if s.get("name") == "Add the macOS files to the checksum list"]
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "gh").write_text('#!/bin/sh\n[ "$1" = release ] && { mkdir -p published; cp have/* published/; exit 0; }\necho "$@" >> asked\n'
                             'exit "$ATTESTED"\n')
    (bin_ / "cosign").write_text('#!/bin/sh\nexit "$SIGNED"\n')
    for f in bin_.iterdir():
        f.chmod(0o755)
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "artifacts/sipnab-1.2.3-aarch64-apple-darwin.tar.gz").write_text("mac")
    (tmp_path / "artifacts/sipnab-1.2.3-aarch64-apple-darwin.dSYM.zip").write_text("sym")

    def run(signed=0, attested=0, lines=("aa  linux.tar.gz",), without=()):
        have = tmp_path / "have"
        have.mkdir(exist_ok=True)
        for f in have.iterdir():
            f.unlink()
        for name, text in (("SHA256SUMS.txt", "\n".join(lines) + "\n"), ("sipnab-1.2.3.intoto.jsonl", "{}\n")):
            if name not in without:
                (have / name).write_text(text)
        out = tmp_path / "artifacts/SHA256SUMS.txt"
        out.unlink(missing_ok=True)
        r = subprocess.run(["bash", "-c", step["run"]], cwd=tmp_path, capture_output=True, text=True, timeout=60, env={
            "PATH": f"{bin_}:/usr/bin:/bin", "GITHUB_REF_NAME": TAG, "GITHUB_REF": f"refs/tags/{TAG}", "GITHUB_REPOSITORY": OWNER,
            "GITHUB_RUN_ID": "7", "SIGNER": "x", "SIGNED": str(signed), "ATTESTED": str(attested)})
        return r, [line.split()[-1] for line in out.read_text().splitlines()] if out.exists() else None
    run.asked = tmp_path / "asked"
    return run


WHOLE = ["linux.tar.gz", "sipnab-1.2.3-aarch64-apple-darwin.tar.gz", "sipnab-1.2.3-aarch64-apple-darwin.dSYM.zip"]


def test_a_signed_list_is_added_to_and_a_second_try_adds_nothing_twice(add_list):
    assert add_list()[1] == WHOLE
    assert add_list(lines=("aa  linux.tar.gz", "bb  sipnab-1.2.3-aarch64-apple-darwin.tar.gz"))[1] == WHOLE
    assert not add_list.asked.exists()


def test_a_list_with_the_signature_of_the_other_one_counts_when_this_workflow_attested_it(add_list):
    r, names = add_list(signed=1)
    assert r.returncode == 0 and names == WHOLE, r
    asked = add_list.asked.read_text()
    assert f"--source-ref refs/tags/{TAG}" in asked and f"--signer-workflow {OWNER}/{rb.WORKFLOW}" in asked


def test_a_list_that_nobody_vouches_for_is_refused(add_list):
    r, names = add_list(signed=1, attested=1)
    assert r.returncode != 0 and names is None, r


@pytest.mark.parametrize("gone", ["SHA256SUMS.txt", "sipnab-1.2.3.intoto.jsonl"])
def test_a_list_that_an_upload_lost_names_the_job_that_makes_it_again(add_list, gone):
    r, names = add_list(without=(gone,))
    assert r.returncode == 1 and names is None
    assert f"{gone} is gone" in r.stdout and "gh run rerun --job $(gh run view 7" in r.stdout and "Create Release" in r.stdout, r


def test_no_run_and_no_answer_leave_the_build_to_the_tag(tmp_path, monkeypatch):
    assert find() == (None, False)

    def broken(_path, _jq):
        raise OSError("no gh")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
    assert rb.main(["find", "--repo", OWNER, "--sha", C], ask=broken) == 0
    assert (tmp_path / "out").read_text() == "prebuilt=\nprebuilt-macos=\n"


def test_the_image_is_found_by_its_own_gate():
    ok = (7, {"path": ".github/workflows/docker.yml"},
          [["docker (linux/amd64, a, amd64, t)", "success", START, END], ["docker (linux/arm64, b, arm64, t)", "success", START, END],
           ["manifest", "success", END, END]], [["image-amd64", False, MADE], ["image-arm64", False, MADE]])
    assert find(ok, what="image")[0] == 7
    assert find((*ok[:2], [*ok[2][:2], ["manifest", "failure", END, END]], ok[3]), what="image")[0] is None
    assert find((*ok[:3], ok[3][:1]), what="image")[0] is None


# ── The release is out when its Linux jobs are ─────────────────────────────


def job(name, conclusion="success", status="completed"):
    return {"name": name, "status": status, "conclusion": conclusion}


OUT = [job("Create Release"), job("Publish to crates.io"), job("Build (x86_64-unknown-linux-gnu)", "skipped")]


@pytest.mark.parametrize("jobs,want", [
    (OUT, ("completed", "success")),
    ([*OUT, job("Add the macOS files", None, "queued")], ("completed", "success")),
    ([*OUT, job("macOS tests / Check (macos-26)", "failure")], ("completed", "success")),
    ([*OUT, job("Record the binary size", None, "in_progress")], ("in_progress", "")),
    ([*OUT, job("Record the binary size", "failure")], ("completed", "failure")),
    ([job("Create Release"), job("Publish to crates.io", "skipped")], ("completed", "failure")),
    ([job("Create Release")], ("queued", "")),
])
def test_the_release_state_leaves_macos_out(jobs, want):
    assert rt.release_state("queued", "", jobs) == want


def test_a_run_that_ended_before_the_release_jobs_keeps_its_answer():
    assert rt.release_state("completed", "failure", [job("Tag matches crate version", "failure")]) == ("completed", "failure")
