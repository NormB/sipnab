#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""The release files that release.yml builds once, and publishes from a tag.

    release-build.py describe --build NAME --tag vX.Y.Z DIR
    release-build.py on-main --repo OWNER/NAME --sha COMMIT
    release-build.py find [--what files|image] --repo OWNER/NAME --sha COMMIT
    release-build.py check --sha COMMIT --tag vX.Y.Z --platform linux|macos [--run ID] DIR

The tag of 0.6.2 waited 34 minutes for builds of a tree that its pull request
had already built twice. release.yml therefore builds the release files on the
release pull request, from the head commit itself, and scripts/release-train.py
puts the tag on that commit. The tag run builds nothing: it takes the files of
the pull request's run, checks them, attests, signs and publishes them.

`describe` writes DIR/BUILD-NAME.json at the end of each build: the commit,
its tree, the tag the files are named for, and the sha256 of every file in
DIR. It is uploaded in the same artifact.

`on-main` refuses a COMMIT that main does not contain, and one of which GitHub
does not say it: the files exist before the merge, and only the merge says that
they are a release.

`find` names the run that built COMMIT. THE RULE (`usable`): a run of
release.yml, started by a pull request from a `release/` branch of this
repository, whose head is
COMMIT, whose newest attempt has a passed GATE job, and whose Linux files
GitHub still keeps, each left by the build job that passed in that attempt
(`left_by`): a run that was started again can be green and still hold the files
of an attempt that failed. A skipped job has not passed. It writes `prebuilt=<run id>` to GITHUB_OUTPUT, and an
empty value when there is no such run: the tag run then builds the files
itself, as it did before. `prebuilt-macos` is the same for the macOS files,
which no pull request waits for: it is empty when that run has none (yet), or
none that its macOS build left when it passed.
Not finding a run is never an error. `--what image` asks the same of docker.yml,
which hands the images it built and tested to its `manifest` job as files.

`check` compares what was downloaded with what `describe` wrote. THE RULE
(`problems`): one manifest for each build of the platform and no other; each
names COMMIT, the tree of COMMIT in this checkout, and the tag; each file it
lists is there with that sha256, and no file is there that none lists. The
release job runs it whichever run built the files. A refusal names the command
that builds them again in run ID.

What the commit id in `sipnab --version` says: build.rs embeds the commit it
is built from and the tag on it. The files are built from COMMIT before the
tag exists, so the build job makes the tag in its own checkout. The tag that is
pushed later marks the same COMMIT, so the text is true, and a rebuild at the
tag has the same inputs (scripts/reproducible-build.sh).

Exit 0 when it did what it was asked; 1 when `check` or `on-main` refuses; 2 for a usage
error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
from typing import NamedTuple

GH_RETRY = pathlib.Path(__file__).resolve().parent / "gh-retry.py"
WORKFLOW = ".github/workflows/release.yml"
GATE = "Release build success"
MANIFEST = "BUILD-{}.json"
# The builds of release.yml by platform: the target, with `-noaudio` for that
# variant. scripts/tests/test_release_build.py holds them to the matrix.
BUILDS = {
    "linux": (
        "x86_64-unknown-linux-gnu",
        "x86_64-unknown-linux-gnu-noaudio",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu-noaudio",
        "aarch64-unknown-linux-musl",
    ),
    "macos": ("aarch64-apple-darwin",),
}


class Source(NamedTuple):
    """A workflow whose pull request run leaves what a tag publishes."""
    workflow: str
    gate: str  # the job that passes only when everything before it did
    artifacts: dict[str, str]  # each with how the name of the job that leaves it starts


def built(platform: str) -> dict[str, str]:
    """The artifacts of release.yml's builds of PLATFORM, each with its job."""
    return {f"sipnab-{b}": f"Build ({b})" for b in BUILDS[platform]}


SOURCES = {
    "files": Source(WORKFLOW, GATE, built("linux")),
    "image": Source(".github/workflows/docker.yml", "manifest",
                    {f"image-{a}": f"docker (linux/{a}," for a in ("amd64", "arm64")}),
}


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def describe(build: str, commit: str, tree: str, tag: str, directory: pathlib.Path) -> dict:
    """The manifest of the files in DIRECTORY."""
    name = MANIFEST.format(build)
    files = {p.name: sha256(p) for p in sorted(directory.iterdir()) if p.is_file() and p.name != name}
    return {"build": build, "commit": commit, "tree": tree, "tag": tag, "files": files}


def problems(platform: str, commit: str, tree: str, tag: str, directory: pathlib.Path) -> list[str]:
    """What keeps the files in DIRECTORY from being the release's; [] when
    nothing does."""
    found = []
    listed: dict[str, str] = {}
    manifests = {MANIFEST.format(b): b for b in BUILDS[platform]}
    for name, build in manifests.items():
        path = directory / name
        try:
            m = json.loads(path.read_text(encoding="utf-8"))
            said = {k: m[k] for k in ("build", "commit", "tree", "tag")}
            files = dict(m["files"])
        except (OSError, ValueError, KeyError, TypeError) as e:
            found.append(f"{name} cannot be read: {e}")
            continue
        for key, want in (("build", build), ("commit", commit), ("tree", tree), ("tag", tag)):
            if said[key] != want:
                found.append(f"{name} names the {key} {said[key]}, not {want}")
        if not files:
            found.append(f"{name} lists no file")
        for file, digest in files.items():
            if file in listed:
                found.append(f"{file} is listed by two builds")
            listed[file] = digest
    there = {p.name for p in directory.iterdir() if p.is_file()} - set(manifests)
    found += [f"{file} is listed and not there" for file in sorted(set(listed) - there)]
    found += [f"{file} is there and no build lists it" for file in sorted(there - set(listed))]
    for file in sorted(there & set(listed)):
        got = sha256(directory / file)
        if got != listed[file]:
            found.append(f"{file} has the sha256 {got}, and its build wrote {listed[file]}")
    return found


def left_by(name: str, job: str, jobs: list, artifacts: list) -> str | None:
    """Why the artifact NAME is not what the job JOB left when it passed; None
    when it is. A download takes the newest artifact of a name, so that one is
    judged: it was made while the job of the newest attempt ran. A job that was
    not started again keeps its times."""
    kept = sorted((made, expired) for n, expired, made in artifacts if n == name)
    if not kept or kept[-1][1]:
        return f"GitHub does not keep {name}"
    ran = [(end, start, stop) for n, end, start, stop in jobs if n.startswith(job)]
    if [end for end, _, _ in ran] != ["success"]:
        return f"{job} is {', '.join(str(end) for end, _, _ in ran) or 'missing'}"
    _, start, stop = ran[0]
    if not start <= kept[-1][0] <= stop:
        return f"{name} is not of the attempt in which {job} passed"
    return None


def usable(source: Source, run: dict, jobs: list, artifacts: list, repo: str, commit: str) -> str | None:
    """Why what RUN left is not what a tag on COMMIT publishes; None when it
    is. `jobs` is (name, conclusion, start, end) of its newest attempt and
    `artifacts` (name, expired, time)."""
    if run.get("path") != source.workflow or run.get("event") != "pull_request":
        return f"it is not a pull request's run of {source.workflow}"
    if run.get("head_sha") != commit:
        return "it built another commit"
    if run.get("repo") != repo:
        return "it was not started from this repository"
    if not str(run.get("branch") or "").startswith("release/"):
        return f"its branch {run.get('branch')} is no release/ branch, whose builds are named for a tag"
    gate = [conclusion for name, conclusion, _, _ in jobs if name == source.gate]
    if gate != ["success"]:
        return f"{source.gate} is {', '.join(str(g) for g in gate) or 'missing'}"
    why = [left_by(name, job, jobs, artifacts) for name, job in source.artifacts.items()]
    return "; ".join(filter(None, why)) or None


def gh_json(path: str, jq: str):
    # Through the one rule for a retry: a run that is not found costs 20 minutes
    # of builds.
    out = subprocess.run([sys.executable, "-I", str(GH_RETRY), "api", path, "--jq", jq],
                         capture_output=True, text=True, timeout=180, check=True)
    return json.loads(out.stdout)


def on_main(repo: str, commit: str, ask=gh_json) -> str | None:
    """Why COMMIT is not taken for one of main's; None when main contains it."""
    try:
        state = ask(f"repos/{repo}/compare/main...{commit}?per_page=1", "{status}")["status"]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        return (f"GitHub did not say whether main contains {commit[:9]} ({e}); ask again: "
                f"gh run rerun {os.environ.get('GITHUB_RUN_ID', '<run>')} --failed")
    if state in ("behind", "identical"):
        return None
    return (f"main does not contain {commit[:9]} ({state}): merge its pull request, or take the tag back with "
            f"git push origin :{os.environ.get('GITHUB_REF', 'refs/tags/<tag>')}")


def find(source: Source, repo: str, commit: str, ask=gh_json) -> tuple[int | None, bool, list[str]]:
    """(run id or None, whether it has the macOS files, what was said of each
    run), newest run first."""
    said = []
    try:
        runs = ask(f"repos/{repo}/actions/workflows/{pathlib.Path(source.workflow).name}/runs"
                   f"?event=pull_request&head_sha={commit}&per_page=100",
                   "[.workflow_runs[] | {id, path, event, head_sha, repo: .head_repository.full_name, branch: .head_branch}]")
        for run in sorted(runs, key=lambda r: r["id"], reverse=True):
            jobs = ask(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100",
                       "[.jobs[] | [.name, .conclusion, .started_at, .completed_at]]")
            artifacts = ask(f"repos/{repo}/actions/runs/{run['id']}/artifacts?per_page=100",
                            "[.artifacts[] | [.name, .expired, .created_at]]")
            why = usable(source, run, jobs, artifacts, repo, commit)
            if why is None:
                macos = not any(left_by(name, job, jobs, artifacts) for name, job in built("macos").items())
                said.append(f"run {run['id']} built {commit[:9]}; this run publishes what it left")
                if source is SOURCES["files"] and not macos:
                    said.append(f"run {run['id']} has no macOS files; this run builds them")
                return run["id"], macos, said
            said.append(f"run {run['id']} is not used: {why}")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        return None, False, [*said, f"GitHub could not be asked: {e}"]
    return None, False, said or [f"no pull request ran {source.workflow} on {commit[:9]}"]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()


def main(argv=None, ask=gh_json) -> int:
    p = argparse.ArgumentParser(prog="release-build.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("describe")
    d.add_argument("--build", required=True, choices=[b for builds in BUILDS.values() for b in builds])
    d.add_argument("--tag", required=True)
    d.add_argument("dir", type=pathlib.Path)
    m = sub.add_parser("on-main")
    m.add_argument("--repo", required=True)
    m.add_argument("--sha", required=True)
    f = sub.add_parser("find")
    f.add_argument("--what", choices=sorted(SOURCES), default="files")
    f.add_argument("--repo", required=True)
    f.add_argument("--sha", required=True)
    c = sub.add_parser("check")
    c.add_argument("--sha", required=True)
    c.add_argument("--tag", required=True)
    c.add_argument("--platform", required=True, choices=sorted(BUILDS))
    c.add_argument("--run", help="the run that built the files")
    c.add_argument("dir", type=pathlib.Path)
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 2

    if a.cmd == "describe":
        m = describe(a.build, git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}"), a.tag, a.dir)
        text = json.dumps(m, indent=2) + "\n"
        (a.dir / MANIFEST.format(a.build)).write_text(text, encoding="utf-8")
        print(text, end="")
        return 0
    if a.cmd == "on-main":
        why = on_main(a.repo, a.sha, ask)
        print(f"::error::{why}" if why else f"main contains {a.sha}")
        return 1 if why else 0
    if a.cmd == "find":
        run, macos, said = find(SOURCES[a.what], a.repo, a.sha, ask)
        for line in said:
            print(line)
        if run is None:
            print(f"::notice::this run builds the release {a.what} itself")
        output = os.environ.get("GITHUB_OUTPUT")
        if output:
            with open(output, "a", encoding="utf-8") as out:
                out.write(f"prebuilt={run or ''}\nprebuilt-macos={run if macos else ''}\n")
        return 0
    bad = problems(a.platform, a.sha, git("rev-parse", f"{a.sha}^{{tree}}"), a.tag, a.dir)
    for line in bad:
        print(f"::error::{line}")
    if bad and a.run:
        print(f"::error::build them again: gh run rerun {a.run}; when it is green, start this job again")
    if not bad:
        print(f"the {a.platform} files in {a.dir} are the ones built from {a.sha} for {a.tag}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
