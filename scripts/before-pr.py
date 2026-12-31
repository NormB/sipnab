#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Run here what GitHub runs for a pull request, before it is opened.

    before-pr.py [--push] [JOB ...]
    before-pr.py --list

The commands are not written here. The script reads the jobs of
.github/workflows/ and runs their steps, so that a step that changes there
changes here too. JOBS names every job that a pull request starts: it runs here,
or the reason says why only GitHub runs it. scripts/tests/test_before_pr.py
fails while a job is missing.

It checks the commit that is checked out, in this tree, one job after another. All
of them run, so that one round shows everything that fails. With JOB it runs only
the jobs of these names, for a look at one that failed.

`--push` then pushes the branch to origin and writes the commit status `before-pr`
on the commit. GitHub runs its checks all the same: the status is there to compare
the two.

What it does not do as GitHub does:

- The shards of the suite are one run.
- It installs no Debian package and changes no default toolchain. It names what is
  missing, with the command. The tools in ON_PATH have to be on the PATH in the
  version that the workflow pins, because their pinned archives are for x86_64.
- It skips the tests that need what this machine cannot have, and the last line names
  it: Landlock, where the kernel has none, and a .git directory, in a linked
  worktree. GitHub runs them.
- It restores and saves no cache. The target directory is this tree's own, and the
  downloads stay in target/before-pr.

Exit 0 when all passed, 1 when a job failed, 2 when nothing could be checked.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/tests"))
import workflow_yaml  # noqa: E402

REPOSITORY = "NormB/sipnab"
HERE = "here"
X86 = "only GitHub: it builds for x86_64 on x86_64"
READS = "only GitHub: a heavy check, for a change to the files that it reads"
RELEASE = "only GitHub: it builds the files of a release"
TEXT = "only GitHub: it reads the title and the text of the pull request, and who signed its commits"
SCANS = "only GitHub: code scanning keeps its results there"

JOBS = {
    "ci.yml": {
        "check": HERE, "check-python": HERE, "check-formal": HERE, "test": HERE, "test-results": HERE,
        "scripts": HERE, "pre-push-scenarios": HERE, "audit": HERE, "fuzz-check": HERE,
        "code-scanning-clean": SCANS,
        "ci-success": "only GitHub: it reads the results of the other jobs",
    },
    "ci-extended.yml": {
        "features": HERE,
        "rpm-packaging": "only GitHub: ten seconds there, and rpmbuild is on few machines",
        "ci-extended-success": "only GitHub: it reads the results of the other jobs",
    },
    "quality.yml": {"docs": HERE, "accessibility": HERE, "lighthouse": HERE, "clippy-sarif": X86},
    "contract.yml": {"contract": HERE},
    "codeql.yml": SCANS,
    "osv-scanner.yml": SCANS,
    "pr-text.yml": TEXT,
    "pr-closed.yml": "only GitHub: it ends the runs of a closed pull request",
    "binary-size.yml": X86,
    "docker.yml": RELEASE,
    "release.yml": RELEASE,
    "ci-full.yml": RELEASE,
    "reproducible.yml": READS,
    "fuzz.yml": READS,
    "memcheck.yml": READS,
    "mutants.yml": READS,
    "proofs.yml": READS,
    "sanitizers.yml": READS,
}

# The composite actions and others that prepare a runner of GitHub.
NOTHING = {"actions/checkout", "actions/cache", "actions/cache/restore", "actions/cache/save",
           "actions/download-artifact", "./.github/actions/free-disk", "./.github/actions/runner-target"}
# The tools of the archives for x86_64, by the name in the workflow.
ON_PATH = {"vale", "lychee", "zola", "pagefind", "cargo-audit", "cargo-deny"}
# The variable that names what the suite must find; it fails without it.
DEMANDS = "SIPNAB_REQUIRE_PREREQS"
# Variables that a desk has and a runner of GitHub does not.
DESK = ("SIPNAB_CORPUS", "SIPNAB_VCON_DATASETS", "RUSTUP_TOOLCHAIN", "CARGO_TARGET_DIR", "RUSTC_WRAPPER", "RUSTFLAGS")


class Refused(Exception):
    """Something that this script does not know, or that is missing here."""


TOKEN = re.compile(r"\s*(?:('(?:[^']|'')*')|(&&|\|\||==|!=|!|\(|\)|,)|([A-Za-z_][\w.-]*)|(\d+))")
WORDS = {"&&": " and ", "||": " or ", "!": " not ", "true": "True", "false": "False"}
STATUS = ("always", "cancelled", "success", "failure")


def evaluate(expression, known, failed=False):
    """The value of a GitHub expression. A name that `known` does not have is
    refused, and so is each form that the workflows do not use."""
    text, at, out = expression.strip(), 0, []
    while at < len(text):
        found = TOKEN.match(text, at)
        if not found:
            raise Refused(f"an expression that before-pr.py cannot read: {expression}")
        at = found.end()
        string, sign, name, number = found.groups()
        if string:
            out.append(repr(string[1:-1].replace("''", "'")))
        elif sign or name in (*WORDS, *STATUS, "startsWith", "format"):
            out.append(WORDS.get(sign or name, sign or name))
        elif number:
            out.append(repr(number))
        elif name in known:
            out.append(repr(known[name]))
        elif re.match(r"(needs|steps)\.[\w-]+\.(outputs|result)|env\.", name):
            out.append("''")
        else:
            raise Refused(f"{name!r} in {expression!r} is unknown to before-pr.py")
    calls = {"startsWith": lambda a, b: str(a).startswith(b), "format": lambda form, *of: form.format(*of),
             **dict(zip(STATUS, (lambda: True, lambda: False, lambda: not failed, lambda: failed)))}
    try:
        return eval("".join(out).strip(), {"__builtins__": {}}, calls)  # noqa: S307 -- the tokens above only
    except (SyntaxError, TypeError) as error:
        raise Refused(f"an expression that before-pr.py cannot read: {expression}") from error


def fill(text, known, failed=False):
    """TEXT with the value of each `${{ }}` in it."""
    def value(found):
        got = evaluate(found[1], known, failed)
        return {True: "true", False: "false", None: ""}.get(got, got) if isinstance(got, (bool, type(None))) else str(got)
    return re.sub(r"\$\{\{(.*?)\}\}", value, str(text), flags=re.S)


def holds(condition, known, failed=False):
    """Whether an `if:` lets a job or a step run. Without a status function in it, it
    asks for success as well."""
    if condition is None:
        return not failed
    text = re.sub(r"^\$\{\{(.*)\}\}$", r"\1", str(condition).strip(), flags=re.S)
    if not re.search(rf"\b({'|'.join(STATUS)})\(\)", text) and failed:
        return False
    return bool(evaluate(text, known, failed))


def absent():
    """The prerequisites of the suite that no package brings to this machine."""
    out = []
    try:
        modules = pathlib.Path("/sys/kernel/security/lsm").read_text(encoding="utf-8")
        if "landlock" not in modules.strip().split(","):
            out.append("landlock")
    except OSError:
        pass  # Unknown, so the tests that need it say it.
    if not (ROOT / ".git").is_dir():
        out.append("git-dir")
    return out


def possible(names):
    """A list of prerequisites that the suite demands, without what is absent."""
    return ",".join(one for one in names.split(",") if one not in absent())


def workflows():
    return {path.name: workflow_yaml.read(path.read_text(encoding="utf-8"))
            for path in sorted((ROOT / ".github/workflows").glob("*.yml"))}


def for_pull_requests(flow):
    triggers = flow["on"]
    return any(one in triggers for one in ("pull_request", "pull_request_target"))


def answer(*command):
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    return done.stdout.strip() if done.returncode == 0 else ""


def pinned(tool):
    """The version that ./.github/actions/pinned-tool pins for a tool."""
    text = (ROOT / ".github/actions/pinned-tool/action.yml").read_text(encoding="utf-8")
    return re.search(rf"^ +{tool.upper().replace('-', '_')}_VERSION: '([^']+)'$", text, re.M)[1]


def on_path(tool, version):
    if not shutil.which(tool):
        raise Refused(f"{tool} {version} is not on the PATH")
    said = answer(tool, "--version")
    if not re.search(rf"(?<![\d.]){re.escape(version)}(?![\d.])", said):
        raise Refused(f"{tool} on the PATH is not {version}, which the workflow pins: {said.splitlines()[:1]}")


class Job:
    """One job, as GitHub would run it: its variables, its outputs and its directory."""

    def __init__(self, env, known, temp):
        self.env, self.known, self.temp = env, known, temp
        self.failed, self.replaced = False, set()

    def run(self, steps, directory="."):
        for number, step in enumerate(steps):
            if not holds(step.get("if"), self.known, self.failed):
                continue
            name = step.get("name") or step.get("uses") or f"step {number + 1}"
            try:
                good = self.action(step) if "uses" in step else self.command(step, name, directory)
            except Refused as error:
                print(f"before-pr: {error}", flush=True)
                good = False
            if not good and step.get("continue-on-error") != "true":
                print(f"before-pr: FAILED: {name}", flush=True)
                self.failed = True
        return not self.failed

    def command(self, step, name, directory):
        env = {key: str(value) for key, value in step.get("env", {}).items()}
        used = re.findall(r"steps\.([\w-]+)\.outputs", " ".join(env.values()))
        if any(one in self.replaced for one in used):
            return True  # It installs a tool that is on the PATH already.
        print(f"-- {name}", flush=True)
        env = self.env | {key: fill(value, self.known, self.failed) for key, value in env.items()}
        script = fill(step["run"], self.known, self.failed)
        script = re.sub(rf"(?<={DEMANDS}=)[\w,-]+", lambda found: possible(found[0]), script)
        if DEMANDS in env:
            env[DEMANDS] = possible(env[DEMANDS])
        files = {}
        for key in ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT"):
            files[key] = self.temp / key.lower()
            files[key].write_text("")
            env[key] = str(files[key])
        shell = ["bash", "--noprofile", "--norc", "-eo", "pipefail"] if step.get("shell") == "bash" else ["bash", "-e"]
        where = ROOT / fill(step.get("working-directory", directory), self.known)
        done = subprocess.run([*shell, "-c", script], cwd=where, env=env, check=False)
        for key, value in assigned(files["GITHUB_ENV"].read_text()):
            self.env[key] = self.known[f"env.{key}"] = value
        for line in files["GITHUB_PATH"].read_text().splitlines():
            self.env["PATH"] = f"{line}:{self.env['PATH']}"
        if "id" in step:
            for key, value in assigned(files["GITHUB_OUTPUT"].read_text()):
                self.known[f"steps.{step['id']}.outputs.{key}"] = value
        return done.returncode == 0

    def action(self, step):
        uses, given = step["uses"].split("@")[0], step.get("with") or {}
        tool = given.get("tool") or given.get("name")
        if uses in NOTHING:
            return True
        if uses == "actions/upload-artifact":
            if given["name"].startswith("test-shard-"):  # test-results reads it.
                shutil.copytree(self.temp / "test-shard", self.temp / "shards/all", dirs_exist_ok=True)
            return True
        if uses == "./.github/actions/system-deps":
            missing = [one for one in given["packages"].split() if not answer("dpkg-query", "-W", "-f=${Version}", one)]
            if missing:
                raise Refused(f"missing here: sudo apt-get install {' '.join(missing)}")
            return True
        if uses == "./.github/actions/rust-toolchain":
            return self.toolchain(given)
        if uses == "./.github/actions/pagefind":
            on_path("pagefind", fill(given["version"], self.known))
            return True
        if tool in ON_PATH and uses in ("./.github/actions/pinned-tool", "./.github/actions/pinned-download"):
            on_path(tool, fill(given["version"], self.known) if "version" in given else pinned(tool))
            if "id" in step:
                self.replaced.add(step["id"])
            return True
        if not uses.startswith("./.github/actions/"):
            raise Refused(f"before-pr.py does not know the action {uses}")
        return self.composite(uses, step, given)

    def composite(self, uses, step, given):
        """An action of this repository: its steps, with its inputs."""
        flow = workflow_yaml.read((ROOT / uses / "action.yml").read_text(encoding="utf-8"))
        inputs = {f"inputs.{key}": one.get("default", "") for key, one in (flow.get("inputs") or {}).items()}
        inputs |= {f"inputs.{key}": fill(value, self.known) for key, value in given.items()}
        inner = Job(self.env, {**self.known, **inputs}, self.temp)
        good = inner.run(flow["runs"]["steps"])
        self.env = inner.env
        self.known |= {key: value for key, value in inner.known.items() if key.startswith("env.")}
        if "id" in step:
            for key, one in (flow.get("outputs") or {}).items():
                self.known[f"steps.{step['id']}.outputs.{key}"] = fill(one["value"], inner.known)
        return good

    def toolchain(self, given):
        flow = workflow_yaml.read((ROOT / ".github/actions/rust-toolchain/action.yml").read_text(encoding="utf-8"))
        default = flow["inputs"]["toolchain"]["default"]
        name = given.get("toolchain", default)
        extra = [word for key in ("component", "target") for one in given.get(f"{key}s", "").split(",") if one.strip()
                 for word in (f"--{key}", one.strip())]
        command = ["bash", "scripts/rustup-retry.sh", "toolchain", "install", name, "--profile", "minimal", *extra]
        if subprocess.run(command, cwd=ROOT, env=self.env, check=False).returncode != 0:
            return False
        if name != default:
            self.env["RUSTUP_TOOLCHAIN"] = name
        elif f"rustc {name} " not in answer("rustc", "--version"):
            raise Refused(f"the default toolchain here is not {name}: rustup override set {name}")
        return True


def assigned(text):
    """The `name=value` lines of a file that a step wrote for the next ones."""
    for line in text.splitlines():
        if "<<" in line.split("=", 1)[0]:
            raise Refused(f"a value of several lines that before-pr.py cannot read: {line}")
        if line:
            yield tuple(line.split("=", 1))


def cases(job):
    """The values of `matrix` and `strategy` for each run of a job. The shards of
    the suite are one."""
    matrix = (job.get("strategy") or {}).get("matrix") or {}
    out = [{}]
    for key, values in matrix.items():
        values = values[:1] if key == "shard" else values
        out = [{**one, f"matrix.{key}": value} for one in out for value in values]
    return [{**one, "strategy.job-index": "0", "strategy.job-total": "1"} for one in out]


def context(branch, head):
    return {
        "github.event_name": "pull_request", "github.repository": REPOSITORY, "github.head_ref": branch,
        "github.event.pull_request.head.repo.full_name": REPOSITORY, "github.event.pull_request.head.sha": head,
        "github.ref": "refs/pull/0/merge", "github.sha": head, "github.token": answer("gh", "auth", "token"),
        "runner.environment": "self-hosted", "runner.os": "Linux", "runner.temp": str(ROOT / "target/before-pr"),
        "runner.arch": {"aarch64": "ARM64", "x86_64": "X64"}[platform.machine()],
        "github.workspace": str(ROOT),
    }


def run_job(flow, name, known, results):
    """Runs every case of a job. True, False, or None when a pull request skips it."""
    job = flow["jobs"][name]
    temp = pathlib.Path(known["runner.temp"])
    good = None
    for case in cases(job):
        here = {**known, **case, **{f"needs.{one}.result": result for one, result in results.items()}}
        here["secrets.GITHUB_TOKEN"] = here["github.token"]
        if not holds(job.get("if"), here):
            continue
        env = {key: value for key, value in os.environ.items() if key not in DESK}
        env |= {"GITHUB_WORKSPACE": str(ROOT), "GITHUB_REPOSITORY": REPOSITORY, "RUNNER_TEMP": str(temp),
                "GITHUB_STEP_SUMMARY": str(temp / "summary.md"), "GITHUB_SHA": known["github.sha"]}
        for level in (flow, job):
            for key, value in (level.get("env") or {}).items():
                env[key] = here[f"env.{key}"] = fill(value, here)
        directory = ((job.get("defaults") or {}).get("run") or {}).get("working-directory", ".")
        good = Job(env, here, temp).run(job["steps"], directory) and good is not False
    return good


def clean():
    """Removes the Python environments that a job made, and the text that test-results writes.
    GitHub starts each job on a new tree, and the script tests read every file of
    this one."""
    subprocess.run(["git", "clean", "-ffdxq", "--", ":(glob).venv-*/**", ":(glob)test-output.txt"], cwd=ROOT, check=True)


def empty(temp):
    """Makes TEMP the new directory that GitHub gives a run, but for the pinned
    archives: the step that uses one checks its sum again."""
    temp.mkdir(parents=True, exist_ok=True)
    for old in temp.iterdir():
        if old.is_dir() and not old.is_symlink():
            if old.name != "sipnab-pinned":
                shutil.rmtree(old)
        else:
            old.unlink()


def here(names):
    """(workflow, job) of what runs here, in the order of the files."""
    every = [(flow, job) for flow, jobs in JOBS.items() if isinstance(jobs, dict) for job, where in jobs.items() if where == HERE]
    unknown = set(names) - {job for _, job in every}
    if unknown:
        raise Refused(f"no job of this name runs here: {', '.join(sorted(unknown))}. See --list")
    return [one for one in every if not names or one[1] in names]


def list_jobs():
    for flow, jobs in JOBS.items():
        for job, where in jobs.items() if isinstance(jobs, dict) else [("every job", jobs)]:
            print(f"{flow:18} {job:22} {where}")


def main(argv):
    parser = argparse.ArgumentParser(prog="before-pr.py", description=__doc__.split("\n\n")[0])
    parser.add_argument("--push", action="store_true", help="push the branch afterwards and leave the record")
    parser.add_argument("--list", action="store_true", help="print each job and where it runs")
    parser.add_argument("job", nargs="*", help="run only these jobs")
    options = parser.parse_args(argv)
    if options.list:
        list_jobs()
        return 0
    try:
        wanted = here(options.job)
        branch, head = answer("git", "symbolic-ref", "--short", "HEAD"), answer("git", "rev-parse", "HEAD")
        if options.push and (options.job or branch in ("", "main")):
            raise Refused("--push needs a branch that is not main, and every job")
        if answer("git", "status", "--porcelain"):
            raise Refused("commit your changes first: it checks a commit")
        subprocess.run(["git", "fetch", "--quiet", "--tags", "origin", "main"], cwd=ROOT, check=False)
        if subprocess.run(["git", "merge-base", "--is-ancestor", "origin/main", "HEAD"], cwd=ROOT, check=False).returncode:
            raise Refused("origin/main has commits that this branch lacks: rebase first")
    except Refused as error:
        print(f"before-pr: {error}", file=sys.stderr)
        return 2

    known, flows, results, started = context(branch, head), workflows(), {}, time.monotonic()
    empty(pathlib.Path(known["runner.temp"]))
    clean()
    for flow, name in wanted:
        print(f"== {flow} {name}", flush=True)
        begun = time.monotonic()
        try:
            good = run_job(flows[flow], name, known, results)
        except Refused as error:
            print(f"before-pr: {error}", flush=True)
            good = False
        clean()
        results[name] = {True: "success", False: "failure", None: "skipped"}[good]
        print(f"== {flow} {name}: {results[name]}, {time.monotonic() - begun:.0f} s", flush=True)
    failed = [name for name, result in results.items() if result == "failure"]
    if answer("git", "status", "--porcelain") or answer("git", "rev-parse", "HEAD") != head:
        failed.append("the tree changed while it was checked")
    if failed:
        print(f"before-pr: FAILED: {', '.join(failed)}", file=sys.stderr)
        return 1
    lacks = f", without the tests that need {' and '.join(absent())}" if absent() else ""
    print(f"before-pr: ok: {head}, {time.monotonic() - started:.0f} s{lacks}")
    if options.push:
        subprocess.run(["git", "push", "--force-with-lease", "--set-upstream", "origin", f"{head}:refs/heads/{branch}"], cwd=ROOT, check=True)
        subprocess.run(["gh", "api", "--silent", f"repos/{REPOSITORY}/statuses/{head}", "-f", "state=success", "-f", "context=before-pr",
                        "-f", f"description=Passed on {platform.system()} {platform.machine()}{lacks}"], cwd=ROOT, check=True)
        print(f"before-pr: pushed {branch} and left the record")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
