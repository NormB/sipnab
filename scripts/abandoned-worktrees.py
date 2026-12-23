#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Report the worktrees of this repository that are abandoned: safe to remove.

    scripts/abandoned-worktrees.py [--repo DIR] [--claims-dir DIR] [--offline] [--verbose]

A sipnab worktree costs 18-87 GB once its target/ is warm. This names the
ones nobody will miss, each with the command that removes it (the branch is
kept). It removes nothing itself.

WHY A COMMAND AND NOT A TEST. Until 2026-12-12 tests/repo_hygiene_test.rs
judged every worktree on the host inside the per-commit suite. So one
idle worktree failed an unrelated commit in another: on 2026-10-01
a worktree created seconds before, on 2026-11-23 a clean worktree in which
work had resumed (ABANDONED-WORKTREE-GATE-IGNORES-USE), on 2026-12-01 one whose
branch had an open PR in the landing queue (HYGIENE-GATE-READS-OTHER-
WORKTREES). A commit's result should depend only on the commit. The signal
that decides the last case, an open PR, needs GitHub, and a test may not
reach a network service; in CI the suite sees one worktree, so the check
only ever ran on the development host. The rule therefore lives here, run
by whoever looks after the host, and no commit waits on it.

WHERE IT RUNS. The pre-push hook runs it on every push (`--no-retry`) and
prints what it finds as a WARNING that never refuses the push, or NOT
CHECKED when it could not run; this command prints NOT CHECKED itself when
GitHub could not be read. So whoever pushes sees an abandoned worktree, and
no push waits on someone else's worktree.

THE RULE. A linked worktree is abandoned when ALL of these hold:
  * it is not the main checkout (`git worktree remove` refuses that one);
  * it is not locked (agent tools lock a worktree while they run);
  * no process has its working directory in it (/proc/*/cwd);
  * it holds no uncommitted change (`git status --porcelain`);
  * it holds no commit that is not on its upstream, or, with no upstream,
    on a remote branch or main;
  * its branch has no open PR. When GitHub cannot be read (--offline, no
    gh, no network, a timeout) a branch that is on a remote counts as in
    use, because it may have one;
  * no claim file touched in the last day names its path or its branch
    (--claims-dir, default $SIPNAB_CLAIMS_DIR; main and master name no
    worktree);
  * nothing moved in it for a day: the newest mtime of its git directory's
    HEAD, index, logs/HEAD, FETCH_HEAD, ORIG_HEAD and MERGE_HEAD, and of
    target/, target/debug, target/debug/deps, target/debug/.fingerprint and
    target/nextest (a build or test run writes there).
Anything that cannot be read counts as in use: a probe that fails never
names a worktree for removal.

Exit status: 0, no abandoned worktree; 1, at least one (each printed with
its `git worktree remove` line); 2, a usage error or a directory that is no
git repository.
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import typing

SCRIPTS = pathlib.Path(__file__).resolve().parent
REPO = SCRIPTS.parent

# How long a worktree, and a claim, must sit untouched before it counts as idle.
IDLE_AFTER = 24 * 3600

# Files whose mtime moves when anyone works in a worktree, relative to its git
# directory, then to the worktree itself (a build or a test run).
GIT_DIR_FILES = ("HEAD", "index", "logs/HEAD", "FETCH_HEAD", "ORIG_HEAD", "MERGE_HEAD")
BUILD_DIRS = ("target", "target/debug", "target/debug/deps", "target/debug/.fingerprint", "target/nextest")

# Branch names every claim mentions; they identify no worktree.
SHARED_BRANCHES = {"main", "master"}

# The one read of GitHub: every open PR's branch.
PR_LIST = ["pr", "list", "--state", "open", "--limit", "1000", "--json", "headRefName"]
GH_TIMEOUT = 30
NOT_CHECKED = ("open PRs: NOT CHECKED (GitHub could not be read); a branch on a remote counted as in use. "
               "Check online: python3 scripts/abandoned-worktrees.py")


def _load_gh_retry():
    name = "gh_retry_for_abandoned_worktrees"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, SCRIPTS / "gh-retry.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


gh_retry = _load_gh_retry()


@dataclasses.dataclass(frozen=True)
class Worktree:
    path: str
    branch: str | None  # None for a detached HEAD
    locked: bool
    main: bool


@dataclasses.dataclass(frozen=True)
class Facts:
    """What the probes found; None where a probe could not read."""

    dirty_lines: int | None
    commits_ahead: int | None
    last_activity: float | None
    process_inside: bool
    claimed: bool
    pr: str  # "open", "none" or "unknown"
    published: bool  # the branch is on a remote


# ── the rule, pure ──────────────────────────────────────────────────────────


def verdict(wt: Worktree, facts: Facts, now: float) -> tuple[bool, str]:
    """(abandoned, why): the reason it is kept, or what makes it abandoned."""
    if wt.main:
        return False, "the main checkout"
    if wt.locked:
        return False, "locked"
    if facts.process_inside:
        return False, "a process works in it"
    if facts.dirty_lines is None or facts.dirty_lines > 0:
        return False, "uncommitted changes (or the status could not be read)"
    if facts.commits_ahead is None or facts.commits_ahead > 0:
        return False, "unmerged commits (or they could not be counted)"
    if facts.pr == "open":
        return False, "its branch has an open PR"
    if facts.pr == "unknown" and facts.published:
        return False, "its branch is on a remote and the open PRs could not be read"
    if facts.claimed:
        return False, "a claim file touched in the last day names it"
    if facts.last_activity is None:
        return False, "its activity could not be read"
    idle = now - facts.last_activity
    if idle < IDLE_AFTER:
        return False, "active within the last day"
    return True, f"clean, nothing unmerged, no open PR, idle {idle / 86400:.0f} day(s)"


def parse_listing(text: str) -> list[Worktree]:
    """The worktrees of `git worktree list --porcelain`; the first is the main checkout."""
    found: list[Worktree] = []
    for block in re.split(r"\n\s*\n", text.strip()):
        lines = block.splitlines()
        if not lines or not lines[0].startswith("worktree "):
            continue
        path = lines[0][len("worktree "):]
        branch = next((ln[len("branch refs/heads/"):] for ln in lines if ln.startswith("branch refs/heads/")), None)
        locked = any(ln == "locked" or ln.startswith("locked ") for ln in lines)
        found.append(Worktree(path, branch, locked, main=not found))
    return found


def _norm(path: str) -> pathlib.PurePosixPath:
    return pathlib.PurePosixPath(path.rstrip("/") or "/")


def process_inside(path: str, cwds: typing.Iterable[str]) -> bool:
    """Whether a working directory in `cwds` is `path` or below it, by whole components."""
    root = _norm(path)
    return any(_norm(c) == root or root in _norm(c).parents for c in cwds)


def _names(text: str, token: str) -> bool:
    return re.search(rf"(?<![\w./-]){re.escape(token)}(?![\w./-])", text) is not None


def claimed(path: str, branch: str | None, claims: list[tuple[str, float]], now: float) -> bool:
    """Whether a claim touched within IDLE_AFTER names `path`, or its topic `branch`."""
    tokens = [path.rstrip("/")]
    if branch and branch not in SHARED_BRANCHES:
        tokens.append(branch)
    return any(now - mtime < IDLE_AFTER and any(_names(text, t) for t in tokens) for text, mtime in claims)


def pr_state(branch: str | None, open_branches: set[str] | None) -> str:
    if branch is None:
        return "none"
    if open_branches is None:
        return "unknown"
    return "open" if branch in open_branches else "none"


def newest_activity(git_dir: str, worktree: str, mtime: typing.Callable[[str], float | None]) -> float | None:
    """The newest mtime of the activity files; None when the git dir's HEAD cannot be read."""
    if mtime(f"{git_dir}/HEAD") is None:
        return None
    times = [mtime(f"{git_dir}/{f}") for f in GIT_DIR_FILES] + [mtime(f"{worktree}/{d}") for d in BUILD_DIRS]
    return max(t for t in times if t is not None)


# ── the probes, each injectable ─────────────────────────────────────────────


def git_env(environ: typing.Mapping[str, str]) -> dict[str, str]:
    """`environ` without GIT_* variables: under a hook they point a child git at the wrong repository."""
    return {k: v for k, v in environ.items() if not k.startswith("GIT_")}


def real_git(cwd: str, *args: str) -> tuple[int, str]:
    try:
        r = subprocess.run(["git", *args], cwd=cwd, env=git_env(os.environ), capture_output=True,
                           text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""
    return r.returncode, r.stdout


def real_cwds() -> list[str]:
    """Working directories of this host's processes (Linux /proc); empty elsewhere."""
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for pid in entries:
        if pid.isdigit():
            try:
                out.append(os.readlink(f"/proc/{pid}/cwd"))
            except OSError:
                continue
    return out


def real_mtime(path: str) -> float | None:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def _gh_runner(repo: str, delays: tuple[int, ...] = (5,)):
    def run(args):
        return gh_retry.gh(args, read=True, delays=delays,
                           runner=lambda cmd, **kw: subprocess.run(cmd, cwd=repo, timeout=GH_TIMEOUT, **kw))
    return run


def open_pr_branches(runner: typing.Callable[[list[str]], str]) -> set[str] | None:
    """The head branches of the open PRs; None when GitHub could not be read."""
    try:
        rows = json.loads(runner(list(PR_LIST)))
        return {row["headRefName"] for row in rows}
    except (gh_retry.GhError, OSError, subprocess.TimeoutExpired, ValueError, TypeError, KeyError):
        return None


def read_claims(directory: pathlib.Path | None) -> list[tuple[str, float]]:
    """(text, mtime) of each file in the claims directory; none when it is missing."""
    if directory is None:
        return []
    out = []
    try:
        entries = sorted(pathlib.Path(directory).iterdir())
    except OSError:
        return out
    for f in entries:
        try:
            if f.is_file():
                out.append((f.read_text(encoding="utf-8", errors="replace"), f.stat().st_mtime))
        except OSError:
            continue
    return out


@dataclasses.dataclass
class Host:
    git: typing.Callable[..., tuple[int, str]] = real_git
    cwds: typing.Callable[[], list[str]] = real_cwds
    mtime: typing.Callable[[str], float | None] = real_mtime
    prs: typing.Callable[[], set[str] | None] = lambda: None
    claims: typing.Callable[[], list[tuple[str, float]]] = lambda: []
    now: typing.Callable[[], float] = lambda: time.time()  # read at call time, so a test can set the clock


def _count(host: Host, cwd: str, *args: str) -> int | None:
    rc, out = host.git(cwd, *args)
    if rc != 0:
        return None
    try:
        return int(out.strip())
    except ValueError:
        return None


def _facts(wt: Worktree, host: Host, cwds, claims, open_branches, remote_refs, now) -> Facts:
    rc, status = host.git(wt.path, "status", "--porcelain")
    dirty = len(status.splitlines()) if rc == 0 else None
    ahead = _count(host, wt.path, "rev-list", "--count", "@{upstream}..HEAD")
    if ahead is None:
        # No upstream: count what no remote branch and no main holds. `refs/heads/main` by name:
        # `--branches=main` is a glob with an implied `/*` and matches refs/heads/main/* only.
        ahead = _count(host, wt.path, "rev-list", "--count", "HEAD", "--not", "--remotes", "refs/heads/main")
    rc, git_dir = host.git(wt.path, "rev-parse", "--absolute-git-dir")
    activity = newest_activity(git_dir.strip(), wt.path, host.mtime) if rc == 0 and git_dir.strip() else None
    published = wt.branch is not None and any(r.split("/", 1)[-1] == wt.branch for r in remote_refs)
    return Facts(dirty, ahead, activity, process_inside(wt.path, cwds),
                 claimed(wt.path, wt.branch, claims, now), pr_state(wt.branch, open_branches), published)


def judge(repo: str, host: Host) -> list[tuple[Worktree, bool, str]]:
    """Every worktree of `repo`, with (abandoned, why)."""
    rc, listing = host.git(repo, "worktree", "list", "--porcelain")
    if rc != 0:
        raise RuntimeError(f"{repo} is not a git repository (git worktree list failed)")
    worktrees = parse_listing(listing)
    now = host.now()
    cwds = host.cwds()
    claims = host.claims()
    open_branches = host.prs()
    rc, refs = host.git(repo, "for-each-ref", "--format=%(refname:short)", "refs/remotes")
    remote_refs = refs.split() if rc == 0 else []
    rows = []
    for wt in worktrees:
        if wt.main:
            rows.append((wt, False, "the main checkout"))
            continue
        abandoned, why = verdict(wt, _facts(wt, host, cwds, claims, open_branches, remote_refs, now), now)
        rows.append((wt, abandoned, why))
    return rows


def report(rows: list[tuple[Worktree, bool, str]], verbose: bool = False, prs_checked: bool = True) -> int:
    gone = [(wt, why) for wt, abandoned, why in rows if abandoned]
    if not prs_checked:
        print(NOT_CHECKED)
    if verbose:
        for wt, abandoned, why in rows:
            if not abandoned:
                print(f"kept {wt.path}: {why}")
    if not gone:
        print("no abandoned worktree")
        return 0
    print(f"{len(gone)} abandoned worktree(s), each safe to remove (the branch is kept):")
    for wt, why in gone:
        print(f"  {wt.path}: {why}")
        print(f"    git worktree remove {wt.path}")
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=str(REPO), help="a checkout of the repository (default: this one)")
    ap.add_argument("--claims-dir", default=os.environ.get("SIPNAB_CLAIMS_DIR"),
                    help="a directory of claim files (default: $SIPNAB_CLAIMS_DIR)")
    ap.add_argument("--offline", action="store_true", help="do not read GitHub; a published branch is in use")
    ap.add_argument("--no-retry", action="store_true",
                    help="read GitHub once, with no retry (the pre-push hook: an offline push does not wait)")
    ap.add_argument("--verbose", action="store_true", help="also print each kept worktree and why")
    args = ap.parse_args(argv)
    claims_dir = pathlib.Path(args.claims_dir) if args.claims_dir else None
    if not (pathlib.Path(args.repo) / ".git").exists():
        print(f"abandoned-worktrees: {args.repo} is not a git repository", file=sys.stderr)
        return 2
    open_branches = None if args.offline else open_pr_branches(
        _gh_runner(args.repo, () if args.no_retry else (5,)))
    host = Host(prs=lambda: open_branches, claims=lambda: read_claims(claims_dir))
    try:
        rows = judge(args.repo, host)
    except RuntimeError as e:
        print(f"abandoned-worktrees: {e}", file=sys.stderr)
        return 2
    return report(rows, args.verbose, prs_checked=open_branches is not None)


if __name__ == "__main__":
    sys.exit(main())
