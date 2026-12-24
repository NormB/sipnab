#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Pass stamps for the git hooks: skip a check that already passed on the same inputs.

    gate-cache.py keys HOOK [--hook-file PATH]         "<step> <key>" per cached step, "info <text>" lines
    gate-cache.py hit HOOK STEP KEY [--line hook|step] [--quiet]
    gate-cache.py pass HOOK STEP KEY [STEP KEY ...] [--hook-file PATH]
    gate-cache.py classify [PATH ...]                  each path's class, then the change's
    gate-cache.py script-test-durations REPORT...      rewrite the shard durations from JUnit reports
    gate-cache.py list                                 the stamps of this worktree
    gate-cache.py clear                                remove them

In the host's heavy-run log from 2026-11-06T13:04Z to 2026-11-07T22:14Z, hook
runs were 631 of the 1,128 minutes of main-slot run time, and nine times a hand
run of the pre-commit hook that passed was followed, from the same directory,
by `git commit` running it again (40.4 minutes). When a cached step passes, the hook records a stamp under
`<git dir>/sipnab-gate-pass/`. A later run whose key is identical prints one
line naming the stamp and skips the step. Any difference in the key means the
step runs.

THE KEY is a SHA-256 over every input the step reads:

* the files: every tracked and untracked (not ignored) path with its content
  id, as git would store it (so an edit reverted before the run reads as no
  edit), and the ignored files outside build directories by content;
* for a step that reads every file (the source gates, the whole hook): also
  the index tree (`git write-tree`), HEAD, and the tags, because
  tests/release_delivery_test.rs and others read git history;
* for a build-only step (clippy, the bpf-types tests): only the paths
  `path_class` calls BUILD. A change of documentation alone leaves that key
  as it was, so those steps keep their stamp;
* a hash of the hook file and of every file under its scripts/ and .config/
  directories, so a changed hook or a changed script it calls is a new key;
* Cargo.lock, `rustc -Vv`, the cargo-nextest version, the Python and pytest
  versions, the codespell version;
* the environment variables that can change a verdict (`cache_env`);
* the step's command, as STEPS spells it (its feature set included). The
  test suite holds each spelling to the hook's text.

THE SOURCE GATES READ EVERY TRACKED FILE. tests/repo_hygiene_test.rs scans
every path `git ls-files` lists for conflict markers,
tests/private_identity_test.rs scans every tracked text file, and
tests/source_file_headers_test.rs reads the header of every tracked file. So
no change to a tracked path, documentation included, can skip them: their key
covers every file. A docs-only change skips the build-only steps, never the
source gates.

THE STAMP DIRECTORY is the COMMON git dir (`git rev-parse --git-common-dir`),
shared by every worktree of the clone. It was each worktree's own git dir at
first, so every new worktree started cold, and the release flow makes one per
release. Sharing is safe because the key covers the tree: a stamp is used in
another worktree only for identical inputs. Ignored files enter the key by
their content (a per-worktree cache in the worktree's own git dir spares
re-reading unchanged ones), so a copy of the G.729 vectors with other file
times gives the same key. Two worktrees writing at once is safe: each stamp is
a temporary file renamed into place. The failed-test record stays in each
worktree's own git dir.

A stamp is written only after its step passed, to a temporary file renamed into
place, and only when the step's key computed again at that moment equals the
key from the start of the run: a tree edited while the step ran gets no stamp.
A run that fails or is killed writes none. A stamp that does not parse, whose
checksum or key does not match its name, that is older than MAX_AGE or dated
in the future, is no stamp. Every write prunes the directory: stamps older
than MAX_AGE, all but the newest MAX_COUNT, and temporary files older than
TMP_MAX_AGE.

THE PARTS RECORDS, in PARTS_DIR inside the stamp directory, say why a stamp
was refused. `keys` records, for each step, a digest of each part of the key
it printed (for tools and env, a digest of each entry); `pass` compares that
record with the parts at the end and names the parts that differ:
"its inputs changed while it ran (changed: tags)". A record holds digests
only, never a value, because env admits CARGO_* variables, a registry token
among them. A record that is absent, damaged or expired makes the line say
the start was not recorded; it never decides whether a step runs. Records are
pruned with the stamps, counted apart. A script from before the records
ignores the directory.

SIPNAB_GATE_NO_CACHE=1 makes every lookup miss, so every step runs; a step
that passes still writes its stamp.

What the key cannot see: a test that reads state outside the repository (the
other worktrees of the clone, the home directory) can change its verdict
without changing the key. MAX_AGE bounds how long a stamp stands for such a
check; SIPNAB_GATE_NO_CACHE=1 re-checks at once.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.metadata
import json
import math
import os
import pathlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from xml.etree import ElementTree

SCHEMA = 1
STAMP_DIR = "sipnab-gate-pass"
# Inside STAMP_DIR: a digest of each part of a key as `keys` computed it at the
# start of a run, so `pass` can name the parts that changed while a step ran.
PARTS_DIR = "parts"
# A stamp stands for a week at most, and the directory keeps the newest 256.
MAX_AGE = 7 * 24 * 3600
MAX_COUNT = 256
# A temporary file this old belongs to a writer that died.
TMP_MAX_AGE = 3600
# A stamp dated later than this past the clock is from a clock that moved.
FUTURE_SLACK = 60

BUILD = "build"
DOCS = "docs"
ALL = "all"

# The steps each hook caches: (what the step reads, its command as the hook
# spells it). BUILD steps read the BUILD paths; ALL steps read every path.
# Only pre-commit caches steps. pre-push cached its tree gates (clippy,
# rustdoc, the feature rows, the prose linters, ...) until 2026-12-02, when
# they were left to CI, which runs each on the exact tree; what pre-push kept
# judges the pushed commits, the tags or state a key cannot hold.
STEPS: dict[str, dict[str, tuple[str, str]]] = {
    "pre-commit": {
        "hook": (ALL, 'echo -e "${GREEN}All pre-commit checks passed.${NC}"'),
        "clippy": (BUILD, "cargo clippy --workspace --all-features --all-targets --color never -- -D warnings"),
        "source-gates": (ALL, "python3 scripts/pin-gates.py --source-gates --allow-untracked"),
        "bpf-types": (BUILD, "cargo test -p sipnab-bpf-types -p sipnab-common --features sipnab-common/fleet --no-fail-fast --color never"),
        # ALL: the tests run scripts/check-message-identity.sh and read
        # scripts/check-dco.py, neither a build input.
        "message-check": (ALL, "cargo test -p sipnab-message-check --no-fail-fast --color never"),
    },
}

# ── The classifier ────────────────────────────────────────────────────────
#
# One rule: can this path change what cargo compiles? A path is DOCS only when
# it sits under a documentation root, is not Rust, not a manifest or toolchain
# file, and no Rust file includes it (`include_str!`, `include_bytes!`,
# `include!`). Everything else is BUILD, including every path this rule does
# not know: when unsure, it is code. DOCS does NOT mean the source gates may
# skip it: they read every tracked file (see the module docstring).

DOCS_ROOTS = ("docs/", "website/", "man/")
_BUILD_NAMES = re.compile(r"(^|/)(Cargo\.[^/]*|build\.rs|rust-toolchain(\.toml)?|\.rustfmt-toolchain)$")


def path_class(path: str, compiled: frozenset[str] | None) -> str:
    """BUILD when `path` can change what cargo compiles, else DOCS.

    `compiled` is what `compiled_references` found; None means an include
    could not be read, so every path is BUILD.
    """
    if compiled is None or path in compiled:
        return BUILD
    if path.endswith(".rs") or _BUILD_NAMES.search(path):
        return BUILD
    if path.startswith(DOCS_ROOTS):
        return DOCS
    if "/" not in path and path.lower().endswith(".md"):
        return DOCS
    return BUILD


# ── The script tests in shards ────────────────────────────────────────────
#
# Measured 2026-11-23: the whole scripts/tests run took 370 to 539 s alone,
# and at a load average near 15 a 598 s limit ended it at 90%. One quick-slot
# job (600 s) cannot hold it, so `pin-gates.py --script-tests --shard I/N`
# runs one shard of it a job. The split is by test file, deterministic, and
# balanced on SCRIPT_TEST_DURATIONS (pytest's own JUnit timing, summed per
# file; `gate-cache.py script-test-durations REPORT...` rewrites it).
#
# The pre-commit hook ran the whole set on every commit, and each shard that
# passed wrote a record toward the hook's stamp. The hook left them to CI on
# 2026-12-02 (CI's Check job runs `python3 -m pytest scripts/tests -q` on the
# exact tree), so a shard is now a run by hand and writes no stamp.
SCRIPTS_CWD = "scripts"
SCRIPT_TESTS_TARGET = "tests/"
# CI's command, run from SCRIPTS_CWD.
SCRIPT_TESTS_COMMAND = "python3 -m pytest tests/ -q"
SCRIPT_TEST_DURATIONS = ".config/script-test-durations.txt"
# Under the quick slot's 600 s cap, with room to end the session.
SHARD_BUDGET = 570
# pytest's defaults: python_files, and the directories norecursedirs skips.
_TEST_FILE = re.compile(r"^(test_.*|.*_test)\.py$")
_NORECURSE = re.compile(r"^(\..*|_darcs|build|CVS|dist|node_modules|venv|\{arch\}|.*\.egg|__pycache__)$")
_SHARD_SPEC = re.compile(r"^([1-9][0-9]*)/([1-9][0-9]*)$")


def script_tests_command() -> list[str]:
    """The script-test command, split; run in SCRIPTS_CWD."""
    argv = shlex.split(SCRIPT_TESTS_COMMAND)
    if argv.count(SCRIPT_TESTS_TARGET) != 1:
        raise ValueError(f"the script-test command names {SCRIPT_TESTS_TARGET!r} {argv.count(SCRIPT_TESTS_TARGET)} times")
    return argv


def script_test_files(root) -> list[str]:
    """The files pytest collects from the hook's target, relative to
    SCRIPTS_CWD and sorted: its default python_files under the target, minus
    the directories its norecursedirs leaves out."""
    base = pathlib.Path(root, SCRIPTS_CWD)
    top = base / SCRIPT_TESTS_TARGET
    found = []
    for dirpath, dirnames, filenames in os.walk(top):
        dirnames[:] = sorted(d for d in dirnames if not _NORECURSE.match(d))
        found += [pathlib.Path(dirpath, f).relative_to(base).as_posix() for f in filenames if _TEST_FILE.match(f)]
    return sorted(found)


def parse_durations(text: str) -> dict[str, float]:
    """`<seconds> <file>` a line; `#` lines and blank lines are skipped."""
    durations: dict[str, float] = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        try:
            if len(fields) != 2:
                raise ValueError("two fields expected")
            seconds = float(fields[0])
            if not math.isfinite(seconds) or seconds < 0:
                raise ValueError("not a finite count of seconds")
            if fields[1] in durations:
                raise ValueError(f"{fields[1]} named twice")
        except ValueError as e:
            raise ValueError(f"{SCRIPT_TEST_DURATIONS} line {number}: {e}: {line!r}") from None
        durations[fields[1]] = seconds
    return durations


def format_durations(durations: dict[str, float]) -> str:
    head = (
        "# Seconds each script test file took, summed over its test cases, from\n"
        "# pytest's own JUnit report. scripts/gate-cache.py balances the shards of\n"
        "# `pin-gates.py --script-tests --shard I/N` on them, and its\n"
        "# `script-test-durations REPORT...` command rewrites this file.\n"
    )
    return head + "".join(f"{durations[f]:.3f}\t{f}\n" for f in sorted(durations))


def read_durations(root) -> dict[str, float]:
    """The recorded durations; empty when the file is absent (equal weights)."""
    try:
        text = pathlib.Path(root, SCRIPT_TEST_DURATIONS).read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    return parse_durations(text)


def _match_file(reported: str, files: list[str]) -> str:
    """The test file a JUnit `file` attribute names; it is relative to
    pytest's rootdir, which may be the target, SCRIPTS_CWD or above."""
    hits = [f for f in files if f == reported or f.endswith("/" + reported) or reported.endswith("/" + f)]
    if len(hits) != 1:
        raise ValueError(f"the JUnit report names {reported!r}, which matches {len(hits)} test files")
    return hits[0]


def durations_from_junit(texts, files: list[str]) -> dict[str, float]:
    """Seconds per test file, summed over the test cases of pytest JUnit
    reports written with junit_family=xunit1 (the family that names the file)."""
    durations: dict[str, float] = {}
    for text in texts:
        for case in ElementTree.fromstring(text).iter("testcase"):
            reported = case.get("file")
            if not reported:
                raise ValueError("a test case names no file: write the report with -o junit_family=xunit1")
            path = _match_file(reported, files)
            durations[path] = durations.get(path, 0.0) + float(case.get("time") or 0.0)
    return durations


def shard_weights(files: list[str], durations: dict[str, float]) -> dict[str, float]:
    """Each file's weight: its duration, or the median of the files that have one."""
    known = sorted(durations[f] for f in files if f in durations)
    if not known:
        default = 1.0
    elif len(known) % 2:
        default = known[len(known) // 2]
    else:
        default = (known[len(known) // 2 - 1] + known[len(known) // 2]) / 2
    return {f: durations.get(f, default) for f in files}


def plan_shards(files, durations: dict[str, float], count: int) -> list[list[str]]:
    """Split `files` into `count` shards: the longest first, each to the
    lightest shard (the lowest index on a tie), so the plan depends on the
    files and the durations only. Each shard lists its files by name."""
    files = list(files)
    if len(set(files)) != len(files):
        raise ValueError("a test file is named twice")
    if count < 1:
        raise ValueError(f"{count} shards: at least one")
    if count > len(files):
        raise ValueError(f"{count} shards for {len(files)} test files: at most one shard a file")
    weights = shard_weights(files, durations)
    shards: list[list[str]] = [[] for _ in range(count)]
    loads = [0.0] * count
    for f in sorted(files, key=lambda f: (-weights[f], f)):
        i = min(range(count), key=lambda i: (loads[i], i))
        shards[i].append(f)
        loads[i] += weights[f]
    return [sorted(shard) for shard in shards]


def parse_shard(text: str) -> tuple[int, int]:
    """`I/N`, 1 <= I <= N."""
    m = _SHARD_SPEC.match(text)
    if not m or int(m.group(1)) > int(m.group(2)):
        raise ValueError(f"shard {text!r}: write I/N with 1 <= I <= N")
    return int(m.group(1)), int(m.group(2))


def shard_argv(files: list[str]) -> list[str]:
    """The hook's command with the shard's files in place of its target."""
    argv = script_tests_command()
    i = argv.index(SCRIPT_TESTS_TARGET)
    return argv[:i] + list(files) + argv[i + 1:]


def _end_session(proc) -> None:
    """End the session `proc` leads: SIGTERM to the whole group, up to 10 s
    for the leader, then SIGKILL to what is left. Both are sent while the
    leader is not yet reaped: an exited leader stays a zombie, which keeps its
    id, so the group id can belong to no other process. Then reap it."""
    if proc.returncode is not None:
        # Reaped already: its id may be another process's now.
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                break
            time.sleep(0.1)
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, ChildProcessError):
        pass
    proc.wait()


def run_in_session(argv, cwd, env, budget: float) -> int:
    """Run `argv` in a session of its own; end the whole session at `budget`
    seconds (status 124) or when this process receives SIGTERM, SIGINT or SIGHUP
    (SystemExit(128 + the signal), raised after the handlers are restored).

    The handler does not wait. The main thread is inside `proc.wait(timeout=)`,
    and on Python 3.12 each of its polls holds Popen's non-reentrant
    `_waitpid_lock`: a handler that waited (`_end_session` ends in an untimed
    `proc.wait()`) took the same lock and deadlocked the run. So the handler
    only kills the child's process group, while the child is unreaped (its
    zombie keeps the group id its own), and records the signal; the main
    thread's wait then returns and reaps it.
    """
    proc = subprocess.Popen(argv, cwd=cwd, env=env, start_new_session=True)
    received = []

    def end(signum, _frame):
        received.append(signum)
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    caught = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
    old = {sig: signal.signal(sig, end) for sig in caught}
    try:
        try:
            rc = proc.wait(timeout=budget)
        except subprocess.TimeoutExpired:
            _end_session(proc)
            rc = 124
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)
    if received:
        raise SystemExit(128 + received[0])
    return rc


def script_test_shard(root, env, index: int, count: int, *, budget: float = SHARD_BUDGET,
                      run=run_in_session, log=print) -> int:
    """Run shard `index` of `count` of the script tests on the tree at `root`.

    0 when it passed, the run's status when it failed (124 past `budget`),
    2 when the tree has no plan. Each run writes pytest's JUnit report to
    <git dir>/sipnab-script-tests-shard-I-of-N.xml, which
    `script-test-durations` reads.
    """
    root = pathlib.Path(root)
    name = f"script tests shard {index}/{count}"
    files = script_test_files(root)
    if not files:
        log(f"{name}: no script test under {SCRIPTS_CWD}/{SCRIPT_TESTS_TARGET}")
        return 2
    try:
        plan = plan_shards(files, read_durations(root), count)
    except ValueError as e:
        log(f"{name}: {e}")
        return 2
    mine = plan[index - 1]
    git_dir = pathlib.Path(_git(root, ["rev-parse", "--absolute-git-dir"], env, text=True).strip())
    report = git_dir / f"sipnab-script-tests-shard-{index}-of-{count}.xml"
    argv = shard_argv(mine) + ["--junitxml", str(report), "-o", "junit_family=xunit1"]
    log(f"{name}: {len(mine)} of {len(files)} test files")
    rc = run(argv, root / SCRIPTS_CWD, env, budget)
    if rc != 0:
        why = f"over its {budget:.0f} s budget" if rc == 124 else f"status {rc}"
        log(f"{name}: FAILED ({why})")
        return rc
    log(f"{name}: passed")
    return 0


def change_class(paths, compiled: frozenset[str] | None) -> str:
    """BUILD when any of `paths` is BUILD, DOCS when all are DOCS, "none" for no paths."""
    paths = list(paths)
    if not paths:
        return "none"
    if any(path_class(p, compiled) == BUILD for p in paths):
        return BUILD
    return DOCS


# Comments and string literals first, so an include written inside one is
# skipped whole; then the include macros themselves.
_LEX = re.compile(
    r"""
    (?P<line>//[^\n]*)
  | (?P<block>/\*.*?\*/)
  | (?P<raw>(?<![A-Za-z0-9_])b?r(?P<hashes>\#*)".*?"(?P=hashes))
  | (?P<str>(?<![A-Za-z0-9_])b?"(?:\\.|[^"\\])*")
  | (?P<char>(?<![A-Za-z0-9_])b?'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]+\}|.)|[^'\\\n])')
  | (?P<inc>(?<![A-Za-z0-9_])include(?:_str|_bytes)?!\s*\()
    """,
    re.X | re.S,
)
_LITERAL = re.compile(r'\s*"((?:\\.|[^"\\])*)"\s*\)')
_RAW_LITERAL = re.compile(r'\s*r(#*)"(.*?)"\1\s*\)', re.S)
_CONCAT = re.compile(
    r'\s*concat!\s*\(\s*env!\s*\(\s*"(CARGO_MANIFEST_DIR|OUT_DIR)"\s*\)\s*,\s*"((?:\\.|[^"\\])*)"\s*\)\s*\)'
)


class _Unreadable(Exception):
    """An include whose argument this rule cannot resolve."""


def _includes(source: str):
    """(kind, text) for every include macro in code: ("rel"|"manifest"|"out", path)."""
    for m in _LEX.finditer(source):
        if m.lastgroup != "inc":
            continue
        rest = source[m.end() :]
        lit = _LITERAL.match(rest)
        if lit:
            yield "rel", lit.group(1)
            continue
        raw = _RAW_LITERAL.match(rest)
        if raw:
            yield "rel", raw.group(2)
            continue
        cat = _CONCAT.match(rest)
        if cat:
            yield ("manifest" if cat.group(1) == "CARGO_MANIFEST_DIR" else "out"), cat.group(2)
            continue
        raise _Unreadable(rest[:60])


def _crate_root(path: str, manifests: set[str]) -> str:
    parts = path.split("/")[:-1]
    while parts:
        if "/".join(parts + ["Cargo.toml"]) in manifests:
            return "/".join(parts)
        parts.pop()
    return ""


def compiled_references(sources: dict[str, str], manifests: set[str] | None = None) -> frozenset[str] | None:
    """The repository paths the Rust files in `sources` include at compile time.

    `sources` maps a repository path to its text, `manifests` is the set of
    Cargo.toml paths (a manifest-relative include resolves from the nearest
    one above the file; the repository root when none is given). An include of
    build output (OUT_DIR) names no tree path. None when any include's argument
    cannot be read: the caller must then treat every path as BUILD.
    """
    manifests = manifests or set()
    found: set[str] = set()
    try:
        for path, text in sources.items():
            for kind, arg in _includes(text):
                if kind == "out":
                    continue
                if kind == "manifest":
                    base = _crate_root(path, manifests)
                    joined = os.path.join(base, arg.lstrip("/"))
                else:
                    joined = os.path.join(os.path.dirname(path), arg)
                norm = os.path.normpath(joined)
                if norm.startswith(".."):
                    continue
                found.add(norm.replace(os.sep, "/"))
    except _Unreadable:
        return None
    return frozenset(found)


# ── The snapshot of the inputs ────────────────────────────────────────────


@dataclasses.dataclass(frozen=True)
class Snapshot:
    """Everything a step key is computed from."""

    files: dict[str, str]
    ignored: dict[str, str]
    index_tree: str
    head: str
    tags: str
    tools: dict[str, str]
    env: dict[str, str]
    hook_scripts: str
    compiled: frozenset[str] | None


# Variables that can change a verdict: the toolchain's, cargo's, nextest's,
# the project's own, and the tool overrides the gates read.
_ENV_PREFIXES = ("RUST", "CARGO", "NEXTEST_", "SIPNAB_")
_ENV_NAMES = {"G729_VECTORS", "VALE_BIN", "CODESPELL_BIN", "PYANG_BIN", "YANGLINT_BIN", "ZOLA_BIN", "CC", "CXX"}
# ...and the ones that cannot: terminal styling, and this cache's own controls.
_ENV_SKIP_PREFIXES = ("CARGO_TERM_", "SIPNAB_GATE_")
_ENV_SKIP = {"SIPNAB_HOOK_ANY_TREE"}


def cache_env(env: dict[str, str]) -> dict[str, str]:
    """The variables of `env` that enter the key. GIT_* never do: `git commit`
    exports them to its hooks and a hand-run hook has none."""
    return {
        k: v
        for k, v in sorted(env.items())
        if (k.startswith(_ENV_PREFIXES) or k in _ENV_NAMES)
        and not k.startswith(_ENV_SKIP_PREFIXES)
        and k not in _ENV_SKIP
    }


def _git(root, args, env, check=True, text=False) -> bytes | str:
    out = subprocess.run(["git", *args], cwd=root, env=env, capture_output=True, check=False)
    if check and out.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {out.stderr.decode(errors='replace').strip()}")
    return out.stdout.decode(errors="surrogateescape") if text else out.stdout


def _split0(data: bytes) -> list[str]:
    return [p.decode(errors="surrogateescape") for p in data.split(b"\0") if p]


def tree_files(root, env) -> dict[str, str]:
    """Every tracked and untracked (not ignored) path under `root`, with a content id.

    A path whose working copy equals the index has the index's blob id; any
    other has the blob id git would give its working copy, with its mode
    (an executable bit is content to a hook script), a symbolic link's
    target, or "deleted".
    """
    files: dict[str, str] = {}
    for entry in _split0(_git(root, ["ls-files", "-s", "-z"], env)):
        meta, path = entry.split("\t", 1)
        mode, blob, stage = meta.split()
        files[path] = f"{mode}:{blob}" if stage == "0" else f"conflict:{stage}"
    changed = set(_split0(_git(root, ["diff", "--name-only", "--no-renames", "-z"], env)))
    changed |= set(_split0(_git(root, ["ls-files", "-o", "--exclude-standard", "-z"], env)))
    to_hash = []
    for path in sorted(changed):
        full = os.path.join(root, path)
        if os.path.islink(full):
            files[path] = "120000:" + os.readlink(full)
        elif os.path.isfile(full):
            to_hash.append(path)
        elif os.path.isdir(full):
            # A nested repository or a submodule: name it by its HEAD.
            head = _git(full, ["rev-parse", "-q", "--verify", "HEAD"], env, check=False, text=True)
            files[path] = "160000:" + head.strip()
        else:
            files[path] = "deleted"
    if to_hash:
        out = subprocess.run(
            ["git", "hash-object", "--stdin-paths"],
            cwd=root,
            env=env,
            input="\n".join(to_hash).encode(errors="surrogateescape") + b"\n",
            capture_output=True,
            check=True,
        )
        for path, blob in zip(to_hash, out.stdout.decode().split()):
            mode = "100755" if os.access(os.path.join(root, path), os.X_OK) else "100644"
            files[path] = f"{mode}:{blob}"
    return files


# Build output, bytecode and pytest's cache: written by every run, and no
# verdict reads them (the hook never passes pytest --lf or --ff). pytest's
# cache was walked at first, and the hook's own script-test run rewrote it, so
# the script-tests and whole-hook stamps were never written.
_UNWALKED = {"target", "__pycache__", ".pytest_cache", ".git", "node_modules"}


HASH_CACHE = "sipnab-gate-hashes.json"
# A cached hash is trusted only for a file whose mtime and ctime are this much
# older than the moment it was hashed. File times come from a coarse kernel
# clock, so a rewrite in the same tick that keeps the size and sets the mtime
# back keeps the whole stat; git's index has the same problem and the same
# answer ("racily clean"). Found when a test of exactly that rewrite failed
# only under load.
RACY_NS = 2_000_000_000


def _hash_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _content_id(path: str, rel: str, cache: dict) -> str:
    """An ignored file's id: its content, so a copy in another worktree, with
    other file times, has the same id. The hash is reused while size, mtime,
    ctime and inode are all unchanged; ctime moves on any write and cannot be
    set back, so a rewrite that restores the old mtime is still read."""
    st = os.lstat(path)
    if os.path.islink(path):
        return "120000:" + os.readlink(path)
    stat_key = [st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino]
    entry = cache.get(rel)
    if (
        isinstance(entry, list)
        and len(entry) == 6
        and entry[:4] == stat_key
        and isinstance(entry[5], int)
        and max(st.st_mtime_ns, st.st_ctime_ns) + RACY_NS < entry[5]
    ):
        return entry[4]
    hashed_at = time.time_ns()
    digest = _hash_file(path)
    cache[rel] = [*stat_key, digest, hashed_at]
    return digest


def load_hash_cache(path) -> dict:
    """The worktree's cache of ignored-file hashes; empty when absent or unreadable."""
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_hash_cache(path, cache: dict) -> None:
    path = pathlib.Path(path)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}-{os.urandom(4).hex()}")
    try:
        tmp.write_text(json.dumps(cache, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)


def ignored_files(root, env, cache: dict | None = None) -> dict[str, str]:
    """The ignored files under `root`, each by the SHA-256 of its content.

    Gitignored inputs change verdicts too: the G.729 test vectors, the Vale
    style packages, docs/design/backlog.local.md, website/data. Build
    directories, bytecode caches and installed node modules are not walked.
    An outside $G729_VECTORS is read the same way. `cache` (from
    load_hash_cache) spares re-reading a file whose stat is unchanged; it is
    updated in place, and paths no longer present are dropped from it.
    """
    cache = {} if cache is None else cache
    found: dict[str, str] = {}

    def walk(top: str, name: str):
        for dirpath, dirnames, filenames in os.walk(top):
            dirnames[:] = sorted(d for d in dirnames if d not in _UNWALKED)
            for f in sorted(filenames):
                full = os.path.join(dirpath, f)
                rel = os.path.join(name, os.path.relpath(full, top)).replace(os.sep, "/")
                found[rel] = _content_id(full, rel, cache)

    listing = _git(root, ["ls-files", "-o", "-i", "--exclude-standard", "--directory", "-z"], env)
    for entry in _split0(listing):
        parts = entry.rstrip("/").split("/")
        if _UNWALKED & set(parts):
            continue
        full = os.path.join(root, entry)
        if entry.endswith("/"):
            walk(full, entry.rstrip("/"))
        elif os.path.lexists(full):
            found[entry] = _content_id(full, entry, cache)
    vectors = env.get("G729_VECTORS")
    if vectors and os.path.isdir(vectors):
        walk(vectors, "$G729_VECTORS")
    for gone in set(cache) - set(found):
        del cache[gone]
    return found


def _run_version(cmd, cwd, env) -> str:
    try:
        out = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"absent: {type(e).__name__}"
    if out.returncode != 0:
        return f"absent: exit {out.returncode}"
    return out.stdout.decode(errors="replace").strip()


def _resolve(override: str | None, name: str, env) -> str | None:
    if override and os.access(override, os.X_OK):
        return override
    return shutil.which(name, path=env.get("PATH"))


def tool_versions(root, env) -> dict[str, str]:
    """The versions of every tool a cached step's verdict depends on."""
    tools = {
        "rustc": _run_version(["rustc", "-Vv"], root, env),
        "nextest": _run_version(["cargo", "nextest", "--version"], root, env).split("\n")[0],
        "python": sys.version,
    }
    try:
        tools["pytest"] = importlib.metadata.version("pytest")
    except importlib.metadata.PackageNotFoundError:
        tools["pytest"] = "absent"
    binary = _resolve(env.get("CODESPELL_BIN"), "codespell", env)
    tools["codespell"] = f"{binary}: {_run_version([binary, '--version'], root, env)}" if binary else "absent"
    return tools


def hook_scripts_hash(hook_file: str) -> str:
    """SHA-256 over the hook file and every file under its ../scripts and ../.config.

    The hook resolves the scripts it calls from its own location, so these are
    the scripts it runs, whichever tree it is pointed at.
    """
    h = hashlib.sha256()
    hook = pathlib.Path(hook_file).resolve()
    base = hook.parent.parent
    paths = [hook]
    for sub in ("scripts", ".config"):
        top = base / sub
        if top.is_dir():
            for dirpath, dirnames, filenames in os.walk(top):
                dirnames[:] = sorted(d for d in dirnames if d not in _UNWALKED)
                paths += [pathlib.Path(dirpath, f) for f in sorted(filenames)]
    for p in paths:
        h.update(str(p.relative_to(base) if p != hook else "HOOK").encode() + b"\0")
        try:
            h.update(hashlib.sha256(p.read_bytes()).digest())
        except OSError:
            h.update(b"unreadable")
    return h.hexdigest()


def snapshot(root, env, hook_file: str) -> Snapshot:
    """Read every input of every step from the tree at `root`."""
    files = tree_files(root, env)
    manifests = {p for p in files if p == "Cargo.toml" or p.endswith("/Cargo.toml")}
    candidates = _split0(
        _git(root, ["grep", "--untracked", "-z", "-l", "-E", r"include(_str|_bytes)?!", "--", "*.rs"], env, check=False)
    )
    sources = {}
    for path in candidates:
        try:
            sources[path] = pathlib.Path(root, path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    tags = _git(root, ["for-each-ref", "--format=%(objectname) %(refname)", "refs/tags"], env)
    cache_path = hash_cache_path(root, env)
    cache = load_hash_cache(cache_path)
    before = json.dumps(cache, sort_keys=True)
    ignored = ignored_files(root, env, cache)
    if json.dumps(cache, sort_keys=True) != before:
        save_hash_cache(cache_path, cache)
    return Snapshot(
        files=files,
        ignored=ignored,
        index_tree=_git(root, ["write-tree"], env, text=True).strip(),
        head=_git(root, ["rev-parse", "-q", "--verify", "HEAD"], env, check=False, text=True).strip() or "none",
        tags=hashlib.sha256(tags).hexdigest(),
        tools=tool_versions(root, env),
        env=cache_env(env),
        hook_scripts=hook_scripts_hash(hook_file),
        compiled=compiled_references(sources, manifests),
    )


def steps_of(hook: str, _snap: Snapshot) -> dict[str, tuple[str, str]]:
    """Every step `hook` caches for this tree: the fixed ones in STEPS. (The
    feature-matrix rows pre-push linted were steps too, read from the tree,
    until the hook left them to CI on 2026-12-02.)"""
    return dict(STEPS[hook])


def is_step_name(hook: str, step: str) -> bool:
    """Whether `step` can be a step of `hook`, without reading the tree."""
    return hook in STEPS and step in STEPS[hook]


def _digest(entries: dict[str, str]) -> str:
    h = hashlib.sha256()
    for path in sorted(entries):
        h.update(path.encode(errors="surrogateescape") + b"\0" + entries[path].encode() + b"\n")
    return h.hexdigest()


def step_parts(hook: str, step: str, snap: Snapshot) -> dict:
    """The inputs of `step` in `hook`, as the key is computed from them."""
    reads, command = steps_of(hook, snap)[step]
    parts = {
        "schema": SCHEMA,
        "hook": hook,
        "step": step,
        "command": command,
        "reads": reads,
        "hook_scripts": snap.hook_scripts,
        "tools": snap.tools,
        "env": snap.env,
        "cargo_lock": snap.files.get("Cargo.lock", "absent"),
    }
    if reads == BUILD:
        parts["files"] = _digest({p: i for p, i in snap.files.items() if path_class(p, snap.compiled) == BUILD})
        parts["ignored"] = _digest({p: i for p, i in snap.ignored.items() if path_class(p, snap.compiled) == BUILD})
    else:
        parts["files"] = _digest(snap.files)
        parts["ignored"] = _digest(snap.ignored)
        parts["index_tree"] = snap.index_tree
        parts["head"] = snap.head
        parts["tags"] = snap.tags
    return parts


def key_of(parts: dict) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


# ── The store ─────────────────────────────────────────────────────────────

_STAMP_NAME = re.compile(r"^(pre-commit|pre-push)\.[a-z0-9-]+\.[0-9a-f]{64}\.json$")
_TMP_NAME = re.compile(r"^(pre-commit|pre-push)\.[a-z0-9-]+\.[0-9a-f]{64}\.json\.tmp-")


def stamp_path(directory, hook: str, step: str, key: str) -> pathlib.Path:
    return pathlib.Path(directory, f"{hook}.{step}.{key}.json")


def _check(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "check"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def write_stamp(directory, hook: str, step: str, key: str, now: float, summary: dict) -> pathlib.Path | None:
    """Write the stamp atomically: a temporary file, renamed into place. Two
    worktrees can write one directory at once; a reader sees the old stamp or
    the new one, never part of either. None when no stamp was written."""
    directory = pathlib.Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    record = {
        "schema": SCHEMA,
        "hook": hook,
        "step": step,
        "key": key,
        "written": now,
        "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "summary": summary,
    }
    record["check"] = _check(record)
    final = stamp_path(directory, hook, step, key)
    tmp = final.with_name(f"{final.name}.tmp-{os.getpid()}-{os.urandom(4).hex()}")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(record, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, final)
    except FileNotFoundError:
        # Another process pruned the temporary file: no stamp, and no failure.
        return None
    finally:
        if tmp.exists():
            tmp.unlink()
    return final


def valid_stamp(directory, hook: str, step: str, key: str, now: float) -> dict | None:
    """The stamp for (hook, step, key) when it is whole, its own and current; else None."""
    try:
        record = json.loads(stamp_path(directory, hook, step, key).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or record.get("check") != _check(record):
        return None
    if (record.get("schema"), record.get("hook"), record.get("step"), record.get("key")) != (SCHEMA, hook, step, key):
        return None
    written = record.get("written")
    if not isinstance(written, (int, float)):
        return None
    if now - written > MAX_AGE or written - now > FUTURE_SLACK:
        return None
    return record


def _digest_value(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode(errors="surrogateescape")).hexdigest()


def parts_record(parts: dict) -> dict:
    """The parts of a key as digests only: each part's digest, and for a part
    that is a dict (tools, env) each entry's digest under its name. No value is
    kept: env admits CARGO_* variables, a registry token among them."""
    return {
        name: {k: _digest_value(v) for k, v in value.items()} if isinstance(value, dict) else _digest_value(value)
        for name, value in parts.items()
    }


def changed_parts(before: dict, after: dict) -> list[str]:
    """The sorted names of the parts that differ between two records; an entry
    of a dict part is named `part.entry` (env.RUSTFLAGS, tools.rustc)."""
    names = []
    for name in set(before) | set(after):
        a, b = before.get(name), after.get(name)
        if isinstance(a, dict) and isinstance(b, dict):
            names += [f"{name}.{k}" for k in set(a) | set(b) if a.get(k) != b.get(k)]
        elif a != b:
            names.append(name)
    return sorted(names)


def refusal_line(step: str, changed: list[str] | None) -> str:
    """The line `pass` prints for a step whose key changed while it ran."""
    head = f"  No pass stamp for {step}: its inputs changed while it ran"
    if not changed:
        return f"{head} (its inputs at the start were not recorded)."
    return f"{head} (changed: {', '.join(changed)})."


def write_parts(directory, hook: str, step: str, key: str, parts: dict, now: float) -> pathlib.Path | None:
    """Record the digests of `parts` for (hook, step, key), atomically, as
    write_stamp writes a stamp. None when no record was written."""
    folder = pathlib.Path(directory, PARTS_DIR)
    folder.mkdir(parents=True, exist_ok=True)
    record = {
        "schema": SCHEMA,
        "hook": hook,
        "step": step,
        "key": key,
        "written": now,
        "parts": parts_record(parts),
    }
    record["check"] = _check(record)
    final = stamp_path(folder, hook, step, key)
    tmp = final.with_name(f"{final.name}.tmp-{os.getpid()}-{os.urandom(4).hex()}")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(record, f, sort_keys=True)
        os.replace(tmp, final)
    except FileNotFoundError:
        return None
    finally:
        if tmp.exists():
            tmp.unlink()
    return final


def read_parts(directory, hook: str, step: str, key: str, now: float) -> dict | None:
    """The recorded digests for (hook, step, key) when the record is whole,
    its own and current; else None."""
    try:
        record = json.loads(stamp_path(pathlib.Path(directory, PARTS_DIR), hook, step, key).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or record.get("check") != _check(record):
        return None
    if (record.get("schema"), record.get("hook"), record.get("step"), record.get("key")) != (SCHEMA, hook, step, key):
        return None
    written = record.get("written")
    if not isinstance(written, (int, float)) or now - written > MAX_AGE or written - now > FUTURE_SLACK:
        return None
    parts = record.get("parts")
    return parts if isinstance(parts, dict) else None


def prune(directory, now: float, max_age: float = MAX_AGE, max_count: int = MAX_COUNT) -> list[pathlib.Path]:
    """Remove stamps older than `max_age`, all but the newest `max_count`, and
    temporary files older than TMP_MAX_AGE; the same, counted apart, for the
    parts records in PARTS_DIR. Other files are left alone."""
    directory = pathlib.Path(directory)
    removed = _prune_files(directory, now, max_age, max_count)
    removed += _prune_files(directory / PARTS_DIR, now, max_age, max_count)
    return removed


def _prune_files(directory: pathlib.Path, now: float, max_age: float, max_count: int) -> list[pathlib.Path]:
    if not directory.is_dir():
        return []
    removed = []
    stamps = []
    for p in directory.iterdir():
        try:
            mtime = p.stat().st_mtime
        except OSError:
            continue
        if _TMP_NAME.match(p.name):
            if now - mtime > TMP_MAX_AGE:
                removed.append(p)
        elif _STAMP_NAME.match(p.name):
            if now - mtime > max_age:
                removed.append(p)
            else:
                stamps.append((mtime, p))
    stamps.sort(reverse=True)
    removed += [p for _m, p in stamps[max_count:]]
    for p in removed:
        try:
            p.unlink()
        except OSError:
            pass
    return removed


# ── The command line ──────────────────────────────────────────────────────


def _env() -> dict[str, str]:
    return dict(os.environ)


def _root(env) -> str:
    return _git(".", ["rev-parse", "--show-toplevel"], env, text=True).strip()


def stamp_dir(root, env) -> pathlib.Path:
    """The COMMON git dir's stamp directory, shared by every worktree of the
    clone. The key covers the tree, so a stamp is used in another worktree only
    for identical inputs, and a new worktree no longer starts cold."""
    common = _git(root, ["rev-parse", "--path-format=absolute", "--git-common-dir"], env, text=True).strip()
    return pathlib.Path(common, STAMP_DIR).resolve()


def hash_cache_path(root, env) -> pathlib.Path:
    """The worktree's OWN git dir: the hash cache describes its files only."""
    return pathlib.Path(_git(root, ["rev-parse", "--absolute-git-dir"], env, text=True).strip(), HASH_CACHE)


def _stamp_dir(env) -> pathlib.Path:
    return stamp_dir(".", env)


def _default_hook_file(hook: str) -> str:
    return str(pathlib.Path(__file__).resolve().parent.parent / ".githooks" / hook)


def _no_cache(env) -> bool:
    return env.get("SIPNAB_GATE_NO_CACHE", "") not in ("", "0")


def cmd_keys(args) -> int:
    env = _env()
    root = _root(env)
    snap = snapshot(root, env, args.hook_file or _default_hook_file(args.hook))
    directory = _stamp_dir(env)
    now = time.time()
    for step in steps_of(args.hook, snap):
        parts = step_parts(args.hook, step, snap)
        key = key_of(parts)
        print(step, key)
        # The record only feeds the line `pass` prints when this key changes:
        # a store that cannot take it costs that line its detail, nothing more.
        try:
            write_parts(directory, args.hook, step, key, parts, now)
        except OSError:
            pass
    # "info" lines are for the hook to print when it does not skip outright.
    if _no_cache(env):
        print("info   Pass stamps... IGNORED (SIPNAB_GATE_NO_CACHE=1): every step runs")
    elif args.hook == "pre-commit":
        staged = _split0(_git(root, ["diff", "--cached", "--name-only", "--no-renames", "-z"], env, check=False))
        verdict = change_class(staged, snap.compiled)
        what = {
            "none": "nothing staged",
            DOCS: "no build input (clippy and the bpf-types tests can reuse a stamp; the source gates read every file)",
            BUILD: "build inputs",
        }[verdict]
        print(f"info   Staged change: {what}")
    return 0


def cmd_hit(args) -> int:
    env = _env()
    if _no_cache(env) or not is_step_name(args.hook, args.step):
        return 1
    record = valid_stamp(_stamp_dir(env), args.hook, args.step, args.key, time.time())
    if record is None:
        return 1
    if not args.quiet:
        when = record["written_utc"]
        if args.line == "hook":
            print(
                f"{args.hook}: PASSED before on these exact inputs; no check re-run "
                f"(stamp {args.key[:12]}, written {when}). Full run: SIPNAB_GATE_NO_CACHE=1"
            )
        else:
            print(f"CACHED (passed on these inputs: stamp {args.key[:12]}, {when})")
    return 0


def cmd_pass(args) -> int:
    """Stamp every (step, key) pair whose key the inputs still give, from ONE
    snapshot: the hooks collect the steps that passed and call this once, when
    they exit. A snapshot per step cost 13 per push."""
    env = _env()
    if len(args.pairs) % 2:
        print("gate-cache: pass takes STEP KEY pairs", file=sys.stderr)
        return 2
    pairs = list(zip(args.pairs[0::2], args.pairs[1::2]))
    if args.hook not in STEPS:
        print(f"gate-cache: no hook {args.hook!r}", file=sys.stderr)
        return 2
    root = _root(env)
    snap = snapshot(root, env, args.hook_file or _default_hook_file(args.hook))
    steps = steps_of(args.hook, snap)
    unknown = [step for step, _key in pairs if step not in steps]
    if unknown:
        print(f"gate-cache: no step {unknown[0]!r} in {args.hook}", file=sys.stderr)
        return 2
    directory = _stamp_dir(env)
    now = time.time()
    for step, key in pairs:
        parts = step_parts(args.hook, step, snap)
        if key_of(parts) != key:
            before = read_parts(directory, args.hook, step, key, now)
            print(refusal_line(step, None if before is None else changed_parts(before, parts_record(parts))))
            continue
        write_stamp(directory, args.hook, step, key, now, {"head": snap.head, "index_tree": snap.index_tree})
        if step == "hook":
            print(f"  Pass stamp {key[:12]} written: an identical run is skipped (SIPNAB_GATE_NO_CACHE=1 forces one).")
    prune(directory, now)
    return 0


def cmd_classify(args) -> int:
    env = _env()
    root = _root(env)
    snap = snapshot(root, env, _default_hook_file("pre-commit"))
    paths = args.paths or _split0(_git(root, ["diff", "--cached", "--name-only", "--no-renames", "-z"], env))
    for p in paths:
        print(f"{path_class(p, snap.compiled)}\t{p}")
    print(f"change\t{change_class(paths, snap.compiled)}")
    return 0


def cmd_script_test_durations(args) -> int:
    """Rewrite SCRIPT_TEST_DURATIONS from pytest JUnit reports (xunit1), one
    per shard of a run: `pin-gates.py --script-tests --shard I/N` writes them
    to <git dir>/sipnab-script-tests-shard-I-of-N.xml."""
    root = pathlib.Path(_root(_env()))
    texts = [pathlib.Path(p).read_text(encoding="utf-8") for p in args.reports]
    durations = durations_from_junit(texts, script_test_files(root))
    target = root / SCRIPT_TEST_DURATIONS
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(format_durations(durations), encoding="utf-8")
    print(f"wrote {target}: {len(durations)} test files, {sum(durations.values()):.0f} s in all")
    return 0


def cmd_list(_args) -> int:
    directory = _stamp_dir(_env())
    now = time.time()
    for p in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        m = re.match(r"^(pre-commit|pre-push)\.([a-z0-9-]+)\.([0-9a-f]{64})\.json$", p.name)
        if not m:
            continue
        record = valid_stamp(directory, m.group(1), m.group(2), m.group(3), now)
        state = record["written_utc"] if record else "INVALID (ignored)"
        print(f"{m.group(1)} {m.group(2)} {m.group(3)[:12]} {state}")
    return 0


def cmd_clear(_args) -> int:
    directory = _stamp_dir(_env())
    if directory.is_dir():
        shutil.rmtree(directory)
    print(f"removed {directory}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keys")
    k.add_argument("hook", choices=sorted(STEPS))
    k.add_argument("--hook-file")
    h = sub.add_parser("hit")
    h.add_argument("hook")
    h.add_argument("step")
    h.add_argument("key")
    h.add_argument("--line", choices=("hook", "step"), default="step")
    h.add_argument("--quiet", action="store_true")
    s = sub.add_parser("pass")
    s.add_argument("hook")
    s.add_argument("pairs", nargs="+", metavar="STEP KEY")
    s.add_argument("--hook-file")
    c = sub.add_parser("classify")
    c.add_argument("paths", nargs="*")
    d = sub.add_parser("script-test-durations")
    d.add_argument("reports", nargs="+", metavar="REPORT")
    sub.add_parser("list")
    sub.add_parser("clear")
    args = p.parse_args(argv)
    handlers = {
        "keys": cmd_keys,
        "hit": cmd_hit,
        "pass": cmd_pass,
        "classify": cmd_classify,
        "script-test-durations": cmd_script_test_durations,
        "list": cmd_list,
        "clear": cmd_clear,
    }
    try:
        return handlers[args.cmd](args)
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as e:
        print(f"gate-cache: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
