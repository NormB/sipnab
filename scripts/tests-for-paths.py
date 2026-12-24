#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Print the tests to run in the quick slot before a commit that touches PATHS.

    scripts/tests-for-paths.py [--format text|commands|chain|names|json] [--everywhere] PATH...
    scripts/tests-for-paths.py --whole-tree
    scripts/tests-for-paths.py --check

Before a commit, the agents' rules ask for every test that reads a touched
file to run first, in the quick slot, found with `git grep -l <touched path>`.
A gate that scans every file under src/ or tests/ names no file, so that
search never finds it, and the pre-commit hook was the first to fail such
gates twice on 2026-11-26: no_raw_stdout_print_test on one branch;
child_lifetime_test, homepage_claim_truth_test and unsafe_census_test on
another.

WHAT IS PRINTED. One job a line, each a command for `heavy-run --quick`, one
test binary a job (the quick slot refuses a whole suite), run the way the
hook runs it: `cargo nextest run --profile suite` with the hook's arguments
(scripts/parallel-tests.py's own command, each test in a process of its own),
unit tests as `--lib --bins`, the doctests as `cargo test --doc`, a member
crate as `cargo test -p` (as the hook runs sipnab-bpf-types):

* every test binary that names a touched path, includes a touched file as a
  module, or is the touched file; the library's unit tests (`--lib`) when it
  compiles a touched file;
* every whole-tree test binary (THE RULE, below) whose scope holds a touched
  path;
* before a binary's line, a quick job that builds what the test runs and a
  `--test` build does not, as .config/test-toolchain.toml declares it
  (`build`, read by the test too) and with the line's own cargo arguments,
  as CI's shards build it (parallel-tests.py shard_commands):
  examples_run_test's line failed in every fresh worktree without it
  (TESTS-FOR-PATHS-EXAMPLES-NOT-BUILT, 2026-12-03 and twice on 2026-12-12);
* `python3 scripts/pin-gates.py` once, in place of each selected binary that
  .config/pin-gates.txt runs (it runs them all in one job, against the index);
* the script tests in three shards, for every change (`script_tests_read`):
  CI's Check job runs them, and they read every tracked path;
* the steps that read source files: `bash scripts/preflight.sh` (vale and
  codespell over .config/*-paths.txt, the lists CI uses, and rustfmt) when a
  list holds a touched path or a .rs file changed; and each
  `python3 scripts/<name>.py` step of .githooks/pre-commit that names a
  touched path, is the touched script, or walks a directory or a path list
  (.config/*.txt) that holds one, by the rule below (STEP_RULE), with the
  hook's own arguments. RUNNERS names the hook's test runners, which are no
  step. On 2026-11-26 a hook failed in codespell on a changed .rs file.

THE ORDER. The likeliest miss first: (1) the whole-tree gates that run for
every change, and pin-gates.py; (2) the whole-tree gates whose scope holds the
change; (3) the tests that name, include or compile a touched file; (4) the
script-test shards. `--format chain` prints the jobs as one shell command,
each job joined to the next with `&&`, so the run stops at the first failure.

MEASURED on the development host, 2026-11-26 15:23-15:40 EST, each job its own
`heavy-run --quick` run, timed with its queue wait (0 s for all but one job,
which waited 30 s for the 1-minute load to fall from 29.75 under the cap of
28), after a warm build (`cargo test --features full --no-run`: 311 s in
slot A, after a 3184 s wait in its queue), with the binaries then run under
`cargo test`; they now run under nextest, as the hook runs them:
  src/lib.rs  61 jobs, 945 s: phase 1, 19 jobs, 187 s; phase 2, 35 jobs, 196 s;
              phase 3, 4 jobs, 0 s; phase 4, 3 shards, 562 s.
  README.md   47 jobs, 896 s: phase 1, 19 jobs, 187 s; phase 2, 12 jobs, 79 s;
              phase 3, 13 jobs, 68 s; phase 4, 3 shards, 562 s.
Of the 75 test binaries timed, 64 took 5 s or less and the slowest 71 s
(doc_commands_run_test); the --lib run took 63 s, pin-gates.py 74 s, a
script-test shard 140 to 218 s. The pre-commit hook on the same day, in the
main slot (17 runs in .heavy-run.log): median run 576 s, mean 677 s, mean
wait 348 s, median wait and run 1010 s. Phase 1 shows the whole-tree gates
that every change runs in about 3 minutes. (Until 2026-12-02 the shards that
passed wrote the hook's script-tests stamp; the hook no longer runs them.)

`--format text` (the default) ends each command with its reason as a shell
comment, so a line can be pasted as it is; `commands` prints the commands
alone, `names` the binary names, `json` a list of jobs with their phase.

THE RULE. A test binary is a whole-tree test when its test code lists a
directory: `read_dir` (of anything but /proc), `WalkDir`, `glob`, `git
ls-files` (tests/support/tracked.rs), `git grep` or `find`; or reads the
change set from git (`rev-list`, `merge-base`, `--name-only`,
`--name-status`, `--porcelain`: release_delivery_test's `git diff
--name-only <tag>`); or includes tests/support/source_scan.rs. A test binary's test code is every
file compiled into it (its own file and every module it includes, by
scripts/pin-gates.py's `reach`); a library's (src/lib.rs, crates/<c>/src/lib.rs)
is each file's text from its first `#[cfg(test)]` on, and each module
declared under `#[cfg(test)]`. Its scope is the tracked
paths its string literals name, word by word ("src", "src/tui", "{}/tests"); it runs
for every change when it lists the whole repository or its changes (git
ls-files, git grep, find, git history, a `read_dir` of the repository root,
a walk that skips "target" and ".git") or names no tracked directory at all. `--everywhere` drops the scope
and prints every whole-tree binary.

THE CENSUS (`--check`). A second count of the directory walks, found another
way: each file a binary's code mentions (a `name::` path, a `mod name`, a
".rs" literal) instead of the modules it resolves, each .rs file under a
library's src/ instead of its module tree, and a wider list of walking
calls (other crates, other commands). A binary the census finds and the rule
does not is a fault, unless EXEMPT names it with the reason it reads no
tracked directory. A new gate that walks the tree in a new way therefore fails
scripts/tests/test_tests_for_paths.py until the rule finds it.

Exit status: 0; 1 when `--check` finds a fault; 2 on a usage error or a path
outside the repository.
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib.util
import json
import os
import pathlib
import posixpath
import re
import sys
import tomllib
import typing

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

from lib_tracked import ls_files  # noqa: E402

PIN_LIST = ".config/pin-gates.txt"
# docs/internals/testing.md: "4,770 tests in 513 seconds, so N is 3".
SCRIPT_TEST_SHARDS = 3
QUICK = "heavy-run --quick -- "

# The command name is written in two halves: tests/support_selftest.rs refuses
# a quoted `ls-` + `files` in any script.
LISTING = "ls-" + "files"

# Binaries the census finds and the rule leaves out, each with the reason it
# reads no tracked directory. scripts/tests/test_tests_for_paths.py refuses a
# line the census does not need.
EXEMPT: dict[str, str] = {
    "tests/config_wiring_test.rs": "its `walkdir` is the name of a crate in the list it checks; it reads Cargo.toml",
    "tests/fleet_correlate_test.rs": "its one read_dir, in tests/support/fleet_center.rs, lists /proc/<pid>/fd",
    "tests/fleet_drill_test.rs": "its one read_dir, in tests/support/fleet_center.rs, lists /proc/<pid>/fd",
    "tests/fleet_member_cert_test.rs": "its one read_dir, in tests/support/fleet_center.rs, lists /proc/<pid>/fd",
    "tests/fleet_member_test.rs": "its one read_dir, in tests/support/fleet_center.rs, lists /proc/<pid>/fd",
    "tests/fleet_property_test.rs": "its `fleet_center::` is the library's module; it compiles no tests/support file",
    "tests/fleet_rollups_test.rs": "its one read_dir, in tests/support/fleet_center.rs, lists /proc/<pid>/fd",
    "tests/http_early_answer_test.rs": "its one read_dir, in tests/support/fleet_center.rs, lists /proc/<pid>/fd",
    "tests/tui_e2e_test.rs": "its one read_dir, in tests/support/tmux_pane.rs, lists /proc/<pid>/task",
    "tests/tui_terminal_loss_test.rs": "its one read_dir, in tests/support/tmux_pane.rs, lists /proc/<pid>/task",
}


def _load(stem: str, name: str):
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{stem}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


pg = _load("pin-gates", "pin_gates_for_tests_for_paths")
pt = _load("parallel-tests", "parallel_tests_for_tests_for_paths")
prereqs = _load("check-hook-prerequisites", "check_hook_prerequisites_for_tests_for_paths")

# ── the rule ────────────────────────────────────────────────────────────────

# (label, pattern) of each call that lists a directory, matched in code with
# its comment lines removed.
RULE: list[tuple[str, re.Pattern]] = [
    ("read_dir", re.compile(r'\bread_dir\s*\(\s*(?!&?\s*(?:format!\s*\(\s*)?"/proc)')),
    ("WalkDir", re.compile(r"\bWalkDir\b|\bwalkdir::")),
    ("glob", re.compile(r"\bglob::|\bglob\s*\(")),
    ("git " + LISTING, re.compile(r'\bls-files\b|"ls-"\s*,\s*"files"')),
    ("git grep", re.compile(r'"grep"')),
    ("find", re.compile(r'Command::new\(\s*"find"\s*\)')),
    # The change set itself: `git diff --name-only <tag>`, `git rev-list --count <tag>..HEAD`
    # (tests/release_delivery_test.rs). A word such as "diff" alone is no git argument.
    ("git history", re.compile(r'"(?:rev-list|merge-base|--name-only|--name-status|--porcelain)"')),
]
SOURCE_SCAN = "tests/support/source_scan.rs"
# Marks that list the whole repository, or every change to it, whatever literals the code holds.
WHOLE_REPO_MARKS = {"git " + LISTING, "git grep", "find", "git history"}
_ANCHOR = (
    r'(?:repo|repo_root|manifest_dir|workspace_root)\(\)'
    r'|Path::new\(\s*env!\(\s*"CARGO_MANIFEST_DIR"\s*\)\s*\)'
    r'|env!\(\s*"CARGO_MANIFEST_DIR"\s*\)'
    r'|"\."'
)
ROOT_WALK = re.compile(rf"\b(?:read_dir|WalkDir::new)\s*\(\s*&?\s*(?:{_ANCHOR})\s*\)")
_STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


class Tree:
    """The files of a tree, read on demand, and the list of its tracked paths."""

    def __init__(self, read: typing.Callable[[str], str | None], tracked: typing.Iterable[str]):
        self._read = read
        self.tracked = list(tracked)
        self._cache: dict[str, str | None] = {}

    def read(self, rel: str) -> str | None:
        if rel not in self._cache:
            text = self._read(rel)
            self._cache[rel] = None if text is None else text.replace("\r\n", "\n")
        return self._cache[rel]

    @classmethod
    def of_repo(cls, repo: pathlib.Path) -> "Tree":
        return cls(pg.tree_reader(repo), ls_files(repo))


@dataclasses.dataclass(frozen=True)
class Target:
    """One test binary: its file, its name, and the package it belongs to."""

    file: str
    name: str
    package: str | None  # None for the root package
    base: str  # "" for the root package, else "crates/<c>/"
    lib: bool = False  # the package's library unit tests (`--lib`), file is its src/lib.rs


@dataclasses.dataclass(frozen=True)
class Scope:
    everywhere: bool
    roots: frozenset[str]
    why: str


@dataclasses.dataclass
class Job:
    kind: str  # "cargo", "pin-gates" or "script-tests"
    name: str
    file: str | None
    command: str
    reasons: list[str]
    phase: int = 0  # the order the jobs run in: PHASE_* below


# The order of the jobs, the likeliest miss first: a whole-tree gate that
# runs for every change, then one whose scope holds the change, then a test
# that names or includes a touched file, then the script tests (about
# 170 s a shard). A run that stops at its first failure (`--format chain`)
# therefore shows the common miss in its first jobs.
PHASE_EVERYWHERE, PHASE_SCOPED, PHASE_NAMED, PHASE_SCRIPTS = 1, 2, 3, 4


def _members(tree: Tree) -> set[str] | None:
    """The workspace members of the root Cargo.toml, or None when it has none."""
    text = tree.read("Cargo.toml")
    if text is None:
        return None
    try:
        return set(tomllib.loads(text).get("workspace", {}).get("members", [])) or None
    except tomllib.TOMLDecodeError:
        return None


def _package(tree: Tree, crate: str) -> str | None:
    text = tree.read(f"{crate}/Cargo.toml")
    if text is None:
        return None
    try:
        return tomllib.loads(text).get("package", {}).get("name")
    except tomllib.TOMLDecodeError:
        return None


_TOP_TEST = re.compile(r"tests/([^/]+)\.rs")
_CRATE_TEST = re.compile(r"(.+)/tests/([^/]+)\.rs")
_CRATE_LIB = re.compile(r"(.+)/src/lib\.rs")


def targets(tree: Tree) -> list[Target]:
    """Every test binary: tests/*.rs and the root src/lib.rs's unit tests, and the
    same of each workspace member (<member>/tests/*.rs, <member>/src/lib.rs)."""
    found: list[Target] = []
    members = _members(tree)
    for rel in sorted(tree.tracked):
        if rel == "src/lib.rs":
            found.append(Target(rel, "lib", None, "", lib=True))
            continue
        top = _TOP_TEST.fullmatch(rel)
        if top:
            found.append(Target(rel, top.group(1), None, ""))
            continue
        crate = _CRATE_TEST.fullmatch(rel) or _CRATE_LIB.fullmatch(rel)
        if crate and (members is None or crate.group(1) in members):
            package = _package(tree, crate.group(1))
            if package and rel.endswith("/src/lib.rs"):
                found.append(Target(rel, f"{package} lib", package, crate.group(1) + "/", lib=True))
            elif package:
                found.append(Target(rel, crate.group(2), package, crate.group(1) + "/"))
    return found


def target_of(tree: Tree, file: str) -> Target:
    for target in targets(tree):
        if target.file == file:
            return target
    raise KeyError(f"{file} is no test binary")


def compiled(target: Target, tree: Tree) -> dict[str, str]:
    """{path: text} of the binary's file and every module it includes."""
    return pg.reach(target.file, tree.read)


# A module declared under `#[cfg(test)]`, with any attributes between: group 1
# holds those attributes (a `#[path]` among them), group 2 the module's name.
_TEST_MOD = re.compile(r"#\[cfg\(test\)\]\s*((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+([a-z0-9_]+)\s*;")


def _test_part(text: str) -> str:
    """The text from the first `#[cfg(test)]` attribute line on; "" when there is none."""
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#[cfg(test)]"):
            return "".join(lines[i:])
    return ""


def _module_of(path: str) -> str:
    name = posixpath.basename(path)
    return posixpath.basename(posixpath.dirname(path)) if name == "mod.rs" else name.removesuffix(".rs")


def test_code(target: Target, tree: Tree) -> dict[str, str]:
    """{path: text} of the code the binary compiles only for its tests.

    A test binary is test code throughout. In a library, a file's test code is
    its text from its first `#[cfg(test)]` on, and a module declared under
    `#[cfg(test)]` (with all it includes) is test code throughout. Production
    code that lists a directory (a capture directory, a spool) is not a gate.
    """
    if not target.lib:
        return compiled(target, tree)
    seen: dict[str, str] = {}
    todo = [(target.file, False)]
    while todo:
        rel, whole = todo.pop()
        if rel in seen:
            continue
        text = tree.read(rel)
        if text is None:
            continue
        code = pg._code(text)
        seen[rel] = text if whole else _test_part(code)
        gated = {m.group(2) for m in _TEST_MOD.finditer(code)}
        gated_paths = {
            posixpath.normpath(posixpath.join(posixpath.dirname(rel), p.group(1)))
            for m in _TEST_MOD.finditer(code) for p in pg._PATH_ATTR.finditer(m.group(1))
        }
        for included in pg.includes(rel, text, crate_root=rel == target.file):
            todo.append((included, whole or included in gated_paths or _module_of(included) in gated))
    return {rel: text for rel, text in seen.items() if text}


def marks(target: Target, tree: Tree) -> list[str]:
    """The labels of the rule that find a directory walk in the binary; empty for none."""
    files = test_code(target, tree)
    code = [pg._code(text) for text in files.values()]
    found = [label for label, pattern in RULE if any(pattern.search(c) for c in code)]
    if SOURCE_SCAN in files:
        found.append("source_scan.rs")
    return found


def _tops(tree: Tree, base: str) -> set[str]:
    return {p[len(base):].split("/", 1)[0] for p in tree.tracked if p.startswith(base) and len(p) > len(base)}


def literal_root(literal: str, tops: set[str]) -> str | None:
    """The tracked path a string literal names, from its first tracked top-level component."""
    parts = literal.split("/")
    for i, part in enumerate(parts):
        if part in tops:
            taken = []
            for piece in parts[i:]:
                if not piece or piece in (".", "..") or any(c in piece for c in "{}*?$"):
                    break
                taken.append(piece)
            return "/".join(taken)
    return None


def scope(target: Target, tree: Tree) -> Scope:
    """Where a whole-tree binary reads: everywhere, or under its literal roots."""
    found = marks(target, tree)
    if not found:
        return Scope(False, frozenset(), "lists no directory")
    code = [pg._code(text) for text in test_code(target, tree).values()]
    whole = sorted(WHOLE_REPO_MARKS.intersection(found))
    if whole:
        return Scope(True, frozenset(), f"lists the repository by {', '.join(whole)}")
    if any(ROOT_WALK.search(c) for c in code):
        return Scope(True, frozenset(), "lists the repository root")
    if any('"target"' in c and '".git"' in c for c in code):
        return Scope(True, frozenset(), "walks from the root, skipping target and .git")
    tops = _tops(tree, target.base)
    roots = set()
    for c in code:
        for m in _STRING.finditer(c):
            # A literal can be a sentence or a command line: each word is a path of its own.
            for word in m.group(1).split():
                root = literal_root(word.lstrip("`'\"([").rstrip("`'\"()[]:;,"), tops)
                if root:
                    roots.add(target.base + root)
    if not roots:
        return Scope(True, frozenset(), "names no tracked directory")
    return Scope(False, frozenset(roots), "")


def in_scope(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "/") or root.startswith(path + "/")


def _names(path: str, text: str) -> bool:
    return re.search(rf"(?<![\w./-]){re.escape(path)}(?![\w.-])", text) is not None


# ── selection ───────────────────────────────────────────────────────────────


def cargo_command(target: Target) -> str:
    """The quick line of one binary, run the way the hook runs it.

    The hook runs the root package's tests through scripts/parallel-tests.py:
    `cargo nextest run --profile suite` with pin-gates.py's CARGO_ARGS (which
    test_pin_gates.py holds to the hook), unit tests as `--lib --bins`. Each
    test then runs in a process of its own; under `cargo test` the unit tests
    are threads of one process, and on 2026-11-26 a quick line met a race on a
    process-wide counter that the hook cannot meet (REASSEMBLY-TALLY-TEST-RACE).
    A member crate runs under `cargo test -p`, as the hook runs sipnab-bpf-types.
    """
    if target.package is None:
        # The selection parallel-tests.py's shard_commands gives the unit tests, or one test binary.
        selection = ["--lib", "--bins"] if target.lib else ["--test", target.name]
        # Split as shard_commands splits: arguments after `--` go to the tests, after the selection.
        cargo, harness = pt.split_args(list(pg.CARGO_ARGS))
        return f"{QUICK}cargo " + " ".join(pt.nextest_command(cargo, selection, harness, None))
    if target.lib:
        return f"{QUICK}cargo test -p {target.package} --lib"
    return f"{QUICK}cargo test -p {target.package} --test {target.name}"


def declared_targets(tree: Tree) -> dict[str, tuple[str, ...]]:
    """{test binary: targets} from the tree's .config/test-toolchain.toml, the one place they are declared."""
    text = tree.read(prereqs.TEST_TOOLCHAIN)
    return {} if text is None else prereqs.declared_test_targets(text)


def target_check(target: Target, declared: dict[str, tuple[str, ...]]) -> str:
    """The prefix that checks a root test binary's declared targets before its quick line.

    A few read-only rustup calls, so it runs in the caller's shell rather than
    as a quick-slot job: plugin_example_test failed 0/8 on 2026-12-11 on a host
    without wasm32-unknown-unknown, after its build had started.
    """
    if target.package is None and not target.lib and declared.get(target.name):
        return f"python3 scripts/check-hook-prerequisites.py tests {target.name} && "
    return ""


class DeclarationError(ValueError):
    """.config/test-toolchain.toml holds an entry the selector cannot turn into a command."""


# The keys a table of .config/test-toolchain.toml may hold: a misspelled key
# would otherwise leave a test's quick line without the build it needs.
DECLARATION_KEYS = {"targets", "build"}
# One cargo target selection, and nothing else: the entry is printed into a
# shell line. Features and profiles are refused on purpose: the build takes
# them from the cargo arguments of the line it precedes, the one place they
# are set (TESTS-FOR-PATHS-EXAMPLES-NOT-BUILT).
BUILD_SELECTION = re.compile(r"--(?:examples|bins|(?:example|bin)=[a-z0-9_]+)")


def declared_builds(tree: Tree) -> dict[str, tuple[str, ...]]:
    """{test binary: cargo target selections} it needs built before it runs.

    Read from the `build` entries of .config/test-toolchain.toml, which the
    test itself reads too (tests/examples_run_test.rs). Raises
    DeclarationError on an entry that is not a list of target selections.
    """
    text = tree.read(prereqs.TEST_TOOLCHAIN)
    if text is None:
        return {}
    where = prereqs.TEST_TOOLCHAIN
    try:
        tables = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise DeclarationError(f"{where} is not TOML: {e}") from e
    found: dict[str, tuple[str, ...]] = {}
    for name, table in tables.items():
        if not isinstance(table, dict):
            raise DeclarationError(f"{where}: {name} must be a table, [{name}]")
        unknown = sorted(set(table) - DECLARATION_KEYS)
        if unknown:
            raise DeclarationError(f"{where}: [{name}] has unknown key(s) {', '.join(unknown)}; "
                                   f"known: {', '.join(sorted(DECLARATION_KEYS))}")
        build = table.get("build", [])
        if not isinstance(build, list):
            raise DeclarationError(f"{where}: [{name}] build must be a list of cargo target selections")
        for entry in build:
            if not isinstance(entry, str) or not BUILD_SELECTION.fullmatch(entry):
                raise DeclarationError(
                    f"{where}: [{name}] build entry {entry!r} is not one cargo target selection "
                    "(--examples, --bins, --example=NAME, --bin=NAME); features and profiles come "
                    "from the test's own cargo arguments")
        if build:
            found[name] = tuple(dict.fromkeys(build))
    return found


def build_command(selection: tuple[str, ...] | list[str]) -> str:
    """The quick job that builds `selection` with the cargo arguments of a test line.

    The cargo arguments split as scripts/parallel-tests.py's shard_commands
    splits them, so a declared `--examples` gives exactly the build CI's shards
    run before their tests, and arguments after `--` stay with the tests.
    """
    cargo, _harness = pt.split_args(list(pg.CARGO_ARGS))
    return f"{QUICK}cargo " + " ".join(["build", *cargo, *selection])


def build_first(target: Target, builds: dict[str, tuple[str, ...]]) -> str:
    """The build a root test binary declares, joined before its quick line; "" when none."""
    if target.package is None and not target.lib and builds.get(target.name):
        return build_command(builds[target.name]) + " && "
    return ""


def doctest_command() -> str:
    """The hook's doctest run, nextest's second command in scripts/parallel-tests.py."""
    return f"{QUICK}cargo " + " ".join(pt.suite_commands(list(pg.CARGO_ARGS))[1])


def _pin_binaries(tree: Tree) -> set[str]:
    text = tree.read(PIN_LIST)
    if text is None:
        return set()
    run, _excluded, _problems = pg.parse_list(text)
    return set(run)


def script_tests_read(paths: list[str]) -> bool:
    """Whether the script tests can read a change to `paths`: always.

    Measured 2026-11-23: inotify watched every directory of a worktree while
    the whole scripts/tests run went (4638 tests), and it opened every tracked
    file but one symlink, whose target it opened. Rust sources are read for
    what they say (test_rfc_links, test_feature_rows_for,
    test_check_line_drift, test_pin_gates). So every change, an empty one
    included, can change what they report. The pre-commit hook asked the same
    rule (gate-cache.py's script_tests_needed) until it left the script tests
    to CI on 2026-12-02.
    """
    del paths
    return True


def select(
    tree: Tree,
    paths: list[str],
    *,
    everywhere: bool = False,
    script_tests_needed: typing.Callable[[list[str]], bool] | None = None,
) -> list[Job]:
    """The quick-slot jobs a change to `paths` (repository-relative) needs."""
    if script_tests_needed is None:
        script_tests_needed = script_tests_read
    jobs: list[Job] = []
    builds = declared_builds(tree)
    declared = declared_targets(tree)
    for target in targets(tree):
        files = compiled(target, tree)
        tests = test_code(target, tree)
        reasons = []
        for path in paths:
            local = path[len(target.base):] if target.base and path.startswith(target.base) else None
            if target.lib and path in files:
                reasons.append(f"compiles {path}")
            elif path == target.file:
                reasons.append("is the test binary")
            elif path in files:
                reasons.append(f"includes {path}")
            elif any(_names(path, t) or (local and _names(local, t)) for t in tests.values()):
                reasons.append(f"names {path}")
        found = marks(target, tree)
        phase = PHASE_NAMED
        if found:
            sc = scope(target, tree)
            if sc.everywhere:
                reasons.append(f"walks the whole tree: {sc.why} ({', '.join(found)})")
                phase = PHASE_EVERYWHERE
            elif everywhere or any(in_scope(p, r) for p in paths for r in sc.roots):
                reasons.append(f"walks {', '.join(sorted(sc.roots))} ({', '.join(found)})")
                phase = PHASE_SCOPED
        if reasons:
            command = target_check(target, declared) + build_first(target, builds) + cargo_command(target)
            jobs.append(Job("cargo", target.name, target.file, command, reasons, phase))
        compiles = [p for p in paths if target.lib and target.package is None and p in files]
        if compiles:
            jobs.append(Job("cargo", "doctests", None, doctest_command(),
                            [f"CI's suite runs the doctests of the library, which compiles {', '.join(compiles)}"],
                            PHASE_NAMED))
    pins = _pin_binaries(tree)
    folded = [j for j in jobs if j.name in pins and j.file == f"tests/{j.name}.rs"]
    if folded:
        jobs = [j for j in jobs if j not in folded]
        jobs.append(Job("pin-gates", "pin-gates", None, f"{QUICK}python3 scripts/pin-gates.py",
                        [f"runs {', '.join(j.name for j in folded)}"], PHASE_EVERYWHERE))
    if script_tests_needed(list(paths)):
        for i in range(1, SCRIPT_TEST_SHARDS + 1):
            shard = f"{i}/{SCRIPT_TEST_SHARDS}"
            jobs.append(Job("script-tests", f"script-tests {shard}", None,
                            f"{QUICK}python3 scripts/pin-gates.py --script-tests --shard {shard}",
                            ["CI's Check job runs the script tests, and they read every tracked path"],
                            PHASE_SCRIPTS))
    jobs += step_jobs(tree, paths, everywhere=everywhere)
    return sorted(jobs, key=lambda j: (j.phase, j.name))


# ── the hook's own steps ────────────────────────────────────────────────────
#
# 2026-11-26 15:5x: a commit hook failed in codespell, which runs over the
# paths .config/codespell-paths.txt lists, on a word in a changed
# src/sip/dialog_store/placed_tests.rs: the agent had run codespell on its
# message only. A step of the pre-commit hook that reads source files, by a
# path list or by a walk of the tree, is selected by the same rule as a test.

HOOK = ".githooks/pre-commit"
# The path lists of the prose gates (vale, codespell): `.config/<gate>-paths.txt`.
# scripts/prose-gates.sh runs each over its list, for the hook and for
# scripts/preflight.sh, which also runs scripts/check-rustfmt.sh over every
# tracked .rs file.
PATH_LIST = re.compile(r"\.config/[\w-]+-paths\.txt")
PROSE_COMMAND = f"{QUICK}bash scripts/preflight.sh"
# Scripts the hook runs that are no step of their own, each with the reason.
# --check refuses a line the hook no longer runs.
RUNNERS: dict[str, str] = {
    "scripts/pin-gates.py": "runs test binaries, which this script selects one by one",
    "scripts/release-only.py": "decides whether the hook runs the source gates or the release tests",
    "scripts/check-hook-prerequisites.py": "heavy-run runs it before it queues a hook",
}
_STEP = re.compile(r"\bpython3\s+(?:-I\s+)?(scripts/[\w.-]+\.py)((?:[ \t]+[^\s\"'$`()|;&<>]+)*)")
_PY_STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"' r"|'((?:[^'\\\n]|\\.)*)'")
STEP_RULE: list[tuple[str, re.Pattern]] = [
    ("os.walk", re.compile(r"\bos\.walk\s*\(")),
    ("listdir", re.compile(r"\bos\.(?:listdir|scandir)\s*\(")),
    ("iterdir", re.compile(r"\.iterdir\s*\(")),
    ("glob", re.compile(r"\.r?glob\s*\(|\bglob\.i?glob\s*\(")),
    ("git " + LISTING, re.compile(r"\blib_tracked\b|\bls_files\s*\(|[\"']ls-[\"']\s*\+?\s*[\"']files[\"']")),
    ("git grep", re.compile(r"[\"']grep[\"']")),
    ("git history", re.compile(r"[\"'](?:rev-list|merge-base|--name-only|--name-status|--porcelain)[\"']")),
]
STEP_CENSUS: list[tuple[str, re.Pattern]] = [
    ("os.walk", re.compile(r"\bwalk\s*\(")),
    ("listdir", re.compile(r"\b(?:listdir|scandir)\b")),
    ("iterdir", re.compile(r"\biterdir\b")),
    ("glob", re.compile(r"\b(?:r?glob|iglob|fnmatch)\b")),
    ("git " + LISTING, re.compile(r"\bls-files\b|\bls_files\b|\blib_tracked\b")),
    ("a listing command", re.compile(r"[\"'](?:grep|find)[\"']")),
    ("git history", re.compile(r"[\"'](?:rev-list|merge-base|whatchanged|--name-only|--name-status|--porcelain|--stat)[\"']")),
]


@dataclasses.dataclass(frozen=True)
class Step:
    script: str
    command: str


def hook_steps(tree: Tree, runners: dict[str, str] | None = None) -> list[Step]:
    """The `python3 scripts/<name>.py ...` commands the pre-commit hook runs, in order, runners aside.

    A comment line is none, nor a command inside a quoted string (the hook's
    `echo "  Fix: python3 scripts/x.py --apply"`). Redirections, pipes and
    conditions around a command are not part of it.
    """
    runners = RUNNERS if runners is None else runners
    found: list[Step] = []
    for line in (tree.read(HOOK) or "").splitlines():
        if line.lstrip().startswith("#"):
            continue
        for m in _STEP.finditer(line):
            if line[:m.start()].count('"') % 2:
                continue
            args = m.group(2).split()
            if args and args[-1].isdigit() and line[m.end():m.end() + 1] == ">":
                args = args[:-1]  # the `2` of `2>`
            step = Step(m.group(1), " ".join(["python3", m.group(1), *args]))
            if step.script not in runners and step.script not in {s.script for s in found}:
                found.append(step)
    return found


def _hook_runs(tree: Tree) -> set[str]:
    return {s.script for s in hook_steps(tree, runners={})}


def _py_code(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _script_stems(tree: Tree) -> dict[str, str]:
    return {p[len("scripts/"):-3]: p for p in tree.tracked
            if p.startswith("scripts/") and p.endswith(".py") and "/" not in p[len("scripts/"):]}


_IMPORT = re.compile(r"^\s*(?:from\s+(\w+)\s+import\b|import\s+([\w ,]+))", re.M)
_PY_FILE = re.compile(r"[\"']([\w-]+)\.py[\"']")


def step_code(script: str, tree: Tree) -> dict[str, str]:
    """{path: code} of a step's script and every script of scripts/ it loads, at any depth:
    by import, by a "name.py" literal (importlib), or by a "name" literal of a script's own name."""
    stems = _script_stems(tree)
    found: dict[str, str] = {}
    todo = [script]
    while todo:
        rel = todo.pop()
        if rel in found:
            continue
        text = tree.read(rel)
        if text is None:
            continue
        code = _py_code(text)
        found[rel] = code
        names = _PY_FILE.findall(code)
        names += [m.group(1) or m.group(2) for m in _PY_STRING.finditer(code) if (m.group(1) or m.group(2)) in stems]
        for m in _IMPORT.finditer(code):
            names += [m.group(1)] if m.group(1) else [x.strip() for x in m.group(2).split(",")]
        todo.extend(stems[n] for n in names if n in stems)
    return found


def _list_entries(tree: Tree, rel: str) -> list[str]:
    """The paths of a list file: one or more a line, `#` comments and blank lines aside."""
    return [word.rstrip("/") for line in (tree.read(rel) or "").splitlines()
            for word in line.split("#", 1)[0].split() if word.rstrip("/")]


def step_scope(step: Step, tree: Tree) -> tuple[list[str], Scope]:
    """(the rule's marks, the scope) of a hook step, as for a test binary."""
    code = list(step_code(step.script, tree).values())
    found = [label for label, pattern in STEP_RULE if any(pattern.search(c) for c in code)]
    lists = sorted({m.group(0) for c in code for m in re.finditer(r"\.config/[\w.-]+\.txt", c)}
                   & set(tree.tracked))
    if lists:
        found.append("path list")
    if not found:
        return [], Scope(False, frozenset(), "lists no directory")
    whole = sorted(WHOLE_REPO_MARKS.intersection(found))
    if whole:
        return found, Scope(True, frozenset(), f"lists the repository by {', '.join(whole)}")
    tops = _tops(tree, "")
    roots = {e for rel in lists for e in _list_entries(tree, rel)}
    for c in code:
        for m in _PY_STRING.finditer(c):
            for word in (m.group(1) if m.group(1) is not None else m.group(2)).split():
                root = literal_root(word.lstrip("`'\"([").rstrip("`'\"()[]:;,"), tops)
                if root:
                    roots.add(root)
    if not roots:
        return found, Scope(True, frozenset(), "names no tracked directory")
    return found, Scope(False, frozenset(roots), "")


def step_jobs(tree: Tree, paths: list[str], *, everywhere: bool = False) -> list[Job]:
    """The hook's own steps a change to `paths` needs: the prose gates, and each step the rule finds."""
    jobs: list[Job] = []
    prose: list[str] = []
    lists = sorted(p for p in tree.tracked if PATH_LIST.fullmatch(p))
    for path in paths:
        for rel in lists:
            if any(in_scope(path, entry) for entry in _list_entries(tree, rel)):
                prose.append(f"{posixpath.basename(rel)} holds {path}")
    if any(p.endswith(".rs") for p in paths):
        prose.append("check-rustfmt.sh formats every tracked .rs file")
    if prose:
        jobs.append(Job("hook-step", "prose gates", None, PROSE_COMMAND, prose, PHASE_EVERYWHERE))
    for step in hook_steps(tree):
        code = step_code(step.script, tree)
        reasons, phase = [], PHASE_NAMED
        for path in paths:
            if path == step.script:
                reasons.append("is the hook step")
            elif path in code:
                reasons.append(f"includes {path}")
            elif any(_names(path, c) for c in code.values()):
                reasons.append(f"names {path}")
        found, sc = step_scope(step, tree)
        if found and sc.everywhere:
            reasons.append(f"walks the whole tree: {sc.why} ({', '.join(found)})")
            phase = PHASE_EVERYWHERE
        elif found and (everywhere or any(in_scope(p, r) for p in paths for r in sc.roots)):
            reasons.append(f"walks {', '.join(sorted(sc.roots))} ({', '.join(found)})")
            phase = PHASE_SCOPED
        if reasons:
            jobs.append(Job("hook-step", step.script, step.script, f"{QUICK}{step.command}", reasons, phase))
    return jobs


# ── the census ──────────────────────────────────────────────────────────────

# Every call this census counts as a directory walk: the rule's, and others a
# new gate might use. Matched in code with its comment lines removed.
CENSUS: list[tuple[str, re.Pattern]] = [
    ("read_dir", re.compile(r"\bread_dir\b")),
    ("WalkDir", re.compile(r"\bWalkDir\b|\bwalkdir\b")),
    ("glob", re.compile(r"\bglob(?:set|walk)?(?:\s*\(|::)")),
    ("git " + LISTING, re.compile(r"\bls-files\b|\bls_files\b|\"ls-\"\s*,\s*\"files\"")),
    ("jwalk", re.compile(r"\bjwalk\b")),
    ("ignore::", re.compile(r"\bignore::")),
    ("include_dir!", re.compile(r"\binclude_dir!")),
    ("scandir", re.compile(r"\bscandir\b")),
    ("source_scan", re.compile(r"\bsource_scan\b|\bproduction_source\b")),
    ("a listing command", re.compile(r'Command::new\(\s*"(?:find|ls|rg|fd|grep)"\s*\)|"(?:grep|find)"')),
    ("git history", re.compile(r'"(?:rev-list|merge-base|whatchanged|--name-only|--name-status|--porcelain|--stat|--numstat)"')),
]
_PATH_USE = re.compile(r"\b([a-z_][a-z0-9_]*)::|\bmod\s+([a-z_][a-z0-9_]*)")


def _mentioned(target: Target, tree: Tree, roots: set[str]) -> dict[str, str]:
    """{path: text} of the binary's file and every .rs file its code mentions, at any depth.

    A `name::` path or a `mod name` mentions tests/**/name.rs and
    tests/**/name/mod.rs below the binary's tests directory, other binaries'
    own files aside (`g729::tables::` is the library's module, not
    tests/tables.rs). A ".rs" literal mentions the files below the tests
    directory that end with it; one that climbs out with "../" mentions any
    tracked file that ends with the rest. A literal such as "src/config.rs" is
    a file the test reads, not code it compiles.
    """
    tests_dir = target.base + "tests/"
    rust = [p for p in tree.tracked if p.endswith(".rs")]
    by_stem: dict[str, list[str]] = {}
    for p in rust:
        if p.startswith(tests_dir) and p not in roots:
            stem = posixpath.basename(p)[:-3]
            if stem == "mod":
                stem = posixpath.basename(posixpath.dirname(p))
            by_stem.setdefault(stem, []).append(p)
    seen: dict[str, str] = {}
    todo = [target.file]
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        text = tree.read(rel)
        if text is None:
            continue
        seen[rel] = text
        code = pg._code(text)
        for m in _PATH_USE.finditer(code):
            todo.extend(by_stem.get(m.group(1) or m.group(2), []))
        for m in _STRING.finditer(code):
            lit = m.group(1)
            if lit.endswith(".rs"):
                tail = "/".join(x for x in lit.split("/") if x not in ("", ".", ".."))
                pool = rust if lit.startswith("../") else [p for p in rust if p.startswith(tests_dir)]
                todo.extend(p for p in pool if p.endswith("/" + tail))
    return seen


def _lib_census_files(target: Target, tree: Tree) -> dict[str, str]:
    """{path: test text} of every .rs file under the package's src/, module tree aside.

    A file named *tests.rs, or under a tests/ directory, is test text
    throughout; any other file from the first `#[cfg(test)]` it holds, a
    commented one included.
    """
    src = target.base + "src/"
    found: dict[str, str] = {}
    for rel in tree.tracked:
        if not (rel.startswith(src) and rel.endswith(".rs")):
            continue
        text = tree.read(rel) or ""
        if rel.endswith("tests.rs") or "/tests/" in rel[len(src) - 1:]:
            found[rel] = text
        elif "#[cfg(test)]" in text:
            found[rel] = text[text.index("#[cfg(test)]"):]
    return found


def census(tree: Tree) -> dict[str, str]:
    """{binary file: what walks} of every binary the census finds."""
    found: dict[str, str] = {}
    every = targets(tree)
    roots = {t.file for t in every}
    for target in every:
        files = _lib_census_files(target, tree) if target.lib else _mentioned(target, tree, roots)
        for rel, text in sorted(files.items()):
            code = pg._code(text)
            hit = next((label for label, pattern in CENSUS if pattern.search(code)), None)
            if hit:
                found[target.file] = f"{hit} in {rel}"
                break
    return found


def declaration_problems(tree: Tree, all_targets: list[Target]) -> list[str]:
    """Faults in the builds .config/test-toolchain.toml declares."""
    try:
        builds = declared_builds(tree)
    except DeclarationError as e:
        return [str(e)]
    roots = {t.name for t in all_targets if t.package is None and not t.lib}
    pins = _pin_binaries(tree)
    problems = []
    for name in sorted(builds):
        if name not in roots:
            problems.append(f"{prereqs.TEST_TOOLCHAIN} declares a build for {name}, which is no test binary "
                            "under tests/; remove the table or fix its name")
        elif name in pins:
            problems.append(f"{name} declares a build in {prereqs.TEST_TOOLCHAIN} and is listed in {PIN_LIST}: "
                            "pin-gates.py runs its binaries with no build first; leave it to its own line")
    return problems


def check(tree: Tree, exempt: dict[str, str] | None = None) -> list[str]:
    """Why the rule and the census disagree; empty when they agree."""
    exempt = EXEMPT if exempt is None else exempt
    all_targets = targets(tree)
    files = {t.file for t in all_targets}
    rule = {t.file for t in all_targets if marks(t, tree)}
    found = census(tree)
    problems = []
    for file, why in sorted(found.items()):
        if file not in rule and file not in exempt:
            problems.append(
                f"{file}: the census finds a directory walk ({why}) and the rule does not: extend the rule "
                "in scripts/tests-for-paths.py, or add the binary to EXEMPT with the reason it reads no "
                "tracked directory"
            )
    for file in sorted(exempt):
        if file not in files:
            problems.append(f"EXEMPT names {file}, which is no test binary; remove the line")
        elif file in rule:
            problems.append(f"EXEMPT names {file}, and the rule finds it: the line is wrong")
        elif file not in found:
            problems.append(f"EXEMPT names {file}, and the census finds no walk in it; remove the line")
    problems += declaration_problems(tree, all_targets)
    if tree.read(HOOK) is not None:
        runs = _hook_runs(tree)
        for script in sorted(RUNNERS):
            if script not in runs:
                problems.append(f"RUNNERS names {script}, which {HOOK} does not run; remove the line")
        stems = _script_stems(tree)
        for step in hook_steps(tree):
            if step_scope(step, tree)[0] or step.script in exempt:
                continue
            for rel, code in sorted(_step_mentioned(step.script, tree, stems).items()):
                hit = next((label for label, pattern in STEP_CENSUS if pattern.search(code)), None)
                if hit:
                    problems.append(
                        f"{step.script}: the census finds a directory walk ({hit} in {rel}) in this hook step and "
                        "the rule does not: extend STEP_RULE in scripts/tests-for-paths.py, or add the step to "
                        "EXEMPT with the reason it reads no tracked directory"
                    )
                    break
    return problems


def _step_mentioned(script: str, tree: Tree, stems: dict[str, str]) -> dict[str, str]:
    """{path: code} of a step's script and every scripts/*.py whose name its code holds as a word, at any depth."""
    seen: dict[str, str] = {}
    todo = [script]
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        text = tree.read(rel)
        if text is None:
            continue
        seen[rel] = _py_code(text)
        todo.extend(p for stem, p in stems.items() if re.search(rf"(?<![\w-]){re.escape(stem)}(?![\w-])", seen[rel]))
    return seen


# ── the command line ────────────────────────────────────────────────────────


def normalize(path: str, cwd: pathlib.Path, repo: pathlib.Path) -> str | None:
    """`path` relative to the repository, or None when it is outside it."""
    absolute = pathlib.Path(os.path.abspath(cwd / path))
    for root in (repo, repo.resolve()):
        try:
            rel = absolute.relative_to(root).as_posix()
        except ValueError:
            continue
        return rel if rel not in ("", ".") else None
    return None


def _print(jobs: list[Job], form: str) -> None:
    if form == "json":
        print(json.dumps([dataclasses.asdict(j) for j in jobs], indent=2))
        return
    if form == "chain":
        # One shell command: each job runs only when the one before passed.
        for i, job in enumerate(jobs):
            print(job.command + (" && \\" if i < len(jobs) - 1 else ""))
        return
    for job in jobs:
        if form == "names":
            print(job.name)
        elif form == "commands":
            print(job.command)
        else:
            print(f"{job.command}  # {'; '.join(job.reasons)}")


def main(
    argv: list[str] | None = None,
    *,
    tree: Tree | None = None,
    exempt: dict[str, str] | None = None,
    script_tests_needed: typing.Callable[[list[str]], bool] | None = None,
    repo: pathlib.Path = REPO,
    cwd: pathlib.Path | None = None,
) -> int:
    """The command line; a relative PATH is read from `cwd` (default: the process's directory)."""
    cwd = pathlib.Path.cwd() if cwd is None else cwd
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="*", help="the paths the change touches")
    parser.add_argument("--format", choices=["text", "commands", "chain", "names", "json"], default="text")
    parser.add_argument("--everywhere", action="store_true", help="every whole-tree binary, without its scope")
    parser.add_argument("--whole-tree", action="store_true", help="list every whole-tree binary and its scope")
    parser.add_argument("--check", action="store_true", help="hold the rule to the census")
    args = parser.parse_args(argv)
    if not (args.paths or args.check or args.whole_tree):
        parser.error("name the paths the change touches, or --check, or --whole-tree")
    tree = tree if tree is not None else Tree.of_repo(repo)
    if args.check:
        problems = check(tree, exempt)
        for problem in problems:
            print(f"tests-for-paths: {problem}", file=sys.stderr)
        return 1 if problems else 0
    if args.whole_tree:
        for target in targets(tree):
            found = marks(target, tree)
            if found:
                sc = scope(target, tree)
                where = f"everywhere: {sc.why}" if sc.everywhere else ", ".join(sorted(sc.roots))
                print(f"{target.file}  {where} ({', '.join(found)})")
        return 0
    paths = []
    for raw in args.paths:
        rel = normalize(raw, cwd, repo)
        if rel is None:
            print(f"tests-for-paths: {raw} is outside the repository", file=sys.stderr)
            return 2
        paths.append(rel)
    try:
        jobs = select(tree, paths, everywhere=args.everywhere, script_tests_needed=script_tests_needed)
    except DeclarationError as e:
        print(f"tests-for-paths: {e}", file=sys.stderr)
        return 2
    _print(jobs, args.format)
    return 0


if __name__ == "__main__":
    sys.exit(main())
