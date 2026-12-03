#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Check the gitignored inputs a git hook needs, before the hook runs anything.

A fresh worktree has none of them, and git carries none of them. The
pre-commit hook used to find the missing G.729 test vectors 25 minutes into
the suite, where 52 tests failed on them, and pre-push found the missing Vale
style package at its prose gate, after the build gates. Each hook runs this
first and stops at once on a missing input, with the command that fixes it.

The prerequisite, and which hook needs it:

* cargo-nextest at the version .config/nextest.toml pins, which runs the
  pre-commit hook's source gates (`scripts/pin-gates.py --source-gates`)
  through scripts/parallel-tests.py: needed when the tree pins one. The rule
  is parallel-tests.py's own `nextest_problem`. Fix:
  `cargo install cargo-nextest --locked --version <pin>`.

The G.729 test vectors (read by the suite) and the Vale style package (read
by the prose gate) were prerequisites too, until 2026-12-02: neither hook runs
the suite or Vale since then (CI's Test and Docs jobs do), so a worktree
without them can commit and push. scripts/fetch-g729-vectors.py and
`vale sync` still fetch them for a run by hand.

Usage:
    check-hook-prerequisites.py pre-commit|pre-push [--root DIR]

Exit 0 when every prerequisite is in place, 1 when any is missing (each one
printed with its fix), 2 on a usage error.
"""

import argparse
import importlib.util
import pathlib
import sys
from dataclasses import dataclass

HOOKS = ("pre-commit", "pre-push")
SCRIPTS = pathlib.Path(__file__).resolve().parent


@dataclass
class Missing:
    """One prerequisite that is not in place."""

    name: str
    path: pathlib.Path
    fix: str


def _parallel_tests_module():
    spec = importlib.util.spec_from_file_location("parallel_tests", SCRIPTS / "parallel-tests.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def missing(root, hook, nextest_reported=None):
    """The prerequisites `hook` needs in the tree at `root` that are missing.

    `nextest_reported` is what `cargo nextest --version` printed, None when it
    could not run; it is read only for a pre-commit hook in a tree that pins a
    nextest version.
    """
    root = pathlib.Path(root)
    found = []
    pin = root / ".config/nextest.toml"
    if hook == "pre-commit" and pin.is_file():
        suite = _parallel_tests_module()
        pinned = suite.nextest_version(root)
        if suite.nextest_problem(pinned, nextest_reported):
            found.append(
                Missing(
                    f"cargo-nextest {pinned}, which runs the source gates",
                    pin,
                    f"cargo install cargo-nextest --locked --version {pinned}",
                )
            )
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("hook", help="pre-commit or pre-push")
    parser.add_argument("--root", type=pathlib.Path, default=SCRIPTS.parent)
    args = parser.parse_args(argv)
    if args.hook not in HOOKS:
        print(f"check-hook-prerequisites: the hook must be one of {', '.join(HOOKS)}", file=sys.stderr)
        return 2
    reported = None
    if args.hook == "pre-commit" and (args.root / ".config/nextest.toml").is_file():
        reported = _parallel_tests_module().installed_nextest()
    found = missing(args.root, args.hook, reported)
    if not found:
        print("  Prerequisites... OK")
        return 0
    print("  Prerequisites... FAIL")
    for item in found:
        print(f"    missing: {item.name} ({item.path})")
        print(f"    run: {item.fix}")
    print(f"  A fresh worktree lacks these; the {args.hook} hook stops here, before any gate runs.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
