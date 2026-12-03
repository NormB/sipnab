# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""check-hook-prerequisites.py: what a hook needs that git does not carry.

A fresh worktree lacks every gitignored input. The pre-commit hook used to
find the missing G.729 test vectors 25 minutes into the suite, and pre-push
the missing Vale style package at its prose step. Each hook asks this script
first, and is refused in seconds with the command that fixes each missing
input. Since 2026-12-02 neither hook runs the suite or Vale (CI does), so the
one prerequisite left is the pinned cargo-nextest that runs pre-commit's
source gates.
"""

import pathlib
import subprocess
import sys

from conftest import load

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / "scripts/check-hook-prerequisites.py"

prereqs = load("check-hook-prerequisites")

VALE_INI = """StylesPath = .vale/styles
MinAlertLevel = suggestion

Packages = https://github.com/errata-ai/Google/releases/download/v0.7.0/Google.zip
"""


def _tree(tmp_path, g729=False, vale_ini=None):
    root = tmp_path / "tree"
    root.mkdir()
    if g729:
        (root / "crates/g729").mkdir(parents=True)
        (root / "crates/g729/Cargo.toml").write_text('[package]\nname = "sipnab-g729"\n')
    if vale_ini is not None:
        (root / ".vale.ini").write_text(vale_ini)
    return root


def test_a_tree_without_g729_or_vale_needs_nothing(tmp_path):
    root = _tree(tmp_path)
    assert prereqs.missing(root, "pre-commit") == []
    assert prereqs.missing(root, "pre-push") == []


def test_pre_commit_no_longer_needs_the_g729_vectors(tmp_path):
    # The suite that read them runs in CI, not in the hook.
    assert prereqs.missing(_tree(tmp_path, g729=True), "pre-commit") == []


def test_pre_push_needs_no_g729_vectors(tmp_path):
    assert prereqs.missing(_tree(tmp_path, g729=True), "pre-push") == []


def test_no_hook_needs_the_vale_package(tmp_path):
    # Neither hook runs Vale since 2026-12-02.
    root = _tree(tmp_path, vale_ini=VALE_INI)
    for hook in ("pre-commit", "pre-push"):
        assert prereqs.missing(root, hook) == [], hook


def _run(root, hook):
    return subprocess.run(
        [sys.executable, str(SCRIPT), hook, "--root", str(root)],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin"},
    )


def test_the_command_passes_a_tree_with_g729_and_vale_and_no_vectors(tmp_path):
    out = _run(_tree(tmp_path, g729=True, vale_ini=VALE_INI), "pre-commit")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "Prerequisites... OK" in out.stdout


def test_the_command_refuses_an_unknown_hook(tmp_path):
    out = _run(_tree(tmp_path), "post-merge")
    assert out.returncode == 2
    assert "pre-commit" in out.stderr and "pre-push" in out.stderr


# --- cargo-nextest, which runs the pre-commit source gates ------------------

NEXTEST_TOML = 'nextest-version = { required = "0.9.148" }\n'


def _nextest_tree(tmp_path):
    root = _tree(tmp_path)
    (root / ".config").mkdir()
    (root / ".config/nextest.toml").write_text(NEXTEST_TOML)
    return root


def _missing_nextest(root, hook, reported):
    return [m.fix for m in prereqs.missing(root, hook, nextest_reported=reported)]


def test_pre_commit_needs_the_pinned_nextest_when_the_tree_pins_one(tmp_path):
    root = _nextest_tree(tmp_path)
    fix = "cargo install cargo-nextest --locked --version 0.9.148"
    assert _missing_nextest(root, "pre-commit", None) == [fix]
    assert _missing_nextest(root, "pre-commit", "cargo-nextest 0.9.100 (x)\n") == [fix]
    assert _missing_nextest(root, "pre-commit", "cargo-nextest 0.9.148 (x)\n") == []


def test_pre_push_runs_no_tests_through_nextest_so_it_needs_none(tmp_path):
    assert _missing_nextest(_nextest_tree(tmp_path), "pre-push", None) == []


def test_a_tree_that_pins_no_nextest_is_not_asked_for_one(tmp_path):
    assert _missing_nextest(_tree(tmp_path), "pre-commit", None) == []


def test_the_command_refuses_when_nextest_cannot_run(tmp_path):
    # PATH holds no cargo, so `cargo nextest --version` cannot run.
    out = _run(_nextest_tree(tmp_path), "pre-commit")
    assert out.returncode == 1, out.stdout + out.stderr
    assert "run: cargo install cargo-nextest --locked --version 0.9.148" in out.stdout


def test_the_command_for_pre_push_passes_without_cargo(tmp_path):
    out = _run(_nextest_tree(tmp_path), "pre-push")
    assert out.returncode == 0, out.stdout + out.stderr
