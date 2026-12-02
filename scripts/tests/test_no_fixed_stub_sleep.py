# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""No new fixed sleep for the sandbox's stub cargo (GATE-CACHE-TESTS-FIXED-STUB-SLEEP).

scripts/lib-hook-sandbox.sh's stub cargo sleeps the seconds a `sleep-<sub>`
file names before `cargo <sub>` runs. Tests used that as a stand-in for an
event ("the run is still going", "the script tests have started"): the test
acted inside the window, and on a loaded host the event fell outside it.
Three tests of scripts/tests/test_gate_cache_hooks.py failed that way on
2026-11-26 and passed alone. Such a test holds the stub instead
(`Sandbox.hold`, the `hold-<sub>` switch) and releases it.

A fixed sleep stays right where the test measures a duration, not an event:
those are listed in DURATIONS, each with its reason. This check refuses any
other `sleep-<sub>` value written by a script test or a scripts/*.sh harness,
and a DURATIONS entry that no file holds any more.
"""

import pathlib
import re

import pytest
from conftest import load

REPO = pathlib.Path(__file__).resolve().parents[2]
lib_tracked = load("lib_tracked")

# (file, subcommand, seconds) -> why a fixed time is what the test is about.
DURATIONS = {
    ("scripts/tests/test_hook_steps.py", "clippy", "2"): (
        "the step log must show a step's own seconds: clippy lasting at least 2 s is the input, "
        "and a slower host only makes it longer"
    ),
    ("scripts/test-pre-commit.sh", "nextest", "1"): (
        "the hook must keep watching a suite that takes a second: the length of the suite is the "
        "input, and a slower host only makes it longer"
    ),
}

# In a shell harness a switch holds seconds: a number, perhaps with a newline.
# Other text there is a log, not a switch (test-pre-commit.sh's sleep stub
# appends "$1" to sleep-late). In a Python test every write_text to a
# `sleep-<sub>` file is one, a computed value included: its value is the
# literal, or the expression as written.
SECONDS = r"[0-9]+(?:\.[0-9]+)?(?:\\n)?"
PY_WRITE = re.compile(r"""["']sleep-([A-Za-z0-9_-]+)["']\s*\)\s*\.write_text\(\s*([^)]*\)?)\s*\)""")
PY_LITERAL = re.compile(r"""f?(["'])(.*)\1""")
SH_WRITE = re.compile(
    r"""(?:^|[;&|(]\s*|\s)(?:echo|printf)\s+(?:'(""" + SECONDS + r""")'|"(""" + SECONDS + r""")"|("""
    + SECONDS + r"""))\s*>>?\s*"?[^"\s]*/sleep-([A-Za-z0-9_-]+)"?"""
)


def sleep_writes(text: str, kind: str) -> list[tuple[int, str, str]]:
    """Every (line, subcommand, seconds) a file of `kind` ("py" or "sh") writes
    to a `sleep-<sub>` switch. A comment line is not a write."""
    if kind not in ("py", "sh"):
        raise ValueError(f"no file kind {kind!r}")
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        if kind == "py":
            for m in PY_WRITE.finditer(line):
                arg = m.group(2).strip()
                literal = PY_LITERAL.fullmatch(arg)
                value = literal.group(2) if literal else arg
                found.append((n, m.group(1), value.replace("\\n", "").strip()))
        else:
            for m in SH_WRITE.finditer(line):
                value = next(v for v in m.group(1, 2, 3) if v is not None)
                found.append((n, m.group(4), value.replace("\\n", "").strip()))
    return found


def kind_of(path: str) -> str | None:
    if path.startswith("scripts/") and path.endswith(".py") and "/tests/" in "/" + path:
        return "py"
    if path.startswith("scripts/") and path.endswith(".sh"):
        return "sh"
    return None


def violations(files: dict[str, str], durations=DURATIONS) -> list[str]:
    """What the check refuses in `files` (path -> text): each write not in
    `durations`, then each `durations` entry no file holds."""
    bad, seen = [], set()
    for path in sorted(files):
        kind = kind_of(path)
        if kind is None:
            continue
        for n, sub, value in sleep_writes(files[path], kind):
            if (path, sub, value) in durations:
                seen.add((path, sub, value))
            else:
                bad.append(
                    f"{path}:{n}: a fixed `sleep-{sub}` of {value!r} s: hold the stub "
                    f"(Sandbox.hold/release) for an event, or list a measured duration in DURATIONS"
                )
    for entry in sorted(set(durations) - seen):
        bad.append(f"DURATIONS lists {entry}, which no file writes any more: remove it")
    return bad


# This file's own examples are writes on purpose; it is the one file not read.
SELF = "scripts/tests/test_no_fixed_stub_sleep.py"


def tracked_files() -> dict[str, str]:
    paths = lib_tracked.ls_files(REPO, "--", "scripts/*.sh", "scripts/tests/*.py", "scripts/tests/*.sh")
    return {p: (REPO / p).read_text(encoding="utf-8") for p in paths if p != SELF and (REPO / p).is_file()}


def test_edge_the_check_reads_every_tracked_script_test_but_itself():
    listed = lib_tracked.ls_files(REPO, "--", "scripts/tests/*.py")
    assert SELF in listed, "this file is not tracked: the exclusion below is untested"
    assert sorted(set(listed) - {SELF}) == sorted(p for p in tracked_files() if p.endswith(".py")), SELF


def test_success_the_tree_holds_no_fixed_sleep_for_an_event():
    assert violations(tracked_files()) == []


def test_success_the_tree_is_scanned_where_the_stub_is_driven():
    files = tracked_files()
    assert "scripts/tests/test_gate_cache_hooks.py" in files and "scripts/test-pre-commit.sh" in files, sorted(files)[:5]


def test_success_each_listed_duration_is_found_in_the_tree():
    files = tracked_files()
    for path, sub, value in DURATIONS:
        assert (sub, value) in [(s, v) for _n, s, v in sleep_writes(files[path], kind_of(path))], (path, sub, value)


@pytest.mark.parametrize("line, expected", [
    ('    (pc.harness / "sleep-nextest").write_text("3")', [(1, "nextest", "3")]),
    ('    (pc.harness / "sleep-clippy").write_text("120\\n")', [(1, "clippy", "120")]),
    ("    (h / 'sleep-test').write_text('0.5')", [(1, "test", "0.5")]),
    ('    (pc.harness / "sleep-nextest" ).write_text( "60" )', [(1, "nextest", "60")]),
    ('    (pc.harness / "sleep-nextest").write_text(f"9")', [(1, "nextest", "9")]),
])
def test_success_a_python_write_is_found(line, expected):
    assert sleep_writes(line, "py") == expected


@pytest.mark.parametrize("line, expected", [
    ('echo 1 >"$D/sleep-nextest"', [(1, "nextest", "1")]),
    ("echo 3 > $D/sleep-clippy", [(1, "clippy", "3")]),
    ("printf '5\\n' >\"$D/sleep-test\"", [(1, "test", "5")]),
    ('  echo "2" >>"$H/sleep-nextest"', [(1, "nextest", "2")]),
    ('( cd "$D" && echo 4 >"$D/sleep-nextest" )', [(1, "nextest", "4")]),
])
def test_success_a_shell_write_is_found(line, expected):
    assert sleep_writes(line, "sh") == expected


@pytest.mark.parametrize("path, text", [
    ("scripts/tests/test_new.py", '(pc.harness / "sleep-nextest").write_text("3")\n'),
    ("scripts/tests/test_new.py", '(pc.harness / "sleep-clippy").write_text("5")\n'),
    ("scripts/test-new.sh", 'echo 2 >"$D/sleep-nextest"\n'),
    ("scripts/tests/run.sh", "printf 7 >\"$D/sleep-clippy\"\n"),
    ("scripts/tests/test_hook_steps.py", '(pc.harness / "sleep-clippy").write_text("3\\n")\n'),
    ("scripts/tests/test_hook_steps.py", '(pc.harness / "sleep-nextest").write_text("2\\n")\n'),
    ("scripts/test-pre-commit.sh", 'echo 2 >"$D/sleep-nextest"\n'),
    ("scripts/test-other.sh", 'echo 1 >"$D/sleep-nextest"\n'),
])
def test_failure_a_fixed_sleep_not_listed_is_refused(path, text):
    files = {path: text, **{p: f'(h / "sleep-{s}").write_text("{v}")\n' if p.endswith(".py") else f'echo {v} >"$D/sleep-{s}"\n'
                            for p, s, v in DURATIONS if p != path}}
    if path in {p for p, _s, _v in DURATIONS}:
        listed = [(p, s, v) for p, s, v in DURATIONS if p == path][0]
        files[path] += (f'(h / "sleep-{listed[1]}").write_text("{listed[2]}")\n' if path.endswith(".py")
                        else f'echo {listed[2]} >"$D/sleep-{listed[1]}"\n')
    bad = violations(files)
    assert len(bad) == 1 and bad[0].startswith(f"{path}:1: a fixed `sleep-"), bad


def test_failure_the_refusal_says_what_to_do_instead():
    bad = violations({"scripts/tests/test_x.py": '(h / "sleep-nextest").write_text("3")\n'}, durations={})
    assert bad == ["scripts/tests/test_x.py:1: a fixed `sleep-nextest` of '3' s: hold the stub "
                   "(Sandbox.hold/release) for an event, or list a measured duration in DURATIONS"], bad


def test_failure_a_listed_duration_no_file_holds_is_refused():
    bad = violations({}, durations={("scripts/tests/test_gone.py", "clippy", "2"): "gone"})
    assert bad == ["DURATIONS lists ('scripts/tests/test_gone.py', 'clippy', '2'), which no file writes any more: remove it"], bad


def test_failure_each_write_on_its_own_line_is_refused_by_line():
    text = '(h / "sleep-nextest").write_text("3")\nx = 1\n(h / "sleep-clippy").write_text("2")\n'
    bad = violations({"scripts/tests/test_x.py": text}, durations={})
    assert [b.split(": ")[0] for b in bad] == ["scripts/tests/test_x.py:1", "scripts/tests/test_x.py:3"], bad


def test_failure_two_writes_on_one_line_are_both_found():
    line = '(h / "sleep-nextest").write_text("3"); (h / "sleep-clippy").write_text("2")'
    assert sleep_writes(line, "py") == [(1, "nextest", "3"), (1, "clippy", "2")]


@pytest.mark.parametrize("line, value", [
    ('(pc.harness / "sleep-nextest").write_text(str(n))', "str(n)"),
    ('(pc.harness / "sleep-nextest").write_text(WINDOW)', "WINDOW"),
    ('(pc.harness / "sleep-clippy").write_text(f"{w}\\n")', "{w}"),
])
def test_failure_a_computed_python_value_is_still_a_write(line, value):
    assert sleep_writes(line, "py") == [(1, line.split('"sleep-')[1].split('"')[0], value)]
    assert len(violations({"scripts/tests/test_x.py": line + "\n"}, durations={})) == 1


def test_failure_an_unknown_file_kind_is_an_error():
    with pytest.raises(ValueError, match="no file kind 'rs'"):
        sleep_writes("", "rs")


def test_failure_the_old_event_windows_would_be_refused():
    old = {
        "scripts/tests/test_gate_cache_hooks.py": '(pc.harness / "sleep-nextest").write_text("3")\n'
        '(pc.harness / "sleep-nextest").write_text("60")\n'
        '        (pc.harness / "sleep-nextest").write_text("2")\n',
        "scripts/tests/test_script_tests_rule.py": '    (pre.harness / "sleep-clippy").write_text("5")\n',
    }
    assert len(violations(old, durations={})) == 4, violations(old, durations={})


@pytest.mark.parametrize("line", [
    '# (pc.harness / "sleep-nextest").write_text("3")',
    '    # echo 1 >"$D/sleep-nextest"',
    '(pc.harness / "sleep-nextest").unlink()',
    '[ -f "$_h/sleep-\\$1" ] && sleep "\\$(cat "$_h/sleep-\\$1")"',
    '(pc.harness / "hold-nextest").write_text("300")',
    '(pc.harness / "sleep-invocations").read_text()',
    ': >"$D/sleep-invocations"',
    'LONGEST=$(sort -g "$D/sleep-invocations" | tail -1)',
    """printf '#!/bin/sh\\n[ "$(pgrep -P "$PPID" | grep -vc "^$$\\\\$")" -eq 0 ] && echo "$1" >>"%s/sleep-late"\\n' \\""",
])
def test_edge_what_is_not_a_write_is_not_found(line):
    assert sleep_writes(line, "py") == [] and sleep_writes(line, "sh") == [], line


@pytest.mark.parametrize("path, kind", [
    ("scripts/tests/test_a.py", "py"),
    ("scripts/tests/conftest.py", "py"),
    ("scripts/test-pre-commit.sh", "sh"),
    ("scripts/lib-hook-sandbox.sh", "sh"),
    ("scripts/tests/run.sh", "sh"),
    ("scripts/gate-cache.py", None),
    ("tests/foo.py", None),
    ("src/lib.rs", None),
])
def test_edge_only_script_tests_and_harnesses_are_read(path, kind):
    assert kind_of(path) == kind


def test_edge_a_write_in_a_file_outside_the_scope_is_not_refused():
    assert violations({"docs/x.md": 'echo 3 >"$D/sleep-nextest"\n', "src/x.py": '(h / "sleep-a").write_text("1")\n'},
                      durations={}) == []


def test_edge_a_listed_duration_in_another_file_is_still_refused():
    bad = violations({"scripts/tests/test_other.py": '(h / "sleep-clippy").write_text("2")\n'},
                     durations={("scripts/tests/test_hook_steps.py", "clippy", "2"): "r"})
    assert any(b.startswith("scripts/tests/test_other.py:1:") for b in bad), bad


def test_edge_a_trailing_newline_in_the_value_is_the_same_value():
    assert sleep_writes('(h / "sleep-clippy").write_text("2\\n")', "py") == [(1, "clippy", "2")]


def test_edge_every_listed_duration_carries_a_reason():
    assert all(isinstance(r, str) and len(r) > 40 for r in DURATIONS.values()), DURATIONS


def test_edge_an_empty_tree_has_nothing_to_refuse():
    assert violations({}, durations={}) == []
