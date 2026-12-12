# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""The nested-checkout fixture of scripts/test-pre-push.sh fits the host.

TEST-PRE-PUSH-SH-STOPS-ON-DARWIN. The fixture builds a directory whose path is
just short of the host's PATH_MAX, so that the same path under the non-Linux
gate's shim tree is longer than PATH_MAX. It was written for Linux, where
PATH_MAX is 4096, and built a path of 4082 bytes. macOS's PATH_MAX is 1024:
`mkdir -p` of that path failed with "File name too long", and under `set -eu`
the script stopped before its summary line (job 127024463090, 2026-11-05).
tests/hook_test_scripts_git_env_test.rs then ran the script on Linux only.

`long_dir BASE PATH_MAX` in scripts/lib-long-path.sh holds the length rule. It
is a pure function of its two arguments and touches no file, so it is tested
here for the PATH_MAX of both hosts and for others; one test also creates the
directory it names, with the PATH_MAX of the host the test runs on.
"""

import os
import pathlib
import re
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/lib-long-path.sh"
PRE_PUSH = ROOT / "scripts/test-pre-push.sh"

# The path the shim tree adds in front of the fixture's own path.
SHIM = "target/nonlinux-shim/tree/"
# The file the fixture writes in the directory.
FILE = "/x.rs"
SEGMENT = "0" * 200


def long_dir(base, limit):
    """`long_dir BASE LIMIT` from the library: (exit status, stdout, stderr)."""
    done = subprocess.run(
        ["sh", "-c", '. "$1" && long_dir "$2" "$3"', "sh", str(LIB), base, str(limit)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return done.returncode, done.stdout, done.stderr


def base_of(length):
    """An absolute path of exactly `length` bytes."""
    return "/" + "b" * (length - 1)


def check_shape(base, limit, out):
    """Every property the fixture needs of the directory `long_dir` printed."""
    assert out.endswith("\n"), f"no newline after the path: {out!r}"
    path = out[:-1]
    assert "\n" not in path, f"more than one line printed: {out!r}"
    assert path.startswith(base + "/"), f"{path[:80]!r} does not extend {base[:80]!r}"
    assert len(path) == limit - 14, f"length {len(path)}, expected {limit - 14} for PATH_MAX {limit}"
    assert len(path + FILE) < limit, "the fixture's file path is not under PATH_MAX"
    assert len(SHIM) + len(path + FILE) > limit, "the shim tree's copy is not over PATH_MAX"
    parts = path[len(base) + 1 :].split("/")
    assert all(re.fullmatch(r"0+", p) for p in parts), f"a component is not zeros: {parts!r}"
    assert all(p == SEGMENT for p in parts[:-1]), "a component before the last is not 200 bytes"
    assert 1 <= len(parts[-1]) <= 255, f"the last component is {len(parts[-1])} bytes"


# Success: the PATH_MAX of Linux (4096) and of macOS (1024), from short bases to
# bases that leave room for one segment.
@pytest.mark.parametrize("limit", [1024, 4096])
@pytest.mark.parametrize("length", [1, 50, 99, 150, 199, 200, 201, 202, 300, 500, 700])
def test_the_directory_is_just_under_path_max(length, limit):
    base = base_of(length)
    rc, out, err = long_dir(base, limit)
    assert rc == 0, f"long_dir {length}-byte base, PATH_MAX {limit}: rc {rc}, {err}"
    check_shape(base, limit, out)


# Edge: every base length near the point where one more segment fits or does
# not, for both hosts. The first version of the fixture's loop printed a last
# component of 0 or -1 bytes for two of these lengths.
@pytest.mark.parametrize("limit", [1024, 4096])
@pytest.mark.parametrize("below", [2, 3, 6, 7, 8, 200, 201, 202, 203, 204])
def test_the_last_component_is_never_empty(below, limit):
    """`below` is how far the base is under the directory's target length."""
    target = limit - 14
    base = base_of(target - below)
    rc, out, err = long_dir(base, limit)
    assert rc == 0, f"base {below} bytes under the target, PATH_MAX {limit}: rc {rc}, {err}"
    check_shape(base, limit, out)


# Edge: other PATH_MAX values, as getconf can answer on other systems.
@pytest.mark.parametrize("limit", [256, 512, 1025, 2048, 4095, 8192])
def test_other_path_max_values(limit):
    base = base_of(40)
    rc, out, err = long_dir(base, limit)
    assert rc == 0, f"PATH_MAX {limit}: rc {rc}, {err}"
    check_shape(base, limit, out)


# Failure: no directory can be made, or the arguments are not a base and a
# number. Each one prints nothing on stdout and says why on stderr.
FAILURES = [
    ("a base that leaves one byte", base_of(1024 - 14 - 1), 1024),
    ("a base exactly the target length", base_of(1024 - 14), 1024),
    ("a base past the target length", base_of(1100), 1024),
    ("a base past PATH_MAX", base_of(5000), 4096),
    ("an empty base", "", 1024),
    ("a relative base", "relative/dir", 1024),
    ("a PATH_MAX that is not a number", "/tmp", "many"),
    ("an empty PATH_MAX", "/tmp", ""),
    ("a PATH_MAX of 0", "/tmp", 0),
    ("a negative PATH_MAX", "/tmp", -4096),
    ("a PATH_MAX with a unit", "/tmp", "4096b"),
    ("a PATH_MAX too small for any directory", "/tmp", 16),
    ("getconf's answer for no limit", "/tmp", "undefined"),
    ("a PATH_MAX with a leading space", "/tmp", " 4096"),
]


@pytest.mark.parametrize("why,base,limit", FAILURES, ids=[f[0] for f in FAILURES])
def test_long_dir_refuses(why, base, limit):
    rc, out, err = long_dir(base, limit)
    assert rc != 0, f"{why}: long_dir answered rc 0 with {out[:80]!r}"
    assert out == "", f"{why}: printed a path on refusal: {out[:80]!r}"
    assert "long_dir:" in err, f"{why}: no reason on stderr: {err!r}"


def test_missing_arguments_are_refused():
    done = subprocess.run(
        ["sh", "-c", '. "$1" && long_dir', "sh", str(LIB)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode != 0, "long_dir with no arguments answered rc 0"
    assert done.stdout == "", f"long_dir with no arguments printed {done.stdout!r}"


def test_the_host_can_create_the_directory(tmp_path):
    """The directory for this host's own PATH_MAX can be made with mkdir -p,
    which is the step that failed on macOS."""
    limit = int(subprocess.run(["getconf", "PATH_MAX", str(tmp_path)], capture_output=True, text=True,
                               timeout=30, check=True).stdout.strip())
    rc, out, err = long_dir(str(tmp_path), limit)
    assert rc == 0, f"long_dir for this host's PATH_MAX {limit}: rc {rc}, {err}"
    path = out.strip()
    done = subprocess.run(["mkdir", "-p", path], capture_output=True, text=True, timeout=30, check=False)
    assert done.returncode == 0, f"mkdir -p of a {len(path)}-byte path failed: {done.stderr}"
    assert os.path.isdir(path), "mkdir -p answered 0 and made no directory"


def test_test_pre_push_sizes_the_fixture_from_the_host():
    """The script asks the host for PATH_MAX and builds the path with
    long_dir; no fixed length is left in it."""
    text = PRE_PUSH.read_text()
    assert '. "$REPO_ROOT/scripts/lib-long-path.sh"' in text, "test-pre-push.sh does not source the library"
    assert re.search(r'long_dir "\$NESTED/src" "\$\(getconf PATH_MAX ', text), (
        "test-pre-push.sh does not size the nested-checkout path from getconf PATH_MAX"
    )
    assert "4088" not in text, "test-pre-push.sh still holds the Linux-only length 4088"


def test_the_rust_test_runs_on_every_host():
    """tests/hook_test_scripts_git_env_test.rs no longer limits the pre-push
    script's test to Linux."""
    text = (ROOT / "tests/hook_test_scripts_git_env_test.rs").read_text()
    at = text.index("fn test_pre_push_sh_leaves_the_hooks_repository_alone")
    head = text[text.rindex("\n\n", 0, at) : at]
    assert "target_os" not in head, f"the test still carries a platform cfg:\n{head}"
