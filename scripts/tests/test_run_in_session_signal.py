# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""A signal that reaches gate-cache.py's run_in_session mid-wait ends the run.

run_in_session waits for its child with `proc.wait(timeout=budget)`. On
Python 3.12 `Popen._wait(timeout)` holds the non-reentrant `_waitpid_lock`
during each WNOHANG poll (`_try_wait`). The signal handler used to end the
session with `_end_session`, whose last call is an untimed `proc.wait()`,
which takes the same lock: a signal that landed inside a poll deadlocked the
run, holding its session's children alive.

The handler now only kills the child's process group, while the child is
unreaped, and records the signal; the main thread's wait reaps the child, and
the run raises SystemExit(128 + signal) after the handlers are restored.

The test drives that window on purpose: a Popen subclass sends the signal
from inside its first `_try_wait`, while the lock is held. The driver runs
under `subprocess.run(timeout=...)`, whose SIGKILL a deadlocked driver cannot
block, with its output to DEVNULL: an orphaned group holding a pipe would
hang the reader. The child's process group id is written to a file, so the
test ends whatever a failed run left behind.
"""

import os
import pathlib
import signal
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
DEADLINE = 60

DRIVER = r'''
import importlib.util, os, pathlib, signal, subprocess, sys

spec = importlib.util.spec_from_file_location("gate_cache_driver", sys.argv[1])
gc = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gc
spec.loader.exec_module(gc)
pid_file, signum = pathlib.Path(sys.argv[2]), int(sys.argv[3])
Real = subprocess.Popen


class SignalInsidePoll(Real):
    """Sends the signal from inside the first WNOHANG poll, under _waitpid_lock."""

    sent = False

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        pid_file.write_text(str(self.pid))

    def _try_wait(self, wait_flags):
        if not SignalInsidePoll.sent and wait_flags == os.WNOHANG:
            SignalInsidePoll.sent = True
            os.kill(os.getpid(), signum)
        return super()._try_wait(wait_flags)


subprocess.Popen = SignalInsidePoll
before = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
try:
    rc = gc.run_in_session(["sleep", "300"], os.getcwd(), dict(os.environ), 120)
except SystemExit as e:
    after = {s: signal.getsignal(s) for s in before}
    pathlib.Path(sys.argv[4]).write_text(f"{e.code} {after == before}")
    raise
pathlib.Path(sys.argv[4]).write_text(f"returned {rc}")
'''


def group_alive(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.fixture
def driven(tmp_path):
    """Run the driver for a signal; (driver exit status or None on deadlock, result text, child pgid)."""
    driver = tmp_path / "driver.py"
    driver.write_text(DRIVER)
    pid_file = tmp_path / "child.pid"
    result = tmp_path / "result.txt"
    pgids = []

    def run(signum):
        try:
            proc = subprocess.run(
                [sys.executable, "-I", str(driver), str(REPO / "scripts/gate-cache.py"), str(pid_file),
                 str(int(signum)), str(result)],
                cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=DEADLINE,
            )
            status = proc.returncode
        except subprocess.TimeoutExpired:
            status = None
        pgid = int(pid_file.read_text()) if pid_file.exists() else None
        if pgid is not None:
            pgids.append(pgid)
        text = result.read_text() if result.exists() else ""
        return status, text, pgid

    yield run
    for pgid in pgids:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_a_signal_inside_the_wait_ends_the_run_with_128_plus_the_signal(driven, signum):
    status, text, _pgid = driven(signum)
    assert status is not None, f"the run deadlocked: no exit within {DEADLINE} s"
    assert status == 128 + signum, (status, text)
    assert text.split()[0] == str(128 + signum), text


def test_a_signal_inside_the_wait_ends_the_childs_whole_group(driven):
    status, _text, pgid = driven(signal.SIGTERM)
    assert status is not None, f"the run deadlocked: no exit within {DEADLINE} s"
    assert pgid is not None, "the child never started"
    assert not group_alive(pgid), "the child's session outlived the run"


def test_the_handlers_are_restored_before_the_run_exits(driven):
    status, text, _pgid = driven(signal.SIGTERM)
    assert status is not None, f"the run deadlocked: no exit within {DEADLINE} s"
    assert text == f"{128 + signal.SIGTERM} True", text
