# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""scripts/gh-retry.py: the one rule for retrying a GitHub CLI read in CI.

GH-API-TRANSIENT-RETRY. Run 46920485127 of rerun-not-acquired.yml failed on
2026-12-02 when one `gh api` read answered HTTP 502 and the script made it
once. The DCO check's commit reads (pr-text.yml), the release job's records
reads (release-records.py) and the release lookups (advertise-release.py)
had the same gap. These tests hold the rule: a read is retried on a 5xx or
on no answer at all, never on a 4xx, and a write is never retried.
"""

import os
import pathlib
import re
import subprocess
import sys

import pytest

from conftest import fake_gh, fake_gh_calls, load

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / "scripts/gh-retry.py"

ghr = load("gh-retry")


@pytest.mark.parametrize(
    "stderr",
    [
        "HTTP 502: Bad Gateway (https://api.github.com/repos/o/r/actions/runs/1)",
        "gh: Server Error (HTTP 500)",
        "HTTP 503: Service Unavailable",
        "HTTP 504: Gateway Timeout",
        "gh: Unicorn! (HTTP 599)",
    ],
)
def test_a_5xx_answer_is_transient(stderr):
    assert ghr.transient(stderr) is True


@pytest.mark.parametrize(
    "stderr",
    [
        "HTTP 404: Not Found (https://api.github.com/repos/o/r/actions/runs/1)",
        "gh: Bad credentials (HTTP 401)",
        "HTTP 403: Resource not accessible by integration",
        "HTTP 422: Validation Failed",
        "HTTP 429: Too Many Requests",
        "gh: Not Found (HTTP 404)",
    ],
)
def test_a_4xx_answer_is_not_transient(stderr):
    assert ghr.transient(stderr) is False


@pytest.mark.parametrize(
    "stderr",
    [
        'Get "https://api.github.com/repos/o/r": read tcp 10.1.0.4:443: read: connection reset by peer',
        'Get "https://api.github.com/repos/o/r": dial tcp: lookup api.github.com: no such host',
        'Get "https://api.github.com/repos/o/r": net/http: TLS handshake timeout',
        'Get "https://api.github.com/repos/o/r": dial tcp 140.82.112.6:443: i/o timeout',
        'Get "https://api.github.com/repos/o/r": dial tcp 140.82.112.6:443: connect: connection refused',
        'Get "https://api.github.com/repos/o/r": unexpected EOF',
        'Get "https://api.github.com/repos/o/r": context deadline exceeded (Client.Timeout exceeded)',
    ],
)
def test_a_connection_error_is_transient(stderr):
    assert ghr.transient(stderr) is True


@pytest.mark.parametrize(
    "stderr",
    [
        "",
        "unknown flag: --paginatee",
        "gh: To use GitHub CLI in a GitHub Actions workflow, set the GH_TOKEN environment variable.",
        "HTTP 502 is a status, said nowhere near a status line, HTTP 404: Not Found",
    ],
)
def test_anything_else_is_not_transient(stderr):
    assert ghr.transient(stderr) is False


@pytest.mark.parametrize(
    "args",
    [
        ["api", "repos/o/r/commits/abc", "--jq", "[.]"],
        ["api", "-X", "GET", "repos/o/r"],
        ["api", "--method", "get", "repos/o/r"],
        ["api", "--method=GET", "repos/o/r"],
        ["api", "repos/o/r/releases?per_page=30"],
    ],
)
def test_a_gh_api_get_is_a_read(args):
    assert ghr.is_read(args) is True


@pytest.mark.parametrize(
    "args",
    [
        ["api", "-X", "POST", "repos/o/r/actions/runs/1/rerun-failed-jobs"],
        ["api", "--method", "PATCH", "repos/o/r"],
        ["api", "--method=DELETE", "repos/o/r"],
        ["api", "-XPOST", "repos/o/r"],
        ["api", "repos/o/r/issues", "-f", "title=x"],
        ["api", "repos/o/r/issues", "-F", "n=1"],
        ["api", "repos/o/r/issues", "--raw-field", "title=x"],
        ["api", "repos/o/r/issues", "--field=title=x"],
        ["api", "repos/o/r/issues", "--input", "body.json"],
        ["api", "-X"],
        ["run", "list"],
        [],
    ],
)
def test_a_write_or_anything_but_gh_api_is_not_a_read(args):
    assert ghr.is_read(args) is False


class _Gh:
    """A runner: answers from a list of (returncode, stdout, stderr); the last repeats."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        code, out, err = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return subprocess.CompletedProcess(cmd, code, out, err)


def _gh(runner, args=("api", "repos/o/r"), read=True, delays=(5, 15, 45)):
    slept = []
    try:
        return ghr.gh(list(args), read=read, delays=delays, sleep=slept.append, runner=runner), slept
    except ghr.GhError as err:
        return err, slept


def test_a_502_read_is_retried_and_the_answer_returned():
    runner = _Gh((1, "", "HTTP 502: Bad Gateway"), (0, '{"ok": 1}', ""))
    out, slept = _gh(runner)
    assert out == '{"ok": 1}'
    assert len(runner.calls) == 2
    assert slept == [5]


def test_every_delay_is_waited_in_turn_before_the_read_gives_up():
    runner = _Gh((1, "", "HTTP 503: Service Unavailable"))
    err, slept = _gh(runner)
    assert isinstance(err, ghr.GhError) and "HTTP 503" in str(err)
    assert len(runner.calls) == 4
    assert slept == [5, 15, 45]


def test_a_404_read_is_not_retried():
    runner = _Gh((1, "", "HTTP 404: Not Found"))
    err, slept = _gh(runner)
    assert isinstance(err, ghr.GhError) and err.returncode == 1
    assert len(runner.calls) == 1
    assert slept == []


def test_a_403_read_is_not_retried():
    runner = _Gh((1, "", "HTTP 403: Resource not accessible by integration"))
    err, _ = _gh(runner)
    assert isinstance(err, ghr.GhError)
    assert len(runner.calls) == 1


def test_a_connection_reset_read_is_retried():
    runner = _Gh((1, "", "read: connection reset by peer"), (0, "[]", ""))
    out, slept = _gh(runner, delays=(2,))
    assert out == "[]"
    assert slept == [2]


def test_a_read_that_turns_to_a_4xx_stops_at_the_4xx():
    runner = _Gh((1, "", "HTTP 502: Bad Gateway"), (1, "", "HTTP 404: Not Found"))
    err, slept = _gh(runner)
    assert "HTTP 404" in str(err)
    assert len(runner.calls) == 2
    assert slept == [5]


def test_a_write_that_answers_502_is_not_retried():
    runner = _Gh((1, "", "HTTP 502: Bad Gateway"))
    err, slept = _gh(runner, args=("api", "-X", "POST", "repos/o/r/x"), read=False)
    assert isinstance(err, ghr.GhError)
    assert len(runner.calls) == 1
    assert slept == []


def test_no_delays_means_one_try():
    runner = _Gh((1, "", "HTTP 502: Bad Gateway"))
    _, slept = _gh(runner, delays=())
    assert len(runner.calls) == 1


def test_the_default_delays_are_5_15_and_45_seconds():
    assert ghr.RETRY_DELAYS == (5, 15, 45)


def test_the_default_delays_are_read_when_the_call_is_made(monkeypatch):
    monkeypatch.setattr(ghr, "RETRY_DELAYS", (7,))
    runner, slept = _Gh((1, "", "HTTP 502: Bad Gateway"), (0, "x", "")), []
    assert ghr.gh(["api", "r"], read=True, sleep=slept.append, runner=runner) == "x"
    assert slept == [7]


def test_each_retry_is_named_with_the_error_and_the_wait(capsys):
    runner = _Gh((1, "", "HTTP 502: Bad Gateway"), (0, "{}", ""))
    ghr.gh(["api", "repos/o/r"], read=True, delays=(5,), sleep=lambda s: None, runner=runner)
    err = capsys.readouterr().err
    assert "gh api repos/o/r: HTTP 502: Bad Gateway; retrying in 5 s" in err, err


def test_the_error_names_the_call_the_status_and_the_message():
    err, _ = _gh(_Gh((4, "", "HTTP 404: Not Found")), args=("run", "view", "9"))
    assert str(err) == "`gh run view 9` exited 4: HTTP 404: Not Found"
    assert err.returncode == 4


# ---------------------------------------------------------------------------
# The command, with `gh` replaced by a stub on PATH.
# ---------------------------------------------------------------------------


def _cli(tmp_path, bindir, *args):
    env = dict(os.environ, PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}")
    out = subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=120
    )
    return out, fake_gh_calls(tmp_path)


def test_the_command_retries_a_502_read_and_prints_the_answer(tmp_path):
    # One real 5 s wait: the command uses the default delays.
    bindir = fake_gh(tmp_path,(1, "", "HTTP 502: Bad Gateway"), (0, '[{"sha": "abc"}]', ""))
    out, calls = _cli(tmp_path, bindir, "api", "repos/o/r/commits/abc", "--jq", "[.]")
    assert out.returncode == 0, out.stderr
    assert out.stdout == '[{"sha": "abc"}]'
    assert calls == ["api repos/o/r/commits/abc --jq [.]"] * 2
    assert "retrying in 5 s" in out.stderr


def test_the_command_passes_a_404_through_after_one_try(tmp_path):
    bindir = fake_gh(tmp_path,(1, "", "HTTP 404: Not Found"))
    out, calls = _cli(tmp_path, bindir, "api", "repos/o/r/commits/abc")
    assert out.returncode == 1
    assert "HTTP 404: Not Found" in out.stderr
    assert out.stdout == ""
    assert len(calls) == 1


def test_the_command_keeps_gh_exit_status(tmp_path):
    bindir = fake_gh(tmp_path,(4, "", "HTTP 401: Bad credentials"))
    out, _ = _cli(tmp_path, bindir, "api", "user")
    assert out.returncode == 4


def test_the_command_does_not_retry_a_post(tmp_path):
    bindir = fake_gh(tmp_path,(1, "", "HTTP 502: Bad Gateway"), (0, "", ""))
    out, calls = _cli(tmp_path, bindir, "api", "-X", "POST", "repos/o/r/x")
    assert out.returncode == 1
    assert len(calls) == 1


@pytest.mark.parametrize("args", [[], ["run", "list"], ["pr", "view"]])
def test_the_command_runs_only_gh_api(tmp_path, args):
    bindir = fake_gh(tmp_path,(0, "", ""))
    out, calls = _cli(tmp_path, bindir, *args)
    assert out.returncode == 2
    assert calls == []


# ---------------------------------------------------------------------------
# One rule in one place: every caller goes through this file.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path", ["scripts/rerun-not-acquired.py", "scripts/release-records.py", "scripts/advertise-release.py"]
)
def test_the_callers_run_gh_only_through_gh_retry(path):
    text = (REPO / path).read_text(encoding="utf-8")
    assert "gh-retry.py" in text, path
    assert not re.search(r"""\[\s*["']gh["']""", text), f"{path} starts gh itself"
    assert "def transient" not in text, f"{path} has a second copy of the rule"


def test_the_dco_check_reads_each_commit_through_gh_retry():
    text = (REPO / ".github/workflows/pr-text.yml").read_text(encoding="utf-8")
    assert re.search(r'python3 scripts/gh-retry\.py api "repos/\$REPO/commits/\$sha"', text)
    assert not re.search(r"^\s*gh api ", text, re.M), "pr-text.yml runs gh api without the retry rule"
