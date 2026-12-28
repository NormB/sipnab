# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Which failed links fail a pull request (scripts/dead-links.py), and who asks
the others again (links.yml). The reports have the shape of lychee 0.24.2's."""

import json
import pathlib
import socket
import subprocess

import pytest
import workflow_yaml
from conftest import load

REPO = pathlib.Path(__file__).resolve().parents[2]
dl = load("dead-links")
BADGE = "https://img.shields.io/badge/a-b"


def report(tmp_path, *links, total=6579):
    """A report with LINKS as (url, code or None for a timeout, text)."""
    said = {"total": total, "error_map": {}, "timeout_map": {}}
    for url, code, text in links:
        status = {"text": text, **({"code": code} if code else {"details": text})}
        where = "timeout_map" if text == "Timeout" else "error_map"
        said[where].setdefault("docs/a.md", []).append({"url": url, "status": status})
    path = tmp_path / "links.json"
    path.write_text(json.dumps(said))
    return str(path)


@pytest.mark.parametrize("url,code,text,red", [
    (BADGE, None, "Timeout", False),
    (BADGE, 500, "Rejected status code: 500 Internal Server Error", False),
    (BADGE, 503, "Rejected status code: 503 Service Unavailable", False),
    (BADGE, 403, "Rejected status code: 403 Forbidden", False),
    (BADGE, None, "Network error: Connection reset by peer", False),
    (BADGE, 404, "Rejected status code: 404 Not Found", True),
    (BADGE, 410, "Rejected status code: 410 Gone", True),
    (BADGE, 429, "Rejected status code: 429 Too Many Requests", False),
    ("https://sipnab.com/install.sh", 503, "Rejected status code: 503 Service Unavailable", False),
    ("https://sipnab.com/install.sh", None, "Timeout", False),
    ("https://sipnab.com/gone.sh", 404, "Rejected status code: 404 Not Found", True),
    ("https://img.shields.example/a", None, "Network error: Connection failed. Check network connectivity", True),
    ("file:///w/docs/missing.md", None, "File not found. Check if file exists and path is correct", True),
    ("error:", None, "Error building URL for \"/docs/x\": Cannot resolve root-relative link", True),
])
def test_only_a_link_that_is_wrong_fails_a_pull_request(tmp_path, capsys, monkeypatch, url, code, text, red):
    monkeypatch.setattr(dl, "no_such_host", lambda host: host == "img.shields.example")
    assert dl.main(["judge", report(tmp_path, (url, code, text))]) == (1 if red else 0)
    out = capsys.readouterr().out
    assert out.startswith("::error::" if red else "::warning::") and url in out, out
    assert ("asks it again tonight" in out) == (not red and "sipnab.com" not in url), out


@pytest.mark.parametrize("answers,gone", [
    ([socket.EAI_NONAME, socket.EAI_NONAME], True),
    ([socket.EAI_NONAME, None], False),
    ([socket.EAI_AGAIN], False),
    ([None], False),
])
def test_a_host_does_not_exist_when_the_resolver_says_so_twice(answers, gone):
    left = list(answers)

    def look(_host, _port):
        said = left.pop(0)
        if said is not None:
            raise socket.gaierror(said, "x")
    assert dl.no_such_host("h.example", look, lambda _s: None) is gone and not left


def test_a_warning_hides_no_dead_link_beside_it(tmp_path, monkeypatch):
    monkeypatch.setattr(dl, "no_such_host", lambda host: False)
    assert dl.main(["judge", report(tmp_path, (BADGE, None, "Timeout"), ("https://example.org/x", 404, "Not Found"))]) == 1


def test_no_failed_link_passes_and_no_report_does_not(tmp_path):
    assert dl.main(["judge", report(tmp_path)]) == 0
    assert dl.main(["judge", report(tmp_path, total=0)]) == 3
    assert dl.main(["judge", str(tmp_path / "none.json")]) == 3


def test_the_night_lists_only_what_never_answered(tmp_path, monkeypatch):
    out = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    dead, slow = "https://example.org/dead", "https://example.org/slow"
    first = report(tmp_path, (dead, 503, "503"), (slow, None, "Timeout"), (BADGE, None, "Timeout"), ("file:///w/x.md", None, "File not found"))
    asked, waits = [], []

    def ask(urls):
        asked.append(urls)
        still = {dead: (None, "Timeout", "/tmp/links.md")}
        return {**still, slow: (None, "Timeout", "/tmp/links.md")} if len(asked) == 1 else still
    assert dl.night(first, 3, 600, ask, waits.append) == 1
    assert asked == [[dead, slow, BADGE], [dead, slow]] and waits == [600, 600]
    assert out.read_text() == f"list<<END-OF-LINKS\n- {dead} in `docs/a.md`: Timeout\nEND-OF-LINKS\n"
    assert dl.night(first, 3, 600, lambda _urls: {}, waits.append) == 0


# ── The two workflows ─────────────────────────────────


def passes(name, job):
    steps = workflow_yaml.read((REPO / f".github/workflows/{name}").read_text())["jobs"][job]["steps"]
    return [s["run"] for s in steps if "lychee --no-progress" in s.get("run", "")]


def files(run):
    return {word.strip("'") for word in run.split() if word.endswith((".md'", ".html'"))}


def test_the_night_reads_the_files_of_both_passes_of_a_pull_request():
    (night,), (docs, site) = passes("links.yml", "ask"), passes("quality.yml", "docs")
    assert files(night) == files(docs) | files(site) and len(files(night)) == 5
    for exclude in ("--exclude '^https://sipnab\\.com/'", "--exclude '^https://github\\.com/NormB/sipnab/(blob|raw)/'"):
        assert exclude in night and exclude in site


@pytest.mark.parametrize("lychee_rc,judge_rc,end", [(0, 0, 0), (2, 0, 0), (2, 1, 1), (3, 0, 3), (1, 0, 1)])
def test_the_pull_request_ends_as_the_judge_says_and_never_without_a_run_of_lychee(tmp_path, lychee_rc, judge_rc, end):
    for tool, rc in (("lychee", lychee_rc), ("python3", judge_rc)):
        (tmp_path / tool).write_text(f"#!/bin/sh\nexit {rc}\n")
        (tmp_path / tool).chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "RUNNER_TEMP": str(tmp_path), "GITHUB_WORKSPACE": str(tmp_path)}
    for run in passes("quality.yml", "docs"):
        assert subprocess.run(["bash", "-e", "-c", run], env=env, cwd=tmp_path, timeout=60).returncode == end
