#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Which failed links are a fault of ours? One rule over lychee's JSON report.

    dead-links.py judge REPORT
    dead-links.py night REPORT [--wait SECONDS] [--tries N]

lychee fails its run for every link that did not answer well, and one badge that
timed out among 6,578 links held up a pull request that had changed none of them
(#1152, img.shields.io, 2026-12-27). THE RULE (`fault`), for pull requests and
pushes (quality.yml):

- a link that this tree has to answer fails the run: a file, or a link that
  resolves to nothing;
- an address on the network, our own site's too, fails it when the page is not
  there (404 or 410), or when no host of that name exists;
- anything else on the network is a warning: a timeout, a 5xx, a 403, a 429, a
  refused connection, a certificate. It says something of the host today, and
  nothing of the change under test.

lychee has one text for a name that does not exist and for a host that it could
not reach, so the resolver is asked (`no_such_host`).

`night` (links.yml) is where the warnings are followed up. It takes the outside links
that failed in REPORT, asks again up to TRIES times in all, WAIT seconds apart,
and fails for the ones that never answered. Their list goes to GITHUB_OUTPUT as
`list`, for the issue.

Exit 0 when no link is at fault, 1 when one is, 2 for a usage error, 3 when
there is no report to judge: lychee did not run, or checked nothing.
"""

import argparse
import functools
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

SITE = ("sipnab.com", "www.sipnab.com")
GONE = (404, 410)
CONFIG = "lychee.toml"
# What the issue and the log list; a host that is down can fail hundreds.
LISTED = 50


class NoReport(Exception):
    """Nothing says how the links are."""


def host_of(url):
    """The host of an address on the network, else None."""
    parts = urllib.parse.urlsplit(url)
    return parts.hostname if parts.scheme in ("http", "https") else None


def outside(url):
    return host_of(url) not in (None, *SITE)


@functools.cache
def no_such_host(host, look=socket.getaddrinfo, sleep=time.sleep):
    """Whether the resolver says, twice, that HOST does not exist. A resolver
    that does not answer says something else (EAI_AGAIN)."""
    for wait in (3, 0):
        try:
            look(host, 443)
            return False
        except socket.gaierror as e:
            if e.errno != socket.EAI_NONAME:
                return False
        sleep(wait)
    return True


def fault(url, code):
    """Whether a failed link fails the run. CODE is the HTTP status, or None."""
    host = host_of(url)
    return host is None or code in GONE or code is None and no_such_host(host)


def failed(report):
    """{url: (code, text, first page that has it)} of the links that failed."""
    try:
        said = json.loads(pathlib.Path(report).read_text(encoding="utf-8"))
        maps, total = (said["error_map"], said["timeout_map"]), said["total"]
    except (OSError, ValueError, KeyError) as e:
        raise NoReport(f"{report} is no report of lychee: {e}") from e
    if not total:
        raise NoReport(f"{report}: lychee checked no link")
    out = {}
    for page, links in (item for m in maps for item in m.items()):
        for link in links:
            url, status = link["url"], link["status"]
            # lychee names no address for a link it cannot resolve.
            key = url if url != "error:" else f"error: {status['text']}"
            out.setdefault(key, (status.get("code"), status["text"], page))
    return out


def judge(report):
    bad = 0
    for url, (code, text, page) in sorted(failed(report).items()):
        red = fault(url, code)
        bad += red
        print(f"::{'error' if red else 'warning'}::{url} in {page}: {text}"
              + ("" if red else ". The host did not answer well")
              + ("; links.yml asks it again tonight" if not red and outside(url) else ""))
    print(f"{bad} dead link(s)")
    return 1 if bad else 0


def lychee(urls):
    """The report of one more run over URLS."""
    with tempfile.TemporaryDirectory() as d:
        page, report = pathlib.Path(d, "links.md"), pathlib.Path(d, "links.json")
        page.write_text("".join(f"<{u}>\n\n" for u in urls), encoding="utf-8")
        subprocess.run(["lychee", "--no-progress", "--config", CONFIG, "--format", "json",
                        "--output", str(report), str(page)], check=False)
        return failed(report)


def night(report, tries, wait, ask=lychee, sleep=time.sleep):
    left = {u: v for u, v in failed(report).items() if outside(u)}
    for _ in range(tries - 1):
        if not left:
            break
        print(f"{len(left)} outside link(s) failed; asked again in {wait} s")
        sleep(wait)
        again = ask(sorted(left))
        left = {u: (*again[u][:2], page) for u, (_c, _t, page) in left.items() if u in again}
    lines = [f"- {u} in `{page}`: {text}" for u, (_code, text, page) in sorted(left.items())]
    if len(lines) > LISTED:
        lines[LISTED:] = [f"- and {len(lines) - LISTED} more"]
    print("\n".join(lines) or "every outside link answered")
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as f:
            f.write("list<<END-OF-LINKS\n" + "".join(line + "\n" for line in lines) + "END-OF-LINKS\n")
    return 1 if left else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="dead-links.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("judge").add_argument("report")
    n = sub.add_parser("night")
    n.add_argument("report")
    n.add_argument("--wait", type=int, default=600)
    n.add_argument("--tries", type=int, default=3)
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 2
    try:
        return judge(a.report) if a.cmd == "judge" else night(a.report, a.tries, a.wait)
    except NoReport as e:
        print(f"::error::{e}")
        return 3


if __name__ == "__main__":
    sys.exit(main())
