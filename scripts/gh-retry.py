#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""Run a GitHub CLI read, retrying it when GitHub's answer says a retry may pass.

The one rule for retrying a `gh` call in CI (GH-API-TRANSIENT-RETRY). Every
workflow step and script that reads GitHub's API through `gh` goes through
it: scripts/rerun-not-acquired.py, scripts/release-records.py and
scripts/advertise-release.py import it, and a workflow step runs it as

    python3 scripts/gh-retry.py api <gh api arguments>

which prints what `gh api` prints, and exits with gh's exit status when the
call fails for good.

A call is retried only when all of these hold:

  - it is a read: `gh api` with no method other than GET and no field or
    input (`-f`, `-F`, `--field`, `--raw-field`, `--input`), or a call the
    caller states is a read. A POST is never retried: a 5xx does not say the
    request did not take effect;
  - gh's message names a 5xx answer (the last "HTTP nnn" in it), or says no
    answer came back at all (a reset or refused connection, an unknown host,
    an i/o or TLS handshake timeout, an unexpected EOF, a deadline). A 4xx
    is an answer about the request and is never retried.

The waits before the retries are RETRY_DELAYS, 5, 15 and 45 seconds: 65 s
at most. On 2026-12-02 run 46920485127 of rerun-not-acquired.yml failed on
one jobs read that answered HTTP 502, and the attempt it would have started
never ran.
"""

import re
import subprocess
import sys
import time

RETRY_DELAYS = (5, 15, 45)

# The last "HTTP nnn" in gh's message is the status GitHub answered.
HTTP_STATUS_RE = re.compile(r"\bHTTP (\d{3})\b")

# What Go's HTTP client says when no answer came back at all.
CONNECTION_ERRORS = (
    "connection reset",
    "connection refused",
    "no such host",
    "i/o timeout",
    "TLS handshake timeout",
    "unexpected EOF",
    "context deadline exceeded",
)

# `gh api` options that make the request something other than a read.
WRITE_OPTIONS = ("-f", "-F", "--field", "--raw-field", "--input")


class GhError(Exception):
    """A gh call that failed for good: its arguments, exit status and message."""

    def __init__(self, args, returncode, stderr):
        self.args_ = list(args)
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"`gh {' '.join(self.args_)}` exited {returncode}: {stderr}")


def transient(stderr: str) -> bool:
    """Whether gh's error says the same request may pass when made again."""
    statuses = HTTP_STATUS_RE.findall(stderr)
    if statuses:
        return statuses[-1].startswith("5")
    return any(e in stderr for e in CONNECTION_ERRORS)


def is_read(args) -> bool:
    """Whether `gh ARGS` is a `gh api` read: GET, with no field or input."""
    args = list(args)
    if not args or args[0] != "api":
        return False
    for i, a in enumerate(args):
        if a in ("-X", "--method"):
            if i + 1 >= len(args) or args[i + 1].upper() != "GET":
                return False
        elif a.startswith("--method=") and a.split("=", 1)[1].upper() != "GET":
            return False
        elif a.startswith("-X") and len(a) > 2 and a[2:].upper() != "GET":
            return False
        elif a in WRITE_OPTIONS or any(a.startswith(o + "=") for o in WRITE_OPTIONS if o.startswith("--")):
            return False
    return True


def gh(args, *, read, delays=None, sleep=time.sleep, runner=subprocess.run, log=None) -> str:
    """`gh ARGS`'s output. A read that fails transiently is retried after each delay."""
    waits = list(RETRY_DELAYS if delays is None else delays)
    while True:
        out = runner(["gh", *args], capture_output=True, text=True)
        if out.returncode == 0:
            return out.stdout
        err = out.stderr.strip()
        if not read or not waits or not transient(err):
            raise GhError(args, out.returncode, err)
        wait = waits.pop(0)
        print(f"gh {' '.join(args)}: {err}; retrying in {wait} s", file=log or sys.stderr)
        sleep(wait)


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] != "api":
        print("usage: gh-retry.py api <gh api arguments>", file=sys.stderr)
        return 2
    try:
        sys.stdout.write(gh(args, read=is_read(args)))
    except GhError as err:
        print(err.stderr, file=sys.stderr)
        return err.returncode or 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
