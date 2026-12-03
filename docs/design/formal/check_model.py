#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Show that SipDialogObserver's properties can fail.

usage: check_model.py [--list] [--only NAME]...

A property that holds on the model proves something only if it fails on a
model that is wrong in the way it names. For each planted bug below this
script copies SipDialogObserver.tla into a scratch directory under
$TLA_TOOLS/meta, makes ONE textual change (refusing to run if the text to
change is not there exactly once), and runs TLC with a configuration that
checks only the property the bug targets. TLC must report that property
violated.

The canaries run the unchanged model against an invariant that names
something the model must be able to do (for example "nothing ever happens"
or "no call is ever answered"). Each must be violated too: an unreachable label would
make every property about it hold vacuously.

Exit status 0 when every check fails as expected, 1 otherwise. The scratch
directory is removed on every path.
"""

import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = "SipDialogObserver.tla"
# The bounds of SipDialogObserver.cfg ("core"), and of SipDialogRogue.cfg
# for the checks that need a forbidden message on the wire.
BOUNDS = """CONSTANTS
    MaxRetx = 1
    MaxLoss = 1
    AllowReInvite = FALSE
    AllowRogue = FALSE
"""
ROGUE_BOUNDS = """CONSTANTS
    MaxRetx = 1
    MaxLoss = 0
    AllowReInvite = FALSE
    AllowRogue = TRUE
"""
NEEDS_ROGUE = {"violation-not-labeled", "NeverViolation"}

# (name, property, kind, old text, new text). kind is INVARIANT or PROPERTY.
PLANTED = [
    (
        "no-timeout-label",
        "EndsInFinalLabel",
        "INVARIANT",
        'THEN "Canceled" ELSE "TimedOut"',
        'THEN "Canceled" ELSE "Trying"',
    ),
    (
        "cancel-beats-2xx",
        "RaceAnswered",
        "INVARIANT",
        'ELSE CASE FinalOf(s) = "200I" ->',
        'ELSE CASE "CAN" \\in Range(s) -> "Canceled"\n           [] FinalOf(s) = "200I" ->',
    ),
    (
        "cancel-beats-2xx-relabels",
        "FinalLabelStable",
        "PROPERTY",
        'ELSE CASE FinalOf(s) = "200I" ->',
        'ELSE CASE "CAN" \\in Range(s) /\\ FinalOf(s) = "none" -> "Canceled"\n'
        '           [] FinalOf(s) = "200I" ->',
    ),
    (
        "label-counts-copies",
        "RetransmissionKeepsLabel",
        "PROPERTY",
        'IF ByeSeen(s) THEN "Completed" ELSE "InCall"',
        'IF ByeSeen(s) \\/ Cardinality({i \\in DOMAIN s : s[i] = "200I"}) > 1\n'
        '                  THEN "Completed" ELSE "InCall"',
    ),
    (
        "ack2-shares-invite-branch",
        "Ack2IsOwnTransaction",
        "PROPERTY",
        '[] t = "ACK2"                                    -> "bA"',
        '[] t = "ACK2"                                    -> "bI"',
    ),
    (
        "ack2-shares-invite-branch-table",
        "AckBranchOwn",
        "INVARIANT",
        '[] t = "ACK2"                                    -> "bA"',
        '[] t = "ACK2"                                    -> "bI"',
    ),
    (
        "cancel-before-provisional",
        "ForbiddenIffRogue",
        "INVARIANT",
        '/\\ ict = "proceeding" /\\ canSt = "none" /\\ byeBy = "none"',
        '/\\ ict \\in {"calling", "proceeding"} /\\ canSt = "none" /\\ byeBy = "none"',
    ),
    (
        "violation-not-labeled",
        "ViolationLabeled",
        "INVARIANT",
        'IF Forbidden(s) THEN "Violation"',
        'IF FALSE THEN "Violation"',
    ),
    (
        "bye-answer-ignored",
        "SettledAtEnd",
        "INVARIANT",
        'byeSt\' = IF byeBy = "caller" /\\ byeSt = "trying" THEN "done" ELSE byeSt',
        "byeSt' = byeSt",
    ),
]

CANARIES = [
    "NothingEverHappens",
    "NeverInCall",
    "NeverCompleted",
    "NeverCanceled",
    "NeverFailed",
    "NeverRedirected",
    "NeverTimedOut",
    "NeverViolation",
    "NeverRace",
    "NeverEnds",
]


def run_tlc(tools, workdir, prop, kind, bounds, timeout):
    """Run TLC on workdir/MODEL checking one property; return its output."""
    cfg = os.path.join(workdir, "check.cfg")
    with open(cfg, "w", encoding="utf-8") as f:
        f.write(f"SPECIFICATION Spec\n{bounds}{kind}\n    {prop}\n")
    cmd = [
        os.path.join(tools, "jre", "bin", "java"),
        "-Xmx2g",
        "-XX:+UseParallelGC",
        "-cp",
        os.path.join(tools, "tla2tools.jar"),
        "tlc2.TLC",
        "-workers",
        "2",
        "-deadlock",
        "-metadir",
        os.path.join(workdir, "states"),
        "-config",
        "check.cfg",
        MODEL,
    ]
    done = subprocess.run(
        cmd,
        cwd=workdir,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        start_new_session=True,
    )
    return done.stdout + done.stderr


def violated(output, prop):
    """Did TLC report `prop` violated?"""
    return (
        f"Invariant {prop} is violated" in output
        # An invariant that names no variable is evaluated once, at start-up.
        or f"The invariant of {prop} is equal to FALSE" in output
        or f"Action property {prop} is violated" in output
        or (f"Temporal properties were violated" in output and prop in output)
    )


def main(argv):
    tools = os.environ.get("TLA_TOOLS")
    only = [argv[i + 1] for i, a in enumerate(argv) if a == "--only" and i + 1 < len(argv)]
    checks = [("planted", p[0]) for p in PLANTED] + [("canary", c) for c in CANARIES]
    if "--list" in argv:
        for kind, name in checks:
            print(f"{kind} {name}")
        return 0
    if not tools:
        print("check_model: set TLA_TOOLS", file=sys.stderr)
        return 1
    with open(os.path.join(HERE, MODEL), encoding="utf-8") as f:
        source = f.read()
    failures = 0
    scratch = os.path.join(tools, "meta", f"check-{os.getpid()}")
    try:
        for kind, name in checks:
            if only and name not in only:
                continue
            os.makedirs(scratch, exist_ok=True)
            if kind == "planted":
                _, prop, pkind, old, new = next(p for p in PLANTED if p[0] == name)
                if source.count(old) != 1:
                    print(f"FAIL {name}: the text to change occurs {source.count(old)} times")
                    failures += 1
                    continue
                text = source.replace(old, new)
            else:
                prop, pkind, text = name, "INVARIANT", source
            with open(os.path.join(scratch, MODEL), "w", encoding="utf-8") as f:
                f.write(text)
            try:
                bounds = ROGUE_BOUNDS if name in NEEDS_ROGUE else BOUNDS
                out = run_tlc(tools, scratch, prop, pkind, bounds, timeout=110)
            except subprocess.TimeoutExpired:
                out = "TIMEOUT"
            ok = violated(out, prop)
            print(f"{'ok  ' if ok else 'FAIL'} {kind} {name}: {prop} "
                  f"{'violated' if ok else 'NOT violated'}")
            if not ok:
                failures += 1
                print("\n".join(out.splitlines()[-15:]))
            shutil.rmtree(scratch, ignore_errors=True)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
