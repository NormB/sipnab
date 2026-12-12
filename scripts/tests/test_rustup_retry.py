# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""Every toolchain download in CI is retried: scripts/rustup-retry.sh.

CI-TOOLCHAIN-DOWNLOAD-NO-RETRY. On 2026-11-19 the step "Install the pinned
rustfmt (Linux)" of PR #855's run 44439626369 (job 135276938542) failed at
01:52:01Z on `could not download file from
'https://static.rust-lang.org/dist/2026-08-10/channel-rust-nightly.toml'`,
before any test ran. rustup makes one request for a channel manifest and
does not retry it: rustup 1.29.2, pointed at a local server answering 503,
asked once for the manifest's checksum and exited 1, with RUSTUP_MAX_RETRIES=3
set. The step was a bare `rustup toolchain install`, and dtolnay/rust-toolchain,
which installed the toolchain in 23 other steps, retries only a checksum
mismatch during an update of the release server.

scripts/rustup-retry.sh runs rustup with its arguments and retries a failure
after the delays `scripts/fetch-pinned.sh --print-schedule` prints, the one
backoff rule for CI downloads. A failure is permanent, and not retried, when
rustup's output shows a 404 or 410 answer or "no release found": the answers
rustup gave the same local server for a toolchain that does not exist.

These tests drive the script with a `rustup` stub on PATH that fails as told,
and with delays of a millisecond. The gate tests at the end read every
workflow and action under .github/ and refuse a step that downloads a
toolchain, a component or a target any other way.
"""

import json
import os
import pathlib
import re
import stat
import subprocess
import sys

import pytest
from conftest import load

lib_tracked = load("lib_tracked")

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/rustup-retry.sh"
FETCH = ROOT / "scripts/fetch-pinned.sh"

# Delays of 1 ms: a budget of 4 ms gives four retries, five attempts.
FAST = ["--first-delay", "0.001", "--max-delay", "0.001", "--budget", "0.004"]

M503 = (
    "error: could not download file from 'https://static.rust-lang.org/dist/2026-08-10/"
    "channel-rust-nightly.toml.sha256' to '/home/runner/.rustup/tmp/x_file': http request "
    "returned an unsuccessful status code: 503"
)
M502 = M503.replace("503", "502")
M404 = (
    "error: could not download nonexistent rust version `1.99.0-aarch64-unknown-linux-gnu`: "
    "could not download file from 'https://static.rust-lang.org/dist/rust-1.99.0.tar.gz.sha256' "
    "to '/tmp/x_file': http request returned an unsuccessful status code: 404"
)
M410 = M404.replace("404", "410")
NO_RELEASE = "error: no release found for 'nightly-2026-08-10'"


def stub(tmp_path, plan):
    """A `rustup` on PATH that answers its calls in order from `plan`, a list
    of (exit status, output) pairs, and exits 0 with "installed" after them.
    Each call's arguments go to calls.json, one JSON list per line."""
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    (state / "plan.json").write_text(json.dumps(plan))
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    exe = bindir / "rustup"
    exe.write_text(
        f"""#!{sys.executable}
import json, pathlib, sys
d = pathlib.Path({str(state)!r})
with (d / "calls.json").open("a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
n = len((d / "calls.json").read_text().splitlines()) - 1
plan = json.loads((d / "plan.json").read_text())
if n < len(plan):
    rc, out = plan[n]
    sys.stderr.write(out + "\\n")
    sys.exit(rc)
print("installed")
"""
    )
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    return bindir


def calls(tmp_path):
    log = tmp_path / "state" / "calls.json"
    return [json.loads(l) for l in log.read_text().splitlines()] if log.exists() else []


def retry(tmp_path, bindir, *args, options=FAST, env_extra=None):
    env = dict(os.environ, PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}", TMPDIR=str(tmp_path / "tmp"))
    (tmp_path / "tmp").mkdir(exist_ok=True)
    env.update(env_extra or {})
    return subprocess.run(
        ["bash", str(SCRIPT), *options, "--", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


INSTALL = ["toolchain", "install", "nightly-2026-08-10", "--profile", "minimal", "--component", "rustfmt"]


# ---------------------------------------------------------------------------
# Success: the download ends installed, after as many tries as it took.
# ---------------------------------------------------------------------------


def test_a_first_try_that_works_is_made_once(tmp_path):
    out = retry(tmp_path, stub(tmp_path, []), *INSTALL)
    assert out.returncode == 0, out.stderr
    assert calls(tmp_path) == [INSTALL], "rustup was not called once with the arguments given"


@pytest.mark.parametrize("failures", [1, 2, 3, 4])
def test_a_503_is_retried_until_it_works(tmp_path, failures):
    out = retry(tmp_path, stub(tmp_path, [(1, M503)] * failures), *INSTALL)
    assert out.returncode == 0, f"{failures} 503s then success ended {out.returncode}: {out.stderr}"
    assert calls(tmp_path) == [INSTALL] * (failures + 1), "each attempt is one rustup call with the same arguments"


@pytest.mark.parametrize("message", [
    M502,
    "error: could not download file from 'https://static.rust-lang.org/x': error sending request for url",
    "error: component download failed for rustfmt-aarch64-unknown-linux-gnu: operation timed out",
    "error: checksum failed for 'https://static.rust-lang.org/x', expected: 'a', calculated: 'b'",
    "error: connection reset by peer",
    "",
])
def test_every_other_failure_is_retried(tmp_path, message):
    out = retry(tmp_path, stub(tmp_path, [(1, message)]), *INSTALL)
    assert out.returncode == 0, f"{message!r} was not retried: {out.stderr}"
    assert len(calls(tmp_path)) == 2, f"{message!r}: {len(calls(tmp_path))} calls, expected 2"


def test_a_failure_with_another_exit_status_is_retried(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(101, M503)]), *INSTALL)
    assert out.returncode == 0, out.stderr
    assert len(calls(tmp_path)) == 2


def test_rustups_output_is_passed_through(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(1, M503)]), *INSTALL)
    assert "installed" in out.stdout + out.stderr, "rustup's output of the last try is not shown"
    assert "status code: 503" in out.stdout + out.stderr, "the failed try's output is not shown"


def test_each_retry_is_named_with_its_attempt_and_delay(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(1, M503), (1, M503)]), *INSTALL)
    text = out.stdout + out.stderr
    assert "rustup-retry: attempt 1 of 5 failed (exit 1); trying again in 0.001 s" in text, text
    assert "rustup-retry: attempt 2 of 5 failed (exit 1); trying again in 0.001 s" in text, text


def test_the_default_schedule_is_fetch_pinneds(tmp_path):
    out = subprocess.run(["bash", str(SCRIPT), "--print-schedule"], capture_output=True, text=True,
                         timeout=60, check=False)
    want = subprocess.run(["bash", str(FETCH), "--print-schedule"], capture_output=True, text=True,
                          timeout=60, check=True)
    assert out.returncode == 0, out.stderr
    assert out.stdout == want.stdout, "the retry delays are not fetch-pinned.sh's"
    assert out.stdout.split() == ["5", "10", "20", "40", "60", "60", "60"], out.stdout


def test_a_component_add_and_a_target_add_go_through_too(tmp_path):
    bindir = stub(tmp_path, [(1, M503)])
    assert retry(tmp_path, bindir, "component", "add", "clippy").returncode == 0
    assert retry(tmp_path, bindir, "target", "add", "x86_64-unknown-freebsd").returncode == 0
    assert calls(tmp_path) == [["component", "add", "clippy"]] * 2 + [["target", "add", "x86_64-unknown-freebsd"]]


# ---------------------------------------------------------------------------
# Failure: the script gives up, and says so, with rustup's exit status.
# ---------------------------------------------------------------------------


def test_a_failure_on_every_attempt_ends_with_rustups_status(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(7, M503)] * 10), *INSTALL)
    assert out.returncode == 7, f"exit {out.returncode}, expected rustup's 7"
    assert len(calls(tmp_path)) == 5, f"{len(calls(tmp_path))} attempts, expected 5 (4 delays)"
    assert "rustup-retry: attempt 5 of 5 failed (exit 7); giving up" in out.stdout + out.stderr


@pytest.mark.parametrize("message", [M404, M410, NO_RELEASE])
def test_a_permanent_answer_is_not_retried(tmp_path, message):
    out = retry(tmp_path, stub(tmp_path, [(1, message)] * 3), *INSTALL)
    assert out.returncode == 1, f"{message[:40]!r} ended {out.returncode}"
    assert len(calls(tmp_path)) == 1, f"{message[:40]!r} was retried"
    assert "not retried" in out.stdout + out.stderr, "the reason for not retrying is not printed"


def test_a_permanent_answer_after_a_503_stops_there(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(1, M503), (1, M404), (1, M503)]), *INSTALL)
    assert out.returncode == 1
    assert len(calls(tmp_path)) == 2, "the 404 on the second attempt was retried"


def test_no_rustup_arguments_is_a_usage_error(tmp_path):
    out = retry(tmp_path, stub(tmp_path, []))
    assert out.returncode == 2, out.stderr
    assert calls(tmp_path) == [], "rustup ran with no arguments"


@pytest.mark.parametrize("options", [
    ["--budget", "x"],
    ["--first-delay", "-1"],
    ["--max-delay", "0"],
    ["--frobnicate"],
    ["--budget"],
])
def test_bad_options_are_a_usage_error_and_run_nothing(tmp_path, options):
    out = retry(tmp_path, stub(tmp_path, []), *INSTALL, options=options)
    assert out.returncode == 2, f"{options}: exit {out.returncode}"
    assert calls(tmp_path) == [], f"{options}: rustup ran"


def test_no_rustup_on_path_is_an_error_and_not_retried(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    env = {"PATH": f"{empty}{os.pathsep}/usr/bin{os.pathsep}/bin"}
    out = retry(tmp_path, empty, *INSTALL, env_extra=env)
    assert out.returncode == 127, f"exit {out.returncode}: {out.stderr}"
    assert "rustup is not on PATH" in out.stderr, out.stderr


# ---------------------------------------------------------------------------
# Edge cases.
# ---------------------------------------------------------------------------


def test_a_budget_below_the_first_delay_means_one_attempt(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(1, M503)]), *INSTALL,
                options=["--first-delay", "1", "--max-delay", "1", "--budget", "0.5"])
    assert out.returncode == 1
    assert len(calls(tmp_path)) == 1


def test_a_404_elsewhere_in_a_503_message_is_not_permanent(tmp_path):
    message = M503.replace("2026-08-10", "404")
    out = retry(tmp_path, stub(tmp_path, [(1, message)]), *INSTALL)
    assert out.returncode == 0, "a 503 whose URL holds 404 was taken as permanent"
    assert len(calls(tmp_path)) == 2


def test_a_4040_status_is_not_a_404(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(1, M503.replace("503", "4040"))]), *INSTALL)
    assert out.returncode == 0, "status 4040 was taken as 404"


def test_a_success_whose_output_names_a_404_is_a_success(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(0, M404)]), *INSTALL)
    assert out.returncode == 0
    assert len(calls(tmp_path)) == 1


def test_arguments_are_passed_as_they_are(tmp_path):
    odd = ["toolchain", "install", "a b", "$(touch pwned)", "--", "*", ""]
    out = retry(tmp_path, stub(tmp_path, []), *odd)
    assert out.returncode == 0, out.stderr
    assert calls(tmp_path) == [odd], calls(tmp_path)
    assert not (pathlib.Path.cwd() / "pwned").exists(), "an argument was run as a command"


def test_without_the_separator_the_first_non_option_starts_rustups_arguments(tmp_path):
    env = dict(os.environ, PATH=f"{stub(tmp_path, [])}{os.pathsep}{os.environ['PATH']}")
    out = subprocess.run(["bash", str(SCRIPT), *FAST, "toolchain", "install", "1.99.0"], capture_output=True,
                         text=True, env=env, timeout=60, check=False)
    assert out.returncode == 0, out.stderr
    assert calls(tmp_path) == [["toolchain", "install", "1.99.0"]]


def test_rustups_own_double_dash_options_are_not_read_as_the_scripts(tmp_path):
    out = retry(tmp_path, stub(tmp_path, []), "toolchain", "install", "1.99.0", "--budget", "9")
    assert out.returncode == 0
    assert calls(tmp_path) == [["toolchain", "install", "1.99.0", "--budget", "9"]]


def test_no_temporary_file_is_left(tmp_path):
    retry(tmp_path, stub(tmp_path, [(1, M503), (1, M404)]), *INSTALL)
    assert list((tmp_path / "tmp").iterdir()) == [], "the script left a file in TMPDIR"


def test_output_without_a_final_newline_and_not_ascii_is_read(tmp_path):
    out = retry(tmp_path, stub(tmp_path, [(1, "fehler: Datei nicht geladen — status code: 404")]), *INSTALL)
    assert out.returncode == 1 and len(calls(tmp_path)) == 1, "a 404 in non-ASCII text was retried"


def test_a_large_output_is_read_whole(tmp_path):
    big = "\n".join(f"info: line {i}" for i in range(20000)) + "\n" + M404
    out = retry(tmp_path, stub(tmp_path, [(1, big)]), *INSTALL)
    assert out.returncode == 1 and len(calls(tmp_path)) == 1, "a 404 after 20000 lines was retried"


def test_the_script_runs_under_bash_3_2_rules():
    text = SCRIPT.read_text()
    assert "declare -A" not in text and "mapfile" not in text and "readarray" not in text, (
        "macOS /bin/bash is 3.2: no associative arrays, mapfile or readarray"
    )
    assert "${PIPESTATUS[0]}" in text, "rustup's own exit status must be read past the tee"


# ---------------------------------------------------------------------------
# The gate: no step under .github/ downloads a toolchain any other way.
# ---------------------------------------------------------------------------

# rustup subcommands that download: an install, an update, a component or a
# target, and `default`/`toolchain link`-free switches that install a missing
# toolchain.
DOWNLOADS = re.compile(
    r"\brustup\s+(?:\+\S+\s+)?(?:toolchain\s+install|install|update|component\s+add|target\s+add|self\s+update|default)\b"
)
# Third-party actions that run rustup themselves, with retries of their own or none.
TOOLCHAIN_ACTIONS = re.compile(
    r"uses:\s*(?:dtolnay/rust-toolchain|actions-rs/toolchain|actions-rust-lang/setup-rust-toolchain|"
    r"moonrepo/setup-rust|Swatinem/rust-toolchain)\b"
)
RUSTUP_INIT = re.compile(r"sh\.rustup\.rs|rustup-init")


def unretried(text):
    """The lines of a workflow or action that download a toolchain other than
    through scripts/rustup-retry.sh: (line number, line) pairs. Comment lines
    are prose, not steps."""
    found = []
    for n, line in enumerate(text.splitlines(), start=1):
        code = line.split(" #", 1)[0] if not line.lstrip().startswith("#") else ""
        if not code.strip():
            continue
        if TOOLCHAIN_ACTIONS.search(code) or RUSTUP_INIT.search(code):
            found.append((n, line.strip()))
            continue
        for m in DOWNLOADS.finditer(code):
            if not code[: m.start()].rstrip().endswith("rustup-retry.sh"):
                found.append((n, line.strip()))
                break
    return found


def github_files():
    files = sorted((ROOT / ".github/workflows").glob("*.y*ml"))
    files += sorted((ROOT / ".github/actions").glob("*/action.y*ml"))
    return files


def test_no_workflow_or_action_downloads_a_toolchain_without_the_retry():
    defects = []
    for path in github_files():
        for n, line in unretried(path.read_text()):
            defects.append(f"{path.relative_to(ROOT)}:{n}: {line}")
    assert not defects, (
        "these steps download a Rust toolchain, component or target without scripts/rustup-retry.sh "
        "(CI-TOOLCHAIN-DOWNLOAD-NO-RETRY): use the action .github/actions/rust-toolchain, or "
        "`bash scripts/rustup-retry.sh <rustup arguments>`:\n" + "\n".join(defects)
    )


def dockerfiles():
    """Every tracked Dockerfile: ClusterFuzzLite builds .clusterfuzzlite/Dockerfile
    in CI, and a toolchain install there is a CI download too."""
    listed = lib_tracked.ls_files(ROOT)
    return [ROOT / p for p in listed if re.search(r"(^|/)([^/]*\.)?Dockerfile([.][^/]*)?$", p)]


def test_no_dockerfile_downloads_a_toolchain_without_the_retry():
    defects = []
    for path in dockerfiles():
        for n, line in unretried(path.read_text()):
            defects.append(f"{path.relative_to(ROOT)}:{n}: {line}")
    assert not defects, "a Dockerfile downloads a toolchain without scripts/rustup-retry.sh:\n" + "\n".join(defects)


def test_the_fuzzing_image_copies_the_retry_and_its_schedule():
    text = (ROOT / ".clusterfuzzlite/Dockerfile").read_text()
    assert "COPY scripts/rustup-retry.sh scripts/fetch-pinned.sh /opt/rustup-retry/" in text, (
        "rustup-retry.sh reads its delays from fetch-pinned.sh beside it; the image must hold both"
    )
    assert "RUN bash /opt/rustup-retry/rustup-retry.sh toolchain install" in text
    assert any(p.name == "Dockerfile" and p.parent.name == ".clusterfuzzlite" for p in dockerfiles())


def test_the_gate_reads_every_workflow():
    names = {p.name for p in github_files()}
    assert {"ci.yml", "release.yml", "quality.yml", "reproducible.yml"} <= names, names
    assert any(p.parent.name == "rust-toolchain" for p in github_files()), "the action itself is not read"


def test_the_retried_steps_are_in_the_workflows():
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert ci.count("scripts/rustup-retry.sh toolchain install") >= 4, "ci.yml's pinned rustfmt installs"
    assert "rustup-retry.sh target add x86_64-unknown-freebsd" in ci
    assert "rustup-retry.sh component add clippy" in ci
    for name in ("reproducible.yml", "release.yml"):
        text = (ROOT / ".github/workflows" / name).read_text()
        assert "rustup-retry.sh toolchain install --profile minimal" in text, f"{name}: the eBPF nightly"


GATE_REFUSES = [
    ("a bare toolchain install", "        run: rustup toolchain install nightly --profile minimal"),
    ("a bare component add", "          rustup component add clippy"),
    ("a bare target add", "          rustup target add x86_64-unknown-freebsd"),
    ("an install after a cd", "        run: (cd bpf && rustup toolchain install --profile minimal)"),
    ("a +toolchain component add", "          rustup +nightly component add miri"),
    ("rustup update", "          rustup update stable"),
    ("rustup default", "          rustup default nightly"),
    ("dtolnay's action", "      - uses: dtolnay/rust-toolchain@70dec6087f2cb6bab9fbac4da23160afbe848e91 # 1.99.0"),
    ("actions-rs", "      - uses: actions-rs/toolchain@v1"),
    ("rustup-init through curl", "          curl https://sh.rustup.rs | sh -s -- -y"),
    ("a second install on a retried line",
     "          bash scripts/rustup-retry.sh target add x && rustup component add clippy"),
    ("setup-rust-toolchain", "      - uses: actions-rust-lang/setup-rust-toolchain@v1"),
]


@pytest.mark.parametrize("kind,line", GATE_REFUSES, ids=[g[0] for g in GATE_REFUSES])
def test_the_gate_refuses(kind, line):
    assert unretried("steps:\n" + line + "\n"), f"the gate let {kind} through"


GATE_ALLOWS = [
    ("a retried install", "        run: bash scripts/rustup-retry.sh toolchain install nightly"),
    ("a retried install from bpf/", "          bash ../scripts/rustup-retry.sh toolchain install"),
    ("the action", "      - uses: ./.github/actions/rust-toolchain"),
    ("a comment", "        # rustup toolchain install is retried by scripts/rustup-retry.sh"),
    ("a trailing comment", "          cargo build # not rustup component add"),
    ("rustup target list", "          rustup target list --installed"),
    ("rustup component list", "          rustup component list --installed"),
    ("rustup show", "          rustup show active-toolchain"),
    ("rustup which", "          rustup which rustfmt"),
    ("an echoed hint", "          echo \"fix: rustup-retry.sh component add clippy\""),
    ("rustup run", "          rustup run nightly cargo fmt"),
    ("cargo +nightly", "          cargo +nightly fmt"),
]


@pytest.mark.parametrize("kind,line", GATE_ALLOWS, ids=[g[0] for g in GATE_ALLOWS])
def test_the_gate_allows(kind, line):
    assert unretried("steps:\n" + line + "\n") == [], f"the gate refused {kind}"


def test_every_use_of_the_action_follows_a_checkout_in_its_job():
    """A local action is read from the checked-out tree, so the job must
    check out first."""
    defects = []
    for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
        text = path.read_text()
        for job in re.split(r"(?m)^  [A-Za-z0-9_-]+:\s*$", text)[1:]:
            at = job.find("uses: ./.github/actions/rust-toolchain")
            if at == -1:
                continue
            if "steps: *" in job:
                continue
            checkout = job.find("uses: actions/checkout@")
            if checkout == -1 or checkout > at:
                defects.append(f"{path.name}: {job.strip().splitlines()[0][:60]}")
    assert not defects, "the toolchain action comes before any checkout in:\n" + "\n".join(defects)
