# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""The composite action that installs a Rust toolchain in CI.

CI-TOOLCHAIN-DOWNLOAD-NO-RETRY. `.github/actions/rust-toolchain` replaces
dtolnay/rust-toolchain, whose install step retried only a checksum mismatch
during an update of the release server, so one HTTP 503 from
static.rust-lang.org failed the step. The action runs
scripts/ci-rust-toolchain.sh, which installs through scripts/rustup-retry.sh
and keeps what the jobs read from the old action: the `cachekey` and `name`
outputs, in the same form (the cargo cache keys hold `cachekey`, so an equal
value keeps the caches main saved), the minimal profile, and CARGO_INCREMENTAL
and CARGO_TERM_COLOR in the job's environment when the job has not set them.

The script is driven here with `rustup` and `rustc` stubs on PATH and files
for GITHUB_OUTPUT and GITHUB_ENV.
"""

import json
import os
import pathlib
import re
import stat
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci-rust-toolchain.sh"
ACTION = ROOT / ".github/actions/rust-toolchain/action.yml"

HASH = "0123456789abcdef0123456789abcdef01234567"
VERBOSE = f"""rustc 1.99.0 (01234567 2026-08-10)
binary: rustc
commit-hash: {HASH}
commit-date: 2026-08-10
host: aarch64-unknown-linux-gnu
release: 1.99.0
LLVM version: 21.1.0"""


def stubs(tmp_path, rustup_plan=(), rustc_out=VERBOSE, rustc_rc=0, with_rustup=True):
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    (state / "plan.json").write_text(json.dumps(list(rustup_plan)))
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    if with_rustup:
        exe = bindir / "rustup"
        exe.write_text(
            f"""#!{sys.executable}
import json, os, pathlib, sys
d = pathlib.Path({str(state)!r})
with (d / "rustup.json").open("a") as f:
    f.write(json.dumps({{"args": sys.argv[1:], "copy_rename": os.environ.get("RUSTUP_PERMIT_COPY_RENAME")}}) + "\\n")
n = len((d / "rustup.json").read_text().splitlines()) - 1
plan = json.loads((d / "plan.json").read_text())
if n < len(plan):
    rc, out = plan[n]
    sys.stderr.write(out + "\\n")
    sys.exit(rc)
"""
        )
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    rustc = bindir / "rustc"
    rustc.write_text(
        f"""#!{sys.executable}
import json, pathlib, sys
d = pathlib.Path({str(state)!r})
with (d / "rustc.json").open("a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
sys.stdout.write({rustc_out!r} + "\\n")
sys.exit({rustc_rc})
"""
    )
    rustc.chmod(rustc.stat().st_mode | stat.S_IXUSR)
    return bindir


def rustup_calls(tmp_path):
    log = tmp_path / "state" / "rustup.json"
    return [json.loads(l) for l in log.read_text().splitlines()] if log.exists() else []


def run_action(tmp_path, bindir, toolchain="1.99.0", components="", targets="", env_extra=None, drop=()):
    out_file = tmp_path / "github_output"
    env_file = tmp_path / "github_env"
    out_file.write_text("")
    env_file.write_text("")
    env = {
        "PATH": f"{bindir}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "HOME": str(tmp_path / "home"),
        "TMPDIR": str(tmp_path),
        "INPUT_TOOLCHAIN": toolchain,
        "INPUT_COMPONENTS": components,
        "INPUT_TARGETS": targets,
        "GITHUB_OUTPUT": str(out_file),
        "GITHUB_ENV": str(env_file),
    }
    env.update(env_extra or {})
    for key in drop:
        env.pop(key, None)
    done = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, env=env, timeout=120,
                          check=False)
    outputs = dict(l.split("=", 1) for l in out_file.read_text().splitlines() if "=" in l)
    envs = dict(l.split("=", 1) for l in env_file.read_text().splitlines() if "=" in l)
    return done, outputs, envs


def install_args(tmp_path):
    installs = [c["args"] for c in rustup_calls(tmp_path) if c["args"][:2] == ["toolchain", "install"]]
    assert installs, f"no toolchain install: {rustup_calls(tmp_path)}"
    return installs[-1]


# ---------------------------------------------------------------------------
# Success.
# ---------------------------------------------------------------------------


def test_the_pinned_toolchain_is_installed_minimal_and_made_the_default(tmp_path):
    done, outputs, _ = run_action(tmp_path, stubs(tmp_path))
    assert done.returncode == 0, done.stderr
    args = [c["args"] for c in rustup_calls(tmp_path)]
    assert args[0] == ["toolchain", "install", "1.99.0", "--profile", "minimal", "--no-self-update",
                       "--force-non-host"], args
    assert args[1] == ["default", "1.99.0", "--force-non-host"], args


@pytest.mark.parametrize("components,want", [
    ("clippy", ["--component", "clippy"]),
    ("clippy, rustfmt", ["--component", "clippy", "--component", "rustfmt"]),
    ("clippy,rustfmt", ["--component", "clippy", "--component", "rustfmt"]),
    ("llvm-tools-preview", ["--component", "llvm-tools-preview"]),
])
def test_components_are_asked_for(tmp_path, components, want):
    done, _, _ = run_action(tmp_path, stubs(tmp_path), components=components)
    assert done.returncode == 0, done.stderr
    args = install_args(tmp_path)
    assert args[-len(want):] == want or all(w in args for w in want), args
    assert [a for a in args if a == "--component"] == ["--component"] * (len(want) // 2), args


@pytest.mark.parametrize("targets", ["wasm32-unknown-unknown", "x86_64-unknown-linux-musl",
                                     "aarch64-apple-darwin, x86_64-apple-darwin"])
def test_targets_are_asked_for(tmp_path, targets):
    done, _, _ = run_action(tmp_path, stubs(tmp_path), targets=targets)
    assert done.returncode == 0, done.stderr
    args = install_args(tmp_path)
    for t in [t.strip() for t in targets.split(",")]:
        assert args[args.index(t) - 1] == "--target", f"{t} is not a --target: {args}"


def test_the_cachekey_is_dtolnays(tmp_path):
    done, outputs, _ = run_action(tmp_path, stubs(tmp_path))
    assert done.returncode == 0, done.stderr
    # dtolnay/rust-toolchain: commit-date without dashes, then the commit
    # hash, cut to 12 characters.
    assert outputs.get("cachekey") == "202608100123", outputs


def test_the_name_output_is_the_toolchain(tmp_path):
    done, outputs, _ = run_action(tmp_path, stubs(tmp_path), toolchain="nightly")
    assert done.returncode == 0, done.stderr
    assert outputs.get("name") == "nightly", outputs


def test_a_nightly_with_components_may_downgrade(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path), toolchain="nightly", components="rust-src")
    assert done.returncode == 0, done.stderr
    assert "--allow-downgrade" in install_args(tmp_path), "a nightly missing a component today fails"


def test_cargo_settings_are_set_when_the_job_has_not(tmp_path):
    done, _, envs = run_action(tmp_path, stubs(tmp_path), drop=("CARGO_INCREMENTAL", "CARGO_TERM_COLOR"))
    assert done.returncode == 0, done.stderr
    assert envs.get("CARGO_INCREMENTAL") == "0", envs
    assert envs.get("CARGO_TERM_COLOR") == "always", envs


def test_cargo_home_is_set(tmp_path):
    done, _, envs = run_action(tmp_path, stubs(tmp_path))
    assert done.returncode == 0, done.stderr
    assert envs.get("CARGO_HOME") == str(tmp_path / "home" / ".cargo"), envs


def test_a_503_on_the_install_is_retried(tmp_path):
    m503 = "error: could not download file from 'x': http request returned an unsuccessful status code: 503"
    done, outputs, _ = run_action(tmp_path, stubs(tmp_path, rustup_plan=[(1, m503)]))
    assert done.returncode == 0, done.stderr
    assert len([c for c in rustup_calls(tmp_path) if c["args"][:2] == ["toolchain", "install"]]) == 2
    assert outputs.get("cachekey") == "202608100123"


def test_copy_rename_is_permitted_during_the_install(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path))
    assert done.returncode == 0, done.stderr
    assert rustup_calls(tmp_path)[0]["copy_rename"] == "1", "dtolnay set RUSTUP_PERMIT_COPY_RENAME=1"


def test_the_version_is_printed(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path))
    assert "commit-hash: " + HASH in done.stdout, done.stdout


# ---------------------------------------------------------------------------
# Failure.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("toolchain", ["", "1.99.0; rm -rf /", "$(id)", "nightly 2026", "../x", "-v"])
def test_a_toolchain_that_is_not_a_name_is_refused(tmp_path, toolchain):
    done, outputs, _ = run_action(tmp_path, stubs(tmp_path), toolchain=toolchain)
    assert done.returncode != 0, f"{toolchain!r} was accepted"
    assert rustup_calls(tmp_path) == [], f"{toolchain!r}: rustup ran"
    assert outputs == {}, outputs


@pytest.mark.parametrize("field,value", [("components", "clippy;id"), ("components", "$(id)"),
                                         ("targets", "x86_64 linux"), ("targets", "--foo")])
def test_a_component_or_target_that_is_not_a_name_is_refused(tmp_path, field, value):
    done, _, _ = run_action(tmp_path, stubs(tmp_path), **{field: value})
    assert done.returncode != 0, f"{field} {value!r} was accepted"
    assert rustup_calls(tmp_path) == []


def test_no_rustup_is_an_error_that_says_so(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path, with_rustup=False))
    assert done.returncode != 0
    assert "rustup is not on PATH" in done.stderr, done.stderr


def test_a_permanent_install_failure_fails_the_step(tmp_path):
    m404 = "error: no release found for 'nightly-2099-01-01'"
    done, outputs, _ = run_action(tmp_path, stubs(tmp_path, rustup_plan=[(1, m404)]), toolchain="nightly-2099-01-01")
    assert done.returncode == 1, done.stderr
    assert outputs == {}, "outputs written for a toolchain that did not install"


def test_a_rustc_without_a_commit_date_fails(tmp_path):
    done, outputs, _ = run_action(tmp_path, stubs(tmp_path, rustc_out="rustc 1.99.0"))
    assert done.returncode != 0, "a cachekey was made from nothing"
    assert "cachekey" not in outputs, outputs


def test_a_rustc_that_fails_fails_the_step(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path, rustc_rc=1))
    assert done.returncode != 0


def test_no_github_output_is_an_error(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path), drop=("GITHUB_OUTPUT",))
    assert done.returncode != 0
    assert rustup_calls(tmp_path) == []


# ---------------------------------------------------------------------------
# Edge cases.
# ---------------------------------------------------------------------------


def test_a_job_that_set_cargo_incremental_keeps_it(tmp_path):
    done, _, envs = run_action(tmp_path, stubs(tmp_path), env_extra={"CARGO_INCREMENTAL": "1"})
    assert done.returncode == 0, done.stderr
    assert "CARGO_INCREMENTAL" not in envs, envs


def test_a_job_that_set_cargo_term_color_keeps_it(tmp_path):
    done, _, envs = run_action(tmp_path, stubs(tmp_path), env_extra={"CARGO_TERM_COLOR": "never"})
    assert done.returncode == 0, done.stderr
    assert "CARGO_TERM_COLOR" not in envs, envs


def test_a_job_that_set_cargo_home_keeps_it(tmp_path):
    done, _, envs = run_action(tmp_path, stubs(tmp_path), env_extra={"CARGO_HOME": "/opt/cargo"})
    assert done.returncode == 0, done.stderr
    assert envs.get("CARGO_HOME") == "/opt/cargo", envs


def test_a_stable_toolchain_with_components_does_not_downgrade(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path), components="clippy")
    assert done.returncode == 0, done.stderr
    assert "--allow-downgrade" not in install_args(tmp_path)


def test_a_nightly_without_components_does_not_downgrade(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path), toolchain="nightly")
    assert done.returncode == 0, done.stderr
    assert "--allow-downgrade" not in install_args(tmp_path)


def test_a_dated_nightly_with_components_does_not_downgrade(tmp_path):
    # dtolnay asked for --allow-downgrade only for the floating `nightly`.
    done, _, _ = run_action(tmp_path, stubs(tmp_path), toolchain="nightly-2026-08-10", components="rustfmt")
    assert done.returncode == 0, done.stderr
    assert "--allow-downgrade" not in install_args(tmp_path)


def test_empty_items_in_a_list_are_skipped(tmp_path):
    done, _, _ = run_action(tmp_path, stubs(tmp_path), components=" clippy, ,rustfmt, ")
    assert done.returncode == 0, done.stderr
    args = install_args(tmp_path)
    assert args.count("--component") == 2 and "clippy" in args and "rustfmt" in args, args


def test_a_failed_default_does_not_fail_the_step(tmp_path):
    # dtolnay ran `rustup default` with continue-on-error
    # (dtolnay/rust-toolchain#127); the jobs name the toolchain they need.
    done, _, _ = run_action(tmp_path, stubs(tmp_path, rustup_plan=[(0, ""), (1, "error: default failed")]))
    assert done.returncode == 0, done.stderr


def test_a_short_commit_hash_still_makes_a_key(tmp_path):
    verbose = VERBOSE.replace(HASH, "abc")
    done, outputs, _ = run_action(tmp_path, stubs(tmp_path, rustc_out=verbose))
    assert done.returncode == 0, done.stderr
    assert outputs.get("cachekey") == "20260810abc", outputs


def test_rustc_is_asked_about_the_installed_toolchain(tmp_path):
    run_action(tmp_path, stubs(tmp_path), toolchain="nightly")
    calls = [json.loads(l) for l in (tmp_path / "state" / "rustc.json").read_text().splitlines()]
    assert calls and all(c[0] == "+nightly" for c in calls), calls


# ---------------------------------------------------------------------------
# The action file.
# ---------------------------------------------------------------------------


def test_the_action_runs_the_script_and_passes_its_outputs():
    text = ACTION.read_text()
    assert 'bash "$GITHUB_WORKSPACE/scripts/ci-rust-toolchain.sh"' in text, "the action does not run the script"
    assert "${{ steps.install.outputs.cachekey }}" in text and "${{ steps.install.outputs.name }}" in text
    assert "INPUT_TOOLCHAIN: ${{ inputs.toolchain }}" in text, "inputs reach the shell through env only"


def test_the_action_default_is_the_msrv_line():
    text = ACTION.read_text()
    m = re.search(r"(?ms)^  toolchain:.*?^    default: '?([0-9]+\.[0-9]+\.[0-9]+)'?$", text)
    assert m, "the action has no pinned default toolchain"
    msrv = re.search(r'(?m)^rust-version = "([0-9]+\.[0-9]+)"', (ROOT / "Cargo.toml").read_text())
    assert msrv and m.group(1).startswith(msrv.group(1) + "."), (m.group(1), msrv and msrv.group(1))


def test_no_input_reaches_the_shell_by_expression():
    text = ACTION.read_text()
    runs = re.findall(r"(?ms)^      run: \|\n(.*?)(?=^    -|\Z)", text)
    assert runs, "no run block"
    assert all("${{" not in r for r in runs), "an expression is expanded inside a run block"
