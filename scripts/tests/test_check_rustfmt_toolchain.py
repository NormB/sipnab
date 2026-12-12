# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""check-rustfmt.sh never installs the pinned nightly by name.

`rustfmt +<nightly>` is a rustup proxy call. Measured with rustup 1.29.2 on
2026-12-12: when that nightly is not installed, the proxy installs it by name
with the settings profile, which on a host set to `profile = "minimal"` gives a
nightly without rustfmt and without the rust-src that bpf/rust-toolchain.toml
asks for, so the eBPF build then degrades. The script runs every rustfmt call
with RUSTUP_AUTO_INSTALL=0, and when the pinned rustfmt cannot run it prints
the fix scripts/check-hook-prerequisites.py derives from the pin files.

A fake rustfmt and a fake rustup on PATH stand in for the host's; nothing
here reads or changes the host's toolchains.
"""

import pathlib
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/check-rustfmt.sh"
PIN = (REPO / ".rustfmt-toolchain").read_text().strip()


def _bin(tmp_path, rustfmt_version_rc=0, rustup_state=None):
    """PATH entries: a rustfmt that logs RUSTUP_AUTO_INSTALL, and optionally a rustup."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "rustfmt.log"
    (bindir / "rustfmt").write_text(
        "#!/bin/sh\n"
        f'echo "${{RUSTUP_AUTO_INSTALL:-<unset>}} $*" >> "{log}"\n'
        f'case " $* " in *" --version "*) exit {rustfmt_version_rc} ;; esac\n'
        "exit 0\n"
    )
    (bindir / "rustfmt").chmod(0o755)
    if rustup_state is not None:
        # rustup 1.29.2's answers, for the two cases the tests need.
        missing_toolchain, components = rustup_state
        body = 'case "$1 $2" in "show active-toolchain") echo "1.99.0-aarch64-unknown-linux-gnu (default)"; exit 0 ;; esac\n'
        if missing_toolchain:
            body += (
                'case "$1 $2" in "component list"|"target list") '
                f"echo \"error: toolchain '$5-aarch64-unknown-linux-gnu' is not installed\" >&2; exit 1 ;; esac\n"
            )
        else:
            body += f'case "$1 $2" in "component list") printf "{components}" ;; "target list") echo x ;; esac\n'
        (bindir / "rustup").write_text("#!/bin/sh\n" + body + "exit 0\n")
        (bindir / "rustup").chmod(0o755)
    return bindir, log


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "a.rs").write_text("fn main() {}\n")
    return repo


def _run(tmp_path, bindir, *args):
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        cwd=_repo(tmp_path),
        capture_output=True,
        text=True,
        env={"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(tmp_path)},
    )


def _calls(log):
    return log.read_text().splitlines() if log.exists() else []


def test_the_version_probe_cannot_install_the_nightly(tmp_path):
    bindir, log = _bin(tmp_path)
    out = _run(tmp_path, bindir)
    assert out.returncode == 0, out.stderr
    probes = [c for c in _calls(log) if "--version" in c]
    assert probes == [f"0 +{PIN} --version"], _calls(log)


def test_the_format_run_cannot_install_the_nightly(tmp_path):
    bindir, log = _bin(tmp_path)
    _run(tmp_path, bindir)
    runs = [c for c in _calls(log) if "--check" in c]
    assert runs and all(c.startswith(f"0 +{PIN} ") for c in runs), _calls(log)


def test_the_fix_run_cannot_install_the_nightly(tmp_path):
    bindir, log = _bin(tmp_path)
    out = _run(tmp_path, bindir, "--fix")
    assert out.returncode == 0, out.stderr
    assert _calls(log) and all(c.startswith("0 ") for c in _calls(log)), _calls(log)


def test_the_list_mode_runs_no_rustfmt(tmp_path):
    bindir, log = _bin(tmp_path, rustfmt_version_rc=1)
    out = _run(tmp_path, bindir, "--list")
    assert out.returncode == 0, out.stderr
    assert _calls(log) == []


def test_a_missing_nightly_is_installed_with_its_components_not_by_bare_name(tmp_path):
    bindir, _ = _bin(tmp_path, rustfmt_version_rc=1, rustup_state=(True, ""))
    out = _run(tmp_path, bindir)
    assert out.returncode == 2, out.stdout + out.stderr
    assert f"run: rustup toolchain install {PIN} --profile minimal --component " in out.stderr, out.stderr
    assert "rustfmt" in out.stderr.split("--component", 1)[1]


def test_a_missing_rustfmt_component_is_added_to_the_installed_nightly(tmp_path):
    bindir, _ = _bin(tmp_path, rustfmt_version_rc=1,
                     rustup_state=(False, "cargo-aarch64-unknown-linux-gnu\\nrust-src\\n"))
    out = _run(tmp_path, bindir)
    assert out.returncode == 2, out.stdout + out.stderr
    assert f"run: rustup component add --toolchain {PIN} rustfmt" in out.stderr, out.stderr


def test_the_probe_failure_never_formats(tmp_path):
    bindir, log = _bin(tmp_path, rustfmt_version_rc=1, rustup_state=(True, ""))
    _run(tmp_path, bindir)
    assert [c for c in _calls(log) if "--version" not in c] == []


def test_without_rustup_the_failure_names_the_pin_and_exits_2(tmp_path):
    bindir, _ = _bin(tmp_path, rustfmt_version_rc=1)
    out = _run(tmp_path, bindir)
    assert out.returncode == 2, out.stdout + out.stderr
    assert f"rustfmt for {PIN} cannot run" in out.stderr, out.stderr
    assert "NOT CHECKED" in out.stderr, out.stderr


def test_an_installed_rustfmt_that_still_fails_says_so(tmp_path):
    # rustup reports rustfmt installed, yet `rustfmt +pin --version` failed:
    # nothing to install, so the script says what failed instead of a fix.
    bindir, _ = _bin(tmp_path, rustfmt_version_rc=1,
                     rustup_state=(False, "rustfmt-aarch64-unknown-linux-gnu\\nrust-src\\n"))
    out = _run(tmp_path, bindir)
    assert out.returncode == 2, out.stdout + out.stderr
    assert f"rustfmt for {PIN} cannot run" in out.stderr, out.stderr
    assert "rustup toolchain install" not in out.stderr and "rustup component add" not in out.stderr


def test_the_old_bare_name_hint_is_gone():
    text = SCRIPT.read_text()
    assert "rustup toolchain install $pin --profile minimal --component rustfmt" not in text
    assert "check-hook-prerequisites.py" in text


def test_the_script_exports_the_variable_before_the_first_rustfmt_call():
    lines = SCRIPT.read_text().splitlines()
    export = next(i for i, line in enumerate(lines) if line.strip() == "export RUSTUP_AUTO_INSTALL=0")
    first_call = next(i for i, line in enumerate(lines) if 'rustfmt "+$pin"' in line)
    assert export < first_call
