# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""The composite action that puts one pinned tool on PATH.

`.github/actions/pinned-tool` picks a version, a sha256 and a URL for a tool
on the runner's platform, has `.github/actions/pinned-download` fetch and
check the archive, then installs it. CI-TRIVY-BINARY-LOOKUP-NETWORK added
trivy, go and node: before, setup-trivy, setup-go and setup-node looked the
release up at job time on every cache miss, and on main 6f717a557
(2026-11-27) that lookup answered HTTP 504 and the Docker scan failed twice.

These tests run the action's own "Choose the pinned archive" and "Put the
tool on PATH" scripts, cut from action.yml, with a fake runner environment in
a temporary directory. The fetch between them is not run: it reaches the
network, and scripts/tests/test_fetch_pinned.py drives fetch-pinned.sh against
a local server instead. So the URL the fetch step would get is rebuilt here
from the same expression the action passes to pinned-download.
"""

import io
import os
import pathlib
import re
import subprocess
import tarfile
import textwrap

import pytest

ACTION = pathlib.Path(__file__).resolve().parents[2] / ".github/actions/pinned-tool/action.yml"

#: The fixed URLs the three tools come from, on each platform.
NEW_TOOL_URLS = {
    ("trivy", "X64"): "https://github.com/aquasecurity/trivy/releases/download/v0.70.0/trivy_0.70.0_Linux-64bit.tar.gz",
    ("trivy", "ARM64"): "https://github.com/aquasecurity/trivy/releases/download/v0.70.0/trivy_0.70.0_Linux-ARM64.tar.gz",
    ("go", "X64"): "https://go.dev/dl/go1.27.1.linux-amd64.tar.gz",
    ("go", "ARM64"): "https://go.dev/dl/go1.27.1.linux-arm64.tar.gz",
    ("node", "X64"): "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
    ("node", "ARM64"): "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-arm64.tar.xz",
}

#: The tools pinned before trivy, go and node, and cargo-mutants after them:
#: all GitHub release assets.
OLDER_TOOLS = ["cargo-audit", "cargo-deny", "cargo-llvm-cov", "clippy-sarif", "sarif-fmt", "cargo-cyclonedx", "cargo-mutants", "cosign"]


def _step(name: str) -> str:
    """The text of the step called `name`, up to the next step."""
    parts = re.split(r"(?m)^    - name: ", ACTION.read_text())
    for part in parts[1:]:
        if part.splitlines()[0].strip() == name:
            return part
    raise AssertionError(f"action.yml has no step named {name!r}")


def _run_block(step: str) -> str:
    """The `run: |` script of a step, dedented."""
    lines = step.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == "run: |") + 1
    body = []
    for line in lines[start:]:
        if line.strip() and not line.startswith("        "):
            break
        body.append(line)
    return textwrap.dedent("\n".join(body))


def _literal_env(step: str) -> dict[str, str]:
    """The step's `env:` values that are literals, not `${{ }}` expressions."""
    out = {}
    for m in re.finditer(r"(?m)^        ([A-Z0-9_]+): '([^']*)'$", step):
        out[m.group(1)] = m.group(2)
    return out


def _outputs(path: pathlib.Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        key, _, value = line.partition("=")
        out[key] = value
    return out


def _pick(tmp_path: pathlib.Path, tool: str, arch: str, os_name: str = "Linux"):
    """Run the pick script; (exit status, outputs, stdout+stderr)."""
    step = _step("Choose the pinned archive")
    script = tmp_path / "pick.sh"
    script.write_text(_run_block(step))
    out = tmp_path / "out"
    out.write_text("")
    env = {
        "PATH": os.environ["PATH"],
        "TOOL": tool,
        "RUNNER_OS_NAME": os_name,
        "RUNNER_ARCH_NAME": arch,
        "GITHUB_OUTPUT": str(out),
        **_literal_env(step),
    }
    p = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=30)
    return p.returncode, _outputs(out), p.stdout + p.stderr


def _fetch_url(outputs: dict[str, str]) -> str:
    """The URL pinned-download is given, by the fetch step's expression."""
    expr = re.search(r"(?m)^        url: \$\{\{ (.*) \}\}$", _step("Fetch the pinned archive (cached, sha256 checked)"))
    assert expr, "the fetch step's url is not one expression"
    assert expr.group(1) == (
        "steps.pick.outputs.url || format('https://github.com/{0}/releases/download/{1}/{2}', "
        "steps.pick.outputs.repo, steps.pick.outputs.tag, steps.pick.outputs.file)"
    ), f"the fetch step's url expression changed; this test rebuilds it by hand: {expr.group(1)}"
    if outputs["url"]:
        return outputs["url"]
    return f"https://github.com/{outputs['repo']}/releases/download/{outputs['tag']}/{outputs['file']}"


def _archive(path: pathlib.Path, members: dict[str, bytes], xz: bool = False) -> None:
    """A tar archive holding `members`, each executable."""
    with tarfile.open(path, "w:xz" if xz else "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))


def _install(tmp_path: pathlib.Path, tool: str, kind: str, member: str, archive: pathlib.Path, temp: pathlib.Path | None = None):
    """Run the install script; (exit status, PATH lines, ENV lines, output)."""
    script = tmp_path / "install.sh"
    script.write_text(_run_block(_step("Put the tool on PATH")))
    runner_temp = temp or (tmp_path / "runner-temp")
    runner_temp.mkdir(exist_ok=True)
    gh_path = tmp_path / "gh-path"
    gh_env = tmp_path / "gh-env"
    gh_path.write_text("")
    gh_env.write_text("")
    env = {
        "PATH": os.environ["PATH"],
        "TOOL": tool,
        "KIND": kind,
        "MEMBER": member,
        "ARCHIVE": str(archive),
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_PATH": str(gh_path),
        "GITHUB_ENV": str(gh_env),
    }
    p = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=60)
    return p.returncode, gh_path.read_text().splitlines(), gh_env.read_text().splitlines(), p.stdout + p.stderr


# ── success ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("tool", "arch"), sorted(NEW_TOOL_URLS))
def test_each_new_tool_resolves_to_its_fixed_url(tmp_path, tool, arch):
    rc, out, log = _pick(tmp_path, tool, arch)
    assert rc == 0, log
    assert _fetch_url(out) == NEW_TOOL_URLS[(tool, arch)], out


@pytest.mark.parametrize(("tool", "arch"), sorted(NEW_TOOL_URLS))
def test_each_new_tool_carries_the_sha256_pinned_for_its_platform(tmp_path, tool, arch):
    rc, out, log = _pick(tmp_path, tool, arch)
    assert rc == 0, log
    pins = _literal_env(_step("Choose the pinned archive"))
    plat = {"X64": "LINUX_X64", "ARM64": "LINUX_ARM64"}[arch]
    want = pins[f"{tool.upper()}_SHA256_{plat}"]
    assert out["sha256"] == want and re.fullmatch(r"[0-9a-f]{64}", want), out


@pytest.mark.parametrize("tool", OLDER_TOOLS)
def test_the_older_tools_still_come_from_their_github_release(tmp_path, tool):
    rc, out, log = _pick(tmp_path, tool, "X64")
    assert rc == 0, log
    assert out["url"] == "", f"{tool} must keep the releases/download/ URL the fetch step builds: {out}"
    assert _fetch_url(out).startswith(f"https://github.com/{out['repo']}/releases/download/"), out


def test_trivy_installs_the_one_binary(tmp_path):
    archive = tmp_path / "trivy.tgz"
    _archive(archive, {"trivy": b"#!/bin/sh\necho trivy\n", "contrib/html.tpl": b"x"})
    rc, paths, envs, log = _install(tmp_path, "trivy", "tgz", "trivy", archive)
    assert rc == 0, log
    assert paths == [str(tmp_path / "runner-temp/sipnab-tools/bin")], paths
    assert os.access(tmp_path / "runner-temp/sipnab-tools/bin/trivy", os.X_OK), log
    assert envs == [], f"trivy exports nothing: {envs}"


def test_go_installs_its_whole_tree_and_puts_its_bin_on_path(tmp_path):
    archive = tmp_path / "go.tgz"
    _archive(archive, {"go/bin/go": b"#!/bin/sh\n", "go/bin/gofmt": b"#!/bin/sh\n", "go/src/fmt/print.go": b"package fmt\n"})
    rc, paths, envs, log = _install(tmp_path, "go", "tgz-tree", "go", archive)
    assert rc == 0, log
    root = tmp_path / "runner-temp/sipnab-tools/go/go"
    assert paths == [str(root / "bin")], paths
    assert (root / "src/fmt/print.go").is_file(), "GOROOT's library tree must sit beside the binary"
    assert os.access(root / "bin/gofmt", os.X_OK), log


def test_node_installs_its_whole_tree_and_puts_its_bin_on_path(tmp_path):
    archive = tmp_path / "node.txz"
    member = "node-v24.22.3-linux-arm64"
    _archive(archive, {f"{member}/bin/node": b"#!/bin/sh\n", f"{member}/lib/node_modules/npm/bin/npm-cli.js": b""}, xz=True)
    rc, paths, envs, log = _install(tmp_path, "node", "txz-tree", member, archive)
    assert rc == 0, log
    root = tmp_path / "runner-temp/sipnab-tools/node" / member
    assert paths == [str(root / "bin")], paths
    assert (root / "lib/node_modules/npm/bin/npm-cli.js").is_file(), "npm must sit beside node"


# ── failure ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("tool", ["trivy", "go", "node"])
def test_a_new_tool_on_macos_fails_loudly(tmp_path, tool):
    rc, out, log = _pick(tmp_path, tool, "ARM64", os_name="macOS")
    assert rc == 1 and "::error::pinned-tool pins nothing for macOS/ARM64" in log, log
    assert "sha256" not in out, out


@pytest.mark.parametrize("arch", ["ARM", "X86"])
def test_an_unpinned_linux_architecture_fails_loudly(tmp_path, arch):
    rc, _, log = _pick(tmp_path, "trivy", arch)
    assert rc == 1 and f"::error::pinned-tool pins nothing for Linux/{arch}" in log, log


@pytest.mark.parametrize("tool", ["setup-trivy", "golang", "nodejs", "Trivy", ""])
def test_a_tool_the_action_does_not_pin_fails_loudly(tmp_path, tool):
    rc, out, log = _pick(tmp_path, tool, "X64")
    assert rc == 1 and f"::error::pinned-tool has no pin for the tool '{tool}'" in log, log
    assert "url" not in out, out


@pytest.mark.parametrize("tool", ["cargo-audit", "cargo-deny", "clippy-sarif", "sarif-fmt", "cargo-cyclonedx", "cargo-mutants", "cosign"])
def test_an_older_tool_without_an_arm64_pin_still_fails_loudly(tmp_path, tool):
    rc, _, log = _pick(tmp_path, tool, "ARM64")
    assert rc == 1 and "_SHA256_LINUX_ARM64" in log, log


@pytest.mark.parametrize(("tool", "kind", "member", "xz"), [("go", "tgz-tree", "go", False), ("node", "txz-tree", "node-v24.22.3-linux-x64", True)])
def test_a_tree_without_the_tools_binary_fails_loudly(tmp_path, tool, kind, member, xz):
    archive = tmp_path / "a"
    _archive(archive, {f"{member}/README": b"x"}, xz=xz)
    rc, paths, envs, log = _install(tmp_path, tool, kind, member, archive)
    assert rc == 1 and f"::error::pinned-tool: {archive} has no {member}/bin/{tool}" in log, log
    assert paths == [] and envs == [], (paths, envs)


def test_an_archive_without_the_member_fails(tmp_path):
    archive = tmp_path / "go.tgz"
    _archive(archive, {"other/bin/go": b"#!/bin/sh\n"})
    rc, paths, _, log = _install(tmp_path, "go", "tgz-tree", "go", archive)
    assert rc != 0 and paths == [], log


def test_an_unknown_archive_kind_fails_loudly(tmp_path):
    archive = tmp_path / "x"
    archive.write_bytes(b"x")
    rc, paths, _, log = _install(tmp_path, "go", "zip-tree", "go", archive)
    assert rc == 1 and "::error::pinned-tool: unknown archive kind 'zip-tree'" in log, log
    assert paths == [], paths


# ── edge ─────────────────────────────────────────────────────────────────────


def test_go_exports_gotoolchain_local(tmp_path):
    archive = tmp_path / "go.tgz"
    _archive(archive, {"go/bin/go": b"#!/bin/sh\n"})
    rc, _, envs, log = _install(tmp_path, "go", "tgz-tree", "go", archive)
    assert rc == 0, log
    assert envs == ["GOTOOLCHAIN=local"], f"setup-go exported GOTOOLCHAIN=local; the pin must too: {envs}"


def test_node_exports_no_go_setting(tmp_path):
    archive = tmp_path / "node.txz"
    member = "node-v24.22.3-linux-x64"
    _archive(archive, {f"{member}/bin/node": b"#!/bin/sh\n"}, xz=True)
    rc, _, envs, log = _install(tmp_path, "node", "txz-tree", member, archive)
    assert rc == 0 and envs == [], (envs, log)


@pytest.mark.parametrize(("tool", "kind", "member", "xz"), [("go", "tgz-tree", "go", False), ("node", "txz-tree", "node-v24.22.3-linux-x64", True)])
def test_a_second_install_replaces_a_stale_tree(tmp_path, tool, kind, member, xz):
    stale = tmp_path / "runner-temp/sipnab-tools" / tool / member / "stale-file"
    stale.parent.mkdir(parents=True)
    stale.write_text("from an earlier job")
    archive = tmp_path / "a"
    _archive(archive, {f"{member}/bin/{tool}": b"#!/bin/sh\n"}, xz=xz)
    rc, _, _, log = _install(tmp_path, tool, kind, member, archive)
    assert rc == 0, log
    assert not stale.exists(), "a file the pinned archive does not hold was left in the tree"


def test_a_tree_install_leaves_no_work_directory(tmp_path):
    archive = tmp_path / "go.tgz"
    _archive(archive, {"go/bin/go": b"#!/bin/sh\n"})
    rc, _, _, log = _install(tmp_path, "go", "tgz-tree", "go", archive)
    assert rc == 0, log
    left = sorted(p.name for p in (tmp_path / "runner-temp").iterdir())
    assert left == ["sipnab-tools"], left


def test_a_tree_and_a_binary_share_runner_temp_without_colliding(tmp_path):
    go = tmp_path / "go.tgz"
    _archive(go, {"go/bin/go": b"#!/bin/sh\n"})
    trivy = tmp_path / "trivy.tgz"
    _archive(trivy, {"trivy": b"#!/bin/sh\n"})
    assert _install(tmp_path, "go", "tgz-tree", "go", go)[0] == 0
    assert _install(tmp_path, "trivy", "tgz", "trivy", trivy)[0] == 0
    tools = tmp_path / "runner-temp/sipnab-tools"
    assert sorted(p.name for p in tools.iterdir()) == ["bin", "go"]
    assert os.access(tools / "go/go/bin/go", os.X_OK) and os.access(tools / "bin/trivy", os.X_OK)


def test_a_runner_temp_with_a_space_still_installs_a_tree(tmp_path):
    archive = tmp_path / "go.tgz"
    _archive(archive, {"go/bin/go": b"#!/bin/sh\n"})
    temp = tmp_path / "runner temp"
    rc, paths, _, log = _install(tmp_path, "go", "tgz-tree", "go", archive, temp=temp)
    assert rc == 0, log
    assert paths == [str(temp / "sipnab-tools/go/go/bin")], paths


@pytest.mark.parametrize(("tool", "arch", "name"), [("trivy", "X64", "trivy-linux-amd64"), ("go", "ARM64", "go-linux-arm64"), ("node", "X64", "node-linux-amd64")])
def test_the_cache_name_is_per_tool_and_platform(tmp_path, tool, arch, name):
    rc, out, log = _pick(tmp_path, tool, arch)
    assert rc == 0 and out["name"] == name, (out, log)


@pytest.mark.parametrize(("tool", "version"), [("trivy", "0.70.0"), ("go", "1.27.1"), ("node", "24.22.3")])
def test_the_version_in_the_cache_key_is_the_pinned_one(tmp_path, tool, version):
    rc, out, log = _pick(tmp_path, tool, "ARM64")
    assert rc == 0 and out["version"] == version, (out, log)
    assert version in _fetch_url(out), "the URL must name the version the cache key does"


def test_the_non_github_urls_never_name_a_release_lookup(tmp_path):
    for (tool, arch), _ in NEW_TOOL_URLS.items():
        rc, out, log = _pick(tmp_path, tool, arch)
        assert rc == 0, log
        url = _fetch_url(out)
        assert "/releases/latest" not in url and "api.github.com" not in url, url
        assert url.startswith("https://"), url
