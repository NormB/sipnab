#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Check what a git hook needs that git does not carry, before the hook runs anything.

A fresh worktree has none of the gitignored inputs, and a host can lack a
toolchain part a gate uses. The pre-commit hook used to find the missing
G.729 test vectors 25 minutes into the suite, where 52 tests failed on them;
on 2026-12-11 a gate run failed on a nightly without rustfmt, and the eBPF
build on a nightly without rust-src. Each hook runs this first and stops at
once on a missing part, with the command that fixes it.

The prerequisites, and which hook needs them:

* cargo-nextest at the version .config/nextest.toml pins, which runs the
  pre-commit hook's source gates (`scripts/pin-gates.py --source-gates`)
  through scripts/parallel-tests.py: needed when the tree pins one. The rule
  is parallel-tests.py's own `nextest_problem`. Fix:
  `cargo install cargo-nextest --locked --version <pin>`.

* The Rust toolchain parts the hook's gates use, read from the hook's own
  command lines and the repository's pin files (`hook_uses`,
  `toolchain_needs`), never from a list kept here:
  - a `cargo clippy` call needs clippy on the toolchain cargo uses (the
    root rust-toolchain.toml or rust-toolchain when the tree has one, else
    the active toolchain);
  - a call of scripts/check-rustfmt.sh needs rustfmt on the dated nightly
    .rustfmt-toolchain names;
  - a cargo run with `--all-features` builds the `bpf` feature, whose build
    script builds the kernel programs with the nightly bpf/rust-toolchain.toml
    pins, with that file's `components` and `targets`, when bpf-linker is on
    PATH (build.rs's own condition: without bpf-linker it stops first);
  - a root toolchain file's own `components` and `targets`.
  Two pin files that name one nightly are one need: the fix installs it with
  every component both ask for. Fixes: `rustup toolchain install` from the
  toolchain file when that file alone covers the need, else `rustup
  toolchain install <channel> --profile minimal --component a,b`; `rustup
  component add` and `rustup target add` for an installed toolchain.

* The targets single tests build for, declared in .config/test-toolchain.toml
  (plugin_example_test builds for wasm32-unknown-unknown and reads its target
  from that file). No hook runs those tests (CI does;
  scripts/tests/test_hook_toolchain_prereqs.py holds that), so a hook prints
  their gap as a note and goes on; `tests [NAME...]` checks them and refuses.

The rustup state is read with `rustup show active-toolchain`, `rustup
component list --installed --toolchain X` and `rustup target list
--installed --toolchain X` only, each with RUSTUP_AUTO_INSTALL=0. Measured
with rustup 1.29.2 on 2026-12-12: without that variable the two list calls
(and `rustfmt +X`) install a missing X by name, with the settings profile,
which on a host set to `profile = "minimal"` is a nightly without rustfmt or
rust-src. Without rustup on PATH the toolchain is not checked (a toolchain
from another installer cannot be read this way) and the line says so.

CI: no CI job runs the hooks on the repository's tree; each CI job installs
the toolchain parts it uses itself. The hook harnesses CI runs
(scripts/test-pre-commit.sh, scripts/test-pre-push.sh and the Python hook
tests) put a stub rustup or no pin files in their sandboxes, so their
verdicts do not depend on the runner's toolchains.

The G.729 test vectors (read by the suite) and the Vale style package (read
by the prose gate) were prerequisites too, until 2026-12-02: neither hook runs
the suite or Vale since then (CI's Test and Docs jobs do), so a worktree
without them can commit and push. scripts/fetch-g729-vectors.py and
`vale sync` still fetch them for a run by hand.

Usage:
    check-hook-prerequisites.py pre-commit|pre-push [--root DIR]
    check-hook-prerequisites.py tests [NAME...] [--root DIR]

Exit 0 when every prerequisite is in place, 1 when any is missing (each one
printed with its fix), 2 on a usage error.
"""

import argparse
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass

HOOKS = ("pre-commit", "pre-push")
SCRIPTS = pathlib.Path(__file__).resolve().parent
TEST_TOOLCHAIN = ".config/test-toolchain.toml"
# A host tuple as rustup appends it to a component name: 3 or 4 parts.
_TUPLE = re.compile(r"[a-z0-9_]+(-[a-z0-9_]+){2,3}")


@dataclass
class Missing:
    """One prerequisite that is not in place."""

    name: str
    path: pathlib.Path
    fix: str


@dataclass(frozen=True)
class ToolchainFile:
    """The [toolchain] table of a rust-toolchain.toml (or a plain rust-toolchain)."""

    channel: str | None
    components: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()


@dataclass(frozen=True)
class Need:
    """The parts one toolchain must have. `toolchain` None: the active one."""

    toolchain: str | None
    components: tuple[str, ...]
    targets: tuple[str, ...]
    sources: tuple[str, ...]
    # The directory whose toolchain file alone declares this whole need, for
    # `cd <dir> && rustup toolchain install`; None when no single file does.
    install_dir: str | None = None


def _parallel_tests_module():
    spec = importlib.util.spec_from_file_location("parallel_tests", SCRIPTS / "parallel-tests.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── what a hook runs, from its own command lines ─────────────────────────────


def _call_lines(text):
    """The lines of a shell hook that can run a command: not comments, not printed text."""
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and not line.startswith(("echo ", "printf ")):
            yield line


def hook_uses(text):
    """The toolchain-using gates a hook's text runs: clippy, rustfmt, all-features."""
    uses = set()
    for line in _call_lines(text):
        if "cargo clippy" in line:
            uses.add("clippy")
        if "check-rustfmt.sh" in line:
            uses.add("rustfmt")
        if "--all-features" in line:
            uses.add("all-features")
    return uses


# ── the pin files ────────────────────────────────────────────────────────────


def read_toolchain_file(path):
    """The toolchain a rust-toolchain.toml, or a plain rust-toolchain, names."""
    text = pathlib.Path(path).read_text(encoding="utf-8")
    if not text.lstrip().startswith(("[", "#")):
        return ToolchainFile(text.strip() or None)
    table = tomllib.loads(text).get("toolchain", {})
    return ToolchainFile(table.get("channel"), tuple(table.get("components", ())), tuple(table.get("targets", ())))


def _root_toolchain(root):
    for name in ("rust-toolchain.toml", "rust-toolchain"):
        if (root / name).is_file():
            return name, read_toolchain_file(root / name)
    return None, None


def toolchain_needs(root, hook, *, bpf_linker):
    """The toolchain parts `hook` in the tree at `root` uses, one Need per toolchain."""
    root = pathlib.Path(root)
    hook_file = root / ".githooks" / hook
    uses = hook_uses(hook_file.read_text(encoding="utf-8")) if hook_file.is_file() else set()
    # (toolchain, components, targets, source, install_dir) for each pin.
    pins = []
    builds = uses & {"clippy", "all-features"}
    root_name, root_file = _root_toolchain(root)
    if builds:
        clippy = ("clippy",) if "clippy" in uses else ()
        if root_file is not None and root_file.channel:
            pins.append((root_file.channel, root_file.components, root_file.targets, root_name, "."))
            if clippy:
                pins.append((root_file.channel, clippy, (), f".githooks/{hook}", None))
        elif clippy:
            pins.append((None, clippy, (), f".githooks/{hook}", None))
    if "rustfmt" in uses and (root / ".rustfmt-toolchain").is_file():
        channel = (root / ".rustfmt-toolchain").read_text(encoding="utf-8").strip()
        if channel:
            pins.append((channel, ("rustfmt",), (), ".rustfmt-toolchain", None))
    bpf = root / "bpf/rust-toolchain.toml"
    if "all-features" in uses and bpf_linker and bpf.is_file():
        pinned = read_toolchain_file(bpf)
        if pinned.channel:
            pins.append((pinned.channel, pinned.components, pinned.targets, "bpf/rust-toolchain.toml", "bpf"))
    needs = {}
    for toolchain, components, targets, source, install_dir in pins:
        needs.setdefault(toolchain, []).append((components, targets, source, install_dir))
    out = []
    for toolchain, parts in needs.items():
        components = tuple(sorted({c for p in parts for c in p[0]}))
        targets = tuple(sorted({t for p in parts for t in p[1]}))
        covering = [p[3] for p in parts if p[3] is not None and set(p[0]) >= set(components) and set(p[1]) >= set(targets)]
        out.append(Need(toolchain, components, targets, tuple(dict.fromkeys(p[2] for p in parts)),
                        covering[0] if covering else None))
    return out


def declared_test_targets(text):
    """{test binary: targets} from the text of .config/test-toolchain.toml."""
    return {name: tuple(table.get("targets", ())) for name, table in tomllib.loads(text).items()}


# ── reading rustup, without installing anything ──────────────────────────────


def rustup_env(environ):
    """`environ` with RUSTUP_AUTO_INSTALL=0, so no query installs a toolchain by name."""
    env = dict(environ)
    env["RUSTUP_AUTO_INSTALL"] = "0"
    return env


def real_rustup(root):
    """A callable running rustup in `root`, read-only; None when rustup is not on PATH."""
    exe = shutil.which("rustup")
    if exe is None:
        return None

    def run(*args):
        try:
            r = subprocess.run([exe, *args], cwd=root, env=rustup_env(os.environ),
                               capture_output=True, text=True, timeout=60, check=False)
        except subprocess.TimeoutExpired:
            return 1, "", f"rustup {' '.join(args)} did not answer in 60 s"
        return r.returncode, r.stdout, r.stderr

    return run


def has_component(installed, component):
    """Whether `rustup component list --installed` lines hold `component`."""
    for line in installed:
        if line == component:
            return True
        if line.startswith(component + "-") and _TUPLE.fullmatch(line[len(component) + 1:]):
            return True
    return False


def _rust_version(root):
    try:
        manifest = tomllib.loads((pathlib.Path(root) / "Cargo.toml").read_text(encoding="utf-8"))
    except (FileNotFoundError, tomllib.TOMLDecodeError):
        return None
    return manifest.get("package", {}).get("rust-version")


def _active(rustup):
    rc, out, err = rustup("show", "active-toolchain")
    words = out.split()
    if rc != 0 or not words:
        return None, err.strip()
    return words[0], ""


def _install_line(toolchain, need):
    """`rustup toolchain install` of `toolchain` with every part `need` names."""
    line = f"rustup toolchain install {toolchain} --profile minimal"
    if need.components:
        line += " --component " + ",".join(need.components)
    if need.targets:
        line += " --target " + ",".join(need.targets)
    return line


def _gaps_of(need, toolchain, rustup, path, label):
    """The Missing entries of one need on `toolchain`, which rustup is asked about."""
    parts = ", ".join(need.components + need.targets)
    rc, out, err = rustup("component", "list", "--installed", "--toolchain", toolchain)
    if rc != 0:
        if "is not installed" not in err:
            return [Missing(f"the state of {toolchain}, which rustup did not report ({err.strip()})", path,
                            "rustup toolchain list")]
        if need.install_dir is not None:
            fix = "rustup toolchain install" if need.install_dir == "." else f"cd {need.install_dir} && rustup toolchain install"
        else:
            fix = _install_line(toolchain, need)
        return [Missing(f"the {toolchain} toolchain with {parts or 'its default parts'} ({label})", path, fix)]
    found = []
    installed = out.split()
    lacking = [c for c in need.components if not has_component(installed, c)]
    if lacking:
        found.append(Missing(f"{', '.join(lacking)} on {toolchain} ({label})", path,
                             f"rustup component add --toolchain {toolchain} {' '.join(lacking)}"))
    if need.targets:
        rc, out, err = rustup("target", "list", "--installed", "--toolchain", toolchain)
        have = set(out.split()) if rc == 0 else set()
        lacking = [t for t in need.targets if t not in have]
        if lacking:
            found.append(Missing(f"the {', '.join(lacking)} target on {toolchain} ({label})", path,
                                 f"rustup target add --toolchain {toolchain} {' '.join(lacking)}"))
    return found


def toolchain_gaps(root, needs, rustup):
    """The Missing entries of `needs` on this host, read through `rustup`."""
    root = pathlib.Path(root)
    found = []
    for need in needs:
        label = "pinned by " + ", ".join(need.sources)
        path = root / need.sources[0]
        toolchain = need.toolchain
        if toolchain is None:
            toolchain, err = _active(rustup)
            if toolchain is None:
                version = _rust_version(root) or "stable"
                parts = ", ".join(need.components + need.targets)
                found.append(Missing(f"an active Rust toolchain with {parts} ({err or 'none set'})",
                                     path, f"{_install_line(version, need)} && rustup default {version}"))
                continue
        found.extend(_gaps_of(need, toolchain, rustup, path, label))
    return found


def test_target_gaps(root, names, rustup):
    """The declared targets of tests `names` (None: every declared test) the active toolchain lacks."""
    root = pathlib.Path(root)
    decl = root / TEST_TOOLCHAIN
    if not decl.is_file():
        return []
    declared = declared_test_targets(decl.read_text(encoding="utf-8"))
    wanted = [n for n in (declared if names is None else names) if declared.get(n)]
    found = []
    for name in wanted:
        need = Need(None, (), declared[name], (TEST_TOOLCHAIN,))
        for gap in toolchain_gaps(root, [need], rustup):
            gap.name = f"{name} builds for {gap.name}"
            found.append(gap)
    return found


# ── the hook's question ──────────────────────────────────────────────────────


def missing(root, hook, nextest_reported=None, *, rustup=None, bpf_linker=False):
    """The prerequisites `hook` needs in the tree at `root` that are missing.

    `nextest_reported` is what `cargo nextest --version` printed, None when it
    could not run; it is read only for a pre-commit hook in a tree that pins a
    nextest version. `rustup` answers rustup queries as (status, stdout,
    stderr); None leaves the toolchain unchecked. `bpf_linker` is whether
    bpf-linker is on PATH.
    """
    root = pathlib.Path(root)
    found = []
    pin = root / ".config/nextest.toml"
    if hook == "pre-commit" and pin.is_file():
        suite = _parallel_tests_module()
        pinned = suite.nextest_version(root)
        if suite.nextest_problem(pinned, nextest_reported):
            found.append(
                Missing(
                    f"cargo-nextest {pinned}, which runs the source gates",
                    pin,
                    f"cargo install cargo-nextest --locked --version {pinned}",
                )
            )
    if rustup is not None:
        found.extend(toolchain_gaps(root, toolchain_needs(root, hook, bpf_linker=bpf_linker), rustup))
    return found


def _report(found, notes, stops):
    if not found:
        print("  Prerequisites... OK")
    else:
        print("  Prerequisites... FAIL")
    for item in found:
        print(f"    missing: {item.name} ({item.path})")
        print(f"    run: {item.fix}")
    for item in notes:
        print(f"    note: {item.name}; no hook runs it, CI does. To run it here: {item.fix}")
    if found:
        print(f"  {stops}")
    return 1 if found else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("hook", help="pre-commit, pre-push or tests")
    parser.add_argument("names", nargs="*", help="with `tests`: the test binaries to check (default: every declared one)")
    parser.add_argument("--root", type=pathlib.Path, default=SCRIPTS.parent)
    args = parser.parse_args(argv)
    if args.hook not in (*HOOKS, "tests") or (args.names and args.hook != "tests"):
        print(f"check-hook-prerequisites: the hook must be one of {', '.join(HOOKS)}, or `tests [NAME...]`",
              file=sys.stderr)
        return 2
    rustup = real_rustup(args.root)
    if rustup is None:
        print("  Toolchain parts... NOT CHECKED -- rustup is not on PATH")
    if args.hook == "tests":
        names = args.names or None
        if rustup is None:
            return 0
        return _report(test_target_gaps(args.root, names, rustup), [],
                       "The tests stop here, before any build: add the parts above, then try again.")
    reported = None
    if args.hook == "pre-commit" and (args.root / ".config/nextest.toml").is_file():
        reported = _parallel_tests_module().installed_nextest()
    found = missing(args.root, args.hook, reported, rustup=rustup, bpf_linker=shutil.which("bpf-linker") is not None)
    notes = test_target_gaps(args.root, None, rustup) if rustup is not None else []
    return _report(found, notes, f"A fresh worktree or a changed host lacks these; the {args.hook} hook stops here, "
                                 "before any gate runs.")


if __name__ == "__main__":
    sys.exit(main())
