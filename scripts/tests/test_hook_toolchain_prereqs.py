# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""check-hook-prerequisites.py: the Rust toolchain parts the hooks' gates use.

On 2026-12-11 three toolchain parts were missing on the build host: rustfmt
and rust-src for the nightly that .rustfmt-toolchain and
bpf/rust-toolchain.toml pin, and the wasm32-unknown-unknown target that
plugin_example_test builds for. Each one surfaced as a failed gate run after
the run had started. The checker now reads, in seconds and before any gate,
the parts each hook uses, derived from the repository's own files:

* the hook's own command lines: `cargo clippy` needs clippy on the active
  toolchain; scripts/check-rustfmt.sh needs rustfmt on the .rustfmt-toolchain
  nightly; a cargo run with `--all-features` builds the `bpf` feature, whose
  build script uses the bpf/rust-toolchain.toml nightly when bpf-linker is on
  PATH (build.rs's own condition);
* each toolchain file's `channel`, `components` and `targets`;
* .config/test-toolchain.toml for the targets single tests build for.

It reads rustup state only with `component list --installed`, `target list
--installed` and `show active-toolchain`, each with RUSTUP_AUTO_INSTALL=0:
measured with rustup 1.29.2 on 2026-12-12, `rustup component list --installed
--toolchain X` and `rustfmt +X` install a missing X by name (with the
settings profile, so without rustfmt or rust-src) unless that variable is 0.

These tests drive a fake rustup with canned state; nothing here reads or
changes the host's toolchains.
"""

import json
import os
import pathlib
import subprocess
import sys

from conftest import load

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / "scripts/check-hook-prerequisites.py"

prereqs = load("check-hook-prerequisites")

HOST = "aarch64-unknown-linux-gnu"
NIGHTLY = "nightly-2026-08-10"
OTHER_NIGHTLY = "nightly-2026-10-06"

PRE_COMMIT = """#!/usr/bin/env bash
# cargo clippy in a comment is not a call
echo "Reproduce: cargo clippy --workspace --all-features"
"$(dirname "$0")/../scripts/check-rustfmt.sh" 2>&1 || rc=1
CLIPPY_OUTPUT=$(cargo clippy --workspace --all-features --all-targets -- -D warnings 2>&1)
"""

PRE_PUSH = """#!/usr/bin/env bash
# cargo clippy --all-features: CI runs it, not this hook
printf '  cargo clippy --workspace --all-features\\n'
if "$(dirname "$0")/../scripts/check-rustfmt.sh"; then :; fi
cargo test --features full --test release_delivery_test
"""

BPF_TOML = f"""# comment
[toolchain]
channel = "{NIGHTLY}"
components = ["rust-src"]
"""


# --- fixtures ----------------------------------------------------------------


def _tree(tmp_path, pre_commit=PRE_COMMIT, pre_push=PRE_PUSH, rustfmt=NIGHTLY, bpf=BPF_TOML,
          root_toml=None, root_plain=None, test_toml=None, cargo_toml=None):
    root = tmp_path / "tree"
    (root / ".githooks").mkdir(parents=True)
    if pre_commit is not None:
        (root / ".githooks/pre-commit").write_text(pre_commit)
    if pre_push is not None:
        (root / ".githooks/pre-push").write_text(pre_push)
    if rustfmt is not None:
        (root / ".rustfmt-toolchain").write_text(rustfmt + "\n")
    if bpf is not None:
        (root / "bpf").mkdir()
        (root / "bpf/rust-toolchain.toml").write_text(bpf)
    if root_toml is not None:
        (root / "rust-toolchain.toml").write_text(root_toml)
    if root_plain is not None:
        (root / "rust-toolchain").write_text(root_plain)
    if test_toml is not None:
        (root / ".config").mkdir()
        (root / ".config/test-toolchain.toml").write_text(test_toml)
    if cargo_toml is not None:
        (root / "Cargo.toml").write_text(cargo_toml)
    return root


def _host_components(*names):
    """Component names as `rustup component list --installed` prints them."""
    bare = {"rust-src", "rust-docs-json"}
    return [n if n in bare else f"{n}-{HOST}" for n in names]


def _state(active="1.99.0", toolchains=None):
    """A host: the active toolchain and {toolchain: (components, targets)}."""
    if toolchains is None:
        toolchains = {
            "1.99.0": (["cargo", "rustc", "clippy", "rust-std"], [HOST]),
            NIGHTLY: (["cargo", "rustc", "rustfmt", "rust-src", "rust-std"], [HOST]),
        }
    return {"active": active, "toolchains": toolchains}


class FakeRustup:
    """rustup with canned state, answering as rustup 1.29.2 does; logs each call."""

    def __init__(self, state):
        self.state = state
        self.calls = []

    def _known(self, name):
        name = name[: -len(HOST) - 1] if name.endswith("-" + HOST) else name
        return self.state["toolchains"].get(name)

    def __call__(self, *args):
        self.calls.append(args)
        if args == ("show", "active-toolchain"):
            if self.state["active"] is None:
                return 1, "", "error: no default toolchain is configured\n"
            return 0, f"{self.state['active']}-{HOST} (default)\n", ""
        if len(args) == 5 and args[1:4] == ("list", "--installed", "--toolchain") and args[0] in ("component", "target"):
            known = self._known(args[4])
            if known is None:
                name = args[4] if args[4].endswith(HOST) else f"{args[4]}-{HOST}"
                return 1, "", f"error: toolchain '{name}' is not installed\n"
            comps, targets = known
            lines = _host_components(*comps) if args[0] == "component" else list(targets)
            if args[0] == "component":
                lines += [f"rust-std-{t}" for t in targets if t != HOST]
            return 0, "".join(line + "\n" for line in lines), ""
        return 2, "", f"fake rustup: unexpected call {args}\n"


def _fixes(root, hook, state, bpf_linker=True):
    fake = FakeRustup(state)
    found = prereqs.missing(root, hook, rustup=fake, bpf_linker=bpf_linker)
    return [m.fix for m in found], fake


READ_ONLY = {("show", "active-toolchain")}


def _read_only(call):
    return call in READ_ONLY or (
        len(call) == 5 and call[0] in ("component", "target") and call[1:4] == ("list", "--installed", "--toolchain")
    )


# --- what a hook uses, read from its own command lines -----------------------


def test_pre_commit_uses_clippy_rustfmt_and_every_feature():
    assert prereqs.hook_uses(PRE_COMMIT) == {"clippy", "rustfmt", "all-features"}


def test_pre_push_uses_rustfmt_only():
    assert prereqs.hook_uses(PRE_PUSH) == {"rustfmt"}


def test_comments_and_printed_text_are_not_calls():
    text = "# cargo clippy --all-features\necho cargo clippy\nprintf 'scripts/check-rustfmt.sh'\n"
    assert prereqs.hook_uses(text) == set()


def test_an_indented_call_is_a_call():
    assert prereqs.hook_uses("if x; then\n\tcargo clippy -- -D warnings\nfi\n") == {"clippy"}


def test_set_dash_dash_all_features_is_an_every_feature_run():
    # pre-push's corpus gate builds its argument list with `set --`.
    assert prereqs.hook_uses("\tset -- --all-features --profile corpus\n") == {"all-features"}


def test_the_real_hooks_use_what_their_gates_run():
    pc = prereqs.hook_uses((REPO / ".githooks/pre-commit").read_text())
    pp = prereqs.hook_uses((REPO / ".githooks/pre-push").read_text())
    assert pc == {"clippy", "rustfmt", "all-features"}, pc
    assert pp == {"rustfmt", "all-features"}, pp


# --- the needs, derived from the pin files -----------------------------------


def _needs(root, hook, bpf_linker=True):
    return {n.toolchain: n for n in prereqs.toolchain_needs(root, hook, bpf_linker=bpf_linker)}


def test_pre_commit_needs_clippy_on_the_active_toolchain(tmp_path):
    needs = _needs(_tree(tmp_path), "pre-commit")
    assert needs[None].components == ("clippy",)


def test_the_same_nightly_from_two_files_is_one_need_with_both_components(tmp_path):
    needs = _needs(_tree(tmp_path), "pre-commit")
    assert needs[NIGHTLY].components == ("rust-src", "rustfmt")
    assert set(needs[NIGHTLY].sources) == {".rustfmt-toolchain", "bpf/rust-toolchain.toml"}


def test_two_nightlies_are_two_needs(tmp_path):
    root = _tree(tmp_path, rustfmt=OTHER_NIGHTLY)
    needs = _needs(root, "pre-commit")
    assert needs[OTHER_NIGHTLY].components == ("rustfmt",)
    assert needs[NIGHTLY].components == ("rust-src",)


def test_the_bpf_file_components_and_targets_are_read_from_the_file(tmp_path):
    bpf = f'[toolchain]\nchannel = "{OTHER_NIGHTLY}"\ncomponents = ["rust-src", "llvm-tools"]\ntargets = ["bpfel-unknown-none"]\n'
    needs = _needs(_tree(tmp_path, bpf=bpf), "pre-commit")
    assert needs[OTHER_NIGHTLY].components == ("llvm-tools", "rust-src")
    assert needs[OTHER_NIGHTLY].targets == ("bpfel-unknown-none",)


def test_without_bpf_linker_the_bpf_nightly_is_not_needed(tmp_path):
    # build.rs stops before the nightly when bpf-linker is absent.
    needs = _needs(_tree(tmp_path, rustfmt=OTHER_NIGHTLY), "pre-commit", bpf_linker=False)
    assert NIGHTLY not in needs


def test_a_hook_with_no_every_feature_run_does_not_need_the_bpf_nightly(tmp_path):
    needs = _needs(_tree(tmp_path, rustfmt=OTHER_NIGHTLY), "pre-push")
    assert NIGHTLY not in needs and set(needs) == {OTHER_NIGHTLY}


def test_pre_push_does_not_ask_for_clippy(tmp_path):
    assert None not in _needs(_tree(tmp_path), "pre-push")


def test_a_root_toolchain_toml_names_the_toolchain_cargo_uses(tmp_path):
    root_toml = '[toolchain]\nchannel = "1.98.0"\ncomponents = ["llvm-tools"]\ntargets = ["wasm32-unknown-unknown"]\n'
    needs = _needs(_tree(tmp_path, root_toml=root_toml), "pre-commit")
    assert None not in needs
    assert needs["1.98.0"].components == ("clippy", "llvm-tools")
    assert needs["1.98.0"].targets == ("wasm32-unknown-unknown",)


def test_a_plain_root_rust_toolchain_file_names_the_channel(tmp_path):
    needs = _needs(_tree(tmp_path, root_plain="1.97.0\n"), "pre-commit")
    assert needs["1.97.0"].components == ("clippy",)


def test_the_rustfmt_pin_is_trimmed(tmp_path):
    needs = _needs(_tree(tmp_path, rustfmt=f"  {OTHER_NIGHTLY}\t"), "pre-push")
    assert set(needs) == {OTHER_NIGHTLY}


def test_a_tree_without_hooks_or_pins_needs_nothing(tmp_path):
    root = _tree(tmp_path, pre_commit=None, pre_push=None, rustfmt=None, bpf=None)
    for hook in ("pre-commit", "pre-push"):
        assert prereqs.toolchain_needs(root, hook, bpf_linker=True) == [], hook


def test_the_repositorys_own_pins_give_the_nightly_both_components():
    # Read from the files, not restated: the nightly .rustfmt-toolchain names
    # needs rustfmt, and bpf/rust-toolchain.toml's components when it is the same.
    needs = _needs(REPO, "pre-commit")
    fmt = (REPO / ".rustfmt-toolchain").read_text().strip()
    bpf = prereqs.read_toolchain_file(REPO / "bpf/rust-toolchain.toml")
    assert "rustfmt" in needs[fmt].components
    assert set(bpf.components) <= set(needs[bpf.channel].components)
    assert needs[None].components == ("clippy",)


# --- gaps and the exact fix lines --------------------------------------------


def test_a_provisioned_host_has_no_gaps(tmp_path):
    fixes, fake = _fixes(_tree(tmp_path), "pre-commit", _state())
    assert fixes == []
    assert fake.calls, "the toolchains were never asked about"


def test_a_missing_nightly_is_installed_with_every_component_it_needs(tmp_path):
    state = _state(toolchains={"1.99.0": (["clippy"], [HOST])})
    fixes, _ = _fixes(_tree(tmp_path), "pre-commit", state)
    assert fixes == [f"rustup toolchain install {NIGHTLY} --profile minimal --component rust-src,rustfmt"]


def test_a_missing_nightly_for_pre_push_needs_rustfmt_only(tmp_path):
    state = _state(toolchains={})
    fixes, _ = _fixes(_tree(tmp_path), "pre-push", state)
    assert fixes == [f"rustup toolchain install {NIGHTLY} --profile minimal --component rustfmt"]


def test_a_missing_nightly_its_toolchain_file_covers_is_installed_from_that_file(tmp_path):
    state = _state(toolchains={"1.99.0": (["clippy"], [HOST]), OTHER_NIGHTLY: (["rustfmt"], [HOST])})
    fixes, _ = _fixes(_tree(tmp_path, rustfmt=OTHER_NIGHTLY), "pre-commit", state)
    assert fixes == ["cd bpf && rustup toolchain install"]


def test_a_missing_root_toolchain_its_file_covers_is_installed_from_the_root(tmp_path):
    root = _tree(tmp_path, rustfmt=None, bpf=None, root_toml='[toolchain]\nchannel = "1.98.0"\n',
                 pre_push="cargo build --all-features\n")
    fixes, _ = _fixes(root, "pre-push", _state(toolchains={}))
    assert fixes == ["rustup toolchain install"]


def test_a_missing_root_toolchain_that_also_needs_clippy_gets_an_explicit_line(tmp_path):
    root = _tree(tmp_path, rustfmt=None, bpf=None, root_toml='[toolchain]\nchannel = "1.98.0"\n')
    fixes, _ = _fixes(root, "pre-commit", _state(toolchains={}))
    assert fixes == ["rustup toolchain install 1.98.0 --profile minimal --component clippy"]


def test_missing_rust_src_is_added_to_the_installed_nightly(tmp_path):
    state = _state()
    state["toolchains"][NIGHTLY] = (["rustfmt"], [HOST])
    fixes, _ = _fixes(_tree(tmp_path), "pre-commit", state)
    assert fixes == [f"rustup component add --toolchain {NIGHTLY} rust-src"]


def test_missing_rustfmt_is_added_to_the_installed_nightly(tmp_path):
    state = _state()
    state["toolchains"][NIGHTLY] = (["rust-src"], [HOST])
    fixes, _ = _fixes(_tree(tmp_path), "pre-push", state)
    assert fixes == [f"rustup component add --toolchain {NIGHTLY} rustfmt"]


def test_both_missing_components_are_one_line(tmp_path):
    state = _state()
    state["toolchains"][NIGHTLY] = (["cargo"], [HOST])
    fixes, _ = _fixes(_tree(tmp_path), "pre-commit", state)
    assert fixes == [f"rustup component add --toolchain {NIGHTLY} rust-src rustfmt"]


def test_missing_clippy_is_added_to_the_active_toolchain_by_its_full_name(tmp_path):
    state = _state()
    state["toolchains"]["1.99.0"] = (["cargo", "rustc"], [HOST])
    fixes, _ = _fixes(_tree(tmp_path), "pre-commit", state)
    assert fixes == [f"rustup component add --toolchain 1.99.0-{HOST} clippy"]


def test_a_missing_target_from_a_toolchain_file_is_added(tmp_path):
    bpf = f'[toolchain]\nchannel = "{NIGHTLY}"\ncomponents = ["rust-src"]\ntargets = ["bpfel-unknown-none"]\n'
    fixes, _ = _fixes(_tree(tmp_path, bpf=bpf), "pre-commit", _state())
    assert fixes == [f"rustup target add --toolchain {NIGHTLY} bpfel-unknown-none"]


def test_a_missing_target_of_the_root_toolchain_is_added(tmp_path):
    root_toml = '[toolchain]\nchannel = "1.99.0"\ntargets = ["wasm32-unknown-unknown"]\n'
    fixes, _ = _fixes(_tree(tmp_path, root_toml=root_toml), "pre-commit", _state())
    assert fixes == ["rustup target add --toolchain 1.99.0 wasm32-unknown-unknown"]


def test_a_missing_component_and_target_are_two_lines(tmp_path):
    bpf = f'[toolchain]\nchannel = "{NIGHTLY}"\ncomponents = ["rust-src", "llvm-tools"]\ntargets = ["bpfel-unknown-none"]\n'
    fixes, _ = _fixes(_tree(tmp_path, bpf=bpf), "pre-commit", _state())
    assert fixes == [
        f"rustup component add --toolchain {NIGHTLY} llvm-tools",
        f"rustup target add --toolchain {NIGHTLY} bpfel-unknown-none",
    ]


def test_no_active_toolchain_is_set_up_from_the_crates_rust_version(tmp_path):
    root = _tree(tmp_path, cargo_toml='[package]\nname = "x"\nrust-version = "1.99"\n')
    fixes, _ = _fixes(root, "pre-commit", _state(active=None))
    assert fixes == ["rustup toolchain install 1.99 --profile minimal --component clippy && rustup default 1.99"]


def test_no_active_toolchain_and_no_rust_version_is_set_up_from_stable(tmp_path):
    fixes, _ = _fixes(_tree(tmp_path), "pre-commit", _state(active=None))
    assert fixes == ["rustup toolchain install stable --profile minimal --component clippy && rustup default stable"]


def test_an_unexpected_rustup_error_is_reported_with_its_text(tmp_path):
    def broken(*args):
        return 1, "", "error: could not read settings file\n"

    found = prereqs.missing(_tree(tmp_path), "pre-push", rustup=broken, bpf_linker=True)
    assert len(found) == 1
    assert "could not read settings file" in found[0].name
    assert found[0].fix == "rustup toolchain list"


def test_every_rustup_call_reads_state_only(tmp_path):
    state = _state(toolchains={"1.99.0": (["cargo"], [HOST])})
    for hook in ("pre-commit", "pre-push"):
        _, fake = _fixes(_tree(tmp_path / hook), hook, state)
        assert fake.calls and all(_read_only(c) for c in fake.calls), fake.calls


def test_a_missing_toolchain_is_not_asked_for_its_targets(tmp_path):
    bpf = f'[toolchain]\nchannel = "{NIGHTLY}"\ntargets = ["bpfel-unknown-none"]\n'
    _, fake = _fixes(_tree(tmp_path, bpf=bpf, rustfmt=None), "pre-commit", _state(toolchains={"1.99.0": (["clippy"], [HOST])}))
    assert ("target", "list", "--installed", "--toolchain", NIGHTLY) not in fake.calls


def test_a_component_is_matched_with_or_without_the_host_suffix():
    assert prereqs.has_component(["rustfmt-" + HOST, "rust-src"], "rustfmt")
    assert prereqs.has_component(["rustfmt-" + HOST, "rust-src"], "rust-src")
    assert prereqs.has_component(["clippy-x86_64-unknown-linux-gnu"], "clippy")


def test_a_component_is_not_matched_by_a_longer_name():
    assert not prereqs.has_component(["rust-src"], "rust")
    assert not prereqs.has_component(["rustfmt-preview-aarch64-unknown-linux-gnu"], "rustfmt")
    assert not prereqs.has_component(["rust-std-" + HOST], "rust-src")


def test_the_missing_line_names_the_files_that_pin_it(tmp_path):
    state = _state()
    state["toolchains"][NIGHTLY] = (["cargo"], [HOST])
    found = prereqs.missing(_tree(tmp_path), "pre-commit", rustup=FakeRustup(state), bpf_linker=True)
    assert ".rustfmt-toolchain" in found[0].name and "bpf/rust-toolchain.toml" in found[0].name


# --- targets single tests build for: .config/test-toolchain.toml -------------

TEST_TOML = '# t\n[plugin_example_test]\ntargets = ["wasm32-unknown-unknown"]\n'


def test_declared_test_targets_are_read():
    assert prereqs.declared_test_targets(TEST_TOML) == {"plugin_example_test": ("wasm32-unknown-unknown",)}


def test_no_declaration_file_declares_nothing(tmp_path):
    assert prereqs.test_target_gaps(_tree(tmp_path), None, FakeRustup(_state())) == []


def test_a_declared_target_the_active_toolchain_lacks_is_a_gap(tmp_path):
    root = _tree(tmp_path, test_toml=TEST_TOML)
    found = prereqs.test_target_gaps(root, ["plugin_example_test"], FakeRustup(_state()))
    assert [m.fix for m in found] == [f"rustup target add --toolchain 1.99.0-{HOST} wasm32-unknown-unknown"]
    assert "plugin_example_test" in found[0].name


def test_a_declared_target_the_active_toolchain_has_is_no_gap(tmp_path):
    state = _state()
    state["toolchains"]["1.99.0"] = (["clippy"], [HOST, "wasm32-unknown-unknown"])
    root = _tree(tmp_path, test_toml=TEST_TOML)
    assert prereqs.test_target_gaps(root, ["plugin_example_test"], FakeRustup(state)) == []


def test_no_active_toolchain_for_a_declared_target_installs_one_with_that_target(tmp_path):
    root = _tree(tmp_path, test_toml=TEST_TOML, cargo_toml='[package]\nname = "x"\nrust-version = "1.99"\n')
    found = prereqs.test_target_gaps(root, None, FakeRustup(_state(active=None)))
    assert [m.fix for m in found] == [
        "rustup toolchain install 1.99 --profile minimal --target wasm32-unknown-unknown && rustup default 1.99"
    ]


def test_a_test_with_no_declaration_needs_no_target(tmp_path):
    root = _tree(tmp_path, test_toml=TEST_TOML)
    assert prereqs.test_target_gaps(root, ["docs_drift_test"], FakeRustup(_state())) == []


def test_no_names_checks_every_declared_test(tmp_path):
    root = _tree(tmp_path, test_toml=TEST_TOML)
    assert len(prereqs.test_target_gaps(root, None, FakeRustup(_state()))) == 1


def test_the_repositorys_declaration_names_plugin_example_tests_target():
    declared = prereqs.declared_test_targets((REPO / ".config/test-toolchain.toml").read_text())
    assert declared["plugin_example_test"] == ("wasm32-unknown-unknown",)


def test_plugin_example_test_reads_its_target_from_the_declaration():
    # One place: the test builds for the target the declaration names, so the
    # check and the build cannot disagree.
    source = (REPO / "tests/plugin_example_test.rs").read_text()
    assert ".config/test-toolchain.toml" in source
    assert '"wasm32-unknown-unknown"' not in source


def test_no_hook_runs_a_test_that_declares_targets():
    # The hooks therefore only NOTE a declared target's gap; if a hook ever
    # runs such a test, this fails and the gap must become a refusal.
    pg = load("pin-gates")
    declared = prereqs.declared_test_targets((REPO / ".config/test-toolchain.toml").read_text())
    run, excluded, _ = pg.parse_list((REPO / ".config/pin-gates.txt").read_text())
    release = subprocess.run([sys.executable, str(REPO / "scripts/release-only.py"), "tests"],
                             capture_output=True, text=True, check=True, cwd=REPO).stdout.split()
    for name in declared:
        assert name not in run, name
        assert name not in release, name
        assert not pg.is_source_gate(name, pg.tree_reader(REPO)), name


# --- the command: fake rustup on PATH ------------------------------------------


def _fake_rustup_bin(tmp_path, state):
    """A `rustup` executable answering from STATE; it logs each call with RUSTUP_AUTO_INSTALL."""
    base = tmp_path / "fake-rustup"
    base.mkdir()
    (base / "state.json").write_text(json.dumps(state))
    exe = base / "bin" / "rustup"
    exe.parent.mkdir()
    exe.write_text(
        f"""#!{sys.executable}
import json, os, pathlib, sys
base = pathlib.Path({str(base)!r})
with (base / "calls.log").open("a") as log:
    log.write(os.environ.get("RUSTUP_AUTO_INSTALL", "<unset>") + " " + " ".join(sys.argv[1:]) + "\\n")
sys.path.insert(0, {str(pathlib.Path(__file__).parent)!r})
from test_hook_toolchain_prereqs import FakeRustup
rc, out, err = FakeRustup(json.loads((base / "state.json").read_text()))(*sys.argv[1:])
sys.stdout.write(out)
sys.stderr.write(err)
sys.exit(rc)
"""
    )
    exe.chmod(0o755)
    return base


def _run(root, *args, fake=None, bpf_linker=False):
    path = "/usr/bin:/bin"
    if fake is not None:
        path = f"{fake / 'bin'}:{path}"
    if bpf_linker:
        linker = root.parent / "linker-bin"
        linker.mkdir(exist_ok=True)
        (linker / "bpf-linker").write_text("#!/bin/sh\nexit 0\n")
        (linker / "bpf-linker").chmod(0o755)
        path = f"{linker}:{path}"
    return subprocess.run([sys.executable, str(SCRIPT), *args, "--root", str(root)],
                          capture_output=True, text=True, env={"PATH": path, "HOME": str(root.parent)})


def _calls(fake):
    log = fake / "calls.log"
    return log.read_text().splitlines() if log.exists() else []


def test_the_command_refuses_a_gap_with_the_exact_line(tmp_path):
    root = _tree(tmp_path)
    fake = _fake_rustup_bin(tmp_path, _state(toolchains={"1.99.0": (["clippy"], [HOST])}))
    out = _run(root, "pre-push", fake=fake)
    assert out.returncode == 1, out.stdout + out.stderr
    assert f"run: rustup toolchain install {NIGHTLY} --profile minimal --component rustfmt" in out.stdout


def test_the_command_passes_a_provisioned_host(tmp_path):
    fake = _fake_rustup_bin(tmp_path, _state())
    out = _run(_tree(tmp_path), "pre-commit", fake=fake, bpf_linker=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "Prerequisites... OK" in out.stdout


def test_the_command_sets_rustup_auto_install_to_0_on_every_call(tmp_path):
    fake = _fake_rustup_bin(tmp_path, _state(toolchains={}))
    _run(_tree(tmp_path), "pre-commit", fake=fake, bpf_linker=True)
    calls = _calls(fake)
    assert calls and all(c.startswith("0 ") for c in calls), calls


def test_the_command_finds_the_bpf_gap_only_with_bpf_linker_on_path(tmp_path):
    state = _state()
    state["toolchains"][NIGHTLY] = (["rustfmt"], [HOST])
    fake = _fake_rustup_bin(tmp_path, state)
    root = _tree(tmp_path)
    assert _run(root, "pre-commit", fake=fake, bpf_linker=False).returncode == 0
    out = _run(root, "pre-commit", fake=fake, bpf_linker=True)
    assert out.returncode == 1 and f"run: rustup component add --toolchain {NIGHTLY} rust-src" in out.stdout, out.stdout


def test_the_command_without_rustup_says_the_toolchain_was_not_checked(tmp_path):
    for hook in ("pre-commit", "pre-push"):
        out = _run(_tree(tmp_path / hook), hook)
        assert out.returncode == 0, out.stdout + out.stderr
        assert "Toolchain parts... NOT CHECKED" in out.stdout, out.stdout


def test_the_hook_notes_a_declared_test_target_without_refusing(tmp_path):
    fake = _fake_rustup_bin(tmp_path, _state())
    out = _run(_tree(tmp_path, test_toml=TEST_TOML), "pre-commit", fake=fake)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "note: plugin_example_test" in out.stdout
    assert f"rustup target add --toolchain 1.99.0-{HOST} wasm32-unknown-unknown" in out.stdout


def test_the_tests_mode_refuses_a_declared_target_gap(tmp_path):
    fake = _fake_rustup_bin(tmp_path, _state())
    out = _run(_tree(tmp_path, test_toml=TEST_TOML), "tests", "plugin_example_test", fake=fake)
    assert out.returncode == 1, out.stdout + out.stderr
    assert f"run: rustup target add --toolchain 1.99.0-{HOST} wasm32-unknown-unknown" in out.stdout


def test_the_tests_mode_passes_a_test_with_no_declaration(tmp_path):
    fake = _fake_rustup_bin(tmp_path, _state())
    out = _run(_tree(tmp_path, test_toml=TEST_TOML), "tests", "docs_drift_test", fake=fake)
    assert out.returncode == 0, out.stdout + out.stderr
    assert _calls(fake) == [], "a test with no declared target needs no rustup call"


def test_the_tests_mode_without_rustup_is_not_checked(tmp_path):
    out = _run(_tree(tmp_path, test_toml=TEST_TOML), "tests", "plugin_example_test")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "NOT CHECKED" in out.stdout


def test_the_command_finishes_in_seconds(tmp_path):
    import time

    fake = _fake_rustup_bin(tmp_path, _state())
    t0 = time.monotonic()
    _run(_tree(tmp_path), "pre-commit", fake=fake, bpf_linker=True)
    assert time.monotonic() - t0 < 10


def test_the_environment_variable_is_set_for_the_real_runner():
    env = prereqs.rustup_env({"PATH": "/x", "RUSTUP_AUTO_INSTALL": "1"})
    assert env["RUSTUP_AUTO_INSTALL"] == "0" and env["PATH"] == "/x"


def test_the_runner_does_not_change_the_callers_environment():
    before = dict(os.environ)
    prereqs.rustup_env(os.environ)
    assert dict(os.environ) == before
