# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""scripts/tests-for-paths.py: a test binary's quick line builds what the test runs first.

TESTS-FOR-PATHS-EXAMPLES-NOT-BUILT. tests/examples_run_test.rs runs the
programs under examples/ as cargo builds them beside the sipnab binary. A
`cargo nextest run --test examples_run_test` builds the test and the sipnab
binary, not the examples, so the line the selector printed failed in every
fresh worktree ("target/debug/examples/call_summary is not built"): on
2026-12-03 and twice on 2026-12-12, each time worked around by hand with
`cargo build --features full --examples`. CI's shards never met it:
scripts/parallel-tests.py's shard_commands builds `<cargo args> --examples`
before each shard's nextest run, and the selector copied only the nextest half.

The fix: the test declares what it needs built in .config/test-toolchain.toml
(`build = ["--examples"]`; the test reads the same entry), and the selector
puts one quick job before the test's line that builds it with the cargo
arguments of the line itself, split the way shard_commands splits them. The
features therefore come from one place, the arguments the test is built and
run with, never from a second copy in the declaration (which refuses
`--features`).

Test names start with the kind of case: `test_success_`, `test_failure_` (the
selector refuses, or adds nothing) and `test_edge_`.
"""

import json
import pathlib

import pytest
from conftest import load

REPO = pathlib.Path(__file__).resolve().parent.parent.parent

tfp = load("tests-for-paths")
pt = load("parallel-tests")
pg = load("pin-gates")

DECL = ".config/test-toolchain.toml"
PLAIN = "#[test]\nfn a() {}\n"
QUICK = "heavy-run --quick -- "
EXAMPLES = '[x_test]\nbuild = ["--examples"]\n'


def _build_line(selection=("--examples",)):
    """The build the selector must print, from shard_commands' own split of the cargo arguments."""
    cargo, _harness = pt.split_args(list(pg.CARGO_ARGS))
    return QUICK + "cargo " + " ".join(["build", *cargo, *selection])


def _tree(decl=EXAMPLES, extra=None):
    files = {"tests/x_test.rs": PLAIN, "tests/y_test.rs": PLAIN, "src/lib.rs": "pub fn f() {}\n"}
    if decl is not None:
        files[DECL] = decl
    files.update(extra or {})
    return tfp.Tree(read=files.get, tracked=sorted(files))


def _commands(decl=EXAMPLES, paths=("tests/x_test.rs",), extra=None):
    jobs = tfp.select(_tree(decl, extra), list(paths), script_tests_needed=lambda p: False)
    return {j.name: j.command for j in jobs}


def _main(argv, decl=EXAMPLES, extra=None):
    # exempt={}: the real EXEMPT names binaries a tree held in memory does not hold.
    return tfp.main(argv, tree=_tree(decl, extra), exempt={}, script_tests_needed=lambda p: False, cwd=REPO)


@pytest.fixture(scope="module")
def real():
    return tfp.Tree.of_repo(REPO)


# ── success ─────────────────────────────────────────────────────────────────


def test_success_a_declared_build_runs_before_the_binarys_line():
    cmd = _commands()["x_test"]
    assert cmd.startswith(_build_line() + " && " + QUICK + "cargo nextest run "), cmd


def test_success_the_build_is_the_first_command_of_a_ci_shard():
    # One rule for the build: parallel-tests.py's shard_commands, which CI's shards run.
    first = pt.shard_commands(["x_test"], list(pg.CARGO_ARGS))[0]
    assert _build_line() == QUICK + "cargo " + " ".join(first)
    assert _commands()["x_test"].startswith(QUICK + "cargo " + " ".join(first) + " && ")


def test_success_the_build_takes_the_features_of_the_line_it_precedes():
    cmd = _commands()["x_test"]
    build, run = cmd.split(" && ")
    cargo, _ = pt.split_args(list(pg.CARGO_ARGS))
    assert " ".join(cargo) in build and " ".join(cargo) in run, cmd


def test_success_the_build_follows_the_cargo_arguments_when_they_change(monkeypatch):
    # Derived, not copied: a different feature set moves the build with the run.
    # tests-for-paths.py loads pin-gates.py as a module of its own: patch that one.
    monkeypatch.setattr(tfp.pg, "CARGO_ARGS", ["--features", "native", "--color", "never"])
    cmd = _commands()["x_test"]
    assert cmd.startswith(QUICK + "cargo build --features native --color never --examples && "), cmd
    assert "--features native" in cmd.split(" && ")[1]


def test_success_declared_builds_reads_each_binarys_selection():
    decl = '[x_test]\nbuild = ["--examples"]\n[y_test]\nbuild = ["--bins"]\n'
    assert tfp.declared_builds(_tree(decl)) == {"x_test": ("--examples",), "y_test": ("--bins",)}


def test_success_one_named_example_can_be_declared():
    cmd = _commands('[x_test]\nbuild = ["--example=call_summary"]\n')["x_test"]
    assert cmd.startswith(_build_line(["--example=call_summary"]) + " && "), cmd


def test_success_the_binaries_can_be_declared():
    cmd = _commands('[x_test]\nbuild = ["--bins"]\n')["x_test"]
    assert cmd.startswith(_build_line(["--bins"]) + " && "), cmd


def test_success_two_selections_keep_their_declared_order():
    cmd = _commands('[x_test]\nbuild = ["--bins", "--examples"]\n')["x_test"]
    assert cmd.startswith(_build_line(["--bins", "--examples"]) + " && "), cmd


def test_success_a_declared_target_is_checked_before_the_build():
    decl = '[x_test]\ntargets = ["wasm32-unknown-unknown"]\nbuild = ["--examples"]\n'
    cmd = _commands(decl)["x_test"]
    check = "python3 scripts/check-hook-prerequisites.py tests x_test && "
    assert cmd.startswith(check + _build_line() + " && " + QUICK + "cargo nextest run "), cmd


def test_success_the_chain_format_builds_before_the_test(capsys):
    assert _main(["--format", "chain", "tests/x_test.rs"]) == 0
    out = capsys.readouterr().out
    line = next(ln for ln in out.splitlines() if "--test x_test" in ln)
    assert line.startswith(_build_line() + " && "), line


def test_success_the_commands_format_holds_the_build(capsys):
    assert _main(["--format", "commands", "tests/x_test.rs"]) == 0
    assert _build_line() + " && " in capsys.readouterr().out


def test_success_the_json_format_holds_the_build(capsys):
    assert _main(["--format", "json", "tests/x_test.rs"]) == 0
    jobs = json.loads(capsys.readouterr().out)
    assert [j["command"] for j in jobs if j["name"] == "x_test"][0].startswith(_build_line() + " && ")


def test_success_the_text_format_holds_the_build_and_the_reason(capsys):
    assert _main(["tests/x_test.rs"]) == 0
    line = next(ln for ln in capsys.readouterr().out.splitlines() if "--test x_test" in ln)
    assert line.startswith(_build_line() + " && ") and "  # " in line, line


def test_success_the_real_declaration_names_the_examples(real):
    assert tfp.declared_builds(real)["examples_run_test"] == ("--examples",)


def test_success_the_real_examples_line_builds_the_examples_first(real):
    jobs = {j.name: j.command for j in tfp.select(real, ["examples/call_summary.rs"],
                                                  script_tests_needed=lambda p: False)}
    assert jobs["examples_run_test"].startswith(_build_line() + " && " + QUICK + "cargo nextest run "), \
        jobs["examples_run_test"]


def test_success_a_src_change_also_builds_the_examples_first(real):
    # examples_run_test walks the whole tree, so every change selects it; a src change
    # also makes any earlier example build older than its sources.
    jobs = {j.name: j.command for j in tfp.select(real, ["src/lib.rs"], script_tests_needed=lambda p: False)}
    assert jobs["examples_run_test"].startswith(_build_line() + " && ")


def test_success_check_of_the_real_tree_finds_no_fault(real):
    assert tfp.check(real) == []


def test_success_the_build_is_one_quick_job_of_its_own():
    cmd = _commands()["x_test"]
    assert cmd.count(QUICK) == 2 and cmd.count("cargo build") == 1, cmd


# ── failure: refused, or nothing added ──────────────────────────────────────


def test_failure_an_undeclared_binary_builds_nothing_first():
    assert _commands(paths=["tests/y_test.rs"])["y_test"].startswith(QUICK + "cargo nextest run ")


def _refused(decl):
    with pytest.raises(tfp.DeclarationError) as e:
        tfp.declared_builds(_tree(decl))
    return str(e.value)


def test_failure_a_declaration_that_is_not_toml_is_refused():
    assert DECL in _refused("[x_test\nbuild = [\n")


def test_failure_a_build_that_is_not_a_list_is_refused():
    assert "x_test" in _refused('[x_test]\nbuild = "--examples"\n')


def test_failure_a_build_entry_that_is_not_a_string_is_refused():
    assert "x_test" in _refused("[x_test]\nbuild = [1]\n")


def test_failure_a_bare_word_is_no_cargo_selection():
    assert "examples" in _refused('[x_test]\nbuild = ["examples"]\n')


def test_failure_shell_text_in_a_build_entry_is_refused():
    # The entry is printed into a shell line; it must be one cargo flag and nothing else.
    _refused('[x_test]\nbuild = ["--examples; touch x"]\n')


def test_failure_an_empty_example_name_is_refused():
    _refused('[x_test]\nbuild = ["--example="]\n')


def test_failure_an_example_name_that_is_a_path_is_refused():
    _refused('[x_test]\nbuild = ["--example=../x"]\n')


def test_failure_a_profile_flag_is_no_target_selection():
    _refused('[x_test]\nbuild = ["--release"]\n')


def test_failure_features_in_the_declaration_are_refused():
    # The features come from the line's cargo arguments, never from a second copy here.
    assert "features" in _refused('[x_test]\nbuild = ["--features=full"]\n')


def test_failure_a_top_level_value_that_is_no_table_is_refused():
    assert "x_test" in _refused('x_test = ["--examples"]\n')


def test_failure_an_unknown_key_is_refused_as_a_likely_misspelling():
    assert "builds" in _refused('[x_test]\nbuilds = ["--examples"]\n')


def test_failure_main_exits_2_on_a_bad_declaration_and_prints_no_line(capsys):
    assert _main(["--format", "chain", "tests/x_test.rs"], decl='[x_test]\nbuild = ["--release"]\n') == 2
    out = capsys.readouterr()
    assert out.out == "" and DECL in out.err


def test_failure_check_names_a_declaration_for_no_test_binary():
    problems = tfp.check(_tree('[gone_test]\nbuild = ["--examples"]\n'), {})
    assert any("gone_test" in p and DECL in p for p in problems), problems


def test_failure_check_reports_a_bad_declaration_without_raising():
    problems = tfp.check(_tree('[x_test]\nbuild = ["--release"]\n'), {})
    assert any(DECL in p for p in problems), problems


def test_failure_check_refuses_a_declared_build_for_a_pin_gate():
    # pin-gates.py runs its binaries in one job with no build first, so the selector's
    # fold would drop the build: a binary that needs one cannot be a pin gate.
    pins = {".config/pin-gates.txt": "x_test\n"}
    problems = tfp.check(_tree(EXAMPLES, pins), {})
    assert any("x_test" in p and "pin-gates" in p for p in problems), problems


def test_failure_check_exits_1_on_a_declaration_for_no_test_binary(capsys):
    assert _main(["--check"], decl='[gone_test]\nbuild = ["--examples"]\n') == 1
    assert "gone_test" in capsys.readouterr().err


# ── edge ────────────────────────────────────────────────────────────────────


def test_edge_no_declaration_file_builds_nothing_first():
    assert _commands(decl=None)["x_test"].startswith(QUICK + "cargo nextest run ")


def test_edge_an_empty_build_list_builds_nothing_first():
    assert _commands("[x_test]\nbuild = []\n")["x_test"].startswith(QUICK + "cargo nextest run ")


def test_edge_an_empty_table_builds_nothing_first():
    assert _commands("[x_test]\n")["x_test"].startswith(QUICK + "cargo nextest run ")


def test_edge_a_table_with_targets_only_checks_without_building():
    cmd = _commands('[x_test]\ntargets = ["wasm32-unknown-unknown"]\n')["x_test"]
    assert "cargo build" not in cmd and cmd.startswith("python3 scripts/check-hook-prerequisites.py"), cmd


def test_edge_the_unit_tests_line_takes_no_build_from_a_table_named_lib():
    cmd = _commands('[lib]\nbuild = ["--examples"]\n', paths=["src/lib.rs"])["lib"]
    assert "cargo build" not in cmd, cmd


def test_edge_a_member_crate_test_of_the_same_name_takes_no_build():
    extra = {
        "Cargo.toml": '[workspace]\nmembers = ["crates/m"]\n',
        "crates/m/Cargo.toml": '[package]\nname = "m"\n',
        "crates/m/tests/x_test.rs": PLAIN,
    }
    jobs = tfp.select(_tree(EXAMPLES, extra), ["crates/m/tests/x_test.rs"], script_tests_needed=lambda p: False)
    member = [j.command for j in jobs if j.file == "crates/m/tests/x_test.rs"]
    assert member and "cargo build" not in member[0], member


def test_edge_a_repeated_entry_is_built_once():
    assert tfp.declared_builds(_tree('[x_test]\nbuild = ["--examples", "--examples"]\n')) == {
        "x_test": ("--examples",)}


def test_edge_a_declared_binary_that_is_not_selected_adds_no_job():
    jobs = tfp.select(_tree(), ["tests/y_test.rs"], script_tests_needed=lambda p: False)
    assert not any("cargo build" in j.command for j in jobs), [j.command for j in jobs]


def test_edge_two_reasons_still_give_one_build():
    extra = {"tests/x_test.rs": 'const P: &str = "docs/a.md";\n' + PLAIN, "docs/a.md": "a\n"}
    jobs = tfp.select(_tree(EXAMPLES, extra), ["tests/x_test.rs", "docs/a.md"], script_tests_needed=lambda p: False)
    line = [j for j in jobs if j.name == "x_test"]
    assert len(line) == 1 and len(line[0].reasons) == 2 and line[0].command.count("cargo build") == 1


def test_edge_the_names_format_prints_the_name_alone(capsys):
    assert _main(["--format", "names", "tests/x_test.rs"]) == 0
    assert "x_test" in capsys.readouterr().out.splitlines()


def test_edge_harness_arguments_never_reach_the_build(monkeypatch):
    monkeypatch.setattr(tfp.pg, "CARGO_ARGS", ["--features", "full", "--", "--nocapture"])
    build, run = _commands()["x_test"].split(" && ")
    cargo = build.removeprefix(QUICK)
    assert "--nocapture" not in cargo and " -- " not in cargo, build
    assert run.endswith("-- --nocapture"), run


def test_edge_an_example_name_with_digits_and_underscores_is_accepted():
    assert tfp.declared_builds(_tree('[x_test]\nbuild = ["--example=rtp_quality2"]\n')) == {
        "x_test": ("--example=rtp_quality2",)}


def test_edge_a_multi_line_array_is_read_as_one_list():
    decl = '[x_test]\nbuild = [\n  "--bins",\n  "--examples",\n]\n'
    assert tfp.declared_builds(_tree(decl)) == {"x_test": ("--bins", "--examples")}


def test_edge_a_declaration_without_build_entries_reads_as_empty():
    assert tfp.declared_builds(_tree('[x_test]\ntargets = ["wasm32-unknown-unknown"]\n')) == {}


def test_edge_a_tree_without_the_file_reads_as_no_declaration():
    assert tfp.declared_builds(_tree(None)) == {}
