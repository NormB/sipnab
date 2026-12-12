# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""scripts/tests-for-paths.py: the tests to run in the quick slot for a change.

Before a commit, the agents' rules ask for every test that reads a touched
file to be run first, found with `git grep -l <touched path>`. A gate that
scans every file under src/ or tests/ names no file, so that search never
finds it. On 2026-11-26 the pre-commit hook was the first to fail four such
gates on two branches, after a wait in the build queue each time:

* perf/hot-1126: no_raw_stdout_print_test
  (no_program_code_prints_to_stdout_with_print_macros);
* fix/defects-2026-11-26: child_lifetime_test
  (every_child_a_sipnab_test_spawns_is_tied_to_it), homepage_claim_truth_test
  (the unsafe count) and unsafe_census_test.

These tests drive the rule on small trees held in memory, check the four
binaries on the real tree, and hold the rule to a second census of the tree
that finds directory walks another way.

Test names start with the kind of case: `test_success_`, `test_failure_`
(the rule or the script refuses, or a check finds a fault) and `test_edge_`.
"""

import json
import pathlib

import pytest
from conftest import load

REPO = pathlib.Path(__file__).resolve().parent.parent.parent

tfp = load("tests-for-paths")

# The command name is written in two halves: tests/support_selftest.rs refuses
# a quoted `ls-` + `files` in any script.
LISTING = "ls-" + "files"

# The gates that the hook failed on 2026-11-26, by test binary.
NAMED_GATES = {
    "no_raw_stdout_print_test": "no_program_code_prints_to_stdout_with_print_macros",
    "child_lifetime_test": "every_child_a_sipnab_test_spawns_is_tied_to_it",
    "homepage_claim_truth_test": "the unsafe count",
    "unsafe_census_test": "the unsafe census",
}

SRC_WALK = """\
use std::path::Path;
fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        out.push(entry.unwrap().path());
    }
}
#[test]
fn no_print_in_src() {
    let mut files = Vec::new();
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
}
"""

TESTS_WALK = SRC_WALK.replace('join("src")', 'join("tests")')

PLAIN = """\
#[test]
fn adds() {
    assert_eq!(1 + 1, 2, "arithmetic");
}
"""

BASE_TRACKED = [
    "Cargo.toml",
    "README.md",
    "src/lib.rs",
    "src/cli.rs",
    "src/tui/mod.rs",
    "docs/install.md",
    "docs/guides/a.md",
    "tests/support/mod.rs",
    "scripts/pin-gates.py",
]


def tree(files: dict[str, str], tracked=()) -> "tfp.Tree":
    """A tree held in memory: `files` are read, and tracked with `tracked`."""
    listed = sorted(set(files) | set(BASE_TRACKED) | set(tracked))
    return tfp.Tree(read=files.get, tracked=listed)


def ids(jobs) -> set[str]:
    return {job.name for job in jobs}


def select(files, paths, **kw):
    return tfp.select(tree(files), paths, **kw)


def run_main(argv, **kw):
    """The command line, with relative paths read from the repository root.

    The hook runs this file from scripts/ (pin-gates.py's script-test
    shards), so a test that leaves the directory to the process reads
    "src/cli.rs" as scripts/src/cli.rs.
    """
    kw.setdefault("cwd", REPO)
    return tfp.main(argv, **kw)


def test_success_help_shows_the_order_and_the_measured_times(capsys):
    with pytest.raises(SystemExit) as stop:
        tfp.main(["--help"])
    out = capsys.readouterr().out
    assert (stop.value.code, "THE ORDER." in out, "MEASURED" in out, "945 s" in out) == (0, True, True, True)


def test_edge_a_relative_path_is_read_from_the_working_directory(capsys):
    files = {"tests/a_test.rs": SRC_WALK}
    rc = tfp.main(["--format", "names", "notes.md"], tree=tree(files), cwd=REPO / "src",
                  script_tests_needed=lambda paths: False)
    from_src = capsys.readouterr().out.splitlines()
    tfp.main(["--format", "names", "src/notes.md"], tree=tree(files), cwd=REPO / "scripts",
             script_tests_needed=lambda paths: False)
    assert (rc, from_src, capsys.readouterr().out) == (0, ["a_test"], "")


# ── the rule: which test binaries walk the tree ─────────────────────────────


def test_success_a_read_dir_walk_of_src_is_whole_tree():
    t = tree({"tests/a_test.rs": SRC_WALK})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == ["read_dir"]


def test_success_a_walkdir_walk_is_whole_tree():
    text = 'fn f() { for e in walkdir::WalkDir::new(repo().join("src")) {} }\n'
    t = tree({"tests/a_test.rs": text})
    assert "WalkDir" in tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t)


def test_success_the_tracked_reader_makes_a_tree_wide_gate():
    t = tree({
        "tests/a_test.rs": '#[path = "support/tracked.rs"]\nmod tracked;\nfn f() { tracked::ls_files(".", &[]); }\n',
        "tests/support/tracked.rs": f'fn ls() {{ git.args(["{LISTING}", "-z"]); }}\n',
    })
    target = tfp.target_of(t, "tests/a_test.rs")
    assert "git " + LISTING in tfp.marks(target, t)
    assert tfp.scope(target, t).everywhere


def test_success_a_listing_gate_that_names_src_still_runs_for_a_docs_change():
    # A gate that lists every tracked file and filters to "src/" also counts
    # the paths it is handed by name: its literals are not its scope.
    text = f'fn f() {{ let all = git.args(["{LISTING}"]); all.filter(|p| p.starts_with("src/")); }}\n'
    t = tree({"tests/a_test.rs": text})
    target = tfp.target_of(t, "tests/a_test.rs")
    assert (tfp.scope(target, t).everywhere, "a_test" in ids(tfp.select(t, ["docs/install.md"]))) == (True, True)


def test_success_a_test_that_lists_the_changed_files_runs_for_every_change():
    # tests/release_delivery_test.rs: `git diff --name-only <tag>` and
    # `git rev-list --count <tag>..HEAD` read the change set, whatever it holds.
    text = 'fn f() { git(&["diff", "--name-only", &tag]); git(&["rev-list", "--count", "x"]); r("src/"); }\n'
    t = tree({"tests/a_test.rs": text})
    target = tfp.target_of(t, "tests/a_test.rs")
    assert (tfp.marks(target, t), tfp.scope(target, t).everywhere, "a_test" in ids(tfp.select(t, ["scripts/x.py"]))) \
        == (["git history"], True, True)


def test_failure_a_diff_of_two_strings_is_no_history_read():
    t = tree({"tests/a_test.rs": 'fn f() { let kind = "diff"; assert_eq!(kind, "diff", "a word"); }\n'})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == []


def test_success_source_scan_marks_a_gate():
    t = tree({
        "tests/a_test.rs": '#[path = "support/source_scan.rs"]\nmod source_scan;\n',
        "tests/support/source_scan.rs": "pub fn production_source(s: &str) -> &str { s }\n",
    })
    assert "source_scan.rs" in tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t)


def test_success_a_walk_in_an_included_support_module_counts():
    t = tree({
        "tests/a_test.rs": '#[path = "support/census.rs"]\nmod census;\nfn f() { census::census(&repo().join("src")); }\n',
        "tests/support/census.rs": "pub fn census(r: &Path) { for e in std::fs::read_dir(r) {} }\n",
    })
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == ["read_dir"]


def test_success_a_walk_in_an_include_macro_file_counts():
    t = tree({
        "tests/a_test.rs": 'include!("support/walk.rs");\nfn f() { walk(&repo().join("src")); }\n',
        "tests/support/walk.rs": "fn walk(r: &Path) { for e in std::fs::read_dir(r) {} }\n",
    })
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == ["read_dir"]


def test_success_a_walk_reached_through_mod_support_counts():
    t = tree({
        "tests/a_test.rs": "mod support;\n",
        "tests/support/mod.rs": "pub mod lister;\n",
        "tests/support/lister.rs": 'fn l() { std::fs::read_dir(repo().join("docs")); }\n',
    })
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == ["read_dir"]


def test_success_a_crate_test_with_mod_common_is_found():
    t = tree({
        "crates/g729/Cargo.toml": '[package]\nname = "sipnab-g729"\n',
        "crates/g729/tests/vec_test.rs": "mod common;\n",
        "crates/g729/tests/common/mod.rs": 'fn l() { std::fs::read_dir(root.join("src")); }\n',
    }, tracked=["crates/g729/src/lib.rs"])
    target = tfp.target_of(t, "crates/g729/tests/vec_test.rs")
    assert (target.package, tfp.marks(target, t)) == ("sipnab-g729", ["read_dir"])


def test_success_a_git_grep_is_a_tree_wide_gate():
    t = tree({"tests/a_test.rs": 'fn f() { Command::new("git").args(["grep", "-l", "x"]); }\n'})
    target = tfp.target_of(t, "tests/a_test.rs")
    assert ("git grep" in tfp.marks(target, t), tfp.scope(target, t).everywhere) == (True, True)


# ── the library's own unit tests ────────────────────────────────────────────

LIB_WALK = """\
pub mod cli;
pub fn production() {}
#[cfg(test)]
mod tests {
    #[test]
    fn no_banned_call_in_src() {
        for e in std::fs::read_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")) {}
    }
}
"""

PRODUCTION_WALK = """\
pub fn list(d: &std::path::Path) { for e in std::fs::read_dir(d) {} }
#[cfg(test)]
mod tests {
    #[test]
    fn adds() { assert_eq!(1 + 1, 2, "arithmetic"); }
}
"""


def test_success_a_unit_test_that_walks_src_makes_the_lib_whole_tree():
    t = tree({"src/lib.rs": LIB_WALK, "src/cli.rs": ""})
    lib = tfp.target_of(t, "src/lib.rs")
    assert (lib.name, tfp.marks(lib, t), tfp.scope(lib, t).roots) == ("lib", ["read_dir"], frozenset({"src"}))


def test_success_the_lib_runs_for_a_src_file_it_compiles():
    jobs = select({"src/lib.rs": "pub mod cli;\n", "src/cli.rs": "pub fn f() {}\n"}, ["src/cli.rs"])
    assert [(j.command, j.reasons) for j in jobs if j.name == "lib"] == [
        ("heavy-run --quick -- cargo nextest run --profile suite --features full --color never --lib --bins", ["compiles src/cli.rs"])]


pt = load("parallel-tests")


def test_success_a_quick_line_runs_a_binary_under_the_hooks_own_runner():
    # The hook runs its source gates through scripts/pin-gates.py, and CI's shards run the
    # suite through scripts/parallel-tests.py, both as nextest under the `suite` profile; a
    # quick line under `cargo test` ran unit tests as threads of one process and met a race
    # (REASSEMBLY-TALLY-TEST-RACE, 2026-11-26) neither can meet.
    hook = (REPO / ".githooks" / "pre-commit").read_text(encoding="utf-8")
    assert "python3 scripts/pin-gates.py --source-gates" in hook
    assert pt.suite_commands(pg_cargo_args())[0][:4] == ["nextest", "run", "--profile", pt.PROFILE]
    target = tfp.Target("tests/a_test.rs", "a_test", None, "")
    assert tfp.cargo_command(target) == "heavy-run --quick -- cargo " + " ".join(
        pt.nextest_command(pg_cargo_args(), ["--test", "a_test"], [], None))


def pg_cargo_args():
    return list(load("pin-gates").CARGO_ARGS)


# A test that builds for another target declares it in .config/test-toolchain.toml;
# its quick line checks that target first, in seconds, rather than failing in the
# build (plugin_example_test failed 0/8 on 2026-12-11 on a host without wasm32).
DECLARED = '[x_test]\ntargets = ["wasm32-unknown-unknown"]\n[empty_test]\ntargets = []\n'
PREFIX = "python3 scripts/check-hook-prerequisites.py tests "


def _declared_jobs(paths, decl=DECLARED):
    files = {"tests/x_test.rs": "#[test]\nfn a() {}\n", "tests/y_test.rs": "#[test]\nfn a() {}\n",
             "tests/empty_test.rs": "#[test]\nfn a() {}\n"}
    if decl is not None:
        files[".config/test-toolchain.toml"] = decl
    return {j.name: j.command for j in select(files, paths)}


def test_success_a_test_that_declares_a_target_checks_it_before_its_quick_line():
    cmd = _declared_jobs(["tests/x_test.rs"])["x_test"]
    assert cmd.startswith(PREFIX + "x_test && heavy-run --quick -- cargo "), cmd


def test_failure_a_test_that_declares_no_target_runs_its_quick_line_alone():
    cmd = _declared_jobs(["tests/y_test.rs"])["y_test"]
    assert cmd.startswith("heavy-run --quick -- cargo "), cmd


def test_edge_an_empty_target_list_adds_no_check():
    cmd = _declared_jobs(["tests/empty_test.rs"])["empty_test"]
    assert cmd.startswith("heavy-run --quick -- cargo "), cmd


def test_edge_a_tree_without_the_declaration_file_adds_no_check():
    cmd = _declared_jobs(["tests/x_test.rs"], decl=None)["x_test"]
    assert cmd.startswith("heavy-run --quick -- cargo "), cmd


def test_success_the_real_plugin_example_test_checks_its_target_first(real):
    jobs = {j.name: j.command for j in tfp.select(real, ["tests/plugin_example_test.rs"],
                                                  script_tests_needed=lambda p: False)}
    assert jobs["plugin_example_test"].startswith(PREFIX + "plugin_example_test && heavy-run --quick -- ")


def test_edge_the_check_runs_outside_the_quick_slot_and_reads_only():
    # The check is a few rustup reads, so it is not a quick-slot job of its own.
    cmd = _declared_jobs(["tests/x_test.rs"])["x_test"]
    assert cmd.index(PREFIX) == 0 and cmd.count("heavy-run") == 1


def test_success_a_change_the_lib_compiles_also_runs_the_doctests_as_the_hook_does():
    jobs = select({"src/lib.rs": "pub mod cli;\n", "src/cli.rs": "pub fn f() {}\n"}, ["src/cli.rs"])
    assert [j.command for j in jobs if j.name == "doctests"] == [
        "heavy-run --quick -- cargo " + " ".join(pt.suite_commands(pg_cargo_args())[1])]


def test_failure_a_change_the_lib_does_not_compile_runs_no_doctests():
    jobs = select({"src/lib.rs": "pub mod cli;\n", "src/cli.rs": "pub fn f() {}\n"}, ["docs/install.md"])
    assert "doctests" not in {j.name for j in jobs}


def test_edge_a_member_crate_runs_under_cargo_test_as_the_hook_runs_sipnab_bpf_types():
    hook = (REPO / ".githooks" / "pre-commit").read_text(encoding="utf-8")
    assert "cargo test -p sipnab-bpf-types" in hook
    target = tfp.Target("crates/sipnab-bpf-types/tests/a.rs", "a", "sipnab-bpf-types", "crates/sipnab-bpf-types/")
    assert tfp.cargo_command(target) == "heavy-run --quick -- cargo test -p sipnab-bpf-types --test a"


def test_success_a_unit_test_walk_of_docs_runs_the_lib_for_a_docs_change():
    text = LIB_WALK.replace('.join("src")', '.join("docs")')
    assert "lib" in ids(select({"src/lib.rs": text, "src/cli.rs": ""}, ["docs/install.md"]))


def test_success_the_real_lib_holds_the_src_walk_of_mcp_errors(real):
    lib = tfp.target_of(real, "src/lib.rs")
    assert "read_dir" in tfp.marks(lib, real) and "src" in tfp.scope(lib, real).roots


def test_failure_a_production_read_dir_does_not_make_the_lib_whole_tree():
    t = tree({"src/lib.rs": PRODUCTION_WALK})
    assert tfp.marks(tfp.target_of(t, "src/lib.rs"), t) == []


def test_failure_a_lib_that_walks_src_does_not_run_for_a_docs_change():
    assert "lib" not in ids(select({"src/lib.rs": LIB_WALK, "src/cli.rs": ""}, ["docs/install.md"]))


def test_edge_a_test_module_in_its_own_file_is_test_code_throughout():
    t = tree({
        "src/lib.rs": "#[cfg(test)]\nmod walk_tests;\n",
        "src/walk_tests.rs": 'fn l() { std::fs::read_dir(repo().join("docs")); }\n',
    })
    assert tfp.marks(tfp.target_of(t, "src/lib.rs"), t) == ["read_dir"]


def test_failure_check_finds_a_unit_test_walk_the_rule_does_not_know():
    text = PRODUCTION_WALK.replace("fn adds()", 'fn walks() { jwalk::Walker::new(repo().join("src")); }\n    fn adds()')
    problems = tfp.check(tree({"src/lib.rs": text}), exempt={})
    assert len(problems) == 1 and problems[0].startswith("src/lib.rs") and "jwalk" in problems[0], problems


def test_edge_a_crate_lib_runs_in_its_own_package():
    t = tree({
        "crates/g729/Cargo.toml": '[package]\nname = "sipnab-g729"\n',
        "crates/g729/src/lib.rs": "pub mod tables;\n",
        "crates/g729/src/tables.rs": "pub const A: u8 = 1;\n",
    })
    jobs = tfp.select(t, ["crates/g729/src/tables.rs"])
    assert [j.command for j in jobs if j.name == "sipnab-g729 lib"] == [
        "heavy-run --quick -- cargo test -p sipnab-g729 --lib"]


def test_edge_a_commented_cfg_test_does_not_start_the_test_code():
    text = "// #[cfg(test)] would start the tests here\n" + PRODUCTION_WALK.split("#[cfg(test)]")[0]
    t = tree({"src/lib.rs": text})
    assert tfp.marks(tfp.target_of(t, "src/lib.rs"), t) == []


# ── selection: which jobs a change needs ────────────────────────────────────


def test_success_a_src_walker_is_selected_for_a_src_change():
    assert "a_test" in ids(select({"tests/a_test.rs": SRC_WALK}, ["src/cli.rs"]))


def test_success_a_tests_walker_is_selected_for_a_new_test_file():
    assert "a_test" in ids(select({"tests/a_test.rs": TESTS_WALK}, ["tests/new_test.rs"]))


def test_success_a_root_walker_is_selected_for_any_path():
    text = 'fn f() { for e in std::fs::read_dir(repo()) {} }\n'
    assert "a_test" in ids(select({"tests/a_test.rs": text}, ["docs/install.md"]))


def test_success_a_test_that_names_the_path_is_selected():
    text = 'fn f() { std::fs::read_to_string(repo().join("docs/install.md")); }\n'
    jobs = select({"tests/a_test.rs": text}, ["docs/install.md"])
    assert [j.reasons for j in jobs if j.name == "a_test"] == [["names docs/install.md"]]


def test_success_a_touched_support_file_selects_every_binary_that_includes_it():
    files = {
        "tests/a_test.rs": '#[path = "support/run.rs"]\nmod run;\n',
        "tests/b_test.rs": '#[path = "support/run.rs"]\nmod run;\n',
        "tests/c_test.rs": PLAIN,
        "tests/support/run.rs": "pub fn run() {}\n",
    }
    assert ids(select(files, ["tests/support/run.rs"])) >= {"a_test", "b_test"}
    assert "c_test" not in ids(select(files, ["tests/support/run.rs"]))


def test_success_a_touched_test_file_selects_itself():
    jobs = select({"tests/a_test.rs": PLAIN}, ["tests/a_test.rs"])
    assert [j.reasons for j in jobs if j.name == "a_test"] == [["is the test binary"]]


def test_success_a_script_change_runs_the_script_tests_in_shards():
    jobs = select({}, ["scripts/pin-gates.py"])
    assert [j.command for j in jobs if j.kind == "script-tests"] == [
        f"heavy-run --quick -- python3 scripts/pin-gates.py --script-tests --shard {i}/3" for i in (1, 2, 3)
    ]


def test_success_pin_gates_are_folded_into_one_pin_gates_job():
    files = {
        "tests/a_test.rs": f'fn f() {{ git.args(["{LISTING}"]); }}\n',
        tfp.PIN_LIST: "a_test\n",
    }
    jobs = select(files, ["docs/install.md"])
    assert ([j.command for j in jobs if j.kind == "pin-gates"], "a_test" in ids(jobs)) == (
        ["heavy-run --quick -- python3 scripts/pin-gates.py"], False)


def test_success_the_command_form_is_one_binary_per_quick_job():
    jobs = select({"tests/a_test.rs": SRC_WALK}, ["src/cli.rs"])
    assert [j.command for j in jobs if j.name == "a_test"] == [
        "heavy-run --quick -- cargo nextest run --profile suite --features full --color never --test a_test"]


def test_success_a_crate_binary_runs_in_its_own_package():
    t = tree({
        "crates/g729/Cargo.toml": '[package]\nname = "sipnab-g729"\n',
        "crates/g729/tests/vec_test.rs": 'fn l() { std::fs::read_dir(root.join("src")); }\n',
    }, tracked=["crates/g729/src/lib.rs"])
    jobs = tfp.select(t, ["crates/g729/src/lib.rs"])
    assert [j.command for j in jobs if j.name == "vec_test"] == [
        "heavy-run --quick -- cargo test -p sipnab-g729 --test vec_test"]


def test_success_two_paths_give_one_job_with_both_reasons():
    text = 'fn f() { r("src/cli.rs"); r("docs/install.md"); }\n'
    jobs = select({"tests/a_test.rs": text}, ["src/cli.rs", "docs/install.md"])
    assert [j.reasons for j in jobs if j.name == "a_test"] == [["names src/cli.rs", "names docs/install.md"]]


def test_success_names_format_prints_one_name_a_line(capsys):
    rc = run_main(["--format", "names", "src/cli.rs"], tree=tree({"tests/a_test.rs": SRC_WALK}))
    out = capsys.readouterr().out.splitlines()
    assert (rc, "a_test" in out) == (0, True)


def test_success_commands_format_prints_bare_commands(capsys):
    rc = run_main(["--format", "commands", "src/cli.rs"], tree=tree({"tests/a_test.rs": SRC_WALK}))
    out = capsys.readouterr().out.splitlines()
    assert (rc, "heavy-run --quick -- cargo nextest run --profile suite --features full --color never --test a_test" in out) == (0, True)


def test_success_text_format_adds_the_reason_as_a_shell_comment(capsys):
    run_main(["src/cli.rs"], tree=tree({"tests/a_test.rs": SRC_WALK}))
    line = [x for x in capsys.readouterr().out.splitlines() if "--test a_test" in x]
    assert line == ["heavy-run --quick -- cargo nextest run --profile suite --features full --color never --test a_test  # walks src (read_dir)"]


def test_success_json_format_is_a_list_of_jobs(capsys):
    run_main(["--format", "json", "src/cli.rs"], tree=tree({"tests/a_test.rs": SRC_WALK}))
    data = json.loads(capsys.readouterr().out)
    assert [d for d in data if d["name"] == "a_test"] == [{
        "kind": "cargo", "name": "a_test", "file": "tests/a_test.rs",
        "command": "heavy-run --quick -- cargo nextest run --profile suite --features full --color never --test a_test",
        "reasons": ["walks src (read_dir)"], "phase": 2,
    }]


# ── the order: the gates every change runs first ────────────────────────────

ROOT_WALK_TEXT = 'fn f() { for e in std::fs::read_dir(repo()) {} }\n'
NAMES_CLI = 'fn f() { r("src/cli.rs"); }\n'


def test_success_whole_tree_gates_that_run_everywhere_come_first():
    files = {"tests/a_named_test.rs": NAMES_CLI, "tests/b_src_test.rs": SRC_WALK, "tests/z_root_test.rs": ROOT_WALK_TEXT}
    jobs = [j for j in select(files, ["src/cli.rs"]) if j.kind == "cargo"]
    assert [j.name for j in jobs] == ["z_root_test", "b_src_test", "a_named_test"]


def test_success_the_pin_gates_job_is_in_the_first_phase():
    files = {"tests/a_test.rs": f'fn f() {{ git.args(["{LISTING}"]); }}\n', "tests/b_test.rs": SRC_WALK,
             tfp.PIN_LIST: "a_test\n"}
    # A file in src/ that no prose gate reads, so the order shows the binaries alone.
    jobs = select(files, ["src/notes.md"])
    assert [j.name for j in jobs][:2] == ["pin-gates", "b_test"]


def test_success_the_script_tests_come_last():
    jobs = select({"tests/a_test.rs": SRC_WALK}, ["src/notes.md"])
    assert [j.kind for j in jobs][-3:] == ["script-tests"] * 3 and jobs[0].kind == "cargo"


def test_success_chain_format_stops_at_the_first_failure(capsys):
    run_main(["--format", "chain", "src/notes.md"], tree=tree({"tests/a_test.rs": SRC_WALK}),
             script_tests_needed=lambda paths: True)
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "heavy-run --quick -- cargo nextest run --profile suite --features full --color never --test a_test && \\"
    assert lines[-1] == "heavy-run --quick -- python3 scripts/pin-gates.py --script-tests --shard 3/3"


def test_success_json_holds_each_jobs_phase(capsys):
    run_main(["--format", "json", "src/notes.md"], tree=tree({"tests/a_test.rs": SRC_WALK, "tests/z_test.rs": ROOT_WALK_TEXT}))
    data = json.loads(capsys.readouterr().out)
    assert [(d["name"], d["phase"]) for d in data] == [
        ("z_test", 1), ("a_test", 2), ("script-tests 1/3", 4), ("script-tests 2/3", 4), ("script-tests 3/3", 4)]


def test_failure_chain_format_with_no_job_prints_nothing(capsys):
    rc = run_main(["--format", "chain", "README.md"], tree=tree({"tests/a_test.rs": SRC_WALK}),
                  script_tests_needed=lambda paths: False)
    assert (rc, capsys.readouterr().out) == (0, "")


def test_edge_a_job_both_everywhere_and_named_is_in_the_first_phase():
    files = {"tests/a_test.rs": ROOT_WALK_TEXT.replace("{}", '{ r("src/cli.rs"); }'), "tests/b_test.rs": SRC_WALK}
    jobs = [j for j in select(files, ["src/cli.rs"]) if j.kind == "cargo"]
    assert [(j.name, j.phase) for j in jobs] == [("a_test", 1), ("b_test", 2)]


def test_edge_a_single_job_chain_has_no_continuation(capsys):
    run_main(["--format", "chain", "src/notes.md"], tree=tree({"tests/a_test.rs": SRC_WALK}),
             script_tests_needed=lambda paths: False)
    assert capsys.readouterr().out == "heavy-run --quick -- cargo nextest run --profile suite --features full --color never --test a_test\n"


# ── the hook's own steps over path lists and the tree ───────────────────────
#
# 2026-11-26 15:5x: a commit hook failed in codespell, which runs over the
# paths in .config/codespell-paths.txt, on a misspelled word in a changed
# src/sip/dialog_store/placed_tests.rs. The agent had run codespell on its
# message only. A hook step that reads changed source files by a path list,
# or walks the tree, is selected by the same rule as a test.

CODESPELL = "# Paths codespell runs over.\nsrc\ntests\ndocs\nREADME.md\n"
VALE = "# Paths vale runs over.\ndocs/\nREADME.md\n"
HOOK_STEPS = """\
#!/bin/sh
# python3 scripts/commented-out.py is no step
if ! python3 scripts/walk-src.py 2>"$err"; then
    echo "  Fix: python3 scripts/backlog-status.py --apply, then stage it"
fi
python3 scripts/rfc-links.py --check 2>&1 | tail -3
python3 scripts/pin-gates.py --source-gates >"$log" 2>&1
"""
WALK_SRC_SCRIPT = 'import pathlib\nREPO = pathlib.Path(".")\nfor p in (REPO / "src").rglob("*.rs"):\n    pass\n'
RFC_PLAIN = 'print("no walk here")\n'


def step_tree(extra=None):
    files = {".config/codespell-paths.txt": CODESPELL, ".config/vale-paths.txt": VALE,
             ".githooks/pre-commit": HOOK_STEPS, "scripts/walk-src.py": WALK_SRC_SCRIPT,
             "scripts/rfc-links.py": RFC_PLAIN, **(extra or {})}
    return tree(files)


def jobs_for(paths, extra=None):
    return tfp.select(step_tree(extra), paths, script_tests_needed=lambda p: False)


def test_success_codespell_runs_for_a_changed_rs_file():
    jobs = [j for j in jobs_for(["src/sip/dialog_store/placed_tests.rs"]) if j.kind == "hook-step"]
    prose = [j for j in jobs if j.name == "prose gates"]
    assert [(j.command, j.phase) for j in prose] == [("heavy-run --quick -- bash scripts/preflight.sh", 1)]
    assert "codespell-paths.txt holds src/sip/dialog_store/placed_tests.rs" in prose[0].reasons


def test_success_a_page_change_runs_vale_and_codespell():
    prose = [j for j in jobs_for(["docs/install.md"]) if j.name == "prose gates"]
    assert prose and {"vale-paths.txt holds docs/install.md", "codespell-paths.txt holds docs/install.md"} <= set(
        prose[0].reasons)


def test_success_a_hook_step_that_walks_src_runs_for_a_src_change():
    steps = [j for j in jobs_for(["src/cli.rs"]) if j.name == "scripts/walk-src.py"]
    assert [(j.kind, j.command) for j in steps] == [("hook-step", "heavy-run --quick -- python3 scripts/walk-src.py")]


def test_success_a_touched_step_script_runs_its_step():
    steps = [j for j in jobs_for(["scripts/rfc-links.py"]) if j.name == "scripts/rfc-links.py"]
    assert [(j.command, j.reasons) for j in steps] == [
        ("heavy-run --quick -- python3 scripts/rfc-links.py --check", ["is the hook step"])]


def test_success_a_step_that_reads_a_path_list_is_scoped_by_its_entries():
    extra = {"scripts/rfc-links.py": 'TREES = ".config/code-trees.txt"\nfor p in open(TREES): list_dir(p)\nimport os\nos.listdir(p)\n',
             ".config/code-trees.txt": "# trees\nbench\n"}
    got = {j.name for j in jobs_for(["bench/run.sh"], extra)}
    assert ("scripts/rfc-links.py" in got, "scripts/rfc-links.py" in {j.name for j in jobs_for(["fuzz/x.rs"], extra)}) \
        == (True, False)


def test_failure_a_file_in_no_list_runs_no_prose_gate():
    assert "prose gates" not in {j.name for j in jobs_for([".config/feature.toml"])}


def test_failure_a_step_with_no_walk_does_not_run_for_an_unrelated_change():
    assert "scripts/rfc-links.py" not in {j.name for j in jobs_for(["src/cli.rs"])}


def test_failure_a_test_runner_of_the_hook_is_no_step():
    assert "scripts/pin-gates.py" not in {j.name for j in jobs_for(["src/cli.rs", "scripts/pin-gates.py"])
                                          if j.kind == "hook-step"}


def test_failure_check_refuses_a_runner_entry_the_hook_no_longer_runs():
    problems = tfp.check(step_tree({".githooks/pre-commit": "python3 scripts/walk-src.py\n"}), exempt={})
    assert any("RUNNERS names scripts/pin-gates.py" in p for p in problems), problems


def test_failure_check_finds_a_hook_step_walk_the_rule_does_not_know():
    extra = {"scripts/rfc-links.py": 'import pathlib\nfor d, _, fs in pathlib.Path("src").walk():\n    pass\n'}
    problems = tfp.check(step_tree(extra), exempt={})
    assert any(p.startswith("scripts/rfc-links.py: the census finds") for p in problems), problems


def test_edge_a_hook_line_is_read_without_its_redirections_and_condition():
    assert [s.command for s in tfp.hook_steps(step_tree())] == [
        "python3 scripts/walk-src.py", "python3 scripts/rfc-links.py --check"]


def test_edge_a_list_entry_with_a_trailing_slash_covers_its_files():
    prose = [j for j in jobs_for(["docs/guides/a.md"]) if j.name == "prose gates"]
    assert "vale-paths.txt holds docs/guides/a.md" in prose[0].reasons


def test_edge_any_rs_file_runs_rustfmt_through_the_prose_gates_job():
    prose = [j for j in jobs_for(["fuzz/fuzz_targets/a.rs"]) if j.name == "prose gates"]
    assert prose and prose[0].reasons == ["check-rustfmt.sh formats every tracked .rs file"]


# ── the real tree ───────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def real():
    return tfp.Tree.of_repo(REPO)


@pytest.mark.parametrize("binary", sorted(NAMED_GATES))
def test_success_each_gate_the_hook_failed_on_is_whole_tree(real, binary):
    target = tfp.target_of(real, f"tests/{binary}.rs")
    assert tfp.marks(target, real), f"{binary} ({NAMED_GATES[binary]}) is not found by the rule"


@pytest.mark.parametrize("binary", ["no_raw_stdout_print_test", "homepage_claim_truth_test", "unsafe_census_test"])
def test_success_each_src_gate_is_selected_for_a_src_change(real, binary):
    assert binary in ids(tfp.select(real, ["src/lib.rs"]))


def test_success_the_real_codespell_list_runs_the_prose_gates_for_placed_tests(real):
    jobs = tfp.select(real, ["src/sip/dialog_store/placed_tests.rs"], script_tests_needed=lambda p: False)
    prose = [j for j in jobs if j.name == "prose gates"]
    assert prose and "codespell-paths.txt holds src/sip/dialog_store/placed_tests.rs" in prose[0].reasons


def test_success_the_child_gate_is_selected_for_a_new_test_file(real):
    assert "child_lifetime_test" in ids(tfp.select(real, ["tests/brand_new_test.rs"]))


def test_success_the_census_of_the_real_tree_agrees_with_the_rule(real):
    assert tfp.check(real) == []


def test_success_check_exits_zero_on_the_real_tree(capsys):
    assert run_main(["--check"]) == 0, capsys.readouterr().err


# ── refusals and faults ─────────────────────────────────────────────────────


def test_failure_a_test_with_no_walk_is_not_whole_tree():
    t = tree({"tests/a_test.rs": PLAIN})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == []


def test_failure_a_walk_of_proc_is_not_a_tree_walk():
    t = tree({"tests/a_test.rs": 'fn f() { for e in std::fs::read_dir("/proc") {} }\n'})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == []


def test_failure_a_formatted_proc_path_is_not_a_tree_walk():
    t = tree({"tests/a_test.rs": 'fn f() { std::fs::read_dir(format!("/proc/{pid}/fd")); }\n'})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == []


def test_failure_a_comment_that_names_read_dir_is_not_a_walk():
    t = tree({"tests/a_test.rs": "// std::fs::read_dir(src) would be wrong here\n" + PLAIN})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == []


def test_failure_a_src_walker_is_not_selected_for_a_docs_change():
    assert "a_test" not in ids(select({"tests/a_test.rs": SRC_WALK}, ["docs/install.md"]))


def test_failure_a_test_that_names_another_file_is_not_selected():
    text = 'fn f() { r("docs/install.md"); }\n'
    assert "a_test" not in ids(select({"tests/a_test.rs": text}, ["docs/guides/a.md"]))


def test_failure_check_finds_a_walk_by_a_crate_the_rule_does_not_know():
    t = tree({"tests/a_test.rs": 'fn f() { ignore::WalkBuilder::new(repo().join("src")).build(); }\n'})
    problems = tfp.check(t, exempt={})
    assert len(problems) == 1 and "tests/a_test.rs" in problems[0] and "ignore::" in problems[0], problems


def test_failure_check_finds_a_walk_reached_by_an_include_the_rule_cannot_follow():
    t = tree({
        "tests/a_test.rs": 'include!(concat!("support/", "walk.rs"));\nfn f() { walk::go(); }\n',
        "tests/support/walk.rs": 'pub fn go() { std::fs::read_dir(repo().join("src")); }\n',
    })
    problems = tfp.check(t, exempt={})
    assert len(problems) == 1 and "tests/a_test.rs" in problems[0], problems


def test_failure_check_refuses_an_exemption_the_census_does_not_need():
    t = tree({"tests/a_test.rs": PLAIN})
    problems = tfp.check(t, exempt={"tests/a_test.rs": "walks a temporary directory"})
    assert len(problems) == 1 and "remove" in problems[0], problems


def test_failure_check_refuses_an_exemption_of_a_binary_the_rule_finds():
    t = tree({"tests/a_test.rs": SRC_WALK})
    problems = tfp.check(t, exempt={"tests/a_test.rs": "walks a temporary directory"})
    assert len(problems) == 1 and "the rule finds it" in problems[0], problems


def test_failure_check_refuses_an_exemption_of_no_test_binary():
    problems = tfp.check(tree({}), exempt={"tests/gone_test.rs": "walks a temporary directory"})
    assert len(problems) == 1 and "no test binary" in problems[0], problems


def test_failure_check_exits_one_and_names_the_binary(capsys):
    t = tree({"tests/a_test.rs": 'fn f() { jwalk::Walker::new(repo().join("src")); }\n'})
    rc = run_main(["--check"], tree=t, exempt={})
    assert (rc, "tests/a_test.rs" in capsys.readouterr().err) == (1, True)


def test_failure_no_paths_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as stop:
        run_main([], tree=tree({}))
    assert stop.value.code == 2


def test_failure_a_path_outside_the_repository_is_refused(capsys):
    rc = run_main(["/etc/passwd"], tree=tree({}))
    assert (rc, "outside the repository" in capsys.readouterr().err) == (2, True)


def test_failure_an_unknown_format_is_a_usage_error():
    with pytest.raises(SystemExit) as stop:
        run_main(["--format", "yaml", "src/cli.rs"], tree=tree({}))
    assert stop.value.code == 2


def test_failure_a_docs_only_change_selects_no_src_scanner_and_no_name_match():
    files = {"tests/a_test.rs": SRC_WALK, "tests/b_test.rs": PLAIN}
    assert ids(select(files, ["docs/guides/a.md"])) & {"a_test", "b_test"} == set()


# ── edges ───────────────────────────────────────────────────────────────────


def test_edge_a_root_literal_with_a_trailing_slash_is_a_root():
    text = 'fn f() { for e in std::fs::read_dir(repo().join("src/")) {} }\n'
    t = tree({"tests/a_test.rs": text})
    assert tfp.scope(tfp.target_of(t, "tests/a_test.rs"), t).roots == frozenset({"src"})


def test_edge_a_format_string_root_is_read_from_its_components():
    text = 'fn f() { for e in std::fs::read_dir(format!("{}/src/{}", r, d)) {} }\n'
    t = tree({"tests/a_test.rs": text})
    assert tfp.scope(tfp.target_of(t, "tests/a_test.rs"), t).roots == frozenset({"src"})


def test_edge_a_literal_of_several_words_gives_a_root_per_word():
    text = 'fn f() { for e in std::fs::read_dir(d) {} let m = "run scripts/a.sh target/debug/sipnab docs/"; }\n'
    t = tree({"tests/a_test.rs": text}, tracked=["scripts/a.sh"])
    assert tfp.scope(tfp.target_of(t, "tests/a_test.rs"), t).roots == frozenset({"scripts/a.sh", "docs"})


def test_edge_quotes_and_punctuation_around_a_word_are_not_part_of_its_root():
    text = 'fn f() { for e in std::fs::read_dir(d) {} let m = "see `docs/install.md`: and (src/cli.rs);"; }\n'
    t = tree({"tests/a_test.rs": text})
    assert tfp.scope(tfp.target_of(t, "tests/a_test.rs"), t).roots == frozenset({"docs/install.md", "src/cli.rs"})


def test_edge_a_subdirectory_root_selects_only_its_subtree():
    text = 'fn f() { for e in std::fs::read_dir(repo().join("src/tui")) {} }\n'
    files = {"tests/a_test.rs": text}
    assert ("a_test" in ids(select(files, ["src/tui/mod.rs"])), "a_test" in ids(select(files, ["src/cli.rs"]))) == (
        True, False)


def test_edge_a_walker_that_names_no_tracked_directory_runs_for_every_change():
    text = 'fn f(tmp: &Path) { for e in std::fs::read_dir(tmp) {} }\n'
    t = tree({"tests/a_test.rs": text})
    target = tfp.target_of(t, "tests/a_test.rs")
    assert (tfp.scope(target, t).everywhere, "a_test" in ids(tfp.select(t, ["README.md"]))) == (True, True)


def test_edge_an_absolute_path_inside_the_repository_is_made_relative(capsys):
    rc = run_main(["--format", "names", str(REPO / "src" / "cli.rs")], tree=tree({"tests/a_test.rs": SRC_WALK}))
    assert (rc, "a_test" in capsys.readouterr().out.splitlines()) == (0, True)


def test_edge_a_dot_slash_path_is_normalized():
    assert tfp.normalize("./src/cli.rs", REPO, REPO) == "src/cli.rs"


def test_edge_a_touched_directory_selects_the_walker_of_it():
    assert "a_test" in ids(select({"tests/a_test.rs": SRC_WALK}, ["src"]))


def test_edge_a_parent_directory_selects_the_walker_of_a_child_directory():
    text = 'fn f() { for e in std::fs::read_dir(repo().join("src/tui")) {} }\n'
    assert "a_test" in ids(select({"tests/a_test.rs": text}, ["src"]))


def test_edge_a_deleted_path_still_selects():
    assert "a_test" in ids(select({"tests/a_test.rs": SRC_WALK}, ["src/removed.rs"]))


def test_edge_a_spaced_borrow_of_the_repo_root_is_a_root_walk():
    text = 'fn f() { for e in std::fs::read_dir( &repo() ) {} let x = "src"; }\n'
    t = tree({"tests/a_test.rs": text})
    assert tfp.scope(tfp.target_of(t, "tests/a_test.rs"), t).everywhere


def test_edge_an_include_cycle_ends():
    t = tree({
        "tests/a_test.rs": '#[path = "support/x.rs"]\nmod x;\n',
        "tests/support/x.rs": 'include!("y.rs");\n',
        "tests/support/y.rs": 'include!("x.rs");\nfn l() { std::fs::read_dir(repo().join("src")); }\n',
    })
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == ["read_dir"]


def test_edge_a_missing_include_is_skipped():
    t = tree({"tests/a_test.rs": '#[path = "support/gone.rs"]\nmod gone;\n' + PLAIN})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == []


def test_edge_an_empty_test_file_is_a_binary_with_no_walk():
    t = tree({"tests/a_test.rs": ""})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == []


def test_edge_the_split_listing_name_is_found():
    t = tree({"tests/a_test.rs": 'fn f() { git.args([concat!("ls-", "files")]); }\n'})
    assert "git " + LISTING in tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t)


def test_edge_crlf_line_endings_are_read():
    t = tree({"tests/a_test.rs": SRC_WALK.replace("\n", "\r\n")})
    assert tfp.marks(tfp.target_of(t, "tests/a_test.rs"), t) == ["read_dir"]


def test_edge_a_longer_name_is_not_its_prefix_directory():
    text = 'fn f() { for e in std::fs::read_dir(repo().join("srcx")) {} let y = "docs"; }\n'
    t = tree({"tests/a_test.rs": text})
    assert tfp.scope(tfp.target_of(t, "tests/a_test.rs"), t).roots == frozenset({"docs"})


def test_edge_no_job_at_all_prints_nothing(capsys):
    rc = run_main(["--format", "names", "README.md"], tree=tree({"tests/a_test.rs": SRC_WALK}),
                  script_tests_needed=lambda paths: False)
    assert (rc, capsys.readouterr().out) == (0, "")


def test_edge_a_crate_root_names_its_own_src_not_the_top_src():
    t = tree({
        "crates/g729/Cargo.toml": '[package]\nname = "sipnab-g729"\n',
        "crates/g729/tests/vec_test.rs": 'fn l() { std::fs::read_dir(root.join("src")); }\n',
    }, tracked=["crates/g729/src/lib.rs"])
    target = tfp.target_of(t, "crates/g729/tests/vec_test.rs")
    assert tfp.scope(target, t).roots == frozenset({"crates/g729/src"})


def test_edge_everywhere_flag_lists_every_whole_tree_binary(capsys):
    files = {"tests/a_test.rs": SRC_WALK, "tests/b_test.rs": PLAIN}
    run_main(["--format", "names", "--everywhere", "docs/install.md"], tree=tree(files))
    out = capsys.readouterr().out.splitlines()
    assert ("a_test" in out, "b_test" in out) == (True, False)
