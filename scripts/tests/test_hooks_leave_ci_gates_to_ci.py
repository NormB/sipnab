# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""The hooks run only the gates CI cannot run, or that cost seconds.

On 2026-12-02 the gates the hooks repeated of CI were removed. An
audit of every gate measured what each hook repeated of CI on the same tree:
the pre-commit hook ran the whole suite (594 s median over 44 runs), the
script tests (552 s) and Vale (60 s), all of which CI's Test, Check and Docs
jobs run on the exact tree the pull request holds. The pre-push hook rebuilt
clippy, rustdoc, the fuzz and BPF lints, the reduced and feature-matrix rows,
wasm, the other architecture, the non-Linux arms, YANG, the TUI tests, Vale,
codespell and the site, each also a CI job.

What the hooks keep: pre-commit formats, spells, lints with clippy, runs the
source gates (`scripts/pin-gates.py --source-gates`) and the cheap Python
gates; pre-push checks signatures, identities, test-count claims, tags, the
release-delivery test, the yanked-version probe and the private capture
corpus, which never leaves this machine. These tests run the real hooks in the
sandboxes of test_gate_cache_hooks.py and observe what they ran.
"""

import json
import pathlib

import pytest
from conftest import load
from test_gate_cache_hooks import git, junit, pre_commit_sandbox, pre_push_sandbox, push

REPO = pathlib.Path(__file__).resolve().parents[2]
prereqs = load("check-hook-prerequisites")

SOURCE_GATE = 'fn t() { let _ = std::fs::read_to_string("SECURITY.md"); }\n'
SUITE_TEST = 'fn t() { let _ = env!("CARGO_BIN_EXE_sipnab"); }\n'


def commit_all(tree, message):
    if git(tree, "status", "--porcelain"):
        git(tree, "add", "-A")
        git(tree, "commit", "-qm", message)


def with_source_gates(sb):
    """Two test binaries, one a source gate and one that runs sipnab, and the
    lists scripts/pin-gates.py reads; and a prose-gates.sh that logs each run."""
    (sb.tree / "tests").mkdir(exist_ok=True)
    (sb.tree / "tests/a_test.rs").write_text(SOURCE_GATE)
    (sb.tree / "tests/b_test.rs").write_text(SUITE_TEST)
    (sb.tree / ".config").mkdir(exist_ok=True)
    (sb.tree / ".config/pin-gates.txt").write_text("# none\n")
    (sb.tree / ".config/precheck-skip.txt").write_text("# none\n")
    log = sb.harness / "prose-calls"
    # Each run logs itself and returns the status in the harness file
    # <tool>-rc (default 0): 1 is the CONTRACT's "the tool found something".
    (sb.tree / "scripts/prose-gates.sh").write_text(
        "PROSE_PIN=0\nPROSE_REASON=stub\n"
        f'prose_vale_run() {{ PROSE_OUTPUT=$(mktemp); echo vale >> "{log}"; '
        f'return "$(cat "{sb.harness}/vale-rc" 2>/dev/null || echo 0)"; }}\n'
        f'prose_codespell_run() {{ PROSE_OUTPUT=$(mktemp); echo codespell >> "{log}"; '
        f'return "$(cat "{sb.harness}/codespell-rc" 2>/dev/null || echo 0)"; }}\n'
    )
    commit_all(sb.tree, "source gates")
    return sb


def prose_calls(sb):
    path = sb.harness / "prose-calls"
    return path.read_text().split() if path.exists() else []


def nextest_calls(sb):
    return [line for line in sb.cargo() if line.startswith("nextest")]


@pytest.fixture
def pc(tmp_path):
    with pre_commit_sandbox(tmp_path / "harness") as sb:
        yield with_source_gates(sb)


@pytest.fixture
def pp(tmp_path):
    return pre_push_sandbox(tmp_path)


# ── pre-commit: success ─────────────────────────────────────────────────────


def test_pre_commit_runs_the_source_gates_and_not_the_suite(pc):
    rc, out = pc.run()
    assert rc == 0, out
    calls = nextest_calls(pc)
    assert len(calls) == 1, calls
    assert "--test a_test" in calls[0] and "--test b_test" not in calls[0], calls


def test_pre_commit_runs_no_doctests(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert not [line for line in pc.cargo() if line.startswith("test") and "--doc" in line], pc.cargo()


def test_pre_commit_still_runs_clippy_with_every_feature(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert any(line.startswith("clippy --workspace --all-features --all-targets") for line in pc.cargo()), pc.cargo()


def test_pre_commit_runs_codespell_and_not_vale(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert prose_calls(pc) == ["codespell"], prose_calls(pc)
    assert "Vale..." not in out, out


def test_pre_commit_has_no_script_test_step(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert "Script tests" not in out, out


def test_pre_commit_stamps_the_source_gates_so_a_rerun_skips_them(pc):
    assert pc.run(SIPNAB_GATE_NO_CACHE="0")[0] == 0
    assert "source-gates" in pc.stamps() and "tests" not in pc.stamps(), pc.stamps()


def test_pre_commit_names_the_source_gates_step(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert "Source gates... OK" in out, out


def test_pre_commit_homepage_step_checks_the_template_alone(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert "Homepage test count generated... OK" in out, out
    assert "counted" not in out.split("Homepage test count generated", 1)[1].splitlines()[0], out


def test_pre_commit_says_ci_runs_the_suite(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert "the suite runs in CI" in out, out


def test_pre_commit_prints_the_pass_line_after_the_source_gates(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert out.index("Source gates... OK") < out.index("All pre-commit checks passed."), out


def test_pre_commit_runs_bpf_types_and_message_check_tests(pc):
    rc, out = pc.run()
    assert rc == 0, out
    cargo = pc.cargo()
    assert any(line.startswith("test -p sipnab-bpf-types") for line in cargo), cargo
    assert any(line.startswith("test -p sipnab-message-check") for line in cargo), cargo


def test_pre_commit_precheck_runs_the_same_source_gates(pc):
    rc, out = pc.run(SIPNAB_GATE_PRECHECK="1")
    assert rc == 0, out
    calls = nextest_calls(pc)
    assert len(calls) == 1 and "--test a_test" in calls[0], calls
    assert "Pre-check passed" in out, out


# ── pre-commit: failure ─────────────────────────────────────────────────────


def fail_source_gate(sb):
    (sb.harness / "canned-junit.xml").write_text(junit(("sipnab::a_test", "t", False)))


def test_pre_commit_fails_on_a_failing_source_gate(pc):
    fail_source_gate(pc)
    rc, out = pc.run()
    assert rc != 0, out
    assert "Source gates... FAIL" in out, out


def test_pre_commit_rejects_a_literal_homepage_count(pc):
    tpl = pc.tree / "website/templates/index.html"
    tpl.write_text(tpl.read_text().replace("{{ suite.automated_tests }} automated tests", "9999 automated tests"))
    commit_all(pc.tree, "literal")
    rc, out = pc.run()
    assert rc != 0 and "literal test count: 9999 automated tests" in out, out


def test_pre_commit_rejects_a_template_that_stopped_loading_the_count(pc):
    tpl = pc.tree / "website/templates/index.html"
    tpl.write_text(tpl.read_text().replace('load_data(path="data/test-count.toml", required=false)', "false"))
    commit_all(pc.tree, "no load")
    rc, out = pc.run()
    assert rc != 0 and "no longer loads data/test-count.toml" in out, out


def test_pre_commit_a_failing_script_test_does_not_block(pc):
    (pc.tree / "scripts/tests").mkdir(exist_ok=True)
    (pc.tree / "scripts/tests/test_fails.py").write_text("def test_x():\n    assert False\n")
    commit_all(pc.tree, "a failing script test")
    rc, out = pc.run()
    assert rc == 0, out


def test_pre_commit_a_vale_finding_does_not_block(pc):
    (pc.harness / "vale-rc").write_text("1")
    rc, out = pc.run()
    assert rc == 0, out
    assert "vale" not in prose_calls(pc), prose_calls(pc)


def test_pre_commit_a_codespell_finding_still_blocks(pc):
    (pc.harness / "codespell-rc").write_text("1")
    rc, out = pc.run()
    assert rc != 0 and "Codespell... FAIL" in out, out


def test_pre_commit_a_clippy_failure_still_blocks_before_the_source_gates(pc):
    pc.switch("fail-clippy")
    rc, out = pc.run()
    assert rc != 0 and "Clippy (CI's exact scope)... FAIL" in out, out
    assert nextest_calls(pc) == [], "the hook stops at clippy"


def test_pre_commit_a_failed_source_gate_writes_no_source_gates_or_hook_stamp(pc):
    fail_source_gate(pc)
    assert pc.run()[0] != 0
    assert "source-gates" not in pc.stamps() and "hook" not in pc.stamps(), pc.stamps()


# ── pre-commit: edge ────────────────────────────────────────────────────────


def test_pre_commit_no_cache_reruns_the_source_gates_on_an_unchanged_tree(pc):
    assert pc.run()[0] == 0
    rc, out = pc.run(SIPNAB_GATE_NO_CACHE="1")
    assert rc == 0, out
    assert len(nextest_calls(pc)) == 1, "SIPNAB_GATE_NO_CACHE=1 runs every step"


def test_pre_commit_after_a_precheck_runs_no_source_gate_again(pc):
    # The pre-check writes the source-gates stamp and never the whole-hook
    # one, so the commit's run reaches step 2 and must skip it by its stamp.
    assert pc.run(SIPNAB_GATE_PRECHECK="1")[0] == 0
    rc, out = pc.run()
    assert rc == 0, out
    assert nextest_calls(pc) == [], pc.cargo()


def test_pre_commit_precheck_stamps_the_source_gates_and_not_the_hook(pc):
    assert pc.run(SIPNAB_GATE_PRECHECK="1")[0] == 0
    assert "source-gates" in pc.stamps() and "hook" not in pc.stamps(), pc.stamps()


def test_pre_commit_does_not_replay_a_recorded_failure(pc):
    record = pc.tree / ".git/sipnab-pre-commit-failed-tests.json"
    record.write_text(json.dumps({"tests": [["sipnab::a_test", "t"]]}))
    rc, out = pc.run()
    assert rc == 0, out
    assert "failed last run" not in out, out
    assert len(nextest_calls(pc)) == 1, nextest_calls(pc)


def test_pre_commit_an_untracked_file_does_not_refuse_the_commit(pc):
    (pc.tree / "notes.txt").write_text("scratch\n")
    rc, out = pc.run()
    assert rc == 0, out


def test_pre_commit_a_doc_only_change_reruns_the_source_gates(pc):
    assert pc.run()[0] == 0
    (pc.tree / "docs/internals/a.md").write_text("# A\n")
    commit_all(pc.tree, "doc")
    rc, out = pc.run()
    assert rc == 0, out
    assert len(nextest_calls(pc)) == 1, "the source gates read every file"


def test_pre_commit_writes_no_suite_failure_record(pc):
    fail_source_gate(pc)
    assert pc.run()[0] != 0
    assert not (pc.tree / ".git/sipnab-pre-commit-failed-tests.json").exists()


def test_pre_commit_a_template_with_both_marks_passes_without_any_run_to_count(pc):
    rc, out = pc.run()
    assert rc == 0, out
    assert "can not count" not in out and "cannot count" not in out, out


def test_pre_commit_step_log_has_no_suite_or_script_test_line(pc):
    assert pc.run()[0] == 0
    log = (pc.tree / ".git/sipnab-pre-commit-steps.log").read_text()
    steps = {line.split("\t")[1] for line in log.splitlines() if line.count("\t") == 3}
    assert "Source gates" in steps, steps
    assert not steps & {"Tests", "Script tests", "Vale", "Tests that failed last run, first"}, steps


def test_pre_commit_hook_code_runs_no_removed_step():
    text = code_lines(REPO / ".githooks/pre-commit")
    for gone in ('step "Vale"', 'step "Script tests"', 'step "Tests"', "parallel-tests.py", "prose_vale_run",
                 "pytest tests/", "published-test-count.py"):
        assert gone not in text, gone


# ── pre-push ────────────────────────────────────────────────────────────────

CI_GATES = ("clippy", "doc ", "check ")


def ran_cargo_gates(sb):
    return [line for line in sb.cargo() if line.split(" ", 1)[-1].startswith(CI_GATES)]


def test_pre_push_runs_no_tree_gate_ci_runs(pp):
    rc, out = push(pp)
    assert rc == 0, out
    assert ran_cargo_gates(pp) == [], pp.cargo()


def test_pre_push_runs_no_non_linux_vale_or_codespell(pp):
    rc, out = push(pp)
    assert rc == 0, out
    assert not {"nonlinux", "vale", "codespell"} & set(pp.cargo()), pp.cargo()


def test_pre_push_runs_no_yang_tui_or_site_gate(pp):
    rc, out = push(pp)
    assert rc == 0, out
    for gone in ("YANG", "E2E TUI", "zola"):
        assert gone not in out, (gone, out)


def test_pre_push_writes_no_pass_stamp(pp):
    rc, out = push(pp)
    assert rc == 0, out
    assert pp.stamps() == [], pp.stamps()


def test_pre_push_still_runs_the_release_delivery_test_and_the_yanked_probe(pp):
    rc, out = push(pp)
    assert rc == 0, out
    assert any("--test release_delivery_test" in line for line in pp.cargo()), pp.cargo()
    assert "deny-yanked" in pp.cargo(), pp.cargo()


def test_pre_push_still_checks_formatting(pp):
    rc, out = push(pp)
    assert rc == 0, out
    assert "scripts/check-rustfmt.sh ... OK" in out, out


def test_pre_push_a_failing_yanked_probe_still_blocks(pp):
    (pp.harness / "deny-yanked-rc").write_text("1")
    rc, out = push(pp)
    assert rc != 0 and "yanked" in out, out


def test_pre_push_a_failing_signature_still_blocks(pp):
    (pp.tree / "scripts/commit-signature-check.sh").write_text("#!/bin/sh\ncat >/dev/null; echo unsigned; exit 1\n")
    commit_all(pp.tree, "a refusing signature check")
    rc, out = push(pp)
    assert rc != 0 and "unsigned" in out, out


def test_pre_push_a_clippy_failure_does_not_block(pp):
    pp.switch("fail-clippy")
    rc, out = push(pp)
    assert rc == 0, out


def code_lines(path):
    """The lines of a shell file that are not comments."""
    return "\n".join(line for line in path.read_text().splitlines() if not line.lstrip().startswith("#"))


def test_pre_push_hook_code_runs_no_removed_gate():
    text = code_lines(REPO / ".githooks/pre-push")
    for gone in ("cargo clippy", "cargo doc", "cargo check", "check-non-linux.sh", "check-yang.py",
                 "tui_e2e_test", "prose_vale_run", "prose_codespell_run", "zola", "--push-rows",
                 "cross-arch-target.sh", "gate-cache.py", "GATE_CACHE"):
        assert gone not in text, gone


def test_pre_push_still_checks_signatures_and_messages(pp):
    rc, out = push(pp)
    assert rc == 0, out
    assert "every pushed commit is signed" in out, out
    assert "every pushed commit message names no private identity" in out, out


def test_pre_push_a_failing_release_delivery_test_still_blocks(pp):
    pp.switch("fail-release_delivery_test")
    rc, out = push(pp)
    assert rc != 0, out
    assert "release_delivery_test ... FAIL" in out, out


def test_pre_push_a_refusing_message_check_still_blocks(pp):
    (pp.tree / "scripts/commit-message-check.sh").write_text("#!/bin/sh\ncat >/dev/null; echo named; exit 1\n")
    commit_all(pp.tree, "a refusing message check")
    rc, out = push(pp)
    assert rc != 0 and "names a private identity" in out, out


def test_pre_push_a_delete_only_push_runs_no_gate(pp):
    rc, out = pp.run(stdin=f"(delete) {'0' * 40} refs/heads/old {'1' * 40}\n", own=True)
    assert rc == 0, out
    assert pp.cargo() == [], pp.cargo()


def test_pre_push_no_cache_writes_no_stamp_either(pp):
    rc, out = push(pp, SIPNAB_GATE_NO_CACHE="1")
    assert rc == 0, out
    assert pp.stamps() == [], pp.stamps()


# ── the prerequisites follow the gates ──────────────────────────────────────


def test_pre_commit_needs_no_g729_vectors_now_the_suite_is_ci_s(tmp_path):
    (tmp_path / "crates/g729").mkdir(parents=True)
    (tmp_path / "crates/g729/Cargo.toml").write_text('[package]\nname = "sipnab-g729"\n')
    assert prereqs.missing(tmp_path, "pre-commit") == []


@pytest.mark.parametrize("hook", ["pre-commit", "pre-push"])
def test_no_hook_needs_the_vale_package_now_neither_runs_vale(tmp_path, hook):
    (tmp_path / ".vale.ini").write_text(
        "StylesPath = .vale/styles\nPackages = https://example.com/Google.zip\n"
    )
    assert prereqs.missing(tmp_path, hook) == []


def test_pre_commit_still_needs_the_pinned_nextest(tmp_path):
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config/nextest.toml").write_text('nextest-version = { required = "0.9.100" }\n')
    found = prereqs.missing(tmp_path, "pre-commit", nextest_reported=None)
    assert [m.name for m in found] == ["cargo-nextest 0.9.100, which runs the source gates"], found


def test_the_real_pre_push_hook_runs_without_cargo_target_gates_on_a_tag_push(pp):
    head = git(pp.tree, "rev-parse", "HEAD").strip()
    pp.run(stdin=f"refs/tags/v0.0.1 {head} refs/tags/v0.0.1 {'0' * 40}\n", own=True)
    assert ran_cargo_gates(pp) == [], pp.cargo()
