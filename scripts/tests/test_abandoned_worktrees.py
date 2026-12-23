# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""scripts/abandoned-worktrees.py: the one rule for an abandoned worktree, run host-wide.

HYGIENE-GATE-READS-OTHER-WORKTREES and ABANDONED-WORKTREE-GATE-IGNORES-USE.
Until this change tests/repo_hygiene_test.rs judged every worktree on the host
inside the per-commit suite, so one idle worktree failed an unrelated
commit in another: on 2026-11-23 a worktree in which work had resumed, on
2026-12-01 one whose branch had an open PR waiting in the landing queue. The
decisive signal, an open PR, needs GitHub, and a test may not reach a network
service. The rule moved here, out of the suite: a command run on
the host, whose GitHub read is injected and degrades offline (a branch on the
remote then counts as in use).

Test names start with the kind of case: `test_success_` (a worktree is judged
as the rule says, or the command reports), `test_failure_` (a worktree in use
or holding work is never reported; a refusal) and `test_edge_`.
"""

import os
import pathlib
import subprocess

import pytest
from conftest import load

REPO = pathlib.Path(__file__).resolve().parent.parent.parent

aw = load("abandoned-worktrees")

DAY = 24 * 3600
NOW = 1_000_000_000.0
OLD = NOW - 3 * DAY

LISTING = """\
worktree /w/sipnab
HEAD 1111111111111111111111111111111111111111
branch refs/heads/main

worktree /w/sipnab-idle
HEAD 2222222222222222222222222222222222222222
branch refs/heads/fix/idle

worktree /w/sipnab-locked
HEAD 3333333333333333333333333333333333333333
branch refs/heads/agent
locked claude agent agent-1 (pid 42)

worktree /w/sipnab-detached
HEAD 4444444444444444444444444444444444444444
detached
"""


def facts(**kw):
    """The facts of a clean, unmerged-nothing, idle, unclaimed worktree with no PR: abandoned."""
    base = dict(dirty_lines=0, commits_ahead=0, last_activity=OLD, process_inside=False,
                claimed=False, pr="none", published=False)
    base.update(kw)
    return aw.Facts(**base)


def linked(path="/w/x", branch="fix/x", locked=False):
    return aw.Worktree(path=path, branch=branch, locked=locked, main=False)


def judged(**kw):
    return aw.verdict(linked(), facts(**kw), NOW)


# ── success: the rule ───────────────────────────────────────────────────────


def test_success_a_clean_idle_unclaimed_worktree_without_a_pr_is_abandoned():
    abandoned, why = judged()
    assert abandoned, why
    assert "3 day" in why, why


def test_success_the_listing_reads_paths_branches_and_locks():
    wts = aw.parse_listing(LISTING)
    assert [w.path for w in wts] == ["/w/sipnab", "/w/sipnab-idle", "/w/sipnab-locked", "/w/sipnab-detached"]
    assert [w.branch for w in wts] == ["main", "fix/idle", "agent", None]
    assert [w.locked for w in wts] == [False, False, True, False]


def test_success_the_first_entry_is_the_main_checkout():
    assert [w.main for w in aw.parse_listing(LISTING)] == [True, False, False, False]


def test_success_a_process_in_the_worktree_root_uses_it():
    assert aw.process_inside("/w/wt", ["/w/wt"])


def test_success_a_process_in_a_subdirectory_uses_it():
    assert aw.process_inside("/w/wt", ["/home/u", "/w/wt/src/sip"])


def test_success_a_recent_claim_naming_the_path_claims_it():
    claims = [("Worktree: /w/x, branch fix/x.\n", NOW - 3600)]
    assert aw.claimed("/w/x", "fix/x", claims, NOW)


def test_success_a_recent_claim_naming_the_branch_claims_it():
    assert aw.claimed("/w/elsewhere", "fix/x", [("branch `fix/x`\n", NOW - 60)], NOW)


def test_success_the_open_pr_branches_are_read_from_gh_json():
    out = '[{"headRefName": "fix/a"}, {"headRefName": "dependabot/cargo/x"}]'
    assert aw.open_pr_branches(runner=lambda args: out) == {"fix/a", "dependabot/cargo/x"}


def test_success_activity_is_the_newest_mtime_of_the_git_dir_and_the_build():
    times = {"/g/HEAD": OLD, "/g/index": OLD + 10, "/w/x/target/debug/deps": NOW - 60}
    assert aw.newest_activity("/g", "/w/x", times.get) == NOW - 60


def test_success_the_report_names_each_abandoned_worktree_with_its_remove_command(capsys):
    rows = [(linked("/w/a"), True, "clean, idle 3 days"), (linked("/w/b"), False, "open PR")]
    assert aw.report(rows) == 1
    out = capsys.readouterr().out
    assert "git worktree remove /w/a" in out and "/w/b" not in out


def test_success_a_report_with_nothing_abandoned_exits_zero(capsys):
    assert aw.report([(linked("/w/b"), False, "open PR")]) == 0
    assert "no abandoned worktree" in capsys.readouterr().out


def test_success_judge_reads_every_linked_worktree_through_the_host():
    host = FakeHost()
    rows = aw.judge("/w/sipnab", host)
    assert [(w.path, a) for w, a, _ in rows] == [
        ("/w/sipnab", False), ("/w/sipnab-idle", True), ("/w/sipnab-locked", False), ("/w/sipnab-detached", True)]


def test_success_judge_asks_github_once_for_all_worktrees():
    host = FakeHost()
    aw.judge("/w/sipnab", host)
    assert host.pr_reads == 1


def test_success_the_verbose_report_gives_each_kept_worktree_its_reason(capsys):
    aw.report([(linked("/w/b"), False, "open PR")], verbose=True)
    assert "/w/b" in capsys.readouterr().out


# ── failure: never reported ─────────────────────────────────────────────────


def test_failure_the_main_checkout_is_never_abandoned():
    main = aw.Worktree(path="/w/sipnab", branch="main", locked=False, main=True)
    assert not aw.verdict(main, facts(), NOW)[0]


def test_failure_a_locked_worktree_is_in_use():
    abandoned, why = aw.verdict(linked(locked=True), facts(), NOW)
    assert not abandoned and "locked" in why


def test_failure_a_worktree_a_process_works_in_is_in_use():
    abandoned, why = judged(process_inside=True)
    assert not abandoned and "process" in why


def test_failure_uncommitted_changes_are_kept():
    assert not judged(dirty_lines=3)[0]


def test_failure_unmerged_commits_are_kept():
    assert not judged(commits_ahead=1)[0]


def test_failure_a_branch_with_an_open_pr_is_in_use():
    # 2026-12-01: #971's commit failed on a worktree whose branch had PR #965 in the landing queue.
    abandoned, why = judged(pr="open", published=True)
    assert not abandoned and "open PR" in why


def test_failure_offline_a_branch_on_the_remote_counts_as_in_use():
    abandoned, why = judged(pr="unknown", published=True)
    assert not abandoned and "could not be read" in why


def test_failure_a_claimed_worktree_is_in_use():
    abandoned, why = judged(claimed=True)
    assert not abandoned and "claim" in why


def test_failure_activity_within_a_day_is_in_use():
    # 2026-10-01: a worktree created seconds before; 2026-11-23: work resumed in one.
    assert not judged(last_activity=NOW - 3600)[0]


def test_failure_an_unreadable_status_is_kept():
    assert not judged(dirty_lines=None)[0]


def test_failure_an_unreadable_count_of_commits_is_kept():
    assert not judged(commits_ahead=None)[0]


def test_failure_an_unreadable_activity_time_is_kept():
    assert not judged(last_activity=None)[0]


def test_failure_a_sibling_whose_name_extends_the_path_is_not_inside():
    assert not aw.process_inside("/w/wt", ["/w/wt-2", "/w/wt2/src"])


def test_failure_a_parent_directory_is_not_inside():
    assert not aw.process_inside("/w/wt", ["/w"])


def test_failure_an_old_claim_does_not_claim():
    assert not aw.claimed("/w/x", "fix/x", [("Worktree: /w/x\n", NOW - 2 * DAY)], NOW)


def test_failure_a_claim_naming_a_longer_path_does_not_claim():
    assert not aw.claimed("/w/x", None, [("Worktree: /w/x-other\n", NOW)], NOW)


def test_failure_a_claim_naming_main_claims_no_worktree_on_main():
    # Every claim mentions main; only a topic branch identifies a worktree.
    assert not aw.claimed("/w/y", "main", [("rebase onto main\n", NOW)], NOW)


def test_failure_a_failed_gh_read_is_unknown_not_none():
    def fail(args):
        raise aw.gh_retry.GhError(args, 1, "error connecting to api.github.com")
    assert aw.open_pr_branches(runner=fail) is None


def test_failure_a_gh_answer_that_is_not_json_is_unknown():
    assert aw.open_pr_branches(runner=lambda args: "<html>") is None


def test_failure_gh_missing_from_path_is_unknown():
    def missing(args):
        raise FileNotFoundError("gh")
    assert aw.open_pr_branches(runner=missing) is None


def test_failure_a_gh_read_that_times_out_is_unknown():
    def slow(args):
        raise subprocess.TimeoutExpired(["gh"], 30)
    assert aw.open_pr_branches(runner=slow) is None


def test_failure_the_command_refuses_a_directory_that_is_no_repository(tmp_path, capsys):
    assert aw.main(["--repo", str(tmp_path), "--offline"]) == 2
    assert "not a git repository" in capsys.readouterr().err


def test_failure_the_per_commit_suite_no_longer_judges_other_worktrees():
    # A commit's result depends only on the commit: the suite lists no worktree to judge.
    text = (REPO / "tests/repo_hygiene_test.rs").read_text(encoding="utf-8")
    assert '"worktree", "list"' not in text
    assert "fn no_worktree_is_abandoned_with_nothing_worth_keeping" not in text


# ── edge ────────────────────────────────────────────────────────────────────


def test_edge_a_worktree_idle_exactly_a_day_is_abandoned():
    assert judged(last_activity=NOW - DAY)[0]


def test_edge_a_worktree_idle_a_second_less_than_a_day_is_in_use():
    assert not judged(last_activity=NOW - DAY + 1)[0]


def test_edge_a_claim_touched_exactly_a_day_ago_no_longer_claims():
    assert not aw.claimed("/w/x", None, [("/w/x\n", NOW - DAY)], NOW)


def test_edge_an_unpublished_branch_needs_no_pr_answer():
    # Offline, a branch that never reached the remote can have no PR.
    assert judged(pr="unknown", published=False)[0]


def test_edge_a_published_branch_with_no_open_pr_is_judged_on_the_rest():
    # Online, a merged branch whose remote ref was not pruned does not keep the worktree.
    assert judged(pr="none", published=True)[0]


def test_edge_a_detached_head_has_no_branch_and_no_pr():
    wt = aw.parse_listing(LISTING)[3]
    assert wt.branch is None
    assert aw.pr_state(wt.branch, {"fix/idle"}) == "none"
    assert aw.pr_state(None, None) == "none"


def test_edge_pr_state_is_unknown_offline_for_a_branch():
    assert aw.pr_state("fix/x", None) == "unknown"


def test_edge_an_empty_listing_has_no_worktree():
    assert aw.parse_listing("") == []


def test_edge_a_bare_locked_line_counts_as_locked():
    wts = aw.parse_listing("worktree /m\nbranch refs/heads/main\n\nworktree /a\nlocked\n")
    assert wts[1].locked


def test_edge_a_prunable_worktree_is_listed_and_judged():
    wts = aw.parse_listing("worktree /m\n\nworktree /gone\nprunable gitdir file points to non-existent location\n")
    assert [w.path for w in wts] == ["/m", "/gone"]


def test_edge_no_process_list_means_no_process_inside():
    assert not aw.process_inside("/w/wt", [])


def test_edge_activity_ignores_paths_that_do_not_exist():
    assert aw.newest_activity("/g", "/w/x", {"/g/HEAD": OLD}.get) == OLD


def test_edge_no_readable_head_means_unknown_activity():
    assert aw.newest_activity("/g", "/w/x", {"/w/x/target": NOW}.get) is None


def test_edge_a_trailing_slash_in_a_cwd_still_counts():
    assert aw.process_inside("/w/wt/", ["/w/wt/src/"])


def test_edge_claims_in_a_missing_directory_are_none(tmp_path):
    assert aw.read_claims(tmp_path / "absent") == []


def test_edge_the_claims_directory_reads_text_files_with_their_mtimes(tmp_path):
    (tmp_path / "A.md").write_text("Worktree: /w/x\n", encoding="utf-8")
    os.utime(tmp_path / "A.md", (OLD, OLD))
    assert aw.read_claims(tmp_path) == [("Worktree: /w/x\n", OLD)]


def test_edge_the_git_probe_scrubs_a_calling_hooks_git_variables():
    env = aw.git_env({"GIT_DIR": "/r/.git", "GIT_INDEX_FILE": "/r/.git/i", "HOME": "/h", "PATH": "/b"})
    assert "GIT_DIR" not in env and "GIT_INDEX_FILE" not in env and env["HOME"] == "/h"


# ── a real repository, end to end ───────────────────────────────────────────


def _git(cwd, *args):
    subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@example.com",
                    *args], cwd=cwd, check=True, capture_output=True, env=aw.git_env(os.environ))


@pytest.fixture
def repo(tmp_path):
    main = tmp_path / "main"
    main.mkdir()
    _git(main, "init", "-q", "-b", "main")
    (main / "a.txt").write_text("a\n", encoding="utf-8")
    _git(main, "add", "a.txt")
    _git(main, "commit", "-q", "-m", "a")
    _git(main, "worktree", "add", "-q", "-b", "fix/idle", str(tmp_path / "idle"))
    _git(main, "worktree", "add", "-q", "-b", "fix/dirty", str(tmp_path / "dirty"))
    (tmp_path / "dirty" / "b.txt").write_text("b\n", encoding="utf-8")
    return tmp_path


def _real_host(**kw):
    kw.setdefault("now", lambda: NOW + 365 * DAY * 50)
    kw.setdefault("cwds", lambda: [])
    kw.setdefault("prs", lambda: set())
    kw.setdefault("claims", lambda: [])
    return aw.Host(**kw)


def test_success_a_real_clean_idle_worktree_is_reported_and_a_dirty_one_kept(repo):
    rows = {pathlib.Path(w.path).name: (a, why) for w, a, why in aw.judge(str(repo / "main"), _real_host())}
    assert rows["idle"][0], rows
    assert not rows["dirty"][0] and "uncommitted" in rows["dirty"][1], rows
    assert not rows["main"][0]


def test_failure_a_real_worktree_with_an_open_pr_is_kept(repo):
    host = _real_host(prs=lambda: {"fix/idle"})
    rows = {pathlib.Path(w.path).name: a for w, a, _ in aw.judge(str(repo / "main"), host)}
    assert not rows["idle"]


def test_edge_a_real_worktree_touched_now_is_in_use(repo):
    host = _real_host(now=lambda: __import__("time").time())
    rows = {pathlib.Path(w.path).name: a for w, a, _ in aw.judge(str(repo / "main"), host)}
    assert not rows["idle"]


def test_success_the_command_exits_1_and_prints_the_remove_line_offline(repo, capsys, monkeypatch):
    monkeypatch.setattr(aw.time, "time", lambda: NOW + 365 * DAY * 50)
    assert aw.main(["--repo", str(repo / "main"), "--offline", "--claims-dir", str(repo / "none")]) == 1
    assert f"git worktree remove {repo / 'idle'}" in capsys.readouterr().out


# ── where it runs: the pre-push hook, as a warning that never refuses ───────
#
# A report nothing runs is no gate. The pre-push hook runs it on every push
# and prints what it finds; it never refuses the push (a commit's or a push's
# result depends only on what is pushed), and it says NOT CHECKED when GitHub
# could not be read. --no-retry keeps an offline push from waiting on
# gh-retry.py's retries, as for scripts/scheduled-runs.py.

HOOK = REPO / ".githooks" / "pre-push"
MARK = "# -- Abandoned worktrees on this host"


def _hook_block():
    lines = HOOK.read_text(encoding="utf-8").splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith(MARK))
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("# -- "))
    return "\n".join(lines[start:end]) + "\n"


def _run_block(tmp_path, script=None):
    """The hook's block, run in a tree whose scripts/abandoned-worktrees.py is `script`."""
    (tmp_path / "scripts").mkdir(exist_ok=True)
    if script is not None:
        (tmp_path / "scripts" / "abandoned-worktrees.py").write_text(script, encoding="utf-8")
    runner = tmp_path / "block.sh"
    # `set -eu`, as .githooks/pre-push sets it: a step that fails ends the hook there.
    runner.write_text("set -eu\nGREEN=; YELLOW=; RED=; NC=\n" + _hook_block() + "echo BLOCK-END\n", encoding="utf-8")
    # sh, as the hook's own first line runs it.
    return subprocess.run(["sh", str(runner)], cwd=tmp_path, capture_output=True, text=True, timeout=60,
                          env=aw.git_env(os.environ))


def _fake(rc, *lines):
    body = "".join(f"print({ln!r})\n" for ln in lines)
    return f"import sys\nwith open('argv.txt', 'w') as f:\n    f.write(' '.join(sys.argv[1:]))\n{body}sys.exit({rc})\n"


def test_success_the_pre_push_hook_runs_the_report():
    text = HOOK.read_text(encoding="utf-8")
    assert MARK in text and 'python3 "$ABANDONED_WORKTREES" --no-retry' in text


def test_success_the_hook_shows_none_when_nothing_is_abandoned(tmp_path):
    out = _run_block(tmp_path, _fake(0, "no abandoned worktree"))
    assert out.returncode == 0 and "abandoned worktrees: none" in out.stdout and "BLOCK-END" in out.stdout


def test_success_the_hook_warns_and_names_each_abandoned_worktree(tmp_path):
    out = _run_block(tmp_path, _fake(1, "1 abandoned worktree(s)", "  /w/a: clean", "    git worktree remove /w/a"))
    assert "WARNING" in out.stdout and "git worktree remove /w/a" in out.stdout


def test_success_the_hook_asks_without_retries(tmp_path):
    _run_block(tmp_path, _fake(0))
    assert (tmp_path / "argv.txt").read_text(encoding="utf-8") == "--no-retry"


def test_success_the_hook_passes_on_the_not_checked_line(tmp_path):
    out = _run_block(tmp_path, _fake(0, "no abandoned worktree", aw.NOT_CHECKED))
    assert aw.NOT_CHECKED in out.stdout


def test_failure_the_hook_never_refuses_a_push_with_abandoned_worktrees(tmp_path):
    out = _run_block(tmp_path, _fake(1, "1 abandoned worktree(s)"))
    assert out.returncode == 0 and "BLOCK-END" in out.stdout


def test_failure_the_hook_never_refuses_when_the_report_cannot_run(tmp_path):
    out = _run_block(tmp_path, _fake(2, "abandoned-worktrees: /x is not a git repository"))
    assert out.returncode == 0 and "BLOCK-END" in out.stdout
    assert "NOT CHECKED" in out.stdout and "is not a git repository" in out.stdout


def test_failure_the_hook_never_refuses_when_the_report_crashes(tmp_path):
    out = _run_block(tmp_path, "raise SystemExit(70)\n")
    assert out.returncode == 0 and "NOT CHECKED" in out.stdout and "BLOCK-END" in out.stdout


def test_failure_the_pre_commit_hook_does_not_run_it():
    # A commit's result depends only on the commit.
    assert "abandoned-worktrees" not in (REPO / ".githooks" / "pre-commit").read_text(encoding="utf-8")


def test_edge_a_tree_without_the_script_prints_nothing_and_passes(tmp_path):
    out = _run_block(tmp_path, None)
    assert out.returncode == 0 and out.stdout == "BLOCK-END\n", out.stdout


def test_success_an_unread_github_is_reported_as_not_checked(capsys):
    aw.report([(linked("/w/b"), False, "x")], prs_checked=False)
    assert aw.NOT_CHECKED in capsys.readouterr().out


def test_failure_a_read_github_reports_no_not_checked(capsys):
    aw.report([(linked("/w/b"), False, "x")], prs_checked=True)
    assert "NOT CHECKED" not in capsys.readouterr().out


def test_success_offline_the_command_says_not_checked(repo, capsys):
    aw.main(["--repo", str(repo / "main"), "--offline"])
    assert aw.NOT_CHECKED in capsys.readouterr().out


def test_edge_no_retry_asks_github_once_with_no_waits(monkeypatch, repo, capsys):
    seen = []

    def gh(args, *, read, delays=None, **kw):
        seen.append(delays)
        return "[]"
    monkeypatch.setattr(aw.gh_retry, "gh", gh)
    aw.main(["--repo", str(repo / "main"), "--no-retry"])
    assert seen == [()]


def test_edge_without_no_retry_the_read_may_retry(monkeypatch, repo, capsys):
    seen = []

    def gh(args, *, read, delays=None, **kw):
        seen.append((read, delays))
        return "[]"
    monkeypatch.setattr(aw.gh_retry, "gh", gh)
    aw.main(["--repo", str(repo / "main")])
    assert seen and seen[0][0] is True and seen[0][1], seen


# ── a fake host ─────────────────────────────────────────────────────────────


class FakeHost(aw.Host):
    """LISTING's worktrees: idle and detached are abandoned, main and locked are not."""

    def __init__(self):
        self.pr_reads = 0
        super().__init__(git=self._git, cwds=lambda: [], mtime=lambda p: OLD if p.endswith("HEAD") else None,
                         prs=self._prs, claims=lambda: [], now=lambda: NOW)

    def _prs(self):
        self.pr_reads += 1
        return set()

    @staticmethod
    def _git(cwd, *args):
        if args[:2] == ("worktree", "list"):
            return 0, LISTING
        if args[:1] == ("status",):
            return 0, ""
        if args[:2] == ("rev-list", "--count"):
            return 0, "0\n"
        if args[:1] == ("rev-parse",):
            return 0, f"/g{cwd}\n"
        if args[:1] == ("for-each-ref",):
            return 0, ""
        return 1, ""
