# AI policy

This file states once, for the whole project, how AI coding agents take part
in sipnab's development. sipnab follows
[No AI Slop: A Manifesto](https://www.slopmanifesto.com/).

## AI agents in this project

<!-- The project owner chose these words, so the passive voice stays. -->
<!-- vale Google.Passive = NO -->

- The maintainer sets the project's direction, its rules and its quality
  standards, and decides what is built.
- AI coding agents write code, tests and documentation, and review each
  other's work. A change is merged only when it has passed every gate below.
- The maintainer does not read every change before it reaches `main`.
- Commits, pull requests and files do not name the agent that wrote them. This
  file is the statement that agents take part in the work, for every change.

<!-- vale Google.Passive = YES -->

## Who is responsible

The maintainer listed in [MAINTAINERS.md](MAINTAINERS.md) takes full
responsibility for everything merged into `main`, whoever wrote it.

## The gates every change passes

The project's gates enforce its quality. Every change passes the same gates,
whoever wrote it:

- **A test with each change.** The reviewer checks that a change comes with a
  test that fails without it and passes with it
  ([What the reviewer checks](CONTRIBUTING.md#what-the-reviewer-checks)).
- **The pre-commit hook.** It runs the formatter check, codespell, clippy with
  warnings denied and the source gates, the tests that read the repository's
  own files, before git records a commit
  ([Git hooks](CONTRIBUTING.md#git-hooks)).
- **The commit-msg hook.** It refuses a message that names a private machine,
  account or network, or that credits an AI assistant as an author.
- **The pre-push hook.** It runs the gates only a push can run: a signature
  check and an identity check on every pushed commit, the release-delivery
  test, the yanked-version check, and the tag checks.
- **Signed commits.** Branch protection on `main` requires signed commits.
- **CI and the required checks.** CI runs the full test suite, the script
  tests, clippy for every feature set, rustdoc, Vale and codespell on the
  exact tree of the pull request. A pull request merges only when `CI success`
  and `DCO` pass and the branch is up to date with `main`
  ([What a change needs before it can merge](CONTRIBUTING.md#what-a-change-needs-before-it-can-merge)).
