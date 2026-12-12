// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The one place a test builds a `git` command (GATE-GIT-ENV-PER-FILE).
//!
//! Under `git commit` a hook runs with `GIT_DIR`, `GIT_INDEX_FILE` and
//! `GIT_WORK_TREE` exported for the repository being committed to, and every
//! child git inherits them. A test that runs `git init`, `git config` or
//! `git add` in a fixture directory then writes to THAT repository instead;
//! vcon-server's copy of the pattern rewrote its own `.git/config` on
//! 2026-10-28. The test passes when run by hand, where the variables are unset.
//!
//! Two constructors, one per intent, and nothing else in `tests/` names the
//! `git` program (`staged_inputs_gate_test`'s
//! `every_git_command_in_the_tests_is_built_by_the_shared_module` refuses one):
//!
//! * [`isolated`] — git in a directory of the test's choosing, with every
//!   exported `GIT_*` variable removed, so git finds its repository from that
//!   directory the way an ordinary invocation does. For fixtures, and for any
//!   repository the test names itself.
//! * [`project`] — a read-only question to the repository under test, with the
//!   environment inherited: under a hook, `GIT_INDEX_FILE` names the index being
//!   committed, and that index is the one a gate must read. It refuses a
//!   directory outside the work tree and a subcommand that writes, so it cannot
//!   be pointed at a fixture.
//!
//! [`program`] is the one place that names `git`; [`isolated_program`] is
//! [`isolated`] for a stand-in git a test supplies.
//!
//! "The hook's variables" has one definition, [`is_hook_git_var`]: every
//! exported variable whose name is `GIT_` followed by letters, digits or
//! underscores. `scripts/lib-git-sandbox.sh`'s `clear_git_env` unsets the same
//! set, and `staged_inputs_gate_test` runs that function to prove it.
//!
//! This file lives in a `tests/` subdirectory, so cargo does not compile it as
//! its own test binary; consumers include it with
//! `#[path = "support/git.rs"] mod git;`.

// Shared test support: each test binary uses a different part of this file.
#![allow(dead_code)]

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The subcommands [`project`] runs. Each reads the repository and writes
/// nothing a fixture could need: no `init`, `config`, `add`, `commit`, `tag`.
/// `worktree` is allowed only as `worktree list`.
pub const READ_ONLY_SUBCOMMANDS: &[&str] = &[
    "cat-file",
    "check-ignore",
    "describe",
    "diff",
    "for-each-ref",
    "log",
    // Split so `support_selftest`'s scan for direct `git ls-files` listings
    // (tests/support/tracked.rs) does not read this name as a call.
    concat!("ls-", "files"),
    "ls-tree",
    "merge-base",
    "rev-list",
    "rev-parse",
    "show",
    "show-ref",
    "status",
];

/// Whether `name` is one of the variables a hook's git environment can carry:
/// `GIT_` followed by ASCII letters, digits or underscores. The same set
/// `scripts/lib-git-sandbox.sh`'s `clear_git_env` unsets (its `sed` pattern is
/// `GIT_[A-Za-z0-9_]*` up to the `=`).
pub fn is_hook_git_var(name: &OsStr) -> bool {
    name.to_str().is_some_and(|n| {
        n.strip_prefix("GIT_")
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    })
}

/// Removes from `cmd` every name in `names` that [`is_hook_git_var`] accepts.
/// [`scrub`] passes the current environment; tests drive this one directly.
pub fn scrub_names<I>(cmd: &mut Command, names: I) -> &mut Command
where
    I: IntoIterator<Item = OsString>,
{
    for name in names {
        if is_hook_git_var(&name) {
            cmd.env_remove(name);
        }
    }
    cmd
}

/// Removes from `cmd` every hook git variable of the current environment.
///
/// For a child that is not git itself but runs git (a script under test): it
/// would hand the variables on to its own git.
pub fn scrub(cmd: &mut Command) -> &mut Command {
    scrub_names(cmd, std::env::vars_os().map(|(name, _)| name))
}

/// The `git` program: the one place in `tests/` that names it.
pub fn program() -> &'static OsStr {
    OsStr::new("git")
}

/// `git`, run in `dir`, with every hook git variable removed.
pub fn isolated(dir: impl AsRef<Path>) -> Command {
    isolated_program(program(), dir)
}

/// [`isolated`] for a git program the test names: [`program`], or a stand-in
/// a test puts in place of git to see how its caller handles a git that fails.
pub fn isolated_program(git: &OsStr, dir: impl AsRef<Path>) -> Command {
    let mut cmd = Command::new(git);
    cmd.current_dir(dir.as_ref());
    scrub(&mut cmd);
    cmd
}

/// The work tree this test binary was built from: the nearest ancestor of the
/// crate directory that holds a `.git` entry (a directory in a clone, a file in
/// a linked worktree).
pub fn project_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .find(|dir| dir.join(".git").exists())
        .unwrap_or(manifest)
        .to_path_buf()
}

/// Why [`project`] refuses `dir` and `args`, or `None` when it runs them.
///
/// `root` is the work tree; `dir` must be inside it after both are resolved
/// (a fixture under the system temporary directory is not), and `args` must
/// start with a subcommand of [`READ_ONLY_SUBCOMMANDS`], or be `worktree list`.
pub fn project_refusal(root: &Path, dir: &Path, args: &[&str]) -> Option<String> {
    let resolve = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (root, dir) = (resolve(root), resolve(dir));
    if !dir.starts_with(&root) {
        return Some(format!(
            "git::project runs in the repository under test ({}), not in {}: \
             use git::isolated for a repository of the test's own",
            root.display(),
            dir.display()
        ));
    }
    let read_only = match args {
        ["worktree", "list", ..] => true,
        [sub, ..] => READ_ONLY_SUBCOMMANDS.contains(sub),
        [] => false,
    };
    if !read_only {
        return Some(format!(
            "git::project inherits the hook's environment, so it runs only a \
             read-only subcommand ({READ_ONLY_SUBCOMMANDS:?} or `worktree list`), \
             not {args:?}: use git::isolated to change a repository"
        ));
    }
    None
}

/// `git -C <dir> <args>`, a read-only question to the repository under test,
/// with the environment inherited.
///
/// # Errors
///
/// When [`project_refusal`] refuses: `dir` outside the work tree, or a
/// subcommand that writes. Both are a test defect, refused on every run rather
/// than only under a hook.
pub fn project(dir: impl AsRef<Path>, args: &[&str]) -> Result<Command, String> {
    let dir = dir.as_ref();
    if let Some(why) = project_refusal(&project_root(), dir, args) {
        return Err(why);
    }
    let mut cmd = Command::new(program());
    cmd.arg("-C").arg(dir).args(args);
    Ok(cmd)
}
