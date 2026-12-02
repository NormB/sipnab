// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which git files the build script watches.
//!
//! Two rules, both about cost:
//!
//! 1. Watch only files that exist. Cargo treats a `rerun-if-changed` path
//!    that does not exist as changed on every build. The build script watched
//!    `.git/HEAD`, `.git/packed-refs` and `.git/<ref>`, which in a linked
//!    worktree (where `.git` is a file naming the real git directory) never
//!    exist, so every cargo command there re-ran the build script and rebuilt
//!    sipnab and all of its test binaries: 95 s for a second
//!    `cargo test --no-run` with nothing changed, measured on 2026-09-29.
//! 2. Watch only what decides the embedded commit and tag
//!    (BUILD-SCRIPT-WATCHES-SHARED-PACKED-REFS). `packed-refs` is shared by
//!    every worktree, and git rewrites it whenever any worktree deletes or
//!    updates a packed ref (`git branch -D`, `git fetch --prune`). Watching it
//!    always made one agent's ref cleanup rebuild sipnab in every other
//!    worktree: 5m32s and 5m43s in a warm detached worktree on 2026-11-27.
//!
//! These drive `build_script/git_triggers.rs`, the function `build.rs`
//! itself calls, against each layout git produces. The same rule driven by
//! real git and real cargo is in `build_rerun_worktrees_test.rs`.

type TestError = Box<dyn std::error::Error>;

#[path = "../build_script/git_triggers.rs"]
mod git_triggers;
#[path = "../src/test_prereq.rs"]
mod test_prereq;

/// A source tarball has no `.git`; CI and every clone do.
const GIT_CHECKOUT: test_prereq::Need = test_prereq::Need::Optional(
    "a source tarball has no git checkout; CI and every clone have one.",
);

use std::path::{Path, PathBuf};

const SHA_1: &str = "1111111111111111111111111111111111111111";
const SHA_2: &str = "2222222222222222222222222222222222222222";
const SHA_3: &str = "3333333333333333333333333333333333333333";
const PACKED_HEADER: &str = "# pack-refs with: peeled fully-peeled sorted \n";

fn write(path: &Path, text: &str) -> Result<(), TestError> {
    std::fs::create_dir_all(path.parent().ok_or("a parent")?)?;
    std::fs::write(path, text)?;
    Ok(())
}

/// Every watched path must exist, or cargo rebuilds on every invocation.
fn assert_all_exist(paths: &[PathBuf]) {
    let missing: Vec<&PathBuf> = paths.iter().filter(|p| !p.exists()).collect();
    assert!(
        missing.is_empty(),
        "the build script would watch paths that do not exist, so cargo \
         rebuilds sipnab on every command: {missing:?} (all: {paths:?})"
    );
}

/// A main repository plus a linked worktree on branch `feature`, the way
/// `git worktree add` lays them out. `gitdir` is what the worktree's `.git`
/// file says: absolute by default, relative under `worktree.useRelativePaths`.
fn worktree_fixture(root: &Path, relative: bool) -> Result<PathBuf, TestError> {
    let common = root.join("main/.git");
    write(&common.join("HEAD"), "ref: refs/heads/main\n")?;
    write(&common.join("refs/heads/main"), &format!("{SHA_1}\n"))?;
    write(&common.join("refs/heads/feature"), &format!("{SHA_2}\n"))?;
    let admin = common.join("worktrees/wt");
    write(&admin.join("HEAD"), "ref: refs/heads/feature\n")?;
    write(&admin.join("commondir"), "../..\n")?;
    let checkout = root.join("wt");
    let gitdir = if relative {
        "../main/.git/worktrees/wt".to_string()
    } else {
        admin.display().to_string()
    };
    write(&checkout.join(".git"), &format!("gitdir: {gitdir}\n"))?;
    Ok(checkout)
}

fn assert_worktree_triggers(root: &Path, checkout: &Path) -> Result<(), TestError> {
    let paths = git_triggers::rerun_paths(checkout, None);
    assert_all_exist(&paths);
    let canon: Vec<PathBuf> = paths
        .iter()
        .map(|p| p.canonicalize())
        .collect::<Result<_, _>>()?;
    for wanted in [
        root.join("main/.git/worktrees/wt/HEAD"),
        root.join("main/.git/refs/heads/feature"),
    ] {
        let wanted = wanted.canonicalize()?;
        assert!(
            canon.contains(&wanted),
            "a worktree build must watch {} (a commit or branch switch there \
             must re-stamp the version); it watches {paths:?}",
            wanted.display()
        );
    }
    Ok(())
}

#[test]
fn a_worktree_with_an_absolute_gitdir_watches_its_own_head_and_branch() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let checkout = worktree_fixture(tmp.path(), false)?;
    assert_worktree_triggers(tmp.path(), &checkout)?;
    Ok(())
}

#[test]
fn a_worktree_with_a_relative_gitdir_watches_its_own_head_and_branch() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let checkout = worktree_fixture(tmp.path(), true)?;
    assert_worktree_triggers(tmp.path(), &checkout)?;
    Ok(())
}

#[test]
fn a_repository_that_never_packed_its_refs_watches_no_missing_file() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let git = tmp.path().join(".git");
    write(&git.join("HEAD"), "ref: refs/heads/main\n")?;
    write(&git.join("refs/heads/main"), &format!("{SHA_1}\n"))?;
    let paths = git_triggers::rerun_paths(tmp.path(), None);
    assert_all_exist(&paths);
    for wanted in [git.join("HEAD"), git.join("refs/heads/main")] {
        assert!(
            paths.contains(&wanted),
            "must watch {}; watches {paths:?}",
            wanted.display()
        );
    }
    Ok(())
}

#[test]
fn a_tarball_build_watches_nothing() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    assert!(
        git_triggers::rerun_paths(tmp.path(), None).is_empty(),
        "a checkout without .git has nothing to watch"
    );
    Ok(())
}

/// The checkout this test runs in, whatever its layout: a worktree locally, a
/// plain clone in CI. The hook's `GIT_*` variables are removed so git
/// describes this checkout rather than the hook's idea of one.
#[test]
fn this_checkout_watches_its_head_and_nothing_missing() -> Result<(), TestError> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut git = std::process::Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
    ] {
        git.env_remove(var);
    }
    let out = git
        .args(["rev-parse", "--path-format=absolute", "--git-path", "HEAD"])
        .current_dir(repo)
        .output()?;
    let probe = if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "`git rev-parse` says this is not a git checkout: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    };
    if !test_prereq::present("git-checkout", GIT_CHECKOUT, probe) {
        return Ok(());
    }
    let head = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()).canonicalize()?;
    let paths = git_triggers::rerun_paths(repo, None);
    assert_all_exist(&paths);
    assert!(
        paths
            .iter()
            .any(|p| p.canonicalize().ok().as_deref() == Some(head.as_path())),
        "must watch this checkout's HEAD {}; watches {paths:?}",
        head.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The commit and tag rule (BUILD-SCRIPT-WATCHES-SHARED-PACKED-REFS).
// ---------------------------------------------------------------------------

/// A checkout under construction: a plain clone (`.git` a directory) or a
/// linked worktree of one. `common` holds the shared refs and `packed-refs`,
/// `own` holds this checkout's `HEAD`.
struct Repo {
    checkout: PathBuf,
    own: PathBuf,
    common: PathBuf,
}

impl Repo {
    fn new(root: &Path, worktree: bool, head: &str) -> Result<Self, TestError> {
        let root = root.canonicalize()?;
        let common = root.join("main/.git");
        write(&common.join("HEAD"), "ref: refs/heads/main\n")?;
        if !worktree {
            write(&common.join("HEAD"), &format!("{head}\n"))?;
            return Ok(Self {
                checkout: root.join("main"),
                own: common.clone(),
                common,
            });
        }
        let own = common.join("worktrees/a");
        write(&own.join("HEAD"), &format!("{head}\n"))?;
        write(&own.join("commondir"), "../..\n")?;
        let checkout = root.join("a");
        write(
            &checkout.join(".git"),
            &format!("gitdir: {}\n", own.display()),
        )?;
        Ok(Self {
            checkout,
            own,
            common,
        })
    }

    fn loose(&self, name: &str, sha: &str) -> Result<&Self, TestError> {
        write(&self.common.join(name), &format!("{sha}\n"))?;
        Ok(self)
    }

    /// Write `packed-refs` as git does: a header, `<sha> <ref>` lines, and a
    /// `^<sha>` line after an annotated tag naming the commit it points at.
    fn packed(&self, body: &str) -> Result<&Self, TestError> {
        write(
            &self.common.join("packed-refs"),
            &format!("{PACKED_HEADER}{body}"),
        )?;
        Ok(self)
    }

    fn head(&self) -> PathBuf {
        self.own.join("HEAD")
    }

    fn packed_refs(&self) -> PathBuf {
        self.common.join("packed-refs")
    }

    fn tags_dir(&self) -> PathBuf {
        self.common.join("refs/tags")
    }

    /// What the rule watches, each path in canonical form (a worktree's
    /// paths come back as `worktrees/a/../../refs/...`), so they compare
    /// with the fixture's.
    fn watched(&self, head_tag: Option<&str>) -> Vec<PathBuf> {
        let paths = git_triggers::rerun_paths(&self.checkout, head_tag);
        assert_all_exist(&paths);
        paths
            .iter()
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
            .collect()
    }
}

fn assert_watches(paths: &[PathBuf], wanted: &Path, why: &str) {
    assert!(
        paths.iter().any(|p| p == wanted),
        "must watch {} ({why}); watches {paths:?}",
        wanted.display()
    );
}

fn assert_ignores(paths: &[PathBuf], unwanted: &Path, why: &str) {
    assert!(
        !paths.iter().any(|p| p == unwanted),
        "must not watch {} ({why}); watches {paths:?}",
        unwanted.display()
    );
}

/// Packed refs of OTHER branches and remotes, as the shared sipnab
/// repository has hundreds of: any worktree's cleanup rewrites this file.
fn others_packed() -> String {
    format!(
        "{SHA_3} refs/heads/other\n{SHA_3} refs/remotes/origin/gone\n{SHA_3} refs/tags/v0.0.1\n"
    )
}

// --- loose branch ---

#[test]
fn a_worktree_on_a_loose_branch_does_not_watch_the_shared_packed_refs() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.loose("refs/heads/feature", SHA_1)?
        .packed(&others_packed())?;
    let paths = repo.watched(None);
    assert_watches(&paths, &repo.head(), "a branch switch moves HEAD");
    assert_watches(
        &paths,
        &repo.common.join("refs/heads/feature"),
        "a commit on the branch rewrites its loose ref",
    );
    assert_ignores(
        &paths,
        &repo.packed_refs(),
        "the branch is loose, so packed-refs cannot change the commit",
    );
    Ok(())
}

#[test]
fn a_plain_clone_on_a_loose_branch_does_not_watch_packed_refs() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), false, "ref: refs/heads/main")?;
    repo.loose("refs/heads/main", SHA_1)?
        .packed(&others_packed())?;
    let paths = repo.watched(None);
    assert_watches(&paths, &repo.head(), "a branch switch moves HEAD");
    assert_watches(
        &paths,
        &repo.common.join("refs/heads/main"),
        "a commit rewrites the loose ref",
    );
    assert_ignores(&paths, &repo.packed_refs(), "the branch is loose");
    Ok(())
}

#[test]
fn a_loose_ref_wins_over_a_stale_packed_entry_of_the_same_branch() -> Result<(), TestError> {
    // git reads the loose file first; the packed line is the value from before
    // the last commit and no longer counts.
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.loose("refs/heads/feature", SHA_1)?
        .packed(&format!("{SHA_2} refs/heads/feature\n{}", others_packed()))?;
    let paths = repo.watched(None);
    assert_watches(
        &paths,
        &repo.common.join("refs/heads/feature"),
        "the loose ref is what git reads",
    );
    assert_ignores(
        &paths,
        &repo.packed_refs(),
        "the packed entry is shadowed by the loose ref",
    );
    Ok(())
}

// --- packed branch ---

#[test]
fn a_worktree_on_a_packed_only_branch_watches_the_common_packed_refs() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.packed(&format!("{SHA_1} refs/heads/feature\n{}", others_packed()))?;
    let paths = repo.watched(None);
    assert_watches(&paths, &repo.head(), "a branch switch moves HEAD");
    assert_watches(
        &paths,
        &repo.packed_refs(),
        "the branch exists only in packed-refs, so that file holds the commit",
    );
    Ok(())
}

#[test]
fn a_packed_only_branch_also_watches_its_reflog() -> Result<(), TestError> {
    // A commit on a packed branch writes a NEW loose ref and leaves
    // packed-refs alone; a watch can name only files that exist, so the
    // branch's reflog, which git appends to on every move of the branch,
    // is what sees that commit.
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.packed(&format!("{SHA_1} refs/heads/feature\n"))?
        .loose("logs/refs/heads/feature", SHA_1)?;
    let paths = repo.watched(None);
    assert_watches(
        &paths,
        &repo.common.join("logs/refs/heads/feature"),
        "the next commit on the packed branch is appended there",
    );
    assert_watches(&paths, &repo.packed_refs(), "the branch is packed");
    Ok(())
}

#[test]
fn a_loose_branch_does_not_watch_its_reflog() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.loose("refs/heads/feature", SHA_1)?
        .loose("logs/refs/heads/feature", SHA_1)?;
    let paths = repo.watched(None);
    assert_ignores(
        &paths,
        &repo.common.join("logs/refs/heads/feature"),
        "the loose ref already changes on every commit",
    );
    Ok(())
}

#[test]
fn a_packed_only_branch_without_a_reflog_watches_nothing_missing() -> Result<(), TestError> {
    // core.logAllRefUpdates=false: no reflog, and no missing path watched.
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), false, "ref: refs/heads/main")?;
    repo.packed(&format!("{SHA_1} refs/heads/main\n"))?
        .loose("logs/refs/heads/other", SHA_1)?;
    let paths = repo.watched(None);
    assert_watches(&paths, &repo.packed_refs(), "the branch is packed");
    assert_ignores(
        &paths,
        &repo.common.join("logs/refs/heads/other"),
        "another branch's reflog",
    );
    Ok(())
}

#[test]
fn a_plain_clone_on_a_packed_only_branch_watches_packed_refs() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), false, "ref: refs/heads/main")?;
    repo.packed(&format!("{SHA_1} refs/heads/main\n"))?;
    let paths = repo.watched(None);
    assert_watches(&paths, &repo.packed_refs(), "the branch is packed");
    Ok(())
}

#[test]
fn a_packed_only_branch_with_a_slash_in_its_name_watches_packed_refs() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/fix/rerun")?;
    repo.packed(&format!(
        "{SHA_1} refs/heads/fix/rerun\n{}",
        others_packed()
    ))?;
    let paths = repo.watched(None);
    assert_watches(&paths, &repo.packed_refs(), "the branch is packed");
    Ok(())
}

#[test]
fn a_packed_branch_after_an_annotated_tag_line_is_still_found() -> Result<(), TestError> {
    // `^<sha>` lines peel the annotated tag above them; they name no ref.
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.packed(&format!(
        "{SHA_3} refs/tags/v0.0.2\n^{SHA_2}\n{SHA_1} refs/heads/feature\n"
    ))?;
    let paths = repo.watched(None);
    assert_watches(&paths, &repo.packed_refs(), "the branch is packed");
    Ok(())
}

// --- detached HEAD ---

#[test]
fn a_detached_worktree_watches_its_head_and_nothing_shared() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, SHA_1)?;
    repo.loose("refs/heads/main", SHA_2)?
        .packed(&others_packed())?;
    let paths = repo.watched(None);
    assert_eq!(
        paths,
        vec![repo.head()],
        "a detached HEAD holds the commit itself; no ref of any other \
         worktree can change it"
    );
    Ok(())
}

#[test]
fn a_detached_plain_clone_watches_head_alone() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), false, SHA_1)?;
    repo.loose("refs/heads/main", SHA_2)?
        .packed(&format!("{SHA_1} refs/heads/main\n"))?;
    let paths = repo.watched(None);
    assert_eq!(paths, vec![repo.head()], "a detached HEAD holds the commit");
    Ok(())
}

#[test]
fn a_head_that_is_neither_a_ref_nor_a_sha_is_watched_alone() -> Result<(), TestError> {
    // Whatever git writes there, only HEAD can say what it means next time.
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "not a ref")?;
    repo.packed(&others_packed())?;
    let paths = repo.watched(None);
    assert_eq!(
        paths,
        vec![repo.head()],
        "an unreadable HEAD is watched alone"
    );
    Ok(())
}

// --- tags (`git describe --tags --exact-match HEAD`) ---

#[test]
fn the_tags_directory_is_watched_so_a_new_tag_on_head_restamps() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, SHA_1)?;
    repo.loose("refs/tags/v0.0.9", SHA_3)?;
    let paths = repo.watched(None);
    assert_watches(
        &paths,
        &repo.tags_dir(),
        "git writes a new or moved tag as a loose file there, and cargo scans \
         a watched directory",
    );
    assert_watches(&paths, &repo.head(), "HEAD is always watched");
    Ok(())
}

#[test]
fn without_a_tags_directory_refs_is_not_watched_in_its_place() -> Result<(), TestError> {
    // git init creates refs/tags and pack-refs keeps it (checked with git
    // 2.43 on 2026-11-27). Watching `refs` instead would scan every branch
    // and remote ref of every worktree: the defect this rule removes.
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, SHA_1)?;
    repo.loose("refs/heads/main", SHA_2)?;
    let paths = repo.watched(None);
    assert_ignores(
        &paths,
        &repo.common.join("refs"),
        "refs holds every worktree's branches",
    );
    assert_eq!(paths, vec![repo.head()], "HEAD alone");
    Ok(())
}

#[test]
fn a_tag_on_head_that_is_only_packed_makes_packed_refs_watched() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, SHA_1)?;
    repo.packed(&format!("{SHA_1} refs/tags/v1.0.0\n{}", others_packed()))?;
    let paths = repo.watched(Some("v1.0.0"));
    assert_watches(
        &paths,
        &repo.packed_refs(),
        "deleting or moving a packed tag rewrites only packed-refs",
    );
    Ok(())
}

#[test]
fn a_packed_annotated_tag_on_head_makes_packed_refs_watched() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), false, SHA_1)?;
    repo.packed(&format!("{SHA_3} refs/tags/v1.0.0\n^{SHA_1}\n"))?;
    let paths = repo.watched(Some("v1.0.0"));
    assert_watches(&paths, &repo.packed_refs(), "the tag on HEAD is packed");
    Ok(())
}

#[test]
fn a_loose_tag_on_head_does_not_make_packed_refs_watched() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, SHA_1)?;
    repo.loose("refs/tags/v1.0.0", SHA_1)?
        .packed(&format!("{SHA_2} refs/tags/v1.0.0\n{}", others_packed()))?;
    let paths = repo.watched(Some("v1.0.0"));
    assert_watches(&paths, &repo.tags_dir(), "the loose tag lives there");
    assert_ignores(
        &paths,
        &repo.packed_refs(),
        "the tag is loose, and a loose tag shadows its packed entry",
    );
    Ok(())
}

#[test]
fn packed_tags_elsewhere_do_not_make_packed_refs_watched() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, SHA_1)?;
    repo.packed(&format!("{SHA_1} refs/tags/v1.0.0\n{}", others_packed()))?;
    let paths = repo.watched(None);
    assert_ignores(
        &paths,
        &repo.packed_refs(),
        "describe found no tag on HEAD, so packed-refs cannot change it \
         except by a new tag, which git writes loose",
    );
    Ok(())
}

#[test]
fn a_tag_on_head_in_a_worktree_uses_the_common_packed_refs() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.loose("refs/heads/feature", SHA_1)?
        .packed(&format!("{SHA_1} refs/tags/v2.0.0\n"))?;
    let paths = repo.watched(Some("v2.0.0"));
    assert_watches(&paths, &repo.packed_refs(), "the tag on HEAD is packed");
    assert!(
        repo.packed_refs().starts_with(&repo.common),
        "packed-refs belongs to the common git directory"
    );
    Ok(())
}

#[test]
fn packed_refs_is_listed_once_when_branch_and_tag_both_need_it() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.packed(&format!(
        "{SHA_1} refs/heads/feature\n{SHA_1} refs/tags/v2.0.0\n"
    ))?;
    let paths = repo.watched(Some("v2.0.0"));
    let count = paths.iter().filter(|p| **p == repo.packed_refs()).count();
    assert_eq!(count, 1, "packed-refs once, not twice: {paths:?}");
    Ok(())
}

#[test]
fn a_tag_on_head_without_any_packed_refs_watches_nothing_missing() -> Result<(), TestError> {
    // describe saw the tag, but no file here holds it (say, another ref
    // backend): nothing that does not exist is watched.
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, SHA_1)?;
    let paths = repo.watched(Some("v3.0.0"));
    assert_eq!(paths, vec![repo.head()], "only what exists");
    Ok(())
}

// --- unborn branch and look-alike names ---

#[test]
fn an_unborn_branch_watches_the_directory_its_first_commit_writes() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.loose("refs/heads/main", SHA_2)?
        .packed(&others_packed())?;
    let paths = repo.watched(None);
    assert_watches(
        &paths,
        &repo.common.join("refs/heads"),
        "the first commit creates refs/heads/feature there",
    );
    assert_ignores(
        &paths,
        &repo.packed_refs(),
        "git writes a new branch loose, never into packed-refs",
    );
    Ok(())
}

#[test]
fn an_unborn_nested_branch_watches_the_nearest_existing_parent() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/fix/rerun")?;
    repo.loose("refs/heads/main", SHA_2)?;
    let paths = repo.watched(None);
    assert_watches(
        &paths,
        &repo.common.join("refs/heads"),
        "refs/heads/fix does not exist yet; its parent does",
    );
    Ok(())
}

#[test]
fn an_unborn_branch_without_refs_heads_watches_nothing_above_it() -> Result<(), TestError> {
    // No refs/heads directory: the search stops there, and never watches
    // `refs` or the git directory, which every worktree's work changes.
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.loose("refs/remotes/origin/main", SHA_2)?;
    let paths = repo.watched(None);
    assert_eq!(paths, vec![repo.head()], "HEAD alone");
    Ok(())
}

#[test]
fn an_unborn_branch_of_a_plain_clone_never_watches_the_git_directory() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), false, "ref: refs/heads/main")?;
    let paths = repo.watched(None);
    assert_ignores(&paths, &repo.common, "the git directory holds objects");
    assert_eq!(paths, vec![repo.head()], "HEAD alone");
    Ok(())
}

#[test]
fn a_packed_ref_whose_name_only_starts_with_the_branch_is_not_the_branch() -> Result<(), TestError>
{
    let tmp = tempfile::tempdir()?;
    let repo = Repo::new(tmp.path(), true, "ref: refs/heads/feature")?;
    repo.loose("refs/heads/main", SHA_2)?.packed(&format!(
        "{SHA_1} refs/heads/feature-2\n{SHA_1} refs/heads/feature/x\n"
    ))?;
    let paths = repo.watched(None);
    assert_ignores(
        &paths,
        &repo.packed_refs(),
        "refs/heads/feature-2 and refs/heads/feature/x are other branches",
    );
    Ok(())
}

// --- broken layouts ---

#[test]
fn a_tarball_build_with_a_tag_watches_nothing() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    assert!(
        git_triggers::rerun_paths(tmp.path(), Some("v1.0.0")).is_empty(),
        "no .git, nothing to watch, whatever the tag"
    );
    Ok(())
}

#[test]
fn a_dot_git_file_without_a_gitdir_line_watches_nothing() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    write(&tmp.path().join(".git"), "not a gitdir line\n")?;
    assert!(
        git_triggers::rerun_paths(tmp.path(), None).is_empty(),
        "an unreadable .git file names no git directory"
    );
    Ok(())
}

#[test]
fn a_worktree_whose_git_dir_was_removed_watches_nothing_missing() -> Result<(), TestError> {
    let tmp = tempfile::tempdir()?;
    let gone = tmp.path().join("main/.git/worktrees/gone");
    write(
        &tmp.path().join("a/.git"),
        &format!("gitdir: {}\n", gone.display()),
    )?;
    let paths = git_triggers::rerun_paths(&tmp.path().join("a"), Some("v1.0.0"));
    assert_all_exist(&paths);
    assert!(paths.is_empty(), "nothing exists to watch: {paths:?}");
    Ok(())
}
