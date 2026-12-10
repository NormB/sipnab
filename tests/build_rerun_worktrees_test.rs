// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! sipnab's REAL `build.rs`, run by real cargo, in a scratch repository with
//! two worktrees (BUILD-SCRIPT-WATCHES-SHARED-PACKED-REFS).
//!
//! Every sipnab worktree shares one `packed-refs`, and git rewrites it
//! whenever any worktree deletes or updates a packed ref. The build script
//! watched it, so one agent's `git branch -D` or `git fetch --prune` re-ran
//! the build script in every other worktree and rebuilt sipnab there: 5m32s
//! and 5m43s in a warm worktree on 2026-11-27.
//!
//! Each test builds a tiny crate whose build script IS sipnab's `build.rs`
//! (`build = <path>` in its manifest), in worktree A, changes git state from
//! worktree B or A, builds again, and reads two facts:
//!
//! - whether cargo ran the build script again (`cargo build -v` prints
//!   `Running `.../build-script-build`` only when it does; a newer cargo
//!   names the binary `build_script_build`, and either counts), and
//! - what the binary embedded (`SIPNAB_GIT_COMMIT`, `SIPNAB_GIT_TAG`), so a
//!   rerun that was needed is also shown to have produced the right value.
//!
//! The unit tests of the rule itself are in `build_git_triggers_test.rs`.

#![cfg(unix)]

type TestError = Box<dyn std::error::Error>;

include!("support/timeout.rs");
include!("support/child_lifetime.rs");

use std::io::Read as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Run `cmd` in a process group of its own, with a deadline. Past the
/// deadline the whole group is killed (a cargo leaves rustc children), and
/// the group is killed after a normal exit too, so nothing outlives the test.
fn run(mut cmd: Command, wait: Duration) -> Result<(bool, String, String), TestError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let what = format!("{cmd:?}");
    let mut child = cmd.tied_to_test().spawn()?;
    let mut out = child.stdout.take().ok_or("piped stdout")?;
    let mut err = child.stderr.take().ok_or("piped stderr")?;
    let stdout = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = out.read_to_string(&mut text);
        text
    });
    let stderr = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = err.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + wait;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let group = libc::pid_t::try_from(child.id())?;
    // SAFETY: killpg(2) on the group this function created for its child;
    // it touches no memory.
    unsafe { libc::killpg(group, libc::SIGKILL) };
    let Some(status) = status else {
        let _ = child.wait();
        return Err(format!("{what} was still running after {wait:?}").into());
    };
    let stdout = stdout.join().map_err(|_| "the stdout reader panicked")?;
    let stderr = stderr.join().map_err(|_| "the stderr reader panicked")?;
    Ok((status.success(), stdout, stderr))
}

/// A command with every `GIT_*` variable this process inherited removed
/// (the pre-commit hook runs this suite with its own), and with no user or
/// system git configuration, so signing settings and hooks of the host do
/// not reach the scratch repository.
fn isolated(program: impl AsRef<std::ffi::OsStr>, dir: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.current_dir(dir);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Scratch")
        .env("GIT_AUTHOR_EMAIL", "scratch@example.com")
        .env("GIT_COMMITTER_NAME", "Scratch")
        .env("GIT_COMMITTER_EMAIL", "scratch@example.com");
    cmd
}

fn git(dir: &Path, args: &[&str]) -> Result<String, TestError> {
    let mut cmd = isolated("git", dir);
    cmd.args(args);
    let (ok, stdout, stderr) = run(cmd, test_timeout(60))?;
    assert!(ok, "git {args:?} in {} failed: {stderr}", dir.display());
    Ok(stdout.trim().to_string())
}

/// What one build of worktree A showed.
#[derive(Debug)]
struct Built {
    /// cargo ran the build script.
    reran: bool,
    /// `SIPNAB_GIT_COMMIT` as the binary embedded it.
    commit: String,
    /// `SIPNAB_GIT_TAG` as the binary embedded it.
    tag: String,
    /// What `cargo build -v` printed, for failure messages.
    cargo_log: String,
}

/// A scratch repository `main`, with worktree `a` (the one built) and
/// worktree `b` (the one whose ref changes must not reach `a`).
struct Scratch {
    _tmp: tempfile::TempDir,
    main: PathBuf,
    a: PathBuf,
    b: PathBuf,
    target: PathBuf,
}

/// How worktree A is checked out.
#[derive(Clone, Copy)]
enum ACheckout {
    /// On branch `wa`, whose ref is a loose file.
    LooseBranch,
    /// On branch `wa`, whose ref exists only in `packed-refs`.
    PackedBranch,
    /// Detached at the first commit.
    Detached,
}

const MAIN_RS: &str = "fn main() {\n    println!(\"{}|{}\", env!(\"SIPNAB_GIT_COMMIT\"), \
                       env!(\"SIPNAB_GIT_TAG\"));\n}\n";

impl Scratch {
    fn new(a_checkout: ACheckout) -> Result<Self, TestError> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().to_path_buf();
        let main = root.join("main");
        std::fs::create_dir_all(main.join("src"))?;
        git(&main, &["init", "-q", "-b", "main"])?;
        let build_rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("build.rs");
        std::fs::write(
            main.join("Cargo.toml"),
            format!(
                "[package]\nname = \"rerun-scratch\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
                 publish = false\nbuild = {:?}\n\n[workspace]\n",
                build_rs.display().to_string()
            ),
        )?;
        std::fs::write(main.join("src/main.rs"), MAIN_RS)?;
        std::fs::write(main.join(".gitignore"), "/target\n")?;
        git(&main, &["add", "."])?;
        git(&main, &["commit", "-q", "-m", "one"])?;
        git(&main, &["commit", "-q", "--allow-empty", "-m", "two"])?;
        // Branches another agent might clean up, then every ref packed, the
        // way the shared sipnab repository holds most of its refs.
        for name in ["other", "gone-1", "gone-2", "gone-3"] {
            git(&main, &["branch", name])?;
        }
        git(&main, &["pack-refs", "--all"])?;
        let a = root.join("a");
        let b = root.join("b");
        let a_str = a.to_str().ok_or("utf-8 path")?;
        let b_str = b.to_str().ok_or("utf-8 path")?;
        match a_checkout {
            ACheckout::LooseBranch => {
                git(&main, &["worktree", "add", "-q", "-b", "wa", a_str, "main"])?;
            }
            ACheckout::PackedBranch => {
                git(&main, &["worktree", "add", "-q", "-b", "wa", a_str, "main"])?;
                git(&main, &["pack-refs", "--all"])?;
            }
            ACheckout::Detached => {
                git(
                    &main,
                    &["worktree", "add", "-q", "--detach", a_str, "main~1"],
                )?;
            }
        }
        git(&main, &["worktree", "add", "-q", b_str, "other"])?;
        Ok(Self {
            target: root.join("target"),
            _tmp: tmp,
            main,
            a,
            b,
        })
    }

    /// `cargo build -v` in worktree A, then run what it built.
    fn build_a(&self) -> Result<Built, TestError> {
        let mut cargo = isolated(env!("CARGO"), &self.a);
        // Not the parent run's instrumentation or target directory.
        for var in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "LLVM_PROFILE_FILE",
            "CARGO_LLVM_COV",
            "CARGO_BUILD_TARGET_DIR",
        ] {
            cargo.env_remove(var);
        }
        // `--color never`: CI sets CARGO_TERM_COLOR=always, and the colored
        // `Running` line starts with an escape code, so a rerun was never
        // seen there (the Coverage job of #961, 2026-11-30).
        cargo.env("CARGO_TARGET_DIR", &self.target).args([
            "build",
            "-v",
            "--offline",
            "--color",
            "never",
        ]);
        let (ok, _, cargo_log) = run(cargo, test_timeout(300))?;
        assert!(ok, "cargo build in worktree A failed:\n{cargo_log}");
        let reran = cargo_log.lines().any(|line| {
            let line = line.trim();
            // Cargo 1.99 names the build script's binary `build-script-build`;
            // the nightly of December 2026 (cargo 1.102) names it
            // `build_script_build`. Both are the script running.
            line.starts_with("Running `")
                && (line.ends_with("/build-script-build`")
                    || line.ends_with("/build_script_build`"))
        });
        let bin = self.target.join("debug/rerun-scratch");
        let (ok, stdout, stderr) = run(Command::new(&bin), test_timeout(60))?;
        assert!(ok, "{} failed: {stderr}", bin.display());
        let (commit, tag) = stdout
            .trim()
            .split_once('|')
            .ok_or_else(|| format!("unexpected output {stdout:?}"))?;
        Ok(Built {
            reran,
            commit: commit.to_string(),
            tag: tag.to_string(),
            cargo_log,
        })
    }

    /// The first build, which must run the build script, and the commit it
    /// must embed.
    fn first_build(&self) -> Result<Built, TestError> {
        let built = self.build_a()?;
        assert!(
            built.reran,
            "the first build runs the build script; cargo said:\n{}",
            built.cargo_log
        );
        let head = git(&self.a, &["rev-parse", "--short=8", "HEAD"])?;
        assert_eq!(built.commit, head, "the first build embeds A's commit");
        Ok(built)
    }

    fn short_head(&self, dir: &Path) -> Result<String, TestError> {
        git(dir, &["rev-parse", "--short=8", "HEAD"])
    }
}

fn assert_no_rerun(scratch: &Scratch, change: &str) -> Result<(), TestError> {
    let before = scratch.short_head(&scratch.a)?;
    let built = scratch.build_a()?;
    assert!(
        !built.reran,
        "{change} in worktree B re-ran worktree A's build script, which \
         rebuilds sipnab there for minutes: {built:?}"
    );
    assert_eq!(built.commit, before, "A's commit did not change");
    Ok(())
}

// --- B's ref cleanup does not rebuild A ---

#[test]
fn a_rebuild_with_nothing_changed_does_not_rerun_the_build_script() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::LooseBranch)?;
    scratch.first_build()?;
    assert_no_rerun(&scratch, "nothing")
}

#[test]
fn deleting_a_packed_branch_in_b_does_not_rerun_a_on_a_loose_branch() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::LooseBranch)?;
    scratch.first_build()?;
    git(&scratch.b, &["branch", "-q", "-D", "gone-1"])?;
    assert_no_rerun(&scratch, "`git branch -D` of a packed branch")
}

#[test]
fn deleting_a_packed_branch_in_b_does_not_rerun_a_detached() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::Detached)?;
    scratch.first_build()?;
    git(&scratch.b, &["branch", "-q", "-D", "gone-2"])?;
    assert_no_rerun(&scratch, "`git branch -D` of a packed branch")
}

#[test]
fn a_fetch_prune_in_b_does_not_rerun_a() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::LooseBranch)?;
    // An upstream with two branches; B fetches them (packed by pack-refs, as
    // a long-lived clone's remote refs are), then upstream deletes one and B
    // prunes it.
    let upstream = scratch.main.with_file_name("upstream.git");
    let upstream_str = upstream.to_str().ok_or("utf-8 path")?;
    git(&scratch.main, &["clone", "-q", "--bare", ".", upstream_str])?;
    git(&scratch.main, &["remote", "add", "origin", upstream_str])?;
    git(&scratch.b, &["fetch", "-q", "origin"])?;
    // Only the remote refs: `--all` would pack A's loose branch too.
    git(&scratch.b, &["pack-refs", "--include", "refs/remotes/*"])?;
    scratch.first_build()?;
    git(&upstream, &["branch", "-q", "-D", "gone-3"])?;
    git(&scratch.b, &["fetch", "-q", "--prune", "origin"])?;
    let left = git(&scratch.b, &["branch", "-r"])?;
    assert!(
        !left.contains("origin/gone-3"),
        "the prune removed origin/gone-3: {left}"
    );
    assert_no_rerun(&scratch, "`git fetch --prune`")
}

#[test]
fn a_commit_in_b_on_its_own_branch_does_not_rerun_a() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::LooseBranch)?;
    scratch.first_build()?;
    git(&scratch.b, &["commit", "-q", "--allow-empty", "-m", "b"])?;
    assert_no_rerun(&scratch, "a commit on B's own branch")
}

#[test]
fn packing_every_ref_in_b_does_not_rerun_a_detached() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::Detached)?;
    git(&scratch.b, &["branch", "loose-in-b"])?;
    scratch.first_build()?;
    git(&scratch.b, &["pack-refs", "--all"])?;
    assert_no_rerun(&scratch, "`git pack-refs --all`")
}

// --- A's own commit does rebuild A ---

#[test]
fn a_commit_in_a_on_a_loose_branch_reruns_and_embeds_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::LooseBranch)?;
    let first = scratch.first_build()?;
    git(&scratch.a, &["commit", "-q", "--allow-empty", "-m", "a"])?;
    let built = scratch.build_a()?;
    assert!(built.reran, "a commit in A must re-run its build script");
    assert_eq!(built.commit, scratch.short_head(&scratch.a)?, "new commit");
    assert_ne!(built.commit, first.commit, "the embedded commit moved");
    Ok(())
}

#[test]
fn a_commit_in_a_on_a_packed_branch_reruns_and_embeds_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::PackedBranch)?;
    let first = scratch.first_build()?;
    git(&scratch.a, &["commit", "-q", "--allow-empty", "-m", "a"])?;
    let built = scratch.build_a()?;
    assert!(built.reran, "a commit in A must re-run its build script");
    assert_eq!(built.commit, scratch.short_head(&scratch.a)?, "new commit");
    assert_ne!(built.commit, first.commit, "the embedded commit moved");
    Ok(())
}

#[test]
fn a_packed_branch_of_a_moved_from_b_reruns_a_and_embeds_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::PackedBranch)?;
    let first = scratch.first_build()?;
    git(&scratch.b, &["update-ref", "refs/heads/wa", "main~1"])?;
    let built = scratch.build_a()?;
    assert!(
        built.reran,
        "A's branch moved, so A's build script must re-run"
    );
    assert_ne!(built.commit, first.commit, "the embedded commit moved");
    assert_eq!(built.commit, scratch.short_head(&scratch.a)?, "new commit");
    Ok(())
}

#[test]
fn moving_a_detached_head_reruns_and_embeds_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::Detached)?;
    let first = scratch.first_build()?;
    git(&scratch.a, &["checkout", "-q", "--detach", "main"])?;
    let built = scratch.build_a()?;
    assert!(
        built.reran,
        "a moved detached HEAD must re-run the build script"
    );
    assert_eq!(built.commit, scratch.short_head(&scratch.a)?, "new commit");
    assert_ne!(built.commit, first.commit, "the embedded commit moved");
    Ok(())
}

#[test]
fn a_branch_moved_by_reset_in_a_reruns_and_embeds_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::LooseBranch)?;
    let first = scratch.first_build()?;
    git(&scratch.a, &["reset", "-q", "--hard", "main~1"])?;
    let built = scratch.build_a()?;
    assert!(built.reran, "a moved branch must re-run the build script");
    assert_ne!(built.commit, first.commit, "the embedded commit moved");
    assert_eq!(built.commit, scratch.short_head(&scratch.a)?, "new commit");
    Ok(())
}

// --- a tag on A's commit (`git describe --tags --exact-match`) ---

#[test]
fn a_new_tag_on_a_head_made_in_b_reruns_and_embeds_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::LooseBranch)?;
    let first = scratch.first_build()?;
    assert_eq!(first.tag, "", "no tag on A's commit yet");
    git(&scratch.b, &["tag", "v9.0.0", "wa"])?;
    let built = scratch.build_a()?;
    assert!(
        built.reran,
        "a new tag on A's commit must re-run the build script"
    );
    assert_eq!(built.tag, "v9.0.0", "the tag is embedded");
    Ok(())
}

#[test]
fn a_new_annotated_tag_on_a_detached_head_reruns_and_embeds_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::Detached)?;
    scratch.first_build()?;
    git(
        &scratch.b,
        &["tag", "-a", "-m", "release", "v9.1.0", "main~1"],
    )?;
    let built = scratch.build_a()?;
    assert!(
        built.reran,
        "a new tag on A's commit must re-run the build script"
    );
    assert_eq!(built.tag, "v9.1.0", "the tag is embedded");
    Ok(())
}

#[test]
fn a_loose_tag_moved_off_a_head_reruns_and_drops_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::LooseBranch)?;
    git(&scratch.b, &["tag", "v9.2.0", "wa"])?;
    let first = scratch.first_build()?;
    assert_eq!(first.tag, "v9.2.0", "the tag on A's commit is embedded");
    git(&scratch.b, &["tag", "-f", "v9.2.0", "main~1"])?;
    let built = scratch.build_a()?;
    assert!(
        built.reran,
        "a tag moved off A's commit must re-run the script"
    );
    assert_eq!(built.tag, "", "the moved tag is no longer embedded");
    Ok(())
}

#[test]
fn a_packed_tag_deleted_in_b_reruns_a_and_drops_it() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::Detached)?;
    git(&scratch.b, &["tag", "v9.3.0", "main~1"])?;
    git(&scratch.b, &["pack-refs", "--all"])?;
    let first = scratch.first_build()?;
    assert_eq!(
        first.tag, "v9.3.0",
        "the packed tag on A's commit is embedded"
    );
    git(&scratch.b, &["tag", "-d", "v9.3.0"])?;
    let built = scratch.build_a()?;
    assert!(
        built.reran,
        "a deleted packed tag must re-run the build script"
    );
    assert_eq!(built.tag, "", "the deleted tag is no longer embedded");
    Ok(())
}

/// git's own `tag -d` also creates and removes a lock file in `refs/tags`,
/// which the directory watch sees (git 2.43, 2026-11-30). A writer that
/// rewrites `packed-refs` alone (another tool, or a hand edit) touches only
/// that file, and the tag on HEAD lives there: this is the case the
/// `packed-refs` watch for a packed tag on HEAD exists for.
#[test]
fn a_packed_tag_removed_by_rewriting_packed_refs_alone_reruns_a() -> Result<(), TestError> {
    let scratch = Scratch::new(ACheckout::Detached)?;
    git(&scratch.b, &["tag", "v9.5.0", "main~1"])?;
    git(&scratch.b, &["pack-refs", "--all"])?;
    let first = scratch.first_build()?;
    assert_eq!(
        first.tag, "v9.5.0",
        "the packed tag on A's commit is embedded"
    );
    let packed = scratch.main.join(".git/packed-refs");
    let text = std::fs::read_to_string(&packed)?;
    let kept: String = text
        .lines()
        .filter(|line| !line.ends_with(" refs/tags/v9.5.0"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_ne!(kept, text, "the tag's line was in packed-refs");
    // Write beside it and rename over it, as git does.
    let next = scratch.main.join(".git/packed-refs.new");
    std::fs::write(&next, kept)?;
    std::fs::rename(&next, &packed)?;
    let built = scratch.build_a()?;
    assert!(built.reran, "the tag on A's commit is gone; A must re-run");
    assert_eq!(built.tag, "", "the removed tag is no longer embedded");
    Ok(())
}

#[test]
fn a_packed_tag_moved_off_a_head_in_b_reruns_a_and_drops_it() -> Result<(), TestError> {
    // Tag and branch both packed: A's commit is held only in packed-refs.
    let scratch = Scratch::new(ACheckout::PackedBranch)?;
    git(&scratch.b, &["tag", "v9.4.0", "wa"])?;
    git(&scratch.b, &["pack-refs", "--all"])?;
    let first = scratch.first_build()?;
    assert_eq!(
        first.tag, "v9.4.0",
        "the packed tag on A's commit is embedded"
    );
    git(&scratch.b, &["tag", "-f", "v9.4.0", "main~1"])?;
    let built = scratch.build_a()?;
    assert!(
        built.reran,
        "a moved packed tag must re-run the build script"
    );
    assert_eq!(built.tag, "", "the moved tag is no longer embedded");
    Ok(())
}
