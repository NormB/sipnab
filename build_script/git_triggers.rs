// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which git files the build script watches, as a function of the checkout.
//!
//! Shared by `build.rs` and `tests/build_git_triggers_test.rs` through
//! `#[path]`, so the rule the build uses is the rule the test drives.

use std::path::{Path, PathBuf};

/// The files whose change can change what `build.rs` embeds: the commit of
/// this checkout's `HEAD` and the tag on it (`git describe --tags
/// --exact-match HEAD`, passed in as `head_tag`). For
/// `cargo:rerun-if-changed`.
///
/// - `HEAD` itself, always: a branch switch, or a detached `HEAD` moving.
/// - The branch `HEAD` names, where git keeps it: its loose ref file when
///   there is one, otherwise `packed-refs` when the branch is listed there,
///   together with the branch's reflog (`logs/refs/heads/<branch>`). The
///   reflog is what sees the next commit: that commit writes a NEW loose
///   ref, which no watch can name before it exists, and leaves
///   `packed-refs` alone. A branch with no commit yet has neither; the
///   nearest existing directory its first commit writes into stands in
///   (inside `refs/heads`, never above it).
/// - `refs/tags`, a directory (cargo scans it): git writes a new or moved
///   tag there as a loose file, so a tag put on this commit re-stamps it.
/// - `packed-refs` also when the tag on `HEAD` has no loose file, since
///   deleting or moving a packed tag rewrites only that file.
///
/// `packed-refs` is NOT watched otherwise. Every worktree shares it, and git
/// rewrites it whenever any worktree deletes or updates a packed ref
/// (`git branch -D`, `git fetch --prune`); watching it always re-ran this
/// script, and rebuilt sipnab, in every worktree after another one's cleanup
/// (BUILD-SCRIPT-WATCHES-SHARED-PACKED-REFS, 5m32s and 5m43s measured on
/// 2026-11-27). Nothing is lost: a branch that moves from loose to packed
/// deletes its loose file, which is watched, and the next run watches
/// `packed-refs`. Without a reflog (`core.logAllRefUpdates=false`) a commit
/// on a packed-only branch is not seen until the next change to a watched
/// file; git's default keeps reflogs in every non-bare repository.
///
/// Only paths that exist are returned: cargo counts a missing path as
/// changed on every build, which re-ran this script and rebuilt the crate
/// each time. Empty when there is no git metadata (building from a published
/// tarball).
///
/// In a linked worktree `.git` is a file (`gitdir: <path>`) naming the
/// worktree's own git directory, which holds `HEAD`; that directory's
/// `commondir` names the shared one, which holds the refs.
pub fn rerun_paths(checkout: &Path, head_tag: Option<&str>) -> Vec<PathBuf> {
    let Some(git_dir) = git_dir(checkout) else {
        return Vec::new();
    };
    let common_dir = match std::fs::read_to_string(git_dir.join("commondir")) {
        Ok(rel) => git_dir.join(rel.trim()),
        Err(_) => git_dir.clone(),
    };
    let packed_refs = common_dir.join("packed-refs");
    let packed = std::fs::read_to_string(&packed_refs).unwrap_or_default();
    let mut paths = vec![git_dir.join("HEAD")];
    let mut watch_packed = false;

    let head = std::fs::read_to_string(git_dir.join("HEAD")).unwrap_or_default();
    if let Some(branch) = head.strip_prefix("ref:").map(str::trim) {
        let loose = common_dir.join(branch);
        if loose.is_file() {
            paths.push(loose);
        } else if is_packed(&packed, branch) {
            watch_packed = true;
            paths.push(common_dir.join("logs").join(branch));
        } else if let Some(dir) = nearest_existing_parent(&common_dir, branch) {
            paths.push(dir);
        }
    }

    let tags = common_dir.join("refs/tags");
    if tags.is_dir() {
        paths.push(tags);
    }
    if let Some(tag) = head_tag {
        let name = format!("refs/tags/{tag}");
        if !common_dir.join(&name).is_file() {
            watch_packed = true;
        }
    }

    if watch_packed {
        paths.push(packed_refs);
    }
    paths.retain(|p| p.exists());
    paths
}

/// Whether `packed-refs` text lists `name` as a ref. Ref lines are
/// `<sha> <ref>`. The `# pack-refs with: ...` header and the `^<sha>` lines
/// that peel an annotated tag never equal a ref name, so they need no rule.
fn is_packed(packed: &str, name: &str) -> bool {
    packed
        .lines()
        .filter_map(|line| line.split_once(' '))
        .any(|(_, r)| r.trim_end() == name)
}

/// For a branch with no commit yet, the deepest directory that exists on the
/// way to its loose ref file, but no higher than `refs/heads`: a watch on
/// `refs` or the git directory would see every worktree's refs again.
fn nearest_existing_parent(common_dir: &Path, branch: &str) -> Option<PathBuf> {
    let floor = common_dir.join("refs/heads");
    let mut dir = common_dir.join(branch).parent()?.to_path_buf();
    while dir.starts_with(&floor) {
        if dir.is_dir() {
            return Some(dir);
        }
        dir = dir.parent()?.to_path_buf();
    }
    None
}

/// The checkout's git directory: `.git` itself, or where a worktree's `.git`
/// file points (relative paths are relative to the checkout).
fn git_dir(checkout: &Path) -> Option<PathBuf> {
    let dot_git = checkout.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    let text = std::fs::read_to_string(&dot_git).ok()?;
    let target = text.trim().strip_prefix("gitdir:")?.trim();
    Some(checkout.join(target))
}
