// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The delivery gates' decision logic, as pure functions over values.
//!
//! Extracted here so it can be driven with inputs the working tree cannot
//! produce. That is not tidiness — it is the fix for a specific defect.
//!
//! The first version of this logic read git and the filesystem inline. Two
//! mutations against it SURVIVED: deleting the tag-agreement check, and making
//! an empty changeset count as advertising. Both survived because this tree
//! exercises neither branch — the changeset is never empty here, and
//! `published_version` already equals the newest tag — so removing either
//! changed nothing observable. A gate whose logic can only run in one state is
//! a gate whose logic is mostly untested, and it will look healthy the whole
//! time.
//!
//! Everything here takes its inputs as arguments and touches nothing global.

// Shared test support: each test binary compiles this module independently and
// uses a different slice of it, so an item one binary does not call is dead
// code there even though another binary's tests drive it. `expect` is wrong
// here for the same reason -- it would fire in the binary that DOES use the
// item.
#![allow(dead_code)]

/// Files and directories the SECOND phase of a release touches, and nothing
/// else.
///
/// A trailing `/` means a directory and matches its children; every other
/// entry is an EXACT file path. See [`advertisement_path`] for why that
/// distinction is load-bearing.
pub const ADVERTISEMENT_PATHS: &[&str] = &[
    "website/config.toml",
    "docs/install.md",
    "website/content/",
    "website/static/",
    "CHANGELOG.md",
    LOAD_VERIFICATION_RECORD,
];

/// Where a release records that its eBPF object loaded on a real kernel.
///
/// One name, two consumers. `tests/bpf_load_verification_test.rs` refuses to
/// let `published_version` name a release with no row here, which makes this
/// file part of every phase-two commit; [`ADVERTISEMENT_PATHS`] has to agree,
/// or the flow's own correct commit is unpushable.
///
/// It did not agree on 0.5.164. The verification had run, the row was written,
/// and the push was refused because the classifier called the record ordinary
/// work. A gate and the thing that satisfies it must derive from one rule;
/// this constant is that rule.
pub const LOAD_VERIFICATION_RECORD: &str = "docs/internals/uprobe-capture.md";

/// Whether one path is an advertisement file.
///
/// The exact-vs-prefix distinction was missing from the first version, which
/// used `starts_with` for both kinds of entry. That exempted
/// `docs/install.md.bak`, `CHANGELOG.md.orig`, `website/config.toml.tmp` and
/// even `website/config.tomlx` — any file whose name merely begins with an
/// advertisement file's name. A commit carrying one of those beside real work
/// would have read as "just advertising a release" and skipped every delivery
/// gate.
#[must_use]
pub fn advertisement_path(f: &str) -> bool {
    ADVERTISEMENT_PATHS.iter().any(|p| {
        if let Some(dir) = p.strip_suffix('/') {
            // A directory matches its CHILDREN, so the next byte must be the
            // separator. Without that check `website/contentious.md` matches
            // `website/content/`.
            f.starts_with(dir) && f.as_bytes().get(dir.len()) == Some(&b'/')
        } else {
            f == *p
        }
    })
}

/// Whether a changeset is nothing but the newest tag's own advertisement.
///
/// `published` and `newest_tag` are passed in rather than read, so a caller
/// can ask the question about states this repository is not currently in.
#[must_use]
pub fn is_advertisement(
    changed: &[String],
    published: (u32, u32, u32),
    newest_tag: (u32, u32, u32),
) -> bool {
    // An empty changeset advertises nothing. Returning `true` here would
    // exempt the case where git reported nothing at all — which is the same
    // failure as treating "cannot look" as "nothing to see".
    if changed.is_empty() {
        return false;
    }
    if !changed.iter().all(|f| advertisement_path(f)) {
        return false;
    }
    // It must advertise THIS tag, not merely touch those files: a commit that
    // edits the site config while leaving it behind the newest release is
    // ordinary work wearing the release flow's clothes.
    published == newest_tag
}

/// A semantic version triple parsed from `0.5.131` or `v0.5.131`.
#[must_use]
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches('v');
    let mut it = s.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    let c = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

/// The most notifications a correctly debouncing server may send for a burst
/// of changes lasting `burst_secs`, given a debounce window of `window_secs`.
///
/// One per window, plus one for the change still pending when the burst ended.
/// That last one arrives after the burst, which is why the drain that collects
/// it must not be added to `burst_secs` — doing so inflated the ceiling while
/// the change count stopped growing, and on a slow runner the two met and the
/// test's own fixture guard fired.
#[must_use]
pub fn debounce_ceiling(burst_secs: f64, window_secs: f64) -> usize {
    (burst_secs / window_secs).ceil() as usize + 1
}

/// Files a DEPENDENCY BUMP touches, and nothing else.
///
/// Same shape as [`ADVERTISEMENT_PATHS`]: a trailing `/` is a directory, every
/// other entry is an exact file.
pub const DEPENDENCY_PATHS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "fuzz/Cargo.toml",
    "fuzz/Cargo.lock",
    "e2e/package.json",
    "e2e/package-lock.json",
    "Dockerfile",
    "bench/Dockerfile",
    ".github/workflows/",
];

/// Whether one path is a dependency-manifest file.
#[must_use]
pub fn dependency_path(f: &str) -> bool {
    DEPENDENCY_PATHS.iter().any(|p| {
        if let Some(dir) = p.strip_suffix('/') {
            f.starts_with(dir) && f.as_bytes().get(dir.len()) == Some(&b'/')
        } else {
            f == *p
        }
    })
}

/// Whether a changeset is nothing but a dependency bump.
///
/// # Why this exists
///
/// `a_p0_marked_done_is_released_or_declared` fires on any post-tag commit that
/// does not declare itself in the CHANGELOG. That is right for feature work and
/// wrong for a Dependabot bump: a lockfile update ships nothing a reader needs
/// told about, and the bot cannot write a changelog entry.
///
/// The cost was not theoretical. Six Dependabot pull requests sat unmergeable
/// against a branch protection requiring `CI success`, and the failing test was
/// this repository's own delivery gate reporting a bump as an undeclared
/// release. The gate was working exactly as written; what it lacked was a name
/// for the one kind of post-tag commit that legitimately says nothing.
///
/// Deliberately NARROW. A commit that edits `Cargo.toml` alongside `src/` is
/// not a bump, and a version bump touches the site config and the man page too,
/// so neither is exempted here.
///
/// # The one entry that is wider than its name
///
/// `.github/workflows/` is a DIRECTORY, so a workflow-only commit skips the
/// gate whether it pins a new action version or rewrites the CI logic by hand.
/// That is a decision rather than an oversight, and it is written down because
/// the list is called "dependency paths" and this entry is not only that:
/// Dependabot's `github_actions` group edits nothing else, so refusing the
/// directory would block those pull requests for the exact reason the whole
/// exemption exists. The gate asks whether USER-FACING work sits past the tag
/// undeclared, and a CI workflow ships nothing to a user.
///
/// If that trade ever stops being worth it, the narrowing is to require the
/// diff to touch only `uses:` lines — which needs the diff, not the path list,
/// and is why it is not done here.
#[must_use]
pub fn is_dependency_bump(changed: &[String]) -> bool {
    if changed.is_empty() {
        return false;
    }
    changed.iter().all(|f| dependency_path(f))
}

/// Whether a changeset is the newest tag's advertisement plus dependency
/// bumps, and nothing else.
///
/// Both siblings ask whether EVERY path is of their own kind, and the delivery
/// gate asks them about the whole diff since the tag, not commit by commit. So
/// when Dependabot merges land between a tag and its phase two, the diff holds
/// both kinds and neither predicate accepts it: the pre-push hook refused the
/// 0.5.182 advertisement for exactly that, although every path in it was
/// exempt.
///
/// Composed from the two siblings rather than restated, so it can never be
/// wider than their union: the dependency half must be non-empty, and what is
/// left must pass [`is_advertisement`] for the newest tag, which also keeps
/// that predicate's refusal of an empty rest and of a site that is behind.
/// Neither sibling changes, so the two exemptions stay distinct.
#[must_use]
pub fn is_advertisement_beside_dependency_bumps(
    changed: &[String],
    published: (u32, u32, u32),
    newest_tag: (u32, u32, u32),
) -> bool {
    let (bumps, rest): (Vec<String>, Vec<String>) =
        changed.iter().cloned().partition(|f| dependency_path(f));
    !bumps.is_empty() && is_advertisement(&rest, published, newest_tag)
}

/// The most commits past the newest tag before the delivery gate calls it a
/// stall rather than ordinary batching.
pub const MAX_UNRELEASED_COMMITS: u32 = 25;

/// Whether `commits` past the newest tag are acceptable.
///
/// Past the bound the gate's message names two remedies, and both have to be
/// ones a commit can actually deliver. Cutting the release: `cutting` is true
/// on the commit that moves the crate version past the newest tag, and that
/// commit has to be pushable, because its CI must run before the tag can be.
/// Refusing it made the gate block the one remedy it asked for. Saying why the
/// work is held: `held` is the text after a `**Held:**` line in
/// `[Unreleased]`, and a reason has to say something, so blank text or a
/// placeholder is refused.
pub fn unreleased_accumulation(
    commits: u32,
    cutting: bool,
    held: Option<&str>,
) -> Result<(), String> {
    if commits <= MAX_UNRELEASED_COMMITS || cutting {
        return Ok(());
    }
    if held.is_some_and(says_something) {
        Ok(())
    } else {
        Err(format!(
            "{commits} commits since the newest tag without a release. Cut one, or add a \
             `**Held:** <why>` line to CHANGELOG.md's [Unreleased] section saying why the \
             work is being held."
        ))
    }
}

/// Whether a stated reason says something: at least 12 letters or digits, so
/// blank text, punctuation and placeholders such as `n/a` are refused. The
/// one floor for a `**Held:**` reason and a [`INTERNAL_CHANGE_TRAILER`].
pub fn says_something(reason: &str) -> bool {
    reason.chars().filter(|c| c.is_alphanumeric()).count() >= 12
}

// ── A change no user can see (RELEASE-GATE-VS-FORMAT-RULE-6) ────────
//
// The one rule, read by the delivery gates in tests/release_delivery_test.rs
// and by tests/changelog_format_test.rs: a change that no user of a released
// artifact can see has no changelog entry, and its commit says so with a
// `Changelog-Internal: <why>` trailer. The changelog never carries a line for
// it, so a release has nothing to drop: before this rule the stand-in was a
// `Not released.` line in `[Unreleased]`, which a release that renamed the
// heading published as its release text. scripts/release-notes.py refuses a
// release text that holds one.

/// The git trailer of a commit whose change no user of a released artifact
/// can see. Its value says why, and must pass [`says_something`].
pub const INTERNAL_CHANGE_TRAILER: &str = "Changelog-Internal";

/// The start of the line that once stood in `[Unreleased]` for an
/// internal-only change. Released sections still use it for a version that
/// was never tagged; `[Unreleased]` may not.
pub const INTERIM_MARKER: &str = "Not released.";

/// One non-merge commit past the newest tag that changed a watched path, with
/// the values of its [`INTERNAL_CHANGE_TRAILER`] trailers.
pub struct PostTagCommit {
    pub id: String,
    pub reasons: Vec<String>,
}

/// The lines of one changelog section's `body` outside code fences.
fn unfenced_lines(body: &str) -> Vec<&str> {
    let mut fenced = false;
    let mut out = Vec::new();
    for line in body.lines() {
        let line = line.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if !fenced {
            out.push(line);
        }
    }
    out
}

/// Whether an `[Unreleased]` `body` holds at least one entry: a `- ` line at
/// the start of a line, outside a code fence. Headings, a `**Held:**` line
/// and an interim line are not work.
pub fn unreleased_declares_work(body: &str) -> bool {
    unfenced_lines(body).iter().any(|l| l.starts_with("- "))
}

/// The lines of an `[Unreleased]` `body` that start with [`INTERIM_MARKER`],
/// outside code fences and entries.
pub fn interim_lines(body: &str) -> Vec<String> {
    unfenced_lines(body)
        .into_iter()
        .filter(|l| l.trim_start().starts_with(INTERIM_MARKER))
        .map(str::to_string)
        .collect()
}

/// What past the newest tag no `Changelog-Internal:` trailer declares, one
/// line each: every commit in `commits` with no reason that says something,
/// then every file that is in both `changed` (the tag against the working
/// tree) and `uncommitted` (`HEAD` against the working tree), since no commit
/// carries it yet. A file `HEAD` lacks but the tag holds, as in a merge of
/// the release in progress, is in `uncommitted` only, and is not listed.
pub fn undeclared_changes(
    commits: &[PostTagCommit],
    changed: &[String],
    uncommitted: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = commits
        .iter()
        .filter(|c| !c.reasons.iter().any(|r| says_something(r)))
        .map(|c| {
            format!(
                "commit {} has no `{INTERNAL_CHANGE_TRAILER}: <why no user can see it>` trailer",
                c.id
            )
        })
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    for path in changed {
        if uncommitted.contains(path) && seen.insert(path.as_str()) {
            out.push(format!("{path} is changed and not committed"));
        }
    }
    out
}

/// Whether the change past the newest tag is declared: by an entry in
/// `[Unreleased]`, by a section for a version newer than the tag, or by a
/// `Changelog-Internal:` trailer on every commit that made it (`undeclared`
/// is what [`undeclared_changes`] listed).
pub fn change_declared(unreleased_entry: bool, newer_section: bool, undeclared: &[String]) -> bool {
    unreleased_entry || newer_section || undeclared.is_empty()
}

/// The body of `changelog`'s `[Unreleased]` section: every line after its
/// `## [Unreleased]` heading up to the next `## ` heading, joined with `\n`.
///
/// `None` when there is no such heading, which is not the same as an empty
/// section and must not read as one.
///
/// A gate that holds prose to TODAY's code reads this and nothing else of the
/// changelog. A released entry records what was true when it shipped: 0.5.156
/// said "32 Prometheus metrics", which it emitted, and a gate reading the whole
/// file demanded that sentence be rewritten the day a 33rd metric landed.
pub fn unreleased_section(changelog: &str) -> Option<String> {
    let start = changelog
        .lines()
        .position(|l| l.starts_with("## ") && l.to_ascii_lowercase().contains("[unreleased]"))?;
    let body: Vec<&str> = changelog
        .lines()
        .skip(start + 1)
        .take_while(|l| !l.starts_with("## "))
        .collect();
    Some(body.join("\n"))
}

/// The `### ` headings that one changelog section's `body` carries more than
/// once: each with its 1-based line numbers in `body`, in the order the
/// headings first appear, spelled as on the first appearance.
///
/// Two branches that each add a `### Fixed` list merge without a conflict
/// when the lists are not adjacent, and the section then has the heading
/// twice. #749's merge left that in `[Unreleased]` on 2026-11-11.
///
/// Headings compare without regard to case or to the amount of white space.
/// A line inside a fenced code block is not a heading, and neither is an
/// indented line or a heading of another level.
pub fn repeated_headings(body: &str) -> Vec<(String, Vec<usize>)> {
    let mut seen: Vec<(String, String, Vec<usize>)> = Vec::new();
    let mut fenced = false;
    for (index, line) in body.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let Some(title) = line.strip_prefix("### ") else {
            continue;
        };
        let words: Vec<&str> = title.split_whitespace().collect();
        let shown = format!("### {}", words.join(" "));
        let key = shown.to_lowercase();
        match seen.iter_mut().find(|(k, _, _)| *k == key) {
            Some((_, _, lines)) => lines.push(index + 1),
            None => seen.push((key, shown, vec![index + 1])),
        }
    }
    seen.into_iter()
        .filter(|(_, _, lines)| lines.len() > 1)
        .map(|(_, shown, lines)| (shown, lines))
        .collect()
}
