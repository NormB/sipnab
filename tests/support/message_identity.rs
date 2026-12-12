// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The private-identity rules for one commit message or pull request
//! description: the one place they are written.
//!
//! Two crates compile this file. tests/private_identity_test.rs includes it,
//! and uses the same `rule` predicates to scan the tracked files.
//! crates/sipnab-message-check includes it for the binary that
//! scripts/check-message-identity.sh runs on every commit message. That
//! binary needs only `regex`, so a message check never builds sipnab
//! (COMMIT-MSG-HOOK-BUILDS-CARGO: the check used to run an `#[ignore]`d test
//! of tests/private_identity_test.rs, and an integration test links the whole
//! library).
//!
//! Both crates include tests/support/ai_attribution.rs as `ai_attribution` at
//! their root, which `rule::ai_attribution` reads.

use std::path::{Path, PathBuf};
use std::process::Command;

// The crate that includes this file names tests/support/git.rs as `git` at
// its root (`mod git;`, or `use tracked::git;` when it includes
// tests/support/tracked.rs): one file loaded as two modules is refused by
// clippy.
use crate::git;

// The one rule for a process started from tests/ (TEST-CHILD-ORPHAN,
// tests/child_lifetime_test.rs): `git interpret-trailers` ends with the
// thread that started it, which waits for it in both crates.
include!("child_lifetime.rs");

/// An error of the message check: what could not be read or run.
pub type CheckError = Box<dyn std::error::Error>;

/// The repository root the binary was told (`--root`), read by
/// [`repo_root`].
pub static REPO_ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// The repository whose scripts/check-dco.py holds the DCO noreply pattern.
///
/// [`REPO_ROOT`] when it is set; otherwise the nearest directory at or above
/// the compiling crate's manifest that holds that script (the repository root
/// for the test crate, two levels up for crates/sipnab-message-check).
pub fn repo_root() -> PathBuf {
    if let Some(root) = REPO_ROOT.get() {
        return root.clone();
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .find(|p| p.join(rule::DCO_SCRIPT).is_file())
        .unwrap_or(manifest)
        .to_path_buf()
}

/// A match that does not fire inside a longer word.
pub fn word(line: &str, needle: &str) -> bool {
    let bytes = line.as_bytes();
    let boundary =
        |c: Option<&u8>| !matches!(c, Some(b) if b.is_ascii_alphanumeric() || *b == b'_');
    line.match_indices(needle).any(|(i, _)| {
        boundary(bytes.get(i.wrapping_sub(1)).filter(|_| i > 0))
            && boundary(bytes.get(i + needle.len()))
    })
}

// -- The rules, as predicates the controls can exercise ---------------
//
// Extracted so a test can hand each rule a line and check the verdict. A rule
// that only ever runs over the tree can be proven clean and never proven to
// work: the tree is clean, so every rule passes -- including one that returns
// `false` unconditionally.

pub mod rule {
    use super::word;

    /// A. The aarch64 development host, in both spellings.
    pub fn lab_host(line: &str) -> bool {
        word(line, "thor-02") || word(line, "thor02")
    }

    /// A. A bare lowercase `thor` is the box; `Thor` is the board.
    pub fn bare_host(line: &str) -> bool {
        word(line, "thor") && !line.contains("Thor")
    }

    /// B. The lab's VMs, containers and the host under them.
    pub const LAB_MACHINES: &[&str] = &["opensips-1", "nas2", "miner1", "norm2"];

    pub fn lab_machine(line: &str) -> bool {
        LAB_MACHINES.iter().any(|m| word(line, m))
    }

    /// C. The lab's DNS domain.
    pub fn private_domain(line: &str) -> bool {
        line.contains("goes.com")
    }

    /// D. The lab's LAN, `10.0.0.0/24`.
    ///
    /// Not RFC 1918 as a class: `10.0.2.15` is QEMU's default guest address and
    /// belongs in sample output.
    pub fn lab_address(line: &str) -> bool {
        line.split("10.0.0.")
            .skip(1)
            .any(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
    }

    /// E. Accounts on the machines this project is developed on.
    pub const PRIVATE_ACCOUNTS: &[&str] = &["gator"];

    /// E. Where a home directory lives, on the systems this is developed on.
    ///
    /// Lowercase, because [`account_path`] matches against a lowercased line:
    /// `corpus_path` hands it one, and `/Users` is the macOS spelling.
    pub const HOME_ROOTS: &[&str] = &["/home", "/users", "/var/home", "/export/home"];

    /// E. A path under a real account's home directory.
    ///
    /// The rule is the ACCOUNT, not the shape: `/home/user/capture.pcap` in a
    /// synopsis is a placeholder every reader substitutes.
    ///
    /// It used to be the account under ONE root. `/home/{a}` was the only form
    /// this matched, so `E1` reported the tree clean while three occurrences
    /// under two other roots sat in it -- `/Users/<account>` in
    /// `scripts/fix-line-anchors.py` and `scripts/fix-tables.py`, and
    /// `~<account>` in `docs/design/backlog.md`. Every one names the account
    /// exactly as loudly as the form that was banned.
    ///
    /// Enumerating roots cannot be the whole answer -- a fifth will appear --
    /// which is why `two_part_reference_test::
    /// no_tracked_file_names_a_private_account_outside_the_gate_that_bans_it`
    /// exists beside it and matches the NAME at a word boundary with no path
    /// shape at all. That one is the superset and cannot be slipped past by
    /// inventing a prefix; this one keeps the specific, actionable message
    /// about paths, which is the form that actually gets pasted in.
    pub fn account_path(line: &str) -> bool {
        let low = line.to_ascii_lowercase();
        PRIVATE_ACCOUNTS.iter().any(|a| {
            HOME_ROOTS
                .iter()
                .any(|r| ends_a_name(&low, &format!("{r}/{a}")))
                || ends_a_name(&low, &format!("~{a}"))
        })
    }

    /// `needle` occurs in `hay` and is not the start of a longer name.
    ///
    /// Without the trailing boundary the tilde form matches any LONGER
    /// account name that starts the same way, and the rule then accuses a
    /// different account -- the shape of false positive that gets a gate
    /// suppressed.
    fn ends_a_name(hay: &str, needle: &str) -> bool {
        let bytes = hay.as_bytes();
        hay.match_indices(needle).any(|(i, _)| {
            !matches!(bytes.get(i + needle.len()), Some(c) if c.is_ascii_alphanumeric() || *c == b'_')
        })
    }

    /// E. The location of a private capture corpus.
    pub fn corpus_path(line: &str) -> bool {
        let l = line.to_ascii_lowercase();
        (l.contains("/pcaps") || l.contains("/captures/")) && account_path(&l)
    }

    /// F. A transcript or editor artefact, by filename.
    pub fn transcript_file(rel: &str) -> bool {
        rel.ends_with(".log")
            || rel.ends_with(".bak")
            || rel.ends_with(".orig")
            || rel.ends_with(".rej")
            || rel.ends_with(".swp")
            || rel.ends_with('~')
    }

    /// G. Top-level domains that resolve, so an address at one reaches somebody.
    ///
    /// The rule runs this way round on purpose. RFC 2606 reserves `.test`,
    /// `.example`, `.invalid` and `.localhost` precisely so a document can
    /// carry an address that cannot reach anyone, and a SIP `Call-ID` like
    /// `call-NNNN@sipnab.bench` is not a mailbox at all. Listing the domains
    /// that DO resolve keeps both out without an allowlist that grows one
    /// fixture at a time.
    pub const REAL_TLDS: &[&str] = &[
        "com", "net", "org", "io", "dev", "edu", "gov", "mil", "info", "biz", "co", "uk", "de",
        "fr", "nl", "eu", "ca", "au", "jp", "cn", "ru", "ch", "se", "no", "it", "es", "us",
    ];

    /// G. Identities that are published on purpose.
    pub const PUBLISHED_IDENTITIES: &[&str] = &[
        "n.brandinger@gmail.com",
        "noreply@github.com",
        "security@sipnab.com",
    ];

    /// G. Is this address one that reaches a real mailbox?
    pub fn live_address(addr: &str) -> bool {
        let low = addr.to_ascii_lowercase();
        let domain = low.split('@').nth(1).unwrap_or_default().to_string();
        let tld = domain.rsplit('.').next().unwrap_or_default();
        let reserved = ["example.com", "example.org", "example.net"]
            .iter()
            .any(|e| domain == *e || domain.ends_with(&format!(".{e}")));
        !PUBLISHED_IDENTITIES.contains(&low.as_str()) && !reserved && REAL_TLDS.contains(&tld)
    }

    /// G and I. An email address as a commit message can carry one.
    ///
    /// Wider than G1's pattern over the tracked files in one way: the local
    /// part may hold `[` and `]`, as a GitHub bot's alias does
    /// (`49699333+dependabot[bot]@users.noreply.github.com`). G1's pattern
    /// cannot start a match at `]@`, so it would also pass `x]@real-company.com`.
    /// The domain ends in a label of letters, so a version pin such as
    /// `serde@1.0.200` is not an address.
    pub const MESSAGE_ADDRESS: &str =
        r#"[^\s<>()"',;:@]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"#;

    /// G and I. The script that holds GitHub's noreply rule, `_NOREPLY`.
    pub const DCO_SCRIPT: &str = "scripts/check-dco.py";

    /// G and I. The `_NOREPLY` pattern of `source`, the text of
    /// [`DCO_SCRIPT`], anchored and without case, as a Rust pattern.
    ///
    /// The definition is read only in the form the script writes it: the
    /// `_NOREPLY = re.compile(` line, the raw string alone on the next line,
    /// then `re.IGNORECASE,`. Any other form gives `None`, and with no rule no
    /// address is an alias, so a noreply sign-off is refused and the tests
    /// that pass one fail by name (i_e28).
    pub fn dco_noreply_pattern(source: &str) -> Option<String> {
        let mut lines = source
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != "_NOREPLY = re.compile(");
        lines.next()?;
        let raw = lines.next()?.strip_prefix("r\"")?.strip_suffix("\",")?;
        (lines.next()? == "re.IGNORECASE,").then(|| format!("(?i)^(?:{raw})$"))
    }

    /// G and I. The noreply rule, read from [`DCO_SCRIPT`]; `None` when it
    /// cannot be read or does not compile.
    pub fn noreply() -> Option<&'static regex::Regex> {
        static RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
        RE.get_or_init(|| {
            let source = std::fs::read_to_string(super::repo_root().join(DCO_SCRIPT)).ok()?;
            regex::Regex::new(&dco_noreply_pattern(&source)?).ok()
        })
        .as_ref()
    }

    /// G and I. Addresses of GitHub's own services, which name no person:
    /// Dependabot signs its commits `Signed-off-by: dependabot[bot]
    /// <support@github.com>`. Exact addresses only.
    pub const GITHUB_SERVICE_ADDRESSES: &[&str] = &["support@github.com"];

    /// G. The published identities a message body may name. The maintainer's
    /// address, published in `Cargo.toml`, is not one: in a commit it belongs
    /// only in the author and committer fields.
    pub const MESSAGE_IDENTITIES: &[&str] = &["noreply@github.com", "security@sipnab.com"];

    /// The compiled `pattern`, or `None` if it does not compile. Every caller
    /// fails closed on `None`: a rule that cannot read a line refuses it.
    /// i_e22 compiles both patterns, so a broken one fails the suite.
    fn compiled(
        pattern: &'static str,
        cell: &'static std::sync::OnceLock<Option<regex::Regex>>,
    ) -> Option<&'static regex::Regex> {
        cell.get_or_init(|| regex::Regex::new(pattern).ok())
            .as_ref()
    }

    /// G and I. Every address in `text`, or `None` when the pattern does not
    /// compile.
    pub fn addresses(text: &str) -> Option<Vec<&str>> {
        static RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
        Some(
            compiled(MESSAGE_ADDRESS, &RE)?
                .find_iter(text)
                .map(|m| m.as_str())
                .collect(),
        )
    }

    /// I. Is this an address a trailer may name: GitHub's alias for an
    /// account, or one of GitHub's service addresses?
    pub fn names_no_person(addr: &str) -> bool {
        noreply().is_some_and(|re| re.is_match(addr))
            || GITHUB_SERVICE_ADDRESSES.contains(&addr.to_ascii_lowercase().as_str())
    }

    /// G in a message: a line that names an address at a domain somebody
    /// owns, other than GitHub's and the project's published ones.
    pub fn message_address(line: &str) -> bool {
        names_a_mailbox(addresses(line))
    }

    /// G, over the addresses one line holds; `None`, a pattern that did not
    /// compile, refuses the line.
    pub fn names_a_mailbox(found: Option<Vec<&str>>) -> bool {
        let Some(found) = found else {
            return true;
        };
        found.iter().any(|a| {
            let low = a.to_ascii_lowercase();
            !names_no_person(&low)
                && !MESSAGE_IDENTITIES.contains(&low.as_str())
                && (live_address(&low) || PUBLISHED_IDENTITIES.contains(&low.as_str()))
        })
    }

    /// I. A trailer, as git unfolds it, that names any address other than
    /// one that names no person.
    pub fn trailer_address(trailer: &str) -> bool {
        names_an_address(addresses(trailer))
    }

    /// I, over the addresses one trailer holds; `None`, a pattern that did
    /// not compile, refuses the trailer.
    pub fn names_an_address(found: Option<Vec<&str>>) -> bool {
        found.is_none_or(|found| found.iter().any(|a| !names_no_person(a)))
    }

    /// [`compiled`], for the test that a broken pattern gives `None`.
    pub fn compiles(pattern: &'static str) -> bool {
        static RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
        compiled(pattern, &RE).is_some()
    }

    /// H. A line that credits an AI assistant as an author of the work.
    ///
    /// The shared detector, `tests/support/ai_attribution.rs`: a credit
    /// trailer naming any AI assistant (behind a leading `#` too), a
    /// "generated with" or "generated by" line naming one, the vendor's
    /// noreply address, a session trailer or a session-console link. This
    /// copy used to name Claude and Anthropic only. A bare product name is
    /// not one of them: Claude Code and Claude Desktop are MCP clients the
    /// MCP documentation has to name.
    pub fn ai_attribution(line: &str) -> bool {
        crate::ai_attribution::is_ai_attribution_line(line)
    }
}

/// What to write instead, per class. Named in the failure and checked by it.
pub mod guidance {
    pub const HOST: &str = "Name what the machine IS -- `the aarch64 self-hosted runner`, \
                            `Jetson AGX Thor, 14 cores` -- never which box it was.";
    pub const MACHINE: &str = "Name the role: `the x86_64 OpenSIPS VM`, `the aarch64 host`.";
    pub const DOMAIN: &str = "RFC 2606 reserves example.com for exactly this.";
    pub const ADDRESS: &str = "RFC 5737 reserves 192.0.2.0/24, 198.51.100.0/24 and \
                               203.0.113.0/24 for documentation.";
    pub const PATH: &str = "Write `$HOME`, `/srv/pcaps`, or a path relative to the repository.";
    pub const TRANSCRIPT: &str = "Untrack it and add the pattern to .gitignore.";
    pub const MAILBOX: &str = "RFC 2606 reserves .test, .example and .invalid for addresses \
                               that cannot reach anyone.";
    pub const AI_ATTRIBUTION: &str = "Delete the line. Commits and files carry no AI \
                                      attribution: no Co-Authored-By naming an assistant, no \
                                      `Generated with` line, no session trailer. Naming an MCP \
                                      client such as Claude Code or Claude Desktop is fine.";
    pub const MESSAGE_MAILBOX: &str = "Delete the address, or write one at a reserved domain \
                                       (example.com, or a .test or .invalid name). A commit \
                                       message carries no personal data: an address belongs \
                                       only in the commit's author and committer fields.";
    pub const TRAILER_ADDRESS: &str = "Delete the address from the trailer. A trailer is \
                                       published on main with the commit, and this project's \
                                       policy allows an email address only in the commit's \
                                       author and committer fields. A trailer names a person \
                                       by name alone, or by GitHub's noreply alias \
                                       (ID+login@users.noreply.github.com), the form a DCO \
                                       sign-off takes (CONTRIBUTING.md, \"Signing off \
                                       commits\"). A commit the owner authored and committed \
                                       needs no sign-off.";
}

// -- Messages: commit messages and pull request descriptions ----------
//
// A commit message is published the moment the commit is pushed, and it
// reaches `main`: this repository's squash merges build the commit message
// from the branch's commit messages, and its title from the commit (one
// commit) or the pull request title. A pull request description stays on the
// pull request page, and it is public from the moment the pull request is
// opened. Neither is a tracked file, so nothing above reads them. The descriptions of #389 and #393 named the development host and were
// edited by hand on 2026-10-07 to remove it.

/// The line git writes above the diff that `git commit -v` appends.
pub const SCISSORS: &str = "# ------------------------ >8 ------------------------";

/// One private identity in a message: 1-based line number, class, the line.
pub type Finding = (usize, &'static str, String);

/// A rule over one line of text.
pub type LineRule = fn(&str) -> bool;

/// Every line of a commit message or pull request description that names a
/// private identity, with its class.
///
/// The classes are the ones a message can carry: A and B (the host and the
/// lab's machines), C (the domain), D (the LAN), E (account and corpus
/// paths), G (an address at a domain somebody owns, held to
/// [`rule::message_address`]) and H (AI attribution). Class I, an address in
/// a trailer, depends on where the trailer block is, which is not a property
/// of one line: [`trailer_findings`] reads it, and [`all_message_findings`]
/// joins the two.
///
/// Every line is read, `#` lines included. git removes `#` lines only from a
/// message written in an editor; `git commit -m` and `-F` keep them, and a
/// pull request description is published with its Markdown headings, which
/// start with `#`.
///
/// Reading stops at the scissors line, because `git commit -v` appends the
/// staged diff below it and git removes everything from that line down before
/// it makes the commit. One gap remains: git removes that part only when the
/// message is edited in an editor, so a scissors line typed into a
/// `git commit -m` message keeps the lines below it in the commit, unchecked
/// by the hook. CI reads committed messages with [`Scissors::Read`], which
/// closes that gap for every commit in a pull request.
pub fn message_findings(text: &str) -> Vec<Finding> {
    message_findings_from(text, Scissors::Cut)
}

/// What the scan does at a scissors line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scissors {
    /// Stop there: the message is being written, and git removes the line
    /// and everything below it (the commit-msg hook).
    Cut,
    /// Read on: the text is already published as it stands, a committed
    /// message read back from git or a pull request's text, and nothing
    /// removes the lines below it (CI).
    Read,
}

/// [`message_findings`], with the scissors line handled as `scissors` says.
pub fn message_findings_from(text: &str, scissors: Scissors) -> Vec<Finding> {
    let classes: [(&'static str, LineRule); 7] = [
        ("A", |l| rule::lab_host(l) || rule::bare_host(l)),
        ("B", rule::lab_machine),
        ("C", rule::private_domain),
        ("D", rule::lab_address),
        ("E", |l| rule::account_path(l) || rule::corpus_path(l)),
        ("G", rule::message_address),
        ("H", rule::ai_attribution),
    ];
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if scissors == Scissors::Cut && line == SCISSORS {
            break;
        }
        for (class, hit) in classes {
            if hit(line) {
                found.push((i + 1, class, line.to_string()));
            }
        }
    }
    found
}

/// The trailers of a message, as `git interpret-trailers --parse` reads them.
pub fn message_trailers(text: &str, scissors: Scissors) -> Result<Vec<String>, CheckError> {
    message_trailers_with(git::program(), text, scissors)
}

/// The comment character the whole-message mode gives git: a control
/// character no message line starts with, so no `#` line and no scissors line
/// is a comment. A message stored whole keeps both, as published.
pub const NO_COMMENT_CHAR: &str = "\u{1}";

/// The `git interpret-trailers` command [`message_trailers`] runs.
///
/// `--parse` prints each trailer on one line, folded lines joined, and
/// nothing else. `--no-divider` reads past a `---` line, as `git commit`
/// does: Dependabot's message bodies hold one. In the editor mode git's own
/// comment handling applies, the way `git commit` removes `#` lines and
/// everything below a scissors line from a message it opened in an editor.
///
/// No configuration is read -- no system or global file, no `-c` from a
/// parent, and no repository, because the command runs in `/` with
/// `GIT_DIR` removed -- so a `trailer.*` setting on one machine cannot change
/// the verdict there (i_e17).
pub fn trailer_command(git: &std::ffi::OsStr, scissors: Scissors) -> Command {
    // Every hook GIT_* variable removed; the four named below are also
    // removed explicitly, so the command states them whatever the
    // environment holds (i_e17 reads them).
    let mut cmd = git::isolated_program(git, "/");
    if scissors == Scissors::Read {
        cmd.arg("-c")
            .arg(format!("core.commentChar={NO_COMMENT_CHAR}"));
    }
    cmd.args(["interpret-trailers", "--parse", "--no-divider"])
        .current_dir("/")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd
}

/// [`message_trailers`], with the git program named. A git that does not
/// start or fails is an error, never an empty list: a message nobody read is
/// not a clean message.
pub fn message_trailers_with(
    git: &std::ffi::OsStr,
    text: &str,
    scissors: Scissors,
) -> Result<Vec<String>, CheckError> {
    use std::io::Write as _;
    let mut child = trailer_command(git, scissors)
        .tied_to_test()
        .spawn()
        .map_err(|e| format!("`git interpret-trailers` did not start: {e}"))?;
    // git reads all of its input before it writes, so writing first cannot
    // stall on a full output pipe.
    child
        .stdin
        .take()
        .ok_or("`git interpret-trailers` has no standard input")?
        .write_all(text.as_bytes())
        .map_err(|e| format!("cannot hand the message to `git interpret-trailers`: {e}"))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("`git interpret-trailers` did not finish: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`git interpret-trailers` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect())
}

/// The 1-based line on which each trailer starts, in order.
///
/// git prints a trailer as `key: value`, with the key as written, the
/// spacing around the separator dropped and folded lines joined. Trailers sit
/// at the end of the message, so they are matched from the last line up: the
/// last trailer to the last line that starts with its key and a separator,
/// the one before it above that line. A body line that starts with the same
/// key is never reached (i_e15). In the editor mode the lines below a
/// scissors line are not read, as git does not read them.
pub fn trailer_lines(
    text: &str,
    scissors: Scissors,
    trailers: &[String],
) -> Result<Vec<usize>, CheckError> {
    let lines: Vec<&str> = text
        .lines()
        .take_while(|l| scissors == Scissors::Read || *l != SCISSORS)
        .collect();
    let mut placed = Vec::with_capacity(trailers.len());
    let mut above = lines.len();
    for trailer in trailers.iter().rev() {
        let key = trailer.split(':').next().unwrap_or_default();
        let at = (0..above).rev().find(|&i| {
            lines[i]
                .strip_prefix(key)
                .is_some_and(|rest| rest.trim_start_matches([' ', '\t']).starts_with(':'))
        });
        let Some(i) = at else {
            return Err(format!(
                "git reads the trailer {trailer:?}, but no line above line {} starts with \
                 its key, so its line is unknown",
                above + 1
            )
            .into());
        };
        placed.push(i + 1);
        above = i;
    }
    placed.reverse();
    Ok(placed)
}

/// Every trailer of a message that names an address (class I), with its line.
pub fn trailer_findings(text: &str, scissors: Scissors) -> Result<Vec<Finding>, CheckError> {
    let trailers = message_trailers(text, scissors)?;
    let lines = trailer_lines(text, scissors, &trailers)?;
    Ok(lines
        .into_iter()
        .zip(trailers)
        .filter(|(_, t)| rule::trailer_address(t))
        .map(|(n, t)| (n, "I", t))
        .collect())
}

/// Every finding in a message: the line classes and the trailer class I, in
/// line order. The check the commit-msg hook, pre-push and CI run.
pub fn all_message_findings(text: &str, scissors: Scissors) -> Result<Vec<Finding>, CheckError> {
    let mut found = message_findings_from(text, scissors);
    found.extend(trailer_findings(text, scissors)?);
    found.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    Ok(found)
}

/// The replacement text for a class `message_findings` reports.
pub fn guidance_for(class: &str) -> &'static str {
    match class {
        "A" => guidance::HOST,
        "B" => guidance::MACHINE,
        "C" => guidance::DOMAIN,
        "D" => guidance::ADDRESS,
        "G" => guidance::MESSAGE_MAILBOX,
        "H" => guidance::AI_ATTRIBUTION,
        "I" => guidance::TRAILER_ADDRESS,
        _ => guidance::PATH,
    }
}
