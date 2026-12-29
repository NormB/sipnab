// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Every sipnab command in the documentation is RUN, or says why it cannot be.
//!
//! # Why this exists
//!
//! Before it, three gates watched the documented commands and none of them
//! executed one. `doc_example_coverage_test` counts examples per flag,
//! `docs_drift_test` checks that every flag named in prose exists in the CLI,
//! and `config_examples_test` parses the TOML samples. A command could name
//! only real flags, in a combination sipnab refuses, and every gate stayed
//! green.
//!
//! An example nobody executed is a claim. A copied command that fails is worse
//! than no example, because the reader blames themselves first.
//!
//! # The bargain
//!
//! Each invocation lands in exactly one bucket. Either it RUNS here, against a
//! capture that ships with the repository, or it is one of the three things
//! this process cannot do: open a live interface, become root, or start a
//! server that never exits. A command that fits no bucket FAILS the test rather
//! than being skipped, because a silent fourth category is how a gate stops
//! covering what it claims to.
//!
//! # What counts as a failure
//!
//! A USAGE error, not a non-zero exit. Plenty of documented commands exit
//! non-zero for honest reasons -- `--problems` on a clean capture, a filter
//! that matches nothing. What must never happen is sipnab refusing the command
//! line itself: an argument it does not know, a value it will not take, a
//! combination it forbids. clap writes those as a bare `error: ` line, which is
//! distinguishable from sipnab's own runtime errors because those go through
//! tracing and carry a timestamp.

#![cfg(feature = "full")]

#[path = "../src/test_scratch.rs"]
mod test_scratch;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::CommandFactory;

#[path = "support/markdown.rs"]
mod markdown;

type TestError = Box<dyn std::error::Error>;

use markdown::repo;

/// The capture substituted for a documented placeholder path.
///
/// Chosen because it is the one the homepage's own demos read: seven dialogs,
/// RTP in both directions, loss on one of them. A command that only works on an
/// empty capture is not being tested by it.
const FIXTURE: &str = "tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap";

/// The Call-ID of the INVITE dialog in [`FIXTURE`].
///
/// Substituted for the documented placeholders (`<call-id>`, `abc123@host`) so
/// a `--call-report` example produces a report rather than "no such call". The
/// point of running these is to exercise what the page shows, and a command
/// that only ever hits the not-found path exercises less than it looks like.
const FIXTURE_CALL_ID: &str = "ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E.";

/// What this test does with one documented invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Plan {
    /// Runs against a capture that ships with the repository.
    Reads,
    /// Runs, with a device name that cannot exist substituted for the one the
    /// page names. The arguments are still parsed in full, and capture then
    /// fails at open with "No such device exists" -- which is not a usage
    /// error, so a typo in a live-capture example is still caught. `sudo` is
    /// stripped: a test suite must never escalate, and sudo is not what makes
    /// the flags valid.
    ReadsFakeDevice,
    /// Runs under a wall-clock bound and is killed if it is still alive.
    /// Servers do not exit; clap refuses in milliseconds. A process still
    /// running after the bound necessarily got past argument parsing.
    Bounded,
    /// Not run: the example is a shell program rather than one invocation -- a
    /// loop, or a command substitution feeding the next argument. Running it
    /// would be testing the shell.
    ShellProgram,
    /// Not run: it acts on the HOST. `--on-dialog-exec` / `--on-quality-exec`
    /// run a command of their own; `--uprobe-tls` attaches to the kernel;
    /// `--setup-caps` re-invokes through sudo and runs `setcap` on the binary.
    /// A documentation gate must not `curl` a stranger's endpoint, load probes,
    /// or escalate privilege
    /// on whatever machine runs the suite. `--setup-caps` was missed at first,
    /// and the gate ran `sudo setcap` four times before this caught it.
    SideEffects,
}

impl Plan {
    const fn is_run(self) -> bool {
        matches!(self, Self::Reads | Self::ReadsFakeDevice | Self::Bounded)
    }

    const fn why(self) -> &'static str {
        match self {
            Self::Reads => "runs against a fixture",
            Self::ReadsFakeDevice => "runs with a device name that cannot exist",
            Self::Bounded => "runs under a wall-clock bound",
            Self::ShellProgram => "is a shell program, not one invocation",
            Self::SideEffects => "acts on the host: exec, kernel probe, sudo, or a GUI",
        }
    }
}

/// One documented invocation.
#[derive(Debug, Clone)]
struct Invocation {
    page: String,
    line: usize,
    text: String,
}

/// A line that invokes sipnab: optional `sudo`, optional `VAR=value`
/// assignments, then the binary. One pattern for the walk and for the scan of
/// fences the parsers cannot see, so the two never disagree on what a command is.
const INVOCATION_START: &str = r"^(sudo\s+)?([A-Z_][A-Z0-9_]*=\S+\s+)*(\./)?sipnab(\s|$)";

/// Every page this gate walks, each with the name it reports.
///
/// `docs/*.md` by file name, `README.md`, and every hand-written page under
/// `website/content/` by its path from the repository root. A site page that
/// `scripts/build-site-pages.py` or another generator writes carries a
/// `Generated by` banner and is left out: its commands are the source page's,
/// already walked here under `docs/`.
fn walked_pages() -> Result<Vec<(String, PathBuf)>, TestError> {
    let mut docs: Vec<PathBuf> = std::fs::read_dir(repo().join("docs"))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "md"))
        .collect();
    docs.sort();
    assert!(
        docs.len() >= 20,
        "only {} page(s) under docs/ — the walk is not reading the tree",
        docs.len()
    );
    let mut pages: Vec<(String, PathBuf)> = docs
        .into_iter()
        .map(|p| {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("?")
                .to_owned();
            (name, p)
        })
        .collect();
    // The front page too: see `the_readme_commands_are_walked_and_all_run`.
    pages.push(("README.md".to_owned(), repo().join("README.md")));
    let site = hand_written_site_pages()?;
    // The notes are among them, and show commands as how-tos do:
    // the 2026-10-11 audit found notes whose commands had stopped matching
    // the binary, and nothing ran them.
    let notes = site
        .iter()
        .filter(|p| p.starts_with(repo().join("website/content/notes")))
        .count();
    assert!(notes >= 20, "only {notes} notes found");
    for page in site {
        let name = page
            .strip_prefix(repo())
            .unwrap_or(&page)
            .display()
            .to_string();
        pages.push((name, page));
    }
    Ok(pages)
}

/// Every `website/content/**/*.md` page no generator writes.
///
/// A generated page opens with a `Generated by` banner in its first lines,
/// which `site_pages_mirror_is_current` and its siblings hold to the source.
/// Everything else on the site was written by hand, and its commands are seen
/// by no other page in this walk.
fn hand_written_site_pages() -> Result<Vec<PathBuf>, TestError> {
    let mut out = Vec::new();
    let mut stack = vec![repo().join("website/content")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "md") {
                let text = std::fs::read_to_string(&path)?;
                if !is_generated_page(&text) {
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Whether a site page carries a generator's banner in its first lines.
fn is_generated_page(text: &str) -> bool {
    text.lines()
        .take(12)
        .any(|l| l.contains("Generated by") && l.contains("do not edit"))
}

/// Every `sipnab …` line inside a shell block in one page.
///
/// Fences come from `markdown::fences`, the CommonMark rule every
/// documentation gate shares and `the_rust_and_python_fence_parsers_agree`
/// holds to `scripts/lib_markdown.py`: up to three spaces of indent, so a fence
/// under a list item counts, and backticks or tildes. This walk once matched
/// ``` ```bash ``` at column 0 only, and twelve commands under numbered steps
/// were never run.
///
/// Backslash continuations are joined first, so a command split over five lines
/// is one invocation rather than five fragments that parse as nothing.
fn invocations_in(page: &str, text: &str) -> Result<Vec<Invocation>, TestError> {
    let starts = regex::Regex::new(INVOCATION_START)?;
    let mut out = Vec::new();
    for fence in markdown::fences(text) {
        if !matches!(fence.lang.as_str(), "bash" | "sh" | "shell" | "console") {
            continue;
        }
        let lines: Vec<&str> = fence.body.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            // Join the continuation before deciding what this line is.
            let mut joined = lines[i].trim().to_owned();
            let start = i;
            while joined.ends_with('\\') && i + 1 < lines.len() {
                joined.pop();
                i += 1;
                joined.push(' ');
                joined.push_str(lines[i].trim());
            }
            if starts.is_match(&joined) {
                out.push(Invocation {
                    page: page.to_owned(),
                    line: fence.body_line + start,
                    text: joined,
                });
            }
            i += 1;
        }
    }
    // A list item that opens with a `sipnab …` code span counts too, because
    // pages list examples that way: two bullets in `docs/cli-reference.md`
    // omitted `--export-vcon-when`, which sipnab refuses, and stayed there
    // because only fenced blocks were walked. A span in running prose names a
    // feature rather than showing a command, and is not collected. A span that
    // elides arguments with `...` or `…` stands for a family of commands, not
    // one, and is left out.
    let inline = regex::Regex::new(r"^\s*[-*]\s+`((?:sudo\s+)?sipnab\s[^`]+)`")?;
    let mut inside = false;
    for (i, l) in text.lines().enumerate() {
        if l.starts_with("```") {
            inside = !inside;
            continue;
        }
        if inside {
            continue;
        }
        for c in inline.captures_iter(l) {
            let span = c[1].trim().to_owned();
            if span.contains("...") || span.contains('…') {
                continue;
            }
            out.push(Invocation {
                page: page.to_owned(),
                line: i + 1,
                text: span,
            });
        }
    }
    Ok(out)
}

/// Every `sipnab …` line inside a shell block on every walked page.
fn documented_invocations() -> Result<Vec<Invocation>, TestError> {
    let mut out = Vec::new();
    for (name, page) in walked_pages()? {
        let text = std::fs::read_to_string(&page)?;
        out.extend(invocations_in(&name, &text)?);
    }
    Ok(out)
}

/// What to do with one documented invocation.
///
/// Ordered by what MUST win. A command that both names a device and installs an
/// exec hook is not run, because the hook is the dangerous half.
fn classify(cmd: &str) -> Result<Plan, TestError> {
    // Never run, whatever else it says.
    let side_effects = regex::Regex::new(
        r"(^|\s)(--[a-z-]+-exec|--uprobe-tls|--uprobe-backend|--setup-caps)(\s|=|$)",
    )?;
    if side_effects.is_match(cmd) {
        return Ok(Plan::SideEffects);
    }
    // `sipnab g729 install` downloads from itu.int and writes the table file
    // into the user's config directory; `sipnab g729 status` reports on this
    // host's installed file. Both are about the host, not a capture, and
    // `tests/g729_e2e_test.rs` runs them against a data directory of its own.
    // `sipnab fleet inventory` connects to every instance its hosts file
    // names, on other hosts. `tests/fleet_inventory_test.rs` runs it against
    // instances of its own. Both are found by the rule the binary dispatches
    // them by, so `sipnab -F g729 status` is one too.
    if dispatches_a_subcommand(cmd) {
        return Ok(Plan::SideEffects);
    }
    // `$(…)`, `$VAR`, or a line that opens a loop: the shell is doing the work.
    let shell_var = regex::Regex::new(r"\$[A-Za-z_(]")?;
    // Process substitution, `<(…)`, and a numbered redirection, `3< file`, are
    // the shell supplying an input sipnab cannot be handed as a word.
    let shell_input = regex::Regex::new(r"<\(|(^|\s)\d+<\s")?;
    if shell_var.is_match(cmd)
        || shell_input.is_match(cmd)
        || cmd.contains("; do")
        || cmd.contains("; then")
    {
        return Ok(Plan::ShellProgram);
    }
    // The vCon forwarder polls until stopped, like a server; with
    // `--vcon-forward-once` it exits on its own, inside the bound.
    let serves =
        regex::Regex::new(r"(^|\s)(--api|--mcp|--metrics|-L|--hep-listen|--vcon-forward)(\s|=|$)")?;
    if serves.is_match(cmd) {
        return Ok(Plan::Bounded);
    }
    let device = regex::Regex::new(r"(^|\s)(-d|--device)(\s|=)")?;
    if device.is_match(cmd) || cmd.starts_with("sudo ") {
        return Ok(Plan::ReadsFakeDevice);
    }
    Ok(Plan::Reads)
}

/// A device name no host has. Long and self-describing so that if it ever DOES
/// appear in somebody's `ip link` output, the reason is obvious.
const FAKE_DEVICE: &str = "sipnab-doc-gate-no-such-device";

/// The one flag in this file that is deliberately NOT a sipnab flag: the probe
/// `the_usage_error_detector_discriminates` hands the binary to watch clap
/// refuse it. Held in exactly one place, so the check that every other flag
/// named here is real can exempt it without exempting anything else.
const DELIBERATE_NON_FLAG: &str = "--definitely-not-a-flag";

/// Flags whose address sipnab BINDS. Rewritten to `127.0.0.1:0`.
///
/// The documentation binds `0.0.0.0:9100`, `0.0.0.0:9060`, `0.0.0.0:8731` --
/// correct for an operator, and a real listener on every interface of whatever
/// machine runs this suite, on ports other software already uses.
const BIND_FLAGS: &[&str] = &["--api", "--mcp-bind", "--metrics", "-L", "--hep-listen"];

/// Flags naming a destination sipnab TRANSMITS to. Rewritten to `127.0.0.1:9`,
/// the discard port, so nothing leaves the host and no name is resolved.
///
/// `--hep-send homer.example.com:9060` resolves a real domain and sends HEP to
/// it, and `--rtpengine-control` would query any relay a developer happens to
/// run on the documented port.
const SEND_FLAGS: &[&str] = &["-H", "--hep-send", "--rtpengine-control"];

/// Flags whose address value only FILTERS what sipnab accepts. Left as the page
/// wrote them: rewriting an allowlist would test a different command.
const ADDRESS_FILTER_FLAGS: &[&str] = &[
    "--hep-allow",
    "--mcp-allowed-host",
    "--api-allowed-host",
    "--metrics-allowed-host",
];

/// Where a bind is sent.
const LOOPBACK_BIND: &str = "127.0.0.1:0";

/// Where a transmission is sent.
const LOOPBACK_DISCARD: &str = "127.0.0.1:9";

/// Where a vCon forwarder posts, in place of the store the page names.
const LOOPBACK_DISCARD_URL: &str = "https://127.0.0.1:9/v1/vcons";

/// Where a vCon forwarder PUTs on a `409`, in place of the page's template.
const LOOPBACK_DISCARD_REPLACE_URL: &str = "https://127.0.0.1:9/v1/vcons/{uuid}";

/// Where a vCon fetcher reads, in place of the store the page names: a
/// template, which every kind takes as written.
const LOOPBACK_DISCARD_FETCH_URL: &str = "https://127.0.0.1:9/v1/vcons/{uuid}";

/// URL flags naming a store the vCon forwarder TRANSMITS to, each with the
/// discard-port URL it is rewritten to. A URL, not an address, so they are
/// not in [`SEND_FLAGS`]: `127.0.0.1:9` alone is not a URL the forwarder
/// accepts, and a refusal there would test nothing past the URL parser.
const URL_SEND_FLAGS: &[(&str, &str)] = &[
    ("--vcon-forward-url", LOOPBACK_DISCARD_URL),
    ("--vcon-forward-replace-url", LOOPBACK_DISCARD_REPLACE_URL),
    ("--vcon-fetch-url", LOOPBACK_DISCARD_FETCH_URL),
];

/// Drop a trailing shell redirection or comment: the shell's, not sipnab's.
///
/// `> report.md`, `2>dtmf.log`, `>> log`, `2>/dev/null`. Only OUTSIDE quotes,
/// so a `--filter "a > b"` keeps its operator.
fn strip_redirection(cmd: &str) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), ch) if ch == q => {
                quote = None;
                out.push(ch);
            }
            (Some(_), ch) => out.push(ch),
            (None, '\'' | '"') => {
                quote = Some(c);
                out.push(c);
            }
            // `2>` and `>`: everything from here belongs to the shell. A `>`
            // that is part of a placeholder like `<call-id>` never reaches this
            // arm, because it is preceded by `<` inside one word.
            (None, '>') => {
                if out.ends_with('2') && out.len() >= 2 {
                    out.pop();
                }
                while chars.peek().is_some() {
                    chars.next();
                }
            }
            // `< file` at a word boundary, outside quotes, is an input
            // redirection: the shell's. A placeholder like `<call-id>` has no
            // space after its `<`, so it stays.
            (None, '<')
                if (out.is_empty() || out.ends_with(char::is_whitespace))
                    && chars.peek().is_some_and(|c| c.is_whitespace()) =>
            {
                while chars.peek().is_some() {
                    chars.next();
                }
            }
            // A `#` at a word boundary, outside quotes, begins a shell comment;
            // the rest of the line is the shell's, not sipnab's. Without this,
            // `--report  # RFC 2833 / telephone-event` handed sipnab `#`, `RFC`,
            // `2833`, `/` and the rest as trailing BPF-filter arguments, and the
            // `/` read as a path escaping the sandbox.
            (None, '#') if out.is_empty() || out.ends_with(char::is_whitespace) => {
                while chars.peek().is_some() {
                    chars.next();
                }
            }
            (None, ch) => out.push(ch),
        }
    }
    out.trim().to_owned()
}

/// Flags whose value is an INPUT file the documentation only gestures at.
///
/// Each gets a real file, because a command that fails on a missing
/// `ci.sipnablint` is failing on this test's setup rather than on anything the
/// page got wrong. Named explicitly rather than guessed from the shape of the
/// value: a list is auditable and a heuristic is not.
///
/// Two of the original entries, `--hosts` and `--srtp-key-file`, were never
/// sipnab flags: typed from memory, and a list is only auditable if something
/// audits it. `every_flag_this_gate_names_is_one_the_cli_defines` does now.
const INPUT_FILE_FLAGS: &[&str] = &[
    "--lint-suppress-file",
    "--srtp-keys",
    "--keylog",
    "--config",
];

/// One documented command, ready to run: its argv and the environment the
/// example set in front of it.
///
/// Named rather than returned as a nested tuple, which clippy reads as a very
/// complex type and a reader reads as two anonymous halves.
struct Prepared {
    argv: Vec<String>,
    env: Vec<(String, String)>,
    /// The directory the command runs in: its own, inside the sandbox.
    ///
    /// Never the repository. A documented `--run-provenance-file runs.jsonl`
    /// is a RELATIVE path, and relative to the repository root it wrote beside
    /// the source on every test run until this existed.
    cwd: PathBuf,
}

/// The process a prepared command runs as.
fn command(p: &Prepared) -> Command {
    let mut c = Command::new(&p.argv[0]);
    c.args(&p.argv[1..]).current_dir(&p.cwd);
    for (k, v) in &p.env {
        c.env(k, v);
    }
    c
}

/// Run every command to completion on a few threads, and return each one's
/// usage error (or `None`) in the order given.
fn run_side_by_side(commands: &[(Invocation, Prepared)]) -> Result<Vec<Option<String>>, TestError> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let workers = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let next = AtomicUsize::new(0);
    let mut verdicts = vec![None; commands.len()];
    std::thread::scope(|scope| -> Result<(), TestError> {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| -> Result<Vec<_>, String> {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some((_, p)) = commands.get(i) else {
                            break Ok(mine);
                        };
                        let out = command(p).output().map_err(|e| e.to_string())?;
                        let verdict = usage_error(&String::from_utf8_lossy(&out.stderr))
                            .map_err(|e| e.to_string())?;
                        mine.push((i, verdict));
                    }
                })
            })
            .collect();
        for handle in handles {
            let done = handle
                .join()
                .unwrap_or_else(|payload| std::panic::resume_unwind(payload))?;
            for (i, verdict) in done {
                verdicts[i] = verdict;
            }
        }
        Ok(())
    })?;
    Ok(verdicts)
}

/// Whether `cmd` runs a subcommand (`g729`, `fleet`): its words from
/// `sipnab` on, read by `sipnab::cli::argv_order::route`, the rule
/// `src/main.rs` dispatches by. A command that rule refuses is not one: it
/// is run, and its refusal is reported like any other.
fn dispatches_a_subcommand(cmd: &str) -> bool {
    use sipnab::cli::argv_order::{Route, route};
    let Some(words) = shell_words(cmd) else {
        return false;
    };
    let Some(at) = words.iter().position(|w| w == "sipnab") else {
        return false;
    };
    let argv: Vec<std::ffi::OsString> = words[at..].iter().map(Into::into).collect();
    matches!(route(&argv), Route::Subcommand { .. })
}

/// The part of `cmd` that is sipnab's own command line: what comes before
/// the first shell control operator (`|`, `&&`, `||`, `;`, or a trailing
/// `&`). The words after one belong to another program, and handed to
/// sipnab they would sit after its capture filter, where it refuses an
/// option.
fn first_command(cmd: &str) -> &str {
    let head = [" | ", " && ", " || ", "; "]
        .iter()
        .filter_map(|op| cmd.find(op))
        .min()
        .map_or(cmd, |at| &cmd[..at]);
    let head = head.trim_end_matches(';').trim_end();
    head.strip_suffix(" &").unwrap_or(head).trim_end()
}

/// Build the argv actually run, with every substitution this test declares.
fn prepare(cmd: &str, sandbox: &Path, n: usize) -> Result<Option<Prepared>, TestError> {
    // `sudo` is the shell's word, not sipnab's argument, and this suite must
    // never escalate. Dropping it leaves the flags, which are what is under
    // test.
    let cmd = cmd.strip_prefix("sudo ").unwrap_or(cmd);
    // A pipeline's later stages are jq's business, not sipnab's, and so is
    // what follows `&&`, `||`, `;` or a trailing `&`.
    let head = first_command(cmd.trim());
    let head = strip_redirection(head);
    let head = head.as_str();
    let mut env = Vec::new();
    let mut rest = head;
    // Leading VAR=value assignments belong to the environment, not to argv.
    let assign = regex::Regex::new(r"^([A-Z_][A-Z0-9_]*)=(\S+)\s+")?;
    while let Some(c) = assign.captures(rest) {
        env.push((c[1].to_owned(), c[2].to_owned()));
        rest = &rest[c[0].len()..];
    }
    let Some(mut argv): Option<Vec<String>> = shell_words(rest) else {
        return Ok(None);
    };
    if argv.is_empty() {
        return Ok(None);
    }
    argv[0] = env!("CARGO_BIN_EXE_sipnab").to_owned();

    let cwd = sandbox.join(format!("cmd-{n}"));
    std::fs::create_dir_all(&cwd)?;
    // A home of its own, FIRST, so a variable the example sets still wins.
    // Inherited, the real one let a local config change what this gate saw,
    // and gave commands running side by side a shared file to race on.
    let home = [
        ("HOME", String::new()),
        ("XDG_CONFIG_HOME", ".config".to_owned()),
        ("XDG_DATA_HOME", ".local/share".to_owned()),
        ("XDG_STATE_HOME", ".local/state".to_owned()),
        ("XDG_CACHE_HOME", ".cache".to_owned()),
    ]
    .map(|(key, sub)| (key.to_owned(), cwd.join(sub).display().to_string()));
    env.splice(0..0, home);
    let paths = path_flags();
    let fixture = repo().join(FIXTURE).display().to_string();
    for i in 1..argv.len() {
        let prev = argv[i - 1].clone();
        if prev == "-I" || prev == "--input" {
            // Resolved against the repository and made ABSOLUTE, because the
            // command no longer runs from the repository root.
            let in_repo = repo().join(&argv[i]);
            if !argv[i].starts_with('/') && in_repo.exists() {
                argv[i] = in_repo.display().to_string();
            } else {
                argv[i].clone_from(&fixture);
            }
        } else if prev == "--vcon-forward-auth-file" || prev == "--vcon-fetch-auth-file" {
            // A header the forwarder accepts, at the mode it requires, so the
            // run reaches the send rather than stopping at the file.
            use std::os::unix::fs::PermissionsExt;
            let p = cwd.join("vcon-forward.auth");
            // A sandbox that refuses the write makes the command one this
            // gate reports as unpreparable, rather than one it runs half set up.
            if std::fs::write(&p, "Authorization: Bearer doc-gate\n").is_err()
                || std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).is_err()
            {
                return Ok(None);
            }
            argv[i] = p.display().to_string();
        } else if prev == "--expect" {
            // A suite the evaluator accepts. `--expect` reads and checks its
            // file while the command line is parsed, so an empty stand-in is
            // refused as a usage error, and a page that leaves the suite to
            // the reader (`sipnab.expect.toml`) would read as a broken
            // command rather than one this gate could not set up.
            // A suite the repository has, such as the fixture the CLI
            // reference names, is judged as written.
            let in_repo = repo().join(&argv[i]);
            if !argv[i].starts_with('/') && in_repo.exists() {
                argv[i] = in_repo.display().to_string();
            } else {
                let p = cwd.join("suite.expect.toml");
                std::fs::write(
                    &p,
                    "[[rules]]\nmetric = \"count\"\nop = \">=\"\nvalue = 0\n",
                )?;
                argv[i] = p.display().to_string();
            }
        } else if INPUT_FILE_FLAGS.contains(&prev.as_str()) {
            let p = cwd.join("input");
            std::fs::write(&p, "")?;
            argv[i] = p.display().to_string();
        } else if let Some(&is_dir) = paths.get(prev.as_str()) {
            let in_repo = repo().join(&argv[i]);
            if !argv[i].starts_with('/') && in_repo.exists() {
                // A read-only input the repository really has, such as
                // `--mcp-file-root tests/pcap-samples`.
                argv[i] = in_repo.display().to_string();
            } else {
                // Everything else lands in this command's own directory, by
                // the file name the page used, so `/var/log/sipnab-mcp.jsonl`
                // and `./redact-map.json` both stay inside the sandbox.
                let name = Path::new(&argv[i])
                    .file_name()
                    .map_or_else(|| "path".to_owned(), |f| f.to_string_lossy().into_owned());
                let target = cwd.join(name);
                if is_dir {
                    std::fs::create_dir_all(&target)?;
                }
                argv[i] = target.display().to_string();
            }
        } else if let Some((_, url)) = URL_SEND_FLAGS.iter().find(|(f, _)| *f == prev) {
            argv[i] = (*url).to_owned();
        } else if BIND_FLAGS.contains(&prev.as_str()) {
            argv[i] = LOOPBACK_BIND.to_owned();
        } else if SEND_FLAGS.contains(&prev.as_str()) {
            argv[i] = LOOPBACK_DISCARD.to_owned();
        } else if prev == "--call-report" || prev == "--export-vcon" {
            argv[i] = FIXTURE_CALL_ID.to_owned();
        } else if prev == "-d" || prev == "--device" {
            // The page's interface, replaced by one that cannot exist. Opening
            // the real one would capture traffic on whoever runs this suite,
            // and the flags parse identically either way.
            argv[i] = FAKE_DEVICE.to_owned();
        }
    }
    let names_device = argv.iter().any(|a| a == "-d" || a == "--device");
    // The forwarder and the spool status read a spool, the fetcher a store,
    // and the re-signer and the audio fetch one container, never a capture,
    // and all five refuse `-I`.
    let forwards = argv.iter().any(|a| {
        a == "--vcon-forward"
            || a == "--vcon-fetch"
            || a == "--vcon-spool-status"
            || a == "--vcon-resign"
            || a == "--vcon-audio-fetch"
    });
    // The options this test adds go first, after the program name: a page's
    // command can end in a capture filter, and sipnab refuses an option
    // typed after one.
    if !names_device && !forwards && !argv.iter().any(|a| a == "-I" || a == "--input") {
        argv.splice(1..1, ["-I".to_owned(), fixture]);
    }
    // Never open a TUI from a test: it would take the terminal.
    if !argv.iter().any(|a| a == "-N" || a == "--no-tui") {
        argv.insert(1, "-N".to_owned());
    }
    Ok(Some(Prepared { argv, env, cwd }))
}

/// A small POSIX-ish word split: quotes respected, no expansion.
///
/// Not `shlex`: one more dependency for one call site, and the documented
/// commands use nothing more exotic than quoting. A construct this cannot split
/// returns `None` and the caller reports it rather than guessing.
fn shell_words(s: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut any = false;
    for ch in s.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(ch);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() || any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (None, '$' | '`' | '(' | ')') => return None,
            (None, c) => cur.push(c),
        }
    }
    if quote.is_some() {
        return None;
    }
    if !cur.is_empty() || any {
        out.push(cur);
    }
    Some(out)
}

/// clap's refusal, told apart from sipnab's own runtime errors.
///
/// clap writes a bare `error: …` to stderr. sipnab's errors go through tracing
/// and carry a timestamp, so the two are distinguishable without parsing either.
fn usage_error(stderr: &str) -> Result<Option<String>, TestError> {
    // Strip ANSI so a colored line is still recognizable.
    let ansi = regex::Regex::new(r"\x1b\[[0-9;]*m")?;
    Ok(stderr
        .lines()
        .map(|l| ansi.replace_all(l, "").into_owned())
        .find(|l| {
            let t = l.trim_start();
            t.starts_with("error: ") || t.starts_with("error:")
        })
        .map(|l| l.trim().to_owned()))
}

/// Every documented command runs, or is one of two named exceptions.
#[test]
fn every_documented_command_runs_or_says_why_not() -> Result<(), TestError> {
    let all = documented_invocations()?;
    assert!(
        all.len() >= 200,
        "only {} documented sipnab invocation(s) found — the extractor stopped \
         matching, so a green run here proves nothing",
        all.len()
    );

    let sandbox = test_scratch::ScratchDir::new("sipnab-doc-commands-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&sandbox)?;

    let mut tally: BTreeMap<Plan, usize> = BTreeMap::new();
    let mut unsplittable = Vec::new();
    let mut failures = Vec::new();
    // Servers are spawned together and judged after ONE wait, so 24 of them
    // cost one bound rather than 24.
    let mut pending: Vec<(Invocation, std::process::Child)> = Vec::new();
    let mut to_run: Vec<(Invocation, Prepared)> = Vec::new();
    let mut ran = 0_usize;

    for (n, inv) in all.iter().enumerate() {
        let plan = classify(&inv.text)?;
        *tally.entry(plan).or_default() += 1;
        if !plan.is_run() {
            continue;
        }
        let Some(prepared) = prepare(&inv.text, &sandbox, n)? else {
            unsplittable.push(inv.clone());
            continue;
        };
        ran += 1;
        if plan == Plan::Bounded {
            let mut c = command(&prepared);
            c.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            match c.tied_to_test().spawn() {
                Ok(child) => pending.push((inv.clone(), child)),
                Err(e) => failures.push(format!("{}:{} could not spawn: {e}", inv.page, inv.line)),
            }
            continue;
        }
        to_run.push((inv.clone(), prepared));
    }

    // The rest run side by side. Each has its own directory and its own home
    // (see `prepare`), so nothing they write is shared. One at a time, 313 of
    // them cost ~19 s, nearly all of it starting the unoptimized binary
    // (measured 2026-09-29); the verdicts are kept in documentation order.
    let verdicts = run_side_by_side(&to_run)?;
    for ((inv, _), err) in to_run.iter().zip(verdicts) {
        if let Some(err) = err {
            failures.push(format!(
                "{}:{}\n    {}\n    -> {}",
                inv.page, inv.line, inv.text, err
            ));
        }
    }

    // One bound for every server. clap refuses in milliseconds, so a process
    // still alive here necessarily parsed its arguments.
    if !pending.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }
    for (inv, mut child) in pending {
        let still_running = matches!(child.try_wait(), Ok(None));
        if still_running {
            let _ = child.kill();
        }
        let out = child.wait_with_output()?;
        if still_running {
            continue; // Got past parsing, which is all this can prove.
        }
        if let Some(err) = usage_error(&String::from_utf8_lossy(&out.stderr))? {
            failures.push(format!(
                "{}:{}\n    {}\n    -> {}",
                inv.page, inv.line, inv.text, err
            ));
        }
    }

    // Remove the sandbox before asserting, so a failure does not leave it behind.
    let _ = std::fs::remove_dir_all(&sandbox);

    // Reported, not merely asserted. A reader of a green run should be able to
    // see how much of the documentation it actually executed, because the
    // difference between "352 ran" and "3 ran, 380 skipped" is the difference
    // between a gate and a decoration.
    println!(
        "documented sipnab invocations: {} total, {ran} executed, {} not run — {:?}",
        all.len(),
        all.len() - ran,
        tally
    );

    assert!(
        unsplittable.is_empty(),
        "these documented commands could not be split into words, so they were \
         neither run nor declared unrunnable. Either simplify the example or \
         teach this test the construct:\n{}",
        unsplittable
            .iter()
            .map(|i| format!("  {}:{} {}", i.page, i.line, i.text))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        failures.is_empty(),
        "{} documented command(s) sipnab refuses. A reader copying one of these \
         gets an error and assumes they typed it wrong:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
    assert!(
        ran * 10 >= all.len() * 9,
        "only {ran} of {} documented invocation(s) ran — under nine in ten. A \
         classifier that quietly widened would make this gate cover almost \
         nothing. Tally: {tally:?}",
        all.len()
    );
    Ok(())
}

/// Nothing is left un-run without a stated reason.
///
/// The bucket names are the whole point: "skipped" without a reason is where a
/// gate goes to stop working.
#[test]
fn nothing_is_left_unrun_without_a_reason() -> Result<(), TestError> {
    let all = documented_invocations()?;
    let mut unrun = 0;
    for inv in &all {
        let plan = classify(&inv.text)?;
        assert!(
            !plan.why().is_empty(),
            "{}:{} has no stated plan",
            inv.page,
            inv.line
        );
        if !plan.is_run() {
            unrun += 1;
        }
    }
    assert!(
        unrun > 0,
        "every documented command was classified as runnable, which cannot be \
         right: the docs show exec hooks and uprobe capture, and this suite \
         must run neither"
    );
    assert!(
        unrun * 10 < all.len(),
        "{unrun} of {} documented invocations are not run — more than one in \
         ten. The classifier has widened.",
        all.len()
    );
    Ok(())
}

/// The README's commands are in the walk, and every one of them is run.
///
/// The README is the first page most readers see, on GitHub and as the
/// crates.io page, and its first-run commands are the ones copied most. The
/// walk read `docs/*.md` only, so a README command that named only real flags
/// in a combination sipnab refuses — or a bad VALUE, or a short flag, none of
/// which `docs_drift_test` can see — reached every reader with this suite
/// green.
///
/// No README command may be a shell program: a `$VAR` or `$(…)` in front of
/// sipnab's arguments takes it out of the run, which is how the old README's
/// `--call-report "$CALL_ID"` went unexecuted. The one bucket allowed besides
/// the run ones is `SideEffects`, for `sudo sipnab --setup-caps`, which the
/// first-run section has to show and this suite must never execute, and for
/// `sipnab cert create`, which `tests/cert_command_test.rs` runs with the
/// commands around it.
#[test]
fn the_readme_commands_are_walked_and_all_run() -> Result<(), TestError> {
    let readme: Vec<Invocation> = documented_invocations()?
        .into_iter()
        .filter(|i| i.page == "README.md")
        .collect();
    assert!(
        readme.len() >= 8,
        "only {} sipnab invocation(s) found in README.md — the walk does not \
         read it, or the README lost the commands a first-time reader runs",
        readme.len()
    );
    let mut ran = 0_usize;
    for inv in &readme {
        let plan = classify(&inv.text)?;
        assert!(
            plan.is_run() || plan == Plan::SideEffects,
            "README.md:{} is not run by this gate ({}): {}",
            inv.line,
            plan.why(),
            inv.text
        );
        ran += usize::from(plan.is_run() || inv.text.starts_with("sipnab cert create"));
    }
    assert!(
        ran + 1 >= readme.len(),
        "{} of the README's {} sipnab commands are not run; only \
         `--setup-caps` may be skipped",
        readme.len() - ran,
        readme.len()
    );
    Ok(())
}

/// The two never-run buckets are the two that would do something to the host.
///
/// Not a style rule. A gate that ran `--on-quality-exec 'curl -X POST
/// http://hook/quality'` would POST to a stranger's endpoint on every test run,
/// and one that ran `--uprobe-tls` would load probes into whatever machine is
/// building sipnab.
#[test]
fn the_never_run_buckets_are_the_dangerous_ones() -> Result<(), TestError> {
    for cmd in [
        "sipnab -N -d eth0 --on-dialog-exec '/usr/local/bin/call-logger'",
        "sipnab -N -I trunk.pcap --on-quality-exec 'curl -m 30 -X POST http://hook/quality'",
        "sipnab -N --uprobe-tls",
        "sipnab -N --uprobe-tls --uprobe-backend bpf --portrange 0-65535",
    ] {
        assert_eq!(
            classify(cmd)?,
            Plan::SideEffects,
            "{cmd:?} would be RUN by this gate"
        );
    }
    // And the ordinary ones are not swept up with them.
    assert_eq!(classify("sipnab -N -I capture.pcap --json")?, Plan::Reads);
    assert_eq!(
        classify("sudo sipnab -d eth0 --portrange 5060-5061")?,
        Plan::ReadsFakeDevice
    );
    assert_eq!(classify("sipnab --api 127.0.0.1:8080")?, Plan::Bounded);
    Ok(())
}

/// The usage-error detector fires on a real refusal and not on ordinary output.
///
/// Without this, a detector that matched nothing would certify every command.
#[test]
fn the_usage_error_detector_discriminates() -> Result<(), TestError> {
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([DELIBERATE_NON_FLAG])
        .current_dir(repo())
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        usage_error(&stderr)?.is_some(),
        "sipnab refused an unknown flag and the detector did not see it. \
         stderr was:\n{stderr}"
    );

    let ok = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-q", "-I", FIXTURE])
        .current_dir(repo())
        .output()?;
    let ok_err = String::from_utf8_lossy(&ok.stderr);
    assert!(
        usage_error(&ok_err)?.is_none(),
        "a perfectly good command was read as a usage error, so this gate would \
         fail on working documentation. stderr was:\n{ok_err}"
    );
    Ok(())
}

// ── The documentation runs somewhere it cannot touch the repository ────

/// The flags whose value is a filesystem path, read from the CLI definition.
///
/// Derived rather than listed. The first version of this gate kept a hand list
/// of six output flags, the documentation used eighteen more, and
/// `--run-provenance-file runs.jsonl` and `--redact-map ./redact-map.json`
/// wrote straight into the repository root on every test run -- beside the
/// source, untracked, and appended to each time. A list only covers the flags
/// somebody remembered.
///
/// `-I` / `--input` is excluded: an input is resolved against the repository
/// or replaced by the fixture, never sent to the sandbox.
fn path_flags() -> &'static BTreeMap<String, bool> {
    static FLAGS: std::sync::OnceLock<BTreeMap<String, bool>> = std::sync::OnceLock::new();
    FLAGS.get_or_init(derive_path_flags)
}

/// The walk behind [`path_flags`].
fn derive_path_flags() -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for arg in sipnab::cli::Cli::command().get_arguments() {
        let Some(names) = arg.get_value_names() else {
            continue;
        };
        // Split each value name into word tokens and match one exactly.
        // "PROFILE" contains "FILE" as a substring; it is not a file. A value
        // name may be `FILE|DIR|GLOB` or `ADDR[:PORT-RANGE]`, so the separators
        // are every non-letter.
        let tokens: Vec<String> = names
            .iter()
            .flat_map(|n| {
                n.to_string()
                    .to_uppercase()
                    .split(|c: char| !c.is_ascii_alphabetic())
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect();
        let is_path = tokens
            .iter()
            .any(|t| matches!(t.as_str(), "FILE" | "DIR" | "PATH" | "OUTPUT"));
        if !is_path || arg.get_long() == Some("input") {
            continue;
        }
        let is_dir = tokens.iter().any(|t| t == "DIR");
        if let Some(long) = arg.get_long() {
            out.insert(format!("--{long}"), is_dir);
        }
        if let Some(short) = arg.get_short() {
            out.insert(format!("-{short}"), is_dir);
        }
    }
    out
}

/// No argument handed to sipnab names a path outside the sandbox or the
/// repository's own read-only inputs.
///
/// Checked on every runnable documented invocation, so a flag the derivation
/// misses surfaces here by name instead of as a file somebody finds later in
/// `/var/log` or the repository root.
#[test]
fn no_argument_names_a_path_outside_the_sandbox_or_the_repository() -> Result<(), TestError> {
    let sandbox = test_scratch::ScratchDir::new("sipnab-doc-paths-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&sandbox)?;
    let binary = env!("CARGO_BIN_EXE_sipnab");
    let mut escapes = Vec::new();
    let mut checked = 0_usize;
    for (n, inv) in documented_invocations()?.iter().enumerate() {
        if !classify(&inv.text)?.is_run() {
            continue;
        }
        let Some(p) = prepare(&inv.text, &sandbox, n)? else {
            continue;
        };
        checked += 1;
        if !p.cwd.starts_with(&sandbox) {
            escapes.push(format!(
                "{}:{} runs in {}, outside the sandbox",
                inv.page,
                inv.line,
                p.cwd.display()
            ));
        }
        for token in &p.argv[1..] {
            let value = token.split_once('=').map_or(token.as_str(), |(_, v)| v);
            if !value.starts_with('/') {
                continue;
            }
            let inside = Path::new(value).starts_with(&sandbox)
                || Path::new(value).starts_with(repo())
                || value == binary;
            if !inside {
                escapes.push(format!("{}:{} hands sipnab {value}", inv.page, inv.line));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&sandbox);
    assert!(checked >= 200, "only {checked} invocation(s) were prepared");
    assert!(
        escapes.is_empty(),
        "{} documented invocation(s) would read or write outside the sandbox \
         and the repository's inputs:\n{}",
        escapes.len(),
        escapes.join("\n")
    );
    Ok(())
}

/// The path flags come from the CLI, and they include the ones that leaked.
#[test]
fn the_path_flags_are_read_from_the_cli_not_listed_by_hand() -> Result<(), TestError> {
    let flags = path_flags();
    assert!(
        flags.len() >= 25,
        "only {} path-taking flag(s) derived from the CLI: {:?}. The value-name \
         scan stopped matching, and everything it misses runs unsandboxed.",
        flags.len(),
        flags.keys().collect::<Vec<_>>()
    );
    for leaked in [
        "--run-provenance-file",
        "--redact-map",
        "--tui-audit-file",
        "--mcp-audit-file",
        "--export-vcon-dir",
        "--output",
        "-O",
    ] {
        assert!(
            flags.contains_key(leaked),
            "{leaked} takes a path and is not in the derived set"
        );
    }
    assert_eq!(
        flags.get("--export-vcon-dir"),
        Some(&true),
        "a DIR flag must be marked as one"
    );
    assert!(
        !flags.contains_key("--input") && !flags.contains_key("-I"),
        "the input flag is resolved against the repository, never sandboxed"
    );
    Ok(())
}

/// A documented example that writes a relative file writes it in the sandbox.
///
/// The effect, not the argv: the very line that left `runs.jsonl` in the
/// repository root, run through the same preparation the gate uses.
#[test]
fn a_documented_relative_output_lands_in_the_sandbox_not_the_repository() -> Result<(), TestError> {
    let doc = std::fs::read_to_string(repo().join("docs/recipes-share.md"))?;
    let line = doc
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("sipnab ") && l.contains("--run-provenance-file runs.jsonl"))
        .ok_or("docs/recipes-share.md no longer carries the runs.jsonl example this pins")?;

    let before = std::fs::metadata(repo().join("runs.jsonl"))
        .ok()
        .and_then(|m| m.modified().ok());
    let sandbox = test_scratch::ScratchDir::new("sipnab-doc-relative-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&sandbox)?;
    let p = prepare(line, &sandbox, 0)?.ok_or("the example splits into words")?;
    let out = Command::new(&p.argv[0])
        .args(&p.argv[1..])
        .current_dir(&p.cwd)
        .output()?;
    let written_in_sandbox = std::fs::read_dir(&p.cwd)
        .map(|d| {
            d.flatten()
                .any(|e| e.file_name().to_string_lossy().contains("runs"))
        })
        .unwrap_or(false);
    let after = std::fs::metadata(repo().join("runs.jsonl"))
        .ok()
        .and_then(|m| m.modified().ok());
    let _ = std::fs::remove_dir_all(&sandbox);

    assert!(
        written_in_sandbox,
        "the provenance record did not appear in the sandbox. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        before, after,
        "running the documented example touched runs.jsonl in the repository \
         root, which is the defect this exists to prevent"
    );
    Ok(())
}

// ── Every flag this gate names by hand is one sipnab has ───────────────

/// Every long and short name the CLI accepts, from clap.
fn cli_flag_names() -> BTreeSet<String> {
    let mut names = BTreeSet::from(["--help".to_owned(), "--version".to_owned()]);
    for arg in sipnab::cli::Cli::command().get_arguments() {
        if let Some(long) = arg.get_long() {
            names.insert(format!("--{long}"));
        }
        if let Some(aliases) = arg.get_all_aliases() {
            names.extend(aliases.into_iter().map(|a| format!("--{a}")));
        }
        if let Some(short) = arg.get_short() {
            names.insert(format!("-{short}"));
        }
    }
    names
}

/// Every flag name written inside a string literal in this file's code.
///
/// Comments are skipped: prose may discuss a flag that no longer exists. What
/// the gate actually MATCHES and SUBSTITUTES on is in its literals and regexes,
/// and that is where five invented names sat.
fn flag_names_this_file_uses() -> Result<BTreeSet<String>, TestError> {
    let src = std::fs::read_to_string(repo().join("tests/doc_commands_run_test.rs"))?;
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let literal = regex::Regex::new(r#"r?"((?:[^"\\]|\\.)*)""#)?;
    let long = regex::Regex::new(r"(?:^|[\s|(=\[`])(--[a-z][a-z0-9-]*[a-z0-9])(?:[\s|)=\]`]|$)")?;
    let short = regex::Regex::new(r"(?:^|[\s|(\[`])(-[A-Za-z])(?:[\s|)=\]`]|$)")?;
    let mut out = BTreeSet::new();
    for lit in literal.captures_iter(&code) {
        let body = lit.get(1).map_or("", |m| m.as_str());
        for re in [&long, &short] {
            for c in re.captures_iter(body) {
                out.insert(c[1].to_owned());
            }
        }
    }
    Ok(out)
}

/// Every flag name this gate matches or substitutes on is one the CLI defines.
///
/// The defect this pays for: `--hosts`, `--srtp-key-file`, `--metrics-only`,
/// `--watch` and `--wav-out` were all in this file, typed from memory, and none
/// was ever a sipnab flag. A pattern that names a flag nothing accepts matches
/// nothing, so it failed silently -- and `--metrics`, which does start a
/// listener, was missing from the server pattern the whole time.
#[test]
fn every_flag_this_gate_names_is_one_the_cli_defines() -> Result<(), TestError> {
    let real = cli_flag_names();
    assert!(
        real.len() >= 150 && real.contains("--input"),
        "only {} CLI flag name(s) read from clap: the walk is broken",
        real.len()
    );
    let used = flag_names_this_file_uses()?;
    assert!(
        used.contains("--call-report") && used.contains("-O"),
        "the literal scan found {used:?}, which misses flags this file plainly \
         uses: it is not reading the code"
    );
    let invented: Vec<&String> = used
        .iter()
        .filter(|f| f.as_str() != DELIBERATE_NON_FLAG && !real.contains(f.as_str()))
        .collect();
    assert!(
        invented.is_empty(),
        "this gate names flag(s) sipnab does not have: {invented:?}. A pattern \
         on a flag nothing accepts matches nothing and says so to nobody."
    );
    Ok(())
}

/// Every input-file flag takes a path, per the CLI.
///
/// Being a real flag is not enough: writing an empty file for a flag whose
/// value is a mode or a number would hand sipnab a path where it expects
/// something else, and the refusal would read as a documentation error.
#[test]
fn every_input_file_flag_takes_a_path() -> Result<(), TestError> {
    let paths = path_flags();
    for f in INPUT_FILE_FLAGS {
        assert!(
            paths.contains_key(*f),
            "INPUT_FILE_FLAGS names {f}, which the CLI does not declare as \
             taking a file or directory"
        );
    }
    Ok(())
}

/// The only non-flag in this file is the detector's probe, held in one place.
///
/// The check above exempts exactly that name. If the exemption could be used
/// twice, a real typo spelled like a probe would pass it.
#[test]
fn the_only_non_flag_in_this_file_is_the_detectors_probe() -> Result<(), TestError> {
    let src = std::fs::read_to_string(repo().join("tests/doc_commands_run_test.rs"))?;
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        code.matches(&format!("\"{DELIBERATE_NON_FLAG}\"")).count(),
        1,
        "{DELIBERATE_NON_FLAG} must be spelled as a literal exactly once -- in \
         its constant -- so the exemption covers one probe and no typo"
    );
    let real = cli_flag_names();
    let non_flags: Vec<String> = flag_names_this_file_uses()?
        .into_iter()
        .filter(|f| !real.contains(f))
        .collect();
    assert_eq!(
        non_flags,
        vec![DELIBERATE_NON_FLAG.to_owned()],
        "the non-flags named in this file must be exactly the detector's probe"
    );
    assert!(
        !real.contains(DELIBERATE_NON_FLAG),
        "{DELIBERATE_NON_FLAG} became a real flag, so the detector test would \
         watch clap ACCEPT it"
    );
    Ok(())
}

// ── ...and cannot reach the network either ──────────────────────────────

/// Every flag whose value is a network address or host, from clap.
///
/// Matched on the value NAME exactly (`ADDR`, `HOST`), not as a substring:
/// `--mcp-transport <TRANSPORT>` contains "PORT" and is not an address.
fn address_flags() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for arg in sipnab::cli::Cli::command().get_arguments() {
        let Some(names) = arg.get_value_names() else {
            continue;
        };
        if !names.iter().any(|n| {
            let n = n.to_string();
            n == "ADDR" || n == "HOST"
        }) {
            continue;
        }
        if let Some(long) = arg.get_long() {
            out.insert(format!("--{long}"));
        }
        if let Some(short) = arg.get_short() {
            out.insert(format!("-{short}"));
        }
    }
    out
}

/// Every address flag is classified as a bind, a send, or a filter.
///
/// The three tables are hand-written because meaning is not in the CLI
/// definition -- `ADDR` names a bind, a destination and an allowlist alike. So
/// the tables are audited against clap in both directions: a new address flag
/// fails here until someone decides what it does, and a table entry that is
/// not an address flag fails too.
#[test]
fn every_address_flag_is_classified_as_a_bind_a_send_or_a_filter() -> Result<(), TestError> {
    let derived = address_flags();
    assert!(
        derived.contains("--api") && derived.contains("--hep-send") && derived.len() >= 8,
        "only {} address flag(s) derived from the CLI: {derived:?}",
        derived.len()
    );
    let mut seen = BTreeMap::new();
    for (table, flags) in [
        ("BIND_FLAGS", BIND_FLAGS),
        ("SEND_FLAGS", SEND_FLAGS),
        ("ADDRESS_FILTER_FLAGS", ADDRESS_FILTER_FLAGS),
    ] {
        for f in flags {
            assert!(
                derived.contains(*f),
                "{table} names {f}, which the CLI does not declare as taking an address"
            );
            if let Some(other) = seen.insert(*f, table) {
                return Err(format!("{f} is in both {other} and {table}").into());
            }
        }
    }
    let unclassified: Vec<&String> = derived
        .iter()
        .filter(|f| !seen.contains_key(f.as_str()))
        .collect();
    assert!(
        unclassified.is_empty(),
        "these address flags are in no table, so a documented command using one \
         would run with the page's own address: {unclassified:?}"
    );
    Ok(())
}

/// No documented command, as run, binds anything but loopback or transmits
/// anywhere but the discard port.
#[test]
fn no_documented_command_binds_publicly_or_transmits_off_the_host() -> Result<(), TestError> {
    let sandbox = test_scratch::ScratchDir::new("sipnab-doc-addrs-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&sandbox)?;
    let mut offenses = Vec::new();
    let mut addressed = 0_usize;
    for (n, inv) in documented_invocations()?.iter().enumerate() {
        if !classify(&inv.text)?.is_run() {
            continue;
        }
        let Some(p) = prepare(&inv.text, &sandbox, n)? else {
            continue;
        };
        for pair in p.argv.windows(2) {
            let (flag, value) = (pair[0].as_str(), pair[1].as_str());
            let expected = if BIND_FLAGS.contains(&flag) {
                LOOPBACK_BIND
            } else if SEND_FLAGS.contains(&flag) {
                LOOPBACK_DISCARD
            } else if let Some((_, url)) = URL_SEND_FLAGS.iter().find(|(f, _)| *f == flag) {
                url
            } else {
                continue;
            };
            addressed += 1;
            if value != expected {
                offenses.push(format!("{}:{} runs {flag} {value}", inv.page, inv.line));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&sandbox);
    assert!(
        addressed >= 10,
        "only {addressed} bind or send argument(s) seen across the documentation, \
         which names at least a dozen: the check is not reaching them"
    );
    assert!(
        offenses.is_empty(),
        "these documented commands would bind publicly or transmit off the \
         host when run:\n{}",
        offenses.join("\n")
    );
    Ok(())
}

/// A documented forwarder command (`--vcon-forward`) runs bounded, posts only
/// to the discard port, reads an auth file the sandbox wrote, and is not handed
/// `-I`: the forwarder refuses every capture flag, so the fixture this gate
/// appends to other commands would turn a correct example into a usage error.
#[test]
fn a_forwarder_example_runs_on_loopback_with_no_capture_input()
-> Result<(), Box<dyn std::error::Error>> {
    let cmd = "sipnab --vcon-forward spool --vcon-forward-url https://api.vcon.store/v1/vcons \
               --vcon-forward-auth-file vcon-store.auth \
               --vcon-forward-replace-url 'https://api.vcon.store/v1/vcons/{uuid}' --vcon-forward-once";
    assert_eq!(
        classify(cmd)?,
        Plan::Bounded,
        "a polling forwarder never exits"
    );
    // Removed on drop, so a failing assertion below leaves nothing behind.
    let sandbox = tempfile::tempdir()?;
    let p = prepare(cmd, sandbox.path(), 0)?.ok_or("the command does not split")?;
    let value = |flag: &str| {
        p.argv
            .windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
            .unwrap_or_default()
    };
    assert!(
        !p.argv.iter().any(|a| a == "-I" || a == "--input"),
        "the forwarder was handed a capture input: {:?}",
        p.argv
    );
    assert_eq!(value("--vcon-forward-url"), LOOPBACK_DISCARD_URL);
    assert_eq!(
        value("--vcon-forward-replace-url"),
        LOOPBACK_DISCARD_REPLACE_URL
    );
    let auth = std::fs::read_to_string(value("--vcon-forward-auth-file")).unwrap_or_default();
    assert!(
        auth.starts_with("Authorization: Bearer "),
        "the sandbox wrote no usable auth file: {auth:?}"
    );
    Ok(())
}

/// A documented fetcher command (`--vcon-fetch`) reads only from the
/// discard port, with an auth file the sandbox wrote, writes into the
/// sandbox, and is not handed `-I`: the fetcher refuses every capture flag.
#[test]
fn a_fetcher_example_runs_on_loopback_with_no_capture_input()
-> Result<(), Box<dyn std::error::Error>> {
    let cmd = "sipnab --vcon-fetch 018bcfe5-6800-8a6b-a667-78f1c5213800 \
               --vcon-fetch-kind vcon-store --vcon-fetch-url https://api.vcon.store \
               --vcon-fetch-auth-file vcon-store.key --vcon-fetch-out fetched";
    // Removed on drop, so a failing assertion below leaves nothing behind.
    let sandbox = tempfile::tempdir()?;
    let p = prepare(cmd, sandbox.path(), 0)?.ok_or("the command does not split")?;
    let value = |flag: &str| {
        p.argv
            .windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
            .unwrap_or_default()
    };
    assert!(
        !p.argv.iter().any(|a| a == "-I" || a == "--input"),
        "the fetcher was handed a capture input: {:?}",
        p.argv
    );
    assert_eq!(value("--vcon-fetch-url"), LOOPBACK_DISCARD_FETCH_URL);
    let auth = std::fs::read_to_string(value("--vcon-fetch-auth-file")).unwrap_or_default();
    assert!(
        auth.starts_with("Authorization: Bearer "),
        "the sandbox wrote no usable auth file: {auth:?}"
    );
    assert!(
        Path::new(&value("--vcon-fetch-out")).starts_with(sandbox.path()),
        "the output directory is outside the sandbox: {:?}",
        p.argv
    );
    Ok(())
}

// ── Three defects this gate shipped, each with a test that would have caught it ──

/// An input redirection (`< uuids.txt`) is the shell's, not sipnab's, and a
/// `<` that opens a word (a placeholder such as `<call-id`) is not one.
///
/// `sipnab --vcon-fetch - ... < uuids.txt` ran with `<` and `uuids.txt` as
/// trailing BPF-filter positionals, which `--vcon-fetch` refuses.
#[test]
fn an_input_redirection_is_not_passed_as_arguments() -> Result<(), TestError> {
    assert_eq!(
        strip_redirection("sipnab --vcon-fetch - --vcon-fetch-out fetched < uuids.txt"),
        "sipnab --vcon-fetch - --vcon-fetch-out fetched"
    );
    assert_eq!(
        strip_redirection("sipnab -N -I a.pcap --call-report <call-id"),
        "sipnab -N -I a.pcap --call-report <call-id"
    );
    Ok(())
}

/// A trailing shell comment is not handed to sipnab as arguments.
///
/// `sipnab ... --report  # RFC 2833 / telephone-event` ran with `#`, `RFC`,
/// `2833`, `/` and the rest as trailing BPF-filter positionals, and the bare
/// `/` read as a path escaping the sandbox. `strip_redirection` drops a `#`
/// that begins a word, the way the shell does.
#[test]
fn a_trailing_shell_comment_is_not_passed_as_arguments() -> Result<(), TestError> {
    let stripped =
        strip_redirection("sipnab -N -I capture.pcap --report  # RFC 2833 / telephone-event");
    assert_eq!(
        stripped, "sipnab -N -I capture.pcap --report",
        "the comment survived into the command line"
    );
    // A `#` INSIDE a word (a fragment identifier, say) is not a comment.
    assert_eq!(
        strip_redirection("sipnab show-frame cap.pcap#5@abcd"),
        "sipnab show-frame cap.pcap#5@abcd",
        "a # mid-word is not a comment and must be kept"
    );
    // A `#` inside quotes is literal.
    assert_eq!(
        strip_redirection(r#"sipnab --filter "a # b""#),
        r#"sipnab --filter "a # b""#,
        "a quoted # is not a comment"
    );
    Ok(())
}

/// A value-name containing FILE as a substring is not a path flag.
///
/// `--capture-profile <PROFILE>` and `--mcp-tools <PROFILE>` take a named
/// profile, not a path. "PROFILE".contains("FILE") is true, so the first
/// version of `path_flags` replaced their values with sandbox paths and sipnab
/// refused `/tmp/.../signaling` and `/tmp/.../core` as invalid profiles.
#[test]
fn a_profile_flag_is_not_mistaken_for_a_path() -> Result<(), TestError> {
    let paths = path_flags();
    for not_a_path in ["--capture-profile", "--mcp-tools"] {
        assert!(
            !paths.contains_key(not_a_path),
            "{not_a_path} takes a PROFILE, not a path, but path_flags lists it \
             -- its value would be replaced with a sandbox path sipnab refuses"
        );
    }
    // The real path flags are still found.
    for is_a_path in ["--output", "--mcp-file-root", "--run-provenance-file"] {
        assert!(
            paths.contains_key(is_a_path),
            "{is_a_path} is a path flag and went missing"
        );
    }
    Ok(())
}

/// A command that escalates privilege is never run.
///
/// `--setup-caps` re-invokes sipnab through sudo and runs `setcap
/// cap_net_raw,cap_net_admin+ep` on the binary.
/// This was classified `Reads` at first, and on a host with passwordless sudo
/// the gate ran `sudo setcap` four times -- granting the debug binary the very
/// capability whose absence the capture-probe tests then measured.
#[test]
fn privilege_escalation_is_never_run_but_printing_a_filter_is() -> Result<(), TestError> {
    for cmd in ["sipnab --setup-caps", "sudo sipnab --setup-caps"] {
        assert_eq!(
            classify(cmd)?,
            Plan::SideEffects,
            "{cmd:?} would be RUN by this gate, and it acts on the host"
        );
    }
    assert_eq!(
        classify("sipnab fleet inventory --hosts /etc/sipnab/fleet/fleet.toml")?,
        Plan::SideEffects,
        "sipnab fleet connects to other hosts and is never run by this gate"
    );
    // An ordinary read beside them is not swept up.
    assert_eq!(classify("sipnab -N -I capture.pcap --report")?, Plan::Reads);
    assert_eq!(
        classify("sipnab -N -I capture.pcap --wireshark")?,
        Plan::Reads,
        "--wireshark prints a display filter without opening a GUI"
    );
    Ok(())
}

/// Every documented command runs with a home of its own, inside its sandbox
/// directory.
///
/// They inherited the developer's real `HOME`, so a documented command read
/// the real `~/.config` -- a local config file could change what the gate
/// saw -- and anything one wrote there landed in the real home. And once
/// the commands run side by side, a shared home is a shared file to race on.
/// A variable the documentation itself sets in front of a command still
/// wins: it is part of what the example says.
#[test]
fn every_command_gets_a_home_of_its_own_inside_the_sandbox() -> Result<(), TestError> {
    let sandbox = test_scratch::ScratchDir::new("sipnab-doc-home-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&sandbox)?;
    let p = prepare("sipnab --version", &sandbox, 7)?.ok_or("splits into words")?;
    let last = |env: &[(String, String)], key: &str| {
        env.iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    for key in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
    ] {
        let value = last(&p.env, key).ok_or_else(|| format!("{key} is not set: {:?}", p.env))?;
        assert!(
            Path::new(&value).starts_with(&p.cwd),
            "{key}={value} is outside the command's own directory {}",
            p.cwd.display()
        );
    }
    let documented = prepare("HOME=/documented sipnab --version", &sandbox, 8)?.ok_or("splits")?;
    assert_eq!(
        last(&documented.env, "HOME").as_deref(),
        Some("/documented"),
        "a HOME the example itself sets must win"
    );
    let _ = std::fs::remove_dir_all(&sandbox);
    Ok(())
}

// ── One fence rule for every documentation gate ────────────────────────

/// A fence indented inside a list item is walked.
///
/// The walk once matched a fence only at column 0, so a command under a
/// numbered step -- indented three spaces, which CommonMark and every
/// renderer read as a fence -- was never run. Twelve such commands sat in
/// `docs/` on 2026-10-09. `scripts/check-cookbook.py` read five of them,
/// because its parser, `lib_markdown.fences`, follows CommonMark; this one
/// did not.
#[test]
fn an_indented_fence_in_a_list_item_is_walked() -> Result<(), TestError> {
    let page =
        "1. Start it:\n\n   ```bash\n   sipnab -N -I capture.pcap --json\n   ```\n\n2. Next.\n";
    let found = invocations_in("fixture.md", page)?;
    assert_eq!(
        found
            .iter()
            .map(|i| (i.line, i.text.as_str()))
            .collect::<Vec<_>>(),
        vec![(4, "sipnab -N -I capture.pcap --json")],
        "the command in the indented fence was not walked"
    );
    // Four spaces is an indented code block, not a fence, for both parsers.
    let code_block = "    ```bash\n    sipnab -N -I capture.pcap\n    ```\n";
    assert!(invocations_in("fixture.md", code_block)?.is_empty());
    // A tilde fence is a fence too.
    let tilde = "~~~bash\nsipnab -N -I capture.pcap\n~~~\n";
    assert_eq!(invocations_in("fixture.md", tilde)?.len(), 1);
    Ok(())
}

/// The commands in indented fences on the real pages are in the walk.
///
/// Each was missed by the column-0 walk. Pinned by page and text, so the walk
/// cannot regress to column 0 unnoticed.
#[test]
fn the_documented_commands_in_indented_fences_are_walked() -> Result<(), TestError> {
    let all = documented_invocations()?;
    for (page, needle) in [
        ("auth.md", "--api-revoked-file /etc/sipnab/revoked.txt"),
        ("mcp-deploy.md", "sipnab --version"),
        ("mcp-protocol.md", "--mcp-max-concurrent 8"),
        (
            "mcp-protocol.md",
            "SIPNAB_LOG=mcp_audit=info sipnab -N --mcp",
        ),
        ("rest-api.md", "sipnab --api 127.0.0.1:8080"),
        (
            "troubleshooting.md",
            "--kill-scanner --recommend-block fail2ban",
        ),
        (
            "recipes-calls.md",
            "--call-report \"$CALL_ID\" --markdown > sbc.md",
        ),
    ] {
        assert!(
            all.iter()
                .any(|i| i.page == page && i.text.contains(needle)),
            "{page}: the command containing {needle:?} sits in an indented \
             fence and the walk did not reach it"
        );
    }
    Ok(())
}

/// The hand-written site pages are in the walk; the generated ones are not.
///
/// The docs index and the engineering notes are written for the site
/// directly, so no page under `docs/` carries their commands and nothing ran
/// them. The site's `tls-capture.md`, `plugins.md` and, since 0.5.232,
/// `integrations.md` became mirrors of the pages of the same name under
/// `docs/`, so their commands are walked there, under the docs page's name.
#[test]
fn the_hand_written_site_pages_are_walked_and_the_mirrors_are_not() -> Result<(), TestError> {
    let all = documented_invocations()?;
    let on = |page: &str| all.iter().filter(|i| i.page == page).count();
    for (page, at_least) in [
        ("integrations.md", 4),
        ("website/content/docs/_index.md", 3),
        ("tls-capture.md", 8),
        ("website/content/docs/api-clients.md", 1),
        ("plugins.md", 2),
        // A mirror of docs/benchmarks.md since 2026-12-11.
        ("benchmarks.md", 1),
    ] {
        assert!(
            on(page) >= at_least,
            "{page}: {} sipnab invocation(s) walked, expected at least {at_least}",
            on(page)
        );
    }
    let notes = all
        .iter()
        .filter(|i| i.page.starts_with("website/content/notes/"))
        .count();
    assert!(
        notes >= 30,
        "only {notes} invocation(s) walked under website/content/notes/"
    );
    // A mirror's commands are its source page's, walked under docs/.
    assert_eq!(
        on("website/content/docs/examples.md"),
        0,
        "a generated mirror was walked a second time"
    );
    assert_eq!(
        on("website/content/docs/benchmarks.md"),
        0,
        "the generated benchmarks mirror was walked a second time"
    );
    Ok(())
}

/// `tests/support/markdown.rs` and `scripts/lib_markdown.py` find the same
/// fences, on every page this gate walks and on a fixture of the shapes that
/// went wrong before.
///
/// The documentation gates are written in both languages:
/// `scripts/check-cookbook.py` reads the cookbook through `lib_markdown.fences`
/// and this file reads every page through `markdown::fences`. Two parsers can
/// only be one rule if something holds them to the same answer. This is that
/// check: line of each opener, language, and body, compared for every fence.
#[test]
fn the_rust_and_python_fence_parsers_agree() -> Result<(), TestError> {
    let mut paths: Vec<PathBuf> = walked_pages()?.into_iter().map(|(_, p)| p).collect();
    paths.push(repo().join("tests/fixtures/markdown-fences.md"));
    let script = "import json, sys\n\
                  sys.path.insert(0, 'scripts')\n\
                  from lib_markdown import fences\n\
                  out = {}\n\
                  for p in sys.argv[1:]:\n\
                  \x20   text = open(p, encoding='utf-8').read()\n\
                  \x20   out[p] = [[f.start + 1, f.lang, ''.join(l + '\\n' for l in f.body)] for f in fences(text)]\n\
                  print(json.dumps(out))";
    let out = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(script)
        .args(&paths)
        .current_dir(repo())
        .output()?;
    assert!(
        out.status.success(),
        "lib_markdown could not be run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let python: BTreeMap<String, Vec<(usize, String, String)>> =
        serde_json::from_slice(&out.stdout)?;
    let mut compared = 0_usize;
    for path in &paths {
        let text = std::fs::read_to_string(path)?;
        let rust: Vec<(usize, String, String)> = markdown::fences(&text)
            .into_iter()
            .map(|f| (f.line, f.lang, f.body))
            .collect();
        let key = path.display().to_string();
        let py = python
            .get(&key)
            .ok_or_else(|| format!("python returned nothing for {key}"))?;
        assert_eq!(
            &rust, py,
            "{key}: the Rust and Python fence parsers disagree"
        );
        compared += rust.len();
    }
    // `-I` drops the current directory from sys.path, so the explicit insert is
    // what found the module.
    assert!(compared >= 1000, "only {compared} fence(s) compared");
    let fixture = std::fs::read_to_string(repo().join("tests/fixtures/markdown-fences.md"))?;
    assert_eq!(
        markdown::fences(&fixture)
            .iter()
            .map(|f| (f.line, f.lang.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (7, "bash"),
            (13, "bash"),
            (29, "text"),
            (35, "markdown"),
            (41, "bash,ignore"),
            (47, "console"),
        ],
        "the fixture's fences are not the ones its prose describes"
    );
    Ok(())
}

/// No `sipnab` command sits in a fence indented four spaces or more.
///
/// Neither fence parser reads list structure, so a fence under a nested list
/// item, indented six spaces, is one a renderer shows and both parsers skip.
/// `docs/mcp-deploy.md` has six of them, holding `mkdir`, `tee`, `chmod` and
/// `systemctl` lines. The day one holds a sipnab command, this fails, rather
/// than the command going unrun.
#[test]
fn no_command_sits_in_a_fence_the_parsers_cannot_see() -> Result<(), TestError> {
    let starts = regex::Regex::new(INVOCATION_START)?;
    let deep = regex::Regex::new(r"^ {4,}(```|~~~)")?;
    let mut hidden = Vec::new();
    let mut deep_fences = 0_usize;
    for (name, page) in walked_pages()? {
        let text = markdown::blank_fences(&std::fs::read_to_string(&page)?);
        let lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            if !deep.is_match(lines[i]) {
                i += 1;
                continue;
            }
            deep_fences += 1;
            let marker = &lines[i].trim_start()[..3];
            i += 1;
            while i < lines.len() && !lines[i].trim_start().starts_with(marker) {
                if starts.is_match(lines[i].trim()) {
                    hidden.push(format!("{name}:{} {}", i + 1, lines[i].trim()));
                }
                i += 1;
            }
            i += 1;
        }
    }
    assert!(
        deep_fences >= 6,
        "only {deep_fences} deeply indented fence(s) seen: docs/mcp-deploy.md \
         alone has six, so the scan is not reading the pages"
    );
    assert!(
        hidden.is_empty(),
        "these sipnab commands sit in a fence indented four or more spaces, \
         which neither fence parser reads, so this gate cannot run them. \
         Indent the fence at most three spaces past its list marker's column, \
         or move it out of the nested list:\n{}",
        hidden.join("\n")
    );
    Ok(())
}

include!("support/child_lifetime.rs");
