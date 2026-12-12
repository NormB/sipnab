// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A generated file must not be committed without the inputs it derives from.
//!
//! `main` broke four times in one session on one mistake wearing four faces:
//! `--features vcon` failing to compile because the pre-push matrix builds the
//! working tree; `docs/design/testing-matrix.md` losing seven flags to an
//! un-rebuilt binary, then gaining two that do not exist on `main` because it
//! WAS rebuilt, from a tree holding other agents' unfinished work; and
//! `EXPECTED_WIKI_LINKS` raised for documentation that never got committed.
//!
//! All four are `commit <subset of a dirty tree>` plus `generate from disk`.
//!
//! **The reason this needs a gate at STAGING time rather than a test.** After
//! the fact, no local check can see it: the working tree is self-consistent.
//! `coverage_matrix_test` passed on my machine both times it was wrong, because
//! my `cli.rs` and my matrix agreed with each other. Only CI, which checks out
//! the commit alone, disagreed. The question "does this artifact describe the
//! COMMIT" can only be asked of the index.

#[path = "../src/test_scratch.rs"]
mod test_scratch;

use std::path::{Path, PathBuf};
use std::process::Command;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

#[path = "support/tracked.rs"]
mod tracked;
use tracked::git;

fn script() -> PathBuf {
    repo().join("scripts/check-generated-inputs-staged.py")
}

/// The script under test, run in `dir`, with each hook git variable among
/// `names` removed.
///
/// Scrubbed for the same reason the fixture's git is, one layer further out.
/// The script under test shells out to git itself, so under `git commit` it
/// inherited the hook's `GIT_DIR` and `GIT_INDEX_FILE` and read the
/// REPOSITORY BEING COMMITTED TO instead of the fixture beside it. Four tests
/// here then reported on the real tree's staging: they passed when the hook was
/// run by hand, where those variables are unset, and failed only under a real
/// `git commit`. Scrubbing the child git was never enough while the child
/// PYTHON kept the variables and handed them on.
fn script_command<I>(dir: &Path, names: I) -> Command
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut cmd = Command::new("python3");
    cmd.arg(script()).current_dir(dir);
    git::scrub_names(&mut cmd, names);
    cmd
}

fn run_in(dir: &Path) -> Result<(i32, String), TestError> {
    let out = script_command(dir, std::env::vars_os().map(|(name, _)| name)).output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.code().unwrap_or(-1), text))
}

/// A scratch repository with one generated artifact and one input.
///
/// A real fixture rather than a mocked git: the whole rule is about what `git
/// diff --cached` reports, and a fake index would test the fake.
struct Scratch(test_scratch::ScratchDir);

/// The names `cmd` removes from the environment it passes on.
fn removed(cmd: &Command) -> std::collections::BTreeSet<String> {
    cmd.get_envs()
        .filter(|(_, v)| v.is_none())
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect()
}

/// A hook's environment, as `git commit` in a linked worktree exports it, plus
/// names that are not git's.
fn hook_names() -> Vec<std::ffi::OsString> {
    [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_WORK_TREE",
        "GIT_PREFIX",
        "GIT_COMMON_DIR",
        "GIT_EDITOR",
        "PATH",
        "HOME",
        "MY_GIT_DIR",
    ]
    .iter()
    .map(std::ffi::OsString::from)
    .collect()
}

/// The fixture's git removes every hook variable, or the fixtures write to the
/// real repository: under `git commit`, a fixture's `git add` would stage into
/// the repository being committed to. A partial commit surfaced it — its
/// temporary index is where the fixture's staging went, and two tests here
/// failed reading state they had never written.
#[test]
fn fixture_git_scrubs_the_hooks_environment() -> Result<(), TestError> {
    let mut cmd = git::isolated(Path::new("."));
    let got = removed(git::scrub_names(&mut cmd, hook_names()));
    for var in [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
    ] {
        assert!(got.contains(var), "{var} not scrubbed: {got:?}");
    }
    for var in ["PATH", "HOME", "MY_GIT_DIR"] {
        assert!(
            !got.contains(var),
            "{var} is not a git variable, yet removed: {got:?}"
        );
    }
    // And `isolated` itself applies the scrub to the environment it runs in.
    let from_env: std::collections::BTreeSet<String> = std::env::vars_os()
        .map(|(k, _)| k)
        .filter(|k| git::is_hook_git_var(k))
        .map(|k| k.to_string_lossy().into_owned())
        .collect();
    assert!(
        from_env.is_subset(&removed(&git::isolated(Path::new(".")))),
        "git::isolated keeps a hook variable of this environment: {from_env:?}"
    );
    Ok(())
}

/// **First of two tests owed** for the commit that failed only under a real
/// `git commit`. The runner scrubs what the fixture's git scrubs.
///
/// `fixture_git_scrubs_the_hooks_environment` above proves the child GIT is
/// clean and proved nothing about the child PYTHON, which is the process that
/// actually reads the index in every test here.
#[test]
fn the_script_runner_scrubs_the_hooks_environment() -> Result<(), TestError> {
    let got = removed(&script_command(Path::new("."), hook_names()));
    for var in [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_WORK_TREE",
        "GIT_PREFIX",
        "GIT_COMMON_DIR",
    ] {
        assert!(
            got.contains(var),
            "{var} reaches the script under test; under `git commit` it would \
             then read the repository being committed to rather than the \
             fixture"
        );
    }
    Ok(())
}

/// **Second of two.** Both children scrub the SAME set.
///
/// The leak was not a missing variable, it was a second list. Both children now
/// take the set from `git::scrub_names`, and this compares what each removes
/// from one environment: this process's own (a hook's, under `git commit`)
/// plus the planted hook names. `git::isolated` always reads this process's
/// environment, so the runner must be given it too, as `run_in` does.
#[test]
fn every_child_that_talks_to_git_scrubs_the_same_variables() -> Result<(), TestError> {
    let names = || {
        std::env::vars_os()
            .map(|(name, _)| name)
            .chain(hook_names())
    };
    let mut fixture = git::isolated(Path::new("."));
    let from_git = removed(git::scrub_names(&mut fixture, names()));
    let from_runner = removed(&script_command(Path::new("."), names()));
    assert_eq!(
        from_git, from_runner,
        "the fixture's git and the script runner remove different variables"
    );
    assert!(
        from_git.contains("GIT_INDEX_FILE"),
        "GIT_INDEX_FILE is the one a partial commit sets, and the one that \
         sent a fixture's staging into the real repository"
    );
    Ok(())
}

impl Scratch {
    fn new(name: &str) -> Result<Self, TestError> {
        let dir = test_scratch::ScratchDir::new(&format!("sipnab-staged-{name}-"))
            .map_err(|e| format!("scratch dir: {e}"))?;
        std::fs::create_dir_all(dir.join("src"))?;
        let git = |args: &[&str]| -> Result<(), TestError> {
            git::isolated(&*dir).args(args).output()?;
            Ok(())
        };
        git(&["init", "-q"])?;
        git(&["config", "user.email", "t@example.invalid"])?;
        git(&["config", "user.name", "t"])?;
        std::fs::write(dir.join("Cargo.toml"), "[package]\nversion = \"1\"\n")?;
        std::fs::write(dir.join("Cargo.lock"), "sipnab 1\n")?;
        git(&["add", "-A"])?;
        git(&["commit", "-qm", "base"])?;
        Ok(Self(dir))
    }
    fn git(&self, args: &[&str]) -> Result<(), TestError> {
        git::isolated(&*self.0).args(args).output()?;
        Ok(())
    }
    fn write(&self, rel: &str, body: &str) -> Result<(), TestError> {
        std::fs::write(self.0.join(rel), body)?;
        Ok(())
    }
}

/// 1. The real repository satisfies the rule.
#[test]
fn this_repository_stages_generated_files_with_their_inputs() -> Result<(), TestError> {
    let (code, text) = run_in(repo())?;
    assert!(
        code == 0 || code == 1,
        "the checker did not run cleanly (exit {code}):\n{text}"
    );
    if code == 1 {
        // Not a hard failure here: a developer mid-edit legitimately has a
        // dirty tree. The gate that BLOCKS is the pre-commit hook, which runs
        // against the index at the moment it matters.
        eprintln!("staged/unstaged mismatch present in the worktree:\n{text}");
    }
    Ok(())
}

/// 2. Staging an artifact while its input stays behind is refused.
///
/// This is the exact shape of all four breakages.
#[test]
fn staging_a_generated_file_without_its_input_is_refused() -> Result<(), TestError> {
    let s = Scratch::new("mismatch")?;
    s.write("Cargo.toml", "[package]\nversion = \"2\"\n")?;
    s.write("Cargo.lock", "sipnab 2\n")?;
    s.git(&["add", "Cargo.lock"])?; // output staged, input left behind
    let (code, text) = run_in(&s.0)?;
    assert_eq!(
        code, 1,
        "staging Cargo.lock while Cargo.toml is modified and unstaged must be \
         refused; the committed lockfile would describe the worktree.\n{text}"
    );
    assert!(
        text.contains("Cargo.toml"),
        "the refusal must NAME the input left behind, or it cannot be acted \
         on:\n{text}"
    );
    Ok(())
}

/// 3. Staging both together is accepted.
///
/// Without this the rule is satisfiable by refusing everything, which would
/// make the gate unusable and get it removed.
#[test]
fn staging_the_input_alongside_the_artifact_is_accepted() -> Result<(), TestError> {
    let s = Scratch::new("together")?;
    s.write("Cargo.toml", "[package]\nversion = \"2\"\n")?;
    s.write("Cargo.lock", "sipnab 2\n")?;
    s.git(&["add", "Cargo.toml", "Cargo.lock"])?;
    let (code, text) = run_in(&s.0)?;
    assert_eq!(
        code, 0,
        "input and artifact staged together must pass:\n{text}"
    );
    Ok(())
}

/// 4. A dirty input with nothing staged is not the gate's business.
///
/// Ordinary mid-edit state. A gate that fired here would fire constantly and
/// get bypassed, which is how a real gate dies.
#[test]
fn a_dirty_worktree_with_an_empty_index_is_left_alone() -> Result<(), TestError> {
    let s = Scratch::new("dirty")?;
    s.write("Cargo.toml", "[package]\nversion = \"2\"\n")?;
    let (code, text) = run_in(&s.0)?;
    assert_eq!(code, 0, "nothing staged means nothing to judge:\n{text}");
    assert!(text.contains("nothing staged"), "{text}");
    Ok(())
}

/// 5. An UNTRACKED input counts.
///
/// The concurrent-agent case specifically: a brand-new module under `src/mcp/`
/// is an input to the testing matrix exactly as much as an edited one, and
/// `git diff --name-only` alone does not report it.
#[test]
fn an_untracked_input_is_treated_as_a_modified_one() -> Result<(), TestError> {
    let s = Scratch::new("untracked")?;
    std::fs::create_dir_all(s.0.join("src/mcp"))?;
    std::fs::create_dir_all(s.0.join("docs/design"))?;
    s.write("src/mcp/brand_new.rs", "// a new module\n")?;
    s.write("docs/design/testing-matrix.md", "| flag |\n")?;
    s.git(&["add", "docs/design/testing-matrix.md"])?;
    let (code, text) = run_in(&s.0)?;
    assert_eq!(
        code, 1,
        "a new untracked module under src/mcp/ is an input to the testing \
         matrix; leaving it unstaged means the committed matrix describes a \
         program the commit does not contain.\n{text}"
    );
    assert!(text.contains("brand_new.rs"), "{text}");
    Ok(())
}

/// 6. Outside a git work tree it REFUSES rather than passing.
///
/// "Cannot answer" and "nothing wrong" must be different outcomes. A checker
/// that exits 0 when it cannot look is the failure this repository keeps
/// rediscovering.
#[test]
fn outside_a_work_tree_it_refuses_instead_of_passing() -> Result<(), TestError> {
    let dir =
        test_scratch::ScratchDir::new("sipnab-nogit-").map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&dir)?;
    let (code, text) = run_in(&dir)?;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        code, 2,
        "outside a work tree the answer is 'cannot check', not 'clean':\n{text}"
    );
    Ok(())
}

/// 7. The artifact map is not empty and names real paths.
///
/// A map that drifted to nothing would let every test above pass while the gate
/// examined no artifact at all.
#[test]
fn the_generated_artifact_map_names_paths_that_exist() -> Result<(), TestError> {
    let body = std::fs::read_to_string(script())?;
    let start = body.find("DERIVED = {").ok_or("the DERIVED map")?;
    let end = body[start..].find("\n}").ok_or("map end")? + start;
    let map = &body[start..end];
    let artifacts: Vec<&str> = map
        .lines()
        .filter_map(|l| l.trim().strip_prefix('"'))
        .filter_map(|l| l.split('"').next())
        .collect();
    assert!(
        artifacts.len() >= 3,
        "only {} artifacts mapped; the gate is watching almost nothing: {artifacts:?}",
        artifacts.len()
    );
    for a in &artifacts {
        let p = repo().join(a);
        assert!(
            p.exists(),
            "DERIVED names `{a}`, which does not exist. A map entry pointing at \
             nothing silently protects nothing"
        );
    }
    Ok(())
}

/// 8. `pre-commit` runs it.
///
/// The script only helps at staging time, and only if something invokes it
/// there. Unrun, it rots while the hook keeps printing OK for the rest.
#[test]
fn the_pre_commit_hook_runs_the_staged_inputs_check() -> Result<(), TestError> {
    let hook = std::fs::read_to_string(repo().join(".githooks/pre-commit"))?;
    assert!(
        hook.contains("scripts/check-generated-inputs-staged.py"),
        ".githooks/pre-commit does not run the staged-inputs check, so the rule \
         that would have caught four separate breakages is enforced by nothing"
    );
    Ok(())
}

// ── Per call: every git command comes from tests/support/git.rs ─────────
//
// GATE-GIT-ENV-PER-FILE. The rule this replaced (until 2026-12-11) decided per
// FILE: a file passed when `env_remove("GIT_DIR")`, `.env("GIT_DIR"` or a
// `GIT_*` removal loop appeared anywhere in it, so one guarded git call passed
// every other call in the file, a second, unguarded `git init` in a temporary
// directory included. The rule below decides per CALL, in the one form a text
// scan can decide without guessing what a builder chain does: no test builds a
// `git` command itself. `git::isolated` (every
// hook variable removed) and `git::project` (read-only, inside the work tree)
// are the only constructors, and each refuses its misuse at run time.

/// The module allowed to name the `git` program.
const GIT_MODULE: &str = "tests/support/git.rs";

/// The 1-based lines of `src` that build a command for the `git` program
/// directly: `Command::new("git")` or `OsStr::new("git")`, in any spelling of
/// the string literal (`"git"`, `r"git"`, `r#"git"#`) and with any whitespace
/// inside the parentheses. Text in comments and in string literals is not code
/// and is not reported.
///
/// A program named through a variable (`Command::new(program)`) is not seen;
/// the literal is what a scan can decide.
fn direct_git_commands(src: &str) -> Vec<usize> {
    let tokens = code_tokens(src);
    let mut lines = Vec::new();
    for (i, window) in tokens.windows(4).enumerate() {
        let [(_, ctor), (_, open), (_, arg), (_, close)] = window else {
            continue;
        };
        let names_git = matches!(arg, Token::Str(s) if s == "git");
        let builds = matches!(ctor, Token::Path(p) if p.ends_with("Command::new") || p.ends_with("OsStr::new"));
        let call = matches!(open, Token::Punct('(')) && matches!(close, Token::Punct(')' | ','));
        if builds && call && names_git {
            lines.push(tokens[i].0);
        }
    }
    lines
}

/// One token of Rust source, as far as [`direct_git_commands`] needs.
#[derive(Debug, PartialEq)]
enum Token {
    /// An identifier path such as `std::process::Command::new`.
    Path(String),
    /// The contents of a string literal (escapes kept as written).
    Str(String),
    /// Any other character outside whitespace, comments and literals.
    Punct(char),
}

/// When a raw string literal starts at `chars[i]` (`r"`, `r#"`, `br"`,
/// `br#"`, at the start of a token), the length of its `r`/`br` prefix.
fn raw_string_prefix(chars: &[char], i: usize) -> Option<usize> {
    if i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_') {
        return None;
    }
    let prefix = match (chars.get(i), chars.get(i + 1)) {
        (Some('r'), _) => 1,
        (Some('b'), Some('r')) => 2,
        _ => return None,
    };
    let hashes = chars[i + prefix..]
        .iter()
        .take_while(|&&h| h == '#')
        .count();
    (chars.get(i + prefix + hashes) == Some(&'"')).then_some(prefix)
}

/// The tokens of `src`, each with its 1-based line, with comments (nested
/// block comments included), whitespace and char literals dropped.
fn code_tokens(src: &str) -> Vec<(usize, Token)> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut line = 1;
    let mut i = 0;
    // Advances past `chars[i]`, counting newlines.
    let step = |i: &mut usize, line: &mut usize| {
        if chars[*i] == '\n' {
            *line += 1;
        }
        *i += 1;
    };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    step(&mut i, &mut line);
                }
            }
        } else if let Some(prefix) = raw_string_prefix(&chars, i) {
            // A raw string: `r` or `br`, any number of #, then a quote.
            i += prefix - 1;
            let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
            let start_line = line;
            i += 2 + hashes;
            let mut text = String::new();
            while i < chars.len() {
                let closes = chars[i] == '"'
                    && chars[i + 1..]
                        .iter()
                        .take(hashes)
                        .filter(|&&h| h == '#')
                        .count()
                        == hashes
                    && chars.len() >= i + 1 + hashes;
                if closes {
                    i += 1 + hashes;
                    break;
                }
                text.push(chars[i]);
                step(&mut i, &mut line);
            }
            out.push((start_line, Token::Str(text)));
        } else if c == '"' {
            let start_line = line;
            i += 1;
            let mut text = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    text.push(chars[i]);
                    step(&mut i, &mut line);
                }
                text.push(chars[i]);
                step(&mut i, &mut line);
            }
            i += 1;
            out.push((start_line, Token::Str(text)));
        } else if c == '\'' {
            // A char literal ('x', '\n', '\'', '"') is skipped whole; a
            // lifetime ('a) is a quote followed by an identifier with no
            // closing quote, and only its quote is skipped.
            if next == Some('\\') {
                // Quote, backslash and the escaped character, then up to the
                // closing quote (`'\u{1F600}'` runs longer).
                i += 3;
                while i < chars.len() && chars[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if chars.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                i += 1;
            }
        } else if c.is_alphanumeric() || c == '_' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_alphanumeric()
                    || chars[i] == '_'
                    || (chars[i] == ':' && chars.get(i + 1) == Some(&':'))
                    || (chars[i] == ':' && i > 0 && chars[i - 1] == ':'))
            {
                i += 1;
            }
            out.push((line, Token::Path(chars[start..i].iter().collect())));
        } else if c.is_whitespace() {
            step(&mut i, &mut line);
        } else {
            out.push((line, Token::Punct(c)));
            i += 1;
        }
    }
    out
}

/// The planted fixture the backlog entry asks for: one guarded call and one
/// unguarded `git init` in a temporary directory, in one file. The per-file
/// rule passed it (seen red against that rule on 2026-12-11); the per-call
/// rule reports the unguarded call's line.
#[test]
fn an_unguarded_call_beside_a_scrubbed_one_is_reported() {
    let src = "fn fixture(dir: &Path) {\n\
               \x20   let mut ok = Command::new(\"git\");\n\
               \x20   ok.current_dir(dir).env_remove(\"GIT_DIR\");\n\
               \x20   let tmp = std::env::temp_dir();\n\
               \x20   Command::new(\"git\").args([\"init\"]).current_dir(&tmp).output();\n\
               }\n";
    assert_eq!(
        direct_git_commands(src),
        [2, 5],
        "both direct calls are reported, the unguarded `git init` on line 5 among them"
    );
}

/// The same hole when the guard SETS `GIT_DIR` on another call.
#[test]
fn an_unguarded_call_beside_one_that_sets_git_dir_is_reported() {
    let src = "let tmp = tempdir();\n\
               Command::new(\"git\").env(\"GIT_DIR\", &gitdir).arg(\"status\");\n\
               Command::new(\"git\").args([\"config\", \"user.name\", \"t\"]).current_dir(&tmp);\n\
               git(&[\"init\"]);\n";
    assert_eq!(
        direct_git_commands(src),
        [2, 3],
        "the unguarded `git config` on line 3 is reported"
    );
}

/// The same hole when the guard is a loop removing every `GIT_*` variable.
#[test]
fn an_unguarded_call_beside_a_git_star_loop_is_reported() {
    let src = "fn ok(dir: &Path) -> Command {\n\
               \x20   let mut c = std::process::Command::new(\"git\");\n\
               \x20   for (k, _) in std::env::vars_os() {\n\
               \x20       if k.to_string_lossy().starts_with(\"GIT_\") { c.env_remove(k); }\n\
               \x20   }\n\
               \x20   c\n\
               }\n\
               fn bad(tmp: &Path) { std::process::Command::new(\"git\").arg(\"add\").current_dir(tmp); }\n";
    assert_eq!(
        direct_git_commands(src),
        [2, 8],
        "the unguarded `git add` on line 8 is reported"
    );
}

/// Every spelling of a direct `git` command is reported.
#[test]
fn every_spelling_of_a_direct_git_command_is_reported() {
    for (src, why) in [
        ("Command::new(\"git\")", "plain literal"),
        ("std::process::Command::new(\"git\")", "full path"),
        ("Command::new( \"git\" )", "spaces inside the parentheses"),
        (
            "Command::new(\n    \"git\",\n)",
            "the formatter's one-argument-per-line form",
        ),
        ("Command::new(r\"git\")", "raw string"),
        ("Command::new(r#\"git\"#)", "raw string with hashes"),
        (
            "trailer_command(std::ffi::OsStr::new(\"git\"))",
            "OsStr naming the program",
        ),
    ] {
        assert_eq!(direct_git_commands(src), [1], "{why}: {src:?}");
    }
}

/// Text that only MENTIONS a git command is not one.
#[test]
fn comments_strings_and_other_programs_are_not_reported() {
    for (src, why) in [
        ("// Command::new(\"git\") in a comment", "line comment"),
        ("/* Command::new(\"git\") */ let x = 1;", "block comment"),
        (
            "/* outer /* Command::new(\"git\") */ still comment */",
            "nested block comment",
        ),
        (
            "let s = \"Command::new(\\\"git\\\")\";",
            "inside a string literal",
        ),
        (
            "let s = r#\"Command::new(\"git\")\"#;",
            "inside a raw string literal",
        ),
        ("Command::new(\"gitk\")", "another program"),
        (
            "Command::new(\"python3\").arg(\"git\")",
            "git as an argument, not the program",
        ),
        (
            "git::isolated(dir).args([\"init\"])",
            "the shared constructor",
        ),
        (
            "let q = '\"'; let r = 'a'; fn f<'a>(x: &'a str) {}",
            "char literals and lifetimes",
        ),
    ] {
        assert!(direct_git_commands(src).is_empty(), "{why}: {src:?}");
    }
    // A quote in a char literal does not open a string that hides the call
    // after it.
    assert_eq!(
        direct_git_commands("let q = '\"';\nCommand::new(\"git\");"),
        [2],
        "a char literal holding a quote must not swallow the next line"
    );
    assert_eq!(
        direct_git_commands(
            "let a = '\\''; let b = '\\\\'; let c = b'\"';\nCommand::new(\"git\");"
        ),
        [2],
        "escaped char literals and a byte char holding a quote end where they end"
    );
    assert_eq!(
        direct_git_commands("let s = br#\"a \" b\"#;\nCommand::new(\"git\");"),
        [2],
        "a raw byte string holding a quote ends at its closing quote and hashes"
    );
}

/// Over `(path, source)` pairs: how many direct `git` commands
/// [`GIT_MODULE`] holds, and every `path:line` outside it that builds one.
fn direct_git_commands_in(sources: &[(String, String)]) -> (usize, Vec<String>) {
    let mut direct = Vec::new();
    let mut in_module = 0;
    for (rel, src) in sources {
        let lines = direct_git_commands(src);
        if rel == GIT_MODULE {
            in_module = lines.len();
            continue;
        }
        direct.extend(lines.iter().map(|line| format!("{rel}:{line}")));
    }
    (in_module, direct)
}

/// The tree rule reports a planted file and exempts only the module.
#[test]
fn the_tree_rule_reports_every_file_but_the_module() {
    let sources = [
        (GIT_MODULE.to_owned(), "OsStr::new(\"git\")".to_owned()),
        (
            "tests/planted_test.rs".to_owned(),
            "fn ok() {}\nCommand::new(\"git\").arg(\"init\");".to_owned(),
        ),
        (
            "tests/support/other.rs".to_owned(),
            "Command::new(\"git\")".to_owned(),
        ),
        (
            "tests/clean_test.rs".to_owned(),
            "git::isolated(dir)".to_owned(),
        ),
    ];
    let (in_module, direct) = direct_git_commands_in(&sources);
    assert_eq!(
        in_module, 1,
        "the module's own literal is counted, not reported"
    );
    assert_eq!(
        direct,
        ["tests/planted_test.rs:2", "tests/support/other.rs:1"],
        "every direct call outside the module is reported, a support file included"
    );
}

/// **The rule over the tree.** No test file builds a `git` command itself;
/// `tests/support/git.rs` is the one module that does.
#[test]
fn every_git_command_in_the_tests_is_built_by_the_shared_module() -> Result<(), TestError> {
    let files = tracked::ls_files(repo(), &["--", "tests/*.rs", "tests/**/*.rs"])?;
    assert!(
        files.len() > 40,
        "only {} test file(s) listed; the listing is broken and this gate covers nothing",
        files.len()
    );
    let sources: Vec<(String, String)> = files
        .iter()
        .map(|rel| {
            let src = std::fs::read_to_string(repo().join(rel)).unwrap_or_default();
            (rel.clone(), src)
        })
        .collect();
    let (in_module, direct) = direct_git_commands_in(&sources);
    assert_eq!(
        in_module, 1,
        "{GIT_MODULE} names the program once, in `program()`; the scan found {in_module} \
         there, so it no longer recognizes the call it bans"
    );
    assert!(
        direct.is_empty(),
        "these lines build a `git` command outside {GIT_MODULE}:\n  {}\n\
         Use `git::isolated(dir)` for a repository of the test's own (it removes every \
         hook GIT_* variable) or `git::project(dir, args)` for a read-only question to \
         the repository under test. Under `git commit` the hook exports GIT_DIR and \
         GIT_INDEX_FILE, and a git that inherits them in a fixture writes to the \
         repository being committed to.",
        direct.join("\n  ")
    );
    Ok(())
}

// ── The shared module's own rules ───────────────────────────────────────

/// Which names are a hook's git variables.
#[test]
fn the_hook_git_variables_are_every_git_underscore_name() {
    for name in [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_WORK_TREE",
        "GIT_X_9",
        "GIT_",
    ] {
        assert!(
            git::is_hook_git_var(std::ffi::OsStr::new(name)),
            "{name} is a hook variable"
        );
    }
    for name in [
        "GITX",
        "git_dir",
        "MY_GIT_DIR",
        "GIT",
        "GIT_A.B",
        "GIT_A-B",
        "GIT_\u{e9}",
    ] {
        assert!(
            !git::is_hook_git_var(std::ffi::OsStr::new(name)),
            "{name} is not one: clear_git_env's `GIT_[A-Za-z0-9_]*=` pattern does not match it"
        );
    }
}

/// `scripts/lib-git-sandbox.sh`'s `clear_git_env` and `git::is_hook_git_var`
/// are one definition: run the shell function on an environment of chosen
/// names and compare what it leaves with what the Rust predicate keeps.
#[test]
fn the_shell_sandbox_clears_exactly_the_rust_set() -> Result<(), TestError> {
    let names = [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_X_9",
        // Not `GIT_A.B`: a name that is not a shell identifier never becomes a
        // shell variable (dash drops it from the environment it passes on), so
        // the shell side has no answer to compare; the Rust side keeps it
        // because git reads no such name.
        "GITX",
        "MY_GIT_DIR",
        "git_dir",
    ];
    let mut sh = Command::new("sh");
    sh.arg("-c")
        .arg(". scripts/lib-git-sandbox.sh && clear_git_env && env")
        .current_dir(repo())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default());
    for name in names {
        sh.env(name, "/nonexistent.example.invalid");
    }
    let out = sh.output()?;
    assert!(
        out.status.success(),
        "clear_git_env did not run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let left = String::from_utf8_lossy(&out.stdout);
    let survivors: std::collections::BTreeSet<&str> = left
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, _)| k)
        .collect();
    for name in names {
        let shell_kept = survivors.contains(name);
        let rust_kept = !git::is_hook_git_var(std::ffi::OsStr::new(name));
        assert_eq!(
            shell_kept,
            rust_kept,
            "{name}: clear_git_env {} it, git::is_hook_git_var {} it",
            if shell_kept { "keeps" } else { "unsets" },
            if rust_kept { "keeps" } else { "removes" }
        );
    }
    assert!(
        survivors.contains("PATH") && survivors.contains("GITX"),
        "the comparison read the environment the shell printed: {survivors:?}"
    );
    Ok(())
}

/// `git::project` runs a read-only subcommand inside the work tree.
#[test]
fn project_runs_read_only_questions_inside_the_work_tree() {
    let root = git::project_root();
    for (dir, args) in [
        (root.clone(), vec!["rev-parse", "--show-toplevel"]),
        (root.clone(), vec!["status", "--porcelain"]),
        (root.clone(), vec!["show", ":Cargo.lock"]),
        (root.join("docs"), vec!["log", "-1"]),
        (root.clone(), vec!["worktree", "list", "--porcelain"]),
        (root.clone(), vec!["cat-file", "--batch"]),
    ] {
        assert_eq!(
            git::project_refusal(&root, &dir, &args),
            None,
            "{args:?} in {} is a read-only question to the project",
            dir.display()
        );
    }
}

/// `git::project` refuses a directory outside the work tree: that is a
/// fixture, and a git there would inherit the hook's environment.
#[test]
fn project_refuses_a_directory_outside_the_work_tree() -> Result<(), TestError> {
    let root = git::project_root();
    let outside = test_scratch::ScratchDir::new("sipnab-git-project-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    for dir in [
        outside.path().to_path_buf(),
        std::path::PathBuf::from("/nonexistent.example.invalid"),
        std::path::PathBuf::from("/"),
    ] {
        let why = git::project_refusal(&root, &dir, &["rev-parse", "HEAD"]);
        assert!(
            why.as_deref().is_some_and(|w| w.contains("git::isolated")),
            "{} is outside the work tree and must be refused, naming the \
             constructor to use instead: {why:?}",
            dir.display()
        );
    }
    Ok(())
}

/// `git::project` refuses every subcommand that writes.
#[test]
fn project_refuses_a_subcommand_that_writes() {
    let root = git::project_root();
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.name", "t"],
        vec!["add", "-A"],
        vec!["commit", "-qm", "x"],
        vec!["tag", "v1"],
        vec!["worktree", "add", "x"],
        vec!["checkout", "main"],
        vec![],
    ] {
        let why = git::project_refusal(&root, &root, &args);
        assert!(
            why.as_deref().is_some_and(|w| w.contains("read-only")),
            "{args:?} writes (or names no subcommand) and must be refused: {why:?}"
        );
    }
}

/// `git::project` keeps the hook's environment and points git at the
/// directory with `-C`, so a later `current_dir` cannot move it.
#[test]
fn project_inherits_the_environment_and_pins_the_directory() -> Result<(), TestError> {
    let root = git::project_root();
    let cmd = git::project(&root, &["rev-parse"])?;
    assert!(
        git::project("/", &["rev-parse"]).is_err(),
        "a refused question builds no command"
    );
    assert_eq!(cmd.get_program(), "git", "the program");
    let args: Vec<_> = cmd.get_args().collect();
    assert_eq!(
        args,
        [
            std::ffi::OsStr::new("-C"),
            root.as_os_str(),
            std::ffi::OsStr::new("rev-parse")
        ],
        "`-C <dir>` precedes the subcommand"
    );
    assert_eq!(
        cmd.get_envs().count(),
        0,
        "the environment is inherited untouched: under a hook GIT_INDEX_FILE names \
         the index being committed, the one a gate must read"
    );
    Ok(())
}

/// `git::isolated` runs git in the directory it is given.
#[test]
fn isolated_runs_git_in_the_given_directory() {
    let cmd = git::isolated(Path::new("/nonexistent.example.invalid"));
    assert_eq!(cmd.get_program(), "git", "the program");
    assert_eq!(
        cmd.get_current_dir(),
        Some(Path::new("/nonexistent.example.invalid")),
        "the directory"
    );
}

/// The work tree is found from the crate directory.
#[test]
fn the_project_root_is_the_work_tree() {
    let root = git::project_root();
    assert!(
        root.join(".git").exists(),
        "{} holds no .git",
        root.display()
    );
    assert!(
        root.join("Cargo.toml").is_file() && root.join("tests/support/git.rs").is_file(),
        "{} is not this repository's work tree",
        root.display()
    );
}
