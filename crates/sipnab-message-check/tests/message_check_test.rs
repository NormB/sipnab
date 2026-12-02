// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The message check without a sipnab build (COMMIT-MSG-HOOK-BUILDS-CARGO).
//!
//! scripts/check-message-identity.sh ran an `#[ignore]`d test of
//! tests/private_identity_test.rs, and an integration test links the whole
//! library, so every commit message check built sipnab: `git merge` in a new
//! worktree compiled 3.4 GiB into its target outside the build slots. The
//! rules now sit in tests/support/message_identity.rs, which that test and this
//! crate's binary both compile; the script runs the binary.
//!
//! These tests drive the binary (its verdicts and exit statuses) and the
//! script (that it runs the binary, never `cargo test`, and that a binary which
//! is missing, fails, or exits 0 without checking never passes a message).
//! Every script run puts a recording `cargo` first on PATH, so a script that
//! still reached for cargo is seen and builds nothing.

#[path = "../../../tests/support/executable.rs"]
mod executable;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestError = Box<dyn std::error::Error>;

const BIN: &str = env!("CARGO_BIN_EXE_sipnab-message-check");
const CLEAN: &str = "sipnab-message-check: clean";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn script() -> PathBuf {
    repo().join("scripts/check-message-identity.sh")
}

/// A scratch directory of this test's own under the crate's target.
fn scratch(tag: &str) -> Result<PathBuf, TestError> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("message-check-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn message(dir: &Path, text: &str) -> Result<PathBuf, TestError> {
    let path = dir.join("message.txt");
    std::fs::write(&path, text)?;
    Ok(path)
}

fn run_bin(root: &Path, file: &Path, whole: Option<&str>) -> Result<Output, TestError> {
    let mut cmd = Command::new(BIN);
    cmd.arg("--root")
        .arg(root)
        .arg(file)
        .env_remove("SIPNAB_MESSAGE_WHOLE");
    if let Some(w) = whole {
        cmd.env("SIPNAB_MESSAGE_WHOLE", w);
    }
    Ok(cmd.output()?)
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn both(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// A directory with a `cargo` that records its arguments and fails, put
/// first on PATH for every script run.
fn recording_cargo(dir: &Path) -> Result<(PathBuf, PathBuf), TestError> {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin)?;
    let log = dir.join("cargo-args");
    executable::write_executable(
        &bin.join("cargo"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 101\n",
            log.display()
        ),
    )?;
    Ok((bin, log))
}

/// The script over `file`, with `check_bin` as SIPNAB_MESSAGE_CHECK_BIN
/// (None: unset) and the recording cargo first on PATH.
fn run_script(
    dir: &Path,
    file: &Path,
    check_bin: Option<&Path>,
    whole: Option<&str>,
) -> Result<(Output, String), TestError> {
    let (cargo_dir, log) = recording_cargo(dir)?;
    let path = format!(
        "{}:{}",
        cargo_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut cmd = Command::new("bash");
    cmd.arg(script())
        .arg(file)
        .env("PATH", path)
        .env_remove("SIPNAB_MESSAGE_WHOLE")
        .env_remove("SIPNAB_MESSAGE_CHECK_BIN");
    if let Some(b) = check_bin {
        cmd.env("SIPNAB_MESSAGE_CHECK_BIN", b);
    }
    if let Some(w) = whole {
        cmd.env("SIPNAB_MESSAGE_WHOLE", w);
    }
    let out = cmd.output()?;
    let cargo = std::fs::read_to_string(&log).unwrap_or_default();
    Ok((out, cargo))
}

/// A stand-in for the binary: prints `text` and exits with `code`.
fn stub_bin(dir: &Path, text: &str, code: i32) -> Result<PathBuf, TestError> {
    let path = dir.join("stub-check");
    let body = dir.join("stub-output");
    std::fs::write(&body, text)?;
    executable::write_executable(
        &path,
        &format!("#!/bin/sh\ncat '{}'\nexit {code}\n", body.display()),
    )?;
    Ok(path)
}

// ---------------------------------------------------------------- the binary

#[test]
fn success_a_clean_message_exits_0_and_says_how_many_lines_it_read() -> Result<(), TestError> {
    let dir = scratch("clean")?;
    let out = run_bin(
        &repo(),
        &message(&dir, "docs: a clean message\n\nNothing private.\n")?,
        None,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "a clean message passes: {}",
        both(&out)
    );
    assert_eq!(
        stdout(&out).trim(),
        format!("{CLEAN} (3 lines read)"),
        "the clean line names the lines read"
    );
    Ok(())
}

/// One planted line per class, each built from pieces so that no line of
/// this file names an identity itself: tests/private_identity_test.rs scans
/// every tracked file and exempts only the files that define the rules.
fn planted() -> Vec<(&'static str, String)> {
    vec![
        ("A", ["built on th", "or-02"].concat()),
        ("B", ["deployed to opens", "ips-1"].concat()),
        ("C", ["see host.go", "es.com"].concat()),
        ("D", ["reached 10.0", ".0.40"].concat()),
        ("E", ["read /home/ga", "tor/notes"].concat()),
        ("G", ["ask someone@", "gma", "il.com"].concat()),
        (
            "H",
            [
                "Co-Auth",
                "ored-By: Cla",
                "ude <noreply@",
                "anthro",
                "pic.com>",
            ]
            .concat(),
        ),
    ]
}

/// The planted class A line.
fn host_line() -> String {
    planted().remove(0).1
}

/// The line git writes above the diff that `git commit -v` appends.
const SCISSORS: &str = "# ------------------------ >8 ------------------------";

#[test]
fn success_each_line_class_is_refused_with_its_class() -> Result<(), TestError> {
    for (class, line) in planted() {
        let dir = scratch(&format!("class-{class}"))?;
        let out = run_bin(
            &repo(),
            &message(&dir, &format!("fix: a change\n\n{line}\n"))?,
            None,
        )?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "class {class} is refused: {}",
            both(&out)
        );
        assert!(
            stdout(&out).contains(&format!("line 3: class {class}:")),
            "class {class} is named: {}",
            stdout(&out)
        );
    }
    Ok(())
}

#[test]
fn success_an_address_in_a_trailer_is_class_i() -> Result<(), TestError> {
    let dir = scratch("trailer")?;
    let out = run_bin(
        &repo(),
        &message(
            &dir,
            "fix: a change\n\nBody.\n\nReported-by: A Person <someone@example.org>\n",
        )?,
        None,
    )?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "a trailer address is refused: {}",
        both(&out)
    );
    assert!(
        stdout(&out).contains("class I:"),
        "the trailer class is named: {}",
        stdout(&out)
    );
    Ok(())
}

#[test]
fn success_whole_mode_reads_past_the_scissors_line() -> Result<(), TestError> {
    let dir = scratch("scissors")?;
    let file = message(
        &dir,
        &format!("fix: a change\n{SCISSORS}\n{}\n", host_line()),
    )?;
    let cut = run_bin(&repo(), &file, None)?;
    assert_eq!(
        cut.status.code(),
        Some(0),
        "the editor mode stops at the scissors: {}",
        both(&cut)
    );
    let whole = run_bin(&repo(), &file, Some("1"))?;
    assert_eq!(
        whole.status.code(),
        Some(1),
        "the whole mode reads past it: {}",
        both(&whole)
    );
    Ok(())
}

#[test]
fn failure_a_whole_mode_other_than_1_is_an_error() -> Result<(), TestError> {
    let dir = scratch("whole-bad")?;
    let out = run_bin(&repo(), &message(&dir, "docs: clean\n")?, Some("yes"))?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "a bad mode is an error: {}",
        both(&out)
    );
    assert!(
        both(&out).contains("SIPNAB_MESSAGE_WHOLE is 'yes'"),
        "the error names the value: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn failure_an_unreadable_message_is_an_error() -> Result<(), TestError> {
    let dir = scratch("unreadable")?;
    let out = run_bin(&repo(), &dir.join("absent.txt"), None)?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "nothing read is not clean: {}",
        both(&out)
    );
    assert!(
        both(&out).contains("cannot read the message"),
        "the error says why: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn failure_a_root_without_the_dco_script_is_an_error() -> Result<(), TestError> {
    let dir = scratch("no-root")?;
    let out = run_bin(&dir, &message(&dir, "docs: clean\n")?, None)?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "a root with no scripts/check-dco.py is refused: {}",
        both(&out)
    );
    assert!(
        both(&out).contains("scripts/check-dco.py"),
        "the error names the script: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn failure_wrong_arguments_are_an_error() -> Result<(), TestError> {
    let out = Command::new(BIN).arg("only-one").output()?;
    assert_eq!(out.status.code(), Some(2), "a usage error: {}", both(&out));
    assert!(
        both(&out).contains("usage:"),
        "the usage is printed: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn edge_an_empty_message_reads_no_lines_and_passes() -> Result<(), TestError> {
    let dir = scratch("empty")?;
    let out = run_bin(&repo(), &message(&dir, "")?, None)?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "an empty message names nothing: {}",
        both(&out)
    );
    assert_eq!(
        stdout(&out).trim(),
        format!("{CLEAN} (0 lines read)"),
        "zero lines are reported"
    );
    Ok(())
}

#[test]
fn edge_the_noreply_sign_off_follows_check_dco_py_read_at_run_time() -> Result<(), TestError> {
    // In pieces, so no line of this file is an address at a domain somebody
    // owns (tests/private_identity_test.rs g1 scans every tracked file).
    let text = [
        "fix: a change\n\nBody.\n\nSigned-off-by: A Person <12345+someone@",
        "users.noreply.",
        "github.com>\n",
    ]
    .concat();
    let text = text.as_str();
    let dir = scratch("dco-real")?;
    let real = run_bin(&repo(), &message(&dir, text)?, None)?;
    assert_eq!(
        real.status.code(),
        Some(0),
        "the noreply alias passes with the real pattern: {}",
        both(&real)
    );
    // A root whose check-dco.py holds no pattern: the alias is no longer
    // known, and the trailer is refused, so the pattern is read from the
    // script at run time and not built in.
    let fake = scratch("dco-fake")?;
    std::fs::create_dir_all(fake.join("scripts"))?;
    std::fs::write(fake.join("scripts/check-dco.py"), "# no pattern here\n")?;
    let out = run_bin(&fake, &message(&fake, text)?, None)?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "without the pattern the trailer is refused: {}",
        both(&out)
    );
    Ok(())
}

// ---------------------------------------------------------------- the script

#[test]
fn success_the_script_passes_a_clean_message_silently() -> Result<(), TestError> {
    let dir = scratch("script-clean")?;
    let (out, cargo) = run_script(
        &dir,
        &message(&dir, "docs: clean\n")?,
        Some(Path::new(BIN)),
        None,
    )?;
    assert_eq!(out.status.code(), Some(0), "clean: {}", both(&out));
    assert_eq!(both(&out), "", "a clean message prints nothing");
    assert_eq!(cargo, "", "a named binary runs without cargo");
    Ok(())
}

#[test]
fn success_the_script_prints_the_findings_and_exits_1() -> Result<(), TestError> {
    let dir = scratch("script-found")?;
    let (out, _) = run_script(
        &dir,
        &message(&dir, &format!("fix: x\n\n{}\n", host_line()))?,
        Some(Path::new(BIN)),
        None,
    )?;
    assert_eq!(out.status.code(), Some(1), "found: {}", both(&out));
    assert!(
        stdout(&out).contains("names a private identity") && stdout(&out).contains("class A:"),
        "the report: {}",
        stdout(&out)
    );
    Ok(())
}

#[test]
fn success_the_script_passes_the_whole_mode_to_the_binary() -> Result<(), TestError> {
    let dir = scratch("script-whole")?;
    let file = message(&dir, &format!("fix: x\n{SCISSORS}\n{}\n", host_line()))?;
    let (cut, _) = run_script(&dir, &file, Some(Path::new(BIN)), None)?;
    assert_eq!(cut.status.code(), Some(0), "editor mode: {}", both(&cut));
    let (whole, _) = run_script(&dir, &file, Some(Path::new(BIN)), Some("1"))?;
    assert_eq!(whole.status.code(), Some(1), "whole mode: {}", both(&whole));
    Ok(())
}

#[test]
fn failure_a_binary_that_exits_0_without_the_clean_line_checked_nothing() -> Result<(), TestError> {
    let dir = scratch("script-silent")?;
    let stub = stub_bin(&dir, "", 0)?;
    let (out, _) = run_script(&dir, &message(&dir, "docs: clean\n")?, Some(&stub), None)?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "a silent pass is not a pass: {}",
        both(&out)
    );
    assert!(
        both(&out).contains("NOT CHECKED"),
        "it says so: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn failure_a_missing_binary_fails_loudly() -> Result<(), TestError> {
    let dir = scratch("script-missing")?;
    let (out, _) = run_script(
        &dir,
        &message(&dir, "docs: clean\n")?,
        Some(&dir.join("no-such-binary")),
        None,
    )?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "a missing binary is an error: {}",
        both(&out)
    );
    assert!(
        both(&out).contains("NOT CHECKED"),
        "it says so: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn failure_a_binary_that_could_not_run_is_an_error() -> Result<(), TestError> {
    let dir = scratch("script-err")?;
    let stub = stub_bin(&dir, "sipnab-message-check: cannot read the message\n", 2)?;
    let (out, _) = run_script(&dir, &message(&dir, "docs: clean\n")?, Some(&stub), None)?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "exit 2 passes through: {}",
        both(&out)
    );
    assert!(
        both(&out).contains("cannot read the message"),
        "with its reason: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn failure_an_unknown_exit_status_is_an_error() -> Result<(), TestError> {
    let dir = scratch("script-odd")?;
    let stub = stub_bin(&dir, "", 3)?;
    let (out, _) = run_script(&dir, &message(&dir, "docs: clean\n")?, Some(&stub), None)?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "an exit status the protocol lacks is an error: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn failure_an_exit_1_without_a_report_is_not_a_finding() -> Result<(), TestError> {
    // A program that failed for its own reason (a panic, a wrong binary) exits
    // 1 as well; only the report makes it a refusal of the message.
    let dir = scratch("script-bare-1")?;
    let stub = stub_bin(&dir, "thread 'main' panicked\n", 1)?;
    let (out, _) = run_script(&dir, &message(&dir, "docs: clean\n")?, Some(&stub), None)?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "exit 1 alone is NOT CHECKED: {}",
        both(&out)
    );
    assert!(
        both(&out).contains("NOT CHECKED"),
        "it says so: {}",
        both(&out)
    );
    Ok(())
}

#[test]
fn edge_without_a_named_binary_the_script_runs_this_crate_never_cargo_test() -> Result<(), TestError>
{
    let dir = scratch("script-cargo")?;
    let file = message(&dir, "docs: clean\n")?;
    let (out, cargo) = run_script(&dir, &file, None, None)?;
    // The recording cargo fails, so the check is NOT CHECKED, loudly.
    assert_eq!(
        out.status.code(),
        Some(2),
        "a cargo that failed checked nothing: {}",
        both(&out)
    );
    let first = cargo.lines().next().unwrap_or_default();
    assert!(
        first.starts_with("run --locked --quiet -p sipnab-message-check -- --root "),
        "the script builds and runs only this crate, never `cargo test`: {cargo:?}"
    );
    assert!(
        !cargo.contains("private_identity_test"),
        "the sipnab test is never built: {cargo:?}"
    );
    Ok(())
}

#[test]
fn edge_the_script_needs_exactly_one_readable_file() -> Result<(), TestError> {
    let dir = scratch("script-usage")?;
    let none = Command::new("bash").arg(script()).output()?;
    assert_eq!(none.status.code(), Some(2), "no argument: {}", both(&none));
    let (missing, cargo) = run_script(&dir, &dir.join("absent.txt"), Some(Path::new(BIN)), None)?;
    assert_eq!(
        missing.status.code(),
        Some(2),
        "an unreadable file: {}",
        both(&missing)
    );
    assert_eq!(cargo, "", "nothing is built for a file that cannot be read");
    Ok(())
}

#[test]
fn edge_a_long_report_is_read_whole() -> Result<(), TestError> {
    // Past a pipe buffer: the script must read all of it, never stop early.
    let dir = scratch("script-long")?;
    let mut text = String::from("the message names a private identity.\n");
    for i in 0..20_000 {
        text.push_str(&format!(
            "  line {i}: class A: {} and padded to be long enough\n",
            host_line()
        ));
    }
    let stub = stub_bin(&dir, &text, 1)?;
    let (out, _) = run_script(&dir, &message(&dir, "fix: x\n")?, Some(&stub), None)?;
    assert_eq!(out.status.code(), Some(1), "findings: exit 1");
    assert!(
        stdout(&out).contains("line 19999: class A:"),
        "the last finding is printed"
    );
    Ok(())
}
