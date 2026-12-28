// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A program sipnab starts does not hold the pipe that carries TLS secrets.
//!
//! `--keylog-fd` and a `--keylog` FIFO hand sipnab the keys of live sessions.
//! sipnab also starts programs of the operator's choice, and a program holds
//! every descriptor its parent did not mark close-on-exec: it could read the
//! secrets, or take them from sipnab. Until 0.6.1 it held both.
//!
//! Each test runs the real binary, has the program it starts list its own
//! descriptors from `/proc/self/fd`, and looks for the pipe by name there.

#![cfg(all(target_os = "linux", feature = "native", feature = "tls"))]

use std::path::Path;
use std::process::{Command, Stdio};

#[path = "support/run.rs"]
mod run;

type TestError = Box<dyn std::error::Error>;

/// A capture with one SIP call, so `--on-dialog-exec` runs.
const CALL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sip_call.pcap");

/// Run sipnab over [`CALL`] with `args`, from a shell that ends in `redirect`
/// and with a key pipe as its standard input. Returns the name `/proc` gives
/// that pipe. Its writer is closed, so sipnab reads its end and goes on.
fn sipnab_with_key_pipe(redirect: &str, args: &[&str]) -> Result<String, TestError> {
    use std::os::fd::AsRawFd as _;
    let (reader, writer) = std::io::pipe()?;
    drop(writer);
    let name = std::fs::read_link(format!("/proc/self/fd/{}", reader.as_raw_fd()))?;
    let home = tempfile::tempdir()?;
    let mut command = Command::new("sh");
    command
        .args(["-c", &format!("exec \"$0\" \"$@\" {redirect}")])
        .arg(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-I", CALL])
        .args(args)
        .stdin(Stdio::from(reader));
    for (key, value) in run::config_isolation(home.path()) {
        command.env(key, value);
    }
    let out = command.output()?;
    assert!(
        out.status.success(),
        "sipnab {args:?} {redirect}: {}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(name.display().to_string())
}

/// The shell command that appends its own descriptors to `list`.
fn list_descriptors(list: &Path) -> String {
    format!("ls -l /proc/self/fd >> '{}'", list.display())
}

/// What the program wrote to `list`; an error when it did not run.
fn listed(list: &Path) -> Result<String, TestError> {
    let text = std::fs::read_to_string(list)
        .map_err(|e| format!("the program wrote no list of its descriptors: {e}"))?;
    if !text.contains("/proc/") {
        return Err(format!("not a list of descriptors: {text}").into());
    }
    Ok(text)
}

/// Descriptor 3, as a supervisor hands it over, and standard input, as a
/// shell pipeline does. The run without `--keylog-fd` shows that the program
/// would hold descriptor 3, so the list can show the pipe. A hook never gets
/// the standard input of sipnab, with the option or without it.
#[test]
fn a_hook_does_not_hold_the_keylog_fd() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    for (redirect, fd) in [("3<&0 </dev/null", "3"), ("", "0")] {
        let held = dir.path().join(format!("held-{fd}"));
        let hook = list_descriptors(&held);
        let pipe = sipnab_with_key_pipe(redirect, &["--on-dialog-exec", &hook])?;
        assert_eq!(
            listed(&held)?.contains(&pipe),
            fd == "3",
            "descriptor {fd}: a hook inherits what sipnab is not told about, except \
             standard input, or this test cannot see the pipe"
        );

        let kept = dir.path().join(format!("kept-{fd}"));
        let hook = list_descriptors(&kept);
        let args = ["--keylog-fd", fd, "--on-dialog-exec", &hook];
        let pipe = sipnab_with_key_pipe(redirect, &args)?;
        let list = listed(&kept)?;
        assert!(
            !list.contains(&pipe),
            "a hook holds the key pipe {pipe} of --keylog-fd {fd}:\n{list}"
        );
    }
    Ok(())
}

/// With the keys on standard input, a hook still has a standard input: one
/// that has ended, so a hook that reads it goes on at once.
#[test]
fn a_hook_reads_nothing_where_the_keys_came_in() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let seen = dir.path().join("seen");
    let hook = format!("wc -c >> '{}'", seen.display());
    sipnab_with_key_pipe("", &["--keylog-fd", "0", "--on-dialog-exec", &hook])?;
    let seen = std::fs::read_to_string(&seen)?;
    assert!(
        !seen.is_empty() && seen.lines().all(|l| l.trim() == "0"),
        "a hook must read an empty standard input, got: {seen:?}"
    );
    Ok(())
}

/// A FIFO named by `--keylog`, which sipnab opens itself.
#[test]
fn a_hook_does_not_hold_the_keylog_fifo() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let fifo = dir.path().join("sip.keys");
    let made = Command::new("mkfifo").arg(&fifo).status()?;
    assert!(made.success(), "mkfifo: {made}");
    let list = dir.path().join("list");
    let hook = list_descriptors(&list);
    let keys = fifo.to_str().ok_or("a UTF-8 path")?;
    sipnab_with_key_pipe("</dev/null", &["--keylog", keys, "--on-dialog-exec", &hook])?;
    let list = listed(&list)?;
    assert!(
        !list.contains("sip.keys"),
        "a hook holds the key FIFO:\n{list}"
    );
    Ok(())
}

/// `--archive-password-command` runs before sipnab reads its keys, and holds
/// the pipe no more than a later program does.
#[cfg(feature = "archive")]
#[test]
fn the_password_command_does_not_hold_the_keylog_fd() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    for (redirect, fd) in [("3<&0 </dev/null", "3"), ("", "0")] {
        let list = dir.path().join(format!("list-{fd}"));
        let script = dir.path().join("password.sh");
        std::fs::write(&script, format!("{}\necho pw\n", list_descriptors(&list)))?;
        let command = format!("sh '{}'", script.display());
        let args = ["--keylog-fd", fd, "--archive-password-command", &command];
        let pipe = sipnab_with_key_pipe(redirect, &args)?;
        let list = listed(&list)?;
        assert!(
            !list.contains(&pipe),
            "the password command holds the key pipe {pipe} of --keylog-fd {fd}:\n{list}"
        );
    }
    Ok(())
}
