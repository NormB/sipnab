// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The two pages for a new user show what sipnab prints.
//!
//! `docs/get-started.md` and `docs/tasks.md` tell a reader who has never used
//! sipnab to run a command and compare the result with the page. So a `text`
//! block directly after a `bash` block is the whole standard output of that
//! command, and this test runs each such pair in page order, in one directory
//! that holds the sample captures the pages download. A command without a
//! `text` block after it is run too when it starts with `sipnab -N`, because
//! a later one can read the file it writes.
#![cfg(feature = "full")]

use std::path::Path;
use std::process::{Command, Output};

type TestError = Box<dyn std::error::Error>;

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

/// The files the two pages download, under `tests/`.
const SAMPLES: [&str; 4] = [
    "pcap-samples/sip-problem-call.pcap",
    "pcap-samples/Asterisk_ZFONE_XLITE.pcap",
    "fixtures/tls_unread/tls13_gcm.pcap",
    "fixtures/tls_unread/tls13_gcm.keylog",
];

/// The fenced blocks of `md`: language and text, in order.
fn fences(md: &str) -> Result<Vec<(String, String)>, TestError> {
    let fence = regex::Regex::new(r"(?ms)^```(\w+)\n(.*?)\n```$")?;
    Ok(fence
        .captures_iter(md)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect())
}

/// `text` without the spaces that pad each line and without blank ends.
fn trimmed(text: &str) -> String {
    text.lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim_matches('\n')
        .to_string()
}

/// Run `command` in `dir` by a shell that finds the built sipnab first.
fn run(command: &str, dir: &Path) -> Result<Output, TestError> {
    let built = Path::new(env!("CARGO_BIN_EXE_sipnab"));
    let bin = built.parent().ok_or("the built binary has no directory")?;
    let path = std::env::var("PATH")?;
    Ok(Command::new("sh")
        .args(["-c", command])
        .current_dir(dir)
        .env("PATH", format!("{}:{path}", bin.display()))
        .env("HOME", dir)
        .env("NO_COLOR", "1")
        .output()?)
}

/// Run the commands of `page` and compare each output it shows. Returns how
/// many it compared.
fn compare(page: &str) -> Result<usize, TestError> {
    let dir = tempfile::tempdir()?;
    for sample in SAMPLES {
        let from = repo().join("tests").join(sample);
        let name = from.file_name().ok_or("a sample has no file name")?;
        let to = dir.path().join(name);
        std::fs::copy(&from, &to)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    let blocks = fences(&std::fs::read_to_string(repo().join(page))?)?;
    let mut compared = 0;
    for (i, (language, command)) in blocks.iter().enumerate() {
        let shown = blocks
            .get(i + 1)
            .filter(|(next, _)| next == "text")
            .map(|(_, text)| text);
        // `capture.pcap` stands for a file of the reader's own.
        let runs = command.starts_with("sipnab -N") && !command.contains("-I capture.pcap");
        if language != "bash" || !(runs || shown.is_some()) {
            continue;
        }
        let out = run(command, dir.path())?;
        if let Some(text) = shown {
            let stdout = String::from_utf8_lossy(&out.stdout);
            // `wc` pads its count with spaces on the left on macOS and not on Linux.
            let printed: &str = if command.ends_with("| wc -l") {
                stdout.trim()
            } else {
                &stdout
            };
            assert_eq!(
                trimmed(printed),
                trimmed(text),
                "{page} shows another output for `{command}`; standard error:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            compared += 1;
        } else {
            assert!(
                out.status.success(),
                "`{command}` in {page} exited {:?}:\n{}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    Ok(compared)
}

#[test]
fn getting_started_shows_what_sipnab_prints() -> Result<(), TestError> {
    assert_eq!(compare("docs/get-started.md")?, 3, "outputs compared");
    Ok(())
}

#[test]
fn the_task_page_shows_what_sipnab_prints() -> Result<(), TestError> {
    assert_eq!(compare("docs/tasks.md")?, 7, "outputs compared");
    Ok(())
}
