// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `-O` on a live run exists from the start, whether or not a packet comes.
//!
//! The file used to be opened by the first packet. Until one came there was
//! nothing for a script to wait for, SIGUSR1 rotated nothing, and a listener
//! that heard nobody all night left no file to say so. A HEP listener on
//! loopback shows it without a capture device or root.
#![cfg(all(unix, feature = "hep"))]

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error>;

/// The capture files in `dir`.
fn files(dir: &Path) -> Result<Vec<std::path::PathBuf>, TestError> {
    let mut found: Vec<_> = std::fs::read_dir(dir)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    found.sort();
    Ok(found)
}

/// Wait until `dir` holds `n` files with a header in them.
fn until(dir: &Path, n: usize) -> Result<(), TestError> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let whole = files(dir)?
            .iter()
            .filter(|f| std::fs::metadata(f).is_ok_and(|m| m.len() >= 24))
            .count();
        if whole >= n {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("{n} files wanted, {:?} there", files(dir)?).into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A listener nobody talks to: its output is there at once, SIGUSR1 rotates
/// it, and both files are captures sipnab reads, with no packets in them.
#[test]
fn a_silent_listener_has_an_output_that_rotates() -> Result<(), TestError> {
    for format in [&[][..], &["--pcapng"][..]] {
        let dir = tempfile::tempdir()?;
        let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(["--no-config", "-N", "-L", "127.0.0.1:0", "-O"])
            .arg(dir.path().join("out.pcap"))
            .args(format)
            .env("SIPNAB_LOG", "off")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .tied_to_test()
            .spawn()?;
        until(dir.path(), 1)?;
        let pid = libc::pid_t::try_from(child.id())?;
        // SAFETY: a signal to the child this test started and has not reaped.
        let sent = unsafe { libc::kill(pid, libc::SIGUSR1) };
        assert_eq!(sent, 0, "SIGUSR1 reaches the listener");
        until(dir.path(), 2)?;
        // SAFETY: as above.
        let sent = unsafe { libc::kill(pid, libc::SIGTERM) };
        assert_eq!(sent, 0, "SIGTERM reaches the listener");
        assert_eq!(child.wait()?.code(), Some(0), "{format:?}");

        for file in files(dir.path())? {
            let read = Command::new(env!("CARGO_BIN_EXE_sipnab"))
                .args(["--no-config", "-N", "-I"])
                .arg(&file)
                .output()?;
            assert_eq!(
                read.status.code(),
                Some(0),
                "{format:?} {file:?}: {}",
                String::from_utf8_lossy(&read.stderr)
            );
        }
    }
    Ok(())
}

include!("support/child_lifetime.rs");
