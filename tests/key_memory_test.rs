// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What a run with decryption keys costs in memory.
//!
//! Such a run locks its memory so that keys cannot reach swap. The lock once
//! filled the 1 GiB the allocator only reserves, and kept every page of the
//! capture file.

#![cfg(all(target_os = "linux", feature = "native", feature = "tls"))]

use std::io::Write as _;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::process::{Command, Stdio};

#[path = "support/mod.rs"]
mod support;

/// A test failure as an error, for the workspace's own test style.
type TestError = Box<dyn std::error::Error>;

/// Frames in the capture, each as long as a record may be.
const FRAMES: u64 = 4096;

/// Bytes of one frame.
const FRAME: u64 = 65_535;

/// The most memory any child of this process has used, in kB.
fn peak_of_children_kb() -> Result<u64, TestError> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `usage` is a valid place for one `rusage`, and all zeros is a
    // valid value of it.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_CHILDREN, usage.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        usage.assume_init()
    };
    Ok(usage.ru_maxrss.try_into()?)
}

/// A capture of 256 MiB read with a key log takes less memory than the file is
/// long. Where the host refuses to lock memory, this holds all the same.
#[test]
fn a_run_with_keys_keeps_neither_reserved_memory_nor_the_capture() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let capture = dir.path().join("large.pcap");
    let file = std::fs::File::create(&capture)?;
    let mut header = Vec::new();
    for word in [0xA1B2_C3D4_u32, 0x0004_0002, 0, 0, 65_535, 1] {
        header.extend_from_slice(&word.to_le_bytes());
    }
    file.write_all_at(&header, 0)?;
    // Only the record headers are written; the frames are holes of zeros.
    for n in 0..FRAMES {
        let mut record = Vec::new();
        for word in [1_700_000_000, 0, FRAME as u32, FRAME as u32] {
            record.extend_from_slice(&u32::to_le_bytes(word));
        }
        file.write_all_at(&record, 24 + n * (16 + FRAME))?;
    }
    file.set_len(24 + FRAMES * (16 + FRAME))?;

    let keys = dir.path().join("keys.log");
    let mut log = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&keys)?;
    let secret = "0b".repeat(32);
    writeln!(log, "CLIENT_TRAFFIC_SECRET_0 {} {secret}", "0a".repeat(32))?;

    let mut run = Command::new(env!("CARGO_BIN_EXE_sipnab"));
    support::deterministic_env(&mut run)
        .args(["-N", "--report", "--no-cli-print", "--cores", "1", "-I"])
        .arg(&capture)
        .arg("--keylog")
        .arg(&keys)
        .stdout(Stdio::null());
    let out = run.output()?;
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("locked into RAM"),
        "no word on the lock: {said}"
    );
    assert!(
        said.contains(&format!("Read {FRAMES} packets")),
        "every frame is read: {said}"
    );

    let peak = peak_of_children_kb()?;
    let limit = FRAMES * FRAME / 1024;
    assert!(peak < limit, "{peak} kB used for a file of {limit} kB");
    Ok(())
}
