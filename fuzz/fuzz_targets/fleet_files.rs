// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fuzz the files the fleet reads back at a start: the center's store
//! (`--store`, sealed, or in clear from a release before encryption at
//! rest), the center's intake beside it, and a member spool's stream and
//! position files. Any contents must open or be refused cleanly, never
//! panic.
//!
//! The store and the intake are sealed here from the input's lines, so the
//! fuzzer reaches the record parsers behind the cipher. A file that opens
//! was written again by the open, and must open again to the same records.
#![no_main]
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use libfuzzer_sys::fuzz_target;

use chrono::{DateTime, Utc};
use sipnab::app::fleet_center::Store;
use sipnab::app::fleet_intake::{DEFAULT_INTAKE_BYTES, Intake};
use sipnab::app::fleet_member::SpoolStream;
use sipnab::app::fleet_seal::{Draw, Keys, Kind, LogSealer, MasterKey};
use zeroize::Zeroizing;

/// The directory the files are written in: one per process, on tmpfs when
/// the host has one, since each open syncs.
static DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    let base = Path::new("/dev/shm");
    let base = if base.is_dir() {
        base.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    base.join(format!("sipnab-fuzz-fleet-files-{}", std::process::id()))
});

/// [`DIR`], created when absent.
fn dir() -> Result<&'static Path, String> {
    std::fs::create_dir_all(&*DIR).map_err(|e| format!("the fuzz directory: {e}"))?;
    Ok(&DIR)
}

/// The key of `tests/fixtures/fleet/center-store-format-1.sealed`.
fn keys() -> Arc<Keys> {
    Arc::new(Keys::new(MasterKey::from_bytes([1; 32]), Vec::new()))
}

/// The random values a sealer draws, fixed so a run repeats.
fn fixed(len: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    Ok(Zeroizing::new(vec![0x5a; len]))
}

/// A sealed file of `kind` whose base holds the lines of `text`.
fn sealed(kind: Kind, text: &[u8]) -> Result<Vec<u8>, String> {
    let draw: Draw<'_> = &fixed;
    let (mut sealer, header) = LogSealer::new(keys().current(), kind, draw)?;
    let mut file = header.to_vec();
    for line in text.split(|&b| b == b'\n') {
        file.extend(sealer.record(line)?);
    }
    file.extend(sealer.base_end()?);
    Ok(file)
}

/// Write `bytes` to `path` for this user only.
fn private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::remove_file(path);
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn store(bytes: &[u8]) -> Result<(), String> {
    let path = dir()?.join("center.store");
    private(&path, bytes)?;
    if let Ok((_, records)) = Store::open(&path, keys()) {
        let again = Store::open(&path, keys()).map(|(_, again)| again);
        assert_eq!(
            again,
            Ok(records),
            "a store this build wrote opens again to the records it opened to"
        );
    }
    Ok(())
}

fn intake(bytes: &[u8]) -> Result<(), String> {
    let path = dir()?.join("center.store.intake");
    private(&path, bytes)?;
    let now = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap_or_default();
    let keep = chrono::Duration::days(365 * 1000);
    if let Ok((_, records)) = Intake::open(&path, keys(), now, keep, DEFAULT_INTAKE_BYTES) {
        let again =
            Intake::open(&path, keys(), now, keep, DEFAULT_INTAKE_BYTES).map(|(_, again)| again);
        assert_eq!(
            again,
            Ok(records),
            "an intake this build wrote opens again to the records it opened to"
        );
    }
    Ok(())
}

fn spool(data: &[u8]) -> Result<(), String> {
    let spool = dir()?.join("spool");
    let io = |e: std::io::Error| format!("the spool: {e}");
    std::fs::create_dir_all(&spool).map_err(io)?;
    let (stream, seq) = match data.iter().position(|&b| b == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &b""[..]),
    };
    std::fs::write(spool.join(".stream"), stream).map_err(io)?;
    std::fs::write(spool.join(".next-seq"), seq).map_err(io)?;
    if let Ok(mut opened) = SpoolStream::open(&spool) {
        let first = opened.next_seq;
        if opened.take(&spool).is_ok() {
            let back = SpoolStream::open(&spool).map(|back| (back.stream, back.next_seq));
            assert_eq!(
                back.map_err(|e| e.to_string()),
                Ok((opened.stream, first.saturating_add(1))),
                "a spool this build wrote opens, with the position taken recorded"
            );
        }
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let ran = match mode % 5 {
        0 => store(rest),
        1 => sealed(Kind::Registry, rest).and_then(|file| store(&file)),
        2 => intake(rest),
        3 => sealed(Kind::Intake, rest).and_then(|file| intake(&file)),
        _ => spool(rest),
    };
    assert!(ran.is_ok(), "the files are set up: {ran:?}");
});
