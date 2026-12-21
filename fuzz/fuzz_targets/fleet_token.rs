// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fuzz the bearer token a member presents to the fleet center, against
//! the center's revocation file (`--revoked-file`, re-read when it
//! changes): any token and any file must verify or be refused cleanly,
//! never panic, and a token whose id the file names is never accepted.
//!
//! The input is the file's text, a NUL byte, and the token.
#![no_main]
use std::path::PathBuf;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use sipnab::auth::{AUDIENCE_API, SCOPE_FULL, TokenVerifier, VerifierConfig};

/// The center's signing key; seeds are tokens of it.
const KEY: &[u8] = b"fleet-fuzz-center-key-0123456789abcdef";

/// The revocation file: one per process, on tmpfs when the host has one.
static REVOKED: LazyLock<PathBuf> = LazyLock::new(|| {
    let base = std::path::Path::new("/dev/shm");
    let base = if base.is_dir() {
        base.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    base.join(format!("sipnab-fuzz-fleet-revoked-{}", std::process::id()))
});

fuzz_target!(|data: &[u8]| {
    let (file, token) = match data.iter().position(|&b| b == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (&b""[..], data),
    };
    let Ok(token) = std::str::from_utf8(token) else {
        return;
    };
    let wrote = std::fs::write(&*REVOKED, file);
    assert!(wrote.is_ok(), "the revocation file is written: {wrote:?}");
    let verifier = TokenVerifier::new(VerifierConfig {
        signing_keys: vec![KEY.to_vec()],
        static_keys: Vec::new(),
        revoked_file: Some(REVOKED.clone()),
        audience: AUDIENCE_API.to_string(),
    });
    let _ = verifier.verify(token, 1_800_000_000, SCOPE_FULL);
    if let Some(accepted) = verifier.verify_claims(token, 1_800_000_000) {
        let text = String::from_utf8_lossy(file);
        // The file's rule: one id per line, blank lines and `#` comments
        // ignored.
        let revoked = accepted.id.as_deref().is_some_and(|id| {
            text.lines()
                .map(str::trim)
                .any(|line| !line.is_empty() && !line.starts_with('#') && line == id)
        });
        assert!(
            !revoked,
            "a revoked id is never accepted: {:?}",
            accepted.id
        );
    }
});
