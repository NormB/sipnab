// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Writing a file that holds a secret the way an operator must: mode 0600.
//!
//! sipnab refuses a secret file of its own that every user can read, and any
//! secret file every user can write (a key log, an SRTP key file, a token, a
//! signing key: `privilege::secret_file_refusal`). `std::fs::write` leaves
//! the umask's mode, 0644 under the usual 022, so a test that writes a secret
//! with it is refused before it tests anything.
//!
//! Consumers include it with `#[path = "support/secret_file.rs"] mod
//! secret_file;`. A consumer whose callers are all feature-gated leaves it
//! unused in some feature sets, hence the allowance.
#![allow(dead_code)]

use std::path::Path;

/// Write `contents` to `path`, then make it readable and writable by its
/// owner alone (0600).
///
/// # Errors
///
/// The write or the `chmod` fails.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    let path = path.as_ref();
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
