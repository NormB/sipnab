// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The backend on aws-lc-rs.

use aws_lc_rs::rand::SecureRandom as _;
use aws_lc_rs::{digest, hmac};

use super::Failed;

#[cfg(feature = "vcon")]
pub(super) mod jose;

/// The first `N` bytes of `from`, whose length the algorithm fixes at `N` or
/// more.
fn fixed<const N: usize>(from: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&from[..N]);
    out
}

/// A SHA-256 of data that arrives in parts.
pub struct Sha256(digest::Context);

impl Sha256 {
    /// Nothing hashed yet.
    #[must_use]
    pub fn new() -> Self {
        Self(digest::Context::new(&digest::SHA256))
    }

    /// Hash `part` after what came before.
    pub fn update(&mut self, part: impl AsRef<[u8]>) {
        self.0.update(part.as_ref());
    }

    /// The hash of everything.
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        fixed(self.0.finish().as_ref())
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

/// The SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    fixed(digest::digest(&digest::SHA256, data).as_ref())
}

/// The SHA-384 of `data`.
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    fixed(digest::digest(&digest::SHA384, data).as_ref())
}

/// The SHA-512 of `data`.
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    fixed(digest::digest(&digest::SHA512, data).as_ref())
}

/// The SHA-1 of `data`, for the two rules that derive a name with it: the
/// WebSocket handshake ([RFC 6455 section 4.2.2](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.2))
/// and the uuid of a vCon. It protects nothing.
#[must_use]
pub fn sha1_for_names(data: &[u8]) -> [u8; 20] {
    fixed(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref())
}

/// The HMAC under `key` of `parts`, one after the other.
fn mac(algorithm: hmac::Algorithm, key: &[u8], parts: &[&[u8]]) -> hmac::Tag {
    let mut context = hmac::Context::with_key(&hmac::Key::new(algorithm, key));
    for part in parts {
        context.update(part);
    }
    context.sign()
}

/// The HMAC-SHA-256 under `key` of `parts`, one after the other.
#[must_use]
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    fixed(mac(hmac::HMAC_SHA256, key, parts).as_ref())
}

/// The HMAC-SHA-512 under `key` of `parts`, one after the other.
#[must_use]
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    fixed(mac(hmac::HMAC_SHA512, key, parts).as_ref())
}

/// `N` random bytes from the library's generator, which the operating system
/// seeds.
///
/// # Errors
///
/// The generator gave none. There are never weaker numbers in their place.
pub fn random<const N: usize>() -> Result<[u8; N], Failed> {
    let mut out = [0; N];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| Failed("the system random source failed".to_owned()))?;
    Ok(out)
}
