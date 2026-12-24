// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The cryptography that protects sipnab's own data: API tokens, HEP
//! authentication, redaction, the signed and encrypted forms of a vCon, the
//! hashes of the journal, the inventory and an exported file, and every
//! random number.
//!
//! One library does all of it, aws-lc-rs. No type of the library is in a
//! signature here. Besides the backend module (`aws_lc`), three places call
//! it for this purpose: the TLS provider in `tls_files`, the sealed files of
//! `sipnab-common`, and `sipnab cert create`, whose keys and certificates
//! rcgen makes with it. `tests/crypto_seam_test.rs` holds the rule.
//!
//! What reads captured traffic (SRTP, TLS and DTLS decryption) uses the
//! algorithms other systems chose and protects nothing. It is in
//! [`crate::analysis_crypto`].

#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "mcp",
    feature = "vcon",
    feature = "g729"
))]
mod aws_lc;
#[cfg(any(
    feature = "hep",
    feature = "api",
    feature = "mcp",
    feature = "vcon",
    feature = "g729"
))]
pub use aws_lc::{
    Sha256, hmac_sha256, hmac_sha512, random, sha1_for_names, sha256, sha384, sha512,
};

/// The keys and ciphers of the signed and encrypted forms of a vCon.
#[cfg(feature = "vcon")]
pub mod jose {
    pub use super::aws_lc::jose::{
        MlDsaSigningKey, P256KeyAgreement, P256SigningKey, RsaDecryptionKey, RsaEncryptionKey,
        RsaSigningKey, aes256_cbc_decrypt, aes256_cbc_encrypt, aes256_key_unwrap, aes256_key_wrap,
        p256_ephemeral, verify_es256, verify_ml_dsa, verify_rs256,
    };

    /// A parameter set of ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MlDsa {
        /// ML-DSA-44, security category 2.
        MlDsa44,
        /// ML-DSA-65, security category 3.
        MlDsa65,
        /// ML-DSA-87, security category 5.
        MlDsa87,
    }

    impl MlDsa {
        /// Every set, the smallest first.
        pub const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

        /// The bytes of a public key (FIPS 204, table 2).
        #[must_use]
        pub const fn public_len(self) -> usize {
            match self {
                Self::MlDsa44 => 1312,
                Self::MlDsa65 => 1952,
                Self::MlDsa87 => 2592,
            }
        }
    }
}

/// Why an operation did not succeed: a key the library refuses, input that
/// does not decrypt, or no random numbers. The text names no key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Failed(pub(crate) String);

/// Constant-time byte comparison to prevent timing side-channel attacks when
/// verifying MACs, auth tags, or keys.
///
/// Does not leak the length of either input: both are compared up to the length
/// of the longer input, and the length check is folded into the final result
/// without an early return.
///
/// `#[inline(never)]` prevents the optimizer from rewriting the loop into a
/// short-circuiting form. `black_box` on the accumulator forces the compiler to
/// materialize it, blocking dead-store elimination.
#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len_match = a.len() == b.len();
    let max_len = a.len().max(b.len());
    let mut byte_diff = 0u8;
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        byte_diff |= x ^ y;
    }
    len_match && std::hint::black_box(byte_diff) == 0
}
