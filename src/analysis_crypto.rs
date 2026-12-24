// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The cryptography sipnab reads captured traffic with: SRTP and SRTCP, TLS
//! 1.2 and 1.3 and DTLS records, and the RSA key exchange of TLS 1.2.
//!
//! **It protects nothing.** The systems in the capture chose these
//! algorithms, and some of them no standard approves any more: HMAC-SHA1, CBC
//! suites, RSA key transport, keys of any size. sipnab has to compute them to
//! read what was sent. What protects sipnab's own data is in
//! [`crate::crypto`], and nothing there may call this module.
//!
//! The [`CryptoBackend`] trait decouples the TLS and SRTP code from the
//! implementation. With the `tls` feature, `AwsLcCryptoBackend` uses
//! `aws-lc-rs` and, for what that crate does not do or refuses (AES in the
//! forms SRTP and the old suites need, RSA keys under 2048 bits), the
//! RustCrypto crates `aes`, `cbc` and `rsa`. Without `tls` only
//! [`StubCryptoBackend`] exists, which returns an error for every operation.

use anyhow::Result;

#[cfg(feature = "tls")]
pub mod rsa_key;

/// The hash a key-derivation step runs under.
///
/// TLS binds this to the negotiated cipher suite and says so in the suite's own
/// name — `TLS_AES_128_GCM_SHA256` derives with SHA-256, `TLS_AES_256_GCM_SHA384`
/// with SHA-384 — so it is a parameter of each derivation, never a property of
/// the backend.
///
/// It was a property of the backend for one release, fixed at SHA-256. Every
/// SHA-384 suite then derived a key and IV that could not decrypt a single
/// record, and nothing said so: the session was still reported ready and the
/// AEAD failure was discarded. `TLS_AES_256_GCM_SHA384` is OpenSSL's first
/// TLS 1.3 preference, so this was the common case, not an edge one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashAlg {
    /// SHA-256 — the `*_SHA256` suites.
    Sha256,
    /// SHA-384 — the `*_SHA384` suites.
    Sha384,
}

/// Trait abstracting cryptographic operations for TLS and SRTP decryption.
///
/// Two implementations exist:
/// - `AwsLcCryptoBackend` (`aws-lc-rs`) — the real backend, compiled when the
///   `tls` feature is enabled.
/// - `StubCryptoBackend` — compiled without `tls`; every operation returns an
///   error.
///
/// All implementations must be `Send + Sync` to allow sharing across threads.
pub trait CryptoBackend: Send + Sync {
    /// Decrypt an AES-GCM ciphertext with the given key, nonce, and AAD.
    ///
    /// Used for TLS 1.3 record decryption and SRTP with GCM suites.
    fn aes_gcm_decrypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;

    /// Decrypt an AES-CBC ciphertext with the given key and IV.
    ///
    /// Used for TLS 1.2 record decryption with CBC cipher suites.
    fn aes_cbc_decrypt(&self, key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>;

    /// Compute HMAC-SHA1 over the given data with the provided key.
    ///
    /// Used for SRTP authentication tag computation and verification.
    fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>>;

    /// HKDF-Expand (RFC 5869) under `hash`.
    ///
    /// Expands the PRK (pseudo-random key) with the given info context
    /// to produce `len` bytes of output key material. Used for TLS 1.3
    /// key derivation.
    ///
    /// `hash` MUST be the hash of the cipher suite the material belongs to —
    /// see [`HashAlg`]. Expanding with any other hash succeeds, returns the
    /// right number of bytes, and yields a key that never decrypts anything.
    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize, hash: HashAlg) -> Result<Vec<u8>>;
}

/// Stub crypto backend that returns errors for all operations.
///
/// Used as a placeholder until a real backend is compiled in. Calling any
/// method returns an error instructing the user to build with the `tls` feature.
pub struct StubCryptoBackend;

impl CryptoBackend for StubCryptoBackend {
    fn aes_gcm_decrypt(
        &self,
        _key: &[u8],
        _nonce: &[u8],
        _aad: &[u8],
        _ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        anyhow::bail!("No crypto backend compiled. Build with --features tls")
    }

    fn aes_cbc_decrypt(&self, _key: &[u8], _iv: &[u8], _ciphertext: &[u8]) -> Result<Vec<u8>> {
        anyhow::bail!("No crypto backend compiled. Build with --features tls")
    }

    fn hmac_sha1(&self, _key: &[u8], _data: &[u8]) -> Result<Vec<u8>> {
        anyhow::bail!("No crypto backend compiled. Build with --features tls")
    }

    fn hkdf_expand(
        &self,
        _prk: &[u8],
        _info: &[u8],
        _len: usize,
        _hash: HashAlg,
    ) -> Result<Vec<u8>> {
        anyhow::bail!("No crypto backend compiled. Build with --features tls")
    }
}

// ---------------------------------------------------------------------------
// aws-lc-rs crypto backend (feature = "tls")
// ---------------------------------------------------------------------------

/// Crypto backend powered by `aws-lc-rs` (GCM, HMAC, HKDF) and the
/// RustCrypto `aes`+`cbc` crates (AES-CBC for TLS 1.2 CBC cipher suites).
///
/// Supports AES-128-GCM, AES-256-GCM, AES-128-CBC, AES-256-CBC,
/// HMAC-SHA1, and HKDF under either SHA-256 or SHA-384 (see [`HashAlg`] —
/// the caller picks, because the cipher suite is what decides).
#[cfg(feature = "tls")]
pub struct AwsLcCryptoBackend;

#[cfg(feature = "tls")]
impl CryptoBackend for AwsLcCryptoBackend {
    fn aes_gcm_decrypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        use aws_lc_rs::aead;

        let algo = match key.len() {
            16 => &aead::AES_128_GCM,
            32 => &aead::AES_256_GCM,
            _ => anyhow::bail!("Invalid AES-GCM key length: {}", key.len()),
        };

        let unbound_key = aead::UnboundKey::new(algo, key)
            .map_err(|e| anyhow::anyhow!("AES-GCM key error: {e}"))?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce)
            .map_err(|e| anyhow::anyhow!("AES-GCM nonce error: {e}"))?;
        let aad = aead::Aad::from(aad);
        let opening_key = aead::LessSafeKey::new(unbound_key);

        let mut buf = ciphertext.to_vec();
        let plaintext = opening_key
            .open_in_place(nonce, aad, &mut buf)
            .map_err(|e| anyhow::anyhow!("AES-GCM decrypt failed: {e}"))?;
        Ok(plaintext.to_vec())
    }

    fn aes_cbc_decrypt(&self, key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        use cbc::cipher::{BlockModeDecrypt, KeyIvInit};

        if iv.len() != 16 {
            anyhow::bail!("AES-CBC IV must be 16 bytes, got {}", iv.len());
        }
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
            anyhow::bail!(
                "AES-CBC ciphertext must be a non-empty multiple of 16 bytes, got {}",
                ciphertext.len()
            );
        }

        let mut buf = ciphertext.to_vec();

        match key.len() {
            16 => {
                type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
                let decryptor = Aes128CbcDec::new_from_slices(key, iv)
                    .map_err(|e| anyhow::anyhow!("AES-128-CBC key/IV error: {e}"))?;
                let plaintext = decryptor
                    .decrypt_padded::<cbc::cipher::block_padding::Pkcs7>(&mut buf)
                    .map_err(|e| anyhow::anyhow!("AES-128-CBC decrypt failed: {e}"))?;
                Ok(plaintext.to_vec())
            }
            32 => {
                type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
                let decryptor = Aes256CbcDec::new_from_slices(key, iv)
                    .map_err(|e| anyhow::anyhow!("AES-256-CBC key/IV error: {e}"))?;
                let plaintext = decryptor
                    .decrypt_padded::<cbc::cipher::block_padding::Pkcs7>(&mut buf)
                    .map_err(|e| anyhow::anyhow!("AES-256-CBC decrypt failed: {e}"))?;
                Ok(plaintext.to_vec())
            }
            _ => anyhow::bail!(
                "Invalid AES-CBC key length: {} (expected 16 or 32)",
                key.len()
            ),
        }
    }

    fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        use aws_lc_rs::hmac;

        let signing_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let tag = hmac::sign(&signing_key, data);
        Ok(tag.as_ref().to_vec())
    }

    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize, hash: HashAlg) -> Result<Vec<u8>> {
        use aws_lc_rs::hkdf;

        let algorithm = match hash {
            HashAlg::Sha256 => hkdf::HKDF_SHA256,
            HashAlg::Sha384 => hkdf::HKDF_SHA384,
        };
        let prk = hkdf::Prk::new_less_safe(algorithm, prk);
        let info_refs: &[&[u8]] = &[info];
        let okm = prk
            .expand(info_refs, HkdfLen(len))
            .map_err(|e| anyhow::anyhow!("HKDF expand failed: {e}"))?;
        let mut out = vec![0u8; len];
        okm.fill(&mut out)
            .map_err(|e| anyhow::anyhow!("HKDF fill failed: {e}"))?;
        Ok(out)
    }
}

/// Helper for aws-lc-rs's HKDF output length specification.
#[cfg(feature = "tls")]
struct HkdfLen(usize);

#[cfg(feature = "tls")]
impl aws_lc_rs::hkdf::KeyType for HkdfLen {
    /// Output key-material length in bytes that `aws-lc-rs` should produce.
    fn len(&self) -> usize {
        self.0
    }
}

/// Create the default crypto backend for the current feature set.
///
/// Returns `AwsLcCryptoBackend` when `tls` is enabled, `StubCryptoBackend`
/// otherwise.
pub fn default_backend() -> Box<dyn CryptoBackend> {
    #[cfg(feature = "tls")]
    {
        Box::new(AwsLcCryptoBackend)
    }
    #[cfg(not(feature = "tls"))]
    {
        Box::new(StubCryptoBackend)
    }
}

/// HMAC under `hash`: the TLS 1.2 PRF, whose hash the cipher suite names.
///
/// `hash` comes from the cipher suite, never from a constant. This was fixed at
/// SHA-256, which silently derived the wrong key block for every `..._SHA384`
/// suite — including `ECDHE-RSA-AES256-GCM-SHA384`, OpenSSL's default for
/// TLS 1.2.
#[cfg(feature = "tls")]
pub(crate) fn hmac_hash(key: &[u8], data: &[u8], hash: HashAlg) -> Vec<u8> {
    use aws_lc_rs::hmac;
    let algorithm = match hash {
        HashAlg::Sha256 => hmac::HMAC_SHA256,
        HashAlg::Sha384 => hmac::HMAC_SHA384,
    };
    let signing_key = hmac::Key::new(algorithm, key);
    hmac::sign(&signing_key, data).as_ref().to_vec()
}

/// Hash `data` under `hash`.
#[cfg(feature = "tls")]
pub(crate) fn digest(data: &[u8], hash: HashAlg) -> Vec<u8> {
    use aws_lc_rs::digest;
    let algorithm = match hash {
        HashAlg::Sha256 => &digest::SHA256,
        HashAlg::Sha384 => &digest::SHA384,
    };
    digest::digest(algorithm, data).as_ref().to_vec()
}

/// Encrypt each 16-byte block of `blocks` in place under a 16- or 32-byte
/// AES `key`: the keystream of SRTP's AES-CM, whose counter blocks the caller
/// lays out.
///
/// # Errors
///
/// A `key` of another length.
#[cfg(feature = "tls")]
pub(crate) fn aes_encrypt_blocks(key: &[u8], blocks: &mut [[u8; 16]]) -> Result<()> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    fn encrypt<C: BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16>>(
        cipher: &C,
        blocks: &mut [[u8; 16]],
    ) {
        for block in blocks {
            cipher.encrypt_block(block.into());
        }
    }
    let bad = |e| anyhow::anyhow!("AES key error: {e}");
    match key.len() {
        16 => encrypt(&aes::Aes128::new_from_slice(key).map_err(bad)?, blocks),
        32 => encrypt(&aes::Aes256::new_from_slice(key).map_err(bad)?, blocks),
        n => anyhow::bail!("an SRTP key must be 16 or 32 bytes, got {n}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Stub-backend error tests plus, under `tls`, `AwsLcCryptoBackend`
    //! round-trip and known-answer tests.
    use super::*;
    use crate::test_material::key_for;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The stub backend errors on AES-GCM decrypt with a build-hint message.
    #[test]
    fn stub_aes_gcm_decrypt_returns_error() -> Result<(), TestError> {
        let stub = StubCryptoBackend;
        let result = stub.aes_gcm_decrypt(
            &key_for("stub-gcm-key"),
            &key_for("stub-gcm-nonce"),
            b"aad",
            b"ct",
        );
        assert!(result.is_err());
        let msg = result.err().ok_or("expected an error, got Ok")?.to_string();
        assert!(
            msg.contains("No crypto backend"),
            "Error should mention missing backend: {msg}"
        );
        Ok(())
    }

    /// The stub backend errors on AES-CBC decrypt.
    #[test]
    fn stub_aes_cbc_decrypt_returns_error() -> Result<(), TestError> {
        let stub = StubCryptoBackend;
        let result = stub.aes_cbc_decrypt(&key_for("stub-cbc-key"), &key_for("stub-cbc-iv"), b"ct");
        assert!(result.is_err());
        Ok(())
    }

    /// The stub backend errors on HMAC-SHA1.
    #[test]
    fn stub_hmac_sha1_returns_error() -> Result<(), TestError> {
        let stub = StubCryptoBackend;
        let result = stub.hmac_sha1(&key_for("stub-hmac-key"), b"data");
        assert!(result.is_err());
        Ok(())
    }

    /// The stub backend errors on HKDF-Expand.
    #[test]
    fn stub_hkdf_expand_returns_error() -> Result<(), TestError> {
        let stub = StubCryptoBackend;
        let result = stub.hkdf_expand(b"prk", b"info", 32, HashAlg::Sha256);
        assert!(result.is_err());
        Ok(())
    }

    /// `StubCryptoBackend` is `Send + Sync` (compile-time assertion).
    #[test]
    fn stub_is_send_and_sync() -> Result<(), TestError> {
        /// Compiles only if `T: Send + Sync` (the actual assertion).
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<StubCryptoBackend>();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // AwsLcCryptoBackend tests (feature = "tls")
    // -----------------------------------------------------------------------

    #[cfg(feature = "tls")]
    mod backend_tests {
        //! Round-trip and known-answer tests for the `aws-lc-rs` backend.
        //! ring seals and computes the expected values: an implementation
        //! other than the one sipnab ships, so each check compares two
        //! libraries rather than one with itself.
        use super::*;
        use crate::test_material::{array_for, bytes_for};

        /// Encrypt with ring, then decrypt — roundtrip must match.
        fn aes_gcm_roundtrip(key: &[u8]) -> Result<(), TestError> {
            use ring::aead;

            let algo = match key.len() {
                16 => &aead::AES_128_GCM,
                32 => &aead::AES_256_GCM,
                _ => return Err("bad key len".into()),
            };

            let plaintext = b"SIP/2.0 200 OK\r\n\r\n";
            let nonce_bytes: [u8; 12] = array_for("crypto-gcm-roundtrip-nonce");

            // Encrypt
            let unbound = aead::UnboundKey::new(algo, key).map_err(|e| format!("{e:?}"))?;
            let sealing_key = aead::LessSafeKey::new(unbound);
            let nonce = aead::Nonce::try_assume_unique_for_key(&nonce_bytes)
                .map_err(|e| format!("{e:?}"))?;
            let aad_bytes = b"additional data";
            let mut in_out = plaintext.to_vec();
            sealing_key
                .seal_in_place_append_tag(nonce, aead::Aad::from(&aad_bytes[..]), &mut in_out)
                .map_err(|e| format!("{e:?}"))?;

            // Decrypt
            let backend = AwsLcCryptoBackend;
            let decrypted = backend.aes_gcm_decrypt(key, &nonce_bytes, aad_bytes, &in_out)?;
            assert_eq!(decrypted, plaintext);
            Ok(())
        }

        /// AES-128-GCM seal-then-open recovers the plaintext.
        #[test]
        fn aes_128_gcm_roundtrip() -> Result<(), TestError> {
            aes_gcm_roundtrip(&bytes_for("crypto-gcm-128-key", 16))?;
            Ok(())
        }

        /// AES-256-GCM seal-then-open recovers the plaintext.
        #[test]
        fn aes_256_gcm_roundtrip() -> Result<(), TestError> {
            aes_gcm_roundtrip(&bytes_for("crypto-gcm-256-key", 32))?;
            Ok(())
        }

        /// Decrypting AES-GCM with the wrong key fails authentication.
        #[test]
        fn aes_gcm_wrong_key_fails() -> Result<(), TestError> {
            use ring::aead;

            let key: [u8; 16] = array_for("crypto-gcm-key");
            let wrong_key: [u8; 16] = array_for("crypto-gcm-wrong-key");
            let plaintext = b"secret";
            let nonce_bytes: [u8; 12] = array_for("crypto-gcm-wrong-key-nonce");

            let unbound =
                aead::UnboundKey::new(&aead::AES_128_GCM, &key).map_err(|e| format!("{e:?}"))?;
            let sealing_key = aead::LessSafeKey::new(unbound);
            let nonce = aead::Nonce::try_assume_unique_for_key(&nonce_bytes)
                .map_err(|e| format!("{e:?}"))?;
            let mut in_out = plaintext.to_vec();
            sealing_key
                .seal_in_place_append_tag(nonce, aead::Aad::from(&b""[..]), &mut in_out)
                .map_err(|e| format!("{e:?}"))?;

            let backend = AwsLcCryptoBackend;
            let result = backend.aes_gcm_decrypt(&wrong_key, &nonce_bytes, b"", &in_out);
            assert!(result.is_err(), "Wrong key should produce an error");
            Ok(())
        }

        /// A 24-byte AES-GCM key is rejected with a length error.
        #[test]
        fn aes_gcm_invalid_key_length() -> Result<(), TestError> {
            let backend = AwsLcCryptoBackend;
            let result = backend.aes_gcm_decrypt(
                &bytes_for("crypto-gcm-24", 24),
                &bytes_for("crypto-gcm-24-nonce", 12),
                b"",
                b"ct",
            );
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .ok_or("expected an error, got Ok")?
                    .to_string()
                    .contains("Invalid AES-GCM key length")
            );
            Ok(())
        }

        /// HMAC-SHA1 matches the RFC 2202 Test Case 1 known-answer vector.
        #[test]
        fn hmac_sha1_known_vector() -> Result<(), TestError> {
            // RFC 2202 Test Case 1: key=0x0b repeated 20 times, data="Hi There"
            let key = [0x0bu8; 20]; // material: fixture -- RFC 2202 test case 1; the expected MAC is computed from these bytes
            let data = b"Hi There";
            let expected: [u8; 20] = [
                0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37,
                0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00,
            ];

            let backend = AwsLcCryptoBackend;
            let result = backend.hmac_sha1(&key, data)?;
            assert_eq!(result, expected);
            Ok(())
        }

        /// The bytes a published vector writes in hex.
        fn unhex(text: &str) -> Result<Vec<u8>, TestError> {
            (0..text.len())
                .step_by(2)
                .map(|i| {
                    text.get(i..i + 2)
                        .ok_or_else(|| TestError::from("odd hex length"))
                        .and_then(|pair| u8::from_str_radix(pair, 16).map_err(TestError::from))
                })
                .collect()
        }

        /// AES-GCM opens test cases 4 (AES-128) and 16 (AES-256) of McGrew
        /// and Viega, "The Galois/Counter Mode of Operation (GCM)", the
        /// vectors NIST SP 800-38D cites, and refuses each with one bit of
        /// its tag changed.
        #[test]
        fn aes_gcm_opens_the_published_test_cases() -> Result<(), TestError> {
            // Every value below is from the paper.
            let plain = unhex(concat!(
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
                "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
            ))?;
            let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")?;
            let iv = unhex("cafebabefacedbaddecaf888")?;
            let cases = [
                (
                    "feffe9928665731c6d6a8f9467308308",
                    concat!(
                        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e",
                        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                        "5bc94fbc3221a5db94fae95ae7121a47"
                    ),
                ),
                (
                    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                    concat!(
                        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
                        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                        "76fc6ece0f4e1768cddf8853bb2d551b"
                    ),
                ),
            ];
            let backend = AwsLcCryptoBackend;
            for (key, sealed) in cases {
                let (key, mut sealed) = (unhex(key)?, unhex(sealed)?);
                assert_eq!(
                    backend.aes_gcm_decrypt(&key, &iv, &aad, &sealed)?,
                    plain,
                    "the {}-byte key opens its published case",
                    key.len()
                );
                let last = sealed.len() - 1;
                sealed[last] ^= 1;
                assert!(
                    backend.aes_gcm_decrypt(&key, &iv, &aad, &sealed).is_err(),
                    "a changed tag bit must fail the {}-byte case",
                    key.len()
                );
            }
            Ok(())
        }

        /// HKDF-Expand under SHA-256 gives the OKM of RFC 5869 Appendix A.1
        /// from its PRK and info.
        #[test]
        fn hkdf_sha256_expand_matches_rfc_5869_a_1() -> Result<(), TestError> {
            // Every value below is from the RFC.
            let prk = unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")?;
            let info = unhex("f0f1f2f3f4f5f6f7f8f9")?;
            let okm = unhex(concat!(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            ))?;
            let backend = AwsLcCryptoBackend;
            assert_eq!(
                backend.hkdf_expand(&prk, &info, 42, HashAlg::Sha256)?,
                okm,
                "the 42-byte OKM of RFC 5869 Appendix A.1"
            );
            Ok(())
        }

        /// HKDF-Expand under SHA-384, which RFC 5869 gives no vector for,
        /// equals the expansion ring computes: an implementation other than
        /// the one sipnab ships.
        #[test]
        fn hkdf_sha384_expand_matches_an_independent_implementation() -> Result<(), TestError> {
            /// ring's output-length parameter.
            struct Len(usize);
            impl ring::hkdf::KeyType for Len {
                fn len(&self) -> usize {
                    self.0
                }
            }
            let prk = bytes_for("crypto-hkdf-384-prk", 48);
            let info = b"tls13 c hs traffic";
            for len in [12, 32, 48, 49, 100] {
                let mut expected = vec![0u8; len];
                ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA384, &prk)
                    .expand(&[&info[..]], Len(len))
                    .and_then(|okm| okm.fill(&mut expected))
                    .map_err(|e| format!("{e:?}"))?;
                let backend = AwsLcCryptoBackend;
                assert_eq!(
                    backend.hkdf_expand(&prk, info, len, HashAlg::Sha384)?,
                    expected,
                    "{len} bytes"
                );
            }
            Ok(())
        }

        /// HKDF-Expand yields the requested length, obeys the prefix property,
        /// and produces distinct output for distinct `info`.
        #[test]
        fn hkdf_expand_produces_correct_length() -> Result<(), TestError> {
            let backend = AwsLcCryptoBackend;
            // Use a 32-byte PRK (minimum for SHA-256)
            let prk = [0x07u8; 32];
            let info = b"tls13 key";

            let out16 = backend.hkdf_expand(&prk, info, 16, HashAlg::Sha256)?;
            assert_eq!(out16.len(), 16);

            let out32 = backend.hkdf_expand(&prk, info, 32, HashAlg::Sha256)?;
            assert_eq!(out32.len(), 32);

            // HKDF-Expand with the same PRK and info: shorter output is a prefix
            // of longer output (this is the standard HKDF property).
            assert_eq!(out16[..], out32[..16]);

            // Different info produces different output
            let out_diff = backend.hkdf_expand(&prk, b"tls13 iv", 16, HashAlg::Sha256)?;
            assert_ne!(
                out16, out_diff,
                "Different info should produce different keys"
            );
            Ok(())
        }

        /// HKDF-Expand is deterministic for the same PRK/info/length.
        #[test]
        fn hkdf_expand_deterministic() -> Result<(), TestError> {
            let backend = AwsLcCryptoBackend;
            let prk = [0x42u8; 32];
            let info = b"test info";

            let a = backend.hkdf_expand(&prk, info, 16, HashAlg::Sha256)?;
            let b = backend.hkdf_expand(&prk, info, 16, HashAlg::Sha256)?;
            assert_eq!(a, b, "HKDF-Expand must be deterministic");
            Ok(())
        }

        /// `AwsLcCryptoBackend` is `Send + Sync` (compile-time assertion).
        #[test]
        fn backend_is_send_and_sync() -> Result<(), TestError> {
            /// Compiles only if `T: Send + Sync` (the actual assertion).
            fn assert_send_sync<T: Send + Sync>() {}
            assert_send_sync::<AwsLcCryptoBackend>();
            Ok(())
        }

        /// AES-128-CBC encrypt-then-decrypt (PKCS7) recovers the plaintext.
        #[test]
        fn aes_128_cbc_roundtrip() -> Result<(), TestError> {
            use cbc::cipher::{BlockModeEncrypt, KeyIvInit};

            let key: [u8; 16] = array_for("crypto-cbc-128-key");
            let iv: [u8; 16] = array_for("crypto-cbc-128-iv");
            let plaintext = b"SIP/2.0 200 OK\r\n";

            // Encrypt with PKCS7 padding
            type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
            let encryptor = Aes128CbcEnc::new_from_slices(&key, &iv)?;
            let ciphertext =
                encryptor.encrypt_padded_vec::<cbc::cipher::block_padding::Pkcs7>(plaintext);

            // Decrypt
            let backend = AwsLcCryptoBackend;
            let decrypted = backend.aes_cbc_decrypt(&key, &iv, &ciphertext)?;
            assert_eq!(decrypted, plaintext);
            Ok(())
        }

        /// AES-256-CBC encrypt-then-decrypt (PKCS7) recovers the plaintext.
        #[test]
        fn aes_256_cbc_roundtrip() -> Result<(), TestError> {
            use cbc::cipher::{BlockModeEncrypt, KeyIvInit};

            let key: [u8; 32] = array_for("crypto-cbc-256-key");
            let iv: [u8; 16] = array_for("crypto-cbc-256-iv");
            let plaintext = b"INVITE sip:test SIP/2.0\r\n\r\n";

            type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
            let encryptor = Aes256CbcEnc::new_from_slices(&key, &iv)?;
            let ciphertext =
                encryptor.encrypt_padded_vec::<cbc::cipher::block_padding::Pkcs7>(plaintext);

            let backend = AwsLcCryptoBackend;
            let decrypted = backend.aes_cbc_decrypt(&key, &iv, &ciphertext)?;
            assert_eq!(decrypted, plaintext);
            Ok(())
        }

        /// A 24-byte AES-CBC key is rejected with a length error.
        #[test]
        fn aes_cbc_invalid_key_length() -> Result<(), TestError> {
            let backend = AwsLcCryptoBackend;
            let result = backend.aes_cbc_decrypt(
                &bytes_for("crypto-cbc-24", 24),
                &bytes_for("crypto-cbc-24-iv", 16),
                &[0u8; 16],
            );
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .ok_or("expected an error, got Ok")?
                    .to_string()
                    .contains("Invalid AES-CBC key length")
            );
            Ok(())
        }

        /// AES-CBC ciphertext that is not a multiple of the block size errors.
        #[test]
        fn aes_cbc_invalid_ciphertext_length() -> Result<(), TestError> {
            let backend = AwsLcCryptoBackend;
            // Not a multiple of 16
            let result = backend.aes_cbc_decrypt(
                &bytes_for("crypto-cbc-short-key", 16),
                &bytes_for("crypto-cbc-short-iv", 16),
                &[0u8; 15],
            );
            assert!(result.is_err());
            Ok(())
        }
    }
}
