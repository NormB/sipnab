// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What JWS and JWE need, on aws-lc-rs: `RS256`, `ES256`, ML-DSA, `RSA-OAEP`,
//! ECDH on P-256, AES-256 key wrap and AES-256-CBC.

use aws_lc_rs::cipher::{
    AES_256, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::key_wrap::{AesKek, KeyWrap as _};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OaepPrivateDecryptingKey, OaepPublicEncryptingKey, PrivateDecryptingKey,
    PublicEncryptingKey,
};
use aws_lc_rs::signature::{self, KeyPair as _};
use aws_lc_rs::{agreement, key_wrap};
use zeroize::Zeroizing;

use super::super::Failed;
use super::super::jose::MlDsa;

/// A refusal in the library's own words, which name no key material.
fn refused(e: impl std::fmt::Display) -> Failed {
    Failed(e.to_string())
}

/// `what` failed, with nothing more to say.
fn failed(what: &str) -> Failed {
    Failed(what.to_owned())
}

// ---- Signatures ----

/// An RSA key of 2048 to 8192 bits that signs `RS256`.
pub struct RsaSigningKey(signature::RsaKeyPair);

impl RsaSigningKey {
    /// The key in a PKCS #8 `PrivateKeyInfo`.
    ///
    /// # Errors
    ///
    /// Not an RSA key, or one of another size.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, Failed> {
        signature::RsaKeyPair::from_pkcs8(der)
            .map(Self)
            .map_err(refused)
    }

    /// The key in a PKCS #1 `RSAPrivateKey`.
    ///
    /// # Errors
    ///
    /// As [`Self::from_pkcs8`].
    pub fn from_pkcs1(der: &[u8]) -> Result<Self, Failed> {
        signature::RsaKeyPair::from_der(der)
            .map(Self)
            .map_err(refused)
    }

    /// The public key, as a PKCS #1 `RSAPublicKey`.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    /// The `RS256` signature over `message`.
    ///
    /// # Errors
    ///
    /// The library could not sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Failed> {
        let mut out = vec![0; self.0.public_modulus_len()];
        self.0
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message,
                &mut out,
            )
            .map_err(|_| failed("RS256 signing failed"))?;
        Ok(out)
    }
}

/// An EC P-256 key that signs `ES256`.
pub struct P256SigningKey(signature::EcdsaKeyPair);

impl P256SigningKey {
    /// The key in a PKCS #8 `PrivateKeyInfo` or a SEC1 `ECPrivateKey`.
    ///
    /// # Errors
    ///
    /// Not an EC key, or one on another curve.
    pub fn from_der(der: &[u8]) -> Result<Self, Failed> {
        signature::EcdsaKeyPair::from_private_key_der(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            der,
        )
        .map(Self)
        .map_err(refused)
    }

    /// The public key, as the uncompressed point.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    /// The `ES256` signature over `message`: the 64-byte `r || s`.
    ///
    /// # Errors
    ///
    /// The library could not sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Failed> {
        let signed = self
            .0
            .sign(&SystemRandom::new(), message)
            .map_err(|_| failed("ES256 signing failed"))?;
        Ok(signed.as_ref().to_vec())
    }
}

/// An ML-DSA key. It signs as RFC 9964 has it: the pure algorithm of FIPS 204
/// with an empty context.
pub struct MlDsaSigningKey {
    /// The key pair.
    key: signature::PqdsaKeyPair,
    /// Its parameter set.
    set: MlDsa,
}

impl MlDsaSigningKey {
    /// The key in a PKCS #8 `PrivateKeyInfo`
    /// ([RFC 9881 section 6](https://www.rfc-editor.org/rfc/rfc9881.html#section-6)),
    /// whichever parameter set it is of.
    ///
    /// # Errors
    ///
    /// Not an ML-DSA key.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, Failed> {
        MlDsa::ALL
            .into_iter()
            .find_map(|set| {
                let algorithm = match set {
                    MlDsa::MlDsa44 => &signature::ML_DSA_44_SIGNING,
                    MlDsa::MlDsa65 => &signature::ML_DSA_65_SIGNING,
                    MlDsa::MlDsa87 => &signature::ML_DSA_87_SIGNING,
                };
                let key = signature::PqdsaKeyPair::from_pkcs8(algorithm, der).ok()?;
                Some(Self { key, set })
            })
            .ok_or_else(|| failed("not an ML-DSA key"))
    }

    /// The key's parameter set.
    #[must_use]
    pub const fn set(&self) -> MlDsa {
        self.set
    }

    /// The public key, as FIPS 204 encodes it.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    /// The signature over `message`.
    ///
    /// # Errors
    ///
    /// The library could not sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Failed> {
        let mut out = vec![0; self.key.algorithm().signature_len()];
        let len = self
            .key
            .sign(message, &mut out)
            .map_err(|_| failed("ML-DSA signing failed"))?;
        out.truncate(len);
        Ok(out)
    }
}

/// Whether `signature` over `message` is of the key `public`.
fn verify(
    algorithm: &'static dyn signature::VerificationAlgorithm,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    signature::UnparsedPublicKey::new(algorithm, public)
        .verify(message, signature)
        .is_ok()
}

/// Whether `signature` is the `RS256` signature over `message` of the PKCS #1
/// `RSAPublicKey` `public`, a key of 2048 to 8192 bits.
#[must_use]
pub fn verify_rs256(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify(
        &signature::RSA_PKCS1_2048_8192_SHA256,
        public,
        message,
        signature,
    )
}

/// Whether `signature` is the `ES256` signature over `message` of the
/// uncompressed P-256 point `public`.
#[must_use]
pub fn verify_es256(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify(
        &signature::ECDSA_P256_SHA256_FIXED,
        public,
        message,
        signature,
    )
}

/// Whether `signature` is the signature over `message` of the ML-DSA key
/// `public` of `set`, as FIPS 204 encodes it.
#[must_use]
pub fn verify_ml_dsa(set: MlDsa, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let algorithm = match set {
        MlDsa::MlDsa44 => &signature::ML_DSA_44,
        MlDsa::MlDsa65 => &signature::ML_DSA_65,
        MlDsa::MlDsa87 => &signature::ML_DSA_87,
    };
    verify(algorithm, public, message, signature)
}

// ---- RSA-OAEP ----

/// The RSA public key, of 2048 to 8192 bits, of an `RSA-OAEP` recipient.
pub struct RsaEncryptionKey(OaepPublicEncryptingKey);

impl RsaEncryptionKey {
    /// The key in a `SubjectPublicKeyInfo`.
    ///
    /// # Errors
    ///
    /// Not an RSA key, or one of another size.
    pub fn from_spki(der: &[u8]) -> Result<Self, Failed> {
        let key = PublicEncryptingKey::from_der(der).map_err(refused)?;
        OaepPublicEncryptingKey::new(key).map(Self).map_err(refused)
    }

    /// `secret` encrypted `RSA-OAEP`, with SHA-1 as
    /// [RFC 7518 section 4.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.3)
    /// defines it.
    ///
    /// # Errors
    ///
    /// A `secret` too long for the key.
    pub fn encrypt(&self, secret: &[u8]) -> Result<Vec<u8>, Failed> {
        let mut out = vec![0; self.0.ciphertext_size()];
        let len = self
            .0
            .encrypt(&OAEP_SHA1_MGF1SHA1, secret, &mut out, None)
            .map_err(|_| failed("RSA-OAEP encryption failed"))?
            .len();
        out.truncate(len);
        Ok(out)
    }
}

/// The RSA private key, of 2048 to 8192 bits, of an `RSA-OAEP` recipient.
pub struct RsaDecryptionKey(OaepPrivateDecryptingKey);

impl RsaDecryptionKey {
    /// The key in a PKCS #8 `PrivateKeyInfo`.
    ///
    /// # Errors
    ///
    /// Not an RSA key, or one of another size.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, Failed> {
        let key = PrivateDecryptingKey::from_pkcs8(der).map_err(refused)?;
        OaepPrivateDecryptingKey::new(key)
            .map(Self)
            .map_err(refused)
    }

    /// The key in a PKCS #1 `RSAPrivateKey`.
    ///
    /// # Errors
    ///
    /// As [`Self::from_pkcs8`].
    pub fn from_pkcs1(der: &[u8]) -> Result<Self, Failed> {
        // The decryption key reads PKCS #8 only.
        let key = signature::RsaKeyPair::from_der(der).map_err(refused)?;
        Self::from_pkcs8(key.as_der().map_err(refused)?.as_ref())
    }

    /// The secret in `encrypted`, or `None` when it is not for this key.
    #[must_use]
    pub fn decrypt(&self, encrypted: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(vec![0; self.0.min_output_size()]);
        let len = self
            .0
            .decrypt(&OAEP_SHA1_MGF1SHA1, encrypted, &mut out, None)
            .ok()?
            .len();
        out.truncate(len);
        Some(out)
    }
}

// ---- ECDH on P-256 ----

/// The EC P-256 private key of an ECDH-ES recipient.
pub struct P256KeyAgreement(agreement::PrivateKey);

impl P256KeyAgreement {
    /// The key in a PKCS #8 `PrivateKeyInfo` or a SEC1 `ECPrivateKey`.
    ///
    /// # Errors
    ///
    /// Not an EC key, or one on another curve.
    pub fn from_der(der: &[u8]) -> Result<Self, Failed> {
        agreement::PrivateKey::from_private_key_der(&agreement::ECDH_P256, der)
            .map(Self)
            .map_err(refused)
    }

    /// The secret shared with the uncompressed `point`, or `None` when the
    /// point is not on the curve.
    #[must_use]
    pub fn agree(&self, point: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, point);
        agreement::agree(&self.0, peer, (), |z| Ok(Zeroizing::new(z.to_vec()))).ok()
    }
}

/// A new key for one agreement with the uncompressed P-256 `point`: its
/// public point and the shared secret. The private key is gone with the call.
///
/// # Errors
///
/// A `point` that is not on the curve, or no random numbers.
pub fn p256_ephemeral(point: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Failed> {
    let ephemeral =
        agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new())
            .map_err(|_| failed("the system random source failed"))?;
    let public = ephemeral
        .compute_public_key()
        .map_err(|_| failed("the ephemeral EC key has no public key"))?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, point);
    let secret = agreement::agree_ephemeral(
        ephemeral,
        peer,
        failed("ECDH with the recipient's EC key failed"),
        |z| Ok(Zeroizing::new(z.to_vec())),
    )?;
    Ok((public.as_ref().to_vec(), secret))
}

// ---- AES ----

/// `key` wrapped under `kek`
/// ([RFC 3394 section 2.2.1](https://www.rfc-editor.org/rfc/rfc3394.html#section-2.2.1)).
///
/// # Errors
///
/// A `key` that is not a whole number of at least two 64-bit blocks.
pub fn aes256_key_wrap(kek: &[u8; 32], key: &[u8]) -> Result<Vec<u8>, Failed> {
    let mut out = vec![0; key.len() + 8];
    let len = AesKek::new(&key_wrap::AES_256, kek)
        .and_then(|kek| kek.wrap(key, &mut out).map(|wrapped| wrapped.len()))
        .map_err(|_| failed("AES key wrap failed"))?;
    out.truncate(len);
    Ok(out)
}

/// The key `wrapped` holds under `kek`
/// ([RFC 3394 section 2.2.2](https://www.rfc-editor.org/rfc/rfc3394.html#section-2.2.2)).
///
/// # Errors
///
/// A length that is not a wrapped key's, or an integrity check that fails:
/// the wrong `kek`, or bytes changed.
pub fn aes256_key_unwrap(kek: &[u8; 32], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, Failed> {
    let mut out = Zeroizing::new(vec![0; wrapped.len()]);
    let len = AesKek::new(&key_wrap::AES_256, kek)
        .and_then(|kek| kek.unwrap(wrapped, &mut out).map(|key| key.len()))
        .map_err(|_| failed("the wrapped key's integrity check fails"))?;
    out.truncate(len);
    Ok(out)
}

/// `plaintext` encrypted AES-256-CBC with PKCS #7 padding.
///
/// # Errors
///
/// The library could not encrypt.
pub fn aes256_cbc_encrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, Failed> {
    // Room for the padding, so the buffer never moves.
    let mut buf = Vec::with_capacity(plaintext.len() + 16);
    buf.extend_from_slice(plaintext);
    UnboundCipherKey::new(&AES_256, key)
        .and_then(PaddedBlockEncryptingKey::cbc_pkcs7)
        .and_then(|key| {
            key.less_safe_encrypt(&mut buf, EncryptionContext::Iv128(FixedLength::from(iv)))
        })
        .map_err(|_| failed("AES-256-CBC encryption failed"))?;
    Ok(buf)
}

/// The plaintext of `ciphertext`, AES-256-CBC with PKCS #7 padding. Check its
/// authentication tag first.
///
/// # Errors
///
/// A length that is not a whole number of blocks, or padding that is wrong.
pub fn aes256_cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Failed> {
    let mut buf = ciphertext.to_vec();
    let len = UnboundCipherKey::new(&AES_256, key)
        .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
        .and_then(|key| {
            key.decrypt(&mut buf, DecryptionContext::Iv128(FixedLength::from(iv)))
                .map(|plaintext| plaintext.len())
        })
        .map_err(|_| failed("AES-256-CBC decryption failed"))?;
    buf.truncate(len);
    Ok(buf)
}
