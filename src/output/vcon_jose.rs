// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The signed and encrypted forms of a vCon.
//!
//! [draft-ietf-vcon-vcon-core-05 section 6.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3)
//! says a vCon "MUST be signed first using JWS ... then encrypted using JWE".
//! So an encrypted container is two layers:
//!
//! - the signed form ([section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2)):
//!   a General JWS JSON Serialization ([RFC 7515 section 7.2.1](https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2.1))
//!   whose payload is the unsigned container, signed `RS256` (an RSA key),
//!   `ES256` (an EC P-256 key) or with ML-DSA (`ML-DSA-44`, `ML-DSA-65` or
//!   `ML-DSA-87`, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)),
//!   the signer's certificate chain in `x5c`;
//! - the encrypted form: a General JWE JSON Serialization
//!   ([RFC 7516 section 7.2.1](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1))
//!   whose plaintext is that signed form, with one content key encrypted to
//!   each recipient's certificate, `RSA-OAEP` for an RSA key and
//!   `ECDH-ES+A256KW` for an EC P-256 key, and the content encrypted
//!   `A256CBC-HS512`, the content encryption the draft names.
//!
//! Header placement, as core-05 sections 6.2, 5.2.2, 5.3.1 and 5.3.2 and its
//! Appendix C CDDL place them. RFC 7515 and RFC 7516 require the protected
//! and unprotected header names to be disjoint.
//!
//! - The signed layer protects `alg` alone and carries `x5c` and `uuid` in
//!   each signature's unprotected `header`, where section 5.2 requires `x5c`.
//!   The CDDL also lists `alg` in that `header`; sipnab keeps `alg` in the
//!   protected header, so the signature covers it, and does not repeat it.
//!   `x5c` outside the protected header is not covered by the signature. A
//!   changed `x5c` either fails verification, because the signature is
//!   checked with the key of the certificate it names, or names the key that
//!   made a new signature; which signer that is, the reader learns from the
//!   fingerprint the fetcher logs and checks with [`SignerTrust`]. `uuid`
//!   in that header is not covered either: [`verify`] refuses one that is
//!   not the uuid of the vCon in the payload (core-05 section 6.2.2).
//! - The encrypted layer carries `cty`, `enc` and `uuid` in the shared
//!   `unprotected` object (section 5.3.1) and `alg` in each recipient's
//!   `header` (section 5.3.2). Nothing is left to protect, so the
//!   `protected` member is absent and the additional authenticated data is
//!   empty ([RFC 7516 section 5.1](https://www.rfc-editor.org/rfc/rfc7516.html#section-5.1), step 14). `alg` and `enc` are each read
//!   from wherever they are and must be `RSA-OAEP` and `A256CBC-HS512`, so a
//!   changed value fails rather than selects another algorithm.
//!
//! sipnab 0.5.217 and 0.5.218 wrote `x5c` in the JWS protected header and
//! `alg` and `enc` in the JWE protected header; the draft's Appendix A.7
//! example repeats `enc` in all three JWE headers. Both still read: a name
//! repeated with the same value is accepted, and one repeated with
//! different values is refused.
//!
//! [`verify`] checks the signature against the first certificate in `x5c`. It
//! does not check who issued that certificate: that is a trust decision for
//! whoever reads the container, which [`SignerTrust`] makes for
//! [`Opener::open`].

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use crate::config::SignatureAlgorithm;
use crate::crypto::{self, jose};
use zeroize::Zeroizing;

use crate::tls_files::certificate_validity;

/// JWE key encryption, the value core-05 section 6.3.3 names.
pub const JWE_ALG: &str = "RSA-OAEP";
/// JWE content encryption, the value core-05 section 6.3.1 names.
pub const JWE_ENC: &str = "A256CBC-HS512";
/// JWS signature algorithm, the value core-05 section 6.2.2 names.
pub const JWS_ALG: &str = "RS256";
/// JWE key management for an EC P-256 recipient: ECDH-ES with the content
/// key wrapped by AES-256 key wrap
/// ([RFC 7518 section 4.6](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6)),
/// which, unlike direct `ECDH-ES`, serves one content key to many recipients.
pub const JWE_ALG_ECDH: &str = "ECDH-ES+A256KW";
/// JWE direct key agreement with ECDH-ES: read, never written.
pub const JWE_ALG_ECDH_DIRECT: &str = "ECDH-ES";
/// The `cty` of the encrypted form when the vCon inside is not compressed:
/// the first value [core-05 section 6.3.1](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3.1)
/// names. The draft's Appendix A.7 example writes `application/vcon+json`,
/// which section 5.3.1 does not list; [`decrypt`] reads any `cty`.
pub const CONTENT_TYPE: &str = "application/vcon";
/// The `cty` of the encrypted form when the vCon inside is gzip compressed:
/// the second value core-05 section 6.3.1 names.
pub const CONTENT_TYPE_GZIP: &str = "application/vcon+gzip";
/// The first two bytes of every gzip member, ID1 and ID2
/// ([RFC 1952 section 2.3.1](https://www.rfc-editor.org/rfc/rfc1952.html#section-2.3.1)).
pub const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
/// The smallest RSA modulus accepted for signing or encryption, in bits:
/// [NIST SP 800-57 Part 1 Rev. 5](https://doi.org/10.6028/NIST.SP.800-57pt1r5)
/// table 2 gives 2048 bits as the minimum after 2030 for 112-bit security.
pub const MIN_RSA_BITS: usize = 2048;

/// The DER of the `rsaEncryption` object identifier, 1.2.840.113549.1.1.1.
const RSA_ENCRYPTION_OID: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
];

/// The DER of the `id-ecPublicKey` object identifier, 1.2.840.10045.2.1
/// ([RFC 5480 section 2.1.1](https://www.rfc-editor.org/rfc/rfc5480.html#section-2.1.1)).
const EC_PUBLIC_KEY_OID: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

/// The DER of the ML-DSA object identifiers, 2.16.840.1.101.3.4.3.17 to .19,
/// up to the last octet
/// ([RFC 9881 section 2](https://www.rfc-editor.org/rfc/rfc9881.html#section-2)).
const ML_DSA_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

/// The DER of the `secp256r1` (P-256) curve identifier, 1.2.840.10045.3.1.7.
const P256_OID: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// Which of the three forms a container is in, by the members
/// [core-05 section 6.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.4)
/// says identify each, and the two more unsigned markers that
/// draft-ietf-vcon-vcon-core-05 section 6.4 adds, so one rule reads both
/// revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// One of [`UNSIGNED_MARKERS`] at the top level.
    Unsigned,
    /// `payload` and `signatures`.
    Signed,
    /// `ciphertext` and `recipients`.
    Encrypted,
    /// None of those.
    Unknown,
}

/// The top-level members that each mark the unsigned form: `sessions` and
/// `events` are the ones core-05 adds to the four of core-04.
pub const UNSIGNED_MARKERS: &[&str] = &[
    "parties",
    "dialog",
    "analysis",
    "attachments",
    "sessions",
    "events",
];

/// The form `value` is in.
pub fn form_of(value: &serde_json::Value) -> Form {
    form_of_members(|key| value.get(key).is_some())
}

/// The form a container whose top-level members `has` answers for is in:
/// the rule [`form_of`] applies, for a reader that holds only the member
/// names, such as [`form_of_object`].
pub fn form_of_members(has: impl Fn(&str) -> bool) -> Form {
    if has("ciphertext") && has("recipients") {
        Form::Encrypted
    } else if has("payload") && has("signatures") {
        Form::Signed
    } else if UNSIGNED_MARKERS.iter().any(|k| has(k)) {
        Form::Unsigned
    } else {
        Form::Unknown
    }
}

/// The form of the JSON object in `bytes`; `None` when they are not one.
///
/// Reads the names of the top-level members and keeps no value, so a large
/// document costs one scan and not many times its size in memory.
pub fn form_of_object(bytes: &[u8]) -> Option<Form> {
    let members: std::collections::BTreeMap<std::borrow::Cow<'_, str>, serde::de::IgnoredAny> =
        serde_json::from_slice(bytes).ok()?;
    Some(form_of_members(|key| members.contains_key(key)))
}

/// Whether the vCon inside a signed container is compressed: core-05
/// [section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2)
/// lets the JWS payload hold the unsigned vCon or its gzip
/// ([RFC 1952](https://www.rfc-editor.org/rfc/rfc1952.html)), and
/// [section 7.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-7.2)
/// defines the gzip format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Compression {
    /// The payload is the unsigned vCon as it is.
    #[default]
    None,
    /// The payload is the gzip of the unsigned vCon, and the encrypted
    /// form's `cty` is [`CONTENT_TYPE_GZIP`].
    Gzip,
}

impl Compression {
    /// The names a configuration file writes: `none` and `gzip`.
    pub const NAMES: [&'static str; 2] = crate::config::VCON_COMPRESSIONS;

    /// The compression `name` names.
    ///
    /// # Errors
    ///
    /// A name other than `none` or `gzip`.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "none" => Ok(Self::None),
            "gzip" => Ok(Self::Gzip),
            other => Err(format!(
                "compress {other:?}: the values are {:?} and {:?}",
                Self::NAMES[0],
                Self::NAMES[1]
            )),
        }
    }
}

/// The private key a signature is made with.
enum SigningKey {
    /// An RSA key: `RS256`.
    Rsa(jose::RsaSigningKey),
    /// An EC P-256 key: `ES256`.
    Es256(jose::P256SigningKey),
    /// An ML-DSA key: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`.
    MlDsa(jose::MlDsaSigningKey),
}

/// The algorithms [`install_allowed_algorithms`] set for this run.
static ALLOWED: std::sync::OnceLock<Vec<SignatureAlgorithm>> = std::sync::OnceLock::new();

/// Set the signature algorithms that count in this run
/// (`--signature-algorithms`, `[signatures] algorithms`), once, before
/// anything is signed or verified. Never called, every one counts.
///
/// # Errors
///
/// Another list was installed before.
pub fn install_allowed_algorithms(algorithms: Vec<SignatureAlgorithm>) -> Result<(), String> {
    let set = ALLOWED.get_or_init(|| algorithms.clone());
    if *set == algorithms {
        Ok(())
    } else {
        Err("the allowed signature algorithms are already set for this run".into())
    }
}

/// The signature algorithms that count in this run.
fn allowed() -> &'static [SignatureAlgorithm] {
    ALLOWED
        .get()
        .map_or(&SignatureAlgorithm::ALL, Vec::as_slice)
}

/// `algorithms` as a refusal names them: `RS256, ML-DSA-65`.
fn names_of(algorithms: &[SignatureAlgorithm]) -> String {
    algorithms
        .iter()
        .map(|a| a.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// How a refusal ends that `algorithms` caused: which setting it is, and
/// what it allows.
fn not_allowed(algorithms: &[SignatureAlgorithm]) -> String {
    format!(
        "which [signatures] algorithms (--signature-algorithms) does not allow: it allows {}",
        names_of(algorithms)
    )
}

/// The key and certificate chain a container is signed with.
pub struct Signer {
    /// The private key the signature is made with.
    key: SigningKey,
    /// The chain as `x5c` carries it: standard base64 DER, leaf first
    /// ([RFC 7515 section 4.1.6](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.6)).
    x5c: Vec<String>,
    /// The `https://` URL that serves the chain, written as `x5u`
    /// ([RFC 7515 section 4.1.5](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.5))
    /// beside `x5c`.
    x5u: Option<String>,
}

impl Signer {
    /// A signer from a PEM private key and a PEM certificate chain, leaf
    /// first. The leaf must be the key's own certificate. The key is as for
    /// [`Self::from_key_pem`].
    pub fn from_pem(key_pem: &str, chain_pem: &str) -> Result<Self, String> {
        let signer = Self::from_key_pem(key_pem)?;
        let chain = certificates(chain_pem);
        let leaf = chain
            .first()
            .ok_or("the signing certificate file holds no certificate (PEM `CERTIFICATE`)")?;
        if public_key(subject_public_key_info(leaf)?)? != signer.public_key() {
            return Err(
                "the signing certificate (the first in its file) does not match the signing key"
                    .into(),
            );
        }
        Ok(Self {
            x5c: chain.iter().map(|der| STANDARD.encode(der)).collect(),
            ..signer
        })
    }

    /// A signer from a PEM private key alone, with no certificate to name in
    /// a signature. The key is RSA (`PRIVATE KEY` or `RSA PRIVATE KEY`), which
    /// signs `RS256`, EC P-256 (`PRIVATE KEY` or `EC PRIVATE KEY`), which
    /// signs `ES256`, or ML-DSA (`PRIVATE KEY`), which signs with its own
    /// parameter set.
    ///
    /// # Errors
    ///
    /// Another key, or one whose algorithm this run does not allow
    /// ([`install_allowed_algorithms`]).
    pub fn from_key_pem(key_pem: &str) -> Result<Self, String> {
        Self::from_key_allowing(key_pem, allowed())
    }

    /// [`Self::from_key_pem`] with the algorithms `allowed`.
    fn from_key_allowing(key_pem: &str, allowed: &[SignatureAlgorithm]) -> Result<Self, String> {
        let (label, der) = pem_blocks(key_pem)
            .into_iter()
            .find(|(label, _)| {
                ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"].contains(&label.as_str())
            })
            .ok_or(
                "the signing key file holds no PEM `PRIVATE KEY`, `RSA PRIVATE KEY` or \
                 `EC PRIVATE KEY`",
            )?;
        let not_usable = |e: &dyn std::fmt::Display| {
            format!(
                "the signing key is not an RSA key of {MIN_RSA_BITS} to 8192 bits, an EC P-256 \
                 key or an ML-DSA key that can sign: {e}"
            )
        };
        let key = match label.as_str() {
            "RSA PRIVATE KEY" => SigningKey::Rsa(
                jose::RsaSigningKey::from_pkcs1(&der)
                    .map_err(|e| rsa_too_small(&der).unwrap_or_else(|| not_usable(&e)))?,
            ),
            "EC PRIVATE KEY" => SigningKey::Es256(
                jose::P256SigningKey::from_der(&der)
                    .map_err(|e| format!("the signing key is not an EC P-256 key: {e}"))?,
            ),
            _ => match jose::RsaSigningKey::from_pkcs8(&der) {
                Ok(rsa) => SigningKey::Rsa(rsa),
                Err(rsa_error) => jose::P256SigningKey::from_der(&der)
                    .map(SigningKey::Es256)
                    .or_else(|_| jose::MlDsaSigningKey::from_pkcs8(&der).map(SigningKey::MlDsa))
                    .map_err(|_| rsa_too_small(&der).unwrap_or_else(|| not_usable(&rsa_error)))?,
            },
        };
        if let SigningKey::Rsa(rsa) = &key {
            check_rsa_signing_exponent(rsa.public_key()).map_err(|e| not_usable(&e))?;
        }
        let signer = Self {
            key,
            x5c: Vec::new(),
            x5u: None,
        };
        if allowed.contains(&signer.algorithm()) {
            Ok(signer)
        } else {
            Err(format!(
                "the signing key signs {}, {}",
                signer.algorithm(),
                not_allowed(allowed)
            ))
        }
    }

    /// The public half of the key.
    pub(crate) fn public_key(&self) -> PublicKey<'_> {
        match &self.key {
            SigningKey::Rsa(key) => PublicKey::Rsa(key.public_key()),
            SigningKey::Es256(key) => PublicKey::P256(key.public_key()),
            SigningKey::MlDsa(key) => PublicKey::MlDsa(key.set(), key.public_key()),
        }
    }

    /// This signer, also naming its chain by the URL `url` in `x5u`.
    ///
    /// # Errors
    ///
    /// A URL that is not `https://`: core-05 section 6.2.2 says x5u "MUST
    /// contain an \[HTTPS\] URL".
    pub fn with_cert_url(mut self, url: &str) -> Result<Self, String> {
        check_x5u(url)?;
        self.x5u = Some(url.to_owned());
        Ok(self)
    }

    /// The algorithm this signer signs with.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.public_key().algorithm()
    }

    /// The JWS `alg` this signer signs with, such as `RS256` or `ML-DSA-65`.
    #[must_use]
    pub fn alg(&self) -> &'static str {
        self.algorithm().name()
    }

    /// The signature over `input`: `RS256` (RSASSA-PKCS1-v1_5 with
    /// SHA-256) for an RSA key, `ES256` (ECDSA P-256 with SHA-256, the
    /// 64-byte `r || s` [RFC 7518 section 3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4) defines) for an EC key,
    /// and ML-DSA with an empty context for an ML-DSA key ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).
    pub fn sign_input(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        match &self.key {
            SigningKey::Rsa(key) => key.sign(input),
            SigningKey::Es256(key) => key.sign(input),
            SigningKey::MlDsa(key) => key.sign(input),
        }
        .map_err(|e| e.to_string())
    }

    /// [`Self::sign_input`] for an RSA signer.
    pub fn rs256(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        self.sign_input(input)
    }
}

/// The refusal of the RSA signing key `der` (PKCS #8 or PKCS #1) when it is
/// under [`MIN_RSA_BITS`], naming its size; `None` for any other key, whose
/// refusal is the general one. The library refuses such a key without saying
/// why, so the size is read here.
fn rsa_too_small(der: &[u8]) -> Option<String> {
    let bits = rsa_private_key_bits(der)?;
    (bits < MIN_RSA_BITS).then(|| {
        format!(
            "the signing key is an RSA key of {bits} bits; {JWS_ALG} needs one of at least \
             {MIN_RSA_BITS} bits"
        )
    })
}

/// The modulus size of the RSA private key `der`, a PKCS #8 `PrivateKeyInfo`
/// or a PKCS #1 `RSAPrivateKey`: `None` when it is neither.
fn rsa_private_key_bits(der: &[u8]) -> Option<usize> {
    let (0x30, key, _, _) = der_element(der)? else {
        return None;
    };
    // Both start with a version. PKCS #1 has the modulus next; PKCS #8 has the
    // algorithm, and the PKCS #1 key inside an OCTET STRING.
    let (0x02, _, _, rest) = der_element(key)? else {
        return None;
    };
    match der_element(rest)? {
        (0x02, modulus, _, _) => Some(integer_bits(modulus)),
        (0x30, algorithm, _, rest) if algorithm.starts_with(RSA_ENCRYPTION_OID) => {
            match der_element(rest)? {
                (0x04, inner, _, _) => rsa_private_key_bits(inner),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The size in bits of the non-negative DER INTEGER with `contents`.
fn integer_bits(contents: &[u8]) -> usize {
    let digits = contents
        .iter()
        .position(|b| *b != 0)
        .map_or(&[][..], |first| &contents[first..]);
    digits.first().map_or(0, |top| {
        digits.len() * 8 - usize::try_from(top.leading_zeros()).unwrap_or(0)
    })
}

/// The modulus and the public exponent, as DER INTEGER contents, of the
/// PKCS #1 `RSAPublicKey` `der`.
pub(crate) fn rsa_public_parts(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (0x30, key, _, _) = der_element(der)? else {
        return None;
    };
    let (0x02, modulus, _, rest) = der_element(key)? else {
        return None;
    };
    let (0x02, exponent, _, _) = der_element(rest)? else {
        return None;
    };
    Some((modulus, exponent))
}

/// The smallest public exponent an RSA signing key may have: 65537, the
/// first value of 17 bits that an RSA exponent can take (65536 is even).
/// ring, the library sipnab signed with through 0.5.282, refused a key
/// under it; aws-lc-rs does not, so the rule is kept here.
const MIN_RSA_SIGNING_EXPONENT_BITS: usize = 17;

/// Refuses an RSA signing key whose public exponent, read from its PKCS#1
/// `RSAPublicKey` DER, is under 65537. Under 17 bits is the same test: the
/// one 17-bit value under 65537 is 65536, and no RSA key has an even
/// exponent, since it must be coprime to the even phi(n).
fn check_rsa_signing_exponent(public_der: &[u8]) -> Result<(), String> {
    let (_, exponent) = rsa_public_parts(public_der).ok_or("its public key does not parse")?;
    if integer_bits(exponent) < MIN_RSA_SIGNING_EXPONENT_BITS {
        return Err("its public exponent is under 65537".into());
    }
    Ok(())
}

/// The certificate a container is encrypted to.
pub enum Recipient {
    /// An RSA key: the content key is encrypted `RSA-OAEP`.
    Rsa(jose::RsaEncryptionKey),
    /// An EC P-256 key, as the uncompressed point: the content key is
    /// wrapped under a key agreed `ECDH-ES+A256KW`.
    P256(Vec<u8>),
}

impl Recipient {
    /// A recipient from a PEM certificate: the first `CERTIFICATE` in `pem`,
    /// which must carry an RSA key of at least [`MIN_RSA_BITS`] or an EC
    /// P-256 key.
    pub fn from_cert_pem(pem: &str) -> Result<Self, String> {
        let certificates = certificates(pem);
        let leaf = certificates
            .first()
            .ok_or("the recipient file holds no certificate (PEM `CERTIFICATE`)")?;
        let spki = subject_public_key_info(leaf)?;
        let public = match public_key(spki)? {
            PublicKey::P256(point) => {
                // An agreement is what shows that the point is on the curve.
                jose::p256_ephemeral(point).map_err(|e| {
                    format!("the recipient certificate's EC key does not parse: {e}")
                })?;
                return Ok(Self::P256(point.to_vec()));
            }
            PublicKey::Rsa(public) => public,
            PublicKey::MlDsa(..) => {
                return Err(
                    "the recipient certificate holds an ML-DSA key, which signs and cannot \
                     encrypt: a recipient needs an RSA or an EC P-256 key"
                        .into(),
                );
            }
        };
        let bits = rsa_public_parts(public)
            .map(|(modulus, _)| integer_bits(modulus))
            .ok_or("the recipient certificate's RSA key does not parse")?;
        if bits < MIN_RSA_BITS {
            return Err(format!(
                "the recipient certificate's RSA key is {bits} bits; at least {MIN_RSA_BITS} are required"
            ));
        }
        jose::RsaEncryptionKey::from_spki(spki)
            .map(Self::Rsa)
            .map_err(|e| format!("the recipient certificate's RSA key does not parse: {e}"))
    }
}

/// `A256CBC-HS512` encryption ([RFC 7518 section 5.2.5](https://www.rfc-editor.org/rfc/rfc7518.html#section-5.2.5)):
/// AES-256-CBC with PKCS #7 padding under the second half of `key`, and the
/// first 32 bytes of HMAC-SHA-512 under the first half over the AAD, the IV,
/// the ciphertext and the AAD's length in bits.
pub fn a256cbc_hs512_seal(
    key: &[u8; 64],
    iv: &[u8; 16],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let (mac_key, enc_key) = split_key(key);
    let ciphertext =
        jose::aes256_cbc_encrypt(&enc_key, iv, plaintext).map_err(|e| e.to_string())?;
    let tag = cbc_hs512_tag(&*mac_key, iv, aad, &ciphertext)?;
    Ok((ciphertext, tag))
}

/// `A256CBC-HS512` decryption: the tag is checked, in constant time, before
/// anything is decrypted.
pub fn a256cbc_hs512_open(
    key: &[u8; 64],
    iv: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let (mac_key, enc_key) = split_key(key);
    if !crypto::constant_time_eq(&cbc_hs512_tag(&*mac_key, iv, aad, ciphertext)?, tag) {
        return Err("the authentication tag does not match".to_owned());
    }
    jose::aes256_cbc_decrypt(&enc_key, iv, ciphertext).map_err(|e| e.to_string())
}

/// The MAC key and the encryption key, the two halves of an `A256CBC-HS512`
/// key.
fn split_key(key: &[u8; 64]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let (mut mac, mut enc) = (Zeroizing::new([0; 32]), Zeroizing::new([0; 32]));
    mac.copy_from_slice(&key[..32]);
    enc.copy_from_slice(&key[32..]);
    (mac, enc)
}

/// The authentication tag of [RFC 7518 section 5.2.2.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-5.2.2.1):
/// the first half of the HMAC-SHA-512.
fn cbc_hs512_tag(
    mac_key: &[u8],
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32], String> {
    let aad_bits = u64::try_from(aad.len())
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or("the AAD is too long")?;
    let mac = crypto::hmac_sha512(mac_key, &[aad, iv, ciphertext, &aad_bits.to_be_bytes()]);
    let mut tag = [0; 32];
    tag.copy_from_slice(&mac[..32]);
    Ok(tag)
}

/// The signed form of `unsigned`: a General JWS JSON Serialization.
pub fn sign(unsigned: &[u8], uuid: &str, signer: &Signer) -> Result<Vec<u8>, String> {
    let protected = URL_SAFE_NO_PAD.encode(serde_json::json!({ "alg": signer.alg() }).to_string());
    let payload = URL_SAFE_NO_PAD.encode(unsigned);
    let signature = signer.sign_input(format!("{protected}.{payload}").as_bytes())?;
    let mut header = serde_json::json!({ "x5c": signer.x5c, "uuid": uuid });
    if let Some(url) = &signer.x5u {
        header["x5u"] = url.clone().into();
    }
    serde_json::to_vec(&serde_json::json!({
        "payload": payload,
        "signatures": [{
            "protected": protected,
            "header": header,
            "signature": URL_SAFE_NO_PAD.encode(signature),
        }],
    }))
    .map_err(|e| format!("the signed form: {e}"))
}

/// [`sign`], with the payload compressed as `compression` says: the
/// signature covers the payload as written, so it covers the gzip.
pub fn sign_compressed(
    unsigned: &[u8],
    uuid: &str,
    signer: &Signer,
    compression: Compression,
) -> Result<Vec<u8>, String> {
    match compression {
        Compression::None => sign(unsigned, uuid, signer),
        Compression::Gzip => {
            use std::io::Write as _;
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder
                .write_all(unsigned)
                .map_err(|e| format!("gzip: {e}"))?;
            let packed = encoder.finish().map_err(|e| format!("gzip: {e}"))?;
            sign(&packed, uuid, signer)
        }
    }
}

/// The encrypted form of `signed`: a General JWE JSON Serialization with a
/// fresh content key and IV.
pub fn encrypt(signed: &[u8], uuid: &str, recipient: &Recipient) -> Result<Vec<u8>, String> {
    encrypt_compressed(signed, uuid, recipient, Compression::None)
}

/// [`encrypt`], with the `cty` that says whether the vCon inside `signed` is
/// compressed.
pub fn encrypt_compressed(
    signed: &[u8],
    uuid: &str,
    recipient: &Recipient,
    compression: Compression,
) -> Result<Vec<u8>, String> {
    encrypt_to_all(signed, uuid, std::slice::from_ref(recipient), compression)
}

/// [`encrypt_compressed`] to every one of `recipients`: one content key,
/// encrypted to each, in the `recipients` array of the General JWE JSON
/// Serialization ([RFC 7516 section 7.2.1](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1)).
/// An RSA recipient's `header` names `RSA-OAEP`; an EC P-256 recipient's
/// names `ECDH-ES+A256KW` and carries the `epk` its key was agreed with.
pub fn encrypt_to_all(
    signed: &[u8],
    uuid: &str,
    recipients: &[Recipient],
    compression: Compression,
) -> Result<Vec<u8>, String> {
    let cty = match compression {
        Compression::None => CONTENT_TYPE,
        Compression::Gzip => CONTENT_TYPE_GZIP,
    };
    // core-05 sections 6.3.1 and 5.3.2: `cty`, `enc` and `uuid` shared and
    // unprotected, `alg` in the recipient's header. Nothing is protected, so
    // the `protected` member is absent (RFC 7516 section 7.2.1).
    let headers = JweHeaders {
        protected: None,
        unprotected: serde_json::json!({ "cty": cty, "enc": JWE_ENC, "uuid": uuid }),
        recipient: Some(serde_json::json!({ "alg": JWE_ALG })),
    };
    encrypt_under(signed, recipients, &headers)
}

/// The three header places of a General JWE JSON Serialization
/// ([RFC 7516 section 7.2.1](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1)).
struct JweHeaders {
    /// The JWE Protected Header; `None` writes no `protected` member, and
    /// the additional authenticated data is then empty.
    protected: Option<serde_json::Value>,
    /// The shared `unprotected` header.
    unprotected: serde_json::Value,
    /// An RSA recipient's `header`; `None` writes none. An EC recipient's
    /// header is always `alg` and `epk`.
    recipient: Option<serde_json::Value>,
}

/// Encrypt `signed` to every one of `recipients` with `headers`, a fresh
/// content key and IV.
fn encrypt_under(
    signed: &[u8],
    recipients: &[Recipient],
    headers: &JweHeaders,
) -> Result<Vec<u8>, String> {
    if recipients.is_empty() {
        return Err("the container has no recipient to encrypt to".into());
    }
    let cek: Zeroizing<[u8; 64]> = Zeroizing::new(crypto::random().map_err(|e| e.to_string())?);
    let iv: [u8; 16] = crypto::random().map_err(|e| e.to_string())?;
    let protected = headers
        .protected
        .as_ref()
        .map(|h| URL_SAFE_NO_PAD.encode(h.to_string()));
    let aad = protected.clone().unwrap_or_default();
    let (ciphertext, tag) = a256cbc_hs512_seal(&cek, &iv, aad.as_bytes(), signed)?;
    let mut entries = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let (header, encrypted_key) = match recipient {
            Recipient::Rsa(key) => {
                let encrypted_key = key.encrypt(&*cek).map_err(|e| e.to_string())?;
                (headers.recipient.clone(), encrypted_key)
            }
            Recipient::P256(point) => {
                let (epk, kek) = ecdh_es_kek_for(point)?;
                (
                    Some(serde_json::json!({ "alg": JWE_ALG_ECDH, "epk": epk })),
                    aes_key_wrap(&kek, &*cek)?,
                )
            }
        };
        let mut one = serde_json::Map::new();
        if let Some(header) = header {
            one.insert("header".into(), header);
        }
        one.insert(
            "encrypted_key".into(),
            URL_SAFE_NO_PAD.encode(encrypted_key).into(),
        );
        entries.push(serde_json::Value::Object(one));
    }
    let mut jwe = serde_json::Map::new();
    if let Some(protected) = protected {
        jwe.insert("protected".into(), protected.into());
    }
    jwe.insert("unprotected".into(), headers.unprotected.clone());
    jwe.insert("recipients".into(), entries.into());
    jwe.insert("iv".into(), URL_SAFE_NO_PAD.encode(iv).into());
    jwe.insert(
        "ciphertext".into(),
        URL_SAFE_NO_PAD.encode(ciphertext).into(),
    );
    jwe.insert("tag".into(), URL_SAFE_NO_PAD.encode(tag).into());
    serde_json::to_vec(&jwe).map_err(|e| format!("the encrypted form: {e}"))
}

/// Sign `unsigned`, then encrypt the signed form to `recipient`: the
/// encrypted form core-05 section 6.3 defines.
pub fn seal(
    unsigned: &[u8],
    uuid: &str,
    signer: &Signer,
    recipient: &Recipient,
) -> Result<Vec<u8>, String> {
    encrypt(&sign(unsigned, uuid, signer)?, uuid, recipient)
}

/// The plaintext of an encrypted container, which core-05 makes the signed
/// form, decrypted with the PEM RSA private key `key_pem`. Every recipient is
/// tried. When the container's unprotected `uuid` and the signed form's
/// `uuid` are both present they must agree.
pub fn decrypt(jwe: &[u8], key_pem: &str) -> Result<Vec<u8>, String> {
    let cap = usize::try_from(crate::config::FETCH_MAX_SIZE.default).unwrap_or(usize::MAX);
    let (plaintext, layout, _) = decrypt_layer(jwe, key_pem, cap)?;
    check_layout(&layout, &plaintext, cap)?;
    Ok(plaintext)
}

/// A JOSE layout that the draft of one version refuses and that sipnab
/// reads in a vCon of another: what it is, and the section that refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Refused {
    /// What the layer has, as the refusal says it.
    what: String,
    /// The section of the draft that refuses it.
    section: &'static str,
}

impl Refused {
    /// A layout `section` refuses.
    fn new(what: impl Into<String>, section: &'static str) -> Self {
        Self {
            what: what.into(),
            section,
        }
    }
}

/// What the layers of a container break, under the rules of each version:
/// the first rule found of each, from the outermost layer in.
///
/// The version is that of the vCon inside every layer, so a layer is read
/// before it is judged (`check_layout`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Layout {
    /// A rule of draft-ietf-vcon-vcon-core-04, for a vCon that names 0.4.0.
    of_0_4_0: Option<Refused>,
    /// A rule of draft-ietf-vcon-vcon-core-05, for a vCon that names 0.5.0.
    of_0_5_0: Option<Refused>,
}

impl Layout {
    /// A layout that breaks `rule` of core-05 only.
    fn of_0_5_0(rule: Option<Refused>) -> Self {
        Self {
            of_0_4_0: None,
            of_0_5_0: rule,
        }
    }

    /// The first rule of each version that `self` or then `later` breaks.
    fn or(self, later: Self) -> Self {
        Self {
            of_0_4_0: self.of_0_4_0.or(later.of_0_4_0),
            of_0_5_0: self.of_0_5_0.or(later.of_0_5_0),
        }
    }
}

/// The first name `one` header and `other` both carry. A header that is
/// not an object carries none.
fn in_both<'a>(one: &'a serde_json::Value, other: &serde_json::Value) -> Option<&'a str> {
    let other = other.as_object()?;
    one.as_object()?
        .keys()
        .find(|name| other.contains_key(*name))
        .map(String::as_str)
}

/// Whether a `protected` member is there for a protected header with no
/// parameter: core-05 sections 6.2.1 and 6.3 have the member absent then.
fn is_empty_protected(member: Option<&serde_json::Value>, decoded: &serde_json::Value) -> bool {
    member.is_some() && decoded.as_object().is_none_or(serde_json::Map::is_empty)
}

/// Refuse `layout` by the rules of the version the vCon names: a rule of
/// core-05 for one that names `0.5.0`, of core-04 for one that names
/// `0.4.0`. `unsigned` is what the layers hold: the vCon, or a signed vCon
/// whose payloads are read down to it (`innermost`).
///
/// A layout core-05 refuses is read in a vCon of `0.4.0`: core-05 Appendix
/// A.1 lets a reader take what writers of 0.4.0 wrote, and sipnab 0.5.217
/// and 0.5.218 wrote `x5c` in the protected header. A vCon that names no
/// version is held to the rules of the version its members are of
/// ([`crate::output::vcon_schema::syntax_by_members`]): core-05's for one
/// that carries `sessions` or another member only core-05 defines. One whose
/// members do not tell, or that names another version, is read when it
/// keeps the rules of either, as vcon-server 0.5.0 reads one. So is a
/// plaintext that is no vCon: `Opener::open_file` decrypts a file with the
/// same reader.
fn check_layout(layout: &Layout, unsigned: &[u8], max_unsigned: usize) -> Result<(), String> {
    use crate::output::vcon_schema::Syntax;
    if layout.of_0_4_0.is_none() && layout.of_0_5_0.is_none() {
        return Ok(());
    }
    let Ok(vcon) = innermost(unsigned, max_unsigned) else {
        return Ok(());
    };
    let (syntax, names) = match (vcon.version.as_deref(), vcon.by_members) {
        (Some("0.5.0"), _) => (Syntax::V0_5_0, "names 0.5.0"),
        (Some("0.4.0"), _) => (Syntax::V0_4_0, "names 0.4.0"),
        (None, Some(Syntax::V0_5_0)) => (
            Syntax::V0_5_0,
            "names no version and carries a member only core-05 defines",
        ),
        (None, Some(Syntax::V0_4_0)) => (
            Syntax::V0_4_0,
            "names no version and carries a member core-05 removed",
        ),
        _ if layout.of_0_4_0.is_some() => (Syntax::V0_5_0, "keeps the rules of neither draft"),
        _ => return Ok(()),
    };
    let (refused, draft) = match syntax {
        Syntax::V0_5_0 => (layout.of_0_5_0.as_ref(), "05"),
        Syntax::V0_4_0 => (layout.of_0_4_0.as_ref(), "04"),
    };
    let Some(Refused { what, section }) = refused else {
        return Ok(());
    };
    Err(format!(
        "{what}, which draft-ietf-vcon-vcon-core-{draft} section {section} refuses in a vCon \
         that {names}"
    ))
}

/// Whether the members and headers of the encrypted vCon `jwe` keep
/// core-05 section 6.3, judged without a key, as vcon-server 0.5.0 judges
/// one: the rules a reader that cannot decrypt can check.
///
/// - `unprotected` is an object; `iv`, `ciphertext` and `tag` are base64url,
///   and so is `aad` when present; `recipients` holds one object or more,
///   each `header` an object.
/// - `protected`, when present, decodes to an object with a member.
/// - `enc` is in the protected header or `unprotected`; `alg` is in one of
///   those or in each recipient's `header`.
/// - No name is in more than one of the protected header, `unprotected` and
///   a recipient's `header`. The version of the vCon inside cannot be read,
///   so what Appendix A.1 lets a reader take of a 0.4.0 vCon is not taken.
/// - `uuid` is present, in the protected header or `unprotected`, and is a
///   uuid: 32 hexadecimal digits, with the four hyphens or none, in either
///   case. Section 6.3.1 says SHOULD; refusing one without it is the
///   stricter reading, vcon-server's.
///
/// # Errors
///
/// The rule the container breaks.
pub fn encrypted_layout(jwe: &[u8]) -> Result<(), String> {
    const SECTION: &str = "draft-ietf-vcon-vcon-core-05 section 6.3";
    let value: serde_json::Value =
        serde_json::from_slice(jwe).map_err(|e| format!("not JSON: {e}"))?;
    let unprotected = value["unprotected"].as_object().ok_or_else(|| {
        format!("the encrypted vCon has no `unprotected` object, which {SECTION} requires")
    })?;
    let protected = match value.get("protected") {
        None => serde_json::Map::new(),
        Some(member) => {
            let decoded = decode_header(member.as_str().unwrap_or("!"))?;
            match decoded.as_object() {
                Some(header) if !header.is_empty() => header.clone(),
                _ => {
                    return Err(format!(
                        "the encrypted vCon has a `protected` member for an empty protected \
                         header, which {SECTION} has absent"
                    ));
                }
            }
        }
    };
    let base64url = |member: &serde_json::Value| {
        member.as_str().is_some_and(|text| {
            text.len() % 4 != 1
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    };
    for member in ["iv", "ciphertext", "tag"] {
        if !base64url(&value[member]) {
            return Err(format!("the encrypted vCon's `{member}` is not base64url"));
        }
    }
    if value.get("aad").is_some_and(|aad| !base64url(aad)) {
        return Err("the encrypted vCon's `aad` is not base64url".into());
    }
    let recipients = value["recipients"]
        .as_array()
        .filter(|r| !r.is_empty())
        .ok_or("the encrypted vCon's `recipients` is not an array of one recipient or more")?;
    let mut headers = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let recipient = recipient
            .as_object()
            .ok_or("a recipient of the encrypted vCon is not an object")?;
        match recipient.get("header") {
            None => headers.push(None),
            Some(serde_json::Value::Object(header)) => headers.push(Some(header)),
            Some(_) => return Err("a recipient's `header` is not an object".into()),
        }
    }
    let repeated = |one: &serde_json::Map<String, serde_json::Value>,
                    other: &serde_json::Map<String, serde_json::Value>| {
        one.keys().find(|name| other.contains_key(*name)).cloned()
    };
    let again = repeated(&protected, unprotected).or_else(|| {
        headers
            .iter()
            .flatten()
            .find_map(|h| repeated(h, &protected).or_else(|| repeated(h, unprotected)))
    });
    if let Some(name) = again {
        return Err(format!(
            "header `{name}` is in more than one of the protected header, `unprotected` and a \
             recipient's `header`, which {SECTION} forbids"
        ));
    }
    let shared = |name: &str| protected.get(name).or_else(|| unprotected.get(name));
    let named = |value: Option<&serde_json::Value>| {
        value
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.is_empty())
    };
    if !named(shared("enc")) {
        return Err(format!(
            "the encrypted vCon names no `enc` in its protected header or `unprotected`, which \
             {SECTION} requires"
        ));
    }
    if !named(shared("alg")) && !headers.iter().all(|h| named(h.and_then(|h| h.get("alg")))) {
        return Err(format!(
            "the encrypted vCon names no `alg` for every recipient, which {SECTION} requires"
        ));
    }
    let uuid = shared("uuid").ok_or_else(|| {
        "the encrypted vCon has no `uuid`, which draft-ietf-vcon-vcon-core-05 section 6.3.1 \
         says SHOULD be provided to name it without a key"
            .to_owned()
    })?;
    let is_uuid = uuid.as_str().is_some_and(|text| {
        let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
        match text.len() {
            32 => hex(text),
            36 => text.char_indices().all(|(i, c)| {
                if [8, 13, 18, 23].contains(&i) {
                    c == '-'
                } else {
                    c.is_ascii_hexdigit()
                }
            }),
            _ => false,
        }
    });
    if !is_uuid {
        return Err(format!(
            "the encrypted vCon's `uuid` {uuid} is not a uuid, so it names no vCon \
             (draft-ietf-vcon-vcon-core-05 section 6.3.1)"
        ));
    }
    Ok(())
}

/// [`decrypt`] without the judgment of the layout: the plaintext, what
/// core-05 section 6.3 refuses of the JWE's members and headers, and
/// whether the plaintext was gzip. A gzip plaintext
/// (`cty: "application/vcon+gzip"`, which section 6.3.1 allows and
/// vcon-server's writer makes) is inflated up to `max_unsigned` bytes.
fn decrypt_layer(
    jwe: &[u8],
    key_pem: &str,
    max_unsigned: usize,
) -> Result<(Vec<u8>, Layout, bool), String> {
    let value: serde_json::Value =
        serde_json::from_slice(jwe).map_err(|e| format!("not JSON: {e}"))?;
    if form_of(&value) != Form::Encrypted {
        return Err("not an encrypted vCon: it has no `ciphertext` and `recipients`".into());
    }
    let key = decryption_key(key_pem)?;
    let protected_b64 = value
        .get("protected")
        .and_then(|p| p.as_str())
        .unwrap_or("");
    let protected = decode_header(protected_b64)?;
    let recipients = value["recipients"]
        .as_array()
        .ok_or("`recipients` is not an array")?;
    let unprotected = &value["unprotected"];
    let layout = if !unprotected.is_object() {
        Some(Refused::new(
            "the encrypted vCon has no `unprotected` object",
            "6.3",
        ))
    } else if is_empty_protected(value.get("protected"), &protected) {
        Some(Refused::new(
            "the encrypted vCon has a `protected` member for an empty protected header",
            "6.3",
        ))
    } else {
        in_both(&protected, unprotected)
            .or_else(|| {
                recipients.iter().find_map(|r| {
                    in_both(&r["header"], &protected).or_else(|| in_both(&r["header"], unprotected))
                })
            })
            .map(|name| {
                Refused::new(
                    format!(
                        "header `{name}` is in more than one of the protected header, \
                         `unprotected` and a recipient's `header`"
                    ),
                    "6.3",
                )
            })
    };
    let iv: [u8; 16] = b64u_field(&value, "iv")?
        .try_into()
        .map_err(|_| "`iv` is not 16 bytes".to_owned())?;
    let tag: [u8; 32] = b64u_field(&value, "tag")?
        .try_into()
        .map_err(|_| "`tag` is not 32 bytes".to_owned())?;
    let ciphertext = b64u_field(&value, "ciphertext")?;
    let aad = match value.get("aad").and_then(|a| a.as_str()) {
        Some(extra) => format!("{protected_b64}.{extra}"),
        None => protected_b64.to_owned(),
    };
    // sipnab compresses inside the signed form, as core-05 section 6.2
    // says, and never writes a JWE `zip` (RFC 7516 section 4.1.3).
    if protected.get("zip").is_some()
        || value["unprotected"].get("zip").is_some()
        || recipients.iter().any(|r| r["header"].get("zip").is_some())
    {
        return Err(
            "the container has a JWE `zip` header; sipnab reads a vCon compressed inside \
             the signed form (draft-ietf-vcon-vcon-core-05 section 6.2), not with `zip`"
                .into(),
        );
    }
    if [&protected, &value["unprotected"]]
        .into_iter()
        .chain(recipients.iter().map(|r| &r["header"]))
        .any(|h| h.get("crit").is_some())
    {
        return Err(unknown_extension(
            "the container",
            "RFC 7516 section 4.1.13",
        ));
    }
    let mut last = "the container has no recipients".to_owned();
    for recipient in recipients {
        let headers = [&protected, &value["unprotected"], &recipient["header"]];
        let alg = one_header(&headers, "alg")?;
        let enc = one_header(&headers, "enc")?;
        let known = [JWE_ALG, JWE_ALG_ECDH, JWE_ALG_ECDH_DIRECT];
        if !alg.as_deref().is_some_and(|a| known.contains(&a)) || enc.as_deref() != Some(JWE_ENC) {
            last = format!(
                "a recipient uses alg {alg:?} and enc {enc:?}; sipnab reads {} with {JWE_ENC}",
                known.join(", ")
            );
            continue;
        }
        let encrypted_key = b64u_field(recipient, "encrypted_key")?;
        let opened = match (&key, alg.as_deref()) {
            (DecryptionKey::Rsa(rsa), Some(JWE_ALG)) => rsa.decrypt(&encrypted_key),
            (DecryptionKey::P256(secret), Some(agreement)) if agreement != JWE_ALG => {
                content_key_by_ecdh(secret, &headers, agreement, &encrypted_key)?
            }
            _ => None,
        };
        let Some(cek) = opened else {
            last = "no recipient's content key opens with this private key".into();
            continue;
        };
        let cek: Zeroizing<[u8; 64]> = array_of(&cek).ok_or("the content key is not 64 bytes")?;
        let plaintext = a256cbc_hs512_open(&cek, &iv, aad.as_bytes(), &ciphertext, &tag)?;
        let gzipped = plaintext.starts_with(&GZIP_MAGIC);
        let plaintext = if gzipped {
            gunzip_capped(plaintext.as_slice(), max_unsigned)?
        } else {
            plaintext
        };
        check_uuid(value["unprotected"].get("uuid"), &plaintext)?;
        return Ok((plaintext, Layout::of_0_5_0(layout), gzipped));
    }
    Err(last)
}

/// The refusal of `what`, whose `crit` header lists extensions its reader has
/// to understand or refuse it, as `section` says. sipnab knows no extension.
fn unknown_extension(what: &str, section: &str) -> String {
    format!("{what} has a `crit` header, and sipnab knows no extension ({section})")
}

/// The unprotected `uuid`, when present, is the uuid of the vCon inside.
fn check_uuid(outer: Option<&serde_json::Value>, signed: &[u8]) -> Result<(), String> {
    let Some(outer) = outer.and_then(|u| u.as_str()) else {
        return Ok(());
    };
    let inner: serde_json::Value =
        serde_json::from_slice(signed).map_err(|e| format!("the plaintext is not JSON: {e}"))?;
    let named = inner["signatures"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s["header"]["uuid"].as_str());
    match named.into_iter().find(|u| *u != outer) {
        Some(inner) => Err(format!(
            "the container says uuid {outer} outside and {inner} inside"
        )),
        None => Ok(()),
    }
}

/// The unsigned container inside a signed one, once every signature verifies
/// against the first certificate of its `x5c`, by an algorithm this run
/// allows ([`install_allowed_algorithms`]). A gzip payload is
/// inflated, up to the `--vcon-fetch-max-size` default ([`verify_capped`]).
/// A signature whose header names a `uuid` other than that of the vCon in
/// the payload is refused (`check_named_uuid`).
pub fn verify(jws: &[u8]) -> Result<Vec<u8>, String> {
    let cap = usize::try_from(crate::config::FETCH_MAX_SIZE.default).unwrap_or(usize::MAX);
    verify_capped(jws, cap)
}

/// [`verify`], refusing a gzip payload that inflates to more than
/// `max_unsigned` bytes. The inflation stops there, so a small payload that
/// would inflate to far more is refused without the larger vCon ever being
/// held.
pub fn verify_capped(jws: &[u8], max_unsigned: usize) -> Result<Vec<u8>, String> {
    verify_with_signer(jws, max_unsigned, None).map(|layer| layer.unsigned)
}

/// What fetches the PEM chain an `x5u` URL serves: the readers' HTTPS
/// client, with its CA and its size and time caps.
pub type X5uFetch = dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync;

/// Why a signature that names its chain only by `x5u` was not verified: no
/// fetch was allowed.
pub const X5U_NOT_FETCHED: &str = "the signature names its certificate by `x5u` (a URL) and \
     carries no `x5c`: give --vcon-x5u-ca <FILE|system> to fetch it over https";

/// Refuse an `x5u` that is not an `https://` URL: core-05 section 6.2.2 says
/// x5u "MUST contain an \[HTTPS\] URL".
fn check_x5u(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") && url.len() > "https://".len() {
        Ok(())
    } else {
        let url = crate::app::run_provenance::shown_url(url);
        Err(format!(
            "x5u {url:?} is not an https URL, which draft-ietf-vcon-vcon-core-05 section \
             6.2.2 requires"
        ))
    }
}

/// The gzip member ([RFC 1952](https://www.rfc-editor.org/rfc/rfc1952.html))
/// `source` holds, inflated, refused when it inflates to more than `cap`
/// bytes. At most `cap + 1` bytes are ever inflated, so a stream that
/// inflates without end is refused as soon as it passes `cap`.
pub fn gunzip_capped(source: impl std::io::Read, cap: usize) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(source)
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|e| format!("the gzip payload does not inflate: {e}"))?;
    if out.len() > cap {
        return Err(format!(
            "the gzip payload inflates to more than {cap} bytes, the limit"
        ));
    }
    Ok(out)
}

/// [`verify`], and what it learned of the signer.
fn verify_with_signer(
    jws: &[u8],
    max_unsigned: usize,
    x5u: Option<&X5uFetch>,
) -> Result<VerifiedLayer, String> {
    let layer = verify_layer(jws, max_unsigned, x5u, false, allowed())?;
    check_named_uuid(&layer.named, &layer.unsigned, max_unsigned)?;
    check_layout(&layer.layout, &layer.unsigned, max_unsigned)?;
    Ok(layer)
}

/// One signed layer, taken off.
struct VerifiedLayer {
    /// The payload, inflated when it was gzip.
    unsigned: Vec<u8>,
    /// The DER chain the first signature verified against, leaf first.
    chain: Vec<Vec<u8>>,
    /// The algorithm of that signature; `None` when none was verified.
    algorithm: Option<SignatureAlgorithm>,
    /// Each `uuid` a Signature Object of the layer names.
    named: Vec<String>,
    /// What core-05 sections 6.2.1 and 6.2.2, and core-04 section 5.2.1,
    /// refuse of the layer's Signature Objects: the first one found of each.
    layout: Layout,
    /// The index of each Signature Object read without being verified, and
    /// why it was not.
    not_verified: Vec<(usize, String)>,
}

/// What the draft of one version refuses of one Signature Object whose
/// protected header decodes to `protected`, and sipnab reads in a vCon of
/// the other.
///
/// Core-04 section 5.2.1 refuses a Signature Object with no `protected`
/// member, as vcon-server 0.5.0 does in a vCon that names `0.4.0`. Core-05,
/// in a 0.4.0 vCon read all the same:
///
/// - no `header` object (section 6.2.1);
/// - a `protected` member for a protected header with no parameter
///   (section 6.2.1: the member "MUST be absent" then);
/// - a name in both headers, whatever its values (section 6.2.2);
/// - no `x5c` or `x5u` in `header` (section 6.2.2).
fn signature_layout(signature: &serde_json::Value, protected: &serde_json::Value) -> Layout {
    let of_0_4_0 = signature
        .get("protected")
        .is_none()
        .then(|| Refused::new("a Signature Object has no `protected` member", "5.2.1"));
    Layout {
        of_0_4_0,
        of_0_5_0: signature_layout_0_5_0(signature, protected),
    }
}

/// The core-05 half of [`signature_layout`].
fn signature_layout_0_5_0(
    signature: &serde_json::Value,
    protected: &serde_json::Value,
) -> Option<Refused> {
    let header = &signature["header"];
    if !header.is_object() {
        return Some(Refused::new(
            "a Signature Object has no `header` object",
            "6.2.1",
        ));
    }
    if is_empty_protected(signature.get("protected"), protected) {
        return Some(Refused::new(
            "a Signature Object has a `protected` member for an empty protected header",
            "6.2.1",
        ));
    }
    if let Some(name) = in_both(protected, header) {
        return Some(Refused::new(
            format!("header `{name}` is in the protected header and in `header`"),
            "6.2.2",
        ));
    }
    if header.get("x5c").is_none() && header.get("x5u").is_none() {
        return Some(Refused::new(
            "a signature's `header` has no `x5c` or `x5u`",
            "6.2.2",
        ));
    }
    None
}

/// The layer `jws` is, once every signature of it verifies. The caller holds
/// the uuids it names to the vCon inside (`check_named_uuid`):
/// [`Opener::unwrap_at`] once it has verified every layer down to that vCon,
/// so that a layer that does not verify is refused as that.
///
/// With `skip_unfetched`, a signature whose chain only `x5u` names, when
/// `x5u` is `None`, is not verified and is named in
/// [`VerifiedLayer::not_verified`] instead of refused.
fn verify_layer(
    jws: &[u8],
    max_unsigned: usize,
    x5u: Option<&X5uFetch>,
    skip_unfetched: bool,
    allowed: &[SignatureAlgorithm],
) -> Result<VerifiedLayer, String> {
    let value: serde_json::Value =
        serde_json::from_slice(jws).map_err(|e| format!("not JSON: {e}"))?;
    if form_of(&value) != Form::Signed {
        return Err("not a signed vCon: it has no `payload` and `signatures`".into());
    }
    let payload_b64 = value["payload"]
        .as_str()
        .ok_or("`payload` is not a string")?;
    let signatures = value["signatures"]
        .as_array()
        .filter(|s| !s.is_empty())
        .ok_or("`signatures` is not a non-empty array")?;
    let mut signer: Option<(Vec<Vec<u8>>, SignatureAlgorithm)> = None;
    let mut named: Vec<String> = Vec::new();
    let mut layout = Layout::default();
    let mut not_verified = Vec::new();
    let mut refused: Option<String> = None;
    for (index, signature) in signatures.iter().enumerate() {
        let protected_b64 = signature
            .get("protected")
            .and_then(|p| p.as_str())
            .unwrap_or("");
        let protected = decode_header(protected_b64)?;
        layout = layout.or(signature_layout(signature, &protected));
        let headers = [&protected, &signature["header"]];
        let alg = one_header(&headers, "alg")?;
        // A signature by an algorithm sipnab does not know, or one this run
        // does not allow, counts for nothing, and another may be enough.
        let Some(algorithm) = alg.as_deref().and_then(SignatureAlgorithm::named) else {
            let known = names_of(&SignatureAlgorithm::ALL);
            refused.get_or_insert(format!(
                "a signature uses alg {alg:?}; sipnab verifies {known}"
            ));
            not_verified.push((
                index,
                format!("it uses alg {alg:?}, and sipnab verifies {known}"),
            ));
            continue;
        };
        if !allowed.contains(&algorithm) {
            let why = format!("it is signed {algorithm}, {}", not_allowed(allowed));
            refused.get_or_insert(format!("signature {index} does not count: {why}"));
            not_verified.push((index, why));
            continue;
        }
        if headers.iter().any(|h| h.get("crit").is_some()) {
            return Err(unknown_extension("a signature", "RFC 7515 section 4.1.11"));
        }
        let placed: Vec<&serde_json::Value> = headers.iter().filter_map(|h| h.get("x5c")).collect();
        if placed.windows(2).any(|pair| pair[0] != pair[1]) {
            return Err(
                "header `x5c` is in the protected header and in `header` with different values"
                    .into(),
            );
        }
        let chain = match placed.first() {
            Some(x5c) => x5c
                .as_array()
                .filter(|c| !c.is_empty())
                .ok_or("a signature's `x5c` is not a non-empty array")?
                .iter()
                .map(|c| {
                    let text = c.as_str().ok_or("an `x5c` entry is not a string")?;
                    STANDARD
                        .decode(text)
                        .map_err(|e| format!("`x5c` is not base64: {e}"))
                })
                .collect::<Result<Vec<Vec<u8>>, String>>()?,
            // core-05 section 6.2.2: x5c or x5u. The x5u chain is fetched
            // only when the reader allows it, and only over HTTPS.
            None => {
                let url = one_header(&headers, "x5u")?
                    .ok_or("a signature carries no `x5c` or `x5u` certificate")?;
                check_x5u(&url)?;
                let Some(fetch) = x5u else {
                    if !skip_unfetched {
                        return Err(X5U_NOT_FETCHED.into());
                    }
                    not_verified.push((
                        index,
                        "it names its certificate by `x5u` and carries no `x5c`, and the chain \
                         is fetched only with --vcon-x5u-ca"
                            .to_owned(),
                    ));
                    named.extend(one_header(&headers, "uuid")?);
                    continue;
                };
                let pem = fetch(&url)?;
                let chain = certificates(&String::from_utf8_lossy(&pem));
                if chain.is_empty() {
                    return Err(format!(
                        "x5u {url:?} serves no PEM certificate (RFC 7515 section 4.1.5)"
                    ));
                }
                chain
            }
        };
        let leaf = chain
            .first()
            .ok_or("a signature carries no `x5c` certificate")?;
        // The algorithm the key's type allows, and the `alg` must agree:
        // a changed `alg` cannot pick another verification.
        let key = public_key(subject_public_key_info(leaf)?)?;
        if key.algorithm() != algorithm {
            return Err(format!(
                "a signature's alg {alg:?} is not the algorithm of its certificate's key"
            ));
        }
        if !key.verifies(
            format!("{protected_b64}.{payload_b64}").as_bytes(),
            &b64u_field(signature, "signature")?,
        ) {
            return Err("a signature does not verify against its certificate".to_owned());
        }
        named.extend(one_header(&headers, "uuid")?);
        signer.get_or_insert((chain, algorithm));
    }
    if signer.is_none()
        && let Some(why) = refused
    {
        return Err(why);
    }
    let (chain, algorithm) = signer.unzip();
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| format!("`payload` is not base64url: {e}"))?;
    // core-05 section 6.2: the payload is the unsigned vCon or its gzip.
    // JSON never starts with the gzip magic, so the two bytes decide.
    let unsigned = if payload.starts_with(&GZIP_MAGIC) {
        gunzip_capped(payload.as_slice(), max_unsigned)?
    } else {
        payload
    };
    Ok(VerifiedLayer {
        unsigned,
        chain: chain.unwrap_or_default(),
        algorithm,
        named,
        layout,
        not_verified,
    })
}

/// Each `uuid` the Signature Objects of a verified JWS name is the `uuid` of
/// the vCon in the payload: core-05
/// [section 6.2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.2)
/// says the parameter "SHOULD be verified against the UUID in the signed
/// vCon", and section 6.2.2 of draft-ietf-vcon-vcon-core-05 has the same
/// words. The header is outside
/// the signature, and the forwarder and the fetcher file a container by it,
/// so one that names another vCon is refused, with both values named.
///
/// The comparison ignores the case of the hex digits
/// ([RFC 9562 section 4](https://www.rfc-editor.org/rfc/rfc9562.html#section-4)),
/// as the fetcher's check of the uuid asked for does.
fn check_named_uuid(named: &[String], unsigned: &[u8], max_unsigned: usize) -> Result<(), String> {
    if named.is_empty() {
        return Ok(());
    }
    let inner = innermost(unsigned, max_unsigned)?.uuid;
    match named
        .iter()
        .find(|n| !inner.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(n)))
    {
        None => Ok(()),
        Some(named) => Err(format!(
            "a signature's header names uuid {named:?} and the vCon in the payload {}",
            inner.map_or_else(|| "has no uuid".to_owned(), |i| format!("has uuid {i:?}"))
        )),
    }
}

/// What the vCon inside every signed layer says of itself.
pub(crate) struct Innermost {
    /// Its `uuid`, when that is a string.
    uuid: Option<String>,
    /// Its `created_at`, when that is a string.
    pub(crate) created_at: Option<String>,
    /// Its `updated_at`; `None` for `null` too.
    pub(crate) updated_at: Option<serde_json::Value>,
    /// Its `vcon` member, when that is a string: the version of the syntax.
    version: Option<String>,
    /// For a vCon with no `vcon` member, the version its members are of
    /// ([`crate::output::vcon_schema::syntax_by_members`]); `None` otherwise.
    by_members: Option<crate::output::vcon_schema::Syntax>,
}

/// The `uuid` and the version of the vCon a JWS payload holds. For a
/// re-signed vCon (core-05 section 6.2.3) the payload is a signed vCon, and
/// they are those of the innermost one: the payloads are decoded down to
/// it, each gzip one inflated up to `max_unsigned` bytes. Nothing is
/// verified here: [`verify`] takes off one layer and reads through the
/// others, while [`Opener::unwrap_at`] verifies every layer before it
/// compares.
///
/// The members of [`Innermost`], `payload` and `signatures` alone are read,
/// so no other member of the vCon is held. An encrypted container has none of
/// them outside its ciphertext.
pub(crate) fn innermost(unsigned: &[u8], max_unsigned: usize) -> Result<Innermost, String> {
    #[derive(serde::Deserialize)]
    struct Named<'a> {
        uuid: Option<serde_json::Value>,
        vcon: Option<serde_json::Value>,
        created_at: Option<serde_json::Value>,
        updated_at: Option<serde_json::Value>,
        #[serde(borrow)]
        payload: Option<std::borrow::Cow<'a, str>>,
        signatures: Option<serde::de::IgnoredAny>,
    }
    let mut owned: Vec<u8>;
    let mut current = unsigned;
    for _ in 0..=MAX_SIGNED_LAYERS {
        let vcon: Named<'_> = serde_json::from_slice(current)
            .map_err(|e| crate::json_error::problem(&e))
            .map_err(|e| format!("the payload is not a vCon whose uuid can be read: {e}"))?;
        let (Some(payload), Some(_)) = (vcon.payload, vcon.signatures) else {
            let text = |member: &Option<serde_json::Value>| {
                member
                    .as_ref()
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            };
            // Read again whole only when it names no version: the members
            // then say which rules hold.
            let by_members = if vcon.vcon.is_none() {
                serde_json::from_slice::<serde_json::Value>(current)
                    .ok()
                    .and_then(|whole| crate::output::vcon_schema::syntax_by_members(&whole))
            } else {
                None
            };
            return Ok(Innermost {
                uuid: text(&vcon.uuid),
                created_at: text(&vcon.created_at),
                updated_at: vcon.updated_at,
                version: text(&vcon.vcon),
                by_members,
            });
        };
        let decoded = URL_SAFE_NO_PAD
            .decode(payload.as_bytes())
            .map_err(|e| format!("`payload` is not base64url: {e}"))?;
        owned = if decoded.starts_with(&GZIP_MAGIC) {
            gunzip_capped(decoded.as_slice(), max_unsigned)?
        } else {
            decoded
        };
        current = &owned;
    }
    Err(format!(
        "the container nests more than {MAX_SIGNED_LAYERS} signed layers"
    ))
}

/// A JOSE header that travels base64url-encoded; an absent one is empty.
fn decode_header(b64: &str) -> Result<serde_json::Value, String> {
    if b64.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| format!("`protected` is not base64url: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("`protected` is not JSON: {e}"))
}

/// The one value `name` has across `headers`: refused when two disagree.
fn one_header(headers: &[&serde_json::Value], name: &str) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    for value in headers.iter().filter_map(|h| h.get(name)) {
        let value = value
            .as_str()
            .ok_or_else(|| format!("header `{name}` is not a string"))?;
        match &found {
            Some(seen) if seen != value => {
                return Err(format!("header `{name}` is both {seen} and {value}"));
            }
            _ => found = Some(value.to_owned()),
        }
    }
    Ok(found)
}

/// The base64url member `name` of `value`, decoded.
fn b64u_field(value: &serde_json::Value, name: &str) -> Result<Vec<u8>, String> {
    let text = value[name]
        .as_str()
        .ok_or_else(|| format!("`{name}` is not a string"))?;
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|e| format!("`{name}` is not base64url: {e}"))
}

/// The private key an encrypted container is opened with.
enum DecryptionKey {
    /// An RSA key, for an `RSA-OAEP` recipient.
    Rsa(jose::RsaDecryptionKey),
    /// An EC P-256 key, for an `ECDH-ES+A256KW` or `ECDH-ES` recipient.
    P256(jose::P256KeyAgreement),
}

/// A PEM private key: RSA (PKCS #8 or PKCS #1) or EC P-256 (PKCS #8 or
/// SEC1 `EC PRIVATE KEY`).
fn decryption_key(pem: &str) -> Result<DecryptionKey, String> {
    let blocks = pem_blocks(pem);
    let rsa = |key: Result<jose::RsaDecryptionKey, _>| key.ok().map(DecryptionKey::Rsa);
    let ec = |der: &[u8]| {
        jose::P256KeyAgreement::from_der(der)
            .ok()
            .map(DecryptionKey::P256)
    };
    blocks
        .iter()
        .find_map(|(label, der)| match label.as_str() {
            "PRIVATE KEY" => rsa(jose::RsaDecryptionKey::from_pkcs8(der)).or_else(|| ec(der)),
            "RSA PRIVATE KEY" => rsa(jose::RsaDecryptionKey::from_pkcs1(der)),
            "EC PRIVATE KEY" => ec(der),
            _ => None,
        })
        .ok_or_else(
            || match blocks.iter().find_map(|(_, der)| rsa_private_key_bits(der)) {
                Some(bits) if !(MIN_RSA_BITS..=8192).contains(&bits) => format!(
                    "the private key is an RSA key of {bits} bits; sipnab opens a container with \
                     one of {MIN_RSA_BITS} to 8192 bits"
                ),
                _ => "the private key is neither a PEM RSA key nor a PEM EC P-256 key".into(),
            },
        )
}

/// The content key of an ECDH-ES recipient whose headers are `headers`,
/// agreed between `secret` and the recipient's `epk`
/// ([RFC 7518 section 4.6](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6)):
/// unwrapped from `encrypted_key` for `ECDH-ES+A256KW`, the agreed key
/// itself for `ECDH-ES`. `None` when it does not open with this key.
///
/// # Errors
///
/// An `epk`, `apu` or `apv` that is not what [RFC 7518 section 4.6.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6.1) says.
fn content_key_by_ecdh(
    secret: &jose::P256KeyAgreement,
    headers: &[&serde_json::Value],
    alg: &str,
    encrypted_key: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let epk = headers
        .iter()
        .find_map(|h| h.get("epk"))
        .ok_or("an ECDH-ES recipient carries no `epk`")?;
    let point = point_of_jwk(epk)?;
    let party = |name: &str| -> Result<Vec<u8>, String> {
        match one_header(headers, name)? {
            Some(text) => URL_SAFE_NO_PAD
                .decode(text)
                .map_err(|e| format!("`{name}` is not base64url: {e}")),
            None => Ok(Vec::new()),
        }
    };
    let (apu, apv) = (party("apu")?, party("apv")?);
    // `None`: the point is not on the curve.
    let Some(z) = secret.agree(&point) else {
        return Ok(None);
    };
    if alg == JWE_ALG_ECDH_DIRECT {
        if !encrypted_key.is_empty() {
            return Err("an ECDH-ES recipient carries an `encrypted_key`".into());
        }
        return Ok(Some(concat_kdf(&z, JWE_ENC, &apu, &apv, 64)));
    }
    let kek: Zeroizing<[u8; 32]> = array_of(&concat_kdf(&z, JWE_ALG_ECDH, &apu, &apv, 32))
        .ok_or("the key-encryption key is not 32 bytes")?;
    Ok(aes_key_unwrap(&kek, encrypted_key).ok())
}

/// A fresh ephemeral key agreed with the recipient's uncompressed P-256
/// `point`: the ephemeral public key as the JWK `epk`, and the
/// `ECDH-ES+A256KW` key-encryption key derived from the agreement with no
/// `apu` or `apv`.
fn ecdh_es_kek_for(point: &[u8]) -> Result<(serde_json::Value, Zeroizing<[u8; 32]>), String> {
    let (public, z) = jose::p256_ephemeral(point).map_err(|e| e.to_string())?;
    let epk = jwk_of_point(&public)?;
    let kek = array_of(&concat_kdf(&z, JWE_ALG_ECDH, &[], &[], 32))
        .ok_or("the key-encryption key is not 32 bytes")?;
    Ok((epk, kek))
}

/// `key` as an array, or `None` when it has another length.
fn array_of<const N: usize>(key: &[u8]) -> Option<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    (key.len() == N).then(|| {
        out.copy_from_slice(key);
        out
    })
}

/// The JWK of an uncompressed P-256 point
/// ([RFC 7518 section 6.2.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-6.2.1)).
fn jwk_of_point(point: &[u8]) -> Result<serde_json::Value, String> {
    match point {
        [0x04, rest @ ..] if rest.len() == 64 => Ok(serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&rest[..32]),
            "y": URL_SAFE_NO_PAD.encode(&rest[32..]),
        })),
        _ => Err("an EC public key is not an uncompressed P-256 point".into()),
    }
}

/// The uncompressed P-256 point of a JWK `epk`.
fn point_of_jwk(jwk: &serde_json::Value) -> Result<Vec<u8>, String> {
    if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
        return Err(format!(
            "an `epk` is kty {} crv {}; sipnab reads EC P-256",
            jwk["kty"], jwk["crv"]
        ));
    }
    let coordinate = |name: &str| -> Result<Vec<u8>, String> {
        let bytes = b64u_field(jwk, name)?;
        if bytes.len() == 32 {
            Ok(bytes)
        } else {
            Err(format!("the `epk` coordinate `{name}` is not 32 bytes"))
        }
    };
    let mut point = vec![0x04];
    point.extend(coordinate("x")?);
    point.extend(coordinate("y")?);
    Ok(point)
}

/// The Concat KDF of [RFC 7518 section 4.6.2](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6.2)
/// (NIST SP 800-56A section 5.8.1, SHA-256): `len` bytes from the shared
/// secret `z`, with `AlgorithmID` `alg`, `PartyUInfo` `apu`, `PartyVInfo`
/// `apv` and `SuppPubInfo` the key length in bits.
#[must_use]
pub fn concat_kdf(z: &[u8], alg: &str, apu: &[u8], apv: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let field = |bytes: &[u8]| {
        let mut out = u32::try_from(bytes.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(bytes);
        out
    };
    let mut other = field(alg.as_bytes());
    other.extend(field(apu));
    other.extend(field(apv));
    let bits = u32::try_from(len.saturating_mul(8)).unwrap_or(u32::MAX);
    other.extend_from_slice(&bits.to_be_bytes());
    // Room for a whole last round, so the buffer never moves.
    let mut out = Zeroizing::new(Vec::with_capacity(len + 32));
    let mut round: u32 = 1;
    while out.len() < len {
        let mut hash = crypto::Sha256::new();
        hash.update(round.to_be_bytes());
        hash.update(z);
        hash.update(&other);
        out.extend_from_slice(&hash.finish());
        round = round.saturating_add(1);
    }
    out.truncate(len);
    out
}

/// AES-256 key wrap ([RFC 3394 section 2.2.1](https://www.rfc-editor.org/rfc/rfc3394.html#section-2.2.1))
/// of `key`, a whole number of 64-bit blocks, at least two, under `kek`.
///
/// # Errors
///
/// A `key` that is not a whole number of at least two 64-bit blocks.
pub fn aes_key_wrap(kek: &[u8; 32], key: &[u8]) -> Result<Vec<u8>, String> {
    if !key.len().is_multiple_of(8) || key.len() < 16 {
        return Err("AES key wrap takes a whole number of at least two 64-bit blocks".into());
    }
    jose::aes256_key_wrap(kek, key).map_err(|e| e.to_string())
}

/// AES-256 key unwrap ([RFC 3394 section 2.2.2](https://www.rfc-editor.org/rfc/rfc3394.html#section-2.2.2)):
/// the key `wrapped` holds under `kek`.
///
/// # Errors
///
/// A length that is not a wrapped key's, or an integrity check that fails:
/// the wrong `kek`, or bytes changed.
pub fn aes_key_unwrap(kek: &[u8; 32], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if !wrapped.len().is_multiple_of(8) || wrapped.len() < 24 {
        return Err("a wrapped key is a whole number of at least three 64-bit blocks".into());
    }
    jose::aes256_key_unwrap(kek, wrapped).map_err(|e| e.to_string())
}

/// Every `-----BEGIN <label>-----` block in `text`, decoded. Wiped when it is
/// dropped, because a block can be a private key.
fn pem_blocks(text: &str) -> Vec<(String, Zeroizing<Vec<u8>>)> {
    let mut blocks = Vec::new();
    let mut current: Option<(String, Zeroizing<String>)> = None;
    for line in text.lines().map(str::trim) {
        if let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            // Room for all of it, so the text never moves.
            let body = Zeroizing::new(String::with_capacity(text.len()));
            current = Some((label.to_owned(), body));
        } else if line.starts_with("-----END ") {
            if let Some((label, body)) = current.take()
                && let Ok(der) = STANDARD.decode(body.as_bytes())
            {
                blocks.push((label, Zeroizing::new(der)));
            }
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(line);
        }
    }
    blocks
}

/// The DER of every `CERTIFICATE` block in `pem`, in file order.
fn certificates(pem: &str) -> Vec<Vec<u8>> {
    pem_blocks(pem)
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, mut der)| std::mem::take(&mut *der))
        .collect()
}

/// One DER element: its tag, its contents, the whole element, and what
/// follows it in the input.
type DerElement<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// The DER element at the start of `input`.
fn der_element(input: &[u8]) -> Option<DerElement<'_>> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | usize::from(*input.get(2 + i)?);
        }
        (len, 2 + count)
    };
    let end = header.checked_add(len)?;
    let whole = input.get(..end)?;
    Some((tag, whole.get(header..)?, whole, input.get(end..)?))
}

/// The SubjectPublicKeyInfo of a DER certificate
/// ([RFC 5280 section 4.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1)):
/// the seventh field of `tbsCertificate` when `version` is present.
fn subject_public_key_info(certificate: &[u8]) -> Result<&[u8], String> {
    const BAD: &str = "the certificate is not DER X.509";
    let (0x30, certificate, _, _) = der_element(certificate).ok_or(BAD)? else {
        return Err(BAD.into());
    };
    let (0x30, tbs, _, _) = der_element(certificate).ok_or(BAD)? else {
        return Err(BAD.into());
    };
    let mut rest = tbs;
    if rest.first() == Some(&0xA0) {
        rest = der_element(rest).ok_or(BAD)?.3;
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        rest = der_element(rest).ok_or(BAD)?.3;
    }
    match der_element(rest) {
        Some((0x30, _, spki, _)) => Ok(spki),
        _ => Err(BAD.into()),
    }
}

/// The public key a certificate carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicKey<'a> {
    /// The PKCS #1 `RSAPublicKey` of an `rsaEncryption` key.
    Rsa(&'a [u8]),
    /// The uncompressed point of an `id-ecPublicKey` key on P-256.
    P256(&'a [u8]),
    /// An ML-DSA key, as FIPS 204 encodes it, and its parameter set.
    MlDsa(jose::MlDsa, &'a [u8]),
}

impl PublicKey<'_> {
    /// The one algorithm sipnab uses the key with.
    pub(crate) fn algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Rsa(_) => SignatureAlgorithm::Rs256,
            Self::P256(_) => SignatureAlgorithm::Es256,
            Self::MlDsa(jose::MlDsa::MlDsa44, _) => SignatureAlgorithm::MlDsa44,
            Self::MlDsa(jose::MlDsa::MlDsa65, _) => SignatureAlgorithm::MlDsa65,
            Self::MlDsa(jose::MlDsa::MlDsa87, _) => SignatureAlgorithm::MlDsa87,
        }
    }

    /// Whether `signature` over `message` is this key's.
    fn verifies(self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Rsa(key) => jose::verify_rs256(key, message, signature),
            Self::P256(point) => jose::verify_es256(point, message, signature),
            Self::MlDsa(set, key) => jose::verify_ml_dsa(set, key, message, signature),
        }
    }
}

/// The key inside a SubjectPublicKeyInfo: RSA, EC on P-256
/// ([RFC 5480 section 2](https://www.rfc-editor.org/rfc/rfc5480.html#section-2)),
/// or ML-DSA ([RFC 9881 section 4](https://www.rfc-editor.org/rfc/rfc9881.html#section-4)).
fn public_key(spki: &[u8]) -> Result<PublicKey<'_>, String> {
    const NOT_KNOWN: &str =
        "the certificate's key is not an RSA key (rsaEncryption), an EC P-256 key or an ML-DSA key";
    let (_, spki, _, _) = der_element(spki).ok_or(NOT_KNOWN)?;
    let (0x30, algorithm, _, rest) = der_element(spki).ok_or(NOT_KNOWN)? else {
        return Err(NOT_KNOWN.into());
    };
    let Some((0x03, [0, key @ ..], _, _)) = der_element(rest) else {
        return Err(NOT_KNOWN.into());
    };
    if algorithm.starts_with(RSA_ENCRYPTION_OID) {
        return Ok(PublicKey::Rsa(key));
    }
    if let Some([last]) = algorithm.strip_prefix(ML_DSA_OID) {
        let set = match last {
            0x11 => jose::MlDsa::MlDsa44,
            0x12 => jose::MlDsa::MlDsa65,
            0x13 => jose::MlDsa::MlDsa87,
            _ => return Err(NOT_KNOWN.into()),
        };
        if key.len() != set.public_len() {
            return Err("the certificate's ML-DSA key has the wrong length".into());
        }
        return Ok(PublicKey::MlDsa(set, key));
    }
    match algorithm.strip_prefix(EC_PUBLIC_KEY_OID) {
        Some(P256_OID) if key.len() == 65 && key[0] == 0x04 => Ok(PublicKey::P256(key)),
        _ => Err(NOT_KNOWN.into()),
    }
}

/// What a sealing `[[vcon.rule]]` seals its containers with: an encrypting
/// rule signs and encrypts, a `sign_only` rule signs.
pub struct Sealing {
    /// The key and chain the signed form is signed with.
    pub signer: Signer,
    /// The certificates the signed form is encrypted to, each a recipient
    /// of the one JWE; none writes the signed form alone
    /// ([core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2)).
    pub recipients: Vec<Recipient>,
    /// Whether the vCon is gzip compressed inside the signed form.
    pub compression: Compression,
}

/// Names no key material: a debug print of a rule must not carry the
/// signing key.
impl std::fmt::Debug for Sealing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealing")
            .field("certificates", &self.signer.x5c.len())
            .finish_non_exhaustive()
    }
}

impl Sealing {
    /// The sealed form of the unsigned container `unsigned`: the encrypted
    /// form, or the signed form when there is no recipient.
    pub fn seal(&self, unsigned: &[u8], uuid: &str) -> Result<Vec<u8>, String> {
        let signed = sign_compressed(unsigned, uuid, &self.signer, self.compression)?;
        if self.recipients.is_empty() {
            return Ok(signed);
        }
        encrypt_to_all(&signed, uuid, &self.recipients, self.compression)
    }

    /// A file an encrypting rule writes beside its container (a `url`
    /// rule's recording), encrypted to the same recipients as the container,
    /// one `recipients` entry each: a General JWE JSON Serialization whose
    /// plaintext is `file` and whose `cty` is
    /// `mediatype`, with the headers placed as [`encrypt_compressed`] places
    /// them.
    ///
    /// Encrypted, not signed: the sealed container is signed, and it names
    /// this file's `content_hash`, which covers these bytes. No `uuid`: the
    /// file is not a vCon, and [`decrypt`] compares an unprotected `uuid`
    /// with the signed vCon inside.
    pub fn encrypt_file(&self, file: &[u8], mediatype: &str) -> Result<Vec<u8>, String> {
        let headers = JweHeaders {
            protected: None,
            unprotected: serde_json::json!({ "cty": mediatype, "enc": JWE_ENC }),
            recipient: Some(serde_json::json!({ "alg": JWE_ALG })),
        };
        encrypt_under(file, &self.recipients, &headers)
    }

    /// What this sealing writes that core-05 does not recommend: `ES256` or
    /// ML-DSA from a signing key that is not RSA, where section 6.2.2 says `alg` SHOULD
    /// be `RS256`, and `ECDH-ES+A256KW` for an EC P-256 recipient, where
    /// section 6.3.3 says SHOULD `RSA-OAEP`. Each part names the RSA key
    /// that writes the draft's algorithm. `None` when every algorithm is the
    /// draft's.
    #[must_use]
    pub fn outside_core05_algorithms(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.signer.alg() != JWS_ALG {
            parts.push(format!(
                "its sign_key signs {}, where draft-ietf-vcon-vcon-core-05 \
                 section 6.2.2 says alg SHOULD be {JWS_ALG}; an RSA sign_key of \
                 {MIN_RSA_BITS} bits or more signs {JWS_ALG}",
                self.signer.alg()
            ));
        }
        let ec = self
            .recipients
            .iter()
            .filter(|r| matches!(r, Recipient::P256(_)))
            .count();
        if ec > 0 {
            parts.push(format!(
                "{ec} of its {} encrypt_to certificates hold an EC P-256 key, which takes \
                 {JWE_ALG_ECDH}, where section 6.3.3 says SHOULD {JWE_ALG}; an RSA \
                 certificate of {MIN_RSA_BITS} bits or more takes {JWE_ALG}",
                self.recipients.len()
            ));
        }
        (!parts.is_empty()).then(|| parts.join(", and "))
    }

    /// This sealing, compressing as `compression` says.
    #[must_use]
    pub fn compressed(mut self, compression: Compression) -> Self {
        self.compression = compression;
        self
    }

    /// This sealing, its signatures also naming the chain by the URL `url`
    /// in `x5u` ([`Signer::with_cert_url`]).
    ///
    /// # Errors
    ///
    /// A URL that is not `https://`.
    pub fn with_cert_url(mut self, url: &str) -> Result<Self, String> {
        self.signer = self.signer.with_cert_url(url)?;
        Ok(self)
    }
}

/// Read an encrypting rule's files: each recipient certificate, the signing
/// key, which must be readable by its owner only, and the signing chain.
pub fn load_sealing(
    encrypt_to: &[std::path::PathBuf],
    sign_key: &std::path::Path,
    sign_cert: &std::path::Path,
) -> Result<Sealing, String> {
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path).map_err(|e| format!("cannot read '{}': {e}", path.display()))
    };
    Ok(Sealing {
        signer: Signer::from_pem(
            &read_private_key("signing key", sign_key)?,
            &read(sign_cert)?,
        )?,
        recipients: encrypt_to
            .iter()
            .map(|path| {
                Recipient::from_cert_pem(&read(path)?)
                    .map_err(|e| format!("'{}': {e}", path.display()))
            })
            .collect::<Result<_, String>>()?,
        compression: Compression::None,
    })
}

/// Read a `sign_only` rule's two files: the signing key, which must be
/// readable by its owner only, and its chain.
pub fn load_signing(
    sign_key: &std::path::Path,
    sign_cert: &std::path::Path,
) -> Result<Sealing, String> {
    let chain = std::fs::read_to_string(sign_cert)
        .map_err(|e| format!("cannot read '{}': {e}", sign_cert.display()))?;
    Ok(Sealing {
        signer: Signer::from_pem(&read_private_key("signing key", sign_key)?, &chain)?,
        recipients: Vec::new(),
        compression: Compression::None,
    })
}

/// Who must have signed a container for [`Opener::open`] to return it.
#[derive(Debug, Clone, Default)]
pub struct SignerTrust {
    /// The CA certificates (DER) the signing certificate must chain to;
    /// `None` checks no chain.
    anchors: Option<Vec<Vec<u8>>>,
    /// The SHA-256 of the signing certificate's DER; `None` checks none.
    sha256: Option<[u8; 32]>,
}

impl SignerTrust {
    /// Trust the CA certificates in the PEM text `pem`. `strict`: refuse a
    /// certificate that is not usable as a CA, as for a file the operator
    /// named; otherwise pass it over, as for the host's bundle.
    ///
    /// # Errors
    ///
    /// No usable CA certificate, or, with `strict`, any unusable one.
    pub fn from_ca_pem(pem: &str, strict: bool) -> Result<Self, String> {
        let mut anchors = Vec::new();
        for der in certificates(pem) {
            let cert = rustls::pki_types::CertificateDer::from(der.as_slice());
            match webpki::anchor_from_trusted_cert(&cert) {
                Ok(_) => anchors.push(der),
                Err(e) if strict => {
                    return Err(format!("a CA certificate is not usable: {e:?}"));
                }
                Err(_) => {}
            }
        }
        if anchors.is_empty() {
            return Err("no usable CA certificate (PEM `CERTIFICATE`)".into());
        }
        Ok(Self {
            anchors: Some(anchors),
            sha256: None,
        })
    }

    /// This trust, also requiring the signing certificate's SHA-256 to be
    /// `sha256`.
    #[must_use]
    pub fn pinned(mut self, sha256: [u8; 32]) -> Self {
        self.sha256 = Some(sha256);
        self
    }

    /// Whether any check is configured.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.anchors.is_some() || self.sha256.is_some()
    }

    /// Check the `x5c` chain `chain` (DER, signing certificate first) at
    /// `now`, in seconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// The signing certificate's fingerprint is not the pinned one, or the
    /// chain does not lead to a trusted CA within every certificate's
    /// validity period.
    pub fn check(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        self.check_allowing(chain, now, allowed())
    }

    /// [`Self::check`], each certificate signed by one of `allowed`.
    fn check_allowing(
        &self,
        chain: &[Vec<u8>],
        now: u64,
        allowed: &[SignatureAlgorithm],
    ) -> Result<(), String> {
        let leaf = chain
            .first()
            .ok_or("the signature carries no certificate")?;
        if let Some(pin) = &self.sha256
            && crypto::sha256(leaf).as_slice() != pin.as_slice()
        {
            return Err(format!(
                "the signing certificate's SHA-256 fingerprint is {}, not the pinned {}",
                colon_hex(&crypto::sha256(leaf)),
                colon_hex(pin)
            ));
        }
        let Some(anchors) = &self.anchors else {
            return Ok(());
        };
        let anchors: Vec<_> = anchors
            .iter()
            .map(|der| rustls::pki_types::CertificateDer::from(der.as_slice()))
            .collect();
        let anchors = anchors
            .iter()
            .filter_map(|der| webpki::anchor_from_trusted_cert(der).ok())
            .collect::<Vec<_>>();
        let leaf = rustls::pki_types::CertificateDer::from(leaf.as_slice());
        let intermediates: Vec<_> = chain[1..]
            .iter()
            .map(|der| rustls::pki_types::CertificateDer::from(der.as_slice()))
            .collect();
        let end_entity = webpki::EndEntityCert::try_from(&leaf)
            .map_err(|e| format!("the signing certificate does not parse: {e:?}"))?;
        end_entity
            .verify_for_usage(
                &chain_algorithms(allowed),
                &anchors,
                &intermediates,
                rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(now)),
                AnyUsage,
                None,
                None,
            )
            .map(|_| ())
            .map_err(|e| match e {
                webpki::Error::CertExpired { .. } | webpki::Error::CertNotValidYet { .. } => {
                    format!("a certificate in the signer's chain is not valid now ({e:?})")
                }
                other => {
                    format!("the signing certificate does not chain to a trusted CA ({other:?})")
                }
            })
    }
}

/// The algorithms a certificate in a signer's chain may be signed with. With
/// every algorithm allowed, all that webpki has: a CA can use one sipnab does
/// not sign a vCon with, such as ECDSA on P-384. Otherwise those of the
/// allowed key types alone.
fn chain_algorithms(
    allowed: &[SignatureAlgorithm],
) -> Vec<&'static dyn rustls::pki_types::SignatureVerificationAlgorithm> {
    use webpki::aws_lc_rs as algs;
    if SignatureAlgorithm::ALL.iter().all(|a| allowed.contains(a)) {
        return webpki::ALL_VERIFICATION_ALGS.to_vec();
    }
    let mut out: Vec<&'static dyn rustls::pki_types::SignatureVerificationAlgorithm> = Vec::new();
    for algorithm in allowed {
        match algorithm {
            SignatureAlgorithm::Rs256 => out.extend([
                algs::RSA_PKCS1_2048_8192_SHA256,
                algs::RSA_PKCS1_2048_8192_SHA384,
                algs::RSA_PKCS1_2048_8192_SHA512,
            ]),
            SignatureAlgorithm::Es256 => out.push(algs::ECDSA_P256_SHA256),
            SignatureAlgorithm::MlDsa44 => out.push(algs::ML_DSA_44),
            SignatureAlgorithm::MlDsa65 => out.push(algs::ML_DSA_65),
            SignatureAlgorithm::MlDsa87 => out.push(algs::ML_DSA_87),
        }
    }
    out
}

/// The signing certificate's extended key usage is not checked: no usage is
/// registered for signing a vCon, so the CA is what decides who may sign.
struct AnyUsage;

impl webpki::ExtendedKeyUsageValidator for AnyUsage {
    fn validate(&self, iter: webpki::KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        for purpose in iter {
            purpose?;
        }
        Ok(())
    }
}

/// `bytes` as upper-case hex pairs joined by colons, as `openssl x509
/// -fingerprint` prints a fingerprint.
fn colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// What opens an encrypted container a store hands back: the recipient's
/// private key, read from a file only its owner can read. Without a key it
/// still verifies a signed container ([`Opener::unwrap`]).
pub struct Opener {
    /// The PEM text of the RSA private key, when one was given.
    key_pem: Option<Zeroizing<String>>,
    /// Who must have signed what it opens.
    trust: SignerTrust,
    /// What fetches an `x5u` chain; `None` fetches none.
    x5u: Option<std::sync::Arc<X5uFetch>>,
}

/// Names no key material.
impl std::fmt::Debug for Opener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opener").finish_non_exhaustive()
    }
}

/// An encrypted container, opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The unsigned container inside.
    pub unsigned: Vec<u8>,
    /// The SHA-256 fingerprint of the certificate the signature verified
    /// against, as `openssl x509 -noout -fingerprint -sha256` prints it.
    pub signer_sha256: String,
    /// The algorithm of that signature.
    pub algorithm: Option<SignatureAlgorithm>,
}

impl Opener {
    /// Read the PEM RSA private key at `path`, which must be readable by its
    /// owner only.
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let key_pem = read_private_key("decryption key", path)?;
        decryption_key(&key_pem)?;
        Ok(Self {
            key_pem: Some(key_pem),
            trust: SignerTrust::default(),
            x5u: None,
        })
    }

    /// An opener with no decryption key: [`Self::unwrap`] verifies a signed
    /// container and refuses an encrypted one.
    #[must_use]
    pub fn without_key() -> Self {
        Self {
            key_pem: None,
            trust: SignerTrust::default(),
            x5u: None,
        }
    }

    /// This opener, returning only containers whose signer `trust` accepts.
    #[must_use]
    pub fn trusting(mut self, trust: SignerTrust) -> Self {
        self.trust = trust;
        self
    }

    /// This opener, fetching the chain of a signature that names it only by
    /// `x5u` with `fetch`.
    #[must_use]
    pub fn fetching_x5u(mut self, fetch: std::sync::Arc<X5uFetch>) -> Self {
        self.x5u = Some(fetch);
        self
    }

    /// Whether this opener holds a decryption key: one built with
    /// [`Self::without_key`] verifies a signed container and cannot open an
    /// encrypted one.
    #[must_use]
    pub const fn has_key(&self) -> bool {
        self.key_pem.is_some()
    }

    /// Whether a signer check is configured: a container that is not
    /// signed has no signer to check.
    #[must_use]
    pub fn checks_signer(&self) -> bool {
        self.trust.is_active()
    }

    /// Decrypt `jwe`, verify the signed form inside, and return the unsigned
    /// container with the fingerprint of the certificate that signed it. A
    /// gzip payload that inflates to more than `max_unsigned` bytes is
    /// refused ([`verify_capped`]).
    pub fn open(&self, jwe: &[u8], max_unsigned: usize) -> Result<Opened, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.open_at(jwe, max_unsigned, now)
    }

    /// A file an encrypting rule wrote beside its container
    /// ([`Sealing::encrypt_file`]), decrypted. Its integrity against the
    /// container is the container's `content_hash`, which the caller checks
    /// over `jwe`.
    pub fn open_file(&self, jwe: &[u8]) -> Result<Vec<u8>, String> {
        let key = self.key_pem.as_ref().ok_or(NO_KEY)?;
        decrypt(jwe, key)
    }

    /// [`Self::open`] at `now`, in seconds since the Unix epoch: the time the
    /// signer's certificates must be valid at.
    pub fn open_at(&self, jwe: &[u8], max_unsigned: usize, now: u64) -> Result<Opened, String> {
        let key = self.key_pem.as_ref().ok_or(NO_KEY)?;
        let signed = decrypt(jwe, key)?;
        let layer = verify_with_signer(&signed, max_unsigned, self.x5u.as_deref())?;
        self.trust.check(&layer.chain, now)?;
        let signer = layer.chain.first().cloned().unwrap_or_default();
        let signer_sha256 = colon_hex(&crypto::sha256(&signer));
        Ok(Opened {
            unsigned: layer.unsigned,
            signer_sha256,
            algorithm: layer.algorithm,
        })
    }
}

/// The most signed layers a reader walks (core-05 section 6.2.3): one per
/// re-signing, so a century of archive at one a decade, with room to spare.
pub const MAX_SIGNED_LAYERS: usize = 16;

/// Re-sign the signed vCon `signed` for a long-term archive, as
/// [core-05 section 6.2.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.3)
/// describes: "Before the expiration of the JWS1 signing certificate, the
/// content of JWS1 (the vCon) is verified and then JWS1 is signed as the
/// payload to construct JWS2."
///
/// - `signed` must be the signed form; `opener` verifies every layer and
///   checks the outermost signer by its trust ([`Opener::unwrap_at`]).
/// - The outermost signing certificate must be within its validity period
///   at `now`, in seconds since the Unix epoch.
/// - The new JWS carries `signed`, byte for byte, as its payload, and the
///   uuid of the vCon inside in its signature's `header`.
///
/// # Errors
///
/// Not the signed form, a signature that does not verify, a signer the
/// trust refuses, a signing certificate outside its validity period, or a
/// signing failure.
pub fn resign_at(
    signed: &[u8],
    signer: &Signer,
    opener: &Opener,
    max_unsigned: usize,
    now: u64,
) -> Result<Vec<u8>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(signed).map_err(|e| format!("not JSON: {e}"))?;
    if form_of(&value) != Form::Signed {
        return Err(
            "the vCon is not signed: draft-ietf-vcon-vcon-core-05 section 6.2.3 re-signs a \
             signed vCon (the signed form, `payload` and `signatures`)"
                .into(),
        );
    }
    let inner = opener.unwrap_at(signed, max_unsigned, now)?;
    let layer = verify_with_signer(signed, max_unsigned, opener.x5u.as_deref())?;
    let leaf = layer
        .chain
        .first()
        .ok_or("the signature carries no `x5c` certificate")?;
    let (not_before, not_after) = certificate_validity(leaf)?;
    if now < not_before || now > not_after {
        return Err(format!(
            "the vCon's signing certificate is not valid now: it is valid from {} to {} \
             (seconds since the Unix epoch), and section 5.2.3 re-signs before it expires",
            not_before, not_after
        ));
    }
    let uuid = value["signatures"][0]["header"]["uuid"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            serde_json::from_slice::<serde_json::Value>(&inner.unsigned)
                .ok()
                .and_then(|v| v["uuid"].as_str().map(str::to_owned))
        })
        .ok_or("the vCon carries no uuid")?;
    sign(signed, &uuid, signer)
}

/// Why an encrypted container was not opened: no decryption key was given.
pub const NO_KEY: &str = "the container is encrypted (draft-ietf-vcon-vcon-core-05 section 6.3), \
     and no decryption key was given: give --vcon-key, or [vcon_input] key in the config file";

/// Why a container was refused when a signer check is configured and the
/// container carries no signature.
pub const NOT_SIGNED: &str = "the container is not signed, so it has no signer for \
     --vcon-signer-ca or --vcon-signer-sha256 to check";

/// One layer [`Opener::unwrap`] took off a container on its way to the
/// unsigned vCon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer {
    /// The gzip format ([core-05 section 7.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-7.2)),
    /// inflated.
    Gzip,
    /// The encrypted form, decrypted.
    Encrypted,
    /// The signed form, verified.
    Signed {
        /// The SHA-256 fingerprint of the signing certificate, as
        /// `openssl x509 -noout -fingerprint -sha256` prints it.
        signer_sha256: String,
        /// The algorithm of the signature; `None` when a report read the
        /// layer without verifying one.
        algorithm: Option<SignatureAlgorithm>,
    },
}

impl std::fmt::Display for Layer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gzip => f.write_str("gzip format, inflated"),
            Self::Encrypted => f.write_str("encrypted form, decrypted"),
            Self::Signed {
                signer_sha256,
                algorithm: Some(algorithm),
            } => write!(
                f,
                "signed form, verified, {algorithm}, signer SHA-256 {signer_sha256}"
            ),
            Self::Signed {
                signer_sha256,
                algorithm: None,
            } => write!(
                f,
                "signed form, not verified, signer SHA-256 {signer_sha256}"
            ),
        }
    }
}

/// A container in any form, unwrapped to the unsigned vCon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwrapped {
    /// The unsigned vCon, or the bytes as given when they are not a JSON
    /// form this reads.
    pub unsigned: Vec<u8>,
    /// The layers taken off, outermost first. Empty for an unsigned vCon.
    pub layers: Vec<Layer>,
    /// Each signature that was read and not verified, with why: one by an
    /// algorithm this run does not allow, beside one that verified, and for
    /// [`Opener::unwrap_reporting`] one whose chain is named by an `x5u` that
    /// it may not fetch.
    pub not_verified: Vec<String>,
}

/// What [`Opener::unwrap_reporting`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reported {
    /// The container, taken down to the unsigned vCon.
    Unwrapped(Unwrapped),
    /// An encrypted container this opener has no key for: whether its
    /// members and headers keep core-05 section 6.3, the error saying which
    /// rule they break ([`encrypted_layout`]). The vCon inside is not read.
    Sealed(Result<(), String>),
}

impl Opener {
    /// The unsigned vCon inside `bytes`, whatever form they are in, as
    /// [core-05 section 6.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.4)
    /// tells the forms apart:
    ///
    /// - bytes that start with the gzip magic ([RFC 1952 section 2.3.1](https://www.rfc-editor.org/rfc/rfc1952.html#section-2.3.1)) are
    ///   inflated first, up to `max_unsigned` bytes;
    /// - the encrypted form is decrypted with this opener's key, and refused
    ///   with [`NO_KEY`] when it has none; its plaintext must be the signed
    ///   form, as section 5.3 requires;
    /// - the signed form is verified, and its signer checked by this
    ///   opener's trust;
    /// - anything else is returned as it is, for the reader to judge.
    ///
    /// With a signer check configured, a container with no signed layer is
    /// refused with [`NOT_SIGNED`].
    ///
    /// # Errors
    ///
    /// Why the container did not inflate, decrypt or verify, or why its
    /// signer was refused.
    pub fn unwrap(&self, bytes: &[u8], max_unsigned: usize) -> Result<Unwrapped, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.unwrap_at(bytes, max_unsigned, now)
    }

    /// [`Self::unwrap`] at `now`, in seconds since the Unix epoch: the time
    /// the signer's certificates must be valid at.
    ///
    /// # Errors
    ///
    /// As [`Self::unwrap`].
    pub fn unwrap_at(
        &self,
        bytes: &[u8],
        max_unsigned: usize,
        now: u64,
    ) -> Result<Unwrapped, String> {
        match self.unwrap_with(bytes, max_unsigned, now, false)? {
            Reported::Unwrapped(unwrapped) => Ok(unwrapped),
            Reported::Sealed(_) => Err(NO_KEY.into()),
        }
    }

    /// [`Self::unwrap`] for a report on the container, which judges what a
    /// reader without keys can judge, as vcon-server 0.5.0 does:
    ///
    /// - an encrypted container this opener has no key for is judged by its
    ///   members and headers ([`Reported::Sealed`]), not refused with
    ///   [`NO_KEY`];
    /// - a signature that names its chain by `x5u` alone, when this opener
    ///   may not fetch it, is read without being verified and named in
    ///   [`Unwrapped::not_verified`]. The chain is still not fetched.
    ///
    /// # Errors
    ///
    /// As [`Self::unwrap`], but for those two.
    pub fn unwrap_reporting(&self, bytes: &[u8], max_unsigned: usize) -> Result<Reported, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.unwrap_with(bytes, max_unsigned, now, true)
    }

    /// [`Self::unwrap_at`], and with `reporting` [`Self::unwrap_reporting`].
    fn unwrap_with(
        &self,
        bytes: &[u8],
        max_unsigned: usize,
        now: u64,
        reporting: bool,
    ) -> Result<Reported, String> {
        let mut layers = Vec::new();
        let mut not_verified = Vec::new();
        let mut layout = Layout::default();
        let mut current = if bytes.starts_with(&GZIP_MAGIC) {
            layers.push(Layer::Gzip);
            gunzip_capped(bytes, max_unsigned)?
        } else {
            bytes.to_vec()
        };
        let form_of = |bytes: &[u8]| form_of_object(bytes).unwrap_or(Form::Unknown);
        let mut form = form_of(&current);
        if form == Form::Encrypted {
            if reporting && self.key_pem.is_none() {
                return Ok(Reported::Sealed(encrypted_layout(&current)));
            }
            let key = self.key_pem.as_ref().ok_or(NO_KEY)?;
            let (plaintext, refused, gzipped) = decrypt_layer(&current, key, max_unsigned)?;
            current = plaintext;
            layout = refused;
            layers.push(Layer::Encrypted);
            if gzipped {
                layers.push(Layer::Gzip);
            }
            form = form_of(&current);
            if form != Form::Signed {
                return Err(
                    "the encrypted container does not hold the signed form, which \
                     draft-ietf-vcon-vcon-core-05 section 6.3 requires"
                        .into(),
                );
            }
        }
        if form != Form::Signed && self.trust.is_active() {
            return Err(NOT_SIGNED.into());
        }
        // core-05 section 6.2.3: a signed vCon re-signed for an archive is
        // the payload of the next JWS. Every layer's signature is verified;
        // the outermost signer is the one the trust checks, and the inner
        // ones are "assumed to have valid integrity".
        let mut depth = 0usize;
        let mut named: Vec<String> = Vec::new();
        while form == Form::Signed {
            depth += 1;
            if depth > MAX_SIGNED_LAYERS {
                return Err(format!(
                    "the container nests more than {MAX_SIGNED_LAYERS} signed layers"
                ));
            }
            let VerifiedLayer {
                unsigned,
                chain,
                algorithm,
                named: layer_named,
                layout: layer_layout,
                not_verified: skipped,
            } = verify_layer(
                &current,
                max_unsigned,
                self.x5u.as_deref(),
                reporting,
                // The setting judges the outermost signer. An archive re-signs
                // an old signature, and the new one covers its bytes.
                if depth == 1 {
                    allowed()
                } else {
                    &SignatureAlgorithm::ALL
                },
            )?;
            not_verified.extend(skipped.into_iter().map(|(index, why)| {
                format!("signature {index} of signed layer {depth} was not verified: {why}")
            }));
            named.extend(layer_named);
            layout = layout.or(layer_layout);
            // A layer read without verifying any signature has no chain:
            // with no signer check configured there is nothing to check,
            // and with one the check refuses it.
            if depth == 1 && (!chain.is_empty() || self.trust.is_active()) {
                self.trust.check(&chain, now)?;
            }
            let signer = chain.first().cloned().unwrap_or_default();
            layers.push(Layer::Signed {
                signer_sha256: colon_hex(&crypto::sha256(&signer)),
                algorithm,
            });
            current = unsigned;
            form = form_of(&current);
        }
        // Every layer verified, so the vCon is the one the signers signed:
        // each uuid a layer named must be its uuid.
        check_named_uuid(&named, &current, max_unsigned)?;
        // And its version is the one that says what a layer may look like.
        check_layout(&layout, &current, max_unsigned)?;
        Ok(Reported::Unwrapped(Unwrapped {
            unsigned: current,
            layers,
            not_verified,
        }))
    }
}

/// The PEM text of the private key at `path`, `what` naming it in errors. On
/// Unix the file must be readable by its owner only, as ssh requires of its
/// keys: a key other users can read has already leaked.
///
/// Both the mode and the text come from `crate::secret_files`, so a key read
/// before the privilege drop (`[vcon_fetch] decrypt_key`) is judged by the
/// mode it had then. The rule names no owner, so the advance read changes no
/// verdict.
fn read_private_key(what: &str, path: &std::path::Path) -> Result<Zeroizing<String>, String> {
    #[cfg(unix)]
    {
        let mode = crate::secret_files::mode(path)
            .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
        if mode & 0o077 != 0 {
            return Err(format!(
                "the {what} '{}' can be read by other users (mode {:o}): chmod 600 it",
                path.display(),
                mode & 0o777
            ));
        }
    }
    crate::secret_files::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The uuid of the test container.
    const UUID: &str = "019a0000-0000-8000-8000-000000000001";

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vcon-jose");

    /// A key or certificate that cannot be read as PEM is refused by the kind
    /// of fault, not its content.
    #[test]
    fn unreadable_pem_is_refused_without_its_content() -> TestResult {
        use crate::broken_pem::{assert_no_content, unreadable};
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            for (fault, text) in unreadable(label) {
                let error = Signer::from_key_pem(&text)
                    .err()
                    .ok_or_else(|| format!("{fault}: the signing key must be refused"))?;
                assert_no_content(&error, fault);
                let error = decryption_key(&text)
                    .err()
                    .ok_or_else(|| format!("{fault}: the decryption key must be refused"))?;
                assert_no_content(&error, fault);
            }
        }
        for (fault, text) in unreadable("CERTIFICATE") {
            let error = Recipient::from_cert_pem(&text)
                .err()
                .ok_or_else(|| format!("{fault}: the recipient must be refused"))?;
            assert_no_content(&error, fault);
            let error = SignerTrust::from_ca_pem(&text, true)
                .err()
                .ok_or_else(|| format!("{fault}: the CA file must be refused"))?;
            assert_no_content(&error, fault);
        }
        Ok(())
    }

    fn fixture(name: &str) -> Result<String, Box<dyn std::error::Error>> {
        Ok(std::fs::read_to_string(format!("{FIXTURES}/{name}"))?)
    }

    /// The fixture recipient: the certificate of `fake_grp.key`.
    fn recipient() -> Result<Recipient, Box<dyn std::error::Error>> {
        Ok(Recipient::from_cert_pem(&fixture("fake_grp.crt")?)?)
    }

    /// The fixture signer.
    fn signer() -> Result<Signer, Box<dyn std::error::Error>> {
        Ok(Signer::from_pem(
            &fixture("fake_grp.key")?,
            &fixture("fake_grp.crt")?,
        )?)
    }

    /// An unsigned vCon whose party name repeats, so gzip shrinks it.
    fn unsigned() -> Vec<u8> {
        serde_json::json!({
            "vcon": "0.4.0",
            "uuid": UUID,
            "parties": [{ "name": "Repeated Party ".repeat(400) }],
        })
        .to_string()
        .into_bytes()
    }

    /// The JWS payload of a signed form, decoded.
    fn payload_of(jws: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let value: serde_json::Value = serde_json::from_slice(jws)?;
        Ok(URL_SAFE_NO_PAD.decode(value["payload"].as_str().ok_or("payload")?)?)
    }

    /// The unprotected `cty` of an encrypted form.
    fn cty_of(jwe: &[u8]) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let value: serde_json::Value = serde_json::from_slice(jwe)?;
        Ok(value["unprotected"]["cty"].clone())
    }

    #[test]
    fn compression_names_parse_and_others_are_refused() -> TestResult {
        assert_eq!(Compression::parse("none")?, Compression::None);
        assert_eq!(Compression::parse("gzip")?, Compression::Gzip);
        for bad in ["", "deflate", "DEF", "Gzip", "zlib"] {
            let err = Compression::parse(bad).err().ok_or(bad)?;
            assert!(err.contains("none") && err.contains("gzip"), "{err}");
        }
        Ok(())
    }

    /// core-05 section 6.2: with gzip the JWS payload is the gzip (RFC 1952)
    /// of the unsigned vCon, and the signature covers it; it verifies back
    /// to the unsigned vCon.
    #[test]
    fn gzip_signs_the_gzip_of_the_unsigned_vcon() -> TestResult {
        use std::io::Read as _;
        let signed = sign_compressed(&unsigned(), UUID, &signer()?, Compression::Gzip)?;
        let payload = payload_of(&signed)?;
        assert_eq!(payload[..2], GZIP_MAGIC, "a gzip member");
        let mut inflated = Vec::new();
        flate2::read::GzDecoder::new(payload.as_slice()).read_to_end(&mut inflated)?;
        assert_eq!(inflated, unsigned());
        assert!(payload.len() < unsigned().len());
        assert_eq!(verify(&signed)?, unsigned());

        let plain = sign_compressed(&unsigned(), UUID, &signer()?, Compression::None)?;
        assert_eq!(payload_of(&plain)?, unsigned());
        Ok(())
    }

    /// core-05 section 6.3.1: the `cty` is `application/vcon`, or
    /// `application/vcon+gzip` when the vCon inside is compressed. No JWE
    /// `zip` is written. A gzip container opens to the unsigned vCon.
    #[test]
    fn the_encrypted_form_names_its_content_type_by_section_5_3_1() -> TestResult {
        let seal_with = |c| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            Ok(Sealing {
                signer: signer()?,
                recipients: vec![recipient()?],
                compression: Compression::None,
            }
            .compressed(c)
            .seal(&unsigned(), UUID)?)
        };
        let plain = seal_with(Compression::None)?;
        let packed = seal_with(Compression::Gzip)?;
        assert_eq!(cty_of(&plain)?, "application/vcon");
        assert_eq!(cty_of(&packed)?, "application/vcon+gzip");
        for jwe in [&plain, &packed] {
            let value: serde_json::Value = serde_json::from_slice(jwe)?;
            let protected = decode_header(value["protected"].as_str().unwrap_or(""))?;
            assert_eq!(protected.get("zip"), None, "no JWE zip");
            for place in [&value["unprotected"], &value["recipients"][0]["header"]] {
                assert_eq!(place.get("zip"), None, "no JWE zip");
            }
            let signed = decrypt(jwe, &fixture("fake_grp.key")?)?;
            assert_eq!(verify(&signed)?, unsigned());
        }
        assert!(
            packed.len() < plain.len(),
            "the gzip form is smaller than the uncompressed form"
        );
        Ok(())
    }

    /// sipnab never writes a JWE `zip`, and a container that carries one, in
    /// any header, is refused by name rather than read as if it had none.
    #[test]
    fn a_jwe_zip_header_is_refused() -> TestResult {
        let key = fixture("fake_grp.key")?;
        let signed = sign(&unsigned(), UUID, &signer()?)?;
        let zipped = serde_json::json!({ "alg": JWE_ALG, "enc": JWE_ENC, "zip": "DEF" });
        let headers = JweHeaders {
            protected: Some(zipped),
            unprotected: serde_json::json!({ "cty": CONTENT_TYPE, "uuid": UUID }),
            recipient: None,
        };
        let jwe = encrypt_under(&signed, std::slice::from_ref(&recipient()?), &headers)?;
        let err = decrypt(&jwe, &key)
            .err()
            .ok_or("zip in protected accepted")?;
        assert!(err.contains("zip"), "{err}");
        let jwe = encrypt(&signed, UUID, &recipient()?)?;
        for place in ["unprotected", "recipient"] {
            let mut value: serde_json::Value = serde_json::from_slice(&jwe)?;
            match place {
                "unprotected" => value["unprotected"]["zip"] = "DEF".into(),
                _ => value["recipients"][0]["header"] = serde_json::json!({ "zip": "DEF" }),
            }
            let err = decrypt(value.to_string().as_bytes(), &key)
                .err()
                .ok_or(format!("zip in {place} accepted"))?;
            assert!(err.contains("zip"), "{err}");
        }
        Ok(())
    }

    /// The gzip header ([RFC 1952 section 2.3](https://www.rfc-editor.org/rfc/rfc1952.html#section-2.3)) for a member with no optional
    /// fields: ID1, ID2, CM = 8 (deflate), FLG = 0, MTIME = 0, XFL = 0,
    /// OS = 255 (unknown).
    const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];

    /// One raw DEFLATE block of `len` zero bytes, not marked final, after a
    /// sync flush: repeating it gives a valid stream of any length.
    fn zero_block(len: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut compress = flate2::Compress::new(flate2::Compression::best(), false);
        let mut out = Vec::with_capacity(len / 10 + 64);
        compress.compress_vec(&vec![0u8; len], &mut out, flate2::FlushCompress::Sync)?;
        Ok(out)
    }

    /// A gzip member that never ends: the header, then one DEFLATE block
    /// repeated for ever, so no implementation can hold all of it.
    struct Endless {
        block: Vec<u8>,
        at: usize,
        header_left: usize,
    }

    impl std::io::Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            for byte in buf.iter_mut() {
                if self.header_left > 0 {
                    *byte = GZIP_HEADER[GZIP_HEADER.len() - self.header_left];
                    self.header_left -= 1;
                } else {
                    *byte = self.block[self.at];
                    self.at = (self.at + 1) % self.block.len();
                }
            }
            Ok(buf.len())
        }
    }

    /// A gzip stream that inflates without end is refused once it passes
    /// the cap. The stream has no end, so returning at all shows the
    /// inflation stopped near the cap rather than holding the whole vCon.
    #[test]
    fn an_endless_gzip_stream_is_refused_at_the_cap() -> TestResult {
        let cap = 1024 * 1024;
        let endless = Endless {
            block: zero_block(64 * 1024)?,
            at: 0,
            header_left: GZIP_HEADER.len(),
        };
        let err = gunzip_capped(endless, cap)
            .err()
            .ok_or("an endless stream was accepted")?;
        assert!(err.contains(&cap.to_string()), "{err}");
        Ok(())
    }

    /// The cap is inclusive: a vCon of exactly `cap` bytes inflates, one
    /// byte more is refused.
    #[test]
    fn the_gunzip_cap_is_inclusive() -> TestResult {
        use std::io::Write as _;
        let data = vec![7u8; 5000];
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&data)?;
        let packed = encoder.finish()?;
        assert_eq!(gunzip_capped(packed.as_slice(), 5000)?, data);
        assert!(gunzip_capped(packed.as_slice(), 4999).is_err());
        Ok(())
    }

    /// A signed form whose gzip payload inflates past the cap does not
    /// verify; with a cap that holds it, it does. An uncompressed payload
    /// is not subject to the cap: it is already held whole.
    #[test]
    fn verify_capped_refuses_a_gzip_payload_past_the_cap() -> TestResult {
        let size = unsigned().len();
        let signed = sign_compressed(&unsigned(), UUID, &signer()?, Compression::Gzip)?;
        let err = verify_capped(&signed, size - 1)
            .err()
            .ok_or("a payload past the cap was accepted")?;
        assert!(err.contains(&(size - 1).to_string()), "{err}");
        assert_eq!(verify_capped(&signed, size)?, unsigned());
        let plain = sign(&unsigned(), UUID, &signer()?)?;
        assert_eq!(verify_capped(&plain, 1)?, unsigned());
        Ok(())
    }

    /// `Opener::open` applies its cap to a gzip payload.
    #[test]
    fn the_opener_applies_its_cap() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("k.pem");
        std::fs::write(&path, fixture("fake_grp.key")?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let opener = Opener::load(&path)?;
        let size = unsigned().len();
        let jwe = encrypt_compressed(
            &sign_compressed(&unsigned(), UUID, &signer()?, Compression::Gzip)?,
            UUID,
            &recipient()?,
            Compression::Gzip,
        )?;
        assert!(opener.open(&jwe, size - 1).is_err());
        assert_eq!(opener.open(&jwe, size)?.unsigned, unsigned());
        Ok(())
    }

    /// A CA, an intermediate CA it issued, and a certificate the
    /// intermediate issued for the fixture signing key, valid from 2020 to
    /// the start of `until_year`.
    struct Pki {
        /// The root CA, PEM.
        ca: String,
        /// The signing certificate then the intermediate, PEM.
        chain: String,
    }

    fn pki(name: &str, until_year: i32) -> Result<Pki, Box<dyn std::error::Error>> {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        let ca_params = |cn: &str| {
            let mut p = CertificateParams::default();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.distinguished_name.push(DnType::CommonName, cn);
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = rcgen::date_time_ymd(until_year, 1, 1);
            p
        };
        let root_key = KeyPair::generate()?;
        let root_params = ca_params(&format!("{name} root"));
        let root = root_params.self_signed(&root_key)?;
        let mid_key = KeyPair::generate()?;
        let mid_params = ca_params(&format!("{name} intermediate"));
        let mid = mid_params.signed_by(&mid_key, &Issuer::new(root_params, &root_key))?;
        let leaf_key = KeyPair::from_pem(&fixture("fake_grp.key")?)?;
        let mut leaf_params = CertificateParams::default();
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, format!("{name} signer"));
        leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(until_year, 1, 1);
        let leaf = leaf_params.signed_by(&leaf_key, &Issuer::new(mid_params, &mid_key))?;
        Ok(Pki {
            ca: root.pem(),
            chain: format!("{}{}", leaf.pem(), mid.pem()),
        })
    }

    /// 2030-01-01T00:00:00Z, in seconds since the Unix epoch.
    const IN_2030: u64 = 1_893_456_000;

    /// The `x5c` chain a signer made from `pki` carries, as DER.
    fn x5c(pki: &Pki) -> Vec<Vec<u8>> {
        certificates(&pki.chain)
    }

    #[test]
    fn a_signer_that_chains_to_the_ca_through_its_intermediate_is_trusted() -> TestResult {
        let pki = pki("good", 2040)?;
        SignerTrust::from_ca_pem(&pki.ca, true)?.check(&x5c(&pki), IN_2030)?;
        Ok(())
    }

    #[test]
    fn a_signer_another_ca_issued_is_refused() -> TestResult {
        let (ours, theirs) = (pki("ours", 2040)?, pki("theirs", 2040)?);
        let trust = SignerTrust::from_ca_pem(&ours.ca, true)?;
        assert!(trust.check(&x5c(&theirs), IN_2030).is_err());
        Ok(())
    }

    /// Without the intermediate the chain does not reach the CA.
    #[test]
    fn a_chain_missing_its_intermediate_is_refused() -> TestResult {
        let pki = pki("short", 2040)?;
        let trust = SignerTrust::from_ca_pem(&pki.ca, true)?;
        assert!(trust.check(&x5c(&pki)[..1], IN_2030).is_err());
        Ok(())
    }

    /// Every certificate must be within its validity period at `now`.
    #[test]
    fn a_signer_outside_its_validity_period_is_refused() -> TestResult {
        let pki = pki("dated", 2031)?;
        let trust = SignerTrust::from_ca_pem(&pki.ca, true)?;
        trust.check(&x5c(&pki), IN_2030)?;
        let in_2032 = IN_2030 + 2 * 366 * 86_400;
        let err = trust
            .check(&x5c(&pki), in_2032)
            .err()
            .ok_or("expired accepted")?;
        assert!(err.contains("valid"), "{err}");
        let in_2019 = 1_546_300_800;
        assert!(trust.check(&x5c(&pki), in_2019).is_err(), "not yet valid");
        Ok(())
    }

    /// The pin compares the signing certificate's SHA-256, alone or with a
    /// CA.
    #[test]
    fn the_pin_compares_the_signing_certificate_fingerprint() -> TestResult {
        let pki = pki("pinned", 2040)?;
        let chain = x5c(&pki);
        let right: [u8; 32] = crypto::sha256(&chain[0]);
        let mut wrong = right;
        wrong[31] ^= 1;
        SignerTrust::default()
            .pinned(right)
            .check(&chain, IN_2030)?;
        let err = SignerTrust::default()
            .pinned(wrong)
            .check(&chain, IN_2030)
            .err()
            .ok_or("a wrong pin accepted")?;
        assert!(err.contains("fingerprint"), "{err}");
        let both = SignerTrust::from_ca_pem(&pki.ca, true)?.pinned(wrong);
        assert!(both.check(&chain, IN_2030).is_err());
        // The pin is of the signing certificate, not of the intermediate.
        let mid: [u8; 32] = crypto::sha256(&chain[1]);
        assert!(
            SignerTrust::default()
                .pinned(mid)
                .check(&chain, IN_2030)
                .is_err()
        );
        Ok(())
    }

    /// A named CA file with a block that is not a certificate is refused
    /// whole; the host's bundle passes such a block over.
    #[test]
    fn a_named_ca_file_must_be_usable_whole() -> TestResult {
        let pki = pki("mixed", 2040)?;
        let mixed = format!(
            "{}-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n",
            pki.ca
        );
        assert!(SignerTrust::from_ca_pem(&mixed, true).is_err());
        SignerTrust::from_ca_pem(&mixed, false)?.check(&x5c(&pki), IN_2030)?;
        Ok(())
    }

    #[test]
    fn a_ca_file_without_a_certificate_is_refused() {
        assert!(SignerTrust::from_ca_pem("not a certificate", true).is_err());
        assert!(SignerTrust::from_ca_pem("", false).is_err());
    }

    /// The opener applies its trust after the signature verifies.
    #[test]
    fn the_opener_returns_only_what_its_trust_accepts() -> TestResult {
        let (ours, theirs) = (pki("ours", 2040)?, pki("theirs", 2040)?);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("k.pem");
        std::fs::write(&path, fixture("fake_grp.key")?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let jwe = seal(
            &unsigned(),
            UUID,
            &Signer::from_pem(&fixture("fake_grp.key")?, &theirs.chain)?,
            &recipient()?,
        )?;
        let opener = Opener::load(&path)?.trusting(SignerTrust::from_ca_pem(&ours.ca, true)?);
        assert!(opener.checks_signer());
        assert!(opener.open_at(&jwe, usize::MAX, IN_2030).is_err());
        let opener = Opener::load(&path)?.trusting(SignerTrust::from_ca_pem(&theirs.ca, true)?);
        assert_eq!(
            opener.open_at(&jwe, usize::MAX, IN_2030)?.unsigned,
            unsigned()
        );
        assert!(!Opener::load(&path)?.checks_signer());
        Ok(())
    }

    /// The gzip of `bytes`.
    fn gzipped(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes)?;
        Ok(encoder.finish()?)
    }

    /// An opener holding the fixture key, from a private copy.
    fn keyed_opener() -> Result<(Opener, tempfile::TempDir), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("k.pem");
        std::fs::write(&path, fixture("fake_grp.key")?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok((Opener::load(&path)?, dir))
    }

    /// core-05 section 6.4: every form, and the gzip format of each, unwraps
    /// to the unsigned vCon, naming each layer taken off.
    #[test]
    fn unwrap_reads_every_form_and_its_gzip_format() -> TestResult {
        let (opener, _dir) = keyed_opener()?;
        let signed = sign(&unsigned(), UUID, &signer()?)?;
        let sealed = seal(&unsigned(), UUID, &signer()?, &recipient()?)?;
        let cases: [(Vec<u8>, &[&str]); 6] = [
            (unsigned(), &[]),
            (gzipped(&unsigned())?, &["gzip"]),
            (signed.clone(), &["signed"]),
            (gzipped(&signed)?, &["gzip", "signed"]),
            (sealed.clone(), &["encrypted", "signed"]),
            (gzipped(&sealed)?, &["gzip", "encrypted", "signed"]),
        ];
        for (bytes, want) in cases {
            let got = opener.unwrap(&bytes, usize::MAX)?;
            assert_eq!(got.unsigned, unsigned());
            let names: Vec<&str> = got
                .layers
                .iter()
                .map(|l| match l {
                    Layer::Gzip => "gzip",
                    Layer::Encrypted => "encrypted",
                    Layer::Signed { .. } => "signed",
                })
                .collect();
            assert_eq!(names, want);
        }
        Ok(())
    }

    /// core-05 section 6.4: each of the six unsigned markers alone makes the
    /// unsigned form, `sessions` and `events` among them, and the two
    /// members of the signed or the encrypted form still decide first.
    #[test]
    fn each_unsigned_marker_of_core_05_makes_the_unsigned_form() {
        for marker in [
            "parties",
            "dialog",
            "analysis",
            "attachments",
            "sessions",
            "events",
        ] {
            assert_eq!(
                form_of(&serde_json::json!({ marker: [] })),
                Form::Unsigned,
                "{marker}"
            );
            assert_eq!(
                form_of(&serde_json::json!({ marker: [], "payload": "x", "signatures": [] })),
                Form::Signed,
                "{marker}"
            );
            assert_eq!(
                form_of(&serde_json::json!({ marker: [], "ciphertext": "x", "recipients": [] })),
                Form::Encrypted,
                "{marker}"
            );
        }
        assert_eq!(
            form_of(&serde_json::json!({ "uuid": UUID })),
            Form::Unknown,
            "`uuid` marks no form"
        );
        assert_eq!(
            form_of(&serde_json::json!({ "payload": "x" })),
            Form::Unknown,
            "`payload` without `signatures` is not the signed form"
        );
    }

    /// Without a key an encrypted container is refused with [`NO_KEY`]; a
    /// signed one still verifies.
    #[test]
    fn unwrap_without_a_key_refuses_only_the_encrypted_form() -> TestResult {
        let opener = Opener::without_key();
        let sealed = seal(&unsigned(), UUID, &signer()?, &recipient()?)?;
        assert_eq!(
            opener.unwrap(&sealed, usize::MAX).err().as_deref(),
            Some(NO_KEY)
        );
        let signed = sign(&unsigned(), UUID, &signer()?)?;
        assert_eq!(opener.unwrap(&signed, usize::MAX)?.unsigned, unsigned());
        Ok(())
    }

    /// With a signer check, a container with no signed layer is refused with
    /// [`NOT_SIGNED`], in the gzip format too.
    #[test]
    fn unwrap_with_a_signer_check_refuses_an_unsigned_container() -> TestResult {
        let pki = pki("checked", 2040)?;
        let opener = Opener::without_key().trusting(SignerTrust::from_ca_pem(&pki.ca, true)?);
        for bytes in [unsigned(), gzipped(&unsigned())?] {
            assert_eq!(
                opener
                    .unwrap_at(&bytes, usize::MAX, IN_2030)
                    .err()
                    .as_deref(),
                Some(NOT_SIGNED)
            );
        }
        let ours = Signer::from_pem(&fixture("fake_grp.key")?, &pki.chain)?;
        let signed = sign(&unsigned(), UUID, &ours)?;
        assert_eq!(
            opener.unwrap_at(&signed, usize::MAX, IN_2030)?.unsigned,
            unsigned()
        );
        let theirs = sign(&unsigned(), UUID, &signer()?)?;
        assert!(opener.unwrap_at(&theirs, usize::MAX, IN_2030).is_err());
        Ok(())
    }

    /// core-05 section 6.3: an encrypted container must hold the signed
    /// form; one that holds the unsigned vCon directly is refused.
    #[test]
    fn unwrap_refuses_an_encrypted_container_that_is_not_signed_inside() -> TestResult {
        let (opener, _dir) = keyed_opener()?;
        let jwe = encrypt(&unsigned(), UUID, &recipient()?)?;
        let err = opener
            .unwrap(&jwe, usize::MAX)
            .err()
            .ok_or("an unsigned plaintext was accepted")?;
        assert!(err.contains("signed form"), "{err}");
        Ok(())
    }

    /// The gzip format is inflated within the cap.
    #[test]
    fn unwrap_caps_the_gzip_format() -> TestResult {
        let opener = Opener::without_key();
        let size = unsigned().len();
        assert!(opener.unwrap(&gzipped(&unsigned())?, size - 1).is_err());
        assert_eq!(
            opener.unwrap(&gzipped(&unsigned())?, size)?.unsigned,
            unsigned()
        );
        Ok(())
    }

    /// Hex text to bytes, for the published test vectors.
    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .map(|b| (b as char).to_digit(16).unwrap_or(0) as u8)
            .collect();
        digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
    }

    /// [RFC 3394 section 4.6](https://www.rfc-editor.org/rfc/rfc3394.html#section-4.6): 256 bits of key data wrapped with a
    /// 256-bit KEK. Unwrap gives the key back; a changed byte or another
    /// KEK fails the integrity check.
    #[test]
    fn aes_key_wrap_matches_rfc_3394_section_4_6() -> TestResult {
        let kek: [u8; 32] = hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
            .try_into()
            .map_err(|_| "kek")?;
        let key = hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
        let wrapped = hex(
            "28C9F404C4B810F4 CBCCB35CFB87F826 3F5786E2D80ED326 CBC7F0E71A99F43B FB988B9B7A02DD21",
        );
        assert_eq!(aes_key_wrap(&kek, &key)?, wrapped);
        assert_eq!(*aes_key_unwrap(&kek, &wrapped)?, key);
        let mut changed = wrapped.clone();
        changed[20] ^= 1;
        assert!(aes_key_unwrap(&kek, &changed).is_err());
        let mut other = kek;
        other[0] ^= 1;
        assert!(aes_key_unwrap(&other, &wrapped).is_err());
        assert!(aes_key_wrap(&kek, &key[..15]).is_err());
        Ok(())
    }

    /// [RFC 7518 Appendix C](https://www.rfc-editor.org/rfc/rfc7518.html#appendix-C): Bob's static key agreed with Alice's ephemeral
    /// key gives the published `Z`, and the Concat KDF the published key.
    #[test]
    fn ecdh_and_the_concat_kdf_match_rfc_7518_appendix_c() -> TestResult {
        let d = URL_SAFE_NO_PAD.decode("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw")?;
        // The SEC1 `ECPrivateKey` of `d`: version 1 and the 32-byte scalar.
        let sec1 = [&[0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20][..], &d].concat();
        let bob = jose::P256KeyAgreement::from_der(&sec1)?;
        let alice = point_of_jwk(&serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0",
            "y": "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps",
        }))?;
        let z = bob.agree(&alice).ok_or("not on the curve")?;
        assert_eq!(
            *z,
            [
                158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49,
                110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196
            ]
        );
        let key = concat_kdf(&z, "A128GCM", b"Alice", b"Bob", 16);
        assert_eq!(URL_SAFE_NO_PAD.encode(key), "VqqN6vgjbSBcIijNcacQGg");
        Ok(())
    }

    /// The key of its own format that the PKCS #8 `der` holds: an
    /// `RSAPrivateKey` or an `ECPrivateKey`.
    fn inside_pkcs8(der: &[u8]) -> Option<Vec<u8>> {
        let (_, info, _, _) = der_element(der)?;
        let after_version = der_element(info)?.3;
        let after_algorithm = der_element(after_version)?.3;
        Some(der_element(after_algorithm)?.1.to_vec())
    }

    /// A fresh EC P-256 key and its self-signed certificate, PEM.
    fn ec_pair() -> Result<(String, String), Box<dyn std::error::Error>> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = rcgen::CertificateParams::default().self_signed(&key)?;
        Ok((key.serialize_pem(), cert.pem()))
    }

    /// One content key, an RSA and an EC recipient: each key opens the
    /// container, a third does not, and the EC recipient's header carries
    /// `ECDH-ES+A256KW` and its `epk`.
    #[test]
    fn every_recipient_opens_a_container_encrypted_to_several() -> TestResult {
        let (ec_key, ec_cert) = ec_pair()?;
        let (stranger, _) = ec_pair()?;
        let recipients = vec![recipient()?, Recipient::from_cert_pem(&ec_cert)?];
        let signed = sign(&unsigned(), UUID, &signer()?)?;
        let jwe = encrypt_to_all(&signed, UUID, &recipients, Compression::None)?;
        let value: serde_json::Value = serde_json::from_slice(&jwe)?;
        assert_eq!(value["recipients"][0]["header"]["alg"], JWE_ALG);
        assert_eq!(value["recipients"][1]["header"]["alg"], JWE_ALG_ECDH);
        assert_eq!(value["recipients"][1]["header"]["epk"]["crv"], "P-256");
        assert_eq!(decrypt(&jwe, &fixture("fake_grp.key")?)?, signed);
        assert_eq!(decrypt(&jwe, &ec_key)?, signed);
        assert!(decrypt(&jwe, &stranger).is_err());
        Ok(())
    }

    /// A direct `ECDH-ES` recipient ([RFC 7518 section 4.6](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6), the agreed key is
    /// the content key) is read, as another producer may write one.
    #[test]
    fn a_direct_ecdh_es_recipient_is_read() -> TestResult {
        let (ec_key, ec_cert) = ec_pair()?;
        let Recipient::P256(point) = Recipient::from_cert_pem(&ec_cert)? else {
            return Err("an EC recipient".into());
        };
        let random = ring::rand::SystemRandom::new();
        let ephemeral =
            ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &random)
                .map_err(|_| "random")?;
        let epk = jwk_of_point(ephemeral.compute_public_key().map_err(|_| "epk")?.as_ref())?;
        let peer = ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, &point);
        let cek = ring::agreement::agree_ephemeral(ephemeral, &peer, |z| {
            concat_kdf(z, JWE_ENC, b"", b"", 64)
        })
        .map_err(|_| "agree")?;
        let cek: Zeroizing<[u8; 64]> = array_of(&cek).ok_or("cek")?;
        let iv: [u8; 16] = ring::rand::generate(&random).map_err(|_| "iv")?.expose();
        let signed = sign(&unsigned(), UUID, &signer()?)?;
        let (ciphertext, tag) = a256cbc_hs512_seal(&cek, &iv, b"", &signed)?;
        let jwe = serde_json::json!({
            "unprotected": { "enc": JWE_ENC, "cty": CONTENT_TYPE },
            "recipients": [{ "header": { "alg": JWE_ALG_ECDH_DIRECT, "epk": epk }, "encrypted_key": "" }],
            "iv": URL_SAFE_NO_PAD.encode(iv),
            "ciphertext": URL_SAFE_NO_PAD.encode(ciphertext),
            "tag": URL_SAFE_NO_PAD.encode(tag),
        });
        assert_eq!(decrypt(jwe.to_string().as_bytes(), &ec_key)?, signed);
        Ok(())
    }

    /// An EC signer signs `ES256` and verifies; the `alg` must be the one
    /// its certificate's key allows, so `RS256` on an EC certificate is
    /// refused.
    #[test]
    fn an_ec_signer_signs_es256_and_alg_must_match_the_key() -> TestResult {
        let (key, cert) = ec_pair()?;
        let ec = Signer::from_pem(&key, &cert)?;
        assert_eq!(ec.alg(), SignatureAlgorithm::Es256.name());
        let signed = sign(&unsigned(), UUID, &ec)?;
        assert_eq!(verify(&signed)?, unsigned());
        let payload = URL_SAFE_NO_PAD.encode(unsigned());
        let protected = URL_SAFE_NO_PAD.encode(serde_json::json!({ "alg": JWS_ALG }).to_string());
        let signature = ec.sign_input(format!("{protected}.{payload}").as_bytes())?;
        let lying = serde_json::json!({
            "payload": payload,
            "signatures": [{
                "protected": protected,
                "header": { "x5c": ec.x5c, "uuid": UUID },
                "signature": URL_SAFE_NO_PAD.encode(signature),
            }],
        });
        let err = verify(lying.to_string().as_bytes())
            .err()
            .ok_or("RS256 on an EC certificate was accepted")?;
        assert!(err.contains("not the algorithm"), "{err}");
        let (other_key, _) = ec_pair()?;
        assert!(Signer::from_pem(&other_key, &cert).is_err(), "another key");
        Ok(())
    }

    /// An RSA signing key is held to the limits its refusal names: 2048 to
    /// 8192 bits, and a public exponent of at least 65537. A 4608-bit key
    /// signs a container that verifies; a key with exponent 3 is refused,
    /// and the refusal says why.
    #[test]
    fn an_rsa_signing_key_is_held_to_its_size_and_exponent() -> TestResult {
        let large = Signer::from_pem(&fixture("rsa-4608.key")?, &fixture("rsa-4608.crt")?)?;
        let signed = sign(&unsigned(), UUID, &large)?;
        assert_eq!(
            verify(&signed)?,
            unsigned(),
            "a 4608-bit key signs and its signature verifies"
        );
        let err = Signer::from_pem(
            &fixture("small-exponent.key")?,
            &fixture("small-exponent.crt")?,
        )
        .err()
        .ok_or("a key with public exponent 3 was accepted")?;
        assert!(err.contains("public exponent is under 65537"), "{err}");
        Ok(())
    }

    /// An RSA signing key under 2048 bits is refused, and the refusal names
    /// its size and the size `RS256` needs, in both PEM forms of the key.
    #[test]
    fn an_rsa_signing_key_under_2048_bits_is_refused_with_its_size() -> TestResult {
        let pkcs8 = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/tls_rsa/key_512.pem"
        ))?;
        let (_, der) = pem_blocks(&pkcs8).pop().ok_or("the key's PEM block")?;
        let inner = inside_pkcs8(&der).ok_or("the PKCS #1 key in the PKCS #8 key")?;
        let pkcs1 = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
            STANDARD.encode(inner)
        );
        for (form, key) in [("PKCS #8", pkcs8), ("PKCS #1", pkcs1)] {
            let err = Signer::from_pem(&key, &fixture("fake_grp.crt")?)
                .err()
                .ok_or_else(|| format!("{form}: a 512-bit key was accepted"))?;
            assert!(
                err.contains("RSA key of 512 bits") && err.contains("at least 2048 bits"),
                "{form}: {err}"
            );
        }
        Ok(())
    }

    /// An RSA signing key and RSA recipients write only the algorithms
    /// core-05 recommends, so they draw no warning. An EC P-256 key in
    /// either place draws one that names the algorithm it writes, the one
    /// the draft says SHOULD be written, and the RSA key that writes it.
    #[test]
    fn only_an_ec_key_writes_outside_core05s_algorithms() -> TestResult {
        let (ec_key, ec_cert) = ec_pair()?;
        let sealing = |signer: Signer, recipients: Vec<Recipient>| Sealing {
            signer,
            recipients,
            compression: Compression::None,
        };
        let rsa = sealing(signer()?, vec![recipient()?]);
        assert_eq!(rsa.outside_core05_algorithms(), None, "RSA throughout");
        let rsa_signing = sealing(signer()?, Vec::new());
        assert_eq!(rsa_signing.outside_core05_algorithms(), None, "sign_only");

        let ec_signer = sealing(Signer::from_pem(&ec_key, &ec_cert)?, vec![recipient()?])
            .outside_core05_algorithms()
            .ok_or("an EC signing key drew no warning")?;
        assert!(
            ec_signer.contains("signs ES256")
                && ec_signer.contains("section 6.2.2 says alg SHOULD be RS256")
                && ec_signer.contains("an RSA sign_key of 2048 bits or more")
                && !ec_signer.contains(JWE_ALG_ECDH),
            "{ec_signer}"
        );
        let ec_recipient = sealing(
            signer()?,
            vec![recipient()?, Recipient::from_cert_pem(&ec_cert)?],
        )
        .outside_core05_algorithms()
        .ok_or("an EC recipient drew no warning")?;
        assert!(
            ec_recipient.contains("1 of its 2 encrypt_to certificates")
                && ec_recipient.contains("takes ECDH-ES+A256KW")
                && ec_recipient.contains("section 6.3.3 says SHOULD RSA-OAEP")
                && !ec_recipient.contains("ES256 with"),
            "{ec_recipient}"
        );
        Ok(())
    }

    /// The containers vcon-server's writer (`vcon::write` of vcon-server
    /// 0.5.0, built with `aws-lc`) signed `RS256` and encrypted `RSA-OAEP`
    /// with `A256CBC-HS512`, plain and gzipped, open in sipnab: each
    /// signature verifies against its `x5c`, each JWE opens with the
    /// recipient's key, and the signer is vcon-server's certificate.
    #[test]
    fn vcon_server_written_rs256_and_rsa_oaep_containers_open() -> TestResult {
        let dir = format!("{FIXTURES}/vcon-server");
        let read = |name: &str| std::fs::read(format!("{dir}/{name}"));
        let signer_cert = certificates(&std::fs::read_to_string(format!("{dir}/signer.crt"))?);
        let fingerprint = colon_hex(&crypto::sha256(
            signer_cert
                .first()
                .ok_or("signer.crt holds no certificate")?,
        ));
        let unsigned = verify(&read("signed.json")?)?;
        let vcon: serde_json::Value = serde_json::from_slice(&unsigned)?;
        assert_eq!(
            vcon["subject"], "A call to check the JOSE algorithms",
            "the vCon vcon-server signed: {vcon}"
        );
        assert_eq!(
            verify(&read("signed-gzip.json")?)?,
            unsigned,
            "gzip payload"
        );
        let opener = Opener {
            key_pem: Some(Zeroizing::new(std::fs::read_to_string(format!(
                "{dir}/alice.key"
            ))?)),
            trust: SignerTrust::default(),
            x5u: None,
        };
        for name in ["encrypted.json", "encrypted-gzip.json"] {
            let jwe = read(name)?;
            let value: serde_json::Value = serde_json::from_slice(&jwe)?;
            assert_eq!(value["unprotected"]["enc"], JWE_ENC, "{name}");
            assert_eq!(value["recipients"][0]["header"]["alg"], JWE_ALG, "{name}");
            let opened = opener.unwrap(&jwe, usize::MAX)?;
            assert_eq!(opened.unsigned, unsigned, "{name}");
            assert!(
                opened.layers.contains(&Layer::Signed {
                    signer_sha256: fingerprint.clone(),
                    algorithm: Some(SignatureAlgorithm::Rs256),
                }),
                "{name}: {:?}",
                opened.layers
            );
        }
        Ok(())
    }

    /// vcon-server's own conformance vectors for the signed form, each
    /// signed `RS256` by its test key, verify in sipnab. The two with a
    /// signature that names its chain by `x5u` alone are refused until that
    /// chain may be fetched, since every signature must verify. Its
    /// encrypted vector opens with its recipient key.
    #[test]
    fn vcon_servers_rs256_vectors_verify() -> TestResult {
        let valid = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/vcon-conformance/core-05/valid");
        let mut verified = 0;
        for entry in std::fs::read_dir(&valid)? {
            let path = entry?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if !name.starts_with("signed") {
                continue;
            }
            let result = Opener::without_key().unwrap(&std::fs::read(&path)?, usize::MAX);
            if name == "signed-x5u.vcon" || name == "signed-two-signatures.vcon" {
                let err = result.err().ok_or("an x5u-only chain was fetched")?;
                assert!(err.contains(X5U_NOT_FETCHED), "{err}");
                continue;
            }
            let opened = result.map_err(|e| format!("{name}: {e}"))?;
            assert!(
                matches!(opened.layers.first(), Some(Layer::Signed { .. })),
                "{name}: {:?}",
                opened.layers
            );
            verified += 1;
        }
        assert_eq!(verified, 7, "every signed vector with an x5c chain");
        let opener = Opener {
            key_pem: Some(Zeroizing::new(fixture(
                "vcon-server/conformance-recipient.key",
            )?)),
            trust: SignerTrust::default(),
            x5u: None,
        };
        let opened = opener.unwrap(&std::fs::read(valid.join("encrypted.vcon"))?, usize::MAX)?;
        assert_eq!(
            opened.layers.first(),
            Some(&Layer::Encrypted),
            "{:?}",
            opened.layers
        );
        Ok(())
    }

    /// `ES256` agrees with an implementation other than the one sipnab
    /// ships, in both directions: ring verifies sipnab's signature, read
    /// from a PKCS#8 and from a SEC1 key, and sipnab verifies ring's.
    #[test]
    fn es256_agrees_with_an_independent_implementation() -> TestResult {
        use ring::signature::KeyPair as _;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = rcgen::CertificateParams::default().self_signed(&key)?;
        let sec1 = inside_pkcs8(&key.serialize_der()).ok_or("the SEC1 key in the PKCS #8 key")?;
        let sec1_pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            STANDARD.encode(&sec1)
        );
        let random = ring::rand::SystemRandom::new();
        let theirs = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &key.serialize_der(),
            &random,
        )
        .map_err(|e| e.to_string())?;
        let point = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            theirs.public_key().as_ref().to_vec(),
        );
        let payload = URL_SAFE_NO_PAD.encode(unsigned());
        let protected = URL_SAFE_NO_PAD
            .encode(serde_json::json!({ "alg": SignatureAlgorithm::Es256.name() }).to_string());
        let input = format!("{protected}.{payload}");
        for pem in [key.serialize_pem(), sec1_pem] {
            let ours = Signer::from_pem(&pem, &cert.pem())?;
            let signature = ours.sign_input(input.as_bytes())?;
            assert_eq!(signature.len(), 64, "ES256 is the 64-byte r || s");
            point
                .verify(input.as_bytes(), &signature)
                .map_err(|_| "ring refused sipnab's ES256 signature")?;
        }
        let ring_signed = theirs
            .sign(&random, input.as_bytes())
            .map_err(|e| e.to_string())?;
        let jws = serde_json::json!({
            "payload": payload,
            "signatures": [{
                "protected": protected,
                "header": { "x5c": Signer::from_pem(&key.serialize_pem(), &cert.pem())?.x5c, "uuid": UUID },
                "signature": URL_SAFE_NO_PAD.encode(ring_signed.as_ref()),
            }],
        });
        assert_eq!(
            verify(jws.to_string().as_bytes())?,
            unsigned(),
            "sipnab verifies ring's ES256 signature"
        );
        Ok(())
    }

    /// The validity period reads in both encodings RFC 5280 section
    /// 4.1.2.5 allows: `UTCTime` through 2049, `GeneralizedTime` from 2050.
    #[test]
    fn certificate_validity_reads_utc_and_generalized_time() -> TestResult {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2055, 1, 1);
        let cert = params.self_signed(&key)?;
        // 2020-01-01 and 2055-01-01, 00:00:00 UTC.
        assert_eq!(
            certificate_validity(cert.der())?,
            (1_577_836_800, 2_682_374_400)
        );
        assert!(certificate_validity(b"not a certificate").is_err());
        Ok(())
    }

    /// Re-signing nests the signed form, and the reader walks every layer
    /// to the unsigned vCon, naming a signer per layer; one more layer than
    /// [`MAX_SIGNED_LAYERS`] is refused.
    #[test]
    fn unwrap_walks_nested_signed_layers() -> TestResult {
        let opener = Opener::without_key();
        let mut current = sign(&unsigned(), UUID, &signer()?)?;
        for depth in 1..=MAX_SIGNED_LAYERS {
            let got = opener.unwrap_at(&current, usize::MAX, IN_2030)?;
            assert_eq!(got.unsigned, unsigned());
            assert_eq!(got.layers.len(), depth);
            current = sign(&current, UUID, &signer()?)?;
        }
        let err = opener
            .unwrap_at(&current, usize::MAX, IN_2030)
            .err()
            .ok_or("too deep a nesting was accepted")?;
        assert!(err.contains("nests more than"), "{err}");
        Ok(())
    }

    /// The uuid of another vCon, for a header that names the wrong one.
    const OTHER_UUID: &str = "019a0000-0000-8000-8000-000000000002";

    /// core-05 section 6.2.2: a signature that verifies and whose header
    /// names another uuid than the vCon in its payload is refused, by every
    /// reader's one step, and the refusal names both. The gzip payload is
    /// read the same way.
    #[test]
    fn a_header_uuid_that_is_not_the_payload_vcons_is_refused() -> TestResult {
        for lying in [
            sign(&unsigned(), OTHER_UUID, &signer()?)?,
            sign_compressed(&unsigned(), OTHER_UUID, &signer()?, Compression::Gzip)?,
        ] {
            for err in [
                verify(&lying).err(),
                Opener::without_key()
                    .unwrap_at(&lying, usize::MAX, IN_2030)
                    .err(),
            ] {
                let err = err.ok_or("a header naming another vCon was accepted")?;
                assert!(err.contains(OTHER_UUID) && err.contains(UUID), "{err}");
            }
        }
        // The sealed form holds the same JWS: the outer uuid agrees with the
        // header, and the header with nothing.
        let (opener, _dir) = keyed_opener()?;
        let sealed = seal(&unsigned(), OTHER_UUID, &signer()?, &recipient()?)?;
        let err = opener
            .unwrap_at(&sealed, usize::MAX, IN_2030)
            .err()
            .ok_or("a sealed header naming another vCon was accepted")?;
        assert!(err.contains(OTHER_UUID) && err.contains(UUID), "{err}");
        Ok(())
    }

    /// A header that names a uuid over a payload with none is refused; the
    /// hex digits of a uuid compare in either case; and a signature with no
    /// `uuid` in its headers, which core-05 only recommends, still reads.
    #[test]
    fn the_header_uuid_check_reads_case_absence_and_a_payload_without_one() -> TestResult {
        let nameless = br#"{"vcon":"0.4.0","parties":[]}"#;
        let err = verify(&sign(nameless, UUID, &signer()?)?)
            .err()
            .ok_or("a uuid over a vCon with none was accepted")?;
        assert!(err.contains(UUID) && err.contains("has no uuid"), "{err}");

        let upper = UUID.to_uppercase();
        assert_eq!(
            verify(&sign(&unsigned(), &upper, &signer()?)?)?,
            unsigned(),
            "the case of the hex digits does not count"
        );

        let mut bare: serde_json::Value =
            serde_json::from_slice(&sign(&unsigned(), UUID, &signer()?)?)?;
        bare["signatures"][0]["header"]
            .as_object_mut()
            .ok_or("header")?
            .remove("uuid");
        assert_eq!(
            verify(bare.to_string().as_bytes())?,
            unsigned(),
            "a signature that names no uuid"
        );
        assert_eq!(
            verify(&old_signed(&signer()?)?)?,
            unsigned(),
            "the layout sipnab 0.5.217 wrote"
        );
        Ok(())
    }

    /// A re-signed vCon: the outer header names the innermost vCon, not the
    /// signed vCon that is its payload. One that names another is refused at
    /// the outer layer, and so is a true outer header over a lying inner one.
    #[test]
    fn the_header_uuid_of_a_resigned_vcon_is_the_innermost_vcons() -> TestResult {
        let opener = Opener::without_key();
        let inner = sign(&unsigned(), UUID, &signer()?)?;
        let archive = sign(&inner, UUID, &signer()?)?;
        assert_eq!(
            opener.unwrap_at(&archive, usize::MAX, IN_2030)?.unsigned,
            unsigned(),
            "each layer names the innermost vCon"
        );
        let packed = sign_compressed(&inner, UUID, &signer()?, Compression::Gzip)?;
        assert_eq!(
            opener.unwrap_at(&packed, usize::MAX, IN_2030)?.unsigned,
            unsigned(),
            "a gzip payload that holds a signed vCon"
        );
        for lying in [
            sign(&inner, OTHER_UUID, &signer()?)?,
            sign(
                &sign(&unsigned(), OTHER_UUID, &signer()?)?,
                UUID,
                &signer()?,
            )?,
        ] {
            let err = opener
                .unwrap_at(&lying, usize::MAX, IN_2030)
                .err()
                .ok_or("a re-signed vCon naming another uuid was accepted")?;
            assert!(err.contains(OTHER_UUID) && err.contains(UUID), "{err}");
        }
        Ok(())
    }

    /// The trust checks the outermost signer of an archive, not the inner
    /// ones core-05 section 6.2.3 assumes: an inner signer the CA did not
    /// issue still reads under an outer one it did.
    #[test]
    fn the_trust_checks_the_outermost_signer_only() -> TestResult {
        let ours = pki("archive", 2040)?;
        let opener = Opener::without_key().trusting(SignerTrust::from_ca_pem(&ours.ca, true)?);
        let inner = sign(&unsigned(), UUID, &signer()?)?;
        assert!(opener.unwrap_at(&inner, usize::MAX, IN_2030).is_err());
        let archive = sign(
            &inner,
            UUID,
            &Signer::from_pem(&fixture("fake_grp.key")?, &ours.chain)?,
        )?;
        assert_eq!(
            opener.unwrap_at(&archive, usize::MAX, IN_2030)?.unsigned,
            unsigned()
        );
        Ok(())
    }

    #[test]
    fn a_fingerprint_is_read_plain_or_with_colons_in_either_case() -> TestResult {
        let hex = "409743610cc747bd4082e2281c53a6548874ebe7a72be4a3c8cb1bcac897bcd6";
        let want = crate::config::parse_sha256_fingerprint(hex)?;
        assert_eq!(want[0], 0x40);
        assert_eq!(want[31], 0xd6);
        let colons: Vec<String> = hex
            .as_bytes()
            .chunks(2)
            .map(|p| String::from_utf8_lossy(p).to_uppercase())
            .collect();
        assert_eq!(
            crate::config::parse_sha256_fingerprint(&colons.join(":"))?,
            want
        );
        assert_eq!(
            crate::config::parse_sha256_fingerprint(&format!(" {} ", hex.to_uppercase()))?,
            want
        );
        for bad in [
            "",
            &hex[..62],
            &format!("{hex}00"),
            &hex.replace('4', "g"),
            "40:97:43",
            &format!(":{hex}"),
            &colons.join("::"),
            &format!("{}:{}{}", &hex[..1], &hex[1..4], colons[2..].concat()),
            &format!("4:097{}", &colons.join(":")[5..]),
            &format!("+1{}", &hex[2..]),
        ] {
            assert!(
                crate::config::parse_sha256_fingerprint(bad).is_err(),
                "{bad:?} accepted"
            );
        }
        Ok(())
    }

    /// The signed form as sipnab 0.5.217 and 0.5.218 wrote it: `alg` and
    /// `x5c` in the protected header, `uuid` alone in `header`.
    fn old_signed(signer: &Signer) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let protected = URL_SAFE_NO_PAD
            .encode(serde_json::json!({ "alg": JWS_ALG, "x5c": signer.x5c }).to_string());
        let payload = URL_SAFE_NO_PAD.encode(unsigned());
        let signature = signer.rs256(format!("{protected}.{payload}").as_bytes())?;
        Ok(serde_json::to_vec(&serde_json::json!({
            "payload": payload,
            "signatures": [{
                "protected": protected,
                "header": { "uuid": UUID },
                "signature": URL_SAFE_NO_PAD.encode(signature),
            }],
        }))?)
    }

    /// The encrypted form as sipnab 0.5.217 and 0.5.218 wrote it: `alg` and
    /// `enc` protected, `cty` and `uuid` unprotected, no recipient header.
    fn old_encrypted(signed: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let headers = JweHeaders {
            protected: Some(serde_json::json!({ "alg": JWE_ALG, "enc": JWE_ENC })),
            unprotected: serde_json::json!({ "cty": "application/vcon+json", "uuid": UUID }),
            recipient: None,
        };
        Ok(encrypt_under(
            signed,
            std::slice::from_ref(&recipient()?),
            &headers,
        )?)
    }

    /// The names of a JSON object.
    fn names(value: &serde_json::Value) -> std::collections::BTreeSet<String> {
        value
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// core-05 section 6.2 and its Appendix C CDDL: each signature carries
    /// `header`, `protected` and `signature`; `x5c` (an array of strings)
    /// and `uuid` travel in the unprotected `header`; `alg` is protected.
    /// [RFC 7515 section 7.2.1](https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2.1): the protected and unprotected names are
    /// disjoint.
    #[test]
    fn the_signed_form_places_its_headers_as_core_04_says() -> TestResult {
        let signed = sign(&unsigned(), UUID, &signer()?)?;
        let value: serde_json::Value = serde_json::from_slice(&signed)?;
        assert_eq!(
            names(&value),
            ["payload", "signatures"].map(String::from).into()
        );
        for signature in value["signatures"].as_array().ok_or("signatures")? {
            assert_eq!(
                names(signature),
                ["header", "protected", "signature"]
                    .map(String::from)
                    .into()
            );
            let protected = decode_header(signature["protected"].as_str().ok_or("protected")?)?;
            assert_eq!(protected, serde_json::json!({ "alg": JWS_ALG }));
            let header = &signature["header"];
            let x5c = header["x5c"].as_array().ok_or("x5c in header")?;
            assert!(!x5c.is_empty() && x5c.iter().all(serde_json::Value::is_string));
            assert_eq!(header["uuid"], UUID);
            assert!(names(&protected).is_disjoint(&names(header)));
        }
        assert_eq!(verify(&signed)?, unsigned());
        Ok(())
    }

    /// core-05 section 6.3, 5.3.1 and 5.3.2 and the Appendix C CDDL: `cty`,
    /// `enc` and `uuid` in the shared `unprotected` object, `alg` in each
    /// recipient's `header`. Nothing is left to protect, so RFC 7516
    /// section 7.2.1 has the `protected` member absent. RFC 7516 section
    /// 7.2.1: the header names are disjoint.
    #[test]
    fn the_encrypted_form_places_its_headers_as_core_04_says() -> TestResult {
        let jwe = seal(&unsigned(), UUID, &signer()?, &recipient()?)?;
        let value: serde_json::Value = serde_json::from_slice(&jwe)?;
        assert_eq!(
            names(&value),
            ["ciphertext", "iv", "recipients", "tag", "unprotected"]
                .map(String::from)
                .into()
        );
        let unprotected = &value["unprotected"];
        assert_eq!(unprotected["cty"], CONTENT_TYPE);
        assert_eq!(unprotected["enc"], JWE_ENC);
        assert_eq!(unprotected["uuid"], UUID);
        for one in value["recipients"].as_array().ok_or("recipients")? {
            assert_eq!(
                names(one),
                ["encrypted_key", "header"].map(String::from).into()
            );
            assert_eq!(one["header"], serde_json::json!({ "alg": JWE_ALG }));
            assert!(names(unprotected).is_disjoint(&names(&one["header"])));
        }
        assert_eq!(
            verify(&decrypt(&jwe, &fixture("fake_grp.key")?)?)?,
            unsigned()
        );
        Ok(())
    }

    /// A container in the placement sipnab 0.5.217 and 0.5.218 wrote still
    /// decrypts and verifies, and the opener names the same signer.
    #[test]
    fn a_container_the_earlier_placement_wrote_still_opens() -> TestResult {
        let signed = old_signed(&signer()?)?;
        assert_eq!(verify(&signed)?, unsigned());
        let jwe = old_encrypted(&signed)?;
        assert_eq!(
            verify(&decrypt(&jwe, &fixture("fake_grp.key")?)?)?,
            unsigned()
        );
        Ok(())
    }

    /// A name in two places with two values is refused: `x5c` in the
    /// protected header and in `header`, `alg` likewise, and `enc` in the
    /// protected and unprotected JWE headers. The same value twice is read.
    #[test]
    fn a_name_in_two_places_with_two_values_is_refused() -> TestResult {
        let ours = signer()?;
        let other = Signer::from_pem(&fixture("other.key")?, &fixture("other.crt")?)?;
        let payload = URL_SAFE_NO_PAD.encode(unsigned());
        let signed_with = |protected: serde_json::Value, header: serde_json::Value| {
            let protected = URL_SAFE_NO_PAD.encode(protected.to_string());
            let signature = ours.rs256(format!("{protected}.{payload}").as_bytes())?;
            Ok::<Vec<u8>, Box<dyn std::error::Error>>(serde_json::to_vec(&serde_json::json!({
                "payload": payload,
                "signatures": [{
                    "protected": protected,
                    "header": header,
                    "signature": URL_SAFE_NO_PAD.encode(signature),
                }],
            }))?)
        };
        let both = signed_with(
            serde_json::json!({ "alg": JWS_ALG, "x5c": ours.x5c }),
            serde_json::json!({ "x5c": other.x5c, "uuid": UUID }),
        )?;
        let err = verify(&both).err().ok_or("two x5c values accepted")?;
        assert!(err.contains("x5c"), "{err}");
        let same = signed_with(
            serde_json::json!({ "alg": JWS_ALG, "x5c": ours.x5c }),
            serde_json::json!({ "x5c": ours.x5c, "uuid": UUID }),
        )?;
        assert_eq!(verify(&same)?, unsigned());
        let algs = signed_with(
            serde_json::json!({ "alg": JWS_ALG }),
            serde_json::json!({ "alg": "PS256", "x5c": ours.x5c }),
        )?;
        assert!(verify(&algs).is_err());

        let signed = sign(&unsigned(), UUID, &ours)?;
        let headers = JweHeaders {
            protected: Some(serde_json::json!({ "enc": "A128CBC-HS256" })),
            unprotected: serde_json::json!({ "cty": CONTENT_TYPE, "enc": JWE_ENC, "uuid": UUID }),
            recipient: Some(serde_json::json!({ "alg": JWE_ALG })),
        };
        let jwe = encrypt_under(&signed, std::slice::from_ref(&recipient()?), &headers)?;
        let err = decrypt(&jwe, &fixture("fake_grp.key")?)
            .err()
            .ok_or("two enc values accepted")?;
        assert!(err.contains("enc"), "{err}");
        Ok(())
    }

    /// A vCon that names `version`, or no version for `""`.
    fn vcon_in(version: &str) -> Vec<u8> {
        let mut vcon = serde_json::json!({ "uuid": UUID, "parties": [] });
        if !version.is_empty() {
            vcon["vcon"] = version.into();
        }
        vcon.to_string().into_bytes()
    }

    /// `vcon` signed by `signer` under one Signature Object with these two
    /// headers; `None` writes no such member.
    fn signed_under(
        signer: &Signer,
        vcon: &[u8],
        protected: Option<&serde_json::Value>,
        header: Option<serde_json::Value>,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let payload = URL_SAFE_NO_PAD.encode(vcon);
        let encoded = protected.map(|p| URL_SAFE_NO_PAD.encode(p.to_string()));
        let input = format!("{}.{payload}", encoded.as_deref().unwrap_or(""));
        let mut object = serde_json::Map::new();
        if let Some(encoded) = encoded {
            object.insert("protected".into(), encoded.into());
        }
        if let Some(header) = header {
            object.insert("header".into(), header);
        }
        let signature = URL_SAFE_NO_PAD.encode(signer.rs256(input.as_bytes())?);
        object.insert("signature".into(), signature.into());
        Ok(serde_json::to_vec(&serde_json::json!({
            "payload": payload,
            "signatures": [object],
        }))?)
    }

    /// The versions a layout is read in whatever core-05 says of it: 0.4.0,
    /// one sipnab does not know, and none.
    const READ_AS_BEFORE: [&str; 3] = ["0.4.0", "0.3.0", ""];

    /// core-05 sections 6.2.1 and 6.2.2: a Signature Object of a 0.5.0 vCon
    /// has a `header` that holds the chain, no `protected` member for an
    /// empty protected header, and no name in both headers. Each of those
    /// is read in a vCon that names another version or none, as it was
    /// before, and the opener judges as `verify` does.
    #[test]
    fn a_signature_layout_core_05_refuses_is_refused_in_a_0_5_0_vcon_only() -> TestResult {
        let ours = signer()?;
        let alg = serde_json::json!({ "alg": JWS_ALG });
        let chain = serde_json::json!({ "alg": JWS_ALG, "x5c": ours.x5c });
        let empty = serde_json::json!({});
        let cases = [
            ("6.2.1", "no `header`", Some(&chain), None),
            (
                "6.2.2",
                "no `x5c` or `x5u`",
                Some(&chain),
                Some(serde_json::json!({ "uuid": UUID })),
            ),
            (
                "6.2.2",
                "header `alg` is in the protected header and in `header`",
                Some(&alg),
                Some(chain.clone()),
            ),
            (
                "6.2.1",
                "empty protected header",
                Some(&empty),
                Some(chain.clone()),
            ),
        ];
        let opener = Opener::without_key();
        for (section, what, protected, header) in cases {
            let jws = signed_under(&ours, &vcon_in("0.5.0"), protected, header.clone())?;
            let cited = format!("draft-ietf-vcon-vcon-core-05 section {section} refuses");
            for refusal in [verify(&jws).err(), opener.unwrap(&jws, usize::MAX).err()] {
                let refusal = refusal.ok_or_else(|| format!("{what}: read in a 0.5.0 vCon"))?;
                assert!(
                    refusal.contains(what) && refusal.contains(&cited),
                    "{refusal}"
                );
            }
            for version in READ_AS_BEFORE {
                let vcon = vcon_in(version);
                let jws = signed_under(&ours, &vcon, protected, header.clone())?;
                assert_eq!(
                    verify(&jws)?,
                    vcon,
                    "{what} in a vCon that names {version:?}"
                );
                assert_eq!(
                    opener.unwrap(&jws, usize::MAX)?.unsigned,
                    vcon,
                    "{what} in a vCon that names {version:?}"
                );
            }
        }
        Ok(())
    }

    /// A vCon that names no version but carries a member only core-05
    /// defines is held to core-05's Signature Object rules, as one that
    /// names 0.5.0 is; one whose members are of 0.4.0 is read as before.
    #[test]
    fn a_vcon_that_names_no_version_is_held_to_the_rules_its_members_are_of() -> TestResult {
        let ours = signer()?;
        let chain = serde_json::json!({ "alg": JWS_ALG, "x5c": ours.x5c });
        let opener = Opener::without_key();
        let new = serde_json::json!({ "uuid": UUID, "sessions": [{}] })
            .to_string()
            .into_bytes();
        let jws = signed_under(&ours, &new, Some(&chain), None)?;
        for refusal in [verify(&jws).err(), opener.unwrap(&jws, usize::MAX).err()] {
            let refusal = refusal.ok_or("no `header` read in a vCon with `sessions`")?;
            assert!(
                refusal.contains("draft-ietf-vcon-vcon-core-05 section 6.2.1 refuses")
                    && refusal.contains("carries a member only core-05 defines"),
                "{refusal}"
            );
        }
        let old = serde_json::json!({ "uuid": UUID, "redacted": {"type": "x"} })
            .to_string()
            .into_bytes();
        let jws = signed_under(&ours, &old, Some(&chain), None)?;
        assert_eq!(verify(&jws)?, old, "a vCon whose members are of 0.4.0");
        assert_eq!(
            opener.unwrap(&jws, usize::MAX)?.unsigned,
            old,
            "the opener reads it as verify does"
        );
        Ok(())
    }

    /// What core-05 allows of a Signature Object is read in a 0.5.0 vCon:
    /// the layout sipnab writes, and `alg` in `header` with no `protected`
    /// member at all.
    #[test]
    fn the_signature_layouts_of_core_05_are_read_in_a_0_5_0_vcon() -> TestResult {
        let ours = signer()?;
        let vcon = vcon_in("0.5.0");
        assert_eq!(
            verify(&sign(&vcon, UUID, &ours)?)?,
            vcon,
            "what sign writes"
        );
        let bare = signed_under(
            &ours,
            &vcon,
            None,
            Some(serde_json::json!({ "alg": JWS_ALG, "x5c": ours.x5c })),
        )?;
        assert_eq!(verify(&bare)?, vcon, "alg in `header`, no `protected`");
        Ok(())
    }

    /// Core-04 section 5.2.1 asks a Signature Object for a `protected`
    /// member, and vcon-server 0.5.0 refuses one without it in a vCon that
    /// names 0.4.0. Core-05 has the member absent for an empty protected
    /// header, so the same layout is read in a 0.5.0 vCon and in one that
    /// names no version, which keeps the rules of either.
    #[test]
    fn a_signature_with_no_protected_member_is_refused_in_a_0_4_0_vcon_only() -> TestResult {
        let ours = signer()?;
        let header = serde_json::json!({ "alg": JWS_ALG, "x5c": ours.x5c });
        let opener = Opener::without_key();
        for (version, read) in [("0.4.0", false), ("0.5.0", true), ("", true)] {
            let vcon = vcon_in(version);
            let jws = signed_under(&ours, &vcon, None, Some(header.clone()))?;
            let opened = [
                verify(&jws),
                opener.unwrap(&jws, usize::MAX).map(|u| u.unsigned),
            ];
            for answer in opened {
                match answer {
                    Ok(unsigned) => {
                        assert!(read, "{version:?}: read");
                        assert_eq!(unsigned, vcon, "{version:?}");
                    }
                    Err(refusal) => {
                        assert!(!read, "{version:?}: {refusal}");
                        assert!(
                            refusal.contains("no `protected` member")
                                && refusal.contains("draft-ietf-vcon-vcon-core-04 section 5.2.1"),
                            "{refusal}"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// vcon-server's conformance vectors for two layouts core-05 alone
    /// refuses are refused for the rule each one tests, not for a signature
    /// that does not verify. Its vector for a signature with no `header`
    /// carries no certificate at all, so no version of it verifies.
    #[test]
    fn vcon_servers_vectors_are_refused_for_the_rule_they_test() -> TestResult {
        let invalid = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/vcon-conformance/core-05/invalid");
        for (vector, what, section) in [
            ("signed-alg-in-both-headers", "header `alg` is in", "6.2.2"),
            (
                "signed-empty-protected-present",
                "empty protected header",
                "6.2.1",
            ),
        ] {
            let bytes = std::fs::read(invalid.join(format!("{vector}.vcon")))?;
            let refusal = Opener::without_key()
                .unwrap(&bytes, usize::MAX)
                .err()
                .ok_or_else(|| format!("{vector} is read"))?;
            assert!(
                refusal.contains(what) && refusal.contains(&format!("section {section} refuses")),
                "{vector}: {refusal}"
            );
        }
        Ok(())
    }

    /// A re-signed vCon is judged by the vCon inside every layer: an outer
    /// layer core-05 refuses is refused when that vCon names 0.5.0.
    #[test]
    fn a_layer_is_judged_by_the_vcon_inside_every_layer() -> TestResult {
        let ours = signer()?;
        let both = serde_json::json!({ "alg": JWS_ALG, "x5c": ours.x5c });
        for (version, read) in [("0.5.0", false), ("0.4.0", true)] {
            let inner = sign(&vcon_in(version), UUID, &ours)?;
            let outer = signed_under(&ours, &inner, Some(&both), Some(both.clone()))?;
            let opened = Opener::without_key().unwrap(&outer, usize::MAX);
            assert_eq!(opened.is_ok(), read, "{version}: {:?}", opened.err());
            assert_eq!(verify(&outer).is_ok(), read, "{version} through verify");
        }
        Ok(())
    }

    /// core-05 section 6.3: an encrypted 0.5.0 vCon has an `unprotected`
    /// object, no `protected` member for an empty protected header, and no
    /// name in more than one of the three header places. Each is read
    /// around a vCon that names another version or none. The two layouts
    /// sipnab has written are read around a 0.5.0 vCon.
    #[test]
    fn a_jwe_layout_core_05_refuses_is_refused_around_a_0_5_0_vcon_only() -> TestResult {
        let ours = signer()?;
        let key = fixture("fake_grp.key")?;
        let to = recipient()?;
        let shared = serde_json::json!({ "cty": CONTENT_TYPE, "enc": JWE_ENC, "uuid": UUID });
        let both = serde_json::json!({ "alg": JWE_ALG, "enc": JWE_ENC });
        let cases = [
            (
                "no `unprotected` object",
                Some(both.clone()),
                serde_json::Value::Null,
                None,
            ),
            (
                "empty protected header",
                Some(serde_json::json!({})),
                shared.clone(),
                Some(serde_json::json!({ "alg": JWE_ALG })),
            ),
            (
                "header `enc` is in more than one",
                Some(serde_json::json!({ "enc": JWE_ENC })),
                shared.clone(),
                Some(serde_json::json!({ "alg": JWE_ALG })),
            ),
            (
                "header `alg` is in more than one",
                Some(both.clone()),
                serde_json::json!({ "cty": CONTENT_TYPE, "uuid": UUID }),
                Some(serde_json::json!({ "alg": JWE_ALG })),
            ),
        ];
        let (opener, _dir) = keyed_opener()?;
        for (what, protected, unprotected, recipient) in cases {
            let headers = JweHeaders {
                protected,
                unprotected,
                recipient,
            };
            let sealed = |version: &str| {
                let signed = sign(&vcon_in(version), UUID, &ours)?;
                encrypt_under(&signed, std::slice::from_ref(&to), &headers)
            };
            let jwe = sealed("0.5.0")?;
            for refusal in [
                decrypt(&jwe, &key).err(),
                opener.unwrap(&jwe, usize::MAX).err(),
            ] {
                let refusal = refusal.ok_or_else(|| format!("{what}: read around 0.5.0"))?;
                assert!(
                    refusal.contains(what) && refusal.contains("section 6.3 refuses"),
                    "{refusal}"
                );
            }
            for version in READ_AS_BEFORE {
                let jwe = sealed(version)?;
                assert_eq!(
                    opener.unwrap(&jwe, usize::MAX)?.unsigned,
                    vcon_in(version),
                    "{what} around a vCon that names {version:?}"
                );
                assert!(decrypt(&jwe, &key).is_ok(), "{what} around {version:?}");
            }
        }

        let vcon = vcon_in("0.5.0");
        let signed = sign(&vcon, UUID, &ours)?;
        let written = encrypt(&signed, UUID, &to)?;
        assert_eq!(
            opener.unwrap(&written, usize::MAX)?.unsigned,
            vcon,
            "what encrypt writes"
        );
        let earlier = JweHeaders {
            protected: Some(both),
            unprotected: serde_json::json!({ "cty": CONTENT_TYPE, "uuid": UUID }),
            recipient: None,
        };
        let earlier = encrypt_under(&signed, std::slice::from_ref(&to), &earlier)?;
        assert_eq!(
            opener.unwrap(&earlier, usize::MAX)?.unsigned,
            vcon,
            "alg and enc protected, as 0.5.217 wrote"
        );
        Ok(())
    }

    // ---- ML-DSA and the allowed algorithms ----

    /// A fresh key of `alg` and its self-signed certificate, PEM.
    fn pair_of(
        alg: &'static rcgen::SignatureAlgorithm,
    ) -> Result<(String, String), Box<dyn std::error::Error>> {
        let key = rcgen::KeyPair::generate_for(alg)?;
        let cert = rcgen::CertificateParams::default().self_signed(&key)?;
        Ok((key.serialize_pem(), cert.pem()))
    }

    /// The ML-DSA signature algorithms, each with the one that makes its keys.
    fn ml_dsa_sets() -> [(SignatureAlgorithm, &'static rcgen::SignatureAlgorithm); 3] {
        [
            (SignatureAlgorithm::MlDsa44, &rcgen::PKCS_ML_DSA_44),
            (SignatureAlgorithm::MlDsa65, &rcgen::PKCS_ML_DSA_65),
            (SignatureAlgorithm::MlDsa87, &rcgen::PKCS_ML_DSA_87),
        ]
    }

    /// Each ML-DSA key signs its own `alg` of RFC 9964 and verifies with its
    /// certificate; a changed payload, a changed signature, another key's
    /// certificate and the `alg` of another parameter set are refused.
    #[test]
    fn an_ml_dsa_signer_signs_and_verifies_under_its_own_alg() -> TestResult {
        for (algorithm, set) in ml_dsa_sets() {
            let (key, cert) = pair_of(set)?;
            let signed = sign(&unsigned(), UUID, &Signer::from_pem(&key, &cert)?)?;
            let value: serde_json::Value = serde_json::from_slice(&signed)?;
            let header = decode_header(value["signatures"][0]["protected"].as_str().unwrap_or(""))?;
            assert_eq!(header["alg"], algorithm.name(), "the alg of RFC 9964");
            let opened = Opener::without_key().unwrap_at(&signed, usize::MAX, IN_2030)?;
            assert_eq!(opened.unsigned, unsigned(), "{algorithm} verifies");
            let Some(Layer::Signed { algorithm: got, .. }) = opened.layers.first() else {
                return Err("no signed layer".into());
            };
            assert_eq!(*got, Some(algorithm), "the layer names its algorithm");

            let (_, other_cert) = pair_of(set)?;
            let (_, other_set) = pair_of(if algorithm == SignatureAlgorithm::MlDsa65 {
                &rcgen::PKCS_ML_DSA_87
            } else {
                &rcgen::PKCS_ML_DSA_65
            })?;
            for (what, bad) in [
                ("a changed payload", {
                    let mut v = value.clone();
                    v["payload"] = URL_SAFE_NO_PAD.encode(b"{\"vcon\":\"0.4.0\"}").into();
                    v
                }),
                ("a changed signature", {
                    let mut v = value.clone();
                    let text = v["signatures"][0]["signature"].as_str().unwrap_or("");
                    let mut bytes = URL_SAFE_NO_PAD.decode(text)?;
                    bytes[100] ^= 1;
                    v["signatures"][0]["signature"] = URL_SAFE_NO_PAD.encode(bytes).into();
                    v
                }),
                ("another certificate", with_x5c(&value, &other_cert)?),
                (
                    "a certificate of another set",
                    with_x5c(&value, &other_set)?,
                ),
            ] {
                assert!(
                    verify(bad.to_string().as_bytes()).is_err(),
                    "{algorithm}: {what} was accepted"
                );
            }
        }
        Ok(())
    }

    /// `jws` with the certificates of `chain_pem` as its `x5c`, wherever the
    /// form has it.
    fn with_x5c(
        jws: &serde_json::Value,
        chain_pem: &str,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let x5c: Vec<String> = certificates(chain_pem)
            .iter()
            .map(|der| STANDARD.encode(der))
            .collect();
        let mut jws = jws.clone();
        let signature = &mut jws["signatures"][0];
        if signature["header"].get("x5c").is_none() {
            return Err("x5c is not in the unprotected header".into());
        }
        signature["header"]["x5c"] = x5c.into();
        Ok(jws)
    }

    /// The example signature of RFC 9964 for ML-DSA-65 verifies with the key
    /// that its seed, 32 zero bytes, gives; and a key read from that seed
    /// alone ([RFC 9881 section 6](https://www.rfc-editor.org/rfc/rfc9881.html#section-6)) signs what that public key verifies.
    #[test]
    fn the_ml_dsa_65_example_of_rfc_9964_verifies() -> TestResult {
        let mut seed_only = vec![
            0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x03, 0x12, 0x04, 0x22, 0x80, 0x20,
        ];
        seed_only.extend([0; 32]);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(seed_only)
        );
        let signer = Signer::from_key_pem(&pem)?;
        assert_eq!(signer.algorithm(), SignatureAlgorithm::MlDsa65, "the set");
        let example = fixture("rfc9964-ml-dsa-65.jws")?;
        let (input, signature) = example.trim().rsplit_once('.').ok_or("a compact JWS")?;
        let signature = URL_SAFE_NO_PAD.decode(signature)?;
        let key = signer.public_key();
        assert!(
            key.verifies(input.as_bytes(), &signature),
            "the example of the RFC"
        );
        assert!(
            !key.verifies(&input.as_bytes()[1..], &signature),
            "a shortened input was accepted"
        );
        let ours = signer.sign_input(input.as_bytes())?;
        assert!(key.verifies(input.as_bytes(), &ours), "our own signature");
        Ok(())
    }

    /// Under a list without RS256 a container signed RS256 alone is refused
    /// with the setting's name, not read as unsigned, and one signed RS256 and
    /// ML-DSA counts by its ML-DSA signature, with the other one reported.
    #[test]
    fn a_disallowed_signature_counts_for_nothing() -> TestResult {
        const ONLY: [SignatureAlgorithm; 1] = [SignatureAlgorithm::MlDsa65];
        let (key, cert) = pair_of(&rcgen::PKCS_ML_DSA_65)?;
        let old = sign(&unsigned(), UUID, &signer()?)?;
        let new = sign(&unsigned(), UUID, &Signer::from_pem(&key, &cert)?)?;
        let err = verify_layer(&old, usize::MAX, None, false, &ONLY)
            .err()
            .ok_or("RS256 was accepted")?;
        assert!(
            err.contains("RS256") && err.contains("--signature-algorithms"),
            "{err}"
        );

        let mut both: serde_json::Value = serde_json::from_slice(&old)?;
        let second: serde_json::Value = serde_json::from_slice(&new)?;
        both["signatures"]
            .as_array_mut()
            .ok_or("signatures")?
            .push(second["signatures"][0].clone());
        let both = both.to_string();
        let layer = verify_layer(both.as_bytes(), usize::MAX, None, false, &ONLY)?;
        assert_eq!(
            layer.algorithm,
            Some(SignatureAlgorithm::MlDsa65),
            "what counts"
        );
        assert_eq!(layer.chain, certificates(&cert), "whose signature counts");
        assert_eq!(layer.not_verified.len(), 1, "{:?}", layer.not_verified);
        assert_eq!(layer.not_verified[0].0, 0, "the RS256 one is reported");
        Ok(())
    }

    /// A signature by an algorithm sipnab does not know counts for nothing
    /// beside one that verifies, and refuses the container alone.
    #[test]
    fn an_unknown_signature_beside_a_good_one_counts_for_nothing() -> TestResult {
        let (key, cert) = pair_of(&rcgen::PKCS_ML_DSA_65)?;
        let good = sign(&unsigned(), UUID, &Signer::from_pem(&key, &cert)?)?;
        let mut value: serde_json::Value = serde_json::from_slice(&good)?;
        let mut unknown = value["signatures"][0].clone();
        unknown["protected"] = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA"}"#).into();
        value["signatures"]
            .as_array_mut()
            .ok_or("signatures")?
            .insert(0, unknown);
        let layer = verify_layer(
            value.to_string().as_bytes(),
            usize::MAX,
            None,
            false,
            &SignatureAlgorithm::ALL,
        )?;
        assert_eq!(
            layer.algorithm,
            Some(SignatureAlgorithm::MlDsa65),
            "what counts"
        );
        let reported: Vec<usize> = layer.not_verified.iter().map(|(at, _)| *at).collect();
        assert_eq!(reported, [0], "the EdDSA one is reported");

        value["signatures"]
            .as_array_mut()
            .ok_or("signatures")?
            .pop();
        let err = verify(value.to_string().as_bytes())
            .err()
            .ok_or("EdDSA alone was accepted")?;
        assert!(
            err.contains("EdDSA") && err.contains("sipnab verifies"),
            "{err}"
        );
        Ok(())
    }

    /// `crit` lists extensions a reader has to know or refuse the object
    /// ([RFC 7515 section 4.1.11](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.11)): in either header, a signature that would
    /// verify without it is refused.
    #[test]
    fn a_signature_with_a_critical_header_is_refused() -> TestResult {
        let signer = signer()?;
        let good: serde_json::Value = serde_json::from_slice(&sign(&unsigned(), UUID, &signer)?)?;
        let mut unprotected = good.clone();
        unprotected["signatures"][0]["header"]["crit"] = serde_json::json!(["exp"]);
        let mut protected = good.clone();
        let header = URL_SAFE_NO_PAD
            .encode(serde_json::json!({"alg": "RS256", "crit": ["exp"], "exp": 1}).to_string());
        let input = format!("{header}.{}", good["payload"].as_str().ok_or("payload")?);
        let signature = URL_SAFE_NO_PAD.encode(signer.sign_input(input.as_bytes())?);
        protected["signatures"][0]["protected"] = header.into();
        protected["signatures"][0]["signature"] = signature.into();
        assert!(
            verify(good.to_string().as_bytes()).is_ok(),
            "without `crit`"
        );
        for value in [unprotected, protected] {
            let err = verify(value.to_string().as_bytes())
                .err()
                .ok_or("a critical header was ignored")?;
            assert!(err.contains("`crit`"), "{err}");
        }
        Ok(())
    }

    /// The same rule for an encrypted container ([RFC 7516 section 4.1.13](https://www.rfc-editor.org/rfc/rfc7516.html#section-4.1.13)),
    /// in each of the three headers a recipient reads.
    #[test]
    fn an_encrypted_container_with_a_critical_header_is_refused() -> TestResult {
        let key = fixture("fake_grp.key")?;
        let good = seal(&unsigned(), UUID, &signer()?, &recipient()?)?;
        assert!(decrypt(&good, &key).is_ok(), "without `crit`");
        for place in ["protected", "unprotected", "recipient"] {
            let mut value: serde_json::Value = serde_json::from_slice(&good)?;
            let crit = serde_json::json!(["exp"]);
            match place {
                "protected" => {
                    value["protected"] = URL_SAFE_NO_PAD
                        .encode(serde_json::json!({ "crit": crit }).to_string())
                        .into();
                }
                "unprotected" => value["unprotected"]["crit"] = crit,
                _ => value["recipients"][0]["header"] = serde_json::json!({ "crit": crit }),
            }
            let err = decrypt(value.to_string().as_bytes(), &key)
                .err()
                .ok_or("a critical header was ignored")?;
            assert!(err.contains("`crit`"), "{place}: {err}");
        }
        Ok(())
    }

    /// A key whose algorithm the list leaves out is refused before it signs.
    #[test]
    fn a_disallowed_signing_key_is_refused() -> TestResult {
        let err = Signer::from_key_allowing(
            &fixture("fake_grp.key")?,
            &[SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87],
        )
        .err()
        .ok_or("an RSA key was accepted")?;
        assert!(
            err.contains("signs RS256") && err.contains("allows ML-DSA-65, ML-DSA-87"),
            "{err}"
        );
        Ok(())
    }

    /// An ML-DSA leaf under an ECDSA authority is trusted when every algorithm
    /// counts, and refused when ML-DSA alone does: a forged certificate would
    /// be as good as a forged signature. Under an ML-DSA authority it is
    /// trusted by both.
    #[test]
    fn the_chain_is_held_to_the_allowed_algorithms_too() -> TestResult {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        const ONLY: [SignatureAlgorithm; 1] = [SignatureAlgorithm::MlDsa65];
        for (ca_alg, trusted_by_ml_dsa_alone) in [
            (&rcgen::PKCS_ECDSA_P256_SHA256, false),
            (&rcgen::PKCS_ML_DSA_65, true),
        ] {
            let ca_key = KeyPair::generate_for(ca_alg)?;
            let mut ca = CertificateParams::default();
            ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_pem = ca.self_signed(&ca_key)?.pem();
            let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
            let leaf =
                CertificateParams::default().signed_by(&leaf_key, &Issuer::new(ca, &ca_key))?;
            let trust = SignerTrust::from_ca_pem(&ca_pem, true)?;
            let chain = [leaf.der().to_vec()];
            trust.check_allowing(&chain, IN_2030, &SignatureAlgorithm::ALL)?;
            assert_eq!(
                trust.check_allowing(&chain, IN_2030, &ONLY).is_ok(),
                trusted_by_ml_dsa_alone,
                "under an ML-DSA list, a chain signed by {ca_alg:?}"
            );
        }
        Ok(())
    }

    /// An archive signs an old ES256 vCon again with ML-DSA-65; the layers
    /// name both algorithms, and only the outermost is the archive's.
    #[test]
    fn an_es256_vcon_is_signed_again_with_ml_dsa() -> TestResult {
        let (key, cert) = pair_of(&rcgen::PKCS_ML_DSA_65)?;
        let (ec_key, ec_cert) = ec_pair()?;
        let old = sign(&unsigned(), UUID, &Signer::from_pem(&ec_key, &ec_cert)?)?;
        let opener = Opener::without_key();
        let again = resign_at(
            &old,
            &Signer::from_pem(&key, &cert)?,
            &opener,
            usize::MAX,
            IN_2030,
        )?;
        let opened = opener.unwrap_at(&again, usize::MAX, IN_2030)?;
        assert_eq!(opened.unsigned, unsigned(), "the vCon inside");
        let algorithms: Vec<_> = opened
            .layers
            .iter()
            .filter_map(|layer| match layer {
                Layer::Signed { algorithm, .. } => *algorithm,
                _ => None,
            })
            .collect();
        assert_eq!(
            algorithms,
            [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::Es256],
            "outermost first"
        );
        Ok(())
    }

    /// An ML-DSA certificate names no encryption key, so it is refused as a
    /// recipient, with the reason.
    #[test]
    fn an_ml_dsa_certificate_is_no_recipient() -> TestResult {
        let (_, cert) = pair_of(&rcgen::PKCS_ML_DSA_65)?;
        let err = Recipient::from_cert_pem(&cert)
            .err()
            .ok_or("an ML-DSA recipient was accepted")?;
        assert!(err.contains("ML-DSA"), "{err}");
        Ok(())
    }
}
