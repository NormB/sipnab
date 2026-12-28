// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! SRTP key extraction from SDP and manual key file parsing.
//!
//! Extracts SRTP master key and salt material from SDP `a=crypto` attributes
//! (SDES key exchange, RFC 4568) and from a manual key file format used with
//! the `--srtp-keys` CLI option. Also implements the RFC 3711 AES-CM key
//! derivation, payload cipher, and stateful auth-tag verification;
//! HMAC-SHA1 computation is deferred to a `crate::analysis_crypto::CryptoBackend`
//! implementation.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::analysis_crypto::aes_encrypt_blocks;
use crate::capture::input_limits::InputLimit;
use crate::lru::LruMap;
use crate::sip::sdp::SdpCrypto;

/// Most SRTP keys learned from SDP that are held at once.
///
/// Anyone who can send an INVITE past the capture point can offer keys, as
/// many as they like. A call takes two to four (one per suite offered, each
/// way), so this holds the keys of 4,000 calls in progress and more. Past it
/// the key longest without use goes: using one, and offering it again, keeps
/// it.
pub(crate) const MAX_LEARNED_SRTP_KEYS: usize = 16_384;

/// Most keys learned from one SDP, all of its media together. An `a=crypto`
/// line without a usable key does not count.
///
/// Sixteen media with four suites each. A line takes some 80 bytes, so one
/// large body could otherwise offer hundreds of keys, and a few dozen of them
/// drop the keys of every call that is being set up.
pub(crate) const MAX_KEYS_PER_SDP: usize = 64;

/// How long after its offer an unused key may still be the key of a call.
///
/// A call may ring for three minutes ([RFC 3261 section 16.6](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.6), timer C). One
/// dropped sooner that no packet used is reported as a loss. A later one, as a
/// rule, is that of a suite the answer did not choose, or of a call that was
/// not answered.
const KEY_SETUP_TIME: Duration = Duration::from_secs(3 * 60);

/// Keys remembered per media address of an offer, for the first try on a
/// packet from or to it. RFC 4568 offers carry one key per suite, and three
/// suites are supported.
const MAX_KEYS_PER_MEDIA: usize = 8;

/// How long a learned key is held without use before it is released.
///
/// The SDP does not say here that its call ended, so time does. Media uses its
/// key many times a second, and a call on hold offers its key again when it
/// resumes or refreshes its session timer (RFC 4028 suggests half an hour).
/// Measured on the clock of the host and not on that of the packets, which a
/// HEP sender could set to release the keys of others.
const KEY_IDLE_RELEASE: Duration = Duration::from_secs(4 * 60 * 60);

/// Tries of learned keys that each packet adds to the run's account, besides
/// those of its own addresses, which cost nothing there.
///
/// A try is one HMAC over the packet. Trying each held key on each packet that
/// none of them opens made one offered key cost every such packet of the run.
const KEY_TRIALS_PER_PACKET: usize = 16;

/// Most tries the account holds, and what it holds at the start.
///
/// While there are enough, the first packet of a stream tries every key held,
/// which is what finds the key of a call whose media does not come from the
/// address its SDP names (NAT). Two million HMACs are one to two seconds of
/// work. A sender of ever new streams can spend them; the packets then go
/// through the keys 16 at a time, newest first.
const KEY_TRIAL_RESERVE: usize = 1 << 21;

/// Keys a packet tries again on a stream that no key opened.
///
/// A damaged first packet must not leave a stream closed for good. Half of
/// what the packet adds, so that plain RTP, which no key ever opens, gives the
/// other half back to the account.
const KEY_RETRIES_PER_PACKET: usize = KEY_TRIALS_PER_PACKET / 2;

/// Most SSRCs whose rollover counter and last key are remembered. Each took an
/// authenticated packet, which whoever offered the key can send with any SSRC.
/// As many streams that no key opened are remembered, too. The least recently
/// used goes first.
const MAX_TRACKED_SRTP_SSRCS: usize = 16_384;

/// SRTP key material extracted from an SDP `a=crypto` line or manual key file.
///
/// `Debug` is implemented by hand to redact the key/salt — the derived `Debug`
/// would print the raw master key and salt to any log that formats this struct.
#[derive(Clone)]
pub struct SrtpKeyMaterial {
    /// The crypto attribute tag number from the SDP offer/answer.
    pub tag: u32,
    /// The SRTP crypto suite in use.
    pub suite: SrtpSuite,
    /// The master key bytes.
    pub master_key: Vec<u8>,
    /// The master salt bytes.
    pub master_salt: Vec<u8>,
    /// The RTP SSRC this key is associated with, if known.
    pub ssrc: Option<u32>,
    /// The media address from the SDP `c=` line, if available.
    pub media_addr: Option<String>,
    /// The media port from the SDP `m=` line, if available.
    pub media_port: Option<u16>,
}

impl std::fmt::Debug for SrtpKeyMaterial {
    /// Format the key material with the master key and salt redacted,
    /// showing only their byte lengths alongside the non-secret fields.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material; show only its shape.
        f.debug_struct("SrtpKeyMaterial")
            .field("tag", &self.tag)
            .field("suite", &self.suite)
            .field(
                "master_key",
                &format_args!("<{} bytes redacted>", self.master_key.len()),
            )
            .field(
                "master_salt",
                &format_args!("<{} bytes redacted>", self.master_salt.len()),
            )
            .field("ssrc", &self.ssrc)
            .field("media_addr", &self.media_addr)
            .field("media_port", &self.media_port)
            .finish()
    }
}

impl Drop for SrtpKeyMaterial {
    /// Zero the master key and salt bytes in place before the memory is
    /// freed, so key material does not linger on the heap.
    fn drop(&mut self) {
        // Always wipe key material on drop (previously gated behind `tls`, so
        // non-tls builds leaked keys to freed heap). Best-effort manual zeroize
        // avoids requiring the `zeroize` crate outside the `tls` feature;
        // `black_box` blocks dead-store elimination of the writes.
        for b in self.master_key.iter_mut() {
            *b = 0;
        }
        for b in self.master_salt.iter_mut() {
            *b = 0;
        }
        std::hint::black_box(self.master_key.as_ptr());
        std::hint::black_box(self.master_salt.as_ptr());
    }
}

/// SRTP crypto suite identifiers (RFC 4568 Section 6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SrtpSuite {
    /// AES-128 Counter Mode with 80-bit HMAC-SHA1 authentication tag.
    AesCm128HmacSha1_80,
    /// AES-128 Counter Mode with 32-bit HMAC-SHA1 authentication tag.
    AesCm128HmacSha1_32,
    /// AES-256 Counter Mode with 80-bit HMAC-SHA1 authentication tag.
    AesCm256HmacSha1_80,
    /// Unrecognized suite name.
    Unknown(String),
}

impl SrtpSuite {
    /// Parse a suite name string into the enum variant.
    fn from_str(s: &str) -> Self {
        match s {
            "AES_CM_128_HMAC_SHA1_80" => Self::AesCm128HmacSha1_80,
            "AES_CM_128_HMAC_SHA1_32" => Self::AesCm128HmacSha1_32,
            "AES_CM_256_HMAC_SHA1_80" | "AES_256_CM_HMAC_SHA1_80" => Self::AesCm256HmacSha1_80,
            other => Self::Unknown(other.to_string()),
        }
    }

    /// Expected master key length in bytes for this suite.
    fn expected_key_len(&self) -> Option<usize> {
        match self {
            Self::AesCm128HmacSha1_80 | Self::AesCm128HmacSha1_32 => Some(16),
            Self::AesCm256HmacSha1_80 => Some(32),
            Self::Unknown(_) => None,
        }
    }

    /// Expected master salt length in bytes for this suite.
    fn expected_salt_len(&self) -> Option<usize> {
        match self {
            Self::AesCm128HmacSha1_80 | Self::AesCm128HmacSha1_32 | Self::AesCm256HmacSha1_80 => {
                Some(14)
            }
            Self::Unknown(_) => None,
        }
    }
}

/// Extract SRTP key material from an SDP `a=crypto` attribute.
///
/// The `key_params` field should contain `inline:<base64(key||salt)>` where
/// key and salt are concatenated and base64-encoded. Optional session
/// parameters after a `|` separator are ignored.
///
/// # Arguments
///
/// * `crypto` — a parsed SDP `a=crypto` attribute (tag, suite name, and
///   key parameters).
///
/// # Returns
///
/// The extracted key material with `ssrc`, `media_addr`, and `media_port`
/// unset (callers fill those from context).
///
/// # Errors
///
/// Returns an error if the key_params format is invalid, the base64 is
/// malformed, or the decoded material doesn't match the expected length
/// for the suite.
pub fn extract_srtp_keys(crypto: &SdpCrypto) -> Result<SrtpKeyMaterial> {
    let suite = SrtpSuite::from_str(&crypto.suite);

    // Parse the key_params: "inline:<base64>[|<session_params>]"
    // The length, never the value: key_params is the key (CAP-1).
    let inline_data = crypto.key_params.strip_prefix("inline:").with_context(|| {
        format!(
            "SRTP key_params must start with 'inline:'; this one does not ({} chars)",
            crypto.key_params.len()
        )
    })?;

    // Strip optional session parameters after '|'
    let b64_part = inline_data.split('|').next().unwrap_or(inline_data);

    // Never echo the candidate key material into the error/log, not even the
    // one offending character the decoder's own message names.
    let decoded = BASE64.decode(b64_part).map_err(|e| {
        anyhow::anyhow!(
            "Invalid base64 in SRTP key_params ({} chars): {}",
            b64_part.len(),
            base64_problem(&e)
        )
    })?;

    // Split into key and salt based on suite expectations
    let (master_key, master_salt) = split_key_salt(&suite, &decoded)?;

    Ok(SrtpKeyMaterial {
        tag: crypto.tag,
        suite,
        master_key,
        master_salt,
        ssrc: None,
        media_addr: None,
        media_port: None,
    })
}

/// Split concatenated key||salt bytes based on suite requirements.
///
/// # Arguments
///
/// * `suite` — determines the expected key/salt lengths; an unknown suite
///   falls back to the SRTP defaults (16-byte key, 14-byte salt).
/// * `material` — the decoded key||salt concatenation.
///
/// # Returns
///
/// `(master_key, master_salt)` as owned copies; trailing bytes beyond the
/// expected lengths are ignored.
///
/// # Errors
///
/// Fails if `material` is shorter than the expected key+salt length.
///
/// # Why the fallback lengths stay fixed
///
/// 16 and 14 are what RFC 3711's default AES-CM transform defines — a 128-bit
/// master key and a 112-bit master salt — and every suite RFC 4568 registers
/// except the AES-256 pair uses exactly them. Guessing differently does not
/// fail cleanly: the split feeds the key-derivation PRF, so wrong lengths
/// derive wrong session keys, decryption then produces plausible-looking bytes,
/// and every RTP metric computed downstream describes audio nobody sent. A
/// clean refusal an operator can act on is the good outcome here; confident
/// garbage is the bad one, and only these lengths keep the common case in the
/// first category.
///
/// A deployment running a suite with different lengths wants a new `SrtpSuite`
/// variant carrying its real key and salt sizes. Widening the fallback instead
/// moves every unknown suite onto one more guess.
fn split_key_salt(suite: &SrtpSuite, material: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let key_len = suite.expected_key_len();
    let salt_len = suite.expected_salt_len();

    match (key_len, salt_len) {
        (Some(kl), Some(sl)) => {
            let expected = kl + sl;
            if material.len() < expected {
                anyhow::bail!(
                    "SRTP key material too short: got {} bytes, expected {} (key={kl}, salt={sl})",
                    material.len(),
                    expected
                );
            }
            Ok((material[..kl].to_vec(), material[kl..kl + sl].to_vec()))
        }
        _ => {
            // Unknown suite — treat first 16 bytes as key, next 14 as salt (SRTP defaults)
            if material.len() < 30 {
                anyhow::bail!(
                    "SRTP key material too short for unknown suite: got {} bytes, expected >= 30",
                    material.len()
                );
            }
            Ok((material[..16].to_vec(), material[16..30].to_vec()))
        }
    }
}

/// Parse a manual SRTP key file (used with `--srtp-keys`).
///
/// Each non-empty, non-comment line has the format:
/// ```text
/// ssrc=<decimal> key=<base64> [salt=<base64>] [suite=<name>]
/// ```
///
/// If `salt` is omitted, the key is treated as key||salt concatenated.
/// If `suite` is omitted, `AES_CM_128_HMAC_SHA1_80` is assumed.
///
/// # Errors
///
/// Returns an error if the file cannot be read or contains invalid entries.
pub fn parse_srtp_key_file(path: &Path) -> Result<Vec<SrtpKeyMaterial>> {
    // Read before the privilege drop when this run drops; see
    // `crate::secret_files`.
    let contents = crate::secret_files::read_private_to_string(path)
        .with_context(|| format!("Failed to read SRTP key file: {}", path.display()))?;

    let mut entries = Vec::new();

    for (line_num, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // The place, never the line: it holds the key and salt (CAP-1). The
        // error below this one names the field that failed.
        let entry = parse_srtp_key_line(line).with_context(|| {
            format!(
                "Invalid SRTP key entry at {}:{}",
                path.display(),
                line_num + 1
            )
        })?;
        entries.push(entry);
    }

    Ok(entries)
}

/// What is wrong with a base64 field, by position only.
///
/// The decoder's own message names the offending byte, which is a character
/// of the secret; this names where it is and nothing of what it is.
fn base64_problem(e: &base64::DecodeError) -> String {
    match e {
        base64::DecodeError::InvalidByte(offset, _) => {
            format!("a character that is not base64 at offset {offset}")
        }
        base64::DecodeError::InvalidLength(len) => {
            format!("{len} symbols, which no base64 encoding produces")
        }
        base64::DecodeError::InvalidLastSymbol { offset, .. } => {
            format!("a final symbol that does not end the encoding, at offset {offset}")
        }
        base64::DecodeError::InvalidPadding => "padding in the wrong place".to_string(),
    }
}

/// Parse a single line from the manual SRTP key file format.
///
/// Recognizes whitespace-separated `ssrc=`, `key=`, `salt=`, and `suite=`
/// tokens; unknown tokens are ignored.
///
/// # Returns
///
/// Key material with `tag` fixed at 0 and `ssrc` set only when the line
/// carried an `ssrc=` token.
///
/// # Errors
///
/// Fails on a missing `key=` token, an unparsable SSRC, invalid base64
/// (reported by length only, never echoing the material), or key||salt
/// material too short for the suite.
fn parse_srtp_key_line(line: &str) -> Result<SrtpKeyMaterial> {
    let mut ssrc: Option<u32> = None;
    let mut key_b64: Option<&str> = None;
    let mut salt_b64: Option<&str> = None;
    let mut suite_name: Option<&str> = None;

    for token in line.split_whitespace() {
        if let Some(val) = token.strip_prefix("ssrc=") {
            ssrc = Some(
                val.parse::<u32>()
                    .with_context(|| format!("Invalid SSRC value: {val}"))?,
            );
        } else if let Some(val) = token.strip_prefix("key=") {
            key_b64 = Some(val);
        } else if let Some(val) = token.strip_prefix("salt=") {
            salt_b64 = Some(val);
        } else if let Some(val) = token.strip_prefix("suite=") {
            suite_name = Some(val);
        }
    }

    let key_b64 = key_b64.context("Missing 'key=' in SRTP key line")?;
    let suite = SrtpSuite::from_str(suite_name.unwrap_or("AES_CM_128_HMAC_SHA1_80"));

    // Never echo the candidate key material into the error/log, not even the
    // one offending character the decoder names.
    let key_bytes = BASE64.decode(key_b64).map_err(|e| {
        anyhow::anyhow!(
            "Invalid base64 in the key field ({} chars): {}",
            key_b64.len(),
            base64_problem(&e)
        )
    })?;

    let (master_key, master_salt) = if let Some(sb64) = salt_b64 {
        let salt_bytes = BASE64.decode(sb64).map_err(|e| {
            anyhow::anyhow!(
                "Invalid base64 in the salt field ({} chars): {}",
                sb64.len(),
                base64_problem(&e)
            )
        })?;
        (key_bytes, salt_bytes)
    } else {
        // key contains key||salt concatenated
        split_key_salt(&suite, &key_bytes)?
    };

    Ok(SrtpKeyMaterial {
        tag: 0,
        suite,
        master_key,
        master_salt,
        ssrc,
        media_addr: None,
        media_port: None,
    })
}

/// Length of HMAC-SHA1 authentication tag for common SRTP suites.
///
/// AES_CM_128_HMAC_SHA1_80 uses 10 bytes (80 bits).
/// AES_CM_128_HMAC_SHA1_32 uses 4 bytes (32 bits).
///
/// An unrecognized suite falls back to 10, and that 10 stays fixed for a
/// correctness reason rather than a policy one. This length decides where the
/// payload ends, so a wrong answer does not raise anything — it hands the
/// caller a payload with tag bytes still attached, or four bytes of real audio
/// thrown away, and the jitter, loss and MOS numbers computed from it then
/// describe a stream the sender never produced. 10 covers both 80-bit suites,
/// which is what an unknown name most often turns out to be; guessing 4 would
/// misread the common case instead of the rare one.
///
/// A deployment running a suite this function does not recognize wants a new
/// `SrtpSuite` variant carrying its real tag length. Changing the fallback
/// moves the guess rather than removing it.
pub fn auth_tag_len(suite: &SrtpSuite) -> usize {
    match suite {
        SrtpSuite::AesCm128HmacSha1_80 | SrtpSuite::AesCm256HmacSha1_80 => 10,
        SrtpSuite::AesCm128HmacSha1_32 => 4,
        SrtpSuite::Unknown(_) => 10, // Default to 80-bit
    }
}

/// [RFC 3711 section 4.3.3](https://www.rfc-editor.org/rfc/rfc3711.html#section-4.3.3) AES-CM key-derivation PRF.
///
/// Builds the 128-bit initial counter from the master salt with `label` mixed
/// in at the `2^48` octet (per `key_id = label || r`, `r = 0` with
/// key-derivation-rate 0, `x = key_id XOR master_salt`), then runs AES in
/// counter mode keyed with the master key, taking the first `output_len` bytes.
/// This is the spec PRF, so the derived session keys match any interoperable
/// SRTP endpoint (validated against the RFC 3711 Appendix B.3 test vectors).
///
/// # Arguments
///
/// * `master_key` — 16-byte (AES-128) or 32-byte (AES-256) master key.
/// * `master_salt` — up to 14 bytes of master salt, left-aligned.
/// * `label` — RFC 3711 usage label (0x00 cipher, 0x01 auth, 0x02 salt).
/// * `output_len` — number of PRF output bytes to return.
///
/// # Returns
///
/// The first `output_len` bytes of AES-CM keystream. Pure function — no
/// side effects.
///
/// # Errors
///
/// Fails if the salt exceeds 14 bytes or the key is neither 16 nor 32
/// bytes.
fn aes_cm_prf(
    master_key: &[u8],
    master_salt: &[u8],
    label: u8,
    output_len: usize,
) -> Result<Vec<u8>> {
    if master_salt.len() > 14 {
        anyhow::bail!(
            "SRTP master salt too long: {} bytes (max 14)",
            master_salt.len()
        );
    }

    // x = master_salt (left-aligned, padded to 14 bytes) XOR (label << 48); the
    // low 16 bits are the AES-CM block counter, starting at 0.
    let mut iv = [0u8; 16];
    iv[..master_salt.len()].copy_from_slice(master_salt);
    iv[7] ^= label; // 2^48 ⇒ octet index 7 within the 14-byte salt

    // Successive counter blocks, encrypted under the master key.
    let mut blocks: Vec<[u8; 16]> = Vec::with_capacity(output_len.div_ceil(16));
    let mut counter: u16 = 0;
    for _ in 0..output_len.div_ceil(16) {
        let mut block = iv;
        block[14..].copy_from_slice(&counter.to_be_bytes());
        blocks.push(block);
        counter = counter.wrapping_add(1);
    }
    aes_encrypt_blocks(master_key, &mut blocks)?;
    let mut out = blocks.into_flattened();
    out.truncate(output_len);
    Ok(out)
}

/// Build the 128-bit AES-CM input block for SRTP payload encryption
/// ([RFC 3711 section 4.1.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-4.1.1)):
///
/// ```text
/// IV = (session_salt ‖ 0x0000) XOR (SSRC * 2^64) XOR (packet_index * 2^16)
/// ```
///
/// `session_salt` is the 112-bit (14-byte) session salt; `packet_index` is the
/// 48-bit SRTP index `ROC * 2^16 + SEQ`. The SSRC lands in octets 4..8 and the
/// index in octets 8..14, leaving octets 14..16 as the per-block counter.
fn srtp_cipher_iv(session_salt: &[u8], ssrc: u32, packet_index: u64) -> [u8; 16] {
    // The IV is NOT hard-coded: this zero-initialized block is fully populated
    // below with the per-stream session salt, then XOR'd with the per-packet
    // SSRC and SRTP index (RFC 3711 §4.1.1). Each packet therefore gets a unique
    // IV. (Guards against false-positive CodeQL `rust/hard-coded-cryptographic-value`.)
    let mut iv = [0u8; 16];
    let n = session_salt.len().min(14);
    iv[..n].copy_from_slice(&session_salt[..n]);

    // SSRC * 2^64 → octets 4..8.
    for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
        iv[4 + i] ^= b;
    }

    // packet_index (48 bits) * 2^16 → octets 8..14. Take the low 6 bytes of the
    // 8-byte big-endian index (octets 2..8 of the encoding).
    let idx = (packet_index & 0xFFFF_FFFF_FFFF).to_be_bytes();
    for (i, b) in idx[2..8].iter().enumerate() {
        iv[8 + i] ^= b;
    }
    iv
}

/// Generate `len` bytes of AES-CM keystream from `session_key`, starting at
/// counter block `iv` and incrementing the full 128-bit block big-endian for
/// each successive block ([RFC 3711 section 4.1.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-4.1.1)). The session key is 16 or 32 bytes.
///
/// # Errors
///
/// Fails if `session_key` is neither 16 nor 32 bytes.
fn srtp_aes_cm_keystream(session_key: &[u8], iv: [u8; 16], len: usize) -> Result<Vec<u8>> {
    // Lay out successive counter blocks (iv, iv+1, iv+2, …), then encrypt each
    // in place. The block cipher is instantiated once for the whole keystream.
    let mut blocks = vec![[0u8; 16]; len.div_ceil(16)];
    let mut counter = iv;
    for block in &mut blocks {
        *block = counter;
        incr_be_128(&mut counter);
    }
    aes_encrypt_blocks(session_key, &mut blocks)?;
    let mut out = blocks.into_flattened();
    out.truncate(len);
    Ok(out)
}

/// Increment a 128-bit big-endian counter block by one (with carry).
fn incr_be_128(block: &mut [u8; 16]) {
    for byte in block.iter_mut().rev() {
        let (v, carry) = byte.overflowing_add(1);
        *byte = v;
        if !carry {
            break;
        }
    }
}

/// Decrypt an SRTP packet's payload in place (RFC 3711 AES-CM), returning the
/// recovered RTP payload (the bytes from `payload_offset` up to the auth tag).
///
/// * `packet` — the full SRTP packet: RTP header ‖ encrypted payload ‖ auth tag.
/// * `payload_offset` — byte offset where the encrypted payload starts (from
///   `crate::rtp::parser::parse_rtp_header`).
/// * `key_material` — SRTP master key/salt and suite.
/// * `roc` — rollover counter for this packet's SSRC (0 for short streams; use
///   `SrtpRocTracker` for the authenticated ROC).
///
/// This does NOT verify the auth tag — callers should verify first via
/// `verify_srtp_auth_tag` / `SrtpRocTracker::verify` and only decrypt
/// authenticated packets.
///
/// # Returns
///
/// The decrypted payload bytes (auth tag excluded). Pure with respect to
/// its inputs — no side effects.
///
/// # Errors
///
/// Fails if the packet is too short to hold the header, payload offset,
/// and auth tag, or if the master key/salt lengths are invalid for the
/// AES-CM key derivation.
pub fn decrypt_srtp_payload(
    packet: &[u8],
    payload_offset: usize,
    key_material: &SrtpKeyMaterial,
    roc: u32,
) -> Result<Vec<u8>> {
    let tag_len = auth_tag_len(&key_material.suite);
    if packet.len() < payload_offset + tag_len || payload_offset < 12 {
        anyhow::bail!(
            "SRTP packet too short to decrypt: {} bytes (payload_offset={payload_offset}, tag_len={tag_len})",
            packet.len()
        );
    }

    // Session cipher key (label 0x00) and session salt (label 0x02), RFC 3711
    // §4.3.1. The cipher key matches the master key length (16 or 32 bytes).
    // Standalone callers derive per call; `SrtpContext` memoizes these once per
    // key material and calls `decrypt_srtp_payload_with_session` directly, so
    // the two AES-CM PRF runs below don't recur on every packet.
    let session_key = aes_cm_prf(
        &key_material.master_key,
        &key_material.master_salt,
        0x00,
        key_material.master_key.len(),
    )?;
    let session_salt = aes_cm_prf(
        &key_material.master_key,
        &key_material.master_salt,
        0x02,
        14,
    )?;

    decrypt_srtp_payload_with_session(
        packet,
        payload_offset,
        tag_len,
        &session_key,
        &session_salt,
        roc,
    )
}

/// Decrypt an SRTP payload with already-derived session keys (RFC 3711 AES-CM),
/// returning the recovered payload bytes (auth tag excluded).
///
/// This is the inner half of [`decrypt_srtp_payload`]: it takes the session
/// cipher key and salt as inputs instead of re-running the AES-CM KDF, so a
/// caller that keeps the per-session derivation (see [`Candidate`]) pays
/// the two PRF runs once per key material rather than on every packet.
///
/// * `tag_len` — the suite auth-tag length, stripped from the packet tail.
/// * `session_key` — session cipher key (label 0x00), 16 or 32 bytes.
/// * `session_salt` — session salt (label 0x02), 14 bytes.
///
/// # Errors
///
/// Fails if the packet is too short to hold the header, payload offset, and
/// auth tag, or if the session key length is invalid for AES-CM.
fn decrypt_srtp_payload_with_session(
    packet: &[u8],
    payload_offset: usize,
    tag_len: usize,
    session_key: &[u8],
    session_salt: &[u8],
    roc: u32,
) -> Result<Vec<u8>> {
    if packet.len() < payload_offset + tag_len || payload_offset < 12 {
        anyhow::bail!(
            "SRTP packet too short to decrypt: {} bytes (payload_offset={payload_offset}, tag_len={tag_len})",
            packet.len()
        );
    }

    let seq = u16::from_be_bytes([packet[2], packet[3]]);
    let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
    let packet_index = ((roc as u64) << 16) | seq as u64;

    let ciphertext = &packet[payload_offset..packet.len() - tag_len];
    let iv = srtp_cipher_iv(session_salt, ssrc, packet_index);
    let keystream = srtp_aes_cm_keystream(session_key, iv, ciphertext.len())?;

    let plaintext: Vec<u8> = ciphertext
        .iter()
        .zip(&keystream)
        .map(|(c, k)| c ^ k)
        .collect();
    Ok(plaintext)
}

/// Derive an SRTP session key ([RFC 3711 section 4.3.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-4.3.1)) via the spec AES-CM PRF
/// (`aes_cm_prf`), so the result interoperates with real SRTP endpoints.
///
/// * `label` — 0x00 cipher, 0x01 auth, 0x02 salt (SRTP); 0x03/0x04/0x05 SRTCP.
/// * `output_len` — desired key length in bytes (e.g. 20 for the auth key).
fn derive_session_key(
    master_key: &[u8],
    master_salt: &[u8],
    label: u8,
    output_len: usize,
) -> Result<Vec<u8>> {
    aes_cm_prf(master_key, master_salt, label, output_len)
}

/// SRTP KDF label for the session authentication key (RFC 3711 Section 4.3.1).
const SRTP_LABEL_AUTH: u8 = 0x01;
/// Session auth key length: 160 bits (20 bytes) per RFC 3711.
const SRTP_AUTH_KEY_LEN: usize = 20;

/// Verify the SRTP authentication tag on an SRTP packet.
///
/// The SRTP packet format is: `[RTP header + encrypted payload] [auth tag]`.
/// The authentication tag is HMAC-SHA1 over the authenticated portion
/// (everything before the tag) with the 32-bit ROC (rollover counter) appended.
/// Being stateless, this verifier tries the first two ROC epochs (~131072
/// packets); longer sessions need stateful per-SSRC ROC tracking.
///
/// The session authentication key is derived from the master key and salt via
/// the [RFC 3711 section 4.3.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-4.3.1) AES-CM KDF (`derive_session_key`, label 0x01), so it
/// interoperates with standard SRTP endpoints when built with the `tls`
/// feature.
///
/// Returns `Ok(true)` if the tag is valid, `Ok(false)` if the tag does
/// not match, or `Err` if the crypto operation fails.
///
/// # Arguments
///
/// * `packet` — The full SRTP packet (header + encrypted payload + auth tag).
/// * `key_material` — The SRTP key material containing master key/salt.
/// * `crypto` — The crypto backend for HMAC computation.
pub fn verify_srtp_auth_tag(
    packet: &[u8],
    key_material: &SrtpKeyMaterial,
    crypto: &dyn crate::analysis_crypto::CryptoBackend,
) -> Result<bool> {
    let tag_len = auth_tag_len(&key_material.suite);
    if packet.len() < 12 + tag_len {
        anyhow::bail!(
            "SRTP packet too short for auth tag verification: {} bytes",
            packet.len()
        );
    }

    let auth_portion_len = packet.len() - tag_len;
    let auth_portion = &packet[..auth_portion_len];
    let received_tag = &packet[auth_portion_len..];

    // Derive the session authentication key from master key + salt via KDF.
    // RFC 3711 Section 4.3.1: label=0x01 for auth, 160-bit (20-byte) output.
    let session_auth_key = derive_session_key(
        &key_material.master_key,
        &key_material.master_salt,
        SRTP_LABEL_AUTH,
        SRTP_AUTH_KEY_LEN,
    )?;

    // RFC 3711 §4.1: the auth tag is HMAC-SHA1 over (authenticated portion ||
    // ROC). This verifier is stateless and cannot know the true rollover count,
    // so it tries the first two ROC epochs — covering the first ~131072 packets
    // of a session (the 16-bit RTP sequence number wraps every 65536). For long
    // streams use [`SrtpRocTracker`], which tracks ROC per SSRC. Trying two ROCs
    // only doubles the (already negligible, 2^-tagbits) forgery chance.
    for roc in 0u32..=1 {
        if srtp_tag_matches(
            auth_portion,
            received_tag,
            &session_auth_key,
            roc,
            tag_len,
            crypto,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Compute the SRTP auth tag over `auth_portion || roc` and constant-time
/// compare it to `received_tag`.
///
/// # Arguments
///
/// * `auth_portion` — the authenticated bytes (header + encrypted payload).
/// * `received_tag` — the tag carried by the packet.
/// * `session_auth_key` — the derived 20-byte session auth key.
/// * `roc` — the rollover counter appended big-endian to the HMAC input.
/// * `tag_len` — suite tag length in bytes (truncates the HMAC output).
/// * `crypto` — backend used to compute HMAC-SHA1.
///
/// # Returns
///
/// `Ok(true)` on a constant-time match, `Ok(false)` on a mismatch.
///
/// # Errors
///
/// Propagates a failure from the backend's HMAC computation.
fn srtp_tag_matches(
    auth_portion: &[u8],
    received_tag: &[u8],
    session_auth_key: &[u8],
    roc: u32,
    tag_len: usize,
    crypto: &dyn crate::analysis_crypto::CryptoBackend,
) -> Result<bool> {
    let mut hmac_input = auth_portion.to_vec();
    hmac_input.extend_from_slice(&roc.to_be_bytes());
    let full_tag = crypto.hmac_sha1(session_auth_key, &hmac_input)?;
    let computed_tag = &full_tag[..tag_len.min(full_tag.len())];
    // Constant-time comparison: a MAC verifier must not leak, via timing, how
    // many leading bytes of a forged tag matched.
    Ok(crate::crypto::constant_time_eq(computed_tag, received_tag))
}

/// Per-SSRC rollover-counter (ROC) state for stateful SRTP auth verification.
#[derive(Clone, Copy, Debug)]
struct RocState {
    /// Rollover counter for this SSRC.
    roc: u32,
    /// Highest sequence number seen (`s_l` in RFC 3711).
    s_l: u16,
}

/// Estimate the ROC for an incoming sequence number ([RFC 3711 section 3.3.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-3.3.1)), given
/// the locally maintained `roc` and highest-seen sequence `s_l`.
///
/// Returns `roc` unchanged for in-epoch packets, `roc + 1` when the
/// sequence has wrapped into the next epoch, and `roc - 1` for a late
/// packet from the previous epoch (both wrapping). Pure function.
fn estimate_roc(roc: u32, s_l: u16, seq: u16) -> u32 {
    let seq = seq as i32;
    let s_l = s_l as i32;
    const HALF: i32 = 1 << 15; // 2^15
    if s_l < HALF {
        if seq - s_l > HALF {
            roc.wrapping_sub(1) // an old packet from the previous epoch
        } else {
            roc
        }
    } else if s_l - HALF > seq {
        roc.wrapping_add(1) // sequence wrapped into the next epoch
    } else {
        roc
    }
}

/// Stateful SRTP authentication-tag verifier that tracks the rollover counter
/// per SSRC, so streams longer than 65536 packets verify correctly.
///
/// The ROC for each packet is estimated from the stored highest sequence number
/// ([RFC 3711 section 3.3.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-3.3.1)) and advanced when the sequence number wraps. The first
/// packet seen for an SSRC is assumed to start at ROC 0 (joining a stream
/// mid-session with a non-zero ROC cannot be detected from the wire and will
/// not verify — an inherent limitation of passive analysis).
pub struct SrtpRocTracker {
    /// Per-SSRC ROC and highest-seen-sequence state, keyed by SSRC.
    per_ssrc: LruMap<u32, RocState>,
}

impl Default for SrtpRocTracker {
    /// An empty tracker of at most `MAX_TRACKED_SRTP_SSRCS` SSRCs.
    fn default() -> Self {
        Self {
            per_ssrc: LruMap::new(MAX_TRACKED_SRTP_SSRCS),
        }
    }
}

impl std::fmt::Debug for SrtpRocTracker {
    /// How many SSRCs are tracked.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrtpRocTracker")
            .field("ssrcs", &self.per_ssrc.len())
            .finish()
    }
}

impl SrtpRocTracker {
    /// Create an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify a packet's auth tag, estimating and advancing the ROC for the
    /// packet's SSRC. Returns `Ok(true)` on a valid tag, `Ok(false)` on a
    /// mismatch (state is left unchanged on mismatch), or `Err` on a crypto
    /// failure or a packet too short to contain header + tag.
    ///
    /// # Side effects
    ///
    /// On success, updates this tracker's per-SSRC ROC and highest-seen
    /// sequence (via `verify_roc`).
    pub fn verify(
        &mut self,
        packet: &[u8],
        key_material: &SrtpKeyMaterial,
        crypto: &dyn crate::analysis_crypto::CryptoBackend,
    ) -> Result<bool> {
        Ok(self.verify_roc(packet, key_material, crypto)?.is_some())
    }

    /// Like `verify`, but on success returns `Some(roc)` — the
    /// rollover counter that authenticated the packet — so the caller can
    /// decrypt the payload with the matching SRTP index. Returns `Ok(None)` on
    /// a tag mismatch (state untouched).
    ///
    /// # Arguments
    ///
    /// * `packet` — the full SRTP packet (header + payload + auth tag).
    /// * `key_material` — master key/salt and suite used to derive the
    ///   session auth key.
    /// * `crypto` — backend used for HMAC-SHA1.
    ///
    /// # Errors
    ///
    /// Fails if the packet is shorter than the 12-byte header plus the
    /// suite's tag, or if key derivation / HMAC computation fails.
    ///
    /// # Side effects
    ///
    /// On a valid tag, records or advances the per-SSRC `RocState` (ROC
    /// and highest-seen sequence); older in-window packets keep the
    /// existing state. A failed tag leaves all state untouched.
    pub fn verify_roc(
        &mut self,
        packet: &[u8],
        key_material: &SrtpKeyMaterial,
        crypto: &dyn crate::analysis_crypto::CryptoBackend,
    ) -> Result<Option<u32>> {
        let tag_len = auth_tag_len(&key_material.suite);
        if packet.len() < 12 + tag_len {
            anyhow::bail!(
                "SRTP packet too short for auth tag verification: {} bytes",
                packet.len()
            );
        }

        let session_auth_key = derive_session_key(
            &key_material.master_key,
            &key_material.master_salt,
            SRTP_LABEL_AUTH,
            SRTP_AUTH_KEY_LEN,
        )?;

        self.verify_roc_with_auth_key(packet, tag_len, &session_auth_key, crypto)
    }

    /// Like [`verify_roc`](Self::verify_roc), but takes the already-derived
    /// session authentication key instead of re-running the AES-CM KDF from the
    /// master key material. `SrtpContext` keeps the session auth key with each
    /// key (see [`Candidate`]) and calls this directly, so the KDF
    /// does not recur on every candidate key for every packet.
    ///
    /// # Errors
    ///
    /// Fails if the packet is shorter than the 12-byte header plus `tag_len`,
    /// or if HMAC computation fails.
    fn verify_roc_with_auth_key(
        &mut self,
        packet: &[u8],
        tag_len: usize,
        session_auth_key: &[u8],
        crypto: &dyn crate::analysis_crypto::CryptoBackend,
    ) -> Result<Option<u32>> {
        if packet.len() < 12 + tag_len {
            anyhow::bail!(
                "SRTP packet too short for auth tag verification: {} bytes",
                packet.len()
            );
        }
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);

        let auth_portion_len = packet.len() - tag_len;
        let auth_portion = &packet[..auth_portion_len];
        let received_tag = &packet[auth_portion_len..];

        // First packet for this SSRC starts at ROC 0; otherwise estimate.
        let existing = self.per_ssrc.peek(&ssrc).copied();
        let roc = match existing {
            Some(st) => estimate_roc(st.roc, st.s_l, seq),
            None => 0,
        };

        if !srtp_tag_matches(
            auth_portion,
            received_tag,
            session_auth_key,
            roc,
            tag_len,
            crypto,
        )? {
            return Ok(None); // leave state untouched on a failed/forged tag
        }

        // Authenticated: advance ROC / highest-seq for this SSRC.
        let new = match existing {
            None => RocState { roc: 0, s_l: seq },
            Some(prev) => {
                // Advance when the packet wrapped into the next epoch, or is the
                // newest seen in the current one; otherwise it is an older /
                // replayed in-window packet and state is kept.
                let advanced =
                    roc == prev.roc.wrapping_add(1) || (roc == prev.roc && seq > prev.s_l);
                if advanced {
                    RocState { roc, s_l: seq }
                } else {
                    prev
                }
            }
        };
        self.per_ssrc.insert(ssrc, new);
        Ok(Some(roc))
    }
}

/// Session keys derived from one master key/salt ([RFC 3711 section 4.3.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-4.3.1)), memoized so
/// the AES-CM KDF runs once per key material instead of twice (cipher + salt)
/// plus once (auth) on every packet.
///
/// The buffers hold secret session key material, so [`Drop`] zeroizes them in
/// place — mirroring [`SrtpKeyMaterial`]'s wipe-on-drop.
struct DerivedSessionKeys {
    /// Session cipher key (label 0x00), 16 or 32 bytes.
    cipher_key: Vec<u8>,
    /// Session salt (label 0x02), 14 bytes.
    cipher_salt: Vec<u8>,
    /// Session authentication key (label 0x01), 20 bytes.
    auth_key: Vec<u8>,
}

impl DerivedSessionKeys {
    /// Run the RFC 3711 AES-CM KDF for the cipher key, salt, and auth key of
    /// one master key/salt.
    ///
    /// # Errors
    ///
    /// Propagates a KDF failure (invalid master key/salt length).
    fn derive(key_material: &SrtpKeyMaterial) -> Result<Self> {
        let cipher_key = aes_cm_prf(
            &key_material.master_key,
            &key_material.master_salt,
            0x00,
            key_material.master_key.len(),
        )?;
        let cipher_salt = aes_cm_prf(
            &key_material.master_key,
            &key_material.master_salt,
            0x02,
            14,
        )?;
        let auth_key = derive_session_key(
            &key_material.master_key,
            &key_material.master_salt,
            SRTP_LABEL_AUTH,
            SRTP_AUTH_KEY_LEN,
        )?;
        Ok(Self {
            cipher_key,
            cipher_salt,
            auth_key,
        })
    }
}

impl Drop for DerivedSessionKeys {
    /// Zero the derived session key material in place before the memory is
    /// freed. Same best-effort manual wipe as [`SrtpKeyMaterial::drop`];
    /// `black_box` blocks dead-store elimination of the writes.
    fn drop(&mut self) {
        for buf in [
            &mut self.cipher_key,
            &mut self.cipher_salt,
            &mut self.auth_key,
        ] {
            for b in buf.iter_mut() {
                *b = 0;
            }
            std::hint::black_box(buf.as_ptr());
        }
    }
}

/// One master key a packet may authenticate under, with the session keys
/// derived from it the first time it is tried.
struct Candidate {
    /// The master key, salt and suite.
    material: SrtpKeyMaterial,
    /// The derived keys, so the KDF runs once per key and not once per packet;
    /// `None` inside when the key or salt has a length the KDF refuses.
    session: OnceLock<Option<DerivedSessionKeys>>,
}

impl Candidate {
    /// A key nothing was tried under yet.
    fn new(material: SrtpKeyMaterial) -> Self {
        Self {
            material,
            session: OnceLock::new(),
        }
    }

    /// The session keys, derived on first use.
    fn session(&self) -> Option<&DerivedSessionKeys> {
        self.session
            .get_or_init(|| DerivedSessionKeys::derive(&self.material).ok())
            .as_ref()
    }

    /// The rollover counter under which `packet` authenticates with this key,
    /// or `None` when it does not. See
    /// [`SrtpRocTracker::verify_roc_with_auth_key`].
    fn authenticate(
        &self,
        packet: &[u8],
        tracker: &mut SrtpRocTracker,
        crypto: &dyn crate::analysis_crypto::CryptoBackend,
    ) -> Option<u32> {
        let tag_len = auth_tag_len(&self.material.suite);
        // A packet too short for this suite's tag is no match for the key.
        tracker
            .verify_roc_with_auth_key(packet, tag_len, &self.session()?.auth_key, crypto)
            .ok()
            .flatten()
    }
}

/// A key an SDP offered.
struct LearnedKey {
    /// The key.
    candidate: Candidate,
    /// Its place in the order the keys were learned in, never used twice.
    serial: u64,
    /// When it last opened a packet or was last offered.
    used: Instant,
    /// Whether it ever opened a packet.
    opened: bool,
}

/// How far a stream that no key opened has come through the learned keys.
///
/// Without it every packet of a plain RTP stream tried every key again, and
/// the account was empty when a stream came that one of them opens.
struct UnopenedStream {
    /// The keys learned since the walk began are tried up to this serial.
    seen: u64,
    /// The walk goes on below this serial.
    next: u64,
    /// Whether one walk tried every key.
    walked: bool,
    /// Packets that came while keys were left to try and none to pay for them.
    cut: u64,
}

impl UnopenedStream {
    /// A stream that tried none of the keys in `by_age`.
    fn new(by_age: &BTreeMap<u64, u64>) -> Self {
        let end = Self::end(by_age);
        Self {
            seen: end,
            next: end,
            walked: false,
            cut: 0,
        }
    }

    /// The serial after that of the newest key.
    fn end(by_age: &BTreeMap<u64, u64>) -> u64 {
        by_age.last_key_value().map_or(0, |(serial, _)| serial + 1)
    }

    /// Try the keys this stream has not tried, as far as `trials` goes, and
    /// return what `try_key` finds: first those learned since its walk began,
    /// then the rest, newest first. A stream that tried them all tries
    /// [`KEY_RETRIES_PER_PACKET`] of them again.
    ///
    /// `by_age` has the fingerprint of each key under its serial.
    fn walk<T>(
        &mut self,
        by_age: &BTreeMap<u64, u64>,
        trials: &mut usize,
        mut try_key: impl FnMut(u64) -> Option<T>,
    ) -> Option<T> {
        for (&serial, &id) in by_age.range(self.seen..) {
            if *trials == 0 {
                self.seen = serial;
                self.cut += 1;
                return None;
            }
            *trials -= 1;
            if let Some(found) = try_key(id) {
                return Some(found);
            }
        }
        self.seen = self.seen.max(Self::end(by_age));
        let mut left = if self.walked {
            KEY_RETRIES_PER_PACKET.min(*trials)
        } else {
            *trials
        };
        for (&serial, &id) in by_age.range(..self.next).rev() {
            if left == 0 {
                self.next = serial + 1;
                self.cut += u64::from(!self.walked);
                return None;
            }
            left -= 1;
            *trials -= 1;
            if let Some(found) = try_key(id) {
                return Some(found);
            }
        }
        self.next = self.seen;
        self.walked = true;
        None
    }
}

/// Where a [`Candidate`] of [`SrtpContext`] is held.
#[derive(Clone, Copy)]
enum KeyId {
    /// Its place in `given`.
    Given(usize),
    /// Its fingerprint in `learned`.
    Learned(u64),
}

/// A keyed SRTP decryption context: holds candidate master keys (from
/// `--srtp-keys` and/or SDES `a=crypto` lines), the per-SSRC rollover-counter
/// tracker, and a crypto backend. For each RTP packet it finds the key whose
/// auth tag verifies, then decrypts the payload (RFC 3711 AES-CM).
///
/// Authentication is the gate: a packet is only decrypted if a candidate key's
/// HMAC-SHA1 tag verifies, so a wrong or unrelated key never yields plaintext.
///
/// The keys the operator gave are never dropped and tried on every packet.
/// Those the traffic offers are bounded in number and in the work one packet
/// may cost.
pub struct SrtpContext {
    /// Keys of the `--srtp-keys` file, and those a DTLS handshake yielded to
    /// the operator's TLS key log.
    given: Vec<Candidate>,
    /// Keys from SDP, by the fingerprint that tells a repeated offer. At most
    /// [`MAX_LEARNED_SRTP_KEYS`].
    learned: LruMap<u64, LearnedKey>,
    /// The fingerprints of `learned` by serial, in the order they were learned.
    by_age: BTreeMap<u64, u64>,
    /// The serial of the next key.
    next_serial: u64,
    /// The keys the latest offer named for a media address.
    by_media: LruMap<SocketAddr, Vec<u64>>,
    /// The key that authenticated an SSRC's last packet, tried first.
    last_key: LruMap<u32, KeyId>,
    /// Hashes a key into its fingerprint, seeded per context so a sender
    /// cannot choose two keys with one fingerprint.
    fingerprints: RandomState,
    /// The streams no key opened, by SSRC and addresses.
    unopened: LruMap<(u32, [SocketAddr; 2]), UnopenedStream>,
    /// Tries left: [`KEY_TRIAL_RESERVE`] and what each packet adds.
    trials: usize,
    /// Per-SSRC rollover-counter state shared across all candidate keys.
    tracker: SrtpRocTracker,
    /// Backend used for HMAC-SHA1 auth-tag verification.
    crypto: Box<dyn crate::analysis_crypto::CryptoBackend>,
    /// Number of packets successfully authenticated and decrypted.
    pub decrypted_count: u64,
}

impl SrtpContext {
    /// Create a context from pre-extracted key material.
    pub fn new(
        keys: Vec<SrtpKeyMaterial>,
        crypto: Box<dyn crate::analysis_crypto::CryptoBackend>,
    ) -> Self {
        Self {
            given: keys.into_iter().map(Candidate::new).collect(),
            learned: LruMap::new(MAX_LEARNED_SRTP_KEYS),
            by_age: BTreeMap::new(),
            next_serial: 0,
            by_media: LruMap::new(MAX_LEARNED_SRTP_KEYS),
            last_key: LruMap::new(MAX_TRACKED_SRTP_SSRCS),
            fingerprints: RandomState::new(),
            unopened: LruMap::new(MAX_TRACKED_SRTP_SSRCS),
            trials: KEY_TRIAL_RESERVE,
            tracker: SrtpRocTracker::new(),
            crypto,
            decrypted_count: 0,
        }
    }

    /// Load key material from a manual `--srtp-keys` file.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be read or contains an invalid key entry
    /// (see `parse_srtp_key_file`).
    pub fn from_key_file(
        path: &Path,
        crypto: Box<dyn crate::analysis_crypto::CryptoBackend>,
    ) -> Result<Self> {
        Ok(Self::new(parse_srtp_key_file(path)?, crypto))
    }

    /// Whether the context has no keys (nothing to try).
    pub fn is_empty(&self) -> bool {
        self.given.is_empty() && self.learned.is_empty()
    }

    /// Append already-extracted key material (e.g. from DTLS-SRTP). Returns the
    /// number of keys added.
    pub fn add_keys(&mut self, keys: Vec<SrtpKeyMaterial>) -> usize {
        let n = keys.len();
        self.given.extend(keys.into_iter().map(Candidate::new));
        n
    }

    /// Number of candidate keys held.
    pub fn key_count(&self) -> usize {
        self.given.len() + self.learned.len()
    }

    /// Ingest SDES `a=crypto` key material from an SDP media section, and
    /// remember it for the media address and port the section names.
    /// Malformed/unsupported crypto lines are skipped. Returns the number of
    /// keys that were not held already.
    ///
    /// # Side effects
    ///
    /// Releases the keys unused for `KEY_IDLE_RELEASE`. At
    /// `MAX_LEARNED_SRTP_KEYS` each new key drops the one longest without use,
    /// and counts it, separately when its call may not have begun. Counts and
    /// leaves out the keys past `MAX_KEYS_PER_SDP`.
    pub fn add_sdes(
        &mut self,
        media_addr: Option<String>,
        media_port: Option<u16>,
        cryptos: &[SdpCrypto],
    ) -> usize {
        let mut room = MAX_KEYS_PER_SDP;
        self.add_sdes_at(media_addr, media_port, cryptos, &mut room, Instant::now())
    }

    /// [`Self::add_sdes`] at `now`, for one media section of an SDP whose
    /// sections share `room` for keys.
    pub(crate) fn add_sdes_at(
        &mut self,
        media_addr: Option<String>,
        media_port: Option<u16>,
        cryptos: &[SdpCrypto],
        room: &mut usize,
        now: Instant,
    ) -> usize {
        self.release_idle(now);
        let mut added = 0;
        let mut offered = Vec::new();
        for material in cryptos.iter().filter_map(|c| extract_srtp_keys(c).ok()) {
            if *room == 0 {
                InputLimit::SrtpKeys.note(1);
                InputLimit::SrtpKeysUnused.note(1);
                continue;
            }
            *room -= 1;
            let id = self.fingerprints.hash_one((
                &material.master_key,
                &material.master_salt,
                std::mem::discriminant(&material.suite),
            ));
            if offered.len() < MAX_KEYS_PER_MEDIA {
                offered.push(id);
            }
            if let Some(held) = self.learned.get_mut(&id) {
                held.used = now;
                continue;
            }
            if self.learned.len() >= self.learned.capacity() {
                InputLimit::SrtpKeys.note(1);
                if self.forget_oldest().is_some_and(|key| {
                    !key.opened && now.saturating_duration_since(key.used) < KEY_SETUP_TIME
                }) {
                    InputLimit::SrtpKeysUnused.note(1);
                }
            }
            let serial = self.next_serial;
            self.next_serial += 1;
            self.by_age.insert(serial, id);
            self.learned.insert(
                id,
                LearnedKey {
                    candidate: Candidate::new(material),
                    serial,
                    used: now,
                    opened: false,
                },
            );
            added += 1;
        }
        let media = media_addr
            .and_then(|a| a.parse::<IpAddr>().ok())
            .zip(media_port);
        if let Some(media) = media
            && !offered.is_empty()
        {
            self.by_media.insert(media.into(), offered);
        }
        added
    }

    /// Release the learned keys that `now` finds unused for
    /// [`KEY_IDLE_RELEASE`]. Looks at one key more than it releases.
    fn release_idle(&mut self, now: Instant) {
        while self.learned.iter().next().is_some_and(|(_, oldest)| {
            now.saturating_duration_since(oldest.used) >= KEY_IDLE_RELEASE
        }) {
            self.forget_oldest();
        }
    }

    /// Drop the learned key longest without use, and return it.
    fn forget_oldest(&mut self) -> Option<LearnedKey> {
        let (_, key) = self.learned.pop_lru()?;
        self.by_age.remove(&key.serial);
        Some(key)
    }

    /// The key `packet` authenticates under, and its rollover counter.
    ///
    /// Tried in order: the key of the SSRC's last packet, the given keys (those
    /// pinned to this SSRC first), the keys offered for either of its
    /// addresses, and then the learned keys as [`UnopenedStream::walk`] does.
    ///
    /// # Side effects
    ///
    /// Counts the packets of a stream that came before its key was tried, once
    /// the key is found.
    fn authenticating_key(
        &mut self,
        packet: &[u8],
        ssrc: u32,
        ends: [SocketAddr; 2],
    ) -> Option<(KeyId, u32)> {
        let Self {
            given,
            learned,
            by_age,
            by_media,
            unopened,
            trials,
            tracker,
            crypto,
            ..
        } = self;
        let mut try_key = |id: KeyId, candidate: Option<&Candidate>| {
            let roc = candidate?.authenticate(packet, tracker, &**crypto)?;
            Some((id, roc))
        };

        if let Some(&id) = self.last_key.peek(&ssrc) {
            let candidate = match id {
                KeyId::Given(i) => given.get(i),
                KeyId::Learned(id) => learned.peek(&id).map(|key| &key.candidate),
            };
            if let Some(found) = try_key(id, candidate) {
                return Some(found);
            }
        }
        for pinned in [Some(ssrc), None] {
            for (i, candidate) in given.iter().enumerate() {
                if candidate.material.ssrc == pinned
                    && let Some(found) = try_key(KeyId::Given(i), Some(candidate))
                {
                    return Some(found);
                }
            }
        }
        let mut try_learned = |id: u64| {
            let key = learned.peek(&id)?;
            try_key(KeyId::Learned(id), Some(&key.candidate))
        };
        let stream = (ssrc, ends);
        let found = ends
            .iter()
            .filter_map(|end| by_media.peek(end))
            .flatten()
            .find_map(|&id| try_learned(id))
            .or_else(|| {
                unopened
                    .get_or_insert_with(stream, || UnopenedStream::new(by_age))
                    .walk(by_age, trials, try_learned)
            })?;
        if let Some(late) = unopened.remove(&stream) {
            InputLimit::SrtpKeyTries.note(late.cut);
        }
        Some(found)
    }

    /// Try to decrypt one SRTP packet. Returns `Some(plaintext_packet)` — the
    /// RTP header followed by the decrypted payload (auth tag stripped) — when a
    /// candidate key authenticates the packet, or `None` if none do.
    ///
    /// `payload_offset` is the RTP payload start from
    /// `crate::rtp::parser::parse_rtp_header`, and `ends` are the packet's
    /// source and destination, which name the keys most likely to fit.
    ///
    /// # Side effects
    ///
    /// On success, advances the ROC tracker's per-SSRC state for the
    /// authenticating key, remembers that key for the SSRC and increments
    /// `decrypted_count`. An
    /// authenticated packet that then fails to decrypt logs at debug
    /// level and returns `None`.
    pub fn decrypt(
        &mut self,
        packet: &[u8],
        payload_offset: usize,
        ends: [SocketAddr; 2],
    ) -> Option<Vec<u8>> {
        if self.is_empty() || packet.len() < 12 || payload_offset < 12 {
            return None;
        }
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);

        self.trials = (self.trials + KEY_TRIALS_PER_PACKET).min(KEY_TRIAL_RESERVE);
        let (id, roc) = self.authenticating_key(packet, ssrc, ends)?;
        self.last_key.insert(ssrc, id);
        let candidate = match id {
            KeyId::Given(i) => self.given.get(i),
            // Marks the key as used, so the offers of others do not drop it.
            KeyId::Learned(id) => self.learned.get_mut(&id).map(|key| {
                key.used = Instant::now();
                key.opened = true;
                &key.candidate
            }),
        }?;
        let session = candidate.session()?;
        match decrypt_srtp_payload_with_session(
            packet,
            payload_offset,
            auth_tag_len(&candidate.material.suite),
            &session.cipher_key,
            &session.cipher_salt,
            roc,
        ) {
            Ok(plaintext) => {
                let mut out = packet[..payload_offset].to_vec();
                out.extend_from_slice(&plaintext);
                self.decrypted_count += 1;
                Some(out)
            }
            Err(e) => {
                tracing::debug!("SRTP authenticated but decrypt failed: {e}");
                None
            }
        }
    }
}

/// Test-only helpers shared across the crate's test modules (e.g. DTLS-SRTP).
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::analysis_crypto::{AwsLcCryptoBackend, CryptoBackend};

    /// Any error a fixture builder can fail with; `?` converts into it.
    pub(crate) type TestError = Box<dyn std::error::Error>;

    /// A context without a key, as a run has one that learns them from SDP.
    #[cfg(feature = "native")]
    pub(crate) fn keyless_context() -> SrtpContext {
        SrtpContext::new(Vec::new(), Box::new(AwsLcCryptoBackend))
    }

    /// Build a fully valid SRTP packet (AES-CM-encrypted payload + correct
    /// 80-bit HMAC-SHA1 auth tag) for the given master key/salt and identifiers.
    ///
    /// # Arguments
    ///
    /// * `master_key` / `master_salt` — SRTP master key material.
    /// * `ssrc` / `seq` / `roc` — packet identity used for the cipher IV
    ///   and the authenticated ROC.
    /// * `plaintext` — the payload to encrypt.
    ///
    /// # Errors
    ///
    /// Returns an error naming the failed step when the key/salt lengths are
    /// invalid for key derivation, the keystream, or the auth tag.
    pub fn build_srtp_packet(
        master_key: &[u8],
        master_salt: &[u8],
        ssrc: u32,
        seq: u16,
        roc: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TestError> {
        let crypto = AwsLcCryptoBackend;

        let mut header = vec![0x80, 0x00];
        header.extend_from_slice(&seq.to_be_bytes());
        header.extend_from_slice(&[0x00, 0x00, 0x10, 0x00]); // timestamp
        header.extend_from_slice(&ssrc.to_be_bytes());

        let session_key = aes_cm_prf(master_key, master_salt, 0x00, master_key.len())
            .map_err(|e| format!("derive the session key: {e:?}"))?;
        let session_salt = aes_cm_prf(master_key, master_salt, 0x02, 14)
            .map_err(|e| format!("derive the session salt: {e:?}"))?;
        let index = ((roc as u64) << 16) | seq as u64;
        let iv = srtp_cipher_iv(&session_salt, ssrc, index);
        let ks = srtp_aes_cm_keystream(&session_key, iv, plaintext.len())
            .map_err(|e| format!("generate the keystream: {e:?}"))?;
        let ciphertext: Vec<u8> = plaintext.iter().zip(&ks).map(|(p, k)| p ^ k).collect();

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);

        let auth_key =
            derive_session_key(master_key, master_salt, SRTP_LABEL_AUTH, SRTP_AUTH_KEY_LEN)
                .map_err(|e| format!("derive the auth key: {e:?}"))?;
        let mut hmac_input = packet.clone();
        hmac_input.extend_from_slice(&roc.to_be_bytes());
        let tag = crypto
            .hmac_sha1(&auth_key, &hmac_input)
            .map_err(|e| format!("compute the auth tag: {e:?}"))?;
        packet.extend_from_slice(&tag[..10]); // 80-bit tag
        Ok(packet)
    }
}

/// Unit tests for SRTP key extraction (SDES and key files), the RFC 3711
/// KDF/cipher known-answer vectors, auth-tag verification, ROC tracking,
/// and the keyed decryption context.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_crypto::CryptoBackend;
    use std::io::Write;

    type TestError = Box<dyn std::error::Error>;

    /// Build a valid base64-encoded key||salt for AES_CM_128_HMAC_SHA1_80
    /// (16-byte key + 14-byte salt = 30 bytes).
    fn make_test_key_material() -> (Vec<u8>, Vec<u8>, String) {
        let key = crate::test_material::bytes_for("srtp-make-test-key-material-key", 16);
        let salt = crate::test_material::bytes_for("srtp-make-test-key-material-salt", 14);
        let mut combined = key.clone();
        combined.extend_from_slice(&salt);
        let b64 = BASE64.encode(&combined);
        (key, salt, b64)
    }

    /// An AES_CM_128_HMAC_SHA1_80 a=crypto line yields the expected suite,
    /// key, and salt.
    #[test]
    fn extract_aes_cm_128_hmac_sha1_80() -> Result<(), TestError> {
        let (expected_key, expected_salt, b64) = make_test_key_material();

        let crypto = SdpCrypto {
            tag: 1,
            suite: "AES_CM_128_HMAC_SHA1_80".to_string(),
            key_params: format!("inline:{b64}"),
        };

        let material = extract_srtp_keys(&crypto)?;
        assert_eq!(material.tag, 1);
        assert_eq!(material.suite, SrtpSuite::AesCm128HmacSha1_80);
        assert_eq!(material.master_key, expected_key);
        assert_eq!(material.master_salt, expected_salt);
        Ok(())
    }

    /// The 32-bit-tag suite variant extracts with the same key/salt split.
    #[test]
    fn extract_aes_cm_128_hmac_sha1_32() -> Result<(), TestError> {
        let (expected_key, expected_salt, b64) = make_test_key_material();

        let crypto = SdpCrypto {
            tag: 2,
            suite: "AES_CM_128_HMAC_SHA1_32".to_string(),
            key_params: format!("inline:{b64}"),
        };

        let material = extract_srtp_keys(&crypto)?;
        assert_eq!(material.suite, SrtpSuite::AesCm128HmacSha1_32);
        assert_eq!(material.master_key, expected_key);
        assert_eq!(material.master_salt, expected_salt);
        Ok(())
    }

    /// Session parameters after the `|` separator are ignored during
    /// extraction.
    #[test]
    fn extract_with_session_params_after_pipe() -> Result<(), TestError> {
        let (_key, _salt, b64) = make_test_key_material();

        let crypto = SdpCrypto {
            tag: 1,
            suite: "AES_CM_128_HMAC_SHA1_80".to_string(),
            key_params: format!("inline:{b64}|2^20|1:32"),
        };

        let material = extract_srtp_keys(&crypto)?;
        assert_eq!(material.master_key.len(), 16);
        assert_eq!(material.master_salt.len(), 14);
        Ok(())
    }

    /// Invalid base64 in the inline key parameters is an error.
    #[test]
    fn extract_invalid_base64() -> Result<(), TestError> {
        let crypto = SdpCrypto {
            tag: 1,
            suite: "AES_CM_128_HMAC_SHA1_80".to_string(),
            key_params: "inline:!!!not-valid-base64!!!".to_string(),
        };

        assert!(
            extract_srtp_keys(&crypto).is_err(),
            "Invalid base64 should error"
        );
        Ok(())
    }

    /// Base64 decode errors report only the input length — candidate key
    /// or salt material never appears in error messages.
    #[test]
    fn invalid_base64_errors_do_not_leak_key_material() -> Result<(), TestError> {
        // SDP a=crypto path.
        let crypto = SdpCrypto {
            tag: 1,
            suite: "AES_CM_128_HMAC_SHA1_80".to_string(),
            key_params: "inline:SUPERSECRETKEYMATERIAL_not_base64_@@@".to_string(),
        };
        let msg = format!(
            "{:#}",
            extract_srtp_keys(&crypto)
                .err()
                .ok_or("expected an error, got Ok")?
        );
        assert!(
            !msg.contains("SUPERSECRET"),
            "key material must not appear in error: {msg}"
        );
        assert!(msg.contains("chars"), "error should report length: {msg}");

        // Manual key-file path (key= and salt=).
        let msg = format!(
            "{:#}",
            parse_srtp_key_line("ssrc=1 key=BADKEYSECRET_@@@")
                .err()
                .ok_or("expected an error, got Ok")?
        );
        assert!(
            !msg.contains("BADKEYSECRET"),
            "key material must not appear in error: {msg}"
        );

        let msg = format!(
            "{:#}",
            parse_srtp_key_line("ssrc=1 key=AAAA salt=BADSALTSECRET_@@@")
                .err()
                .ok_or("expected an error, got Ok")?
        );
        assert!(
            !msg.contains("BADSALTSECRET"),
            "salt material must not appear in error: {msg}"
        );
        Ok(())
    }

    /// Key parameters lacking the `inline:` prefix are rejected.
    #[test]
    fn extract_missing_inline_prefix() -> Result<(), TestError> {
        let crypto = SdpCrypto {
            tag: 1,
            suite: "AES_CM_128_HMAC_SHA1_80".to_string(),
            key_params: "bare-key-material".to_string(),
        };

        assert!(
            extract_srtp_keys(&crypto).is_err(),
            "Missing inline: prefix should error"
        );
        Ok(())
    }

    /// A key file with comments and two entries parses both, honoring the
    /// per-line suite override.
    #[test]
    fn parse_manual_key_file_entries() -> Result<(), TestError> {
        let (_key, _salt, b64) = make_test_key_material();

        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(tmp, "# SRTP keys for test")?;
        writeln!(tmp, "ssrc=12345 key={b64}")?;
        writeln!(tmp, "ssrc=67890 key={b64} suite=AES_CM_128_HMAC_SHA1_32")?;
        tmp.flush()?;

        let entries = parse_srtp_key_file(tmp.path())?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].ssrc, Some(12345));
        assert_eq!(entries[0].suite, SrtpSuite::AesCm128HmacSha1_80);
        assert_eq!(entries[1].ssrc, Some(67890));
        assert_eq!(entries[1].suite, SrtpSuite::AesCm128HmacSha1_32);
        Ok(())
    }

    /// A file of only comments and blank lines parses to zero entries.
    #[test]
    fn parse_empty_key_file() -> Result<(), TestError> {
        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(tmp, "# empty file")?;
        writeln!(tmp)?;
        tmp.flush()?;

        let entries = parse_srtp_key_file(tmp.path())?;
        assert!(entries.is_empty());
        Ok(())
    }

    /// An explicit `salt=` token keeps key and salt separate instead of
    /// splitting a concatenation.
    #[test]
    fn parse_key_file_with_explicit_salt() -> Result<(), TestError> {
        let key = crate::test_material::bytes_for("srtp-parse-key-file-with-explicit-salt-key", 16);
        let salt =
            crate::test_material::bytes_for("srtp-parse-key-file-with-explicit-salt-salt", 14);
        let key_b64 = BASE64.encode(&key);
        let salt_b64 = BASE64.encode(&salt);

        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(tmp, "ssrc=100 key={key_b64} salt={salt_b64}")?;
        tmp.flush()?;

        let entries = parse_srtp_key_file(tmp.path())?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].master_key, key);
        assert_eq!(entries[0].master_salt, salt);
        Ok(())
    }

    /// 80-bit suites report a 10-byte auth tag.
    #[test]
    fn auth_tag_len_80bit() -> Result<(), TestError> {
        assert_eq!(auth_tag_len(&SrtpSuite::AesCm128HmacSha1_80), 10);
        assert_eq!(auth_tag_len(&SrtpSuite::AesCm256HmacSha1_80), 10);
        Ok(())
    }

    /// The 32-bit suite reports a 4-byte auth tag.
    #[test]
    fn auth_tag_len_32bit() -> Result<(), TestError> {
        assert_eq!(auth_tag_len(&SrtpSuite::AesCm128HmacSha1_32), 4);
        Ok(())
    }

    /// An unknown suite falls back to the 10-byte (80-bit) tag default.
    #[test]
    fn auth_tag_len_unknown_defaults_to_80bit() -> Result<(), TestError> {
        assert_eq!(auth_tag_len(&SrtpSuite::Unknown("CUSTOM".to_string())), 10);
        Ok(())
    }

    /// The hand-written Debug impl redacts key and salt bytes from its
    /// output.
    #[test]
    fn debug_redacts_key_material() -> Result<(), TestError> {
        let master_key = crate::test_material::bytes_for("srtp-debug-redacts-master-key", 16);
        let master_salt = crate::test_material::bytes_for("srtp-debug-redacts-master-salt", 14);
        let m = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: master_key.clone(),
            master_salt: master_salt.clone(),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };
        let s = format!("{m:?}");
        assert!(
            s.contains("redacted"),
            "Debug must mark key material redacted"
        );
        // A derived Vec<u8> prints as its decimal byte list, the form a
        // derived Debug would leak.
        assert!(
            !s.contains(&format!("{master_key:?}")),
            "master key bytes must not appear in Debug"
        );
        assert!(
            !s.contains(&format!("{master_salt:?}")),
            "master salt bytes must not appear in Debug"
        );
        Ok(())
    }

    /// The AES-CM KDF reproduces the RFC 3711 Appendix B.3 known-answer
    /// vectors for the cipher, salt, and auth labels.
    #[test]
    fn aes_cm_prf_matches_rfc3711_b3_vectors() -> Result<(), TestError> {
        // RFC 3711 Appendix B.3 known-answer test for the AES-CM KDF. Matching
        // these proves the derivation interoperates with standard SRTP.
        let master_key = [
            // material: fixture -- RFC 3711 appendix B.3 known-answer master key
            0xE1, 0xF9, 0x7A, 0x0D, 0x3E, 0x01, 0x8B, 0xE0, 0xD6, 0x4F, 0xA3, 0x2C, 0x06, 0xDE,
            0x41, 0x39,
        ];
        let master_salt = [
            // material: fixture -- RFC 3711 appendix B.3 known-answer master salt
            0x0E, 0xC6, 0x75, 0xAD, 0x49, 0x8A, 0xFE, 0xEB, 0xB6, 0x96, 0x0B, 0x3A, 0xAB, 0xE6,
        ];
        // label 0x00 → session cipher key (128 bits)
        assert_eq!(
            aes_cm_prf(&master_key, &master_salt, 0x00, 16)?,
            vec![
                0xC6, 0x1E, 0x7A, 0x93, 0x74, 0x4F, 0x39, 0xEE, 0x10, 0x73, 0x4A, 0xFE, 0x3F, 0xF7,
                0xA0, 0x87
            ]
        );
        // label 0x02 → session salt key (112 bits)
        assert_eq!(
            aes_cm_prf(&master_key, &master_salt, 0x02, 14)?,
            vec![
                0x30, 0xCB, 0xBC, 0x08, 0x86, 0x3D, 0x8C, 0x85, 0xD4, 0x9D, 0xB3, 0x4A, 0x9A, 0xE1
            ]
        );
        // label 0x01 → session auth key (160 bits)
        assert_eq!(
            aes_cm_prf(&master_key, &master_salt, 0x01, 20)?,
            vec![
                0xCE, 0xBE, 0x32, 0x1F, 0x6F, 0xF7, 0x71, 0x6B, 0x6F, 0xD4, 0xAB, 0x49, 0xAF, 0x25,
                0x6A, 0x15, 0x6D, 0x38, 0xBA, 0xA4
            ]
        );
        Ok(())
    }

    // ── SRTP AES-CM payload cipher (RFC 3711 §4.1) ─────────────────────

    /// RFC 3711 Appendix B.2 session salt (112-bit) for the AES-CM KAT.
    const B2_SESSION_SALT: [u8; 14] = [
        // material: fixture -- RFC 3711 appendix B.2 known-answer session salt
        0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD,
    ];

    /// The cipher IV matches RFC 3711 B.2 at SSRC=0/index=0 and XORs the
    /// SSRC into octets 4..8 and the index into octets 8..14.
    #[test]
    fn srtp_cipher_iv_rfc3711_b2_and_xor_placement() -> Result<(), TestError> {
        // B.2: SSRC=0, index=0 ⇒ IV = salt ‖ 0x0000.
        let iv = srtp_cipher_iv(&B2_SESSION_SALT, 0, 0);
        let mut expected = [0u8; 16];
        expected[..14].copy_from_slice(&B2_SESSION_SALT);
        assert_eq!(iv, expected, "B.2 IV must be the salt padded with 0x0000");

        // SSRC lands in octets 4..8, the 48-bit index in octets 8..14.
        let ssrc = 0xCAFE_BABEu32;
        let roc = 1u32;
        let seq = 0x0002u16;
        let index = ((roc as u64) << 16) | seq as u64; // 0x0001_0002
        let iv = srtp_cipher_iv(&B2_SESSION_SALT, ssrc, index);
        let mut want = [0u8; 16];
        want[..14].copy_from_slice(&B2_SESSION_SALT);
        for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
            want[4 + i] ^= b;
        }
        // index low 6 bytes: 00 00 00 01 00 02
        for (i, b) in [0x00u8, 0x00, 0x00, 0x01, 0x00, 0x02].iter().enumerate() {
            want[8 + i] ^= b;
        }
        assert_eq!(iv, want, "SSRC/index must XOR into octets 4..8 / 8..14");
        Ok(())
    }

    /// Regression guard for CodeQL `rust/hard-coded-cryptographic-value`
    /// (alert #87): the `[0u8; 16]` buffer inside `srtp_cipher_iv` is a
    /// zero-initialized scratch block that is fully overwritten with the
    /// per-stream session salt and XOR'd with the per-packet SSRC and SRTP
    /// index ([RFC 3711 section 4.1.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-4.1.1)). It is therefore NOT a hard-coded IV — the
    /// produced IV must vary with the salt, the SSRC, and the packet index.
    /// This test proves that property so the value can never silently collapse
    /// to a constant.
    #[test]
    fn srtp_cipher_iv_is_derived_not_hardcoded() -> Result<(), TestError> {
        let salt_a = B2_SESSION_SALT;
        let mut salt_b = B2_SESSION_SALT;
        salt_b[0] ^= 0xFF; // a different per-stream salt

        // The IV must never equal the zero block (the flagged literal): with a
        // non-zero salt every IV carries salt material.
        let base = srtp_cipher_iv(&salt_a, 0, 0);
        assert_ne!(base, [0u8; 16], "IV must not be the hard-coded zero block");

        // Varying the per-stream salt changes the IV.
        assert_ne!(
            srtp_cipher_iv(&salt_a, 0x1234_5678, 0x0000_0001_0002),
            srtp_cipher_iv(&salt_b, 0x1234_5678, 0x0000_0001_0002),
            "IV must depend on the per-stream session salt",
        );

        // Varying the SSRC changes the IV (octets 4..8).
        assert_ne!(
            srtp_cipher_iv(&salt_a, 0x0000_0001, 7),
            srtp_cipher_iv(&salt_a, 0x0000_0002, 7),
            "IV must depend on the per-packet SSRC",
        );

        // Varying the SRTP packet index changes the IV (octets 8..14).
        assert_ne!(
            srtp_cipher_iv(&salt_a, 0xDEAD_BEEF, 100),
            srtp_cipher_iv(&salt_a, 0xDEAD_BEEF, 101),
            "IV must depend on the per-packet SRTP index",
        );

        // Two distinct packets in the same stream produce distinct IVs — the
        // core anti-keystream-reuse property the scanner is protecting.
        let ssrc = 0xCAFE_BABEu32;
        let mut seen = std::collections::HashSet::new();
        for index in 0u64..256 {
            assert!(
                seen.insert(srtp_cipher_iv(&salt_a, ssrc, index)),
                "IV collision at index {index}: keystream would be reused",
            );
        }
        Ok(())
    }

    /// The AES-CM keystream reproduces the RFC 3711 Appendix B.2
    /// known-answer prefix, proving IV layout and counter increment.
    #[test]
    fn srtp_aes_cm_keystream_matches_rfc3711_b2() -> Result<(), TestError> {
        // RFC 3711 Appendix B.2 known-answer test for AES-128 Counter Mode.
        // Session key 2B7E1516…CF4F3C with the B.2 IV must produce this
        // keystream prefix — proving the IV layout and counter increment.
        let session_key = [
            // material: fixture -- RFC 3711 appendix B.2 known-answer session key
            0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF,
            0x4F, 0x3C,
        ];
        let iv = srtp_cipher_iv(&B2_SESSION_SALT, 0, 0);
        let ks = srtp_aes_cm_keystream(&session_key, iv, 32)?;
        let expected: [u8; 32] = [
            0xE0, 0x3E, 0xAD, 0x09, 0x35, 0xC9, 0x5E, 0x80, 0xE1, 0x66, 0xB1, 0x6D, 0xD9, 0x2B,
            0x4E, 0xB4, 0xD2, 0x35, 0x13, 0x16, 0x2B, 0x02, 0xD0, 0xF7, 0x2A, 0x43, 0xA2, 0xFE,
            0x4A, 0x5F, 0x97, 0xAB,
        ];
        assert_eq!(ks, expected, "AES-CM keystream must match RFC 3711 B.2");
        Ok(())
    }

    /// Encrypting then decrypting with the same derived session keys
    /// recovers the original plaintext payload.
    #[test]
    fn decrypt_srtp_payload_roundtrip_recovers_plaintext() -> Result<(), TestError> {
        let master_key = crate::test_material::bytes_for(
            "srtp-decrypt-srtp-payload-roundtrip-recovers-plaintext-master-key",
            16,
        );
        let master_salt = crate::test_material::bytes_for(
            "srtp-decrypt-srtp-payload-roundtrip-recovers-plaintext-master-salt",
            14,
        );
        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: master_key.clone(),
            master_salt: master_salt.clone(),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };

        // RTP header (12 bytes): V=2, PT=0, seq=0x0007, ts, ssrc=0x1234_5678.
        let ssrc = 0x1234_5678u32;
        let seq = 0x0007u16;
        let roc = 0u32;
        let mut header = vec![0x80, 0x00];
        header.extend_from_slice(&seq.to_be_bytes());
        header.extend_from_slice(&[0x00, 0x00, 0x10, 0x00]); // timestamp
        header.extend_from_slice(&ssrc.to_be_bytes());

        let plaintext = b"the quick brown fox jumps over the lazy SRTP payload".to_vec();

        // Encrypt the payload with the same session cipher key/salt the
        // decryptor will derive, then append a 10-byte dummy auth tag.
        let session_key = aes_cm_prf(&master_key, &master_salt, 0x00, 16)?;
        let session_salt = aes_cm_prf(&master_key, &master_salt, 0x02, 14)?;
        let index = ((roc as u64) << 16) | seq as u64;
        let iv = srtp_cipher_iv(&session_salt, ssrc, index);
        let ks = srtp_aes_cm_keystream(&session_key, iv, plaintext.len())?;
        let ciphertext: Vec<u8> = plaintext.iter().zip(&ks).map(|(p, k)| p ^ k).collect();

        let mut packet = header.clone();
        packet.extend_from_slice(&ciphertext);
        packet.extend_from_slice(&[0u8; 10]); // dummy auth tag (10-byte / 80-bit)

        let recovered = decrypt_srtp_payload(&packet, header.len(), &material, roc)?;
        assert_eq!(
            recovered, plaintext,
            "AES-CM decrypt must recover plaintext"
        );
        Ok(())
    }

    /// Build a fully valid SRTP packet — delegates to the shared test helper.
    fn build_valid_srtp_packet(
        master_key: &[u8],
        master_salt: &[u8],
        ssrc: u32,
        seq: u16,
        roc: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TestError> {
        super::test_support::build_srtp_packet(master_key, master_salt, ssrc, seq, roc, plaintext)
    }

    /// SrtpContext with the right key authenticates, decrypts, strips the
    /// tag, and counts the packet.
    #[test]
    fn srtp_context_authenticates_and_decrypts() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;
        let mk =
            crate::test_material::bytes_for("srtp-srtp-context-authenticates-and-decrypts-mk", 16);
        let ms = vec![0x44u8; 14];
        let ssrc = 0xDEAD_BEEFu32;
        let plaintext = b"\x00\x01\x02\x03 decrypted media frame payload".to_vec();
        let packet = build_valid_srtp_packet(&mk, &ms, ssrc, 42, 0, &plaintext)?;

        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: mk,
            master_salt: ms,
            ssrc: None, // unpinned (as from --srtp-keys without ssrc=)
            media_addr: None,
            media_port: None,
        };
        let mut ctx = SrtpContext::new(vec![material], Box::new(AwsLcCryptoBackend));
        let out = ctx
            .decrypt(&packet, 12, ENDS)
            .ok_or("authenticated packet decrypts")?;
        assert_eq!(&out[..12], &packet[..12], "RTP header preserved");
        assert_eq!(
            &out[12..],
            &plaintext[..],
            "payload decrypted, tag stripped"
        );
        assert_eq!(ctx.decrypted_count, 1);
        Ok(())
    }

    /// SrtpContext holding only an unrelated key never yields plaintext.
    #[test]
    fn srtp_context_rejects_wrong_key() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;
        let packet = build_valid_srtp_packet(
            &crate::test_material::array_for::<16>("srtp-srtp-context-rejects-wrong-key-arg"),
            &crate::test_material::array_for::<14>("srtp-srtp-context-rejects-wrong-key-arg-2"),
            0xCAFE,
            7,
            0,
            b"payload",
        )?;
        // Context holds an unrelated key: auth tag must not verify ⇒ no plaintext.
        let wrong = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: crate::test_material::bytes_for(
                "srtp-srtp-context-rejects-wrong-key-master-key",
                16,
            ),
            master_salt: crate::test_material::bytes_for(
                "srtp-srtp-context-rejects-wrong-key-master-salt",
                14,
            ),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };
        let mut ctx = SrtpContext::new(vec![wrong], Box::new(AwsLcCryptoBackend));
        assert!(ctx.decrypt(&packet, 12, ENDS).is_none());
        assert_eq!(ctx.decrypted_count, 0);
        Ok(())
    }

    /// Keys ingested via add_sdes (with endpoint provenance) decrypt a
    /// matching packet.
    #[test]
    fn srtp_context_add_sdes_then_decrypts() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;
        // SDES inline key||salt for AES_CM_128_HMAC_SHA1_80.
        let mk = crate::test_material::bytes_for("srtp-srtp-context-add-sdes-then-decrypts-mk", 16);
        let ms = vec![0x02u8; 14];
        let mut combined = mk.clone();
        combined.extend_from_slice(&ms);
        let b64 = BASE64.encode(&combined);
        let sdp_crypto = SdpCrypto {
            tag: 1,
            suite: "AES_CM_128_HMAC_SHA1_80".to_string(),
            key_params: format!("inline:{b64}"),
        };

        let mut ctx = SrtpContext::new(Vec::new(), Box::new(AwsLcCryptoBackend));
        assert!(ctx.is_empty());
        let added = ctx.add_sdes(Some("10.0.0.5".into()), Some(40000), &[sdp_crypto]);
        assert_eq!(added, 1);
        assert_eq!(ctx.key_count(), 1);

        let packet = build_valid_srtp_packet(&mk, &ms, 0x1111_2222, 100, 0, b"hello srtp")?;
        let out = ctx.decrypt(&packet, 12, ENDS).ok_or("SDES key decrypts")?;
        assert_eq!(&out[12..], b"hello srtp");
        Ok(())
    }

    /// The addresses of a packet no offer named.
    const ENDS: [SocketAddr; 2] = [
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)), 4000),
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)), 4000),
    ];

    /// The `n`th of a row of distinct keys, as an offer names it.
    fn offered_key(n: usize) -> (Vec<u8>, SdpCrypto) {
        let mut key = n.to_be_bytes().repeat(4);
        key.truncate(30);
        let crypto = SdpCrypto {
            tag: 1,
            suite: "AES_CM_128_HMAC_SHA1_80".to_string(),
            key_params: format!("inline:{}", BASE64.encode(&key)),
        };
        (key, crypto)
    }

    /// Offer the keys `range`, each for a port of its own on 10.0.0.5.
    fn offer(ctx: &mut SrtpContext, range: std::ops::Range<usize>) {
        for n in range {
            ctx.add_sdes(
                Some("10.0.0.5".into()),
                u16::try_from(n % 60_000).ok(),
                &[offered_key(n).1],
            );
        }
    }

    /// An SRTP packet under the `n`th offered key.
    fn packet_under(n: usize, ssrc: u32, seq: u16) -> Result<Vec<u8>, TestError> {
        let key = offered_key(n).0;
        build_valid_srtp_packet(&key[..16], &key[16..], ssrc, seq, 0, b"media")
    }

    /// A backend that counts the HMACs asked of it.
    struct Counting(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl CryptoBackend for Counting {
        fn aes_gcm_decrypt(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            anyhow::bail!("not used")
        }
        fn aes_cbc_decrypt(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            anyhow::bail!("not used")
        }
        fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::analysis_crypto::AwsLcCryptoBackend.hmac_sha1(key, data)
        }
        fn hkdf_expand(
            &self,
            _: &[u8],
            _: &[u8],
            _: usize,
            _: crate::analysis_crypto::HashAlg,
        ) -> Result<Vec<u8>> {
            anyhow::bail!("not used")
        }
    }

    /// One key offered again and again, as each retransmitted and refreshed
    /// INVITE does, is one key.
    #[test]
    fn repeated_sdes_offers_do_not_grow_the_key_list() -> Result<(), TestError> {
        let mut ctx = SrtpContext::new(
            Vec::new(),
            Box::new(crate::analysis_crypto::AwsLcCryptoBackend),
        );
        for _ in 0..1000 {
            ctx.add_sdes(Some("10.0.0.5".into()), Some(40000), &[offered_key(1).1]);
        }
        assert_eq!(ctx.key_count(), 1, "one key, however often it is offered");
        assert!(
            ctx.decrypt(&packet_under(1, 7, 1)?, 12, ENDS).is_some(),
            "and it opens its packets"
        );
        Ok(())
    }

    /// Distinct offers past the limit drop the keys longest without use and
    /// count them. A key in use stays, whatever others offer.
    #[test]
    fn learned_srtp_keys_are_bounded_and_a_key_in_use_stays() -> Result<(), TestError> {
        let mut ctx = SrtpContext::new(
            Vec::new(),
            Box::new(crate::analysis_crypto::AwsLcCryptoBackend),
        );
        let past = 500;
        offer(&mut ctx, 0..MAX_LEARNED_SRTP_KEYS);
        assert!(
            ctx.decrypt(&packet_under(0, 7, 1)?, 12, ENDS).is_some(),
            "the call of the first key starts"
        );
        let dropped = InputLimit::SrtpKeys.counted_during(|| {
            offer(
                &mut ctx,
                MAX_LEARNED_SRTP_KEYS..MAX_LEARNED_SRTP_KEYS + past,
            );
        });
        assert_eq!(
            ctx.key_count(),
            MAX_LEARNED_SRTP_KEYS,
            "full, and no further"
        );
        assert_eq!(dropped, past as u64, "each key dropped is counted");
        assert!(
            ctx.decrypt(&packet_under(0, 7, 2)?, 12, ENDS).is_some(),
            "the key of a call in progress"
        );
        assert!(
            ctx.decrypt(&packet_under(1, 8, 1)?, 12, ENDS).is_none(),
            "the oldest key nothing used"
        );
        Ok(())
    }

    /// SECURITY. A key dropped before its call could begin is told apart from
    /// one of a call that ended: a flood of offers shows in the account of the
    /// capture, and the turnover of a busy site does not.
    #[test]
    fn a_key_dropped_before_its_call_began_is_reported() -> Result<(), TestError> {
        let mut ctx = SrtpContext::new(
            Vec::new(),
            Box::new(crate::analysis_crypto::AwsLcCryptoBackend),
        );
        offer(&mut ctx, 0..MAX_LEARNED_SRTP_KEYS);
        let at = |ctx: &mut SrtpContext, n: usize, now: Instant| {
            let cryptos = [offered_key(MAX_LEARNED_SRTP_KEYS + n).1];
            InputLimit::SrtpKeysUnused.counted_during(|| {
                ctx.add_sdes_at(None, None, &cryptos, &mut 1, now);
            })
        };
        let now = Instant::now();
        assert_eq!(at(&mut ctx, 0, now), 1, "its call may be ringing");
        assert_eq!(
            at(&mut ctx, 1, now + KEY_SETUP_TIME),
            0,
            "unused for longer than a call rings"
        );
        // Key 2 is the oldest now. Its call begins and it goes to the end.
        assert!(
            ctx.decrypt(&packet_under(2, 7, 1)?, 12, ENDS).is_some(),
            "the call of key 2 begins"
        );
        let used = ctx.learned.iter().last().map(|(_, key)| key.opened);
        assert_eq!(used, Some(true), "the key is known to be used");
        assert!(
            InputLimit::SrtpKeysUnused.missing(1).is_some(),
            "the account of the capture says it"
        );
        Ok(())
    }

    /// Half of a site speaks plain RTP and the key list is full. The first
    /// packet of a call behind a NAT still opens, whichever key is its own, and
    /// so does the first one under a key offered later.
    #[test]
    fn plain_rtp_does_not_spend_the_tries_of_a_new_stream() -> Result<(), TestError> {
        let tries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut ctx = SrtpContext::new(Vec::new(), Box::new(Counting(tries.clone())));
        offer(&mut ctx, 0..MAX_LEARNED_SRTP_KEYS);
        let (streams, packets) = (4_u32, 1000_u16);
        for seq in 1..=packets {
            for ssrc in 0..streams {
                let mut plain = vec![0x80, 0];
                plain.extend_from_slice(&seq.to_be_bytes());
                plain.extend_from_slice(&u32::from(seq).to_be_bytes());
                plain.extend_from_slice(&ssrc.to_be_bytes());
                plain.resize(172, 0xd5);
                assert!(
                    ctx.decrypt(&plain, 12, ENDS).is_none(),
                    "plain RTP opens under no key"
                );
            }
        }
        let spent = tries.load(std::sync::atomic::Ordering::Relaxed);
        let whole_walks = streams as usize * MAX_LEARNED_SRTP_KEYS;
        let again = streams as usize * usize::from(packets) * KEY_RETRIES_PER_PACKET;
        assert!(
            spent <= whole_walks + again,
            "{spent} HMACs, and one walk for each stream is {whole_walks}"
        );

        for (n, ssrc) in [(1, 100), (MAX_LEARNED_SRTP_KEYS / 2, 101)] {
            assert!(
                ctx.decrypt(&packet_under(n, ssrc, 1)?, 12, ENDS).is_some(),
                "the first packet under key {n}"
            );
        }
        offer(&mut ctx, MAX_LEARNED_SRTP_KEYS..MAX_LEARNED_SRTP_KEYS + 1);
        assert!(
            ctx.decrypt(&packet_under(MAX_LEARNED_SRTP_KEYS, 101, 2)?, 12, ENDS)
                .is_some(),
            "the first packet after a new offer in the same stream"
        );
        Ok(())
    }

    /// A stream whose first packet was damaged is opened by a later one, and a
    /// stream that began before its offer by the first one after it.
    #[test]
    fn a_stream_that_no_key_opened_is_tried_again() -> Result<(), TestError> {
        let mut ctx = SrtpContext::new(
            Vec::new(),
            Box::new(crate::analysis_crypto::AwsLcCryptoBackend),
        );
        let held = 100;
        offer(&mut ctx, 0..held);
        let mut damaged = packet_under(1, 7, 1)?;
        damaged[12] ^= 1;
        assert!(
            ctx.decrypt(&damaged, 12, ENDS).is_none(),
            "a damaged packet opens under no key"
        );
        let whole = packet_under(1, 7, 2)?;
        assert!(
            (0..=held / KEY_RETRIES_PER_PACKET).any(|_| ctx.decrypt(&whole, 12, ENDS).is_some()),
            "one more pass over the keys opens the stream"
        );

        let early = packet_under(held, 8, 1)?;
        assert!(
            ctx.decrypt(&early, 12, ENDS).is_none(),
            "its key is not offered yet"
        );
        offer(&mut ctx, held..held + 1);
        assert!(
            ctx.decrypt(&early, 12, ENDS).is_some(),
            "a key learned since is tried at once"
        );
        Ok(())
    }

    /// A stream that tried every key goes through the ones learned since, and
    /// not through all of them again, when the account runs out on the way.
    #[test]
    fn a_walk_that_ended_does_not_begin_again() -> Result<(), TestError> {
        let tries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut ctx = SrtpContext::new(Vec::new(), Box::new(Counting(tries.clone())));
        let (held, since) = (2000, 100);
        offer(&mut ctx, 0..held);
        let stray = packet_under(held + since, 9, 1)?;
        assert!(
            ctx.decrypt(&stray, 12, ENDS).is_none(),
            "no held key opens it"
        );
        offer(&mut ctx, held..held + since);
        ctx.trials = 0;
        let before = tries.load(std::sync::atomic::Ordering::Relaxed);
        let packets = 100;
        for _ in 0..packets {
            assert!(
                ctx.decrypt(&stray, 12, ENDS).is_none(),
                "no held key opens it"
            );
        }
        let spent = tries.load(std::sync::atomic::Ordering::Relaxed) - before;
        assert!(
            spent <= since + packets * KEY_RETRIES_PER_PACKET,
            "{spent} HMACs for {since} new keys and {packets} packets"
        );
        assert!(ctx.trials > 0, "what is left goes to other streams");
        Ok(())
    }

    /// Keys nothing used for the release time go, without counting as a drop,
    /// and not a second before it.
    #[test]
    fn idle_srtp_keys_are_released() {
        let mut ctx = SrtpContext::new(
            Vec::new(),
            Box::new(crate::analysis_crypto::AwsLcCryptoBackend),
        );
        offer(&mut ctx, 0..10);
        let now = Instant::now();
        let dropped = InputLimit::SrtpKeys.counted_during(|| {
            ctx.release_idle(now + KEY_IDLE_RELEASE - Duration::from_secs(60));
            assert_eq!(ctx.key_count(), 10, "each may still be in use");
            ctx.release_idle(now + KEY_IDLE_RELEASE);
        });
        assert_eq!(ctx.key_count(), 0, "all were idle that long");
        assert!(ctx.by_age.is_empty(), "nothing is left to walk");
        assert_eq!(dropped, 0, "a release reaches no limit");
    }

    /// Packets no key opens stop costing a try of every held key, and a call
    /// whose media comes from the address its offer names is still opened by
    /// its first packet. What a call lost before its key was tried is counted.
    #[test]
    fn srtp_key_trials_are_bounded_per_packet() -> Result<(), TestError> {
        let tries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut ctx = SrtpContext::new(Vec::new(), Box::new(Counting(tries.clone())));
        let held = 2000;
        offer(&mut ctx, 0..held);
        // What a flood of unopenable packets leaves of the reserve.
        ctx.trials = 0;
        let stray = packet_under(held + 1, 9, 1)?;
        let packets = 100;
        for _ in 0..packets {
            assert!(
                ctx.decrypt(&stray, 12, ENDS).is_none(),
                "no held key opens it"
            );
        }
        let spent = tries.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            spent <= packets * KEY_TRIALS_PER_PACKET,
            "{spent} HMACs for {packets} packets"
        );

        let named = SocketAddr::new("10.0.0.5".parse()?, 1234);
        assert!(
            ctx.decrypt(&packet_under(1234, 10, 1)?, 12, [named, ENDS[1]])
                .is_some(),
            "the key offered for this packet's source"
        );
        let elsewhere = packet_under(77, 11, 1)?;
        ctx.trials = 0;
        let mut waited = None;
        let late = InputLimit::SrtpKeyTries.counted_during(|| {
            waited = (0..=held / KEY_TRIALS_PER_PACKET)
                .position(|_| ctx.decrypt(&elsewhere, 12, ENDS).is_some());
        });
        let waited =
            waited.ok_or("media from another address is opened within one pass over the keys")?;
        assert!(waited > 0, "the tries of one packet do not reach the key");
        assert_eq!(late, waited as u64, "each packet that waited is counted");
        Ok(())
    }

    /// While the reserve lasts, the first packet of a call opens however many
    /// keys are held.
    #[test]
    fn a_packet_from_an_address_no_offer_names_opens_at_once() -> Result<(), TestError> {
        let mut ctx = SrtpContext::new(
            Vec::new(),
            Box::new(crate::analysis_crypto::AwsLcCryptoBackend),
        );
        offer(&mut ctx, 0..2000);
        assert!(
            ctx.decrypt(&packet_under(77, 11, 1)?, 12, ENDS).is_some(),
            "the reserve covers a try of every held key"
        );
        Ok(())
    }

    /// verify_roc returns the ROC that authenticated each packet across a
    /// sequence wrap, and None for a forged tag.
    #[test]
    fn verify_roc_returns_authenticating_roc() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;
        let mk =
            crate::test_material::bytes_for("srtp-verify-roc-returns-authenticating-roc-mk", 16);
        let ms = vec![0x44u8; 14];
        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: mk.clone(),
            master_salt: ms.clone(),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };
        let crypto = AwsLcCryptoBackend;
        let mut tr = SrtpRocTracker::new();
        // First packet for the SSRC authenticates at ROC 0.
        let p0 = build_valid_srtp_packet(&mk, &ms, 0xABCD, 65000, 0, b"a")?;
        assert_eq!(tr.verify_roc(&p0, &material, &crypto)?, Some(0));
        // After a sequence wrap, it authenticates at ROC 1.
        let p1 = build_valid_srtp_packet(&mk, &ms, 0xABCD, 5, 1, b"b")?;
        assert_eq!(tr.verify_roc(&p1, &material, &crypto)?, Some(1));
        // A forged tag yields None (state untouched).
        let mut bad = p1.clone();
        *bad.last_mut().ok_or("last_mut() returned None")? ^= 0xFF;
        assert_eq!(tr.verify_roc(&bad, &material, &crypto)?, None);
        Ok(())
    }

    /// A packet with no room for header + tag errors instead of slicing
    /// out of bounds.
    #[test]
    fn decrypt_srtp_payload_rejects_short_packet() -> Result<(), TestError> {
        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80, // tag_len = 10
            master_key: crate::test_material::bytes_for(
                "srtp-decrypt-srtp-payload-rejects-short-packet-master-key",
                16,
            ),
            master_salt: crate::test_material::bytes_for(
                "srtp-decrypt-srtp-payload-rejects-short-packet-master-salt",
                14,
            ),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };
        // 12-byte header + 10-byte tag region = 22; a 20-byte packet leaves no
        // room for header+tag and must error rather than panic-slice.
        let packet = vec![0x80u8; 20];
        assert!(decrypt_srtp_payload(&packet, 12, &material, 0).is_err());
        Ok(())
    }

    /// A correctly computed tag verifies, and flipping the tag's last byte
    /// makes verification fail.
    #[test]
    fn verify_auth_tag_with_known_key() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let key = crate::test_material::bytes_for("srtp-verify-auth-tag-with-known-key-key", 16);
        let salt = crate::test_material::bytes_for("srtp-verify-auth-tag-with-known-key-salt", 14);
        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: key.clone(),
            master_salt: salt.clone(),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };

        let crypto = AwsLcCryptoBackend;

        // Build a fake SRTP packet: 12-byte RTP header + 8 bytes payload + 10-byte auth tag
        let mut packet = vec![0x80, 0x00]; // V=2, PT=0
        packet.extend_from_slice(&[0x00, 0x01]); // seq=1
        packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // timestamp
        packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // SSRC
        packet.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE]); // payload

        // Derive the session auth key the same way verify_srtp_auth_tag does
        let session_auth_key = derive_session_key(&key, &salt, SRTP_LABEL_AUTH, SRTP_AUTH_KEY_LEN)?;

        // Compute the correct auth tag using the derived session auth key
        let auth_portion = packet.clone();
        let mut hmac_input = auth_portion.clone();
        hmac_input.extend_from_slice(&0u32.to_be_bytes()); // ROC=0
        let full_tag = crypto.hmac_sha1(&session_auth_key, &hmac_input)?;
        let auth_tag = &full_tag[..10];

        // Append auth tag to packet
        packet.extend_from_slice(auth_tag);

        let result = verify_srtp_auth_tag(&packet, &material, &crypto)?;
        assert!(result, "Auth tag should verify with correct key");

        // Tamper a single tag byte: the (constant-time) comparison must still
        // reject it. Flipping the last byte exercises the full-length compare
        // path rather than an early mismatch.
        let mut tampered = packet.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let bad = verify_srtp_auth_tag(&tampered, &material, &crypto)?;
        assert!(!bad, "a tampered auth tag must not verify");
        Ok(())
    }

    /// A tag computed under a different master key does not verify.
    #[test]
    fn verify_auth_tag_wrong_key_fails() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let key = crate::test_material::bytes_for("srtp-verify-auth-tag-wrong-key-fails-key", 16);
        let wrong_key =
            crate::test_material::bytes_for("srtp-verify-auth-tag-wrong-key-fails-wrong-key", 16);
        let salt = crate::test_material::bytes_for("srtp-verify-auth-tag-wrong-key-fails-salt", 14);
        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: wrong_key,
            master_salt: salt.clone(),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };

        let crypto = AwsLcCryptoBackend;

        // Build packet with auth tag computed using the correct key's derived session auth key
        let mut packet = vec![
            0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        ];
        packet.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let session_auth_key = derive_session_key(&key, &salt, SRTP_LABEL_AUTH, SRTP_AUTH_KEY_LEN)?;
        let mut hmac_input = packet.clone();
        hmac_input.extend_from_slice(&0u32.to_be_bytes());
        let full_tag = crypto.hmac_sha1(&session_auth_key, &hmac_input)?;
        packet.extend_from_slice(&full_tag[..10]);

        let result = verify_srtp_auth_tag(&packet, &material, &crypto)?;
        assert!(!result, "Auth tag should fail with wrong key");
        Ok(())
    }

    /// estimate_roc keeps, advances, or rewinds the epoch correctly for
    /// in-order, wrapped, and late packets.
    #[test]
    fn estimate_roc_handles_wrap_and_reorder() -> Result<(), TestError> {
        // No state advance yet: within the first epoch, ROC stays 0.
        assert_eq!(estimate_roc(0, 100, 200), 0);
        // Sequence wrapped (high s_l, low seq) ⇒ next epoch.
        assert_eq!(estimate_roc(0, 65000, 200), 1);
        // Old packet arriving after a wrap (low s_l, high seq) ⇒ previous epoch.
        assert_eq!(estimate_roc(1, 100, 65000), 0);
        // Normal advance in a high epoch, no wrap.
        assert_eq!(estimate_roc(5, 40000, 41000), 5);
        Ok(())
    }

    /// The tracker follows a live rollover: verifies across the wrap,
    /// rejects stale-ROC tags, and rejects tampered tags.
    #[test]
    fn roc_tracker_follows_sequence_rollover() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let key =
            crate::test_material::bytes_for("srtp-roc-tracker-follows-sequence-rollover-key", 16);
        let salt =
            crate::test_material::bytes_for("srtp-roc-tracker-follows-sequence-rollover-salt", 14);
        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: key.clone(),
            master_salt: salt.clone(),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };
        let crypto = AwsLcCryptoBackend;
        let session_auth_key = derive_session_key(&key, &salt, SRTP_LABEL_AUTH, SRTP_AUTH_KEY_LEN)?;

        // Build an SRTP packet with a valid 80-bit tag for the given seq/ROC.
        let build = |seq: u16, ssrc: u32, roc: u32| -> Result<Vec<u8>, TestError> {
            let mut p = vec![0x80, 0x00];
            p.extend_from_slice(&seq.to_be_bytes());
            p.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // timestamp
            p.extend_from_slice(&ssrc.to_be_bytes());
            p.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // payload
            let mut hmac_input = p.clone();
            hmac_input.extend_from_slice(&roc.to_be_bytes());
            let full = crypto.hmac_sha1(&session_auth_key, &hmac_input)?;
            p.extend_from_slice(&full[..10]);
            Ok(p)
        };

        let mut tr = SrtpRocTracker::new();
        let ssrc = 0x1234_5678;
        // First packet near the top of epoch 0.
        assert!(tr.verify(&build(65000, ssrc, 0)?, &material, &crypto)?);
        // Sequence wraps → tracker must advance to ROC 1 and still verify.
        assert!(tr.verify(&build(200, ssrc, 1)?, &material, &crypto)?);
        // Continue in epoch 1.
        assert!(tr.verify(&build(300, ssrc, 1)?, &material, &crypto)?);
        // A tag computed with the wrong (stale) ROC must be rejected.
        assert!(!tr.verify(&build(400, ssrc, 0)?, &material, &crypto)?);
        // A tampered tag must be rejected.
        let mut bad = build(500, ssrc, 1)?;
        *bad.last_mut().ok_or("last_mut() returned None")? ^= 0xFF;
        assert!(!tr.verify(&bad, &material, &crypto)?);
        Ok(())
    }

    /// Cipher, auth, and salt labels each derive distinct session keys.
    #[test]
    fn derive_session_key_produces_different_keys_per_label() -> Result<(), TestError> {
        let master_key = crate::test_material::bytes_for(
            "srtp-derive-session-key-produces-different-keys-per-label-master-key",
            16,
        );
        let master_salt = crate::test_material::bytes_for(
            "srtp-derive-session-key-produces-different-keys-per-label-master-salt",
            14,
        );

        let cipher_key = derive_session_key(&master_key, &master_salt, 0x00, 16)?;
        let auth_key = derive_session_key(&master_key, &master_salt, SRTP_LABEL_AUTH, 20)?;
        let salt_key = derive_session_key(&master_key, &master_salt, 0x02, 14)?;

        // Each label must produce a different key
        assert_ne!(
            cipher_key,
            auth_key[..16],
            "cipher and auth keys must differ"
        );
        assert_ne!(
            cipher_key,
            salt_key[..14],
            "cipher and salt keys must differ"
        );
        assert_ne!(
            &auth_key[..14],
            salt_key.as_slice(),
            "auth and salt keys must differ"
        );
        Ok(())
    }

    /// A 10-byte input (shorter than header + tag) errors out of
    /// verification.
    #[test]
    fn verify_auth_tag_packet_too_short() -> Result<(), TestError> {
        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: crate::test_material::bytes_for(
                "srtp-verify-auth-tag-packet-too-short-master-key",
                16,
            ),
            master_salt: crate::test_material::bytes_for(
                "srtp-verify-auth-tag-packet-too-short-master-salt",
                14,
            ),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };

        let stub = crate::analysis_crypto::StubCryptoBackend;
        let result = verify_srtp_auth_tag(&[0u8; 10], &material, &stub);
        assert!(result.is_err(), "Too-short packet should error");
        Ok(())
    }

    /// The derived session auth key differs from the master key itself.
    #[test]
    fn derive_session_key_not_equal_to_master_key() -> Result<(), TestError> {
        let master_key = crate::test_material::bytes_for(
            "srtp-derive-session-key-not-equal-to-master-key-master-key",
            16,
        );
        let master_salt = crate::test_material::bytes_for(
            "srtp-derive-session-key-not-equal-to-master-key-master-salt",
            14,
        );

        // Derive auth key (label 0x01) and verify it differs from the master key
        let auth_key = derive_session_key(&master_key, &master_salt, SRTP_LABEL_AUTH, 20)?;

        assert_ne!(
            &auth_key[..16],
            master_key.as_slice(),
            "Derived session auth key must differ from master key"
        );
        Ok(())
    }

    /// Equal-length derivations under labels 0x00/0x01/0x02 are pairwise
    /// distinct.
    #[test]
    fn derive_different_labels_produce_different_keys() -> Result<(), TestError> {
        let master_key = crate::test_material::bytes_for(
            "srtp-derive-different-labels-produce-different-keys-master-key",
            16,
        );
        let master_salt = crate::test_material::bytes_for(
            "srtp-derive-different-labels-produce-different-keys-master-salt",
            14,
        );

        let cipher_key = derive_session_key(&master_key, &master_salt, 0x00, 20)?;
        let auth_key = derive_session_key(&master_key, &master_salt, 0x01, 20)?;
        let salt_key = derive_session_key(&master_key, &master_salt, 0x02, 20)?;

        assert_ne!(
            cipher_key, auth_key,
            "label 0x00 and 0x01 must produce different keys"
        );
        assert_ne!(
            cipher_key, salt_key,
            "label 0x00 and 0x02 must produce different keys"
        );
        assert_ne!(
            auth_key, salt_key,
            "label 0x01 and 0x02 must produce different keys"
        );
        Ok(())
    }

    /// A tag computed with the KDF-derived session auth key verifies
    /// end-to-end through verify_srtp_auth_tag.
    #[test]
    fn verify_auth_tag_with_derived_key() -> Result<(), TestError> {
        use crate::analysis_crypto::{AwsLcCryptoBackend, CryptoBackend};

        let crypto = AwsLcCryptoBackend;
        let key = crate::test_material::bytes_for("srtp-verify-auth-tag-with-derived-key-key", 16);
        let salt =
            crate::test_material::bytes_for("srtp-verify-auth-tag-with-derived-key-salt", 14);
        let material = SrtpKeyMaterial {
            tag: 1,
            suite: SrtpSuite::AesCm128HmacSha1_80,
            master_key: key.clone(),
            master_salt: salt.clone(),
            ssrc: None,
            media_addr: None,
            media_port: None,
        };

        // Build a minimal RTP packet: 12-byte header + 4-byte payload
        let mut packet = vec![0x80, 0x00]; // V=2, PT=0
        packet.extend_from_slice(&[0x00, 0x42]); // seq=66
        packet.extend_from_slice(&[0x00, 0x00, 0x10, 0x00]); // timestamp
        packet.extend_from_slice(&[0x00, 0x00, 0xAB, 0xCD]); // SSRC
        packet.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]); // payload

        // Derive the session auth key and compute the correct tag
        let session_auth_key = derive_session_key(&key, &salt, SRTP_LABEL_AUTH, SRTP_AUTH_KEY_LEN)?;

        let mut hmac_input = packet.clone();
        hmac_input.extend_from_slice(&0u32.to_be_bytes()); // ROC=0
        let full_tag = crypto.hmac_sha1(&session_auth_key, &hmac_input)?;
        let auth_tag = &full_tag[..10]; // 80-bit tag

        // Append auth tag to make a complete SRTP packet
        packet.extend_from_slice(auth_tag);

        let result = verify_srtp_auth_tag(&packet, &material, &crypto)?;
        assert!(
            result,
            "Auth tag computed with derived session key should verify"
        );
        Ok(())
    }

    /// A key file line that does not parse is reported by file, line number
    /// and the field that failed, and the error never carries the key or
    /// salt it held (CAP-1).
    #[test]
    fn a_bad_key_line_names_its_place_and_field_but_not_its_material() -> Result<(), TestError> {
        // Each line holds a value no message may repeat, and the field the
        // message must name.
        let valid_key = "YUJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0";
        let cases = [
            (
                "ssrc=1 key=KEYSECRETnotbase64!!".to_string(),
                "KEYSECRETnotbase64",
                "key",
            ),
            (
                format!("ssrc=1 key={valid_key} salt=SALTSECRETnotbase64!!"),
                "SALTSECRETnotbase64",
                "salt",
            ),
            // Valid base64, too short for the suite: the material is the key.
            (
                "ssrc=1 key=U0hPUlRLRVlTRUNSRVQ=".to_string(),
                "U0hPUlRLRVlTRUNSRVQ",
                "material",
            ),
        ];
        for (line, secret, field) in cases {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("srtp.keys");
            crate::test_utils::write_private(&path, format!("# keys\n{line}\n"))?;
            let err = parse_srtp_key_file(&path)
                .err()
                .ok_or("a malformed line must be refused")?;
            let text = format!("{err:#}");
            assert!(
                !text.contains(secret),
                "the error repeats key material: {text}"
            );
            assert!(
                !text.contains(valid_key),
                "the error repeats the line's key: {text}"
            );
            assert!(
                text.contains(&format!("{}:2", path.display())),
                "the error names the file and line 2: {text}"
            );
            assert!(
                text.contains(field),
                "the error names the field `{field}`: {text}"
            );
            assert!(
                !text.contains("Invalid symbol"),
                "the decoder's message names a character of the key: {text}"
            );
        }
        Ok(())
    }

    /// An SDES `a=crypto` key that does not parse is refused without
    /// repeating the key from the SDP (CAP-1).
    #[test]
    fn a_bad_sdes_key_is_refused_without_its_material() -> Result<(), TestError> {
        let cases = [
            ("notinline:SDESSECRETvalue", "SDESSECRETvalue", "inline:"),
            (
                "inline:SDESSECRETnotbase64!!",
                "SDESSECRETnotbase64",
                "base64",
            ),
        ];
        for (key_params, secret, names) in cases {
            let crypto = crate::sip::sdp::SdpCrypto {
                tag: 1,
                suite: "AES_CM_128_HMAC_SHA1_80".to_string(),
                key_params: key_params.to_string(),
            };
            let err = extract_srtp_keys(&crypto)
                .err()
                .ok_or("a malformed key must be refused")?;
            let text = format!("{err:#}");
            assert!(
                !text.contains(secret),
                "the error repeats the SDES key: {text}"
            );
            assert!(
                !text.contains("Invalid symbol"),
                "the error names a key character: {text}"
            );
            assert!(
                text.contains(names),
                "the error says what is wrong (`{names}`): {text}"
            );
        }
        Ok(())
    }
}
