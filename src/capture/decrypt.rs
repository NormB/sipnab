// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! TLS session decryption engine.
//!
//! Manages TLS session state and decrypts ApplicationData records using
//! secrets from an SSLKEYLOGFILE. Currently supports TLS 1.3 traffic
//! secrets (the keylog already provides derived per-direction secrets,
//! so only HKDF-Expand-Label is needed to derive key + IV).
//!
//! TLS 1.2 with `CLIENT_RANDOM` is supported via `tls12_prf()` and
//! `derive_tls12_keys()` — requires observing the ServerHello on the wire.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{Context, Result};
use indexmap::{IndexMap, IndexSet};

use super::tls::{KeyLogEntry, TlsContentType, TlsRecord, parse_keylog_file};
use super::tls_account::{OpenedRecord, UnreadRecords};
use crate::analysis_crypto::rsa_key::RsaKey;
use crate::analysis_crypto::{CryptoBackend, HashAlg, digest, hmac_hash};
use crate::lru::LruMap;

/// The `--tls-key` private key and the TLS 1.2 handshakes it is waiting on.
struct RsaHandshakes {
    /// The server's RSA private key.
    key: RsaKey,
    /// The handshake in progress on each connection, oldest first, at most
    /// [`MAX_PENDING_HANDSHAKE_CONNS`].
    connections: IndexMap<(SocketAddr, SocketAddr), RsaHandshake>,
}

/// One TLS 1.2 handshake, from its ClientHello to its ClientKeyExchange.
///
/// The two randoms and the RSA-encrypted pre-master secret give the master
/// secret of [RFC 5246 section 8.1](https://www.rfc-editor.org/rfc/rfc5246.html#section-8.1).
/// Extended Master Secret, which OpenSSL 3 negotiates by default, takes a hash
/// of the handshake messages in place of the randoms
/// ([RFC 7627 section 4](https://www.rfc-editor.org/rfc/rfc7627.html#section-4)),
/// so the messages are kept until the one that ends the hash.
#[derive(Default)]
struct RsaHandshake {
    /// Every handshake message so far, both directions, in wire order.
    messages: Vec<u8>,
    /// Where in `messages` the first message not read yet begins.
    read: usize,
    /// `client_random` of the ClientHello.
    client_random: Option<[u8; 32]>,
    /// What the ServerHello answered.
    server: Option<HandshakeInfo>,
}

/// Most handshake bytes kept for one connection. Two certificate chains fit
/// many times over; past it the connection is given up.
const MAX_RSA_HANDSHAKE_BYTES: usize = 256 * 1024;

impl RsaHandshake {
    /// Add one Handshake record and read the messages it completes.
    ///
    /// # Returns
    ///
    /// The RSA-encrypted pre-master secret and the length of the messages up
    /// to and including the ClientKeyExchange that carried it, once that
    /// message is complete.
    fn add(&mut self, payload: &[u8]) -> Option<(Vec<u8>, usize)> {
        self.messages.extend_from_slice(payload);
        while let Some(header) = self.messages.get(self.read..self.read + 4) {
            let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
            let end = self.read + 4 + length;
            let message = self.messages.get(self.read..end)?;
            match message[0] {
                1 => self.client_random = parse_client_hello_random(message),
                2 => self.server = parse_server_hello(message),
                16 => return parse_client_key_exchange_rsa(message).map(|ct| (ct.to_vec(), end)),
                _ => {}
            }
            self.read = end;
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Cipher suite identification
// ---------------------------------------------------------------------------

/// Supported cipher suites for record-layer decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CipherSuite {
    /// TLS_AES_128_GCM_SHA256 (0x1301) — TLS 1.3 / 1.2.
    Aes128Gcm,
    /// TLS_AES_256_GCM_SHA384 (0x1302) — TLS 1.3 / 1.2.
    Aes256Gcm,
    /// TLS_RSA_WITH_AES_128_CBC_SHA (0x002F) — TLS 1.2 CBC.
    Aes128CbcSha,
    /// TLS_RSA_WITH_AES_256_CBC_SHA256 (0x003D) — TLS 1.2 CBC.
    Aes256CbcSha256,
}

impl CipherSuite {
    /// Key length in bytes for this cipher suite.
    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128CbcSha => 16,
            Self::Aes256Gcm | Self::Aes256CbcSha256 => 32,
        }
    }

    /// IV (nonce) length in bytes — the full TLS 1.3 per-record nonce width.
    fn iv_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 12,
            Self::Aes128CbcSha => 16,
            Self::Aes256CbcSha256 => 16,
        }
    }

    /// Fixed (implicit) IV length carried in the TLS 1.2 key block. For GCM this
    /// is the 4-byte salt (RFC 5288); the remaining 8 nonce bytes are the
    /// explicit per-record nonce. CBC uses a full 16-byte IV.
    fn tls12_fixed_iv_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 4,
            Self::Aes128CbcSha | Self::Aes256CbcSha256 => 16,
        }
    }

    /// MAC key length in bytes (only relevant for CBC cipher suites).
    fn mac_key_len(self) -> usize {
        match self {
            Self::Aes128CbcSha => 20,               // SHA-1 = 20 bytes
            Self::Aes256CbcSha256 => 32,            // SHA-256 = 32 bytes
            Self::Aes128Gcm | Self::Aes256Gcm => 0, // GCM uses AEAD, no separate MAC
        }
    }

    /// Whether this is a CBC (non-AEAD) cipher suite.
    fn is_cbc(self) -> bool {
        matches!(self, Self::Aes128CbcSha | Self::Aes256CbcSha256)
    }

    /// The hash this suite derives its key material under.
    ///
    /// TLS names it in the suite itself, and every derivation for the suite —
    /// the TLS 1.3 HKDF-Expand-Label and the TLS 1.2 PRF alike — must use it.
    /// Deriving under any other hash is not an approximation: it produces key
    /// material that decrypts nothing, and does so without an error.
    fn hash(self) -> HashAlg {
        match self {
            // ..._SHA384
            Self::Aes256Gcm => HashAlg::Sha384,
            // ..._SHA256, and the TLS 1.2 default PRF for the SHA-1 suites
            // (RFC 5246 §5: suites that predate the negotiated-PRF rule use
            // P_SHA256, not P_SHA1).
            Self::Aes128Gcm | Self::Aes128CbcSha | Self::Aes256CbcSha256 => HashAlg::Sha256,
        }
    }

    /// Whether sipnab opens records sealed under the suite with this code
    /// point: it knows the suite, and the suite authenticates its records.
    fn opens(code: u16) -> bool {
        Self::from_code_point(code).is_some_and(|suite| !suite.is_cbc())
    }

    /// Try to identify a cipher suite from the TLS cipher suite code point.
    ///
    /// Only the record-layer cipher matters here — sipnab decrypts, it does not
    /// perform a handshake — so suites that differ only in key exchange or
    /// signature (RSA vs ECDHE vs DHE, RSA vs ECDSA) collapse onto the same
    /// entry. What must be right is the AEAD and the hash.
    ///
    /// The static-RSA suites below were once the whole table, which meant the
    /// suites that deployments actually negotiate were all unidentified: a
    /// TLS 1.2 ServerHello offering `ECDHE-RSA-AES256-GCM-SHA384` (0xC030,
    /// OpenSSL's default) returned `None`, so no session was built from a
    /// `CLIENT_RANDOM` keylog entry and the capture stayed opaque.
    fn from_code_point(code: u16) -> Option<Self> {
        match code {
            // TLS 1.3
            0x1301 => Some(Self::Aes128Gcm), // TLS_AES_128_GCM_SHA256
            0x1302 => Some(Self::Aes256Gcm), // TLS_AES_256_GCM_SHA384

            // TLS 1.2, ECDHE — what a modern deployment negotiates
            0xC02B => Some(Self::Aes128Gcm), // ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC02C => Some(Self::Aes256Gcm), // ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xC02F => Some(Self::Aes128Gcm), // ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xC030 => Some(Self::Aes256Gcm), // ECDHE_RSA_WITH_AES_256_GCM_SHA384

            // TLS 1.2, DHE
            0x009E => Some(Self::Aes128Gcm), // DHE_RSA_WITH_AES_128_GCM_SHA256
            0x009F => Some(Self::Aes256Gcm), // DHE_RSA_WITH_AES_256_GCM_SHA384

            // TLS 1.2, static RSA
            0x009C => Some(Self::Aes128Gcm), // TLS_RSA_WITH_AES_128_GCM_SHA256
            0x009D => Some(Self::Aes256Gcm), // TLS_RSA_WITH_AES_256_GCM_SHA384

            // CBC. Parsed so the gate in `try_decrypt_with_session` can refuse
            // them by name; sipnab does not verify the record MAC, so it will
            // not emit unauthenticated plaintext.
            0x002F => Some(Self::Aes128CbcSha), // TLS_RSA_WITH_AES_128_CBC_SHA
            0x003C => Some(Self::Aes128CbcSha), // TLS_RSA_WITH_AES_128_CBC_SHA256
            0x003D => Some(Self::Aes256CbcSha256), // TLS_RSA_WITH_AES_256_CBC_SHA256
            0x0035 => Some(Self::Aes256CbcSha256), // TLS_RSA_WITH_AES_256_CBC_SHA
            0xC013 => Some(Self::Aes128CbcSha), // ECDHE_RSA_WITH_AES_128_CBC_SHA
            0xC014 => Some(Self::Aes256CbcSha256), // ECDHE_RSA_WITH_AES_256_CBC_SHA

            // ChaCha20-Poly1305 (0x1303, 0xCCA8, 0xCCA9) is deliberately absent:
            // the backend implements AES-GCM and AES-CBC only, so claiming the
            // suite would mean deriving key material for an AEAD that cannot be
            // opened. `None` here is reported by the caller as an unsupported
            // suite, naming the code point.
            _ => None,
        }
    }
}

impl std::fmt::Display for CipherSuite {
    /// Write the IANA cipher-suite name (e.g. `TLS_AES_128_GCM_SHA256`) for logs.
    ///
    /// # Side effects
    ///
    /// Writes to the formatter `f`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aes128Gcm => write!(f, "TLS_AES_128_GCM_SHA256"),
            Self::Aes256Gcm => write!(f, "TLS_AES_256_GCM_SHA384"),
            Self::Aes128CbcSha => write!(f, "TLS_RSA_WITH_AES_128_CBC_SHA"),
            Self::Aes256CbcSha256 => write!(f, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
        }
    }
}

// ---------------------------------------------------------------------------
// Session key types
// ---------------------------------------------------------------------------

/// Lookup key for a TLS session: the 32-byte client_random from the ClientHello.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TlsSessionKey {
    /// The 32-byte ClientHello `client_random` identifying the session.
    client_random: [u8; 32],
}

/// Which sessions a connection is likely to use, tried before any other.
///
/// Hellos are not authenticated: anyone who can put packets before the capture
/// can send one. So a hello never hides the session that opened a record here,
/// and one that contradicts another hides nothing at all.
#[derive(Clone, Default)]
struct KnownSession {
    /// The session that opened the connection's last record.
    opened: Option<TlsSessionKey>,
    /// The session whose two hellos were seen since then.
    hello: Option<TlsSessionKey>,
    /// How many more records may fail to open before other sessions are tried.
    ///
    /// In TLS 1.3 the rest of the handshake travels as ApplicationData under
    /// keys that open nothing else. Each such record used to be tried under
    /// every session, which spent the run's lock-on budget on records nothing
    /// opens.
    flight_left: u8,
}

impl KnownSession {
    /// Note the two hellos of session `key`. `flight` says that handshake
    /// records follow that no session opens, and that nothing seen on the
    /// connection speaks for another session.
    fn note_hello(&mut self, key: TlsSessionKey, flight: bool) {
        match &self.hello {
            // Said again, by a HelloRetryRequest or by a repeated packet. The
            // count goes on, or repeating it would hide a connection forever.
            Some(known) if *known == key => return,
            Some(_) => self.flight_left = 0,
            None => self.flight_left = if flight { HELLO_FLIGHT_RECORDS } else { 0 },
        }
        self.hello = Some(key);
    }

    /// Note that session `key` opened a record. That settles which session the
    /// connection uses, so a hello seen before it counts no longer.
    fn note_opened(&mut self, key: &TlsSessionKey) {
        if self.opened.as_ref() != Some(key) || self.hello.is_some() {
            *self = Self {
                opened: Some(key.clone()),
                ..Self::default()
            };
        }
    }

    /// Whether session `key` is one of the two.
    fn names(&self, key: &TlsSessionKey) -> bool {
        self.opened.as_ref() == Some(key) || self.hello.as_ref() == Some(key)
    }
}

/// Records that follow the two hellos of TLS 1.3 and are still its handshake:
/// EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and
/// Finished from the server, Certificate, CertificateVerify and Finished from
/// the client.
const HELLO_FLIGHT_RECORDS: u8 = 8;

/// TLS record-layer version for a session — selects the AEAD record framing.
///
/// TLS 1.2 GCM ([RFC 5246 section 6.2.3.3](https://www.rfc-editor.org/rfc/rfc5246.html#section-6.2.3.3), RFC 5288): a 4-byte fixed (implicit) IV plus
/// an 8-byte explicit nonce carried in each record, with a 13-byte AAD that
/// includes the 64-bit sequence number. TLS 1.3 ([RFC 8446 section 5.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.2)): a 12-byte
/// per-record nonce derived as `write_iv XOR seq`, a 5-byte AAD, and an inner
/// content-type byte appended to the plaintext.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SessionVersion {
    /// TLS 1.2 AEAD framing: 4-byte fixed IV + 8-byte explicit nonce, 13-byte AAD.
    Tls12,
    /// TLS 1.3 AEAD framing: 12-byte `write_iv XOR seq` nonce, 5-byte AAD, inner
    /// content-type byte.
    Tls13,
}

/// Derived per-direction key material for a TLS session.
struct TlsSession {
    /// Record-layer version (TLS 1.2 vs 1.3 AEAD framing).
    version: SessionVersion,
    /// Encryption key for client-to-server records.
    client_write_key: Vec<u8>,
    /// Encryption key for server-to-client records.
    server_write_key: Vec<u8>,
    /// IV base for client-to-server records.
    client_write_iv: Vec<u8>,
    /// IV base for server-to-client records.
    server_write_iv: Vec<u8>,
    /// The cipher suite in use.
    cipher_suite: CipherSuite,
    /// Record sequence number for client-to-server direction.
    sequence_client: u64,
    /// Record sequence number for server-to-client direction.
    sequence_server: u64,
    /// Whether the client-to-server direction has ever produced plaintext.
    ///
    /// Until it has, `sequence_client` is a guess (zero) rather than a count,
    /// and the wide [`SEQ_LOCKON_WINDOW`] applies instead of the narrow
    /// resync one.
    locked_client: bool,
    /// Whether the server-to-client direction has ever produced plaintext.
    locked_server: bool,
    /// Client IP address (set from the first handshake we observe).
    client_addr: Option<IpAddr>,
    /// Lowest sequence still possible for a wire direction, keyed by
    /// `(src, dst)` rather than by client/server role.
    ///
    /// Role is unknown until something decrypts, so a record is tried under
    /// BOTH keys, and a role-keyed floor would let a failure in one role
    /// advance the other's counter — blinding a direction that never saw the
    /// record. Keyed by address pair the inference is sound: both key guesses
    /// failing for A->B proves A->B's own number is past the window, whichever
    /// role turns out to be right. Two entries in practice, so a Vec beats a
    /// map; at most [`MAX_LOCKON_PAIRS`], the one raised longest ago first.
    lockon_floor: Vec<((IpAddr, IpAddr), u64)>,
    /// True when this session's own ClientHello was seen on the wire.
    ///
    /// It settles a question lock-on otherwise has to guess: where the record
    /// stream STARTS. Having watched the handshake, sequence 0 is the first
    /// application record, so a record that fails to open is the wrong key --
    /// not a later sequence. Widening the search on that failure walks the
    /// floor past 0 and buries the INVITE, which is the same way a replay can
    /// take a call dark. Found by Dan Jenkins on a live trunk.
    handshake_seen: bool,
    /// Current TLS 1.3 traffic secrets, kept so a KeyUpdate can ratchet them.
    ///
    /// `HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)` needs the
    /// secret itself, not the key and IV derived from it, so a session that
    /// keeps only the derived material cannot follow a rekey. Empty for TLS
    /// 1.2, which has no KeyUpdate.
    client_secret: Vec<u8>,
    /// See [`TlsSession::client_secret`].
    server_secret: Vec<u8>,
    /// Failed lock-on attempts on this session, which widen the next search.
    ///
    /// A wide window is free when the answer is near — the search stops at the
    /// match — and costs its full width only when there is no match at all,
    /// which is a session whose keys belong to some other connection just as
    /// often as it is a trunk the capture joined late. Starting narrow and
    /// widening keeps the first case cheap and still reaches the second within
    /// a handful of records, instead of stalling a live capture for a second
    /// on the very first packet it cannot open.
    lockon_attempts: u32,
    /// True for a TLS 1.2 session bound to a handshake by the fallback, that
    /// is, to a ServerHello whose ClientHello was not seen.
    ///
    /// Such a session is derived again when its own ServerHello or a new key
    /// for it arrives, because that may bind it to the right handshake. Every
    /// other session is final: nothing that arrives later changes its keys.
    rederivable: bool,
    /// The decryptor's use counter when this session was made or last opened
    /// a record. The sessions with the lowest values go first when the
    /// session bound is reached.
    last_used: u64,
    /// Whether the log already says that this session is decrypted. It is said
    /// once: a line for each record was a line for each SIP message, and an
    /// eighth of the time of a run.
    announced: bool,
}

impl Drop for TlsSession {
    /// Zeroize the four key/IV buffers when the session is dropped.
    ///
    /// # Side effects
    ///
    /// Overwrites `client_write_key`, `server_write_key`, `client_write_iv`, and
    /// `server_write_iv` with zeros via the `zeroize` crate (compiler cannot
    /// elide the write).
    fn drop(&mut self) {
        // Zeroize key material on drop to prevent key leakage via memory.
        use zeroize::Zeroize;
        self.client_write_key.zeroize();
        self.server_write_key.zeroize();
        self.client_write_iv.zeroize();
        self.server_write_iv.zeroize();
    }
}

// ---------------------------------------------------------------------------
// TLS 1.3 HKDF-Expand-Label
// ---------------------------------------------------------------------------

/// Build the HKDF info for TLS 1.3 `HKDF-Expand-Label`.
///
/// ```text
/// struct {
///     uint16 length = Length;
///     opaque label<7..255> = "tls13 " + Label;
///     opaque context<0..255> = Context;
/// } HkdfLabel;
/// ```
fn hkdf_expand_label_info(label: &[u8], context: &[u8], length: u16) -> Vec<u8> {
    let tls_label = [b"tls13 ", label].concat();
    let mut info = Vec::with_capacity(2 + 1 + tls_label.len() + 1 + context.len());
    info.extend_from_slice(&length.to_be_bytes());
    info.push(tls_label.len() as u8);
    info.extend_from_slice(&tls_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    info
}

/// Derive key and IV from a TLS 1.3 traffic secret via HKDF-Expand-Label.
fn derive_key_iv(
    crypto: &dyn CryptoBackend,
    secret: &[u8],
    suite: CipherSuite,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let hash = suite.hash();

    let key_info = hkdf_expand_label_info(b"key", &[], suite.key_len() as u16);
    let key = crypto.hkdf_expand(secret, &key_info, suite.key_len(), hash)?;

    let iv_info = hkdf_expand_label_info(b"iv", &[], suite.iv_len() as u16);
    let iv = crypto.hkdf_expand(secret, &iv_info, suite.iv_len(), hash)?;

    Ok((key, iv))
}

// ---------------------------------------------------------------------------
// TLS 1.2 PRF (P_SHA256)
// ---------------------------------------------------------------------------

/// Compute the TLS 1.2 PRF using P_SHA256.
///
/// ```text
/// PRF(secret, label, seed) = P_SHA256(secret, label + seed)
/// P_hash(secret, seed) = HMAC(secret, A(1) + seed) + HMAC(secret, A(2) + seed) + ...
/// A(0) = seed
/// A(i) = HMAC(secret, A(i-1))
/// ```
///
/// `_crypto` is unused: the PRF's HMAC-SHA256 uses `aws-lc-rs` directly (the
/// `CryptoBackend` trait only exposes SHA1). The parameter is retained because
/// the backend is threaded from the public `DtlsSrtpExtractor` constructors and
/// the TLS 1.2 derivation entry points down to here for API symmetry; those
/// callers cannot be changed without touching their public signatures.
pub(crate) fn tls12_prf(
    _crypto: &dyn CryptoBackend,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    output_len: usize,
    hash: HashAlg,
) -> Result<Vec<u8>> {
    let label_seed = [label, seed].concat();
    let mut result = Vec::with_capacity(output_len);

    // A(0) = seed (which is label + seed)
    let mut a = hmac_hash(secret, &label_seed, hash);

    while result.len() < output_len {
        // HMAC(secret, A(i) + seed)
        let input = [a.as_slice(), label_seed.as_slice()].concat();
        let p = hmac_hash(secret, &input, hash);
        result.extend_from_slice(&p);

        // A(i+1) = HMAC(secret, A(i))
        a = hmac_hash(secret, &a, hash);
    }

    result.truncate(output_len);
    Ok(result)
}

/// Derived TLS 1.2 key block: (client_write_key, server_write_key, client_write_iv, server_write_iv).
type Tls12KeyBlock = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Derive TLS 1.2 key block from master secret, client_random, and server_random.
///
/// The key block layout is:
/// ```text
/// key_block = PRF(master_secret, "key expansion", server_random + client_random)
///
/// client_write_MAC_key[mac_key_len]
/// server_write_MAC_key[mac_key_len]
/// client_write_key[key_len]
/// server_write_key[key_len]
/// client_write_IV[iv_len]
/// server_write_IV[iv_len]
/// ```
fn derive_tls12_keys(
    crypto: &dyn CryptoBackend,
    master_secret: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    suite: CipherSuite,
) -> Result<Tls12KeyBlock> {
    let seed = [server_random.as_slice(), client_random.as_slice()].concat();
    let mac_len = suite.mac_key_len();
    let key_len = suite.key_len();
    // TLS 1.2 key block uses the fixed/implicit IV width (4 bytes for GCM),
    // not the full 12-byte TLS 1.3 nonce.
    let iv_len = suite.tls12_fixed_iv_len();

    let needed = 2 * mac_len + 2 * key_len + 2 * iv_len;
    let key_block = tls12_prf(
        crypto,
        master_secret,
        b"key expansion",
        &seed,
        needed,
        suite.hash(),
    )?;

    let mut off = 0;
    // Skip MAC keys (we don't verify MAC for decryption-only)
    off += 2 * mac_len;
    let client_write_key = key_block[off..off + key_len].to_vec();
    off += key_len;
    let server_write_key = key_block[off..off + key_len].to_vec();
    off += key_len;
    let client_write_iv = key_block[off..off + iv_len].to_vec();
    off += iv_len;
    let server_write_iv = key_block[off..off + iv_len].to_vec();

    Ok((
        client_write_key,
        server_write_key,
        client_write_iv,
        server_write_iv,
    ))
}

// ---------------------------------------------------------------------------
// TLS handshake parsing (minimal: extract server_random and cipher suite)
// ---------------------------------------------------------------------------

/// Partial state extracted from observed TLS handshake records.
#[derive(Debug, Clone, Default)]
struct HandshakeInfo {
    /// The server_random from the ServerHello (32 bytes).
    server_random: Option<[u8; 32]>,
    /// The negotiated cipher suite code point.
    cipher_suite_code: Option<u16>,
    /// The `client_random` of the ClientHello this ServerHello answers, paired
    /// in wire order by [`TlsDecryptor::process_record`]. `None` when the
    /// ClientHello was not observed (e.g. capture started mid-handshake).
    client_random: Option<[u8; 32]>,
    /// Whether the ServerHello agreed to Extended Master Secret
    /// ([RFC 7627 section 5.1](https://www.rfc-editor.org/rfc/rfc7627.html#section-5.1)).
    extended_master_secret: bool,
}

/// Parse a TLS Handshake record payload to extract ServerHello fields.
///
/// ServerHello structure (RFC 5246 Section 7.4.1.3):
/// ```text
/// struct {
///     HandshakeType msg_type;    // 1 byte (2 = ServerHello)
///     uint24 length;             // 3 bytes
///     ProtocolVersion version;   // 2 bytes
///     Random random;             // 32 bytes
///     SessionID session_id;      // 1 byte length + variable
///     CipherSuite cipher_suite;  // 2 bytes
///     CompressionMethod compression; // 1 byte
///     ...extensions...
/// } ServerHello;
/// ```
fn parse_server_hello(handshake_data: &[u8]) -> Option<HandshakeInfo> {
    if handshake_data.len() < 4 {
        return None;
    }

    let msg_type = handshake_data[0];
    if msg_type != 2 {
        // Not a ServerHello
        return None;
    }

    // Skip: msg_type (1) + length (3) + version (2) = offset 6
    if handshake_data.len() < 6 + 32 {
        return None;
    }

    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&handshake_data[6..38]);

    // session_id length at offset 38
    if handshake_data.len() < 39 {
        return None;
    }
    let session_id_len = handshake_data[38] as usize;
    let cipher_offset = 39 + session_id_len;

    if handshake_data.len() < cipher_offset + 2 {
        return None;
    }

    let cipher_suite_code = u16::from_be_bytes([
        handshake_data[cipher_offset],
        handshake_data[cipher_offset + 1],
    ]);

    Some(HandshakeInfo {
        server_random: Some(server_random),
        cipher_suite_code: Some(cipher_suite_code),
        client_random: None,
        // The compression method is one byte, then the extensions begin.
        extended_master_secret: handshake_data
            .get(cipher_offset + 3..)
            .is_some_and(|extensions| has_extension(extensions, EXTENDED_MASTER_SECRET)),
    })
}

/// The `extended_master_secret` extension type.
const EXTENDED_MASTER_SECRET: u16 = 23;

/// Whether the extension block `data` (a two-byte length, then the
/// extensions) holds an extension of type `wanted`. A block cut short is read
/// as far as it goes.
fn has_extension(data: &[u8], wanted: u16) -> bool {
    let mut rest = data.get(2..).unwrap_or_default();
    while let [t0, t1, l0, l1, body @ ..] = rest {
        if u16::from_be_bytes([*t0, *t1]) == wanted {
            return true;
        }
        let length = usize::from(u16::from_be_bytes([*l0, *l1]));
        rest = body.get(length..).unwrap_or_default();
    }
    false
}

/// Extract `client_random` (32 bytes) from a ClientHello handshake message.
///
/// Layout mirrors ServerHello: `msg_type(1)=1 ‖ length(3) ‖ version(2) ‖
/// random(32) ‖ …`, so the random sits at offset 6..38.
fn parse_client_hello_random(handshake_data: &[u8]) -> Option<[u8; 32]> {
    if handshake_data.len() < 38 || handshake_data[0] != 1 {
        return None;
    }
    let mut cr = [0u8; 32];
    cr.copy_from_slice(&handshake_data[6..38]);
    Some(cr)
}

/// Extract the RSA-encrypted pre-master secret from a TLS 1.2 ClientKeyExchange.
///
/// Layout: `msg_type(1)=16 ‖ length(3) ‖ EncryptedPreMasterSecret`, where the
/// `EncryptedPreMasterSecret` is itself `uint16 length ‖ opaque[length]`
/// ([RFC 5246 section 7.4.7.1](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.7.1)). Returns the ciphertext bytes.
fn parse_client_key_exchange_rsa(handshake_data: &[u8]) -> Option<&[u8]> {
    if handshake_data.first() != Some(&16) {
        return None;
    }
    // Body after the 4-byte handshake header (msg_type(1) + length(3)); its
    // first two bytes are the ciphertext length. Each slice is fetched with a
    // local, checked bound so the length guard and the indexing can't drift
    // apart when either is edited.
    let body = handshake_data.get(4..)?;
    let len_bytes = body.get(0..2)?;
    let ct_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    body.get(2..2 + ct_len)
}

// ---------------------------------------------------------------------------
// TlsDecryptor
// ---------------------------------------------------------------------------

/// Cap on connections with pending (unanswered) ClientHellos. When full, the
/// oldest-inserted connection is evicted so a peer opening many
/// half-handshakes cannot pin memory. Matches the HEP peer-tracking /
/// DNS-cache cap (see `MAX_DNS_CACHE_ENTRIES` in `names.rs`).
const MAX_PENDING_HANDSHAKE_CONNS: usize = 4096;

/// Cap on queued unanswered ClientHellos per connection (renegotiation-style
/// repeats); the oldest is dropped so one connection cannot pin memory either.
const MAX_PENDING_PER_CONN: usize = 32;

/// Ciphertext held for a second try once keys arrive, in BYTES.
///
/// Bytes and not a record count, for the reason the multi-file reader learned
/// the same lesson: a TLS record can carry up to 16 KiB, so "64 records" is
/// anywhere from a few kilobytes to a megabyte and the ceiling means nothing.
/// 4 MiB is roughly 256 full-size records — far more than the handful that can
/// precede a keylog write, and small enough that a capture full of traffic
/// nothing will ever decrypt cannot grow into a leak.
///
/// The buffer holds CIPHERTEXT, which is the same material already in the
/// packet buffers it was read from, so this widens no exposure that the
/// capture itself did not already have. It is dropped the moment a record
/// decrypts or the budget evicts it.
use super::REWIND_BUDGET_BYTES;

/// How far behind the newest packet a held record may be before it is retired.
///
/// The race this hold exists for is tens of milliseconds -- measured at 56 ms
/// on a live trunk. Five seconds is two orders of magnitude of slack and still
/// bounds the pathological case: without it, ciphertext that will never open
/// (a handshake flight, an unrelated HTTPS flow, a cipher sipnab refuses) is
/// re-swept against every session on every key load, forever, on the single
/// consumer thread.
use super::REWIND_MAX_AGE_SECS;

/// ClientHello client randoms remembered for the report. Defined beside the
/// report type that documents the bound.
use super::MAX_REMEMBERED_CLIENT_HELLOS;
use super::keylog_store::KeylogStore;
use super::{MAX_KEYLOG_ENTRIES, MAX_OBSERVED_HANDSHAKES, MAX_TLS_SESSIONS};

/// Trial decryptions one sweep may attempt before stopping and resuming at the
/// next key load. A full hold is 4096 directions x 16 records against every
/// session; unbounded, one keylog line could stall the packet loop.
const REWIND_TRIALS_PER_SWEEP: usize = 2048;

/// One ApplicationData record that no session could open yet, kept so it can
/// be tried again after keys load.
///
/// Carries the packet context, not just the bytes. A recovered INVITE stamped
/// with the time it was RECOVERED rather than the time it arrived would move
/// every timing figure derived from it -- post-dial delay, ring time, call
/// duration -- by however long the keys took. Recovering the message and then
/// lying about when it happened trades one wrong answer for another.
#[derive(Debug, Clone)]
struct PendingRecord {
    /// The undecrypted record, held verbatim.
    record: TlsRecord,
    /// Source endpoint of the packet it arrived in.
    src: SocketAddr,
    /// Destination endpoint of the packet it arrived in.
    dst: SocketAddr,
    /// Capture time of the packet this record came out of.
    timestamp: chrono::DateTime<chrono::Utc>,
}

/// A record held from before its keys existed, opened by a later replay.
#[derive(Debug, Clone)]
pub struct RecoveredRecord {
    /// The decrypted bytes.
    pub plaintext: Vec<u8>,
    /// The capture time of the packet it arrived in, not of the replay.
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Source endpoint of the original packet.
    pub src: SocketAddr,
    /// Destination endpoint of the original packet.
    pub dst: SocketAddr,
}

/// Held records per TCP direction, so one noisy direction cannot starve the
/// others out of the shared byte budget.
use super::MAX_REWIND_PER_DIRECTION;

/// Directions tracked at once. Matches the ClientHello cap for the same
/// reason: a peer opening many connections must not pin memory.
const MAX_REWIND_DIRECTIONS: usize = 4096;

/// Direction-normalized TCP connection key: the 4-tuple as an ordered
/// (lower, higher) endpoint pair, so a ClientHello seen client→server and its
/// ServerHello seen server→client map to the same connection.
fn conn_key(src: SocketAddr, dst: SocketAddr) -> (SocketAddr, SocketAddr) {
    if src <= dst { (src, dst) } else { (dst, src) }
}

/// Manages TLS session state and decrypts application data records.
///
/// Constructed with an optional keylog file path; sessions are lazily
/// populated from keylog entries when matching client randoms are
/// encountered. Supports both TLS 1.3 traffic secrets and TLS 1.2
/// CLIENT_RANDOM entries (the latter requires observing the ServerHello
/// to extract the server_random and cipher suite).
pub struct TlsDecryptor {
    /// Keylog entries, grouped by client random and bounded; see
    /// [`KeylogStore`].
    keylog: KeylogStore,
    /// Active sessions indexed by client random.
    sessions: HashMap<TlsSessionKey, TlsSession>,
    /// The sessions each connection (`conn_key`) is likely to use, tried
    /// before any other.
    known_sessions: LruMap<(SocketAddr, SocketAddr), KnownSession>,
    /// Crypto backend for actual decryption operations.
    crypto: Box<dyn CryptoBackend>,
    /// Number of records successfully decrypted (for logging).
    pub decrypted_count: u64,
    /// ApplicationData records offered to [`TlsDecryptor::try_decrypt`].
    ///
    /// Counted whether or not they opened, because the gap between this and
    /// `decrypted_count` is the only evidence a run has that it is holding
    /// SIP it could not read. See [`crate::capture::TlsDecryptReport`].
    app_data_records: u64,
    /// Lock-on trials left for this run. See [`LOCKON_TRIAL_BUDGET`].
    lockon_budget: LockonBudget,
    /// Widest sequence search any one record may drive, before the run budget.
    ///
    /// Configurable because the right answer is a property of the deployment,
    /// not of sipnab: how far into an established connection a capture may
    /// start and still be readable. Defaults to
    /// [`crate::capture::TLS_SEQ_LOCKON_WINDOW`].
    lockon_window: u64,
    /// Path to the keylog file (for --keylog-watch polling).
    keylog_path: Option<std::path::PathBuf>,
    /// Where `--keylog-watch` reads from.
    ///
    /// This replaced a bare `last_keylog_size: u64`. Resuming by size alone
    /// could not survive a producer that truncates or replaces the file, and
    /// could not read a FIFO at all — a pipe stats as zero length however much
    /// is queued, so the freshness check returned "nothing new" forever. See
    /// [`super::keylog_source`].
    keylog_source: Option<super::keylog_source::KeylogSource>,
    /// All ServerHello infos (server_random + cipher) observed on the wire, in
    /// arrival order. Each is paired with the `client_random` of the oldest
    /// still-unanswered ClientHello (wire order), so TLS 1.2 `CLIENT_RANDOM`
    /// key derivation can bind a keylog entry to the handshake whose
    /// ClientHello random matches it exactly, falling back to unpaired
    /// handshakes only when the ClientHello was never observed.
    ///
    /// A handshake leaves once its client random has a final session, and the
    /// oldest leave when `handshake_limit` is reached.
    observed_handshakes: Vec<HandshakeInfo>,
    /// Most handshakes `observed_handshakes` keeps; [`MAX_OBSERVED_HANDSHAKES`]
    /// outside tests.
    handshake_limit: usize,
    /// Handshakes dropped by `handshake_limit` before a key arrived for them.
    handshakes_dropped: u64,
    /// Most sessions kept at once; [`MAX_TLS_SESSIONS`] outside tests.
    session_limit: usize,
    /// Sessions dropped by `session_limit`.
    sessions_evicted: u64,
    /// Counter stamped on a session when it is made and each time it opens a
    /// record; see [`TlsSession::last_used`].
    session_tick: u64,
    /// `client_random`s of observed ClientHellos not yet paired with a
    /// ServerHello, in arrival order (FIFO) per connection. Keyed by the
    /// direction-normalized 4-tuple (`conn_key`) so a ServerHello pops only
    /// its own connection's queue; bounded by `MAX_PENDING_HANDSHAKE_CONNS`
    /// (oldest-inserted connection evicted, mirroring `names.rs`).
    pending_client_randoms: IndexMap<(SocketAddr, SocketAddr), Vec<[u8; 32]>>,
    /// ApplicationData records held for a retry once keys load, per TCP
    /// direction, oldest first within each.
    rewind_pending: IndexMap<(SocketAddr, SocketAddr), std::collections::VecDeque<PendingRecord>>,
    /// Bytes currently held in `rewind_pending`, kept alongside so enforcing
    /// the budget costs no walk of the queue.
    rewind_bytes: usize,
    /// Bumped whenever keylog entries load. A caller replays only when this
    /// moves, so a quiet capture pays nothing for the feature.
    keylog_generation: u64,
    /// Generation the last replay ran at, so a caller can ask "anything new?"
    /// without tracking it itself.
    last_rewind_generation: u64,
    /// Newest capture timestamp seen, for ageing the hold.
    ///
    /// Capture time, not wall clock: reading a file recorded last week would
    /// otherwise retire every held record instantly.
    newest_seen: Option<chrono::DateTime<chrono::Utc>>,
    /// Whether more keys can still arrive after a record is seen.
    ///
    /// False for the ordinary `-I capture.pcap --keylog keys.log` run: the file
    /// is read once at startup and nothing will ever add to it, so a record
    /// that cannot be opened now can never be opened later and holding it is
    /// pure cost -- a record clone each, up to the whole budget, for a replay
    /// that by construction can never recover anything. Only a watched keylog,
    /// an inherited descriptor, or DSB blocks embedded in the capture can
    /// change the key set mid-run. The decryptor cannot tell these apart from
    /// the inside (a static file also has a `keylog_source`), so the caller
    /// that chose the source says so.
    keys_may_still_arrive: bool,
    /// Records dropped because the budget was full.
    rewind_evicted: u64,
    /// Records a rewind recovered. Both counters are reported: a rewind that
    /// silently evicted would be the missing-measurement shape again.
    rewind_recovered: u64,
    /// RSA private-key handshake state (`--tls-key`); `None` unless a key is set.
    rsa: Option<RsaHandshakes>,
    /// Which records of each connection stayed unread.
    unread: UnreadRecords,
    /// The handshake messages seen, for [`crate::capture::TlsDecryptReport`].
    handshake_tally: HandshakeTally,
}

/// The ClientHello and ServerHello messages a decryptor parsed, and the
/// client randoms of the ClientHellos.
///
/// Kept apart from `pending_client_randoms` and `observed_handshakes`, which
/// exist to pair a ServerHello with its ClientHello and drop a client random
/// once it is paired or evicted. The report needs every client random seen,
/// to say whether a keylog line belongs to a handshake in the capture.
#[derive(Debug, Default)]
struct HandshakeTally {
    /// ClientHello messages whose client random parsed.
    client_hellos: u64,
    /// ServerHello messages that parsed.
    server_hellos: u64,
    /// Client randoms of the ClientHellos seen, oldest first, at most
    /// [`MAX_REMEMBERED_CLIENT_HELLOS`].
    client_randoms: IndexSet<[u8; 32]>,
    /// Whether a client random was dropped to stay within the bound.
    dropped_a_random: bool,
}

impl HandshakeTally {
    /// Count one ClientHello and remember its client random `cr`, dropping
    /// the oldest remembered random when the set is full.
    fn note_client_hello(&mut self, cr: [u8; 32]) {
        self.client_hellos += 1;
        if self.client_randoms.contains(&cr) {
            return;
        }
        if self.client_randoms.len() >= MAX_REMEMBERED_CLIENT_HELLOS {
            self.client_randoms.shift_remove_index(0);
            self.dropped_a_random = true;
        }
        self.client_randoms.insert(cr);
    }

    /// How many of the entries of `keylog` carry a client random that no
    /// remembered ClientHello has, or `None` once a client random was dropped
    /// here or an entry was dropped from `keylog`: an entry that matches
    /// nothing remembered may match the one dropped.
    fn unmatched(&self, keylog: &KeylogStore) -> Option<usize> {
        if self.dropped_a_random {
            return None;
        }
        keylog.unmatched(|cr| self.client_randoms.contains(cr))
    }
}

impl TlsDecryptor {
    /// Create a new TLS decryptor, optionally loading keylog entries from a file.
    ///
    /// If `keylog_path` is `None`, the decryptor is created with no keys
    /// and will not be able to decrypt any records.
    pub fn new(keylog_path: Option<&Path>, crypto: Box<dyn CryptoBackend>) -> Result<Self> {
        use super::keylog_source::KeylogSource;

        // A FIFO is never read eagerly: opening one `O_RDONLY` blocks until a
        // writer appears, so parsing "what is already there" would hang the
        // process rather than return empty. Its contents arrive through the
        // streaming source instead.
        let streaming = keylog_path.is_some_and(KeylogSource::is_fifo);

        let keylog_entries = match keylog_path {
            Some(path) if !streaming => parse_keylog_file(path)
                .with_context(|| format!("Loading keylog from {}", path.display()))?,
            _ => Vec::new(),
        };

        // A regular file was just parsed in full, so resume at its end rather
        // than delivering every entry a second time on the first poll.
        let keylog_source = match keylog_path {
            Some(path) if streaming => Some(KeylogSource::open_auto(path)?),
            Some(path) => Some(KeylogSource::open_file_at_end(path)?),
            None => None,
        };

        let entry_count = keylog_entries.len();
        if entry_count > 0 {
            tracing::info!("Loaded {} keylog entries", entry_count);
        }

        Ok(Self {
            keylog: KeylogStore::from_startup(keylog_entries, MAX_KEYLOG_ENTRIES),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto,
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: keylog_path.map(|p| p.to_path_buf()),
            keylog_source,
            observed_handshakes: Vec::new(),
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            handshakes_dropped: 0,
            session_limit: MAX_TLS_SESSIONS,
            sessions_evicted: 0,
            session_tick: 0,
            pending_client_randoms: IndexMap::new(),
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        })
    }

    /// What this decryptor has been asked to do and how much of it worked.
    ///
    /// Sessions are populated lazily from the keylog, so this reflects the
    /// state after the records seen so far — call it at the end of a run.
    #[must_use]
    pub fn report(&self) -> crate::capture::TlsDecryptReport {
        let suites = self.unread.undecryptable_suites();
        crate::capture::TlsDecryptReport {
            keylog_entries: self.keylog.loaded(),
            sessions_with_keys: self.sessions.len(),
            app_data_records: self.app_data_records,
            decrypted_records: self.decrypted_count,
            late_recovered: self.rewind_recovered,
            late_evicted: self.rewind_evicted,
            // A held record that belongs to an encrypted handshake waits for
            // no key: sipnab does not load the one that opens it.
            late_still_held: self
                .rewind_pending
                .iter()
                .map(|(&(src, dst), held)| {
                    (held.len() as u64).min(self.unread.of_direction(src, dst))
                })
                .sum(),
            client_hellos_seen: self.handshake_tally.client_hellos,
            server_hellos_seen: self.handshake_tally.server_hellos,
            keylog_unmatched_entries: self.handshake_tally.unmatched(&self.keylog),
            keylog_entries_dropped: self.keylog.lost(),
            keylog_entry_bound: self.keylog.limit(),
            handshakes_dropped: self.handshakes_dropped,
            sessions_evicted: self.sessions_evicted,
            // This report comes from a decryptor, so the run has a key source.
            unkeyed_app_data_records: 0,
            handshake_records: self
                .app_data_records
                .saturating_sub(self.decrypted_count)
                .saturating_sub(self.unread.total()),
            undecryptable_suite: suites.busiest,
            undecryptable_suite_connections: suites.connections,
            undecryptable_suite_records: suites.records,
        }
    }

    /// Return the number of loaded keylog entries.
    pub fn keylog_entry_count(&self) -> usize {
        self.keylog.loaded()
    }

    /// Install an RSA private key (`--tls-key`) to recover the pre-master secret
    /// of TLS 1.2 RSA-key-exchange handshakes observed on the wire. Only non-PFS
    /// RSA suites are decryptable this way; ECDHE/DHE handshakes are unaffected.
    pub fn set_rsa_key(&mut self, key: RsaKey) {
        self.rsa = Some(RsaHandshakes {
            key,
            connections: IndexMap::new(),
        });
    }

    /// Whether an RSA private key has been installed.
    pub fn has_rsa_key(&self) -> bool {
        self.rsa.is_some()
    }

    /// Ingest NSS Key Log text into the decryptor — e.g. secrets extracted from
    /// a pcapng Decryption Secrets Block. Parses one entry per line, skipping
    /// blanks, `#` comments, and any malformed line (untrusted-input safe).
    /// Returns the number of valid entries added.
    pub fn add_keylog_text(&mut self, text: &str) -> usize {
        let before = self.keylog.loaded();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Malformed lines are skipped (DSB content may be untrusted).
            if let Ok(entry) = super::tls::parse_keylog_line(line) {
                self.keylog.push(entry);
            }
        }
        let added = self.keylog.loaded() - before;
        if added > 0 {
            self.keylog_generation += 1;
            self.enforce_keylog_limit();
        }
        added
    }

    /// Keep the key store within its bound, dropping the entries of final
    /// sessions first, and warn once per process when an entry no session
    /// held is dropped.
    ///
    /// # Returns
    ///
    /// The warning text when this call dropped an entry no session held,
    /// whether or not the once-per-process latch let it be logged.
    fn enforce_keylog_limit(&mut self) -> Option<String> {
        let sessions = &self.sessions;
        let lost = self.keylog.enforce_limit(|cr| {
            sessions
                .get(&TlsSessionKey { client_random: *cr })
                .is_some_and(|s| !s.rederivable)
        });
        if lost == 0 {
            return None;
        }
        let limit = self.keylog.limit();
        let message = format!(
            "TLS key log: dropped {lost} key(s) no session had used yet, to stay \
             within {limit} entries; records of those connections cannot be \
             decrypted"
        );
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        warn_once(&WARNED, || message.clone());
        Some(message)
    }

    /// Keep at most `session_limit` sessions, dropping down to seven eighths
    /// of the bound: first the guesses (see [`TlsSession::is_guess`]), then the
    /// ones that opened a record longest ago, oldest first in each.
    ///
    /// A ServerHello with no ClientHello makes a guess for every TLS 1.2 key
    /// without a session. A guess must
    /// therefore never cost a session that opened a record. Its keys stay in
    /// the store, so its own handshake can still key it, and it is not counted
    /// as a session dropped.
    ///
    /// The entries of the others go with them because a session dropped here
    /// is not derived again: a record carries no client random, so there is no
    /// way to tell which dropped session a later record belongs to, and
    /// deriving every dropped one again would fill the map back up.
    fn enforce_session_limit(&mut self) {
        if self.sessions.len() <= self.session_limit {
            return;
        }
        let keep = self.session_limit - self.session_limit / 8;
        let excess = self.sessions.len() - keep;
        let rank = |s: &TlsSession| (!s.is_guess(), s.last_used);
        let mut ranks: Vec<(bool, u64)> = self.sessions.values().map(rank).collect();
        let (_, cut, _) = ranks.select_nth_unstable(excess - 1);
        let cut = *cut;
        let mut dropped = 0;
        let mut evicted = Vec::new();
        self.sessions.retain(|key, session| {
            if dropped < excess && rank(session) <= cut {
                dropped += 1;
                if !session.is_guess() {
                    evicted.push(key.client_random);
                }
                return false;
            }
            true
        });
        if evicted.len() < dropped {
            self.keylog.guesses_dropped();
        }
        if evicted.is_empty() {
            return;
        }
        for cr in &evicted {
            self.keylog.forget(cr);
        }
        self.sessions_evicted += evicted.len() as u64;
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let limit = self.session_limit;
        warn_once(&WARNED, || {
            format!(
                "TLS: dropped {} session(s) unused the longest, to stay within {limit} \
                 sessions; records of those connections cannot be decrypted",
                evicted.len()
            )
        });
    }

    /// Next value of the use counter; see [`TlsSession::last_used`].
    fn next_tick(tick: &mut u64) -> u64 {
        *tick += 1;
        *tick
    }

    /// Adopt a keylog source opened elsewhere.
    ///
    /// Used for sources that must be opened while the process is still
    /// privileged — a FIFO under `/run`, or the descriptor handed to
    /// `--keylog-fd` — since by the time the decryptor is built the process may
    /// have chrooted and dropped privileges. Replaces any source already set.
    pub fn set_keylog_source(&mut self, source: super::keylog_source::KeylogSource) {
        self.keylog_source = Some(source);
    }

    /// Poll the keylog source for new entries (for `--keylog-watch`).
    ///
    /// Returns the number of new keys loaded. Never blocks, so it is safe on
    /// the sweep loop that also drives dialog expiry and output flushing.
    ///
    /// Should be called periodically (e.g., every 5 seconds).
    ///
    /// The reading lives in [`super::keylog_source::KeylogSource`]. This used
    /// to resume by comparing the file's size against the size last seen, which
    /// failed three ways: a truncating or rotating producer left the comparison
    /// permanently false so no key ever loaded again; a FIFO stats as zero
    /// length however much is queued, so a pipe loaded nothing while reporting
    /// nothing wrong; and the read ran to EOF past the size it had stat'd, so
    /// overlapping bytes were parsed twice into an unbounded `Vec`.
    pub fn poll_keylog_file(&mut self) -> Result<usize> {
        // Named before the mutable borrow below, and named at all because an
        // operator reading "the keylog was replaced" needs to know which one.
        let which = self
            .keylog_path
            .as_ref()
            .map_or_else(|| "keylog".to_string(), |p| p.display().to_string());

        let Some(ref mut source) = self.keylog_source else {
            return Ok(0);
        };

        let outcome = source.poll()?;

        if let Some(cause) = outcome.reset {
            // Say it. A capture that silently stopped loading keys is the
            // defect this replaced; one that reloaded them reports the fact.
            tracing::warn!(
                "{which} {} by its producer — reloading it from the beginning",
                match cause {
                    super::keylog_source::ResetCause::Truncated => "was truncated",
                    super::keylog_source::ResetCause::Replaced => "was replaced",
                }
            );
        }

        if outcome.lines.is_empty() {
            return Ok(0);
        }

        let new_count = self.add_keylog_text(&outcome.lines);

        if new_count > 0 {
            // No session is dropped here. The new entries mark their own
            // client randoms, and `ensure_sessions_populated` derives those
            // again only where the session is `rederivable` (a TLS 1.2
            // session bound by the fallback). Clearing sessions here once
            // wiped a TLS 1.3 session within milliseconds of it becoming
            // ready, before the call's INVITE arrived (confirmed live on a
            // trunk whose producer flushed one handshake's keys twice), and
            // a cleared TLS 1.2 session was not derived again at all when no
            // later key arrived.
            tracing::info!("TLS key log: loaded {new_count} new key(s)");
        }

        Ok(new_count)
    }

    /// Count the entries in a DTLS keylog file (NSS `SSLKEYLOGFILE` format).
    ///
    /// DTLS-SRTP key extraction itself is performed by
    /// [`DtlsSrtpExtractor`](crate::capture::dtls::DtlsSrtpExtractor), which runs
    /// the RFC 5764 exporter over these entries. This helper is retained for a
    /// quick validity/count check of the keylog file.
    ///
    /// Returns the number of entries loaded.
    pub fn load_dtls_keylog(path: &Path) -> Result<usize> {
        let entries = parse_keylog_file(path)
            .with_context(|| format!("Loading DTLS keylog from {}", path.display()))?;
        let count = entries.len();
        if count > 0 {
            tracing::info!("DTLS keys loaded: {count} entries from {}", path.display());
        } else {
            tracing::info!(
                "DTLS keylog file {} is empty (no entries loaded)",
                path.display()
            );
        }
        Ok(count)
    }

    /// Process a TLS record, extracting handshake information if it is a
    /// Handshake record (e.g., ServerHello). Call this for every TLS record
    /// observed on the wire so that TLS 1.2 CLIENT_RANDOM key derivation
    /// can find the server_random and negotiated cipher suite.
    ///
    /// `src`/`dst` are the packet's transport endpoints as seen on the wire
    /// (either direction); they identify the TCP connection so ClientHello /
    /// ServerHello pairing never crosses connections.
    pub fn process_record(&mut self, record: &TlsRecord, src: SocketAddr, dst: SocketAddr) {
        if record.content_type != TlsContentType::Handshake {
            return;
        }
        let conn = conn_key(src, dst);
        self.observe_rsa_handshake(conn, &record.payload);
        // Dispatch on the first handshake message's type. Handshake messages are
        // parsed from offset 0 (tolerating trailing coalesced messages like
        // Certificate/ServerHelloDone), matching `parse_server_hello`.
        match record.payload.first() {
            // ClientHello — capture client_random for ServerHello pairing.
            Some(1) => {
                if let Some(cr) = parse_client_hello_random(&record.payload) {
                    self.handshake_tally.note_client_hello(cr);
                    self.observe_client_hello(conn, cr);
                }
            }
            // ServerHello — server_random + negotiated cipher.
            Some(2) => {
                if let Some(info) = parse_server_hello(&record.payload) {
                    self.handshake_tally.server_hellos += 1;
                    self.unread.begin(
                        src,
                        dst,
                        info.cipher_suite_code
                            .filter(|&code| !CipherSuite::opens(code)),
                    );
                    self.observe_server_hello(conn, info);
                }
            }
            _ => {}
        }
    }

    /// Queue a ClientHello's `cr` (client_random) on its connection `conn`
    /// for pairing with the ServerHello that answers it.
    ///
    /// # Side effects
    ///
    /// Evicts the oldest connection's queue when [`MAX_PENDING_HANDSHAKE_CONNS`]
    /// connections are already waiting (warning once per process), and the
    /// oldest entry of this connection's queue when it holds
    /// [`MAX_PENDING_PER_CONN`].
    fn observe_client_hello(&mut self, conn: (SocketAddr, SocketAddr), cr: [u8; 32]) {
        if !self.pending_client_randoms.contains_key(&conn)
            && self.pending_client_randoms.len() >= MAX_PENDING_HANDSHAKE_CONNS
        {
            static EVICT_WARNED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            warn_handshake_eviction(&EVICT_WARNED);
            self.pending_client_randoms.shift_remove_index(0);
        }
        let queue = self.pending_client_randoms.entry(conn).or_default();
        if queue.len() >= MAX_PENDING_PER_CONN {
            queue.remove(0);
        }
        queue.push(cr);
    }

    /// Record a ServerHello seen on connection `conn`: pair it with that
    /// connection's oldest unanswered ClientHello, tell an existing session
    /// its handshake was watched, and let TLS 1.2 sessions re-derive against
    /// it.
    ///
    /// # Side effects
    ///
    /// Updates the pending ClientHello queue, the observed-handshake list and
    /// the session map; logs at `debug`.
    fn observe_server_hello(&mut self, conn: (SocketAddr, SocketAddr), mut info: HandshakeInfo) {
        tracing::debug!(
            "Observed ServerHello: cipher=0x{:04X}",
            info.cipher_suite_code.unwrap_or(0)
        );
        if let Some((cr, alone)) = self.pair_pending_client_random(conn) {
            info.client_random = Some(cr);
            let tls13 = info.cipher_suite_code.is_some_and(|code| code >> 8 == 0x13);
            self.known_sessions
                .get_or_insert_with(conn, KnownSession::default)
                .note_hello(TlsSessionKey { client_random: cr }, tls13 && alone);
        }
        // Mark who this ServerHello can key, and drop no session.
        //
        // With its client random known, it can key only that client random:
        // a CLIENT_RANDOM entry that had no handshake, or one bound by the
        // fallback to a ServerHello whose ClientHello was not seen (a
        // `rederivable` session), which this one now replaces. With its
        // client random unknown, it is a new fallback candidate for every
        // client random that has no session yet.
        //
        // This used to drop every TLS 1.2 session instead and leave the
        // derivation to `ensure_sessions_populated`, which ran only when the
        // key count changed. With a key log read once at startup it never
        // changed again, so the second TLS 1.2 connection of a capture got no
        // session and took the first connection's session away. Dropping TLS
        // 1.3 sessions here once destroyed a ready session the moment an
        // unrelated connection did its own handshake.
        match info.client_random {
            Some(cr) => {
                self.mark_handshake_seen(cr);
                self.drop_misread_tls13_session(cr, info.cipher_suite_code);
                // A final session needs no handshake: its keys cannot change.
                // Keeping its ServerHello would fill the handshake list with
                // every connection of a key log read at startup, and the
                // bound would then count each one as a handshake no key had
                // arrived for.
                if self
                    .sessions
                    .get(&TlsSessionKey { client_random: cr })
                    .is_some_and(|s| !s.rederivable)
                {
                    return;
                }
                self.keylog.mark(&cr);
            }
            // A suite no TLS 1.2 session of sipnab's can have keys nothing:
            // to keep the ServerHello, or to try every key against it, would
            // be work without a result for each one a peer cares to send.
            None if !may_key_a_guess(info.cipher_suite_code) => return,
            None => self
                .keylog
                .mark_every_unkeyed(self.session_limit.saturating_sub(self.sessions.len())),
        }
        if self.observed_handshakes.len() >= self.handshake_limit {
            let drop = (self.handshake_limit / 8).max(1);
            self.observed_handshakes.drain(..drop);
            self.handshakes_dropped += drop as u64;
            static WARNED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            let limit = self.handshake_limit;
            warn_once(&WARNED, || {
                format!(
                    "TLS: dropped the {drop} oldest ServerHello message(s) no key had \
                     arrived for, to stay within {limit}; a key that arrives later for \
                     one of those connections cannot be used"
                )
            });
        }
        self.observed_handshakes.push(info);
    }

    /// Take the oldest still-unanswered ClientHello random of connection
    /// `conn`, if any, dropping the connection's queue once it is empty.
    ///
    /// Pairs with THIS connection only: per TCP connection the ClientHello
    /// precedes its ServerHello, so a per-connection FIFO binds each
    /// ServerHello to its own handshake's client_random. Cross-connection
    /// interleavings like CH1(A), CH2(B), SH2(B), SH1(A) must never
    /// cross-pair.
    ///
    /// Also returns whether no other client random was waiting. If one was,
    /// the ServerHello may answer that one: a ClientHello whose answer was
    /// lost stays in the queue when its port is used again.
    fn pair_pending_client_random(
        &mut self,
        conn: (SocketAddr, SocketAddr),
    ) -> Option<([u8; 32], bool)> {
        let queue = self.pending_client_randoms.get_mut(&conn)?;
        let paired = if queue.is_empty() {
            None
        } else {
            let cr = queue.remove(0);
            Some((cr, queue.iter().all(|other| *other == cr)))
        };
        if queue.is_empty() {
            self.pending_client_randoms.shift_remove(&conn);
        }
        paired
    }

    /// Tell the session keyed by `cr`, if it already exists, that we watched
    /// its handshake.
    ///
    /// Order is why this is here and not only where sessions are
    /// built. With a complete keylog on disk, every session is
    /// derived at STARTUP -- before a single packet is read --
    /// so a flag computed at construction is computed against an
    /// empty observed-handshake list and is false forever.
    /// Measured on Dan Jenkins's reproduction capture: two
    /// sessions ready before packet one, `observed=0`, and the
    /// handshake-seen path never engaged. The information
    /// arrives later than the session does, so it has to be
    /// delivered when it arrives.
    fn mark_handshake_seen(&mut self, cr: [u8; 32]) {
        let key = TlsSessionKey { client_random: cr };
        if let Some(session) = self.sessions.get_mut(&key) {
            session.handshake_seen = true;
            // Learning that we watched the handshake INVALIDATES
            // every floor already drawn for this session, because
            // each one was inferred while sipnab still believed
            // it might have joined mid-stream. Measured on Dan
            // Jenkins's capture: by the time the ServerHello was
            // paired the floor stood at 16, so the INVITE at
            // sequence 0 was tried at 16 and failed -- the flag
            // was set, the guard held, and the record was still
            // buried by a conclusion drawn before the guard
            // existed. Stopping further advance is not enough;
            // the earlier advances have to go too.
            session.lockon_floor.clear();
            session.lockon_attempts = 0;
        }
    }

    /// Drop the TLS 1.3 session of `cr` when its ServerHello names a suite
    /// sipnab does not open.
    ///
    /// A key log names no suite, so a session derived before the ServerHello
    /// was read took the length of its secret for one: a 32-byte secret is
    /// AES-128-GCM or ChaCha20-Poly1305.
    fn drop_misread_tls13_session(&mut self, cr: [u8; 32], suite: Option<u16>) {
        if suite.is_none_or(CipherSuite::opens) {
            return;
        }
        let key = TlsSessionKey { client_random: cr };
        if self
            .sessions
            .get(&key)
            .is_some_and(|s| s.version == SessionVersion::Tls13)
        {
            self.sessions.remove(&key);
        }
    }

    /// Follow the handshake of connection `conn` for the installed RSA key,
    /// and derive its session once the ClientKeyExchange is complete.
    ///
    /// # Side effects
    ///
    /// Inserts the derived session and logs it at `info`. Gives up the oldest
    /// handshake when [`MAX_PENDING_HANDSHAKE_CONNS`] are in progress, and one
    /// that passes [`MAX_RSA_HANDSHAKE_BYTES`].
    fn observe_rsa_handshake(&mut self, conn: (SocketAddr, SocketAddr), payload: &[u8]) {
        let Some(rsa) = self.rsa.as_mut() else {
            return;
        };
        // A ClientHello begins a handshake, whatever an earlier connection on
        // these endpoints left. Any other message with none in progress
        // belongs to a handshake this capture did not see begin.
        if payload.first() == Some(&1) {
            if rsa.connections.len() >= MAX_PENDING_HANDSHAKE_CONNS
                && !rsa.connections.contains_key(&conn)
            {
                rsa.connections.swap_remove_index(0);
            }
            rsa.connections.insert(conn, RsaHandshake::default());
        }
        let Some(handshake) = rsa.connections.get_mut(&conn) else {
            return;
        };
        let Some((premaster_ct, hashed)) = handshake.add(payload) else {
            if handshake.messages.len() > MAX_RSA_HANDSHAKE_BYTES {
                rsa.connections.swap_remove(&conn);
            }
            return;
        };
        let Some(handshake) = rsa.connections.swap_remove(&conn) else {
            return;
        };
        if let Some((skey, mut session)) =
            self.derive_rsa_session(&handshake, &premaster_ct, hashed)
        {
            tracing::info!(
                "TLS RSA session ready [session={}, cipher={}]",
                hex_id(&skey.client_random),
                session.cipher_suite
            );
            session.last_used = Self::next_tick(&mut self.session_tick);
            self.sessions.insert(skey, session);
            self.enforce_session_limit();
        }
    }

    /// Recover a TLS 1.2 session from the RSA-encrypted pre-master secret using
    /// the installed private key and the captured handshake.
    ///
    /// # Arguments
    ///
    /// * `handshake` — the handshake, read up to its ClientKeyExchange.
    /// * `premaster_ct` — the ciphertext that message carried.
    /// * `hashed` — the length of the messages the session hash covers.
    ///
    /// # Returns
    ///
    /// The session keyed by its `client_random`, or `None` when the capture
    /// lacks a hello, the suite is one sipnab does not open, or the key does
    /// not decrypt the ciphertext.
    fn derive_rsa_session(
        &self,
        handshake: &RsaHandshake,
        premaster_ct: &[u8],
        hashed: usize,
    ) -> Option<(TlsSessionKey, TlsSession)> {
        let rsa = self.rsa.as_ref()?;
        let cr = handshake.client_random?;
        let server = handshake.server.as_ref()?;
        let sr = server.server_random?;
        let suite = CipherSuite::from_code_point(server.cipher_suite_code?)?;

        let pm = match rsa.key.decrypt_premaster(premaster_ct) {
            Ok(pm) => pm,
            Err(e) => {
                tracing::debug!("RSA pre-master decryption failed: {e}");
                return None;
            }
        };

        // PRF(pre_master, label, seed)[..48]: the randoms are the seed, or
        // with Extended Master Secret the hash of the messages is.
        let (label, seed): (&[u8], Vec<u8>) = if server.extended_master_secret {
            (
                b"extended master secret",
                digest(handshake.messages.get(..hashed)?, suite.hash()),
            )
        } else {
            (b"master secret", [cr.as_slice(), sr.as_slice()].concat())
        };
        let master = tls12_prf(self.crypto.as_ref(), &pm, label, &seed, 48, suite.hash()).ok()?;
        let keys = derive_tls12_keys(self.crypto.as_ref(), &master, &cr, &sr, suite).ok()?;
        Some((
            TlsSessionKey { client_random: cr },
            TlsSession::at_stream_start(SessionVersion::Tls12, keys, suite, false),
        ))
    }

    /// Decrypt one record, remembering enough about the packet to recover it
    /// later if the keys are not here yet.
    ///
    /// The context is what separates this from [`Self::try_decrypt`]: a record
    /// held for a replay must come back with the time and endpoints it
    /// actually arrived on, or every timing figure derived from the recovered
    /// message is wrong by however long the keys took.
    pub fn try_decrypt_at(
        &mut self,
        record: &TlsRecord,
        src: SocketAddr,
        dst: SocketAddr,
        timestamp: chrono::DateTime<chrono::Utc>,
    ) -> Option<Vec<u8>> {
        self.decrypt_inner(record, src, dst, Some(timestamp))
    }

    /// Attempt to decrypt a TLS ApplicationData record.
    ///
    /// Returns `Some(plaintext)` if decryption succeeds, `None` if no
    /// matching session keys are found or decryption fails.
    ///
    /// Holds for replay under port 0 with no capture time, so a caller that
    /// wants recovered records placed correctly in time wants
    /// [`Self::try_decrypt_at`] instead.
    ///
    /// # Arguments
    ///
    /// * `record` — The TLS record to decrypt (must be ApplicationData).
    /// * `src_addr` — Source IP of the packet containing this record.
    /// * `dst_addr` — Destination IP of the packet.
    pub fn try_decrypt(
        &mut self,
        record: &TlsRecord,
        src_addr: IpAddr,
        dst_addr: IpAddr,
    ) -> Option<Vec<u8>> {
        self.decrypt_inner(
            record,
            SocketAddr::new(src_addr, 0),
            SocketAddr::new(dst_addr, 0),
            None,
        )
    }

    /// The shared body of [`Self::try_decrypt`] and [`Self::try_decrypt_at`].
    ///
    /// One body rather than two, so the hold-for-replay decision cannot drift
    /// between the entry point tests use and the one production calls.
    fn decrypt_inner(
        &mut self,
        record: &TlsRecord,
        src: SocketAddr,
        dst: SocketAddr,
        timestamp: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Option<Vec<u8>> {
        let src_addr = src.ip();
        let dst_addr = dst.ip();
        if record.content_type != TlsContentType::ApplicationData {
            return None;
        }
        self.app_data_records += 1;
        // Published as it happens rather than summed at the end of the run:
        // the end-of-run report reaches the CLI's summary, and a live capture
        // serving REST or MCP never gets there.
        crate::capture::note_tls_record_offered();

        // Lazily populate sessions from keylog entries
        self.ensure_sessions_populated();
        self.lockon_budget.earn();

        // Split the whole-`self` borrow into disjoint field references so each
        // session can be mutated in place while iterating. This replaces the
        // previous `self.sessions.keys().cloned().collect()` (a fresh Vec of
        // session keys per ApplicationData record, purely to dodge the borrow
        // checker) — `try_decrypt_with_session` now borrows one `TlsSession`
        // directly, so no key clone and no redundant map lookups remain.
        let Self {
            sessions,
            known_sessions,
            crypto,
            decrypted_count,
            lockon_budget,
            lockon_window,
            session_tick,
            unread,
            ..
        } = self;
        let lockon_window = *lockon_window;
        let crypto = crypto.as_ref();
        let mut open = |session: &mut TlsSession| {
            let opened = try_decrypt_with_session(
                session,
                crypto,
                record,
                src_addr,
                dst_addr,
                LockOn {
                    budget: lockon_budget,
                    window: lockon_window,
                    replay: false,
                },
            )?;
            session.last_used = Self::next_tick(session_tick);
            let first = opened.application_data.is_some()
                && !std::mem::replace(&mut session.announced, true);
            Some((session.cipher_suite, opened, first))
        };
        // The sessions this connection is likely to use first: its records
        // belong to one session until its address and port are used again, so
        // it is nearly always the right one.
        let conn = conn_key(src, dst);
        let several = sessions.len() > 1;
        let mut known = if several {
            known_sessions.get_mut(&conn)
        } else {
            None
        };
        let mut found = known.as_deref().and_then(|known| {
            let hello = known.hello.as_ref();
            let opened = known.opened.as_ref().filter(|key| hello != Some(*key));
            hello.into_iter().chain(opened).find_map(|key| {
                let (cipher, opened, first) = open(sessions.get_mut(key)?)?;
                Some((key.clone(), cipher, opened, first))
            })
        });
        let handshaking = match known.as_deref_mut() {
            Some(known) if found.is_none() && known.flight_left > 0 => {
                known.flight_left -= 1;
                true
            }
            _ => false,
        };
        if found.is_none() && !handshaking {
            // Not a second time under the ones just tried.
            found = sessions
                .iter_mut()
                .filter(|(key, _)| known.as_deref().is_none_or(|k| !k.names(key)))
                .find_map(|(key, session)| {
                    let (cipher, opened, first) = open(session)?;
                    Some((key.clone(), cipher, opened, first))
                });
        }
        if several && let Some((key, ..)) = &found {
            match known {
                Some(known) => known.note_opened(key),
                None => known_sessions
                    .get_or_insert_with(conn, KnownSession::default)
                    .note_opened(key),
            }
        }
        if let Some((key, cipher, opened, first)) = found {
            unread.opened(src, dst, opened.record, false);
            // A session ticket or a KeyUpdate: read, and nothing to hand on.
            let plaintext = opened.application_data?;
            *decrypted_count += 1;
            crate::capture::note_tls_record_decrypted();
            if first {
                tracing::info!(
                    "TLS session decrypted [session={}, cipher={}]",
                    hex_id(&key.client_random),
                    cipher,
                );
            }
            return Some(plaintext);
        }

        // Nothing opened it. Hold the ciphertext rather than dropping it: the
        // keys for this session may not exist yet. eCapture writes a session's
        // secrets only after the handshake, so the FIRST application record --
        // which for a call is the INVITE, carrying the original SDP offer --
        // is on the wire before any keylog line for it. Narrowing the watch
        // interval cannot close that; the keys are written after the record
        // they protect, so the only fix is to try it again later.
        self.unread.failed(src, dst);
        self.hold_for_rewind(record, src, dst, timestamp.unwrap_or_else(chrono::Utc::now));
        None
    }

    /// Keep one unopened record for a later retry, within the byte budget.
    ///
    /// Evicts oldest-first, and COUNTS what it evicted. A buffer that quietly
    /// forgot would turn "we never had the keys" and "we had them and threw
    /// the record away" into the same silent outcome.
    fn hold_for_rewind(
        &mut self,
        record: &TlsRecord,
        src: SocketAddr,
        dst: SocketAddr,
        timestamp: chrono::DateTime<chrono::Utc>,
    ) {
        // The capture clock advances whether or not anything is held, so a
        // run that stops holding still ages what it already has.
        if self.newest_seen.is_none_or(|n| timestamp > n) {
            self.newest_seen = Some(timestamp);
        }
        // Nothing to wait for, so nothing to hold. See `keys_may_still_arrive`.
        if !self.keys_may_still_arrive {
            return;
        }
        let cost = record.payload.len();
        // A single record larger than the whole budget is not held: evicting
        // everything to make room for one that may never open trades a
        // certainty for a maybe.
        if cost > REWIND_BUDGET_BYTES {
            self.rewind_evicted += 1;
            crate::capture::note_tls_record_late_evicted();
            return;
        }
        if !self.rewind_pending.contains_key(&(src, dst))
            && self.rewind_pending.len() >= MAX_REWIND_DIRECTIONS
            && let Some((_, dropped)) = self.rewind_pending.shift_remove_index(0)
        {
            {
                for r in &dropped {
                    self.rewind_bytes -= r.record.payload.len();
                    self.rewind_evicted += 1;
                    crate::capture::note_tls_record_late_evicted();
                }
            }
        }
        let queue = self.rewind_pending.entry((src, dst)).or_default();
        if queue.len() >= MAX_REWIND_PER_DIRECTION
            && let Some(old) = queue.pop_front()
        {
            self.rewind_bytes -= old.record.payload.len();
            self.rewind_evicted += 1;
            crate::capture::note_tls_record_late_evicted();
        }
        queue.push_back(PendingRecord {
            record: record.clone(),
            src,
            dst,
            timestamp,
        });
        self.rewind_bytes += cost;

        // Global budget last, across every direction.
        while self.rewind_bytes > REWIND_BUDGET_BYTES {
            let Some((key, queue)) = self.rewind_pending.iter_mut().next() else {
                break;
            };
            let key = *key;
            match queue.pop_front() {
                Some(old) => {
                    self.rewind_bytes -= old.record.payload.len();
                    self.rewind_evicted += 1;
                    crate::capture::note_tls_record_late_evicted();
                    if self
                        .rewind_pending
                        .get(&key)
                        .is_some_and(std::collections::VecDeque::is_empty)
                    {
                        self.rewind_pending.shift_remove(&key);
                    }
                }
                None => {
                    self.rewind_pending.shift_remove(&key);
                }
            }
        }
    }

    /// Try every held record again, returning the ones that now open.
    ///
    /// Call this after keys load. A record that opens is removed; one that
    /// still does not is KEPT, because a keylog is written per session and one
    /// session's secrets arriving says nothing about another's.
    ///
    /// The replay tries the sequence it already has and never moves the
    /// lock-on floor -- see the note in `try_decrypt_with_session`. Reading a
    /// failed replay as "the sequence must be later" walks the floor past the
    /// INVITE at seq 0 and takes the whole call dark.
    pub fn rewind(&mut self) -> Vec<RecoveredRecord> {
        if self.rewind_pending.is_empty() {
            return Vec::new();
        }
        self.ensure_sessions_populated();

        let mut recovered = Vec::new();
        let mut still: IndexMap<
            (SocketAddr, SocketAddr),
            std::collections::VecDeque<PendingRecord>,
        > = IndexMap::new();
        let mut held_bytes = 0usize;

        let cutoff = self
            .newest_seen
            .map(|n| n - chrono::Duration::seconds(REWIND_MAX_AGE_SECS));
        let mut trials = 0usize;

        let drained: Vec<(
            (SocketAddr, SocketAddr),
            std::collections::VecDeque<PendingRecord>,
        )> = self.rewind_pending.drain(..).collect();
        for (dir, queue) in drained {
            for item in queue {
                // Too old to still be waiting on a key: retire it rather
                // than re-sweep it on every key load for the rest of the run.
                if cutoff.is_some_and(|c| item.timestamp < c) {
                    self.rewind_evicted += 1;
                    crate::capture::note_tls_record_late_evicted();
                    continue;
                }
                // Trial budget spent: keep the rest untried and pick them up
                // at the next key load rather than stalling the packet loop.
                if trials >= REWIND_TRIALS_PER_SWEEP {
                    held_bytes += item.record.payload.len();
                    still.entry(dir).or_default().push_back(item);
                    continue;
                }
                let Self {
                    sessions,
                    crypto,
                    decrypted_count,
                    lockon_budget,
                    lockon_window,
                    unread,
                    ..
                } = self;
                let lockon_window = *lockon_window;
                let crypto = crypto.as_ref();
                let mut opened = None;
                for session in sessions.values_mut() {
                    // A session pinned to a different connection cannot open
                    // this record; skipping saves two AEAD opens per session.
                    if session
                        .client_addr
                        .is_some_and(|a| a != item.src.ip() && a != item.dst.ip())
                    {
                        continue;
                    }
                    trials += 1;
                    if let Some(record) = try_decrypt_with_session(
                        session,
                        crypto,
                        &item.record,
                        item.src.ip(),
                        item.dst.ip(),
                        LockOn {
                            budget: lockon_budget,
                            window: lockon_window,
                            replay: true,
                        },
                    ) {
                        unread.opened(item.src, item.dst, record.record, true);
                        opened = Some(record.application_data);
                        break;
                    }
                }
                match opened {
                    // A session ticket or a KeyUpdate: read, nothing to hand on.
                    Some(None) => {}
                    Some(Some(plaintext)) => {
                        *decrypted_count += 1;
                        crate::capture::note_tls_record_decrypted();
                        self.rewind_recovered += 1;
                        crate::capture::note_tls_record_late_recovered();
                        recovered.push(RecoveredRecord {
                            plaintext,
                            timestamp: item.timestamp,
                            src: item.src,
                            dst: item.dst,
                        });
                    }
                    None => {
                        held_bytes += item.record.payload.len();
                        still.entry(dir).or_default().push_back(item);
                    }
                }
            }
        }

        self.rewind_pending = still;
        self.rewind_bytes = held_bytes;
        // Oldest first, by the time each record ARRIVED. The hold is drained
        // one direction at a time, and the server's handshake flight is held
        // first, so without this a recovered 183 or 200 carrying the rewritten
        // SDP is emitted ahead of the INVITE that offered it -- and the
        // offer/answer pass then labels the rewrite as the offer. That is the
        // same false media mismatch this work exists to remove, arriving by a
        // different route. Stable, so records from one packet keep wire order.
        recovered.sort_by_key(|r| r.timestamp);
        if !recovered.is_empty() {
            tracing::info!(
                "TLS late decrypt: recovered {} record(s) that arrived before their keys",
                recovered.len()
            );
        }
        recovered
    }

    /// Replay held records, but only if keys have loaded since the last time.
    ///
    /// The guard is what keeps this off the hot path: without it every packet
    /// would retry the whole hold against an unchanged key set -- work that
    /// cannot succeed by construction, paid per packet against a stated
    /// 100K pps target.
    pub fn rewind_if_keys_changed(&mut self) -> Vec<RecoveredRecord> {
        if self.keylog_generation == self.last_rewind_generation {
            return Vec::new();
        }
        self.last_rewind_generation = self.keylog_generation;
        self.rewind()
    }

    /// Declare that more key material can still arrive during this run.
    ///
    /// Set for `--keylog-watch`, `--keylog-fd`, and captures carrying DSB
    /// blocks. Without it the late-decrypt hold is disabled, because a record
    /// that cannot open against a key set that will never change cannot open
    /// later either.
    pub fn set_keys_may_still_arrive(&mut self, yes: bool) {
        self.keys_may_still_arrive = yes;
    }

    /// Generation of the loaded keylog; bumped whenever entries load.
    ///
    /// A caller replays only when this moves. Without it every packet would
    /// re-try the whole hold against an unchanged key set -- work that cannot
    /// succeed, on the hot path.
    pub fn keylog_generation(&self) -> u64 {
        self.keylog_generation
    }

    /// How many held records a rewind has recovered, and how many the byte
    /// budget dropped before one could.
    pub fn rewind_stats(&self) -> (u64, u64) {
        (self.rewind_recovered, self.rewind_evicted)
    }

    /// Set how wide the sequence search may become, in records.
    ///
    /// The ceiling, not work always done: the search stops at the first
    /// candidate that authenticates, so a connection captured from its
    /// handshake costs one trial whatever this is. Zero is rejected rather
    /// than silently disabling lock-on — a capture that joined an established
    /// connection would then never decrypt, with nothing saying why.
    pub fn set_lockon_window(&mut self, records: u64) {
        if records > 0 {
            self.lockon_window = records;
        }
    }

    /// Derive sessions for the client randoms the key store marked: those a
    /// key or a ServerHello arrived for since the last call.
    ///
    /// Work per call is the marked client randoms only, not the whole key
    /// log. A client random whose session is final is skipped; a
    /// `rederivable` one is derived again and replaced only when its keys
    /// change, so its sequence state survives a re-derivation that binds it
    /// to the same handshake. A ServerHello whose client random now has a
    /// final session is no longer needed and leaves `observed_handshakes`.
    fn ensure_sessions_populated(&mut self) {
        if self.keylog.is_empty() {
            return;
        }
        // Split the borrow into disjoint field references so the TLS 1.2
        // handshake-matching path can iterate `observed_handshakes` by reference
        // while inserting into `sessions`.
        let Self {
            keylog,
            sessions,
            crypto,
            observed_handshakes,
            session_tick,
            ..
        } = self;
        let marked =
            keylog.take_dirty(|cr| sessions.contains_key(&TlsSessionKey { client_random: *cr }));
        if marked.is_empty() {
            return;
        }
        let mut settled: Vec<[u8; 32]> = Vec::new();
        let handshakes = HandshakeIndex::of(observed_handshakes);
        for cr in &marked {
            let session_key = TlsSessionKey { client_random: *cr };
            if sessions.get(&session_key).is_some_and(|s| !s.rederivable) {
                continue;
            }
            let Some(group) = keylog.group(cr) else {
                continue;
            };
            let entries: Vec<&KeyLogEntry> = group.iter().collect();
            warn_on_conflicting_traffic_secrets(&entries);

            let own = handshakes.of_client(cr);
            let mut derived = match tls13_session_from_keylog(crypto.as_ref(), cr, &entries, own) {
                Ok(session) => session,
                Err(UnsupportedSuite) => continue,
            };
            if let Some(session) =
                tls12_session_from_keylog(crypto.as_ref(), cr, &entries, own, &handshakes.unpaired)
            {
                derived = Some(session);
            }
            let Some(mut session) = derived else {
                continue;
            };
            if !session.rederivable {
                settled.push(*cr);
            }
            if let Some(old) = sessions.get_mut(&session_key)
                && old.client_write_key == session.client_write_key
                && old.server_write_key == session.server_write_key
            {
                old.rederivable = session.rederivable;
                continue;
            }
            session.last_used = Self::next_tick(session_tick);
            sessions.insert(session_key, session);
        }
        if !settled.is_empty() {
            observed_handshakes.retain(|h| h.client_random.is_none_or(|cr| !settled.contains(&cr)));
        }
        self.enforce_session_limit();
        self.enforce_keylog_limit();
    }
}

impl TlsSession {
    /// Whether nothing says this session's keys are right: it was bound to a
    /// ServerHello whose client random is unknown, and it has opened no record.
    fn is_guess(&self) -> bool {
        self.rederivable && !self.locked_client && !self.locked_server
    }

    /// A session at the start of its record stream: nothing decrypted yet, no
    /// direction locked on, no lock-on floor, no traffic secrets kept.
    ///
    /// # Arguments
    ///
    /// * `version` — the record-layer framing.
    /// * `keys` — client write key, server write key, client write IV,
    ///   server write IV, in that order.
    /// * `cipher_suite` — the suite the keys belong to.
    /// * `handshake_seen` — whether this session's own handshake was watched.
    fn at_stream_start(
        version: SessionVersion,
        keys: Tls12KeyBlock,
        cipher_suite: CipherSuite,
        handshake_seen: bool,
    ) -> Self {
        let (client_write_key, server_write_key, client_write_iv, server_write_iv) = keys;
        Self {
            client_secret: Vec::new(),
            server_secret: Vec::new(),
            version,
            client_write_key,
            server_write_key,
            client_write_iv,
            server_write_iv,
            cipher_suite,
            sequence_client: 0,
            sequence_server: 0,
            locked_client: false,
            locked_server: false,
            lockon_attempts: 0,
            lockon_floor: Vec::new(),
            handshake_seen,
            client_addr: None,
            rederivable: false,
            last_used: 0,
            announced: false,
        }
    }
}

/// The secret of the LAST entry under `label`, if any.
///
/// The last, not the first. eCapture's own extraction hooks fire on every
/// `SSL_write` on the connection (confirmed live: its debug log shows a
/// dozen+ "mastersecret event"s for the same client_random within the same
/// handshake), not once at the point the traffic secret is actually derived.
/// An early hook firing mid-handshake can log a premature snapshot under the
/// same CLIENT_TRAFFIC_SECRET_0/SERVER_TRAFFIC_SECRET_0 label before the real
/// post-handshake secret is established; taking the first match locked onto
/// that stale value permanently for the connection's whole life. Confirmed
/// live with an independent reference AES-GCM decrypt (not sipnab's own
/// code): a session derived from the first-seen entry never decrypted a
/// single real record, on both a long-lived persistent connection and a
/// brand-new one — ruling out staleness-over-time and pointing squarely at
/// picking the wrong entry within one handshake.
fn latest_secret<'e>(entries: &[&'e KeyLogEntry], label: &str) -> Option<&'e Vec<u8>> {
    entries
        .iter()
        .rev()
        .find(|e| e.label == label)
        .map(|e| &e.secret)
}

/// Warn when one client_random's entries carry two DIFFERENT secrets under
/// the same TLS 1.3 traffic-secret label. At most one line per label.
///
/// Two entries under one label for one client_random that DISAGREE are the
/// signature of a mid-life re-attach, and which one is right is not
/// decidable here. eCapture dedups per (label, client_random) and truncates
/// on start, so a single run yields one entry; more than one means the log
/// was reloaded across an extractor restart. If a KeyUpdate happened in
/// between, OpenSSL's tls13_update_key() overwrote the traffic secret in
/// place and the later entry is a ratcheted secret still labeled _0, which
/// cannot open records from before the ratchet. Say so rather than pick
/// silently: the operator can restart the connection and get an unambiguous
/// log.
fn warn_on_conflicting_traffic_secrets(entries: &[&KeyLogEntry]) {
    for label in ["CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"] {
        if label_has_conflicting_secrets(entries, label) {
            tracing::warn!(
                "{label} for this session was logged more than once with \
                 different values; using the latest. A key log reloaded \
                 across an extractor restart can carry a secret rotated \
                 by a TLS 1.3 KeyUpdate, which cannot decrypt records \
                 from before the rotation. Restart the connection while \
                 capturing for an unambiguous log."
            );
        }
    }
}

/// Whether any entry under `label` carries a secret different from the
/// first entry under it.
fn label_has_conflicting_secrets(entries: &[&KeyLogEntry], label: &str) -> bool {
    let mut secrets = entries
        .iter()
        .filter(|e| e.label == label)
        .map(|e| &e.secret);
    let Some(first) = secrets.next() else {
        return false;
    };
    secrets.any(|s| s != first)
}

/// A TLS 1.3 session sipnab cannot decrypt: its ServerHello names another
/// suite, or no supported suite has a secret of that length. The client_random
/// it was logged under is skipped entirely, its TLS 1.2 entry included.
#[derive(Debug)]
struct UnsupportedSuite;

/// Derive a TLS 1.3 session for `cr` from its `entries`' latest
/// CLIENT_TRAFFIC_SECRET_0 and SERVER_TRAFFIC_SECRET_0.
///
/// # Returns
///
/// The session; or `None` when a traffic secret is missing or key derivation
/// failed, in which case a TLS 1.2 CLIENT_RANDOM entry for the same
/// client_random may still yield one.
///
/// # Errors
///
/// [`UnsupportedSuite`] when the ServerHello names a suite sipnab does not
/// open, or the client secret is neither 32 nor 48 bytes.
///
/// # Side effects
///
/// Logs the session at `info` when it is ready, and at `debug` why it is
/// not when a secret was found but no session came of it.
fn tls13_session_from_keylog(
    crypto: &dyn CryptoBackend,
    cr: &[u8; 32],
    entries: &[&KeyLogEntry],
    own: &[&HandshakeInfo],
) -> std::result::Result<Option<TlsSession>, UnsupportedSuite> {
    let (Some(cs), Some(ss)) = (
        latest_secret(entries, "CLIENT_TRAFFIC_SECRET_0"),
        latest_secret(entries, "SERVER_TRAFFIC_SECRET_0"),
    ) else {
        return Ok(None);
    };
    // The ServerHello names the suite. Without it, the length of the secret
    // (its hash) is all there is, and 32 bytes is AES-128-GCM or
    // ChaCha20-Poly1305.
    let hello = own.first();
    if let Some(code) = hello.and_then(|h| h.cipher_suite_code)
        && !CipherSuite::opens(code)
    {
        tracing::debug!(
            "Skipping session {}: sipnab does not decrypt cipher suite 0x{code:04X}",
            hex_id(cr)
        );
        return Err(UnsupportedSuite);
    }
    let suite = match cs.len() {
        32 => CipherSuite::Aes128Gcm,
        48 => CipherSuite::Aes256Gcm,
        _ => {
            tracing::debug!(
                "Skipping session with unsupported secret length: {}",
                cs.len()
            );
            return Err(UnsupportedSuite);
        }
    };

    // Did we watch this session's own handshake? If so the record
    // stream starts at 0 and a failed open is the wrong key, not a
    // later sequence -- see `TlsSession::handshake_seen`.
    let saw_handshake = hello.is_some();

    match (
        derive_key_iv(crypto, cs, suite),
        derive_key_iv(crypto, ss, suite),
    ) {
        (Ok((ck, civ)), Ok((sk, siv))) => {
            tracing::info!(
                "TLS session ready [session={}, cipher={}]",
                hex_id(cr),
                suite
            );
            let mut session = TlsSession::at_stream_start(
                SessionVersion::Tls13,
                (ck, sk, civ, siv),
                suite,
                saw_handshake,
            );
            session.client_secret = cs.clone();
            session.server_secret = ss.clone();
            Ok(Some(session))
        }
        (Err(e), _) | (_, Err(e)) => {
            tracing::debug!("Failed to derive keys for session {}: {e}", hex_id(cr));
            Ok(None)
        }
    }
}

/// Whether a ServerHello that chose the suite `code`, and whose ClientHello
/// was not seen, may key a TLS 1.2 `CLIENT_RANDOM` entry: a suite sipnab opens,
/// and not one of TLS 1.3 (0x13xx,
/// [RFC 8446 appendix B.4](https://www.rfc-editor.org/rfc/rfc8446.html#appendix-B.4)),
/// whose keys no such entry holds.
fn may_key_a_guess(code: Option<u16>) -> bool {
    code.is_some_and(|code| CipherSuite::opens(code) && code >> 8 != 0x13)
}

/// The observed handshakes, sorted once by client random for a batch of
/// derivations: a batch may be the whole key log, and a walk over every
/// handshake for each of its keys is the product of two tables.
struct HandshakeIndex<'h> {
    /// The ones whose ClientHello was seen, by its random, oldest first.
    by_client: HashMap<[u8; 32], Vec<&'h HandshakeInfo>>,
    /// The ones whose ClientHello was not seen, oldest first.
    unpaired: Vec<&'h HandshakeInfo>,
}

impl<'h> HandshakeIndex<'h> {
    /// The index of `observed`.
    fn of(observed: &'h [HandshakeInfo]) -> Self {
        let mut index = Self {
            by_client: HashMap::new(),
            unpaired: Vec::new(),
        };
        for hs in observed {
            match hs.client_random {
                Some(cr) => index.by_client.entry(cr).or_default().push(hs),
                None => index.unpaired.push(hs),
            }
        }
        index
    }

    /// The handshakes that answered the ClientHello of `cr`.
    fn of_client(&self, cr: &[u8; 32]) -> &[&'h HandshakeInfo] {
        self.by_client.get(cr).map_or(&[], Vec::as_slice)
    }
}

/// Derive a TLS 1.2 session for `cr` from its CLIENT_RANDOM entry: the
/// master secret, keyed against the first candidate handshake whose
/// server_random and supported cipher suite yield keys.
///
/// The candidates are `own`, the handshakes whose ClientHello random is `cr`.
/// Only when there is none (e.g. the ClientHello predates the capture) are
/// they the `unpaired` ones, whose client random is unknown — never a
/// handshake bound to a DIFFERENT session, which would silently derive keys
/// from the wrong server_random.
///
/// # Side effects
///
/// Logs the session at `info` when it is ready, and at `debug` each
/// candidate that could not be used.
fn tls12_session_from_keylog(
    crypto: &dyn CryptoBackend,
    cr: &[u8; 32],
    entries: &[&KeyLogEntry],
    own: &[&HandshakeInfo],
    unpaired: &[&HandshakeInfo],
) -> Option<TlsSession> {
    // TLS 1.2 CLIENT_RANDOM: derive keys via the full TLS PRF if we have
    // a master_secret and an observed ServerHello with matching parameters.
    let ms = entries
        .iter()
        .find(|e| e.label == "CLIENT_RANDOM")
        .map(|e| &e.secret)?;
    let candidates = if own.is_empty() { unpaired } else { own };
    let mut session = candidates
        .iter()
        .find_map(|hs| tls12_session_for_handshake(crypto, cr, ms, hs))?;
    // Bound by the fallback, it may be bound to the wrong handshake; its own
    // ServerHello arriving later must be able to replace it.
    session.rederivable = own.is_empty();
    Some(session)
}

/// The TLS 1.2 session master secret `ms` of `cr` yields against one
/// observed handshake `hs`, or `None` when `hs` lacks a server_random or
/// cipher suite, the suite is unsupported, or key derivation fails.
///
/// # Side effects
///
/// Logs at `info` on success and at `debug` for an unsupported suite or a
/// derivation failure.
fn tls12_session_for_handshake(
    crypto: &dyn CryptoBackend,
    cr: &[u8; 32],
    ms: &[u8],
    hs: &HandshakeInfo,
) -> Option<TlsSession> {
    let server_random = hs.server_random?;
    let cipher_code = hs.cipher_suite_code?;
    let Some(suite) = CipherSuite::from_code_point(cipher_code) else {
        tracing::debug!(
            "Unsupported TLS 1.2 cipher suite 0x{:04X} for session {}",
            cipher_code,
            hex_id(cr)
        );
        return None;
    };
    match derive_tls12_keys(crypto, ms, cr, &server_random, suite) {
        Ok(keys) => {
            tracing::info!(
                "TLS 1.2 session ready [session={}, cipher={}]",
                hex_id(cr),
                suite
            );
            Some(TlsSession::at_stream_start(
                SessionVersion::Tls12,
                keys,
                suite,
                false,
            ))
        }
        Err(e) => {
            tracing::debug!(
                "Failed to derive TLS 1.2 keys for session {}: {e}",
                hex_id(cr)
            );
            None
        }
    }
}

/// Warn, the first time `warned` is claimed, that a ClientHello is being
/// evicted before its ServerHello can be paired.
///
/// Evicting means a CLIENT_RANDOM is discarded before its ServerHello
/// arrives, so that session never decrypts. Nothing said so: decryption
/// simply stopped working for some sessions and not others, which reads as a
/// bad keylog or a broken tap rather than a cap.
///
/// Warned once per process; the condition persists while the tap is busy and
/// a line per handshake would be its own flood.
/// Log `message` at `warn` the first time `warned` is passed, and never again
/// in this process.
fn warn_once(warned: &std::sync::atomic::AtomicBool, message: impl FnOnce() -> String) {
    if !warned.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!("{}", message());
    }
}

/// Say once per `warned` latch that the pending-handshake table is full and
/// its oldest entry is dropped before a ServerHello paired it.
fn warn_handshake_eviction(warned: &std::sync::atomic::AtomicBool) {
    if !warned.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!(
            "TLS: {MAX_PENDING_HANDSHAKE_CONNS} handshakes are already \
             waiting for a ServerHello, so the oldest is being dropped \
             before it can be paired. Sessions evicted this way never \
             decrypt, and the keylog is not at fault — the tap is seeing \
             more concurrent handshakes than sipnab tracks."
        );
    }
}

/// Forward sequence-number search window for a direction that has already
/// produced plaintext.
///
/// Covers records the capture never saw — a kernel drop, a segment that could
/// not be reassembled — so that one gap does not end decryption for the rest
/// of the connection.
const SEQ_RESYNC_WINDOW: u64 = 16;

/// Forward sequence-number search window for a direction that has not yet
/// produced plaintext.
///
/// A capture started against a connection that was already running joins the
/// record stream part-way through, and nothing on the wire carries the record
/// number: both TLS versions derive their per-record nonce from a counter the
/// two endpoints keep privately ([RFC 8446 section 5.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.3)). Seeing the handshake would
/// not help either — the counter is a function of how many records have gone
/// by, not of anything in the ClientHello. The only way to recover it is to
/// try, and the AEAD tag makes trying safe: a wrong sequence number cannot
/// forge a passing tag, at 2^-128 per attempt for AES-GCM. This window is
/// therefore the answer to "how far into an established connection may a
/// capture start and still be readable". Defined beside the report type that
/// quotes it to the operator, so the search and the message cannot drift apart.
const SEQ_LOCKON_WINDOW: u64 = crate::capture::TLS_SEQ_LOCKON_WINDOW;

/// Ceiling on lock-on trials for one run.
///
/// Every loaded session is tried against every ApplicationData record, so a
/// session whose keys belong to some other connection would burn the whole
/// lock-on window on each record it is offered. The budget makes that worst
/// case a bounded one-off instead of a per-record cost across a large capture;
/// once it is spent, searches get what [`LOCKON_TRIALS_PER_RECORD`] gives back.
/// A direction that has locked on needs none of it.
///
/// Eight full windows, of which one address pair may spend half of what the
/// others left ([`LockonBudget::allowance`]). Four windows are two for each of
/// the two keys a record is tried under. Records no key opens are the normal
/// case on a busy host. The share keeps one connection from spending the whole
/// run's allowance, so that a later one that can lock on still has trials
/// left.
const LOCKON_TRIAL_BUDGET: u64 = 1 << 23;

/// Lock-on trials each ApplicationData record gives back to the run, up to
/// [`LOCKON_TRIAL_BUDGET`].
///
/// A spent budget fills again, so sessions joined later in a long run can
/// still lock on, whatever the records before them were.
/// The figure of 64 is what a record
/// already costs with two sessions loaded ([`SEQ_RESYNC_WINDOW`] under both
/// keys of each), so a record does not get dearer by more than that, and the
/// budget is whole again after 131,072 records.
const LOCKON_TRIALS_PER_RECORD: u64 = 64;

/// Most address pairs whose spending [`LockonBudget`] remembers. The one that
/// searched longest ago goes first, and starts again with a share of what is
/// left by then.
const MAX_LOCKON_SPENDERS: usize = 1024;

/// Most wire directions one session keeps a lock-on floor for.
///
/// A session's own connection has two. Every other entry comes from a record
/// its keys did not open, whose addresses the sender chose, and each record is
/// looked up in the list.
const MAX_LOCKON_PAIRS: usize = 64;

/// The run's lock-on trials, and who spent them.
struct LockonBudget {
    /// Trials left of [`LOCKON_TRIAL_BUDGET`].
    left: u64,
    /// Trials spent by wire direction.
    spent: crate::lru::LruMap<(IpAddr, IpAddr), u64>,
}

impl LockonBudget {
    /// The whole budget, unspent.
    fn new() -> Self {
        Self {
            left: LOCKON_TRIAL_BUDGET,
            spent: crate::lru::LruMap::new(MAX_LOCKON_SPENDERS),
        }
    }

    /// Add what one record gives back.
    fn earn(&mut self) {
        self.left = self
            .left
            .saturating_add(LOCKON_TRIALS_PER_RECORD)
            .min(LOCKON_TRIAL_BUDGET);
    }

    /// What `pair` may still spend: half of what the other pairs left, less
    /// what it spent already.
    fn allowance(&self, pair: (IpAddr, IpAddr)) -> u64 {
        let spent = self.spent.peek(&pair).copied().unwrap_or(0);
        (self.left.saturating_add(spent) / 2)
            .saturating_sub(spent)
            .min(self.left)
    }

    /// Take `trials` made on a record of `pair`.
    fn charge(&mut self, pair: (IpAddr, IpAddr), trials: u64) {
        self.left = self.left.saturating_sub(trials);
        let spent = self.spent.get_or_insert_with(pair, || 0);
        *spent = spent.saturating_add(trials);
    }
}

/// Try to decrypt a record using a specific session's keys.
///
/// Borrows a single [`TlsSession`] and the crypto backend directly (rather than
/// re-looking-up the session by key), so the caller can iterate `sessions` in
/// place without cloning session keys. Key material stays owned by `session`;
/// its `Drop`/zeroize behavior is unaffected.
///
/// How much searching one decrypt attempt may do, and whether it may move
/// the floor afterwards.
///
/// Bundled rather than passed loose because the three travel together and are
/// only meaningful together: `replay` decides whether `budget` and `window`
/// are consulted at all.
struct LockOn<'a> {
    /// The run's remaining allowance for searching an unestablished sequence.
    budget: &'a mut LockonBudget,
    /// Ceiling on how far forward one record may search.
    window: u64,
    /// True when this is a replay of a record held from before its keys
    /// existed. A replay tries the sequence it already has and never advances
    /// the lock-on floor.
    replay: bool,
}

/// A record a session opened.
struct Opened {
    /// The application data, or `None` for a TLS 1.3 post-handshake message:
    /// a session ticket or a KeyUpdate.
    application_data: Option<Vec<u8>>,
    /// Which record it was.
    record: OpenedRecord,
}

/// Try to decrypt a record using a specific session's keys.
///
/// Borrows a single [`TlsSession`] and the crypto backend directly (rather than
/// re-looking-up the session by key), so the caller can iterate `sessions` in
/// place without cloning session keys. Key material stays owned by `session`;
/// its `Drop`/zeroize behavior is unaffected.
///
/// `lockon.budget` is the run's remaining allowance for searching a sequence
/// number that has not been established yet; see [`LOCKON_TRIAL_BUDGET`].
fn try_decrypt_with_session(
    session: &mut TlsSession,
    crypto: &dyn CryptoBackend,
    record: &TlsRecord,
    src_addr: IpAddr,
    dst_addr: IpAddr,
    lockon: LockOn<'_>,
) -> Option<Opened> {
    let LockOn {
        budget: lockon_budget,
        window: lockon_window,
        replay,
    } = lockon;
    let directions = candidate_directions(session.client_addr, src_addr, dst_addr);

    // Refuse TLS 1.2 CBC: those suites are MAC-then-encrypt, and sipnab
    // does not verify their record MAC.
    // So it puts out no plaintext of their records.
    // AEAD suites (AES-GCM), which are authenticated by
    // `aws-lc-rs`'s `open_in_place`, remain fully supported.
    if session.cipher_suite.is_cbc() {
        tracing::debug!(
            "TLS 1.2 CBC record not decrypted (suite {:?}): MAC verification \
             unsupported; refusing to emit unauthenticated plaintext",
            session.cipher_suite
        );
        return None;
    }

    // Read ONCE per record. Both key guesses must be tried over the SAME
    // range: advancing between them would try the client key over one span and
    // the server key over the next, which proves nothing about either.
    let pair = (src_addr, dst_addr);
    let pair_floor = session.lockon_floor_for(pair);
    let mut searched: Option<u64> = None;
    // Fixed for this record, like `pair_floor`. Computing it per direction
    // lets the attempt counter advance between the two key guesses, so one key
    // searches a narrower span than the other — and if the narrow one is the
    // CORRECT key, the record is missed while the wrong key sweeps past it.
    let record_window = SEQ_RESYNC_WINDOW
        .saturating_mul(1u64 << session.lockon_attempts.min(24))
        .min(lockon_window);
    // One share for each key, fixed here for the same reason. Read again after
    // the first key had spent, a short budget left the second key a narrower
    // span, and the floor then rose past numbers it was never tried on.
    let share = lockon_budget.allowance(pair) / directions.len().max(1) as u64;

    for &is_client_to_server in directions {
        let (seq, locked) = session.direction_position(is_client_to_server);

        // Not locked on means the counter is a guess, so the base is the
        // floor earlier failures established for THIS wire direction, not the
        // role's counter — see `lockon_floor`.
        let seq = if locked { seq } else { pair_floor };
        let mut trials = 0u64;
        // The floor is a conclusion from records that failed, and in TLS 1.3 a
        // capture without the hellos fails on the rest of the handshake first:
        // those records prove nothing about the application counter, which
        // still begins at zero. So the start of the stream stays in the search
        // until the direction opens a record.
        let again = if !locked && seq > 0 && session.version == SessionVersion::Tls13 {
            SEQ_RESYNC_WINDOW.min(seq - 1).min(share / 2)
        } else {
            0
        };
        let window = sequence_search_window(replay, locked, record_window, share - again);
        let from_start = if again > 0 {
            session.open_record(crypto, record, is_client_to_server, 0, again, &mut trials)
        } else {
            None
        };
        let decrypted = from_start.or_else(|| {
            session.open_record(
                crypto,
                record,
                is_client_to_server,
                seq,
                window,
                &mut trials,
            )
        });
        if !locked && !replay {
            lockon_budget.charge(pair, trials);
            if decrypted.is_none() {
                // Only a direction still guessing escalates. A failure here is
                // the evidence that the next search should be wider, and it is
                // the ONLY thing that widens it — without this the ceiling is
                // never reached and a long-lived trunk stays unreadable.

                // Raise the floor past what was just ruled out. Searching
                // `[seq, seq+window)` and failing proves this record's number
                // is at least `seq+window`, and a direction's records only
                // count upward, so the next one may start there rather than
                // back at zero. Without this the ceiling bounds not just what
                // one record costs but what the connection can EVER reach, and
                // a trunk older than the ceiling stays unreadable however much
                // traffic arrives. Records the capture missed only make this
                // bound more conservative — the true number is higher still —
                // so the floor can lag the truth but never pass it.
                searched = Some(searched.unwrap_or(0).max(window));
            } else {
                session.lockon_attempts = 0;
            }
        }

        if let Some((plaintext, used_seq, inner_type)) = decrypted {
            session.lock_on(is_client_to_server, used_seq, src_addr, dst_addr);
            let key_update = is_key_update(session.version, inner_type, &plaintext);
            if key_update {
                session.follow_key_update(crypto, is_client_to_server);
            }
            return Some(Opened {
                application_data: application_data(plaintext, inner_type),
                record: OpenedRecord {
                    sequence: used_seq,
                    tls13: session.version == SessionVersion::Tls13,
                    key_update,
                },
            });
        }
    }

    // Every key guess failed over `[pair_floor, pair_floor + searched)`, so
    // this direction's own number is past that span whichever role is right.
    // Advance once, here, rather than inside the loop.
    //
    // NEVER on a replay. A replayed record is one held from before the keys
    // existed, and in TLS 1.3 the record layer disguises handshake records as
    // ApplicationData -- so the hold is full of EncryptedExtensions,
    // Certificate and Finished, sealed under the HANDSHAKE traffic secret that
    // no application key will ever open. Reading those failures as "the
    // sequence must be further on" walks the floor past 0, and the INVITE at
    // seq 0 is then permanently below it: the feature buries the record it was
    // written to recover. Found by Dan Jenkins on a live trunk, against a
    // first draft that replayed through this same search -- it reported
    // `recovered 0 of 3` and then decrypted nothing for the rest of the call,
    // which is worse than the defect it fixes. A failed replay means "not this
    // key", never "later than this".
    if let Some(width) = searched
        && !replay
        && !session.handshake_seen
    {
        session.raise_lockon_floor(pair, pair_floor.saturating_add(width));
    }

    None
}

/// The directions to try a record in: `true` is client-to-server.
///
/// Both, until the session knows its client's address. An address only
/// discriminates when the two ends have different ones. A loopback connection
/// has the same IP on both sides, so `src_addr == client` is true for every
/// record and pinning the direction from it would lock the session to one
/// side and silently drop everything the other side sent. Fall back to trying
/// both; the AEAD tag decides, at no risk.
#[inline]
fn candidate_directions(
    client_addr: Option<IpAddr>,
    src_addr: IpAddr,
    dst_addr: IpAddr,
) -> &'static [bool] {
    match client_addr {
        Some(client) if src_addr != dst_addr => {
            if src_addr == client {
                &[true]
            } else {
                &[false]
            }
        }
        _ => &[true, false],
    }
}

/// How far forward to search for the sequence number that opens this record.
///
/// A direction that has decrypted before (`locked`) is counting, and needs
/// only to step over records the capture missed; one that has not is
/// guessing from zero, and the capture may have joined an established
/// connection at any record number.
///
/// A replay tries the sequence it already has and nothing beyond it.
/// Widening is how a failed replay would consume the run's lock-on budget on
/// ciphertext that can never open, starving the live path that needs it.
#[inline]
fn sequence_search_window(replay: bool, locked: bool, record_window: u64, budget: u64) -> u64 {
    if replay {
        // Replay, or a session whose handshake we watched: the sequence is
        // known, so a failed open is the wrong key rather than a later
        // record. Widening here is what lets handshake-epoch
        // ApplicationData -- which TLS 1.3 disguises under the same
        // content type, sealed with the HANDSHAKE secret no application
        // key will open -- walk the floor past the INVITE at seq 0.
        1
    } else if locked {
        SEQ_RESYNC_WINDOW
    } else {
        // Widen with each failed RECORD, not each direction: see
        // `record_window`, which is fixed before the guesses begin.
        record_window.min(budget)
    }
}

/// Whether an opened record is a TLS 1.3 post-handshake KeyUpdate: inner
/// type 22 (handshake) carrying handshake type 24.
#[inline]
fn is_key_update(version: SessionVersion, inner_type: Option<u8>, plaintext: &[u8]) -> bool {
    version == SessionVersion::Tls13 && inner_type == Some(22) && plaintext.first() == Some(&24)
}

/// The plaintext to hand the caller: only real application data.
///
/// In TLS 1.3 the OUTER content type of every protected record is 23, so a
/// NewSessionTicket or a KeyUpdate is indistinguishable from a SIP message
/// until it is opened -- the INNER type is the only thing that separates
/// them (RFC 8446 5.2). Handing handshake plaintext on looks harmless because
/// it does not parse as SIP, and is not: the caller reassembles a BYTE
/// STREAM, so ticket bytes prepend themselves to the next real message and
/// frame it as garbage. Measured on a loopback TLS call: two
/// NewSessionTickets ahead of the responses cost the `100 Trying` outright.
#[inline]
fn application_data(plaintext: Vec<u8>, inner_type: Option<u8>) -> Option<Vec<u8>> {
    if inner_type.is_some_and(|t| t != 23) {
        return None;
    }
    Some(plaintext)
}

impl TlsSession {
    /// The lock-on floor recorded for wire direction `pair`, or 0.
    #[inline]
    fn lockon_floor_for(&self, pair: (IpAddr, IpAddr)) -> u64 {
        self.lockon_floor
            .iter()
            .find(|(p, _)| *p == pair)
            .map_or(0, |(_, floor)| *floor)
    }

    /// Raise the lock-on floor of wire direction `pair` to `floor`, never
    /// lowering it, and count one more failed lock-on attempt.
    ///
    /// Once per record, for the same reason the window is: advancing per
    /// direction gives the two key guesses different spans.
    fn raise_lockon_floor(&mut self, pair: (IpAddr, IpAddr), floor: u64) {
        self.lockon_attempts = self.lockon_attempts.saturating_add(1);
        let floor = match self.lockon_floor.iter().position(|(p, _)| *p == pair) {
            Some(at) => self.lockon_floor.remove(at).1.max(floor),
            None => {
                if self.lockon_floor.len() >= MAX_LOCKON_PAIRS {
                    self.lockon_floor.remove(0);
                    super::input_limits::InputLimit::TlsLockonPairs.note(1);
                }
                floor
            }
        };
        self.lockon_floor.push((pair, floor));
    }

    /// The next expected sequence number of one direction (`true` is
    /// client-to-server), and whether that direction has locked on.
    #[inline]
    fn direction_position(&self, is_client_to_server: bool) -> (u64, bool) {
        if is_client_to_server {
            (self.sequence_client, self.locked_client)
        } else {
            (self.sequence_server, self.locked_server)
        }
    }

    /// Try to open `record` with one direction's keys, searching sequence
    /// numbers `seq..=seq + window`.
    ///
    /// Decrypt with the per-version AEAD framing. On success both paths
    /// return (plaintext, matched_seq) so the per-direction counter can
    /// resync — important for TLS 1.2, where the encrypted Finished is a
    /// Handshake record we never see, leaving the app-data counter offset,
    /// and for TLS 1.3, where the server's NewSessionTickets ride inside
    /// ApplicationData records and offset it the same way.
    ///
    /// # Returns
    ///
    /// The plaintext, the sequence number that opened it, and for TLS 1.3
    /// the inner content type; `None` when no sequence in the window opens
    /// it. `trials` is incremented once per sequence tried.
    #[inline]
    fn open_record(
        &self,
        crypto: &dyn CryptoBackend,
        record: &TlsRecord,
        is_client_to_server: bool,
        seq: u64,
        window: u64,
        trials: &mut u64,
    ) -> Option<(Vec<u8>, u64, Option<u8>)> {
        let (write_key, write_iv) = if is_client_to_server {
            (&self.client_write_key, &self.client_write_iv)
        } else {
            (&self.server_write_key, &self.server_write_iv)
        };
        match self.version {
            SessionVersion::Tls13 => {
                decrypt_tls13_record(crypto, write_key, write_iv, seq, window, record, trials)
            }
            SessionVersion::Tls12 => {
                decrypt_tls12_gcm_record(crypto, write_key, write_iv, seq, window, record, trials)
                    .map(|(pt, seq)| (pt, seq, None))
            }
        }
    }

    /// Record that one direction (`true` is client-to-server) opened a
    /// record at `used_seq`: it is locked on, its next sequence follows, and
    /// the client's address is learned if it was not known.
    fn lock_on(&mut self, is_client_to_server: bool, used_seq: u64, src: IpAddr, dst: IpAddr) {
        // Update direction tracking and sequence number
        if self.client_addr.is_none() {
            self.client_addr = Some(if is_client_to_server { src } else { dst });
        }
        if is_client_to_server {
            self.sequence_client = used_seq + 1;
            self.locked_client = true;
        } else {
            self.sequence_server = used_seq + 1;
            self.locked_server = true;
        }
    }

    /// Follow a TLS 1.3 KeyUpdate sent by one direction (`true` is
    /// client-to-server): ratchet its traffic secret, re-derive its key and
    /// IV, and restart its record counter at zero.
    ///
    /// A post-handshake KeyUpdate means this sender has rotated its
    /// application traffic secret and, per RFC 8446 5.3, restarted its record
    /// counter at zero. Follow it, or every later record from this direction
    /// is sealed under a secret sipnab does not hold at a number it is not
    /// expecting — indistinguishable from keys that were simply wrong.
    ///
    /// Only the SENDER's direction rotates here. A KeyUpdate carrying
    /// update_requested obliges the peer to send its own, which arrives as
    /// its own record and is handled when it does; inferring the peer's
    /// rotation from this message would rotate a direction that has not
    /// actually changed.
    ///
    /// # Side effects
    ///
    /// Logs at `info` when the rotation is followed. A direction with no
    /// kept secret, or a derivation that fails, is left unchanged.
    fn follow_key_update(&mut self, crypto: &dyn CryptoBackend, is_client_to_server: bool) {
        let current = if is_client_to_server {
            &self.client_secret
        } else {
            &self.server_secret
        };
        if current.is_empty() {
            return;
        }
        let info = hkdf_expand_label_info(b"traffic upd", &[], current.len() as u16);
        let hash = if current.len() == 48 {
            HashAlg::Sha384
        } else {
            HashAlg::Sha256
        };
        let Ok(next) = crypto.hkdf_expand(current, &info, current.len(), hash) else {
            return;
        };
        let Ok((k, iv)) = derive_key_iv(crypto, &next, self.cipher_suite) else {
            return;
        };
        tracing::info!(
            "TLS 1.3 KeyUpdate followed; {} traffic secret rotated and its \
             record counter reset to zero",
            if is_client_to_server {
                "client"
            } else {
                "server"
            }
        );
        if is_client_to_server {
            self.client_secret = next;
            self.client_write_key = k;
            self.client_write_iv = iv;
            self.sequence_client = 0;
        } else {
            self.server_secret = next;
            self.server_write_key = k;
            self.server_write_iv = iv;
            self.sequence_server = 0;
        }
    }
}

/// Decrypt a TLS 1.3 AEAD record ([RFC 8446 section 5.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.2)), searching forward from
/// `seq_start` across `window` sequence numbers.
///
/// The nonce is `write_iv XOR seq` and the additional data is the record
/// header. Nothing on the wire carries `seq`, so a capture that did not start
/// with the connection has to find the counter rather than know it — seeing
/// the handshake would not help, because the counter is a function of how many
/// records have since gone by. The AEAD tag authenticates the choice, so only
/// the correct sequence yields plaintext. `trials` accumulates the attempts
/// made, which is what the run's lock-on budget is spent from. Returns
/// `(plaintext, matched_seq)`.
fn decrypt_tls13_record(
    crypto: &dyn CryptoBackend,
    write_key: &[u8],
    write_iv: &[u8],
    seq_start: u64,
    window: u64,
    record: &TlsRecord,
    trials: &mut u64,
) -> Option<(Vec<u8>, u64, Option<u8>)> {
    let aad = build_record_aad(record);
    for seq in seq_start..=seq_start.saturating_add(window) {
        let mut nonce = write_iv.to_vec();
        let seq_bytes = seq.to_be_bytes();
        let offset = nonce.len().saturating_sub(seq_bytes.len());
        for (i, &b) in seq_bytes.iter().enumerate() {
            if offset + i < nonce.len() {
                nonce[offset + i] ^= b;
            }
        }
        *trials += 1;
        if let Ok(mut pt) = crypto.aes_gcm_decrypt(write_key, &nonce, &aad, &record.payload) {
            // TLS 1.3: strip inner content type and zero padding. The type is
            // carried out, not dropped: a post-handshake KeyUpdate arrives as
            // inner type 22 inside an application_data record.
            let inner = strip_tls13_padding(&mut pt);
            return Some((pt, seq, inner));
        }
    }
    None
}

/// Decrypt a TLS 1.2 AES-GCM record ([RFC 5246 section 6.2.3.3](https://www.rfc-editor.org/rfc/rfc5246.html#section-6.2.3.3), RFC 5288).
///
/// The record payload is `explicit_nonce(8) ‖ ciphertext ‖ tag(16)`. The AEAD
/// nonce is `fixed_iv(4) ‖ explicit_nonce(8)` and the additional data is
/// `seq_num(8) ‖ type(1) ‖ version(2) ‖ plaintext_len(2)`.
///
/// Because the encrypted Finished message (a Handshake record) is never offered
/// to this decryptor, the application-data sequence counter can be offset; we
/// search a small forward window of sequence numbers. GCM's tag authenticates
/// the choice, so only the correct sequence yields plaintext. Returns
/// `(plaintext, matched_seq)` on success.
fn decrypt_tls12_gcm_record(
    crypto: &dyn CryptoBackend,
    write_key: &[u8],
    fixed_iv: &[u8],
    seq_start: u64,
    window: u64,
    record: &TlsRecord,
    trials: &mut u64,
) -> Option<(Vec<u8>, u64)> {
    const EXPLICIT_NONCE_LEN: usize = 8;
    const TAG_LEN: usize = 16;
    if fixed_iv.len() < 4 || record.payload.len() < EXPLICIT_NONCE_LEN + TAG_LEN {
        return None;
    }

    let explicit_nonce = &record.payload[..EXPLICIT_NONCE_LEN];
    let aead_input = &record.payload[EXPLICIT_NONCE_LEN..]; // ciphertext ‖ tag
    let plaintext_len = (aead_input.len() - TAG_LEN) as u16;

    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&fixed_iv[..4]);
    nonce[4..].copy_from_slice(explicit_nonce);

    // Content type + record version come from the 5-byte TLS 1.3-style header
    // helper (it computes the same type/version bytes we need here).
    let hdr = build_record_aad(record);
    let content_type = hdr[0];
    let version = u16::from_be_bytes([hdr[1], hdr[2]]);

    // Bounded sequence-number search to resync past unseen encrypted records.
    for seq in seq_start..=seq_start.saturating_add(window) {
        let aad = build_tls12_gcm_aad(seq, content_type, version, plaintext_len);
        *trials += 1;
        if let Ok(pt) = crypto.aes_gcm_decrypt(write_key, &nonce, &aad, aead_input) {
            return Some((pt, seq));
        }
    }
    None
}

/// Build the 13-byte TLS 1.2 AEAD additional data: `seq(8) ‖ type(1) ‖
/// version(2) ‖ plaintext_len(2)` (RFC 5246 §6.2.3.3).
fn build_tls12_gcm_aad(seq: u64, content_type: u8, version: u16, plaintext_len: u16) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = content_type;
    aad[9..11].copy_from_slice(&version.to_be_bytes());
    aad[11..13].copy_from_slice(&plaintext_len.to_be_bytes());
    aad
}

/// Build the 5-byte AAD for a TLS record (used as additional authenticated data).
fn build_record_aad(record: &TlsRecord) -> [u8; 5] {
    let ct_byte = match record.content_type {
        TlsContentType::ChangeCipherSpec => 20,
        TlsContentType::Alert => 21,
        TlsContentType::Handshake => 22,
        TlsContentType::ApplicationData => 23,
        TlsContentType::Unknown(b) => b,
    };
    let version = match record.version {
        super::tls::TlsVersion::Tls10 => 0x0301u16,
        super::tls::TlsVersion::Tls11 => 0x0302,
        super::tls::TlsVersion::Tls12 | super::tls::TlsVersion::Tls13 => 0x0303,
        super::tls::TlsVersion::Unknown(v) => v,
    };
    let len = record.length;

    let mut aad = [0u8; 5];
    aad[0] = ct_byte;
    aad[1..3].copy_from_slice(&version.to_be_bytes());
    aad[3..5].copy_from_slice(&len.to_be_bytes());
    aad
}

/// Strip TLS 1.3 inner content type and zero padding from decrypted plaintext.
///
/// In TLS 1.3, the decrypted record has the structure:
/// `[actual_content...] [zero_padding...] [content_type_byte]`
///
/// We strip the trailing content type byte and any zero padding. The
/// content type byte is always the last non-zero byte.
fn strip_tls13_padding(plaintext: &mut Vec<u8>) -> Option<u8> {
    // TLS 1.3 decrypted record structure:
    //   [actual_content] [zero_padding (0+)] [content_type_byte]
    //
    // The content type byte is the very last byte. Zero padding (if any)
    // sits between the content and the content type. We scan backwards:
    // 1. Remove the last byte (content type).
    // 2. Remove any trailing zero-padding bytes.

    if plaintext.is_empty() {
        return None;
    }

    // Step 1: Pop the content type byte (last byte in the record).
    //
    // Returned rather than dropped: a TLS 1.3 record's REAL type lives here,
    // and a post-handshake KeyUpdate arrives as inner type 22 inside an
    // ordinary application_data record. Discarding this byte made that
    // message invisible, and with it the fact that the peer had rotated its
    // traffic secret and reset its sequence number to zero (RFC 8446 5.3).
    let inner = plaintext.pop();

    // Step 2: Strip any trailing zero-padding bytes.
    while plaintext.last() == Some(&0) {
        plaintext.pop();
    }
    inner
}

/// Format first 4 bytes of a client random as a short session ID for logs.
/// No key material is exposed.
fn hex_id(cr: &[u8; 32]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}...", cr[0], cr[1], cr[2], cr[3])
}

/// Load any TLS Key Log secrets embedded in the pcapng at `path` (Decryption
/// Secrets Blocks) into `decryptor`, so a self-contained capture decrypts
/// without an external `--keylog`. Returns the number of keylog entries added;
/// a no-op (0) for non-pcapng files or files without a TLS DSB.
#[cfg(feature = "native")]
pub fn feed_embedded_secrets(path: &Path, decryptor: &mut TlsDecryptor) -> usize {
    match crate::capture::pcapng_meta::read_pcapng_metadata(path) {
        Ok(meta) => meta
            .tls_secrets
            .iter()
            .map(|s| decryptor.add_keylog_text(s))
            .sum(),
        Err(_) => 0,
    }
}

/// Unit tests for the TLS decryption engine: cipher-suite tables, ServerHello /
/// ClientHello / ClientKeyExchange parsing, TLS 1.3 and TLS 1.2 (GCM + refused
/// CBC) session derivation, the `--tls-key` RSA-kx round trip, keylog ingestion
/// / polling, and pcapng embedded-secret feeding.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::tls::{TlsContentType, TlsVersion};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A minimal crypto backend for testing that tracks calls.
    struct MockCrypto {
        /// If set, aes_gcm_decrypt returns this plaintext.
        decrypt_result: Option<Vec<u8>>,
    }

    impl CryptoBackend for MockCrypto {
        /// Return the preset `decrypt_result` plaintext, or error if none is set.
        fn aes_gcm_decrypt(
            &self,
            _key: &[u8],
            _nonce: &[u8],
            _aad: &[u8],
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>> {
            match &self.decrypt_result {
                Some(pt) => Ok(pt.clone()),
                None => anyhow::bail!("mock decrypt failure"),
            }
        }

        /// Unsupported in this mock; always errors.
        fn aes_cbc_decrypt(&self, _key: &[u8], _iv: &[u8], _ciphertext: &[u8]) -> Result<Vec<u8>> {
            anyhow::bail!("not implemented")
        }

        /// Unsupported in this mock; always errors.
        fn hmac_sha1(&self, _key: &[u8], _data: &[u8]) -> Result<Vec<u8>> {
            anyhow::bail!("not implemented")
        }

        /// Return `len` deterministic `0x42` bytes so key derivation is stable.
        fn hkdf_expand(
            &self,
            _prk: &[u8],
            _info: &[u8],
            len: usize,
            _hash: HashAlg,
        ) -> Result<Vec<u8>> {
            // Return deterministic bytes for testing
            Ok(vec![0x42u8; len])
        }
    }

    /// The TLS 1.2 PRF ([RFC 5246 section 5](https://www.rfc-editor.org/rfc/rfc5246.html#section-5)) equals one computed with ring,
    /// an implementation other than the one sipnab ships, under SHA-256 and
    /// SHA-384, for lengths that end inside and on a hash block.
    #[cfg(feature = "tls")]
    #[test]
    fn tls12_prf_matches_an_independent_implementation() -> Result<(), TestError> {
        let secret = crate::test_material::bytes_for("decrypt-prf-cross-check-secret", 48);
        let seed = crate::test_material::bytes_for("decrypt-prf-cross-check-seed", 64);
        let label = b"key expansion";
        let unused = MockCrypto {
            decrypt_result: None,
        };
        for (hash, algorithm) in [
            (HashAlg::Sha256, ring::hmac::HMAC_SHA256),
            (HashAlg::Sha384, ring::hmac::HMAC_SHA384),
        ] {
            let key = ring::hmac::Key::new(algorithm, &secret);
            let label_seed = [&label[..], &seed].concat();
            let mut a = ring::hmac::sign(&key, &label_seed).as_ref().to_vec();
            let mut expected = Vec::new();
            while expected.len() < 136 {
                let block = ring::hmac::sign(&key, &[a.as_slice(), &label_seed].concat());
                expected.extend_from_slice(block.as_ref());
                a = ring::hmac::sign(&key, &a).as_ref().to_vec();
            }
            for len in [12, 32, 48, 104, 136] {
                assert_eq!(
                    tls12_prf(&unused, &secret, label, &seed, len, hash)?,
                    expected[..len],
                    "{hash:?}, {len} bytes"
                );
            }
        }
        Ok(())
    }

    /// A key store holding `entries` as a key log read at startup would.
    fn keylog_of(entries: Vec<KeyLogEntry>) -> KeylogStore {
        KeylogStore::from_startup(entries, MAX_KEYLOG_ENTRIES)
    }

    /// Build a TLS 1.3 client/server traffic-secret keylog pair (both 32-byte
    /// secrets → AES-128-GCM) sharing one `client_random`.
    fn make_keylog_entries() -> Vec<KeyLogEntry> {
        let cr = [0xAAu8; 32];
        vec![
            KeyLogEntry {
                label: "CLIENT_TRAFFIC_SECRET_0".to_string(),
                client_random: cr.to_vec(),
                secret: crate::test_material::bytes_for("decrypt-client-traffic-secret", 32), // 32 bytes -> AES-128-GCM
            },
            KeyLogEntry {
                label: "SERVER_TRAFFIC_SECRET_0".to_string(),
                client_random: cr.to_vec(),
                secret: crate::test_material::bytes_for("decrypt-server-traffic-secret", 32),
            },
        ]
    }

    /// `parse_client_key_exchange_rsa` extracts the ciphertext from a
    /// well-formed ClientKeyExchange and returns `None` for inputs that are
    /// too short at each bound (missing type, missing length field, and a
    /// length field that claims more ciphertext than is present).
    #[test]
    fn parse_client_key_exchange_rsa_bounds() {
        // Well-formed: type(16) ‖ len(3)=0x000004 ‖ ct_len(2)=2 ‖ ct(2).
        let good = [16u8, 0, 0, 4, 0, 2, 0xAA, 0xBB];
        assert_eq!(
            parse_client_key_exchange_rsa(&good),
            Some(&[0xAAu8, 0xBB][..])
        );

        // Empty / wrong message type.
        assert_eq!(parse_client_key_exchange_rsa(&[]), None);
        assert_eq!(
            parse_client_key_exchange_rsa(&[17, 0, 0, 4, 0, 2, 0, 0]),
            None
        );

        // Truncated before the 2-byte ciphertext length field (body < 2 bytes).
        assert_eq!(parse_client_key_exchange_rsa(&[16, 0, 0, 1, 0xAA]), None);
        // No body at all after the 4-byte header.
        assert_eq!(parse_client_key_exchange_rsa(&[16, 0, 0, 0]), None);

        // Length field claims 2 ciphertext bytes but only 1 is present.
        assert_eq!(
            parse_client_key_exchange_rsa(&[16, 0, 0, 3, 0, 2, 0xAA]),
            None
        );
    }

    /// Constructing a decryptor with no keylog path succeeds with zero entries.
    #[test]
    fn new_without_keylog() -> Result<(), TestError> {
        let decryptor = TlsDecryptor::new(
            None,
            Box::new(MockCrypto {
                decrypt_result: None,
            }),
        );
        assert!(decryptor.is_ok());
        let d = decryptor?;
        assert_eq!(d.keylog_entry_count(), 0);
        Ok(())
    }

    /// A keylog file with two traffic-secret lines loads two entries.
    #[test]
    fn load_keylog_file() -> Result<(), TestError> {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(
            tmp,
            "CLIENT_TRAFFIC_SECRET_0 {} {}",
            "aa".repeat(32),
            "bb".repeat(32),
        )?;
        writeln!(
            tmp,
            "SERVER_TRAFFIC_SECRET_0 {} {}",
            "aa".repeat(32),
            "cc".repeat(32),
        )?;
        tmp.flush()?;

        let d = TlsDecryptor::new(
            Some(tmp.path()),
            Box::new(MockCrypto {
                decrypt_result: None,
            }),
        )?;
        assert_eq!(d.keylog_entry_count(), 2);
        Ok(())
    }

    /// A client/server traffic-secret pair populates exactly one AES-128-GCM
    /// session.
    #[test]
    fn sessions_populated_from_entries() -> Result<(), TestError> {
        let mut d = TlsDecryptor {
            keylog: keylog_of(make_keylog_entries()),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto: Box::new(MockCrypto {
                decrypt_result: None,
            }),
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        };

        d.ensure_sessions_populated();
        assert_eq!(d.sessions.len(), 1);

        let key = TlsSessionKey {
            client_random: [0xAAu8; 32],
        };
        let session = d.sessions.get(&key).ok_or("the session is stored")?;
        assert_eq!(session.cipher_suite, CipherSuite::Aes128Gcm);
        Ok(())
    }

    /// When a client_random has more than one CLIENT_TRAFFIC_SECRET_0/
    /// SERVER_TRAFFIC_SECRET_0 pair (eCapture's own extraction hooks fire on
    /// every `SSL_write`, not once per connection — confirmed live via its
    /// debug log — so an early hook firing mid-handshake can log a premature
    /// secret under the same label before the real one is derived), the
    /// session must derive from the LAST pair for that client_random, not the
    /// first. Uses the real crypto backend (not the mock) so two different
    /// secret inputs are verifiably distinguishable in the derived key.
    #[test]
    fn sessions_populated_uses_latest_matching_secret_not_first() -> Result<(), TestError> {
        let cr = [0xBBu8; 32];
        let stale_client = vec![0x01u8; 32];
        let stale_server = vec![0x02u8; 32];
        let real_client = vec![0x03u8; 32];
        let real_server = vec![0x04u8; 32];

        let mut d = TlsDecryptor {
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog: keylog_of(vec![
                KeyLogEntry {
                    label: "CLIENT_TRAFFIC_SECRET_0".to_string(),
                    client_random: cr.to_vec(),
                    secret: stale_client,
                },
                KeyLogEntry {
                    label: "SERVER_TRAFFIC_SECRET_0".to_string(),
                    client_random: cr.to_vec(),
                    secret: stale_server,
                },
                KeyLogEntry {
                    label: "CLIENT_TRAFFIC_SECRET_0".to_string(),
                    client_random: cr.to_vec(),
                    secret: real_client.clone(),
                },
                KeyLogEntry {
                    label: "SERVER_TRAFFIC_SECRET_0".to_string(),
                    client_random: cr.to_vec(),
                    secret: real_server.clone(),
                },
            ]),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto: crate::analysis_crypto::default_backend(),
            decrypted_count: 0,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        };

        d.ensure_sessions_populated();
        let key = TlsSessionKey { client_random: cr };
        let session = d.sessions.get(&key).ok_or("session derived")?;

        let expected_client_key =
            derive_key_iv(d.crypto.as_ref(), &real_client, CipherSuite::Aes128Gcm)?.0;
        let expected_server_key =
            derive_key_iv(d.crypto.as_ref(), &real_server, CipherSuite::Aes128Gcm)?.0;
        assert_eq!(
            session.client_write_key, expected_client_key,
            "must derive from the LAST client secret, not the first"
        );
        assert_eq!(
            session.server_write_key, expected_server_key,
            "must derive from the LAST server secret, not the first"
        );
        Ok(())
    }

    /// With no sessions loaded, decrypting an ApplicationData record yields
    /// `None`.
    #[test]
    fn try_decrypt_no_matching_session() -> Result<(), TestError> {
        let mut d = TlsDecryptor {
            keylog: keylog_of(Vec::new()),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto: Box::new(MockCrypto {
                decrypt_result: None,
            }),
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        };

        let record = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 10,
            payload: vec![0u8; 10],
        };

        let result = d.try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?);
        assert!(result.is_none());
        Ok(())
    }

    /// A matching session decrypts an ApplicationData record (mock plaintext),
    /// strips the TLS 1.3 inner type, and increments `decrypted_count`.
    #[test]
    fn try_decrypt_with_matching_session() -> Result<(), TestError> {
        // The mock returns a fixed plaintext with TLS 1.3 content type appended
        let mut plaintext = b"INVITE sip:test@example.com SIP/2.0\r\n\r\n".to_vec();
        plaintext.push(23); // inner content type = ApplicationData

        let mut d = TlsDecryptor {
            keylog: keylog_of(make_keylog_entries()),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto: Box::new(MockCrypto {
                decrypt_result: Some(plaintext),
            }),
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        };

        let record = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 64,
            payload: vec![0xEE; 64],
        };

        let result = d.try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?);
        assert!(result.is_some());
        let decrypted = result.ok_or("the record decrypts")?;
        assert!(decrypted.starts_with(b"INVITE sip:"));
        assert_eq!(d.decrypted_count, 1);
        Ok(())
    }

    /// A decrypt publishes to the process-wide tally, not only to the
    /// decryptor's own fields.
    ///
    /// The decryptor's counters reach the CLI's end-of-run summary. A LIVE
    /// capture serving REST or MCP never reaches the end of the run, so for the
    /// whole time an operator or an agent might ask "is decryption working?"
    /// the answer existed only inside a struct neither server holds a handle
    /// to. The published tally is what closes that, and this is the test that a
    /// decrypt actually reaches it.
    ///
    /// Asserted as a DELTA. The tally is process-wide and every other test in
    /// this module that decrypts anything moves it, so an absolute figure would
    /// be true only until the next test ran.
    #[test]
    fn a_decrypt_reaches_the_published_tally() -> Result<(), TestError> {
        let offered_before =
            crate::capture::published_tls_decrypt().map_or(0, |r| r.app_data_records);
        let opened_before =
            crate::capture::published_tls_decrypt().map_or(0, |r| r.decrypted_records);

        let mut plaintext = b"INVITE sip:test@example.com SIP/2.0\r\n\r\n".to_vec();
        plaintext.push(23);

        let mut d = TlsDecryptor {
            keylog: keylog_of(make_keylog_entries()),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto: Box::new(MockCrypto {
                decrypt_result: Some(plaintext),
            }),
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        };
        let record = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 64,
            payload: vec![0xEE; 64],
        };
        // A decryptor has to be announced before anything it does is readable:
        // absent that, `published_tls_decrypt` returns None, which means "no
        // keys were supplied" and is a different finding from any count.
        crate::capture::note_tls_decryptor_installed(d.keylog_entry_count(), 0);
        assert!(
            d.try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?,)
                .is_some(),
            "the fixture must decrypt, or this test proves nothing"
        );

        let published = crate::capture::published_tls_decrypt()
            .ok_or("an installed decryptor must publish a report")?;
        assert!(
            published.app_data_records > offered_before,
            "the record offered did not reach the published tally \
             ({offered_before} -> {})",
            published.app_data_records
        );
        assert!(
            published.decrypted_records > opened_before,
            "the record opened did not reach the published tally \
             ({opened_before} -> {})",
            published.decrypted_records
        );
        Ok(())
    }

    /// A non-ApplicationData (Handshake) record is never decrypted.
    #[test]
    fn non_application_data_returns_none() -> Result<(), TestError> {
        let mut d = TlsDecryptor {
            keylog: keylog_of(make_keylog_entries()),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto: Box::new(MockCrypto {
                decrypt_result: Some(vec![0x42]),
            }),
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        };

        let record = TlsRecord {
            content_type: TlsContentType::Handshake,
            version: TlsVersion::Tls12,
            length: 10,
            payload: vec![0u8; 10],
        };

        let result = d.try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?);
        assert!(result.is_none());
        Ok(())
    }

    /// Stripping removes the trailing content-type byte and zero padding.
    #[test]
    fn strip_padding_removes_content_type() {
        let mut data = b"hello".to_vec();
        data.push(0); // zero padding
        data.push(0); // zero padding
        data.push(23); // content type
        strip_tls13_padding(&mut data);
        assert_eq!(data, b"hello");
    }

    /// Stripping removes just the content-type byte when there is no padding.
    #[test]
    fn strip_padding_no_padding() {
        let mut data = b"hello".to_vec();
        data.push(23); // content type, no padding
        strip_tls13_padding(&mut data);
        assert_eq!(data, b"hello");
    }

    // ── --tls-key RSA key exchange end-to-end ──────────────────────────

    /// PEM PKCS#8 RSA private key fixture for the `--tls-key` round-trip test.
    #[cfg(feature = "tls")]
    const RSA_KEY_PEM: &str = include_str!("../../tests/fixtures/tls_rsa/key.pem");
    /// PKCS#1 v1.5 ciphertext of the fixture pre-master (the ClientKeyExchange).
    #[cfg(feature = "tls")]
    const RSA_PREMASTER_CT: &[u8] = include_bytes!("../../tests/fixtures/tls_rsa/premaster_ct.bin");
    /// The 48-byte plaintext pre-master matching `RSA_PREMASTER_CT`.
    #[cfg(feature = "tls")]
    const RSA_PREMASTER: &[u8] = include_bytes!("../../tests/fixtures/tls_rsa/premaster.bin");

    /// A ClientHello handshake record carrying `client_random`.
    fn client_hello_record(client_random: &[u8; 32]) -> TlsRecord {
        let mut hs = vec![1u8, 0, 0, 35, 0x03, 0x03]; // type=ClientHello, len, version
        hs.extend_from_slice(client_random);
        hs.push(0); // session_id length
        TlsRecord {
            content_type: TlsContentType::Handshake,
            version: TlsVersion::Tls12,
            length: hs.len() as u16,
            payload: hs,
        }
    }

    /// A ClientKeyExchange record wrapping the RSA-encrypted pre-master.
    fn client_key_exchange_record(ct: &[u8]) -> TlsRecord {
        let mut hs = vec![16u8]; // type = ClientKeyExchange
        let body_len = 2 + ct.len();
        hs.extend_from_slice(&[
            (body_len >> 16) as u8,
            (body_len >> 8) as u8,
            body_len as u8,
        ]);
        hs.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        hs.extend_from_slice(ct);
        TlsRecord {
            content_type: TlsContentType::Handshake,
            version: TlsVersion::Tls12,
            length: hs.len() as u16,
            payload: hs,
        }
    }

    /// End-to-end `--tls-key`: feeding ClientHello, ServerHello, and
    /// ClientKeyExchange lets the RSA key derive a TLS 1.2 GCM session that
    /// decrypts a sealed SIP ApplicationData record back to plaintext.
    #[cfg(feature = "tls")]
    #[test]
    fn tls_key_rsa_handshake_decrypts_tls12_gcm_appdata() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;
        use ring::aead;

        let client_random = [0xAAu8; 32];
        // server_hello(0x009C, 0) advertises TLS_RSA_WITH_AES_128_GCM_SHA256
        // with server_random = [0x5A; 32].
        let server_random = [0x5Au8; 32];
        let suite = CipherSuite::Aes128Gcm;

        // Independently derive the session keys from the known fixture premaster,
        // mirroring what the decryptor will compute from the RSA ciphertext.
        let backend = AwsLcCryptoBackend;
        let seed = [client_random.as_slice(), server_random.as_slice()].concat();
        let master = tls12_prf(
            &backend,
            RSA_PREMASTER,
            b"master secret",
            &seed,
            48,
            HashAlg::Sha256,
        )?;
        let (client_write_key, _swk, client_write_iv, _swiv) =
            derive_tls12_keys(&backend, &master, &client_random, &server_random, suite)?;
        assert_eq!(client_write_iv.len(), 4, "TLS 1.2 GCM fixed IV is 4 bytes");

        // Encrypt a SIP message as a TLS 1.2 AES-128-GCM ApplicationData record
        // (client→server, seq 0): payload = explicit_nonce(8) ‖ ciphertext ‖ tag.
        let sip = b"REGISTER sip:example.com SIP/2.0\r\nVia: SIP/2.0/TLS\r\n\r\n".to_vec();
        let explicit_nonce = crate::test_material::array_for::<8>(
            "decrypt-tls-key-rsa-handshake-decrypts-tls12-gcm-appdata-explicit-nonce",
        );
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&client_write_iv);
        nonce[4..].copy_from_slice(&explicit_nonce);
        let aad = build_tls12_gcm_aad(0, 23, 0x0303, sip.len() as u16);

        let unbound = aead::UnboundKey::new(&aead::AES_128_GCM, &client_write_key)
            .map_err(|e| format!("{e:?}"))?;
        let sealing = aead::LessSafeKey::new(unbound);
        let mut in_out = sip.clone();
        sealing
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&aad),
                &mut in_out,
            )
            .map_err(|e| format!("{e:?}"))?;
        let mut rec_payload = explicit_nonce.to_vec();
        rec_payload.extend_from_slice(&in_out);
        let appdata = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: rec_payload.len() as u16,
            payload: rec_payload,
        };

        // Build the decryptor with the RSA private key and feed the handshake.
        let mut d = TlsDecryptor::new(None, crate::analysis_crypto::default_backend())?;
        d.set_rsa_key(RsaKey::from_pem(RSA_KEY_PEM)?);
        assert!(d.has_rsa_key());

        d.process_record(
            &client_hello_record(&client_random),
            client_sock()?,
            server_sock()?,
        );
        d.process_record(&server_hello_record(0x009C), server_sock()?, client_sock()?);
        d.process_record(
            &client_key_exchange_record(RSA_PREMASTER_CT),
            client_sock()?,
            server_sock()?,
        );

        // The RSA session must now decrypt the application data back to the SIP.
        let client = "10.0.0.1".parse()?;
        let server = "10.0.0.2".parse()?;
        let out = d
            .try_decrypt(&appdata, client, server)
            .ok_or("RSA-derived decrypt")?;
        assert_eq!(
            out, sip,
            "decrypted ApplicationData must equal the SIP message"
        );
        assert_eq!(d.decrypted_count, 1);
        Ok(())
    }

    /// Seal `plaintext` as a TLS 1.3 ApplicationData record at record
    /// sequence number `seq`, exactly as a TLS stack would put it on the wire.
    ///
    /// Real AEAD, so the resulting record can only be opened with the right
    /// key AND the right sequence number — which is the property under test.
    #[cfg(feature = "tls")]
    fn seal_tls13_record(
        key: &[u8],
        iv: &[u8],
        seq: u64,
        plaintext: &[u8],
    ) -> Result<TlsRecord, TestError> {
        seal_tls13_inner(key, iv, seq, plaintext, 23)
    }

    /// Seal with an explicit INNER content type. A post-handshake KeyUpdate is
    /// inner type 22 inside an ordinary application_data record, so a test for
    /// it cannot use the application-data sealer.
    fn seal_tls13_inner(
        key: &[u8],
        iv: &[u8],
        seq: u64,
        plaintext: &[u8],
        inner_type: u8,
    ) -> Result<TlsRecord, TestError> {
        use ring::aead;

        // TLS 1.3 inner plaintext: content ‖ real content type.
        let mut inner = plaintext.to_vec();
        inner.push(inner_type);

        // Per-record nonce (RFC 8446 §5.3): write_iv XOR the 64-bit sequence
        // number, right-aligned in the 12-byte IV.
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(iv);
        for (i, b) in seq.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }

        let ct_len = (inner.len() + aead::AES_128_GCM.tag_len()) as u16;
        let mut aad = [0u8; 5];
        aad[0] = 23;
        aad[1..3].copy_from_slice(&0x0303u16.to_be_bytes());
        aad[3..5].copy_from_slice(&ct_len.to_be_bytes());

        let unbound =
            aead::UnboundKey::new(&aead::AES_128_GCM, key).map_err(|e| format!("{e:?}"))?;
        let sealing = aead::LessSafeKey::new(unbound);
        let mut in_out = inner;
        sealing
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&aad),
                &mut in_out,
            )
            .map_err(|e| format!("{e:?}"))?;

        Ok(TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: ct_len,
            payload: in_out,
        })
    }

    /// A decryptor holding the TLS 1.3 traffic secrets of `make_keylog_entries`
    /// together with the client write key and IV those secrets derive to.
    #[cfg(feature = "tls")]
    fn tls13_decryptor_and_client_keys() -> Result<(TlsDecryptor, Vec<u8>, Vec<u8>), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let (key, iv) = derive_key_iv(
            &AwsLcCryptoBackend,
            &crate::test_material::bytes_for("decrypt-client-traffic-secret", 32),
            CipherSuite::Aes128Gcm,
        )?;
        let mut d = decryptor_with(Box::new(AwsLcCryptoBackend));
        // These tests describe a WATCHED keylog: keys arrive after the
        // record does. Without saying so the hold is disabled, exactly as
        // it is for a plain `--keylog` file that can never grow.
        d.set_keys_may_still_arrive(true);
        d.keylog = keylog_of(make_keylog_entries());
        Ok((d, key, iv))
    }

    /// The shipped backend, counting the records it is asked to open.
    #[cfg(feature = "tls")]
    struct CountingCrypto(std::sync::Arc<std::sync::atomic::AtomicU64>);

    #[cfg(feature = "tls")]
    impl CryptoBackend for CountingCrypto {
        fn aes_gcm_decrypt(
            &self,
            key: &[u8],
            nonce: &[u8],
            aad: &[u8],
            ct: &[u8],
        ) -> Result<Vec<u8>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::analysis_crypto::AwsLcCryptoBackend.aes_gcm_decrypt(key, nonce, aad, ct)
        }

        fn aes_cbc_decrypt(&self, key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
            crate::analysis_crypto::AwsLcCryptoBackend.aes_cbc_decrypt(key, iv, ct)
        }

        fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            crate::analysis_crypto::AwsLcCryptoBackend.hmac_sha1(key, data)
        }

        fn hkdf_expand(
            &self,
            prk: &[u8],
            info: &[u8],
            len: usize,
            hash: HashAlg,
        ) -> Result<Vec<u8>> {
            crate::analysis_crypto::AwsLcCryptoBackend.hkdf_expand(prk, info, len, hash)
        }
    }

    /// Once a connection has opened a record, its next one is tried once,
    /// under its own session, however many sessions are loaded. A connection
    /// whose address and port a later session takes over is still read, and
    /// is then that session's.
    #[cfg(feature = "tls")]
    #[test]
    fn a_connection_is_read_under_the_session_that_read_it_last() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;
        const SESSIONS: u8 = 20;

        let opens = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut d = decryptor_with(Box::new(CountingCrypto(opens.clone())));
        let secret = |b: u8, side: &str| {
            crate::test_material::bytes_for(&format!("decrypt-last-opened-{side}-{b}"), 32)
        };
        let server: SocketAddr = "10.0.0.2:5061".parse()?;
        let client = |b: u8| SocketAddr::new([10, 0, 0, 1].into(), 53_000 + u16::from(b));
        // Record `seq` of session `b`, read on the connection of `on`: the
        // plaintext it gave and how many times a key was tried. A session's
        // keys arrive with its first record, so no session searches for its
        // place in the records of the ones before it.
        let mut read = |b: u8, seq: u64, on: u8| {
            if seq == 0 {
                for side in ["CLIENT", "SERVER"] {
                    d.keylog.push(KeyLogEntry {
                        label: format!("{side}_TRAFFIC_SECRET_0"),
                        client_random: vec![b; 32],
                        secret: secret(b, side),
                    });
                }
            }
            let (key, iv) = derive_key_iv(
                &AwsLcCryptoBackend,
                &secret(b, "CLIENT"),
                CipherSuite::Aes128Gcm,
            )?;
            let record = seal_tls13_record(&key, &iv, seq, &[b; 40])?;
            let before = opens.load(std::sync::atomic::Ordering::Relaxed);
            let plaintext = d.try_decrypt_at(&record, client(on), server, chrono::Utc::now());
            let tried = opens.load(std::sync::atomic::Ordering::Relaxed) - before;
            Ok::<_, TestError>((plaintext, tried))
        };

        for b in 1..=SESSIONS {
            assert_eq!(read(b, 0, b)?.0, Some(vec![b; 40]), "first record of {b}");
        }
        // Session 1 was the only one loaded then, so nothing was remembered
        // for its connection: its next record is a search too.
        assert_eq!(read(1, 1, 1)?.0, Some(vec![1; 40]), "record 1 of 1");
        for b in 2..=SESSIONS {
            assert_eq!(read(b, 1, b)?, (Some(vec![b; 40]), 1), "record 1 of {b}");
        }
        for seq in 2..4 {
            for b in 1..=SESSIONS {
                assert_eq!(
                    read(b, seq, b)?,
                    (Some(vec![b; 40]), 1),
                    "record {seq} of {b}"
                );
            }
        }
        let (plaintext, tried) = read(2, 4, 1)?;
        assert_eq!(plaintext, Some(vec![2; 40]), "a reused port is still read");
        assert!(tried > 1, "control: the last session was tried and failed");
        assert_eq!(
            read(2, 5, 1)?,
            (Some(vec![2; 40]), 1),
            "and is now session 2's"
        );
        Ok(())
    }

    /// Sessions of TLS 1.3 for the tests of which session a record is tried
    /// under: what each seals, and how many times a key was tried.
    #[cfg(feature = "tls")]
    struct Trunks {
        /// The decryptor under test, holding the keys of every session.
        d: TlsDecryptor,
        /// Counts every key tried.
        opens: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    #[cfg(feature = "tls")]
    impl Trunks {
        /// The keys of sessions `1..=sessions` loaded before any packet.
        fn new(sessions: u8) -> Self {
            let opens = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mut d = decryptor_with(Box::new(CountingCrypto(opens.clone())));
            for b in 1..=sessions {
                for side in ["CLIENT", "SERVER"] {
                    d.keylog.push(KeyLogEntry {
                        label: format!("{side}_TRAFFIC_SECRET_0"),
                        client_random: vec![b; 32],
                        secret: Self::secret(b, side),
                    });
                }
            }
            d.ensure_sessions_populated();
            Self { d, opens }
        }

        /// The traffic secret of one side of session `b`.
        fn secret(b: u8, side: &str) -> Vec<u8> {
            crate::test_material::bytes_for(&format!("decrypt-trunks-{side}-{b}"), 32)
        }

        /// The client endpoint of connection `n`; all have one address, as
        /// behind a NAT.
        fn client(n: u8) -> SocketAddr {
            SocketAddr::new([10, 0, 0, 1].into(), 53_000 + u16::from(n))
        }

        /// The two hellos of session `b`, each between the endpoints given.
        fn hellos(
            &mut self,
            b: u8,
            client: (SocketAddr, SocketAddr),
            server: (SocketAddr, SocketAddr),
        ) {
            self.d
                .process_record(&client_hello_record(&[b; 32]), client.0, client.1);
            self.d.process_record(
                &handshake_record(server_hello_with_random(0x1301, 0, &[0x70; 32])),
                server.0,
                server.1,
            );
        }

        /// Record `seq` of one side of session `b`, read from `src` to `dst`:
        /// whether it opened, and how many times a key was tried.
        fn read(
            &mut self,
            (b, side, seq): (u8, &str, u64),
            src: SocketAddr,
            dst: SocketAddr,
        ) -> Result<(bool, u64), TestError> {
            let (key, iv) = derive_key_iv(
                &crate::analysis_crypto::AwsLcCryptoBackend,
                &Self::secret(b, side),
                CipherSuite::Aes128Gcm,
            )?;
            let record = seal_tls13_record(&key, &iv, seq, &[b; 40])?;
            let before = self.opens.load(std::sync::atomic::Ordering::Relaxed);
            let read = self.d.try_decrypt_at(&record, src, dst, chrono::Utc::now());
            let tried = self.opens.load(std::sync::atomic::Ordering::Relaxed) - before;
            if let Some(plaintext) = &read {
                assert_eq!(plaintext, &[b; 40], "session {b} read as sealed");
            }
            Ok((read.is_some(), tried))
        }
    }

    /// The log names each decrypted session once, however many records follow.
    #[cfg(all(feature = "tls", feature = "native"))]
    #[test]
    fn the_log_says_once_that_a_session_is_decrypted() -> Result<(), TestError> {
        let mut t = Trunks::new(2);
        let server = server_sock()?;
        let mut all_read = Ok(());
        let logs = crate::test_utils::capture_logs(tracing::Level::INFO, || {
            all_read = (0..3).try_for_each(|seq| {
                for b in 1..=2 {
                    let client = Trunks::client(b);
                    assert!(t.read((b, "CLIENT", seq), client, server)?.0, "client {b}");
                    assert!(t.read((b, "SERVER", seq), server, client)?.0, "server {b}");
                }
                Ok::<(), TestError>(())
            });
        });
        all_read?;
        for b in 1..=2 {
            let line = format!("TLS session decrypted [session={}", hex_id(&[b; 32]));
            assert_eq!(logs.matches(&line).count(), 1, "session {b}: {logs}");
        }
        Ok(())
    }

    /// With the hellos of every connection seen, no record is tried under the
    /// session of another: neither the rest of the handshake, which nothing
    /// opens, nor the first records after it. So the budget for connections
    /// the capture joined late stays whole.
    #[cfg(feature = "tls")]
    #[test]
    fn a_connection_whose_hellos_were_seen_costs_the_other_sessions_nothing()
    -> Result<(), TestError> {
        const SESSIONS: u8 = 40;
        let mut t = Trunks::new(SESSIONS);
        let server = server_sock()?;
        // Under both keys of one session, sequences 0 to 16.
        let one_session = 2 * (SEQ_RESYNC_WINDOW + 1);
        for b in 1..=SESSIONS {
            let client = Trunks::client(b);
            t.hellos(b, (client, server), (server, client));
            for n in 0..5 {
                // Sealed under the secret of no session, as a handshake is.
                let (opened, tried) = t.read((200, "SERVER", n), server, client)?;
                assert!(!opened, "no session has the key of record {n} of {b}");
                assert_eq!(tried, one_session, "handshake record {n} of {b}");
            }
            assert!(t.read((b, "CLIENT", 0), client, server)?.0, "client of {b}");
            assert!(t.read((b, "SERVER", 0), server, client)?.0, "server of {b}");
        }
        let floor = LOCKON_TRIAL_BUDGET - 6 * one_session;
        assert!(t.d.lockon_budget.left >= floor, "the budget stays whole");
        Ok(())
    }

    /// What a pair of hellos says about a connection does not hide the session
    /// it really uses, whoever sent them and whatever was lost.
    #[cfg(feature = "tls")]
    #[test]
    fn seen_hellos_do_not_hide_the_session_a_connection_uses() -> Result<(), TestError> {
        let (x, y, server) = (Trunks::client(1), Trunks::client(2), server_sock()?);
        let on = |c: SocketAddr| ((c, server), (server, c));

        // The port is used again and the new hellos are lost. A record of
        // session 1 in one direction is enough to end its handshake.
        let mut t = Trunks::new(3);
        t.hellos(1, on(x).0, on(x).1);
        assert!(t.read((1, "CLIENT", 0), x, server)?.0, "session 1 first");
        assert!(t.read((2, "CLIENT", 0), x, server)?.0, "port used again");
        assert!(t.read((2, "SERVER", 0), server, x)?.0, "and back");

        // The same, but nothing of session 1 was ever read. Its handshake may
        // still be running, for so many records and no more, however often its
        // hellos are repeated.
        let mut t = Trunks::new(3);
        for n in 0..u64::from(HELLO_FLIGHT_RECORDS) {
            t.hellos(1, on(x).0, on(x).1);
            assert!(!t.read((2, "CLIENT", n), x, server)?.0, "record {n}");
        }
        t.hellos(1, on(x).0, on(x).1);
        let after = u64::from(HELLO_FLIGHT_RECORDS);
        assert!(t.read((2, "CLIENT", after), x, server)?.0, "then found");

        // The two directions show different addresses, so the hellos do not
        // pair, and each direction is read where it is.
        let mut t = Trunks::new(3);
        t.hellos(1, (x, server), (server, y));
        assert!(t.read((1, "CLIENT", 0), x, server)?.0, "one address");
        assert!(t.read((1, "SERVER", 0), server, y)?.0, "other address");

        // A ClientHello that got no answer still waits when its port is used
        // again, and takes the next ServerHello.
        let mut t = Trunks::new(3);
        t.d.process_record(&client_hello_record(&[203; 32]), x, server);
        t.hellos(1, on(x).0, on(x).1);
        assert!(t.read((1, "CLIENT", 0), x, server)?.0, "stale hello");

        // A connection joined after its handshake is still found among
        // sessions that were seen starting elsewhere.
        let mut t = Trunks::new(3);
        t.hellos(1, on(x).0, on(x).1);
        assert!(t.read((3, "CLIENT", 9), y, server)?.0, "joined late");
        Ok(())
    }

    /// Hellos someone else sends, with the client random of a session or with
    /// one of their own, do not hide a record of that session.
    #[cfg(feature = "tls")]
    #[test]
    fn hellos_of_a_stranger_hide_no_record() -> Result<(), TestError> {
        let (x, y, server) = (Trunks::client(1), Trunks::client(2), server_sock()?);
        let on = |c: SocketAddr| ((c, server), (server, c));

        // Someone repeats the client random of session 1 on a connection of
        // their own: before its hellos, between them and its first record, and
        // after that. With one session loaded, and with several.
        for sessions in [1, 3] {
            for hellos_captured in [false, true] {
                let mut t = Trunks::new(sessions);
                t.hellos(1, on(y).0, on(y).1);
                if hellos_captured {
                    t.hellos(1, on(x).0, on(x).1);
                    t.hellos(1, on(y).0, on(y).1);
                }
                assert!(t.read((1, "CLIENT", 0), x, server)?.0, "{sessions}");
                t.hellos(1, on(y).0, on(y).1);
                assert!(t.read((1, "SERVER", 0), server, x)?.0, "{sessions}");
                assert!(t.read((1, "CLIENT", 1), x, server)?.0, "{sessions}");
            }
        }

        // Someone sends hellos of no session on this very connection: before
        // its own, after them, and again and again once it is read.
        for before in [false, true] {
            let mut t = Trunks::new(3);
            if before {
                t.hellos(201, on(x).0, on(x).1);
            }
            t.hellos(1, on(x).0, on(x).1);
            if !before {
                t.hellos(201, on(x).0, on(x).1);
            }
            for n in 0..20 {
                assert!(t.read((1, "CLIENT", n), x, server)?.0, "{before} {n}");
                assert!(t.read((1, "SERVER", n), server, x)?.0, "{before} {n}");
                t.hellos(202 + n as u8, on(x).0, on(x).1);
            }
            assert!(t.read((1, "CLIENT", 20), x, server)?.0, "after the last");
            assert_eq!(t.read((1, "CLIENT", 21), x, server)?, (true, 1), "settled");
            assert!(t.read((2, "CLIENT", 0), x, server)?.0, "port used again");
        }
        Ok(())
    }

    /// A capture started against a connection that was ALREADY running joins
    /// the record stream part-way through, so the first record it sees is not
    /// record zero. The keylog holds the right secret and the session matches,
    /// but assuming a zero sequence number makes every record fail its AEAD
    /// tag check — decryption that silently yields nothing while the operator
    /// is told the keys loaded fine.
    ///
    /// The tag authenticates the choice of sequence number, so searching
    /// forward for the one that opens the record is safe: a wrong sequence
    /// cannot forge a passing tag.
    #[cfg(feature = "tls")]
    #[test]
    fn tls13_decrypts_a_record_whose_stream_began_before_the_capture() -> Result<(), TestError> {
        // Eight records went by before the capture was started.
        const JOINED_AT: u64 = 8;

        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let sip = b"OPTIONS sip:t@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";
        let record = seal_tls13_record(&key, &iv, JOINED_AT, sip)?;

        let out = d
            .try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?)
            .ok_or("a record captured mid-stream must still decrypt")?;
        assert_eq!(out, sip, "plaintext must be the SIP that was sealed");
        assert_eq!(d.decrypted_count, 1);
        Ok(())
    }

    /// A carrier trunk held open for hours is far past a few thousand records,
    /// and asking an operator to restart it is not a debugging step they can
    /// take on live traffic. Verified in the field: a persistent trunk stayed
    /// unreadable until the daemon was restarted, while a fresh-per-call
    /// carrier on the same host decrypted immediately — the difference was
    /// only how far into the record stream the capture began.
    #[cfg(feature = "tls")]
    #[test]
    fn tls13_locks_on_to_a_trunk_that_has_been_up_far_longer_than_a_few_thousand_records()
    -> Result<(), TestError> {
        // Well beyond the old 4096 ceiling, and not a round power of two.
        const JOINED_AT: u64 = 100_003;
        // A trunk carrying traffic offers records continuously; this is the
        // budget in RECORDS, not seconds, and a busy trunk passes it in
        // moments. The search widens only when a record fails to open, so a
        // single record can never reach the ceiling by itself -- that is the
        // point of escalating rather than spending it all on the first packet.
        const PATIENCE: u64 = 24;

        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let sip = b"OPTIONS sip:t@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        let mut opened = None;
        for n in 0..PATIENCE {
            let record = seal_tls13_record(&key, &iv, JOINED_AT + n, sip)?;
            if let Some(out) = d.try_decrypt(&record, client, server) {
                opened = Some((n, out));
                break;
            }
        }
        let (after, out) = opened
            .ok_or("a long-lived trunk must lock on from its own traffic, without restarting it")?;
        assert_eq!(out, sip, "plaintext must be the SIP that was sealed");
        assert!(
            after > 0,
            "escalation is what reaches this depth; locking on the first record \
             would mean the ceiling is being spent up front again"
        );
        Ok(())
    }

    /// A trunk up for months is past any single search, however wide.
    ///
    /// The ceiling bounds what one record may cost; it must not bound what the
    /// connection can ever reach. A failed search over `[floor, floor+window)`
    /// proves the record's sequence is at least `floor+window`, and records
    /// within a direction only count upward — so the next record may start
    /// there instead of at zero. Missed records make that bound more
    /// conservative, never wrong, so the floor can advance but never overshoot.
    /// Without this the ceiling is a reachability limit and a trunk older than
    /// it stays unreadable no matter how much traffic arrives.
    ///
    /// Uses a deliberately small ceiling so the accumulation is what is under
    /// test, not the constant: 5000 is unreachable in any one search of 1000.
    #[cfg(feature = "tls")]
    #[test]
    fn tls13_reaches_a_sequence_no_single_search_could_cover() -> Result<(), TestError> {
        const JOINED_AT: u64 = 5_000;
        const CEILING: u64 = 1_000;
        const PATIENCE: u64 = 30;

        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        d.set_lockon_window(CEILING);
        let sip = b"OPTIONS sip:t@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        let mut opened = None;
        for n in 0..PATIENCE {
            let record = seal_tls13_record(&key, &iv, JOINED_AT + n, sip)?;
            if let Some(out) = d.try_decrypt(&record, client, server) {
                opened = Some((n, out));
                break;
            }
        }
        let (after, out) = opened.ok_or(
            "the search must accumulate across records, or a ceiling is a reachability limit",
        )?;
        assert_eq!(out, sip, "plaintext must be the SIP that was sealed");
        // No single search can span this: every window is capped at CEILING,
        // and the first starts at zero. Opening a record at JOINED_AT at all
        // is therefore only possible if earlier failures raised the floor.
        const { assert!(CEILING < JOINED_AT) };
        assert!(
            after > 0,
            "locking on the first record would mean the ceiling was never the \
             limit, so this fixture would prove nothing"
        );
        Ok(())
    }

    /// A warning is behavior with a contract, so it gets a test.
    ///
    /// Two entries under one label for one client_random that DISAGREE are the
    /// signature of a key log reloaded across an extractor restart, and a TLS
    /// 1.3 KeyUpdate rotates the traffic secret in place — so the later value
    /// cannot open records from before the rotation. Which is right is not
    /// decidable here, and silently choosing is the failure this exists to
    /// prevent. Added after shipping the warning untested in 0.5.115.
    ///
    /// Gated on `native` as well as `tls`: capturing the log needs
    /// `tracing-subscriber`, which only `native` pulls in, and the gate builds
    /// a `tls`-only leg with `--tests`.
    #[cfg(all(feature = "tls", feature = "native"))]
    #[test]
    fn disagreeing_traffic_secrets_are_reported_not_silently_chosen() -> Result<(), TestError> {
        fn capture(f: impl FnOnce() -> Result<(), TestError>) -> Result<String, TestError> {
            let mut out = Ok(());
            let logs = crate::test_utils::capture_logs(tracing::Level::DEBUG, || out = f());
            out?;
            Ok(logs)
        }

        let entry = |label: &str, cr: &[u8], secret_label: &str| KeyLogEntry {
            label: label.to_string(),
            client_random: cr.to_vec(),
            secret: crate::test_material::bytes_for(secret_label, 48),
        };
        let cr = [0xC1u8; 32];

        // Two generations of the same label for one client_random.
        let logged = capture(|| {
            let mut d = TlsDecryptor::new(None, crate::analysis_crypto::default_backend())?;
            d.keylog = keylog_of(vec![
                entry("CLIENT_TRAFFIC_SECRET_0", &cr, "keylog-generation-one"),
                entry("SERVER_TRAFFIC_SECRET_0", &cr, "keylog-server-generation"),
                entry("CLIENT_TRAFFIC_SECRET_0", &cr, "keylog-generation-two"),
            ]);
            d.ensure_sessions_populated();
            Ok(())
        })?;
        assert!(
            logged.contains("more than once with different values"),
            "a disagreement must be reported, not resolved in silence:\n{logged}"
        );

        // NEGATIVE CONTROL: one generation must stay quiet, or the warning
        // fires on every ordinary capture and stops meaning anything.
        let quiet = capture(|| {
            let mut d = TlsDecryptor::new(None, crate::analysis_crypto::default_backend())?;
            d.keylog = keylog_of(vec![
                entry("CLIENT_TRAFFIC_SECRET_0", &cr, "keylog-generation-one"),
                entry("SERVER_TRAFFIC_SECRET_0", &cr, "keylog-server-generation"),
            ]);
            d.ensure_sessions_populated();
            Ok(())
        })?;
        assert!(
            !quiet.contains("more than once with different values"),
            "an ordinary key log must not warn:\n{quiet}"
        );
        Ok(())
    }

    /// A zero ceiling must be refused, not obeyed.
    ///
    /// `--tls-lockon-window 0` reads like "do not search", and obeying it would
    /// mean a capture that joined an established connection never decrypts —
    /// silently, since a record that opens under no key looks exactly like a
    /// record that is not SIP. The documented behavior is that zero is
    /// ignored; this pins it, with the non-zero case as the control proving
    /// the setter is not simply inert.
    #[cfg(feature = "tls")]
    #[test]
    fn a_zero_lockon_window_is_refused_while_a_real_one_is_honored() -> Result<(), TestError> {
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;
        let sip = b"OPTIONS sip:t@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";

        // Zero is ignored, so a mid-stream record is still reachable.
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        d.set_lockon_window(0);
        let record = seal_tls13_record(&key, &iv, 12, sip)?;
        assert_eq!(
            d.try_decrypt(&record, client, server).as_deref(),
            Some(&sip[..]),
            "a zero window must not disable lock-on and blind the run"
        );

        // CONTROL: a real ceiling does take effect, so the setter is not inert.
        // One record at 5000 cannot be reached through a 4-wide search.
        let (mut narrow, key2, iv2) = tls13_decryptor_and_client_keys()?;
        narrow.set_lockon_window(4);
        let far = seal_tls13_record(&key2, &iv2, 5_000, sip)?;
        assert!(
            narrow.try_decrypt(&far, client, server).is_none(),
            "a 4-wide ceiling must genuinely bound one record's search"
        );
        Ok(())
    }

    /// Dan Jenkins's reported flow, end to end, as a regression gate.
    ///
    /// The unit tests above exercise the decrypt step with entries placed
    /// directly on the decryptor. This pins the whole chain an operator
    /// actually uses: an NSS key log written by an extractor is READ FROM
    /// DISK, sessions are derived from it, and a record from a connection
    /// whose handshake predates the capture is opened. Verified live against
    /// OpenSIPS over TLS 1.3 on 2026-08-20, where 0.5.114 required restarting
    /// the daemon and this does not.
    ///
    /// Uses ephemeral secrets generated here — a key log is never committed.
    #[cfg(all(feature = "tls", feature = "native"))]
    #[test]
    fn a_keylog_on_disk_opens_a_connection_that_predates_the_capture() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;
        use std::io::Write;

        // Secrets an extractor would have logged for a live connection.
        let client_secret = crate::test_material::array_for::<32>(
            "decrypt-a-keylog-on-disk-opens-a-connection-that-predates-the-capture-client-secret",
        );
        let server_secret = crate::test_material::array_for::<32>(
            "decrypt-a-keylog-on-disk-opens-a-connection-that-predates-the-capture-server-secret",
        );
        let client_random = [0xABu8; 32];
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("sip.keylog");
        crate::test_utils::write_private(&path, "")?;
        {
            let mut f =
                std::fs::File::create(&path).map_err(|e| format!("create keylog: {e:?}"))?;
            // Order is deliberately server-first: an extractor emits these
            // from a hash map, so a consumer must not depend on line order.
            writeln!(
                f,
                "SERVER_TRAFFIC_SECRET_0 {} {}",
                hex(&client_random),
                hex(&server_secret)
            )?;
            writeln!(
                f,
                "CLIENT_TRAFFIC_SECRET_0 {} {}",
                hex(&client_random),
                hex(&client_secret)
            )?;
        }

        let mut d = TlsDecryptor::new(Some(&path), Box::new(AwsLcCryptoBackend))
            .map_err(|e| format!("decryptor from a keylog path: {e:?}"))?;
        // `new` loads what is already there, so a poll straight after reports
        // no NEW lines. Assert on what was loaded, not on the delta.
        d.poll_keylog_file()
            .map_err(|e| format!("keylog must be readable: {e:?}"))?;
        assert_eq!(
            d.keylog.loaded(),
            2,
            "both secrets must load from the file on disk"
        );

        // The connection was already running: this record is not record zero.
        let (key, iv) = derive_key_iv(&AwsLcCryptoBackend, &client_secret, CipherSuite::Aes128Gcm)?;
        let sip = b"INVITE sip:carrier@example.net SIP/2.0\r\nCSeq: 1 INVITE\r\n\r\n";
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        // A trunk offers records continuously, and the search widens as they
        // fail, so the stream is what reaches the counter — not one packet.
        let mut opened = None;
        for n in 0..24 {
            let record = seal_tls13_record(&key, &iv, 137 + n, sip)?;
            if let Some(out) = d.try_decrypt(&record, client, server) {
                opened = Some(out);
                break;
            }
        }
        let out = opened.ok_or("a keylog read from disk must open a mid-stream connection")?;
        assert_eq!(out, sip, "the SIP the record carried must come back whole");
        Ok(())
    }

    /// DEFECT 2 regression: the search base must be identical for both key
    /// guesses within one record.
    ///
    /// Direction is unknown until something decrypts, so each record is tried
    /// under the client key and the server key. Advancing the floor between
    /// those two tries means one key sweeps `[F, F+W)` and the other
    /// `[F+W, F+2W)` — different keys over different spans, which proves
    /// nothing about either and can step straight over the answer. Pinned as
    /// arithmetic on the floor itself, because the symptom (a record that
    /// silently never opens) is indistinguishable from ordinary failure.
    #[cfg(feature = "tls")]
    #[test]
    fn one_failed_record_advances_the_floor_once_not_once_per_key_guess() -> Result<(), TestError> {
        const W: u64 = 16; // the first window, before any widening
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        // One record, far out of reach, so both key guesses fail.
        let far = seal_tls13_record(&key, &iv, 900_000, b"OPTIONS sip:x@y SIP/2.0\r\n\r\n")?;
        assert!(d.try_decrypt(&far, client, server).is_none());

        let sess = d.sessions.values().next().ok_or("a session must exist")?;
        let floor = sess
            .lockon_floor
            .iter()
            .find(|(pair, _)| *pair == (client, server))
            .map(|(_, f)| *f)
            .ok_or("the failed record must have set a floor")?;
        assert_eq!(
            floor, W,
            "one record must advance the floor by ONE window ({W}), not by one \
             per key guess — {floor} means the guesses swept different spans"
        );
        Ok(())
    }

    /// DEFECT 3 regression: both key guesses within one record must get the
    /// same search WIDTH.
    ///
    /// The window widens with the attempt counter. Incrementing that counter
    /// between the two guesses gives the second a wider sweep than the first,
    /// so if the CORRECT key is tried first it searches a narrower span than
    /// the wrong one — and a record just beyond the narrow span is missed
    /// while the wrong key sweeps past it. Measured live before the fix: a
    /// record at 137 unreachable while the floor ran to 2,796,190.
    #[cfg(feature = "tls")]
    #[test]
    fn one_failed_record_widens_the_search_once_not_once_per_key_guess() -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;
        let far = seal_tls13_record(&key, &iv, 900_000, b"OPTIONS sip:x@y SIP/2.0\r\n\r\n")?;

        for expected in 1..=3u32 {
            assert!(d.try_decrypt(&far, client, server).is_none());
            let attempts = d
                .sessions
                .values()
                .next()
                .ok_or("a session must exist")?
                .lockon_attempts;
            assert_eq!(
                attempts, expected,
                "after {expected} failed record(s) the counter must be {expected}; \
                 {attempts} means it advanced per key guess, so the two guesses \
                 searched different widths"
            );
        }
        Ok(())
    }

    /// A TLS 1.3 KeyUpdate rotates the traffic secret and resets the record
    /// counter to zero — [RFC 8446 section 5.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.3), "The 64-bit sequence number is reset
    /// to zero at each key change".
    ///
    /// Until this was handled, a rekey ended decryption for the rest of the
    /// connection: every later record was sealed under a secret sipnab did not
    /// have, at a counter it was not expecting, and the failure looked exactly
    /// like a session whose keys were simply wrong. It is also the one thing
    /// that makes a trunk older than any search window readable again, since
    /// the counter returns to zero at the rekey.
    ///
    /// The peer's new secret is derived, not extracted:
    /// `HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)` ([RFC 8446 section 7.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.2),
    /// which the KeyUpdate message of [section 4.6.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.3) points to).
    #[cfg(feature = "tls")]
    #[test]
    fn a_key_update_ratchets_the_secret_and_resets_the_counter() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;
        let sip = b"OPTIONS sip:t@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";

        // Ordinary traffic first, so the direction is locked on and counting.
        let first = seal_tls13_record(&key, &iv, 0, sip)?;
        assert!(
            d.try_decrypt(&first, client, server).is_some(),
            "the pre-rekey record must decrypt"
        );

        // KeyUpdate: handshake type 24, length 1, update_not_requested(0),
        // carried as inner type 22 inside an application_data record.
        let ku = seal_tls13_inner(&key, &iv, 1, &[24, 0, 0, 1, 0], 22)?;
        d.try_decrypt(&ku, client, server);

        // The peer now seals under the ratcheted secret, from sequence zero.
        let next_secret = {
            let info = hkdf_expand_label_info(b"traffic upd", &[], 32);
            AwsLcCryptoBackend
                .hkdf_expand(
                    &crate::test_material::bytes_for("decrypt-client-traffic-secret", 32),
                    &info,
                    32,
                    HashAlg::Sha256,
                )
                .map_err(|e| format!("ratchet must derive: {e:?}"))?
        };
        let (nk, niv) = derive_key_iv(&AwsLcCryptoBackend, &next_secret, CipherSuite::Aes128Gcm)?;
        let after = seal_tls13_inner(&nk, &niv, 0, sip, 23)?;

        assert_eq!(
            d.try_decrypt(&after, client, server).as_deref(),
            Some(&sip[..]),
            "after a KeyUpdate the ratcheted secret at sequence zero must open"
        );
        Ok(())
    }

    /// NEGATIVE CONTROL: ordinary application data must NOT ratchet.
    ///
    /// Rotating on anything but a real KeyUpdate would throw away the working
    /// secret mid-connection and end decryption — the exact failure this
    /// feature exists to prevent, caused by the feature itself.
    #[cfg(feature = "tls")]
    #[test]
    fn ordinary_application_data_does_not_ratchet_the_secret() -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;
        let sip = b"OPTIONS sip:t@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";

        for seq in 0..3u64 {
            let r = seal_tls13_record(&key, &iv, seq, sip)?;
            assert_eq!(
                d.try_decrypt(&r, client, server).as_deref(),
                Some(&sip[..]),
                "record {seq} must decrypt under the ORIGINAL secret; a spurious \
                 ratchet would have discarded it"
            );
        }

        // The guard is the INNER TYPE, not the first byte. Application data
        // whose first byte happens to be 24 must not be mistaken for a
        // KeyUpdate — without this the control passes while the type check is
        // removed, because ordinary SIP never starts with 0x18 by accident.
        let looks_like_ku: Vec<u8> = [24u8, 0, 0, 1, 0]
            .into_iter()
            .chain(*b" not a keyupdate")
            .collect();
        let decoy = seal_tls13_record(&key, &iv, 3, &looks_like_ku)?;
        assert_eq!(
            d.try_decrypt(&decoy, client, server).as_deref(),
            Some(&looks_like_ku[..]),
            "a decoy payload must decrypt as data"
        );
        let after = seal_tls13_record(&key, &iv, 4, sip)?;
        assert_eq!(
            d.try_decrypt(&after, client, server).as_deref(),
            Some(&sip[..]),
            "the decoy must NOT have ratcheted the secret: inner type 23 is data, \
             whatever its first byte looks like"
        );
        Ok(())
    }

    /// The floor must never outrun the answer.
    ///
    /// It rises only on a FAILED search, so a connection captured from its
    /// handshake must still open its very first record at sequence zero. This
    /// is the case that would break if the floor were ever advanced
    /// optimistically — and it is the overwhelmingly common one, so breaking
    /// it would be worse than never reaching a long-lived trunk at all.
    #[cfg(feature = "tls")]
    #[test]
    fn a_connection_captured_from_its_handshake_still_opens_its_first_record()
    -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let sip = b"INVITE sip:t@example.com SIP/2.0\r\nCSeq: 1 INVITE\r\n\r\n";
        let record = seal_tls13_record(&key, &iv, 0, sip)?;
        let out = d
            .try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?)
            .ok_or("sequence zero must open on the first record, with no search at all")?;
        assert_eq!(out, sip);
        Ok(())
    }

    /// A floor raised by one direction must not blind the other.
    ///
    /// The two directions count independently, so ruling out numbers for
    /// client-to-server says nothing about server-to-client. Sharing one floor
    /// would make a chatty direction advance past a quiet one's true sequence,
    /// and the quiet direction would then never decrypt — silently, because a
    /// record that opens under no key is indistinguishable from one that is
    /// not SIP.
    #[cfg(feature = "tls")]
    #[test]
    fn a_floor_raised_by_one_direction_does_not_blind_the_other() -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        d.set_lockon_window(64);
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;
        let sip = b"OPTIONS sip:t@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";

        // Drive the client direction's floor up with real records whose
        // sequence is beyond what the narrow window can reach yet. Real key,
        // real framing — the only reason they do not open is distance, which
        // is exactly the condition that raises a floor.
        for n in 0..8 {
            let far = seal_tls13_record(&key, &iv, 900 + n, sip)?;
            assert!(
                d.try_decrypt(&far, client, server).is_none(),
                "record {n} at 900+ must be out of reach of a 64-wide search from 0"
            );
        }

        // The server direction has failed nothing, so its own low sequence
        // must still be reachable.
        let reply = seal_tls13_record(&key, &iv, 0, sip)?;
        assert_eq!(
            d.try_decrypt(&reply, server, client).as_deref(),
            Some(&sip[..]),
            "the untouched direction must still open at its own sequence"
        );
        Ok(())
    }

    /// Once a direction has locked on, a gap in the captured records — a
    /// kernel drop, a record sipnab could not parse — must not end decryption
    /// for the rest of the connection. Before the forward search existed the
    /// counter simply stopped advancing and every later record was lost.
    #[cfg(feature = "tls")]
    #[test]
    fn tls13_resyncs_across_a_gap_in_the_captured_records() -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        let first = seal_tls13_record(&key, &iv, 0, b"OPTIONS sip:a@x SIP/2.0\r\n\r\n")?;
        assert!(
            d.try_decrypt(&first, client, server).is_some(),
            "record zero locks the direction on"
        );

        // Records 1..=3 were never captured; the next one seen is record 4.
        let later = seal_tls13_record(&key, &iv, 4, b"OPTIONS sip:b@x SIP/2.0\r\n\r\n")?;
        let out = d
            .try_decrypt(&later, client, server)
            .ok_or("a gap must not end decryption for the connection")?;
        assert_eq!(out, b"OPTIONS sip:b@x SIP/2.0\r\n\r\n");
        assert_eq!(d.decrypted_count, 2);
        Ok(())
    }

    /// A loopback capture has the same IP on both ends, so the address cannot
    /// say which way a record was going. Pinning the direction from it anyway
    /// locks the session to one side and silently drops everything the other
    /// side sent — on `-d lo`, which is how most people first try TLS
    /// decryption, that is half the conversation.
    #[cfg(feature = "tls")]
    #[test]
    fn both_directions_decrypt_when_the_addresses_cannot_tell_them_apart() -> Result<(), TestError>
    {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let (mut d, client_key, client_iv) = tls13_decryptor_and_client_keys()?;
        let (server_key, server_iv) = derive_key_iv(
            &AwsLcCryptoBackend,
            &crate::test_material::bytes_for("decrypt-server-traffic-secret", 32),
            CipherSuite::Aes128Gcm,
        )?;

        let lo: IpAddr = "127.0.0.1".parse()?;
        let request = seal_tls13_record(
            &client_key,
            &client_iv,
            0,
            b"OPTIONS sip:a@x SIP/2.0\r\n\r\n",
        )?;
        let reply = seal_tls13_record(&server_key, &server_iv, 0, b"SIP/2.0 200 OK\r\n\r\n")?;

        assert!(
            d.try_decrypt(&request, lo, lo).is_some(),
            "the request must decrypt"
        );
        let out = d
            .try_decrypt(&reply, lo, lo)
            .ok_or("the reply must decrypt too, on the same loopback addresses")?;
        assert_eq!(out, b"SIP/2.0 200 OK\r\n\r\n");
        assert_eq!(d.decrypted_count, 2);
        Ok(())
    }

    /// A record that arrived BEFORE its keys must decrypt once they load.
    ///
    /// Reported by Dan Jenkins ([@danjenkins](https://github.com/danjenkins))
    /// against a live iQ trunk. eCapture writes a session's secrets only after
    /// the handshake completes, and the INVITE is the FIRST application record
    /// on those keys, so it is on the wire before any keylog line exists.
    /// Measured on his capture: the INVITE at 09:52:55.606, the keys at
    /// 09:52:55.662 — 56 ms later. Everything after the session was "ready"
    /// decrypted; the INVITE never did.
    ///
    /// Narrowing the watch interval cannot fix this. The race is not the poll
    /// period, it is the ORDER: the keys are written after the record they
    /// protect. A 100 ms watch still loses the first message, and so would a
    /// 1 ms one. The only fix is to keep the ciphertext and try it again.
    ///
    /// The cost of losing it is out of proportion to one record. That first
    /// message is the INVITE, which carries the original SDP offer — so
    /// without it the first SDP in the store is whatever the next hop
    /// rewrote, and the run reports a NAT mismatch that is not in the
    /// capture. A dropped record does not merely omit a message; it changes
    /// the answer.
    #[cfg(feature = "tls")]
    #[test]
    fn a_record_that_arrived_before_its_keys_is_decrypted_once_they_load() -> Result<(), TestError>
    {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let (key, iv) = derive_key_iv(
            &AwsLcCryptoBackend,
            &crate::test_material::bytes_for("decrypt-client-traffic-secret", 32),
            CipherSuite::Aes128Gcm,
        )?;
        let mut d = decryptor_with(Box::new(AwsLcCryptoBackend));
        // These tests describe a WATCHED keylog: keys arrive after the
        // record does. Without saying so the hold is disabled, exactly as
        // it is for a plain `--keylog` file that can never grow.
        d.set_keys_may_still_arrive(true);

        let invite = b"INVITE sip:iq@example.net SIP/2.0\r\nCSeq: 1 INVITE\r\n\r\n";
        let record = seal_tls13_record(&key, &iv, 0, invite)?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        // The INVITE reaches sipnab with no keys loaded: this is the moment
        // the old code dropped it for good.
        assert!(
            d.try_decrypt(&record, client, server).is_none(),
            "with no keys loaded nothing can decrypt yet"
        );

        // eCapture writes the secrets 56 ms later and the watch picks them up.
        d.keylog = keylog_of(make_keylog_entries());

        let recovered = d.rewind();
        assert_eq!(
            recovered.len(),
            1,
            "the record held from before the keys must be recovered, not dropped"
        );
        assert_eq!(
            recovered[0].plaintext, invite,
            "and it must decrypt to the INVITE that was actually on the wire"
        );
        Ok(())
    }

    /// A held record whose keys never arrive stays held, not dropped.
    ///
    /// A keylog is written per SESSION. One session's secrets appearing says
    /// nothing about another's, so a rewind that discarded everything it could
    /// not open on the first attempt would throw away records whose keys are
    /// still seconds away — reintroducing the defect one retry later.
    #[cfg(feature = "tls")]
    #[test]
    fn a_record_that_still_has_no_key_stays_held_rather_than_being_dropped() -> Result<(), TestError>
    {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let (key, iv) = derive_key_iv(
            &AwsLcCryptoBackend,
            &crate::test_material::bytes_for("decrypt-client-traffic-secret", 32),
            CipherSuite::Aes128Gcm,
        )?;
        let mut d = decryptor_with(Box::new(AwsLcCryptoBackend));
        // These tests describe a WATCHED keylog: keys arrive after the
        // record does. Without saying so the hold is disabled, exactly as
        // it is for a plain `--keylog` file that can never grow.
        d.set_keys_may_still_arrive(true);
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        let record = seal_tls13_record(&key, &iv, 0, b"INVITE sip:x SIP/2.0\r\n\r\n")?;
        assert!(d.try_decrypt(&record, client, server).is_none());

        // A rewind with still no keys recovers nothing and keeps the record.
        assert!(
            d.rewind().is_empty(),
            "no keys yet, so nothing can be recovered"
        );
        assert_eq!(
            d.rewind_pending.len(),
            1,
            "the record must still be held for the keys that have not arrived yet"
        );

        // The keys finally land, and the SAME record still opens.
        d.keylog = keylog_of(make_keylog_entries());
        assert_eq!(
            d.rewind().len(),
            1,
            "a record held across an empty rewind must still open once its keys load"
        );
        assert_eq!(d.rewind_pending.len(), 0, "and is released once recovered");
        Ok(())
    }

    /// A replay must not raise the lock-on floor past the record it is for.
    ///
    /// Found by Dan Jenkins ([@danjenkins](https://github.com/danjenkins)) on a
    /// live trunk, against a first draft of this feature that replayed through
    /// the ordinary lock-on search. His run reported `recovered 0 of 3
    /// buffered record(s)` and then decrypted NOTHING for the rest of the
    /// call — worse than before the feature existed, where everything after
    /// the session was ready decrypted and only the INVITE was lost.
    ///
    /// The cause is that in TLS 1.3 the record layer disguises handshake
    /// records as ApplicationData, so the buffer holds EncryptedExtensions,
    /// Certificate and Finished — sealed under the HANDSHAKE traffic secret,
    /// which no application-traffic key will ever open. Replaying those
    /// through lock-on reads each failure as "the sequence must be further
    /// on" and advances `lockon_floor` past 0, so the INVITE at seq 0 is then
    /// permanently below the floor. The feature buried the very record it was
    /// written to recover.
    ///
    /// So a replay tries the sequence it already has and does not move the
    /// floor. A failed replay means "not this key", never "later than this".
    #[cfg(feature = "tls")]
    #[test]
    fn a_replay_that_cannot_open_does_not_bury_the_record_it_was_written_to_recover()
    -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let (key, iv) = derive_key_iv(
            &AwsLcCryptoBackend,
            &crate::test_material::bytes_for("decrypt-client-traffic-secret", 32),
            CipherSuite::Aes128Gcm,
        )?;
        let mut d = decryptor_with(Box::new(AwsLcCryptoBackend));
        // These tests describe a WATCHED keylog: keys arrive after the
        // record does. Without saying so the hold is disabled, exactly as
        // it is for a plain `--keylog` file that can never grow.
        d.set_keys_may_still_arrive(true);
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        // Handshake-epoch ApplicationData: right content type, wrong epoch,
        // and nothing in any keylog will ever open it.
        let junk = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 64,
            payload: vec![0xCDu8; 64],
        };
        for _ in 0..3 {
            assert!(d.try_decrypt(&junk, client, server).is_none());
        }

        // The keys land, and the replay cannot open that junk — as expected.
        d.keylog = keylog_of(make_keylog_entries());
        assert!(
            d.rewind().is_empty(),
            "handshake-epoch records cannot open under application traffic keys"
        );

        // The INVITE is at sequence 0. It must still decrypt: the failed
        // replay above must not have moved the floor past it.
        let invite = b"INVITE sip:iq@example.net SIP/2.0\r\nCSeq: 1 INVITE\r\n\r\n";
        let record = seal_tls13_record(&key, &iv, 0, invite)?;
        let out = d.try_decrypt(&record, client, server);
        assert_eq!(
            out.as_deref(),
            Some(&invite[..]),
            "the record at seq 0 must still open after a failed replay — if the replay \
             raised the lock-on floor, the INVITE is now below it and the whole call \
             goes dark, which is worse than the defect this feature fixes"
        );
        Ok(())
    }

    /// Handshake junk must not bury the INVITE on the LIVE path either.
    ///
    /// The replay is only half the race Dan Jenkins
    /// ([@danjenkins](https://github.com/danjenkins)) found. The other half is
    /// live: once keys load mid-connection, the NEXT records off the wire can
    /// still be handshake-epoch ApplicationData -- TLS 1.3 seals
    /// EncryptedExtensions, Certificate and Finished under the handshake
    /// secret and labels them content type 23, indistinguishable at the record
    /// layer from real traffic. Those cannot open under an application key, and
    /// lock-on reads each failure as "the sequence must be later", walking the
    /// floor past 0.
    ///
    /// When sipnab watched the ClientHello it does not have to guess where the
    /// stream starts: sequence 0 is the first application record. A failed
    /// open is then the wrong key, never a later sequence. Mid-stream joins,
    /// which never saw a handshake, keep the widening search -- that is what
    /// `tls13_locks_on_to_a_trunk_that_has_been_up_far_longer_than_a_few_thousand_records`
    /// covers, and it must not regress to buy this.
    #[cfg(feature = "tls")]
    #[test]
    fn handshake_epoch_junk_does_not_bury_seq_zero_when_the_handshake_was_seen()
    -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let (key, iv) = derive_key_iv(
            &AwsLcCryptoBackend,
            &crate::test_material::bytes_for("decrypt-client-traffic-secret", 32),
            CipherSuite::Aes128Gcm,
        )?;
        let (mut d, _k, _v) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        // Populate sessions, then mark this one as having been watched from
        // its ClientHello — the state a live capture of a fresh call is in.
        d.ensure_sessions_populated();
        for session in d.sessions.values_mut() {
            session.handshake_seen = true;
        }

        // Handshake-epoch ApplicationData arrives first and cannot open.
        let junk = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 64,
            payload: vec![0xCDu8; 64],
        };
        for _ in 0..3 {
            assert!(d.try_decrypt(&junk, client, server).is_none());
        }

        // The INVITE at sequence 0 must still open.
        let invite = b"INVITE sip:iq@example.net SIP/2.0\r\nCSeq: 1 INVITE\r\n\r\n";
        let record = seal_tls13_record(&key, &iv, 0, invite)?;
        assert_eq!(
            d.try_decrypt(&record, client, server).as_deref(),
            Some(&invite[..]),
            "with the handshake seen, failed opens must not advance the floor past seq 0 — \
             otherwise junk arriving between the keys and the INVITE takes the call dark"
        );
        Ok(())
    }

    /// The hold is bounded in BYTES, and says what it dropped.
    ///
    /// Records, not seconds, and bytes, not records: a TLS record carries up
    /// to 16 KiB, so a count-based cap is anywhere from kilobytes to a
    /// megabyte and bounds nothing an operator can reason about. A capture
    /// full of traffic nothing will ever decrypt must not grow without limit,
    /// and what it discarded must be countable — a buffer that silently
    /// forgot would make "we never had the keys" and "we had them and threw
    /// the record away" the same outcome.
    #[cfg(feature = "tls")]
    #[test]
    fn the_rewind_hold_is_bounded_in_bytes_and_counts_what_it_dropped() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let mut d = decryptor_with(Box::new(AwsLcCryptoBackend));
        // These tests describe a WATCHED keylog: keys arrive after the
        // record does. Without saying so the hold is disabled, exactly as
        // it is for a plain `--keylog` file that can never grow.
        d.set_keys_may_still_arrive(true);
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;

        // Records that will never open, offered until well past the budget.
        let big = vec![0xABu8; 64 * 1024];
        let record = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: big.len() as u16,
            payload: big,
        };
        let offered = (REWIND_BUDGET_BYTES / (64 * 1024)) + 8;
        for _ in 0..offered {
            d.try_decrypt(&record, client, server);
        }

        assert!(
            d.rewind_bytes <= REWIND_BUDGET_BYTES,
            "the hold must stay inside its byte budget, not grow with the capture: {} > {}",
            d.rewind_bytes,
            REWIND_BUDGET_BYTES
        );
        let (recovered, evicted) = d.rewind_stats();
        assert_eq!(recovered, 0, "nothing could open, so nothing was recovered");
        assert!(
            evicted > 0,
            "records dropped for the budget must be counted, or the report cannot \
             distinguish never having the keys from discarding the ciphertext"
        );
        Ok(())
    }

    /// The counters behind the operator-facing report: every ApplicationData
    /// record offered is counted, and one that no session could open is
    /// counted as undecrypted. Without this the run has no basis for telling
    /// the operator it is holding ciphertext it could not read.
    #[cfg(feature = "tls")]
    #[test]
    fn undecryptable_application_data_is_counted_not_silently_dropped() -> Result<(), TestError> {
        use crate::analysis_crypto::AwsLcCryptoBackend;

        let (key, iv) = derive_key_iv(
            &AwsLcCryptoBackend,
            &crate::test_material::array_for::<32>(
                "decrypt-undecryptable-application-data-is-counted-not-silently-dropped-arg",
            ), // a secret the decryptor does NOT hold
            CipherSuite::Aes128Gcm,
        )?;
        let (mut d, _k, _i) = tls13_decryptor_and_client_keys()?;
        let record = seal_tls13_record(&key, &iv, 0, b"OPTIONS sip:a@x SIP/2.0\r\n\r\n")?;

        assert!(
            d.try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?)
                .is_none(),
            "a record sealed under an unknown secret cannot open"
        );

        let report = d.report();
        assert_eq!(report.app_data_records, 1, "the record was seen");
        assert_eq!(report.decrypted_records, 0, "and not decrypted");
        assert_eq!(
            report.sessions_with_keys, 1,
            "a session was built from the keylog, which is why silence misleads"
        );
        Ok(())
    }

    /// The endpoints of the connection the handshake-count tests use.
    fn hello_endpoints() -> Result<(SocketAddr, SocketAddr), TestError> {
        Ok(("192.0.2.1:40111".parse()?, "192.0.2.2:5061".parse()?))
    }

    /// Show `d` one handshake, a ClientHello carrying `client_random` and its
    /// ServerHello, and then one ApplicationData record that no key opens.
    fn offer_handshake_and_one_sealed_record(
        d: &mut TlsDecryptor,
        client_random: &[u8; 32],
    ) -> Result<(), TestError> {
        let (client, server) = hello_endpoints()?;
        d.process_record(&client_hello_record(client_random), client, server);
        d.process_record(&server_hello_record(0x1301), server, client);
        let sealed = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 40,
            payload: vec![0x77; 40],
        };
        if d.try_decrypt(&sealed, client.ip(), server.ip()).is_some() {
            return Err("a record of 40 arbitrary bytes opened".into());
        }
        Ok(())
    }

    /// FAILURE, the reported case: the capture holds a handshake and the key
    /// log is a complete TLS 1.3 key log of another connection. The report
    /// counts the handshake and counts both lines as matching no ClientHello,
    /// although a session was built from the key log alone.
    #[cfg(feature = "tls")]
    #[test]
    fn a_key_log_of_another_connection_matches_no_client_hello_seen() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(crate::analysis_crypto::AwsLcCryptoBackend));
        d.keylog = keylog_of(make_keylog_entries()); // client random 0xAA
        offer_handshake_and_one_sealed_record(&mut d, &[0x11; 32])?;

        let report = d.report();
        assert_eq!(report.client_hellos_seen, 1, "one ClientHello was offered");
        assert_eq!(report.server_hellos_seen, 1, "one ServerHello was offered");
        assert_eq!(
            report.keylog_unmatched_entries,
            Some(2),
            "neither line carries the client random of the ClientHello"
        );
        assert_eq!(
            report.sessions_with_keys, 1,
            "a TLS 1.3 session is built from the key log alone"
        );
        assert!(report.read_nothing(), "one record seen and none opened");
        Ok(())
    }

    /// FAILURE, the neighbor: one traffic secret line of another connection.
    /// No session is built, and the line is still counted as matching none.
    #[cfg(feature = "tls")]
    #[test]
    fn one_line_of_another_connection_builds_no_session_and_matches_none() -> Result<(), TestError>
    {
        let mut d = decryptor_with(Box::new(crate::analysis_crypto::AwsLcCryptoBackend));
        let added = d.add_keylog_text(&format!(
            "CLIENT_TRAFFIC_SECRET_0 {} {}\n",
            "11".repeat(32),
            "22".repeat(32)
        ));
        assert_eq!(added, 1, "the line is a valid keylog line");
        offer_handshake_and_one_sealed_record(&mut d, &[0x5A; 32])?;

        let report = d.report();
        assert_eq!(report.sessions_with_keys, 0, "one label builds no session");
        assert_eq!(report.client_hellos_seen, 1, "one ClientHello was offered");
        assert_eq!(
            report.keylog_unmatched_entries,
            Some(1),
            "the line carries another client random"
        );
        Ok(())
    }

    /// SUCCESS: the key log of the connection in the capture. Both lines
    /// match the ClientHello and the record opens.
    #[cfg(feature = "tls")]
    #[test]
    fn the_key_log_of_the_connection_matches_its_client_hello() -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let (client, server) = hello_endpoints()?;
        d.process_record(&client_hello_record(&[0xAA; 32]), client, server);
        d.process_record(&server_hello_record(0x1301), server, client);
        let record = seal_tls13_record(&key, &iv, 0, b"OPTIONS sip:a@example.com SIP/2.0\r\n\r\n")?;
        assert!(
            d.try_decrypt(&record, client.ip(), server.ip()).is_some(),
            "the record opens under the key log of its own connection"
        );

        let report = d.report();
        assert_eq!(
            report.keylog_unmatched_entries,
            Some(0),
            "both lines carry the client random of the ClientHello"
        );
        assert_eq!(report.client_hellos_seen, 1, "one ClientHello was offered");
        assert_eq!(report.server_hellos_seen, 1, "one ServerHello was offered");
        assert!(!report.read_nothing(), "a record opened");
        Ok(())
    }

    /// EDGE: no handshake in the capture. Nothing was seen, so every line
    /// matches none and both handshake counts are zero.
    #[test]
    fn with_no_handshake_every_line_matches_none() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog = keylog_of(make_keylog_entries());
        let report = d.report();
        assert_eq!(report.client_hellos_seen, 0, "no ClientHello was offered");
        assert_eq!(report.server_hellos_seen, 0, "no ServerHello was offered");
        assert_eq!(
            report.keylog_unmatched_entries,
            Some(2),
            "two lines and no ClientHello to match"
        );
    }

    /// EDGE: a key log of two connections, one of them in the capture. Only
    /// the lines of the other connection are counted as matching none, and a
    /// line whose client random is not 32 bytes matches none.
    #[test]
    fn only_the_lines_of_the_other_connection_match_none() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog = keylog_of(make_keylog_entries()); // client random 0xAA, two lines
        for label in ["CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"] {
            d.keylog.push(KeyLogEntry {
                label: label.to_string(),
                client_random: vec![0xBB; 32],
                secret: crate::test_material::bytes_for("decrypt-other-connection-secret", 32),
            });
        }
        d.keylog.push(KeyLogEntry {
            label: "CLIENT_RANDOM".to_string(),
            client_random: vec![0xAA; 16],
            secret: crate::test_material::bytes_for("decrypt-short-random-secret", 48),
        });
        let (client, server) = hello_endpoints()?;
        d.process_record(&client_hello_record(&[0xAA; 32]), client, server);

        assert_eq!(
            d.report().keylog_unmatched_entries,
            Some(3),
            "the two 0xBB lines and the 16-byte line match no ClientHello"
        );
        Ok(())
    }

    /// EDGE: what counts as a ClientHello seen. The same ClientHello twice is
    /// two messages and one client random, a ClientHello cut short of its
    /// random is not counted, and a ServerHello cut short is not counted.
    #[test]
    fn handshake_counts_follow_the_messages_that_parse() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog = keylog_of(make_keylog_entries());
        let (client, server) = hello_endpoints()?;
        let hello = client_hello_record(&[0xAA; 32]);
        d.process_record(&hello, client, server);
        d.process_record(&hello, client, server);
        let mut cut = hello.payload.clone();
        cut.truncate(37);
        d.process_record(&handshake_record(cut), client, server);
        d.process_record(&handshake_record(vec![2, 0, 0, 0, 3, 3]), server, client);

        let report = d.report();
        assert_eq!(
            report.client_hellos_seen, 2,
            "two complete ClientHellos and one cut short"
        );
        assert_eq!(
            report.server_hellos_seen, 0,
            "the one ServerHello was cut short"
        );
        assert_eq!(
            report.keylog_unmatched_entries,
            Some(0),
            "both lines match the client random seen twice"
        );
        Ok(())
    }

    /// EDGE: the key lines load after the ClientHello was seen, as with a
    /// watched key log. They are matched against the ClientHello remembered.
    #[test]
    fn lines_loaded_after_the_client_hello_match_it() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let (client, server) = hello_endpoints()?;
        d.process_record(&client_hello_record(&[0x5A; 32]), client, server);
        assert_eq!(
            d.report().keylog_unmatched_entries,
            Some(0),
            "no line is loaded yet, so none matches none"
        );
        let added = d.add_keylog_text(&format!(
            "CLIENT_TRAFFIC_SECRET_0 {own} {s}\nCLIENT_TRAFFIC_SECRET_0 {other} {s}\n",
            own = "5a".repeat(32),
            other = "11".repeat(32),
            s = "22".repeat(32)
        ));
        assert_eq!(added, 2, "both lines are valid keylog lines");
        assert_eq!(
            d.report().keylog_unmatched_entries,
            Some(1),
            "the 0x5A line matches the ClientHello seen before it loaded"
        );
        Ok(())
    }

    /// EDGE, the boundary of what is remembered: with exactly
    /// `MAX_REMEMBERED_CLIENT_HELLOS` distinct client randoms seen the match
    /// count is known, and with one more it is `None`, because a random was
    /// dropped and a line can no longer be said to match none.
    #[test]
    fn the_match_count_is_unknown_once_a_client_random_was_dropped() -> Result<(), TestError> {
        use crate::capture::MAX_REMEMBERED_CLIENT_HELLOS;

        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog = keylog_of(make_keylog_entries());
        let (client, server) = hello_endpoints()?;
        let random = |i: usize| -> [u8; 32] {
            let mut cr = [0u8; 32];
            cr[..8].copy_from_slice(&(i as u64).to_be_bytes());
            cr
        };
        for i in 0..MAX_REMEMBERED_CLIENT_HELLOS {
            d.process_record(&client_hello_record(&random(i)), client, server);
        }
        assert_eq!(
            d.report().keylog_unmatched_entries,
            Some(2),
            "every client random seen is still remembered at the bound"
        );
        // A repeat of a remembered random drops nothing.
        d.process_record(&client_hello_record(&random(0)), client, server);
        assert_eq!(
            d.report().keylog_unmatched_entries,
            Some(2),
            "a client random already remembered takes no new place"
        );

        d.process_record(
            &client_hello_record(&random(MAX_REMEMBERED_CLIENT_HELLOS)),
            client,
            server,
        );
        let report = d.report();
        assert_eq!(
            report.keylog_unmatched_entries, None,
            "one client random was dropped, so the count is not known"
        );
        assert_eq!(
            report.client_hellos_seen,
            MAX_REMEMBERED_CLIENT_HELLOS as u64 + 2,
            "every ClientHello is still counted"
        );
        Ok(())
    }

    /// A ServerHello carried in a real TLS record (wraps `server_hello`).
    fn server_hello_record(cipher: u16) -> TlsRecord {
        TlsRecord {
            content_type: TlsContentType::Handshake,
            version: TlsVersion::Tls12,
            length: 0,
            payload: server_hello(cipher, 0),
        }
    }

    /// `build_record_aad` yields the content type, 0x0303 version, and length.
    #[test]
    fn build_aad_correct() {
        let record = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 256,
            payload: vec![],
        };
        let aad = build_record_aad(&record);
        assert_eq!(aad[0], 23); // ApplicationData
        assert_eq!(u16::from_be_bytes([aad[1], aad[2]]), 0x0303); // TLS 1.2
        assert_eq!(u16::from_be_bytes([aad[3], aad[4]]), 256);
    }

    /// The HKDF-Expand-Label info matches the RFC 8446 wire layout
    /// (length prefix, `tls13 `-prefixed label, empty context).
    #[test]
    fn hkdf_expand_label_info_format() {
        let info = hkdf_expand_label_info(b"key", &[], 16);
        // Length prefix: 0x0010
        assert_eq!(info[0], 0x00);
        assert_eq!(info[1], 0x10);
        // Label length: "tls13 key" = 9 bytes
        assert_eq!(info[2], 9);
        assert_eq!(&info[3..12], b"tls13 key");
        // Context length: 0
        assert_eq!(info[12], 0);
    }

    /// The first populate creates sessions; a second call with no new entries
    /// is a no-op.
    #[test]
    fn ensure_sessions_populated_idempotent() {
        // First call should process all entries; second call should be a no-op.
        let mut d = TlsDecryptor {
            keylog: keylog_of(make_keylog_entries()),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto: Box::new(MockCrypto {
                decrypt_result: None,
            }),
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        };

        // First call: should create sessions
        d.ensure_sessions_populated();
        assert_eq!(
            d.sessions.len(),
            1,
            "one session from the one client random"
        );
        let sessions_after_first = d.sessions.len();

        // Second call: a no-op, because no client random is marked any more.
        d.ensure_sessions_populated();
        assert_eq!(
            d.sessions.len(),
            sessions_after_first,
            "session count must not change on second call"
        );
        assert!(
            d.keylog.take_dirty(|_| true).is_empty(),
            "nothing is left to derive after a populate"
        );
    }

    /// Entries added after the first populate are picked up on the next call,
    /// producing an additional session.
    #[test]
    fn ensure_sessions_populated_processes_incremental_entries() {
        // Verify that adding new keylog entries after the first populate
        // causes a second call to process only the new entries.
        let mut d = TlsDecryptor {
            keylog: keylog_of(make_keylog_entries()), // 2 entries, same client_random
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto: Box::new(MockCrypto {
                decrypt_result: None,
            }),
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        };

        d.ensure_sessions_populated();
        assert_eq!(
            d.sessions.len(),
            1,
            "one session from the first client random"
        );

        // Add entries with a different client_random
        let cr2 = [0xBBu8; 32];
        d.keylog.push(KeyLogEntry {
            label: "CLIENT_TRAFFIC_SECRET_0".to_string(),
            client_random: cr2.to_vec(),
            secret: crate::test_material::bytes_for(
                "decrypt-ensure-sessions-populated-processes-incremental-entries-secret",
                32,
            ),
        });
        d.keylog.push(KeyLogEntry {
            label: "SERVER_TRAFFIC_SECRET_0".to_string(),
            client_random: cr2.to_vec(),
            secret: crate::test_material::bytes_for(
                "decrypt-ensure-sessions-populated-processes-incremental-entries-server-secret",
                32,
            ),
        });

        // The new client random is marked, so the next populate derives it.
        d.ensure_sessions_populated();
        assert_eq!(d.sessions.len(), 2, "should now have 2 sessions");
        assert_eq!(d.keylog.loaded(), 4, "every entry is counted as loaded");
    }

    // ── helpers for the added tests ────────────────────────────────────

    /// Client-side transport endpoint for single-connection tests.
    fn client_sock() -> Result<SocketAddr, TestError> {
        Ok("10.0.0.1:51000".parse()?)
    }

    /// Server-side transport endpoint for single-connection tests.
    fn server_sock() -> Result<SocketAddr, TestError> {
        Ok("10.0.0.2:5061".parse()?)
    }

    /// A decryptor wrapping `crypto` with no keylog file and empty state.
    fn decryptor_with(crypto: Box<dyn CryptoBackend>) -> TlsDecryptor {
        TlsDecryptor {
            keylog: keylog_of(Vec::new()),
            sessions: HashMap::new(),
            known_sessions: LruMap::new(MAX_TLS_SESSIONS),
            crypto,
            decrypted_count: 0,
            app_data_records: 0,
            lockon_budget: LockonBudget::new(),
            lockon_window: SEQ_LOCKON_WINDOW,
            keylog_path: None,
            keylog_source: None,
            observed_handshakes: Vec::new(),
            pending_client_randoms: IndexMap::new(),
            handshakes_dropped: 0,
            sessions_evicted: 0,
            session_tick: 0,
            session_limit: MAX_TLS_SESSIONS,
            handshake_limit: MAX_OBSERVED_HANDSHAKES,
            rewind_pending: IndexMap::new(),
            rewind_bytes: 0,
            keylog_generation: 0,
            last_rewind_generation: 0,
            newest_seen: None,
            keys_may_still_arrive: false,
            rewind_evicted: 0,
            rewind_recovered: 0,
            rsa: None,
            unread: UnreadRecords::default(),
            handshake_tally: HandshakeTally::default(),
        }
    }

    /// A syntactically valid TLS 1.2 `CLIENT_RANDOM` keylog line (32-byte
    /// random, 48-byte master secret) reused across ingestion tests.
    const CLIENT_RANDOM_LINE: &str = "CLIENT_RANDOM \
        aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd \
        00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// `add_keylog_text` adds the one valid line and skips comment/blank/junk.
    #[test]
    fn add_keylog_text_ingests_valid_lines_skips_junk() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        assert_eq!(d.keylog_entry_count(), 0);
        let text = format!("# comment\n\n{CLIENT_RANDOM_LINE}\nthis is not a keylog line\n");
        let added = d.add_keylog_text(&text);
        assert_eq!(added, 1, "one valid entry; comment/blank/junk skipped");
        assert_eq!(d.keylog_entry_count(), 1);
    }

    /// `add_keylog_text` adds nothing for empty or all-junk input.
    #[test]
    fn add_keylog_text_empty_or_all_junk_adds_nothing() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        assert_eq!(d.add_keylog_text(""), 0);
        assert_eq!(d.add_keylog_text("# only a comment\ngarbage line\n"), 0);
        assert_eq!(d.keylog_entry_count(), 0);
    }

    /// A pcapng carrying a keylog Decryption Secrets Block feeds its secret
    /// into the decryptor.
    #[cfg(feature = "native")]
    #[test]
    fn feed_embedded_secrets_loads_dsb_into_decryptor() -> Result<(), TestError> {
        use crate::capture::{PcapExportMode, PcapWriter};
        let dir = tempfile::tempdir()?;
        let keylog = dir.path().join("k.txt");
        std::fs::write(&keylog, format!("{CLIENT_RANDOM_LINE}\n"))?;
        let path = dir.path().join("withdsb.pcapng");
        {
            let mut w = PcapWriter::with_format(
                &path,
                1,
                None,
                None,
                true,
                PcapExportMode::EncryptedWithDsb,
            )?;
            w.maybe_write_keylog_dsb(&keylog)?;
            w.finish()?;
        }
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let added = super::feed_embedded_secrets(&path, &mut d);
        assert_eq!(
            added, 1,
            "the embedded DSB secret should reach the decryptor"
        );
        assert_eq!(d.keylog_entry_count(), 1);
        Ok(())
    }

    /// A pcapng with no DSB feeds nothing (returns 0).
    #[cfg(feature = "native")]
    #[test]
    fn feed_embedded_secrets_no_dsb_is_noop() -> Result<(), TestError> {
        use crate::capture::{PcapExportMode, PcapWriter};
        // A pcapng with no DSB → nothing fed.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("plain.pcapng");
        PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?.finish()?;
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        assert_eq!(super::feed_embedded_secrets(&path, &mut d), 0);
        Ok(())
    }

    /// A minimal but well-formed ServerHello handshake payload advertising
    /// `cipher_code`, with a `session_id_len`-byte session id.
    fn server_hello(cipher_code: u16, session_id_len: u8) -> Vec<u8> {
        server_hello_with_random(cipher_code, session_id_len, &[0x5Au8; 32])
    }

    /// Wrap a raw handshake payload in a TLS 1.2 Handshake record.
    fn handshake_record(payload: Vec<u8>) -> TlsRecord {
        TlsRecord {
            content_type: TlsContentType::Handshake,
            version: TlsVersion::Tls12,
            length: 0,
            payload,
        }
    }

    /// Like [`server_hello`], but with an explicit `server_random` so tests can
    /// distinguish concurrent handshakes.
    fn server_hello_with_random(
        cipher_code: u16,
        session_id_len: u8,
        server_random: &[u8; 32],
    ) -> Vec<u8> {
        let mut hs = vec![2u8, 0, 0, 0]; // msg_type=ServerHello + 3-byte length
        hs.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        hs.extend_from_slice(server_random);
        hs.push(session_id_len);
        hs.extend(std::iter::repeat_n(0xCDu8, session_id_len as usize));
        hs.extend_from_slice(&cipher_code.to_be_bytes());
        hs.push(0); // compression method
        hs[3] = (hs.len() - 4) as u8; // one byte holds it: no extensions here
        hs
    }

    // ── Key derivation binds to the suite's hash ───────────────────────

    /// `derive_key_iv` derives with the hash its SUITE names, not a fixed one.
    ///
    /// This pins VALUES, and it has to. HKDF-Expand returns the requested
    /// length, is deterministic, and has the prefix property under *any* hash —
    /// which is all the `crypto.rs` HKDF tests assert, so not one of them can
    /// tell SHA-256 from SHA-384. The backend was pinned to `HKDF_SHA256` for
    /// one release: every `TLS_AES_256_GCM_SHA384` session then derived a key
    /// that decrypted nothing while still logging `TLS session ready`, and no
    /// test could see it. That suite is OpenSSL's FIRST TLS 1.3 preference, so
    /// it was the common case rather than an exotic one.
    ///
    /// Vectors computed independently from [RFC 8446 section 7.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.1) HKDF-Expand-Label.
    #[test]
    fn derive_key_iv_uses_the_hash_the_suite_names() -> Result<(), TestError> {
        let crypto = crate::analysis_crypto::default_backend();

        // SHA-384 suite: 48-byte traffic secret 0x00..0x2f.
        let secret384: Vec<u8> = (0u8..48).collect();
        let (key, iv) = derive_key_iv(crypto.as_ref(), &secret384, CipherSuite::Aes256Gcm)
            .map_err(|e| format!("derive AES-256-GCM key material: {e:?}"))?;
        assert_eq!(
            key,
            vec![
                0x68, 0x77, 0xd0, 0x22, 0xf1, 0xc6, 0x1d, 0x24, 0xeb, 0xb7, 0x48, 0x7c, 0x16, 0x75,
                0x2d, 0x9a, 0x47, 0x98, 0xe4, 0x04, 0x31, 0xc7, 0x5b, 0x39, 0x32, 0x0e, 0x53, 0x7c,
                0x90, 0xe2, 0x32, 0x25,
            ],
            "TLS_AES_256_GCM_SHA384 must derive its key with SHA-384. Deriving \
             it with SHA-256 yields a key that never decrypts a record, and the \
             failure is silent because the AEAD open is discarded with .ok()"
        );
        assert_eq!(
            iv,
            vec![
                0x42, 0x82, 0x25, 0x31, 0xa0, 0xfe, 0x88, 0x64, 0x8f, 0xc0, 0x9e, 0x9f
            ],
            "TLS_AES_256_GCM_SHA384 must derive its IV with SHA-384"
        );

        // SHA-256 suite: 32-byte traffic secret 0x00..0x1f. The regression
        // guard — a fix that simply swapped the constant would pass above and
        // fail here.
        let secret256: Vec<u8> = (0u8..32).collect();
        let (key, iv) = derive_key_iv(crypto.as_ref(), &secret256, CipherSuite::Aes128Gcm)
            .map_err(|e| format!("derive AES-128-GCM key material: {e:?}"))?;
        assert_eq!(
            key,
            vec![
                0x9c, 0x97, 0x83, 0xcf, 0x77, 0xea, 0x32, 0xd4, 0x4f, 0x36, 0x9d, 0xa4, 0x1f, 0x19,
                0xf3, 0xcc,
            ],
            "TLS_AES_128_GCM_SHA256 must still derive its key with SHA-256"
        );
        assert_eq!(
            iv,
            vec![
                0x2f, 0x41, 0xc8, 0x46, 0xa4, 0x31, 0xa1, 0x63, 0x81, 0x4b, 0xcd, 0x71
            ],
            "TLS_AES_128_GCM_SHA256 must still derive its IV with SHA-256"
        );
        Ok(())
    }

    // ── CipherSuite table ──────────────────────────────────────────────

    /// Every `CipherSuite` reports the expected key/IV/MAC lengths, CBC flag,
    /// and display name.
    #[test]
    fn cipher_suite_properties() {
        use CipherSuite::*;
        // (suite, key_len, iv_len, mac_key_len, is_cbc, display)
        let table = [
            (Aes128Gcm, 16, 12, 0, false, "TLS_AES_128_GCM_SHA256"),
            (Aes256Gcm, 32, 12, 0, false, "TLS_AES_256_GCM_SHA384"),
            (
                Aes128CbcSha,
                16,
                16,
                20,
                true,
                "TLS_RSA_WITH_AES_128_CBC_SHA",
            ),
            (
                Aes256CbcSha256,
                32,
                16,
                32,
                true,
                "TLS_RSA_WITH_AES_256_CBC_SHA256",
            ),
        ];
        for (suite, kl, il, ml, cbc, disp) in table {
            assert_eq!(suite.key_len(), kl, "{disp} key_len");
            assert_eq!(suite.iv_len(), il, "{disp} iv_len");
            assert_eq!(suite.mac_key_len(), ml, "{disp} mac_key_len");
            assert_eq!(suite.is_cbc(), cbc, "{disp} is_cbc");
            assert_eq!(format!("{suite}"), disp);
        }
    }

    /// Known code points map to their suites; unknown code points map to `None`.
    #[test]
    fn cipher_suite_from_code_point_all_known_and_unknown() {
        use CipherSuite::*;
        let known = [
            (0x009Cu16, Aes128Gcm),
            (0x009D, Aes256Gcm),
            (0x1301, Aes128Gcm),
            (0x1302, Aes256Gcm),
            (0x002F, Aes128CbcSha),
            (0x003C, Aes128CbcSha),
            (0x003D, Aes256CbcSha256),
            (0x0035, Aes256CbcSha256),
            // ECDHE and DHE. Absent once, which made every ServerHello a real
            // deployment sends unidentifiable — 0xC030 is OpenSSL's default
            // TLS 1.2 suite.
            (0xC02B, Aes128Gcm),
            (0xC02C, Aes256Gcm),
            (0xC02F, Aes128Gcm),
            (0xC030, Aes256Gcm),
            (0x009E, Aes128Gcm),
            (0x009F, Aes256Gcm),
            (0xC013, Aes128CbcSha),
            (0xC014, Aes256CbcSha256),
        ];
        for (code, expected) in known {
            assert_eq!(
                CipherSuite::from_code_point(code),
                Some(expected),
                "code point 0x{code:04X} must be identified"
            );
        }

        // Every AES-GCM suite must carry the hash its NAME carries. This is the
        // assertion that distinguishes a real table from a plausible one: the
        // key/IV lengths above are equal for 0xC02F and 0xC030, and only the
        // hash separates them.
        for code in [0x1302u16, 0xC02C, 0xC030, 0x009F, 0x009D] {
            assert_eq!(
                CipherSuite::from_code_point(code).map(CipherSuite::hash),
                Some(HashAlg::Sha384),
                "0x{code:04X} is a _SHA384 suite"
            );
        }
        for code in [0x1301u16, 0xC02B, 0xC02F, 0x009E, 0x009C] {
            assert_eq!(
                CipherSuite::from_code_point(code).map(CipherSuite::hash),
                Some(HashAlg::Sha256),
                "0x{code:04X} is a _SHA256 suite"
            );
        }

        // ChaCha20-Poly1305 stays unmapped: the backend has no such AEAD, so
        // identifying it would derive key material that can never be opened.
        for code in [0x0000u16, 0x1303, 0xCCA8, 0xCCA9, 0xFFFF, 0x00FF] {
            assert!(
                CipherSuite::from_code_point(code).is_none(),
                "0x{code:04X} must stay unidentified"
            );
        }
    }

    // ── parse_server_hello ─────────────────────────────────────────────

    /// A valid ServerHello yields its server_random and cipher, including when a
    /// non-empty session id shifts the cipher offset.
    #[test]
    fn parse_server_hello_valid() -> Result<(), TestError> {
        let info = parse_server_hello(&server_hello(0x009C, 0))
            .ok_or("parse_server_hello returned None")?;
        assert_eq!(info.server_random, Some([0x5Au8; 32]));
        assert_eq!(info.cipher_suite_code, Some(0x009C));

        // With a non-empty session id, the cipher offset shifts accordingly.
        let info = parse_server_hello(&server_hello(0x1302, 32))
            .ok_or("parse_server_hello returned None")?;
        assert_eq!(info.cipher_suite_code, Some(0x1302));
        Ok(())
    }

    /// Malformed ServerHellos (too short, wrong type, truncated random,
    /// overlong session id) return `None`.
    #[test]
    fn parse_server_hello_rejects_malformed() {
        assert!(parse_server_hello(&[]).is_none()); // < 4 bytes
        assert!(parse_server_hello(&[1, 0, 0, 0]).is_none()); // msg_type != 2 (ClientHello)
        // ServerHello type but truncated before the 32-byte random.
        assert!(parse_server_hello(&[2, 0, 0, 0, 0x03, 0x03, 0, 0]).is_none());
        // Long enough for the random, but session_id_len pushes cipher past the end.
        let mut hs = server_hello(0x009C, 0);
        hs[38] = 200; // session_id_len far beyond the buffer
        assert!(parse_server_hello(&hs).is_none());
    }

    // ── process_record ─────────────────────────────────────────────────

    /// A Handshake ServerHello is recorded in `observed_handshakes`; a
    /// non-Handshake record is ignored.
    #[test]
    fn process_record_observes_serverhello_and_ignores_others() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));

        // A Handshake record carrying a ServerHello is observed.
        let rec = TlsRecord {
            content_type: TlsContentType::Handshake,
            version: TlsVersion::Tls12,
            length: 0,
            payload: server_hello(0x009C, 0),
        };
        d.process_record(&rec, server_sock()?, client_sock()?);
        assert_eq!(d.observed_handshakes.len(), 1);

        // A non-Handshake record is ignored.
        let rec = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 0,
            payload: vec![0u8; 8],
        };
        d.process_record(&rec, server_sock()?, client_sock()?);
        assert_eq!(d.observed_handshakes.len(), 1);
        Ok(())
    }

    /// A TLS 1.3 session, already derived and ready to decrypt, must survive
    /// a ServerHello observed on a second, unrelated connection — e.g. a
    /// trunk that opens more than one TLS connection around the same time
    /// (a keepalive, a second concurrent call). Before this fix,
    /// `process_record`'s `self.sessions.clear()` wiped every session,
    /// TLS 1.3 included, on every ServerHello it saw: a call's session could
    /// go from ready to gone before its actual SIP traffic was decrypted,
    /// with nothing in the logs to explain why.
    #[test]
    fn tls13_session_survives_an_unrelated_serverhello() -> Result<(), TestError> {
        let mut d = TlsDecryptor {
            keylog: keylog_of(make_keylog_entries()),
            ..decryptor_with(Box::new(MockCrypto {
                decrypt_result: None,
            }))
        };

        d.ensure_sessions_populated();
        let key = TlsSessionKey {
            client_random: [0xAAu8; 32],
        };
        assert!(
            d.sessions.contains_key(&key),
            "TLS 1.3 session must be derived before the ServerHello below"
        );

        // A second, unrelated handshake's ServerHello arrives on a different
        // connection.
        let other_client: SocketAddr = "10.0.0.3:51001".parse()?;
        d.process_record(
            &handshake_record(server_hello(0x009C, 0)),
            server_sock()?,
            other_client,
        );

        assert!(
            d.sessions.contains_key(&key),
            "an unrelated ServerHello must not wipe an already-ready TLS 1.3 session"
        );
        Ok(())
    }

    // ── TLS 1.2 CLIENT_RANDOM key derivation ───────────────────────────

    /// A TLS 1.2 `CLIENT_RANDOM` master secret plus an observed AES-128-GCM
    /// ServerHello derives a session with a 16-byte key and 4-byte fixed IV.
    #[test]
    fn tls12_client_random_derives_session() -> Result<(), TestError> {
        let cr = [0x77u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog.push(KeyLogEntry {
            label: "CLIENT_RANDOM".to_string(),
            client_random: cr.to_vec(),
            secret: crate::test_material::bytes_for(
                "decrypt-tls12-client-random-derives-session-secret",
                48,
            ), // 48-byte master secret
        });

        // Observe a ServerHello negotiating an AES-128-GCM TLS 1.2 suite.
        d.process_record(
            &TlsRecord {
                content_type: TlsContentType::Handshake,
                version: TlsVersion::Tls12,
                length: 0,
                payload: server_hello(0x009C, 0),
            },
            server_sock()?,
            client_sock()?,
        );

        d.ensure_sessions_populated();
        let key = TlsSessionKey { client_random: cr };
        let session = d.sessions.get(&key).ok_or("TLS 1.2 session derived")?;
        assert_eq!(session.cipher_suite, CipherSuite::Aes128Gcm);
        // TLS 1.2 AES-128-GCM: 16-byte key, 4-byte fixed (implicit) IV.
        assert_eq!(session.client_write_key.len(), 16);
        assert_eq!(session.client_write_iv.len(), 4);
        Ok(())
    }

    /// With two concurrent handshakes observed on the wire, a `CLIENT_RANDOM`
    /// keylog entry must bind to the handshake whose ClientHello random matches
    /// the entry — not to the first observed ServerHello.
    #[test]
    fn tls12_client_random_binds_to_matching_handshake() -> Result<(), TestError> {
        let cr1 = [0x11u8; 32];
        let sr1 = [0x5Au8; 32];
        let cr2 = [0x22u8; 32];
        let sr2 = [0xA5u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));

        // Two interleaved TLS 1.2 handshakes (different connections) in wire
        // order: CH1, SH1, CH2, SH2.
        let client2: SocketAddr = "10.0.0.3:51001".parse()?;
        for (payload, src, dst) in [
            (
                client_hello_record(&cr1).payload,
                client_sock()?,
                server_sock()?,
            ),
            (
                server_hello_with_random(0x009C, 0, &sr1),
                server_sock()?,
                client_sock()?,
            ),
            (client_hello_record(&cr2).payload, client2, server_sock()?),
            (
                server_hello_with_random(0x009C, 0, &sr2),
                server_sock()?,
                client2,
            ),
        ] {
            d.process_record(
                &TlsRecord {
                    content_type: TlsContentType::Handshake,
                    version: TlsVersion::Tls12,
                    length: 0,
                    payload,
                },
                src,
                dst,
            );
        }

        // Keylog entry for the SECOND connection only.
        let master_secret = crate::test_material::bytes_for(
            "decrypt-tls12-client-random-binds-to-matching-handshake-master-secret",
            48,
        );
        d.keylog.push(KeyLogEntry {
            label: "CLIENT_RANDOM".to_string(),
            client_random: cr2.to_vec(),
            secret: master_secret.clone(),
        });

        d.ensure_sessions_populated();
        let session = d
            .sessions
            .get(&TlsSessionKey { client_random: cr2 })
            .ok_or("TLS 1.2 session derived")?;

        // The session keys must come from the SECOND handshake's server_random.
        let (expected_ck, _, expected_civ, _) = derive_tls12_keys(
            d.crypto.as_ref(),
            &master_secret,
            &cr2,
            &sr2,
            CipherSuite::Aes128Gcm,
        )?;
        assert_eq!(
            session.client_write_key, expected_ck,
            "keys must derive from the matching handshake's server_random, not the first observed"
        );
        assert_eq!(session.client_write_iv, expected_civ);
        Ok(())
    }

    /// Cross-connection interleaving must not cross-pair: with the pathological
    /// order CH1(A), CH2(B), SH2(B), SH1(A), each ServerHello pairs with its
    /// OWN connection's ClientHello random.
    #[test]
    fn serverhello_pairs_with_own_connections_clienthello_only() -> Result<(), TestError> {
        let cr_a = [0x11u8; 32];
        let sr_a = [0x5Au8; 32];
        let cr_b = [0x22u8; 32];
        let sr_b = [0xA5u8; 32];
        let client_a = client_sock()?;
        let client_b: SocketAddr = "10.0.0.3:51001".parse()?;
        let server = server_sock()?;

        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.process_record(
            &handshake_record(client_hello_record(&cr_a).payload),
            client_a,
            server,
        );
        d.process_record(
            &handshake_record(client_hello_record(&cr_b).payload),
            client_b,
            server,
        );
        d.process_record(
            &handshake_record(server_hello_with_random(0x009C, 0, &sr_b)),
            server,
            client_b,
        );
        d.process_record(
            &handshake_record(server_hello_with_random(0x009C, 0, &sr_a)),
            server,
            client_a,
        );

        assert_eq!(d.observed_handshakes.len(), 2);
        // observed_handshakes[0] is SH2 (connection B), [1] is SH1 (connection A).
        assert_eq!(d.observed_handshakes[0].server_random, Some(sr_b));
        assert_eq!(
            d.observed_handshakes[0].client_random,
            Some(cr_b),
            "SH(B) must pair with connection B's ClientHello random"
        );
        assert_eq!(d.observed_handshakes[1].server_random, Some(sr_a));
        assert_eq!(
            d.observed_handshakes[1].client_random,
            Some(cr_a),
            "SH(A) must pair with connection A's ClientHello random"
        );
        Ok(())
    }

    /// One connection's records as seen on the wire — ClientHello
    /// client→server, ServerHello server→client — normalize to the same
    /// connection key and pair.
    #[test]
    fn clienthello_serverhello_pair_across_wire_directions() -> Result<(), TestError> {
        let cr = [0x33u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.process_record(
            &handshake_record(client_hello_record(&cr).payload),
            client_sock()?,
            server_sock()?,
        );
        d.process_record(
            &handshake_record(server_hello(0x009C, 0)),
            server_sock()?,
            client_sock()?,
        );
        assert_eq!(d.observed_handshakes.len(), 1);
        assert_eq!(
            d.observed_handshakes[0].client_random,
            Some(cr),
            "src/dst-swapped directions must normalize to one connection"
        );
        Ok(())
    }

    /// The pending-connection map is bounded: exceeding the cap evicts the
    /// oldest connection's queued ClientHello (no panic) while the newest
    /// connection still pairs.
    #[test]
    fn pending_connection_map_bounded_evicts_oldest() -> Result<(), TestError> {
        let server = server_sock()?;
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let conn_addr = |i: usize| -> Result<SocketAddr, TestError> {
            Ok(format!("10.1.{}.{}:49152", i / 256, i % 256).parse()?)
        };
        let conn_random = |i: usize| -> [u8; 32] {
            let mut cr = [0u8; 32];
            cr[..8].copy_from_slice(&(i as u64).to_be_bytes());
            cr
        };

        // One more connection than the cap admits.
        for i in 0..=MAX_PENDING_HANDSHAKE_CONNS {
            d.process_record(
                &handshake_record(client_hello_record(&conn_random(i)).payload),
                conn_addr(i)?,
                server,
            );
        }

        // Connection 0 was evicted: its ServerHello finds no queued ClientHello.
        d.process_record(
            &handshake_record(server_hello_with_random(0x009C, 0, &[0x5A; 32])),
            server,
            conn_addr(0)?,
        );
        assert_eq!(
            d.observed_handshakes[0].client_random, None,
            "oldest connection's pending ClientHello must be evicted at the cap"
        );

        // The newest connection still pairs.
        let last = MAX_PENDING_HANDSHAKE_CONNS;
        d.process_record(
            &handshake_record(server_hello_with_random(0x009C, 0, &[0xA5; 32])),
            server,
            conn_addr(last)?,
        );
        assert_eq!(
            d.observed_handshakes[1].client_random,
            Some(conn_random(last))
        );
        Ok(())
    }

    /// A CBC ServerHello derives a session whose IV is the full 16-byte block.
    #[test]
    fn tls12_client_random_derives_cbc_session() -> Result<(), TestError> {
        let cr = [0x88u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog.push(KeyLogEntry {
            label: "CLIENT_RANDOM".to_string(),
            client_random: cr.to_vec(),
            secret: crate::test_material::bytes_for(
                "decrypt-tls12-client-random-derives-cbc-session-secret",
                48,
            ),
        });
        // CBC suite: TLS_RSA_WITH_AES_128_CBC_SHA (0x002F). Its ClientHello
        // is seen: sipnab opens no CBC record, so a ServerHello alone that
        // chose one is no reason to bind a key to it.
        d.process_record(&client_hello_record(&cr), client_sock()?, server_sock()?);
        d.process_record(
            &TlsRecord {
                content_type: TlsContentType::Handshake,
                version: TlsVersion::Tls12,
                length: 0,
                payload: server_hello(0x002F, 0),
            },
            server_sock()?,
            client_sock()?,
        );
        d.ensure_sessions_populated();
        let session = d
            .sessions
            .get(&TlsSessionKey { client_random: cr })
            .ok_or("CBC session derived")?;
        assert_eq!(session.cipher_suite, CipherSuite::Aes128CbcSha);
        assert_eq!(session.client_write_iv.len(), 16);
        Ok(())
    }

    /// An unsupported negotiated cipher (0x0000) derives no session.
    #[test]
    fn tls12_unsupported_cipher_yields_no_session() -> Result<(), TestError> {
        let cr = [0x99u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog.push(KeyLogEntry {
            label: "CLIENT_RANDOM".to_string(),
            client_random: cr.to_vec(),
            secret: crate::test_material::bytes_for(
                "decrypt-tls12-unsupported-cipher-yields-no-session-secret",
                48,
            ),
        });
        // 0x0000 is not a supported suite -> from_code_point returns None.
        d.process_record(
            &TlsRecord {
                content_type: TlsContentType::Handshake,
                version: TlsVersion::Tls12,
                length: 0,
                payload: server_hello(0x0000, 0),
            },
            server_sock()?,
            client_sock()?,
        );
        d.ensure_sessions_populated();
        assert!(d.sessions.is_empty());
        Ok(())
    }

    // ── CBC decryption path ────────────────────────────────────────────

    /// Crypto backend that succeeds for CBC and fails for GCM.
    struct CbcMock;
    impl CryptoBackend for CbcMock {
        /// Always errors, so the GCM path never succeeds for this backend.
        fn aes_gcm_decrypt(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            anyhow::bail!("no gcm")
        }
        /// Returns fixed SIP plaintext, simulating a successful CBC decrypt.
        fn aes_cbc_decrypt(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            Ok(b"MESSAGE sip:bob@example.com SIP/2.0\r\n\r\n".to_vec())
        }
        /// Unsupported in this mock; always errors.
        fn hmac_sha1(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            anyhow::bail!("n/a")
        }
        /// Returns `len` zero bytes for deterministic key derivation.
        fn hkdf_expand(&self, _: &[u8], _: &[u8], len: usize, _: HashAlg) -> Result<Vec<u8>> {
            Ok(vec![0u8; len])
        }
    }

    /// Insert a ready-made TLS 1.2 AES-128-CBC session into `d` under `key`.
    fn insert_cbc_session(d: &mut TlsDecryptor, key: &TlsSessionKey) {
        d.sessions.insert(
            key.clone(),
            TlsSession {
                client_secret: Vec::new(),
                server_secret: Vec::new(),
                version: SessionVersion::Tls12,
                client_write_key: crate::test_material::bytes_for(
                    "decrypt-insert-cbc-session-client-write-key",
                    16,
                ),
                server_write_key: crate::test_material::bytes_for(
                    "decrypt-insert-cbc-session-server-write-key",
                    16,
                ),
                client_write_iv: crate::test_material::bytes_for(
                    "decrypt-insert-cbc-session-client-write-iv",
                    16,
                ),
                server_write_iv: crate::test_material::bytes_for(
                    "decrypt-insert-cbc-session-server-write-iv",
                    16,
                ),
                cipher_suite: CipherSuite::Aes128CbcSha,
                sequence_client: 0,
                sequence_server: 0,
                locked_client: false,
                locked_server: false,
                lockon_attempts: 0,
                lockon_floor: Vec::new(),
                handshake_seen: false,
                client_addr: None,
                rederivable: false,
                last_used: 0,
                announced: false,
            },
        );
    }

    /// A CBC record is refused (no plaintext emitted, count unchanged) even when
    /// the CBC primitive would return bytes, since the MAC is not verified.
    #[test]
    fn cbc_record_refused_not_emitted_unauthenticated() -> Result<(), TestError> {
        // TLS 1.2 CBC is MAC-then-encrypt; without verifying the record MAC we
        // must not surface (possibly forged) plaintext. The decryptor refuses
        // even when the underlying CBC primitive would return bytes.
        let key = TlsSessionKey {
            client_random: [0x10u8; 32],
        };
        let mut d = decryptor_with(Box::new(CbcMock));
        insert_cbc_session(&mut d, &key);

        let record = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 48,
            payload: vec![0xABu8; 48],
        };
        let out = d.try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?);
        assert!(
            out.is_none(),
            "CBC plaintext must not be emitted unverified"
        );
        assert_eq!(d.decrypted_count, 0, "no record counted as decrypted");
        Ok(())
    }

    /// A CBC record shorter than the 16-byte IV returns `None` on both
    /// directions.
    #[test]
    fn cbc_record_too_short_for_iv_returns_none() -> Result<(), TestError> {
        let key = TlsSessionKey {
            client_random: [0x20u8; 32],
        };
        let mut d = decryptor_with(Box::new(CbcMock));
        insert_cbc_session(&mut d, &key);

        // Payload <= 16-byte IV: both direction attempts hit `continue`.
        let record = TlsRecord {
            content_type: TlsContentType::ApplicationData,
            version: TlsVersion::Tls12,
            length: 8,
            payload: vec![0u8; 8],
        };
        assert!(
            d.try_decrypt(&record, "10.0.0.1".parse()?, "10.0.0.2".parse()?,)
                .is_none()
        );
        Ok(())
    }

    // ── poll_keylog_file ───────────────────────────────────────────────

    /// Polling with no keylog path configured returns 0.
    #[test]
    fn poll_keylog_without_path_is_noop() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        assert_eq!(d.poll_keylog_file()?, 0);
        Ok(())
    }

    /// Polling loads newly appended valid lines (skipping junk) once the file
    /// grows, and is a no-op when it has not.
    #[test]
    fn poll_keylog_loads_appended_entries() -> Result<(), TestError> {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(
            tmp,
            "CLIENT_TRAFFIC_SECRET_0 {} {}",
            "aa".repeat(32),
            "bb".repeat(32)
        )?;
        tmp.flush()?;

        let mut d = TlsDecryptor::new(
            Some(tmp.path()),
            Box::new(MockCrypto {
                decrypt_result: None,
            }),
        )?;
        assert_eq!(d.keylog_entry_count(), 1);

        // No growth yet -> nothing new.
        assert_eq!(d.poll_keylog_file()?, 0);

        // Append a valid line and a junk line (the junk is skipped).
        writeln!(
            tmp,
            "SERVER_TRAFFIC_SECRET_0 {} {}",
            "aa".repeat(32),
            "cc".repeat(32)
        )?;
        writeln!(tmp, "this is not a valid keylog line")?;
        tmp.flush()?;

        assert_eq!(d.poll_keylog_file()?, 1, "one new valid key");
        assert_eq!(d.keylog_entry_count(), 2);
        Ok(())
    }

    /// A TLS 1.3 session already derived and ready must survive a later poll
    /// that loads an unrelated second call's keylog entries. Before this
    /// fix, `poll_keylog_file` cleared every session (TLS 1.3 included)
    /// whenever any new keylog line arrived — on `--keylog-watch`'s ~100ms
    /// wall-clock cadence, that meant a session could be wiped within
    /// milliseconds of becoming ready, often before its own call's SIP
    /// INVITE had arrived to be decrypted against it.
    #[test]
    fn poll_keylog_does_not_wipe_an_already_ready_tls13_session() -> Result<(), TestError> {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(
            tmp,
            "CLIENT_TRAFFIC_SECRET_0 {} {}",
            "aa".repeat(32),
            "bb".repeat(32)
        )?;
        writeln!(
            tmp,
            "SERVER_TRAFFIC_SECRET_0 {} {}",
            "aa".repeat(32),
            "cc".repeat(32)
        )?;
        tmp.flush()?;

        let mut d = TlsDecryptor::new(
            Some(tmp.path()),
            Box::new(MockCrypto {
                decrypt_result: None,
            }),
        )?;
        d.ensure_sessions_populated();
        let first_call = TlsSessionKey {
            client_random: [0xAAu8; 32],
        };
        assert!(
            d.sessions.contains_key(&first_call),
            "first call's session must be ready before the second call's keys arrive"
        );

        // A second, unrelated call's full TLS 1.3 keylog pair lands in a
        // later poll.
        writeln!(
            tmp,
            "CLIENT_TRAFFIC_SECRET_0 {} {}",
            "dd".repeat(32),
            "ee".repeat(32)
        )?;
        writeln!(
            tmp,
            "SERVER_TRAFFIC_SECRET_0 {} {}",
            "dd".repeat(32),
            "ff".repeat(32)
        )?;
        tmp.flush()?;

        assert_eq!(d.poll_keylog_file()?, 2, "second call's two entries");
        assert!(
            d.sessions.contains_key(&first_call),
            "the first call's already-ready session must survive the second call's keylog poll"
        );
        Ok(())
    }

    // ── load_dtls_keylog ───────────────────────────────────────────────

    /// `load_dtls_keylog` counts 0 for an empty file and 1 for a one-entry file.
    #[test]
    fn load_dtls_keylog_empty_and_populated() -> Result<(), TestError> {
        use std::io::Write;
        // Empty file -> 0 entries.
        let empty = tempfile::NamedTempFile::new()?;
        assert_eq!(TlsDecryptor::load_dtls_keylog(empty.path())?, 0);

        // One entry.
        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(tmp, "CLIENT_RANDOM {} {}", "aa".repeat(32), "dd".repeat(48))?;
        tmp.flush()?;
        assert_eq!(TlsDecryptor::load_dtls_keylog(tmp.path())?, 1);
        Ok(())
    }

    // ── strip_tls13_padding edge ───────────────────────────────────────

    /// An all-zero record strips to empty, and empty input is a no-op.
    #[test]
    fn strip_padding_all_zeros_and_empty() {
        // All-zero record collapses to empty (content type popped, rest stripped).
        let mut data = vec![0u8; 6];
        strip_tls13_padding(&mut data);
        assert!(data.is_empty());

        // Empty input is a no-op.
        let mut empty: Vec<u8> = Vec::new();
        strip_tls13_padding(&mut empty);
        assert!(empty.is_empty());
    }

    // ── build_record_aad for other content types/versions ──────────────

    /// `build_record_aad` maps each content type and version, including the
    /// `Unknown` passthrough cases, to the right AAD bytes.
    #[test]
    fn build_aad_covers_content_types_and_versions() {
        let cases = [
            (
                TlsContentType::ChangeCipherSpec,
                TlsVersion::Tls10,
                20u8,
                0x0301u16,
            ),
            (TlsContentType::Alert, TlsVersion::Tls11, 21, 0x0302),
            (TlsContentType::Handshake, TlsVersion::Tls13, 22, 0x0303),
            (
                TlsContentType::Unknown(99),
                TlsVersion::Unknown(0x7F7F),
                99,
                0x7F7F,
            ),
        ];
        for (ct, ver, want_ct, want_ver) in cases {
            let aad = build_record_aad(&TlsRecord {
                content_type: ct,
                version: ver,
                length: 5,
                payload: vec![],
            });
            assert_eq!(aad[0], want_ct);
            assert_eq!(u16::from_be_bytes([aad[1], aad[2]]), want_ver);
            assert_eq!(u16::from_be_bytes([aad[3], aad[4]]), 5);
        }
    }

    /// Each connection keeps at most [`MAX_PENDING_PER_CONN`] unanswered
    /// ClientHellos, dropping the oldest, and a ServerHello pairs with the
    /// oldest one still kept.
    #[test]
    fn a_connections_pending_clienthellos_are_capped_and_paired_oldest_first()
    -> Result<(), TestError> {
        let client = client_sock()?;
        let server = server_sock()?;
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let random = |i: usize| -> [u8; 32] {
            let mut cr = [0u8; 32];
            cr[..8].copy_from_slice(&(i as u64).to_be_bytes());
            cr
        };
        for i in 0..=MAX_PENDING_PER_CONN {
            d.process_record(
                &handshake_record(client_hello_record(&random(i)).payload),
                client,
                server,
            );
        }
        assert_eq!(
            d.pending_client_randoms
                .get(&conn_key(client, server))
                .map(Vec::len),
            Some(MAX_PENDING_PER_CONN)
        );
        for want in [1, 2] {
            d.process_record(
                &handshake_record(server_hello_with_random(0x009C, 0, &[0x5A; 32])),
                server,
                client,
            );
            assert_eq!(
                d.observed_handshakes.last().and_then(|h| h.client_random),
                Some(random(want)),
                "ClientHello {want} is the oldest one kept"
            );
        }
        Ok(())
    }

    /// A connection whose every ClientHello has been answered no longer
    /// occupies a slot in the pending map.
    #[test]
    fn an_answered_connection_leaves_the_pending_map() -> Result<(), TestError> {
        let client = client_sock()?;
        let server = server_sock()?;
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.process_record(
            &handshake_record(client_hello_record(&[0x11; 32]).payload),
            client,
            server,
        );
        d.process_record(
            &handshake_record(server_hello_with_random(0x009C, 0, &[0x5A; 32])),
            server,
            client,
        );
        assert!(
            !d.pending_client_randoms
                .contains_key(&conn_key(client, server)),
            "an emptied queue must not hold a slot against the cap"
        );
        Ok(())
    }

    /// Learning that a session's handshake was watched discards every
    /// lock-on floor drawn while that was unknown.
    #[test]
    fn a_paired_serverhello_clears_the_floors_of_its_session() -> Result<(), TestError> {
        let client = client_sock()?;
        let server = server_sock()?;
        let cr = [0x33u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let mut session = TlsSession::at_stream_start(
            SessionVersion::Tls13,
            (vec![0; 16], vec![0; 16], vec![0; 12], vec![0; 12]),
            CipherSuite::Aes128Gcm,
            false,
        );
        session.lockon_floor = vec![((client.ip(), server.ip()), 16)];
        session.lockon_attempts = 3;
        d.sessions
            .insert(TlsSessionKey { client_random: cr }, session);

        d.process_record(
            &handshake_record(client_hello_record(&cr).payload),
            client,
            server,
        );
        d.process_record(
            &handshake_record(server_hello_with_random(0x009C, 0, &[0x5A; 32])),
            server,
            client,
        );

        let session = &d.sessions[&TlsSessionKey { client_random: cr }];
        assert!(session.handshake_seen);
        assert!(session.lockon_floor.is_empty(), "every earlier floor goes");
        assert_eq!(session.lockon_attempts, 0);
        Ok(())
    }

    /// A ServerHello of another connection leaves every final session alone,
    /// TLS 1.2 and TLS 1.3 alike: it cannot change their keys. (It used to
    /// drop every TLS 1.2 session, which nothing derived again.)
    #[test]
    fn a_serverhello_keeps_every_final_session() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let keys = || (vec![0; 16], vec![0; 16], vec![0; 12], vec![0; 12]);
        let tls12 = TlsSessionKey {
            client_random: [0x12; 32],
        };
        let tls13 = TlsSessionKey {
            client_random: [0x13; 32],
        };
        d.sessions.insert(
            tls12.clone(),
            TlsSession::at_stream_start(
                SessionVersion::Tls12,
                keys(),
                CipherSuite::Aes128Gcm,
                false,
            ),
        );
        d.sessions.insert(
            tls13.clone(),
            TlsSession::at_stream_start(
                SessionVersion::Tls13,
                keys(),
                CipherSuite::Aes128Gcm,
                false,
            ),
        );

        d.process_record(&server_hello_record(0x009C), server_sock()?, client_sock()?);

        assert!(
            d.sessions.contains_key(&tls12),
            "a final TLS 1.2 session is kept"
        );
        assert!(d.sessions.contains_key(&tls13), "TLS 1.3 is kept");
        Ok(())
    }

    /// A client_random whose TLS 1.3 client secret has a length no suite
    /// produces is skipped whole: its CLIENT_RANDOM entry is not tried
    /// either. Pinned as the behavior the keylog loader has, so a change to
    /// it is deliberate.
    #[test]
    fn a_client_random_with_an_unsupported_secret_length_is_skipped_whole() {
        let cr = [0x44u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.observed_handshakes.push(HandshakeInfo {
            server_random: Some([0x5A; 32]),
            cipher_suite_code: Some(0x009C),
            client_random: Some(cr),
            extended_master_secret: false,
        });
        for (label, len) in [
            ("CLIENT_TRAFFIC_SECRET_0", 20),
            ("SERVER_TRAFFIC_SECRET_0", 20),
            ("CLIENT_RANDOM", 48),
        ] {
            d.keylog.push(KeyLogEntry {
                label: label.to_string(),
                client_random: cr.to_vec(),
                secret: crate::test_material::bytes_for("decrypt-a-client-random-with-an-unsupported-secret-length-is-skipped-whole-secret", len),
            });
        }

        d.ensure_sessions_populated();

        assert!(d.sessions.is_empty());
    }

    /// A TLS 1.3 session derived from the keylog knows whether its own
    /// handshake was watched, and only its own.
    #[test]
    fn a_keylog_session_knows_whether_its_own_handshake_was_watched() {
        let watched = [0xAAu8; 32];
        let unwatched = [0xBBu8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.observed_handshakes.push(HandshakeInfo {
            server_random: Some([0x5A; 32]),
            cipher_suite_code: Some(0x1301),
            client_random: Some(watched),
            extended_master_secret: false,
        });
        for cr in [watched, unwatched] {
            for label in ["CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"] {
                d.keylog.push(KeyLogEntry {
                    label: label.to_string(),
                    client_random: cr.to_vec(),
                    secret: crate::test_material::bytes_for("decrypt-a-keylog-session-knows-whether-its-own-handshake-was-watched-secret", 32),
                });
            }
        }

        d.ensure_sessions_populated();

        let seen = |cr: [u8; 32]| d.sessions[&TlsSessionKey { client_random: cr }].handshake_seen;
        assert!(seen(watched));
        assert!(!seen(unwatched));
    }

    /// A CLIENT_RANDOM entry with no exact handshake falls back over every
    /// handshake of unknown client_random, past ones it cannot use, to the
    /// first that yields keys.
    #[test]
    fn a_tls12_entry_tries_each_candidate_handshake_until_one_yields_keys() -> Result<(), TestError>
    {
        let cr = [0x55u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        for cipher in [0xFFFF, 0x009C] {
            d.observed_handshakes.push(HandshakeInfo {
                server_random: Some([0x5A; 32]),
                cipher_suite_code: Some(cipher),
                client_random: None,
                extended_master_secret: false,
            });
        }
        d.keylog.push(KeyLogEntry {
            label: "CLIENT_RANDOM".to_string(),
            client_random: cr.to_vec(),
            secret: crate::test_material::bytes_for(
                "decrypt-a-tls12-entry-tries-each-candidate-handshake-until-one-yields-keys-secret",
                48,
            ),
        });

        d.ensure_sessions_populated();

        let session = d
            .sessions
            .get(&TlsSessionKey { client_random: cr })
            .ok_or("the second candidate yields a session")?;
        assert_eq!(session.cipher_suite, CipherSuite::Aes128Gcm);
        assert_eq!(session.version, SessionVersion::Tls12);
        Ok(())
    }

    /// How far one record's search reaches: one sequence on a replay, the
    /// resync window once a direction is counting, and otherwise the
    /// record's window capped by what is left of the run's budget.
    #[test]
    fn the_search_window_follows_replay_lock_and_budget() {
        assert_eq!(sequence_search_window(true, false, 64, 1000), 1);
        assert_eq!(sequence_search_window(true, true, 64, 1000), 1);
        assert_eq!(
            sequence_search_window(false, true, 64, 0),
            SEQ_RESYNC_WINDOW
        );
        assert_eq!(sequence_search_window(false, false, 64, 1000), 64);
        assert_eq!(
            sequence_search_window(false, false, 64, 3),
            3,
            "a nearly spent budget caps the search"
        );
    }

    /// Only application data reaches the caller: a TLS 1.3 record whose
    /// inner type is anything but 23 is withheld; TLS 1.2 carries no inner
    /// type and is passed on.
    #[test]
    fn only_application_data_reaches_the_caller() {
        let pt = || b"SIP/2.0 200 OK".to_vec();
        assert_eq!(application_data(pt(), Some(23)), Some(pt()));
        assert_eq!(application_data(pt(), None), Some(pt()));
        for inner in [21, 22, 24] {
            assert_eq!(application_data(pt(), Some(inner)), None, "inner {inner}");
        }
    }

    /// Every trial spent guessing an unestablished sequence comes out of the
    /// run's lock-on budget.
    #[test]
    fn a_failed_lockon_search_spends_the_runs_budget() -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;
        let far = seal_tls13_record(&key, &iv, 900_000, b"OPTIONS sip:x@y SIP/2.0\r\n\r\n")?;

        assert!(d.try_decrypt(&far, client, server).is_none());

        assert!(
            d.lockon_budget.left < LOCKON_TRIAL_BUDGET,
            "the trials just spent must be charged: budget still {}",
            d.lockon_budget.left
        );
        Ok(())
    }

    /// Records no key opens, from ever new addresses, fill a session's list of
    /// floors to its limit and no further, and the floors raised last stay.
    #[test]
    fn lockon_floor_is_bounded_across_address_pairs() -> Result<(), TestError> {
        use crate::capture::input_limits::InputLimit;

        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        d.set_lockon_window(4);
        let server: IpAddr = "10.0.0.2".parse()?;
        let far = seal_tls13_record(&key, &iv, 900_000, b"OPTIONS sip:x@y SIP/2.0\r\n\r\n")?;
        let pairs: u16 = 2000;
        let host = |n: u16| {
            let [high, low] = n.to_be_bytes();
            IpAddr::from([198, 18, high, low])
        };
        let forgotten = InputLimit::TlsLockonPairs.counted_during(|| {
            for n in 0..pairs {
                assert!(
                    d.try_decrypt(&far, host(n), server).is_none(),
                    "no key opens a record this far on"
                );
            }
        });
        let session = d.sessions.values().next().ok_or("a session must exist")?;
        assert_eq!(
            session.lockon_floor.len(),
            MAX_LOCKON_PAIRS,
            "full, and no further"
        );
        assert_eq!(
            forgotten,
            u64::from(pairs) - MAX_LOCKON_PAIRS as u64,
            "each pair past the limit is counted"
        );
        assert!(
            session.lockon_floor_for((host(pairs - 1), server)) > 0,
            "the newest pair is held"
        );
        Ok(())
    }

    /// One connection no key opens leaves the run enough trials for another
    /// to find its place in the record stream.
    #[test]
    fn one_address_pair_does_not_spend_every_lockon_trial() -> Result<(), TestError> {
        let mut budget = LockonBudget::new();
        let stray = ("198.18.0.1".parse()?, "198.18.0.2".parse()?);
        let own: (IpAddr, IpAddr) = ("10.0.0.1".parse()?, "10.0.0.2".parse()?);
        for _ in 0..100 {
            let spend = budget.allowance(stray).min(SEQ_LOCKON_WINDOW);
            budget.charge(stray, spend);
        }
        assert_eq!(budget.allowance(stray), 0, "its share is spent");
        assert!(
            budget.allowance(own) >= 2 * SEQ_LOCKON_WINDOW,
            "a full window for each of the two keys is left: {}",
            budget.allowance(own)
        );
        Ok(())
    }

    /// SECURITY. Forged records can spend the run's trials, and not for good:
    /// a session joined late opens once enough records came by, whichever end
    /// sends, and although each search is then a short one.
    #[test]
    fn a_spent_lockon_budget_comes_back() -> Result<(), TestError> {
        const JOINED_AT: u64 = 40;
        const PATIENCE: u64 = 1000;
        let (client, server): (IpAddr, IpAddr) = ("10.0.0.1".parse()?, "10.0.0.2".parse()?);
        let sip = b"OPTIONS sip:x@y SIP/2.0\r\n\r\n";
        for (label, from, to) in [
            ("decrypt-client-traffic-secret", client, server),
            ("decrypt-server-traffic-secret", server, client),
        ] {
            let (mut d, _, _) = tls13_decryptor_and_client_keys()?;
            let (key, iv) = derive_key_iv(
                &crate::analysis_crypto::AwsLcCryptoBackend,
                &crate::test_material::bytes_for(label, 32),
                CipherSuite::Aes128Gcm,
            )?;
            for n in 0..100u8 {
                let forged = (IpAddr::from([198, 18, 0, n]), server);
                let spend = d.lockon_budget.allowance(forged);
                d.lockon_budget.charge(forged, spend);
            }
            assert_eq!(d.lockon_budget.allowance((from, to)), 0, "all is spent");

            let mut opened = false;
            for seq in JOINED_AT..JOINED_AT + PATIENCE {
                let record = seal_tls13_record(&key, &iv, seq, sip)?;
                opened = d.try_decrypt(&record, from, to).is_some();
                if opened {
                    break;
                }
            }
            assert!(opened, "{label}: closed after {PATIENCE} records");
        }
        for _ in 0..3 {
            let mut budget = LockonBudget::new();
            budget.earn();
            assert_eq!(budget.left, LOCKON_TRIAL_BUDGET, "no more than whole");
        }
        Ok(())
    }

    /// A record that opens resets the failed-attempt count, so the next
    /// search a direction needs starts narrow again.
    #[test]
    fn a_record_that_opens_resets_the_failed_attempt_count() -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;
        let far = seal_tls13_record(&key, &iv, 900_000, b"OPTIONS sip:x@y SIP/2.0\r\n\r\n")?;
        assert!(d.try_decrypt(&far, client, server).is_none());
        assert!(d.try_decrypt(&far, client, server).is_none());
        let session = d.sessions.values().next().ok_or("a session must exist")?;
        assert_eq!(session.lockon_attempts, 2);
        let floor = session.lockon_floor_for((client, server));

        let near = seal_tls13_record(&key, &iv, floor, b"OPTIONS sip:x@y SIP/2.0\r\n\r\n")?;
        assert!(d.try_decrypt(&near, client, server).is_some());

        let session = d.sessions.values().next().ok_or("a session must exist")?;
        assert_eq!(session.lockon_attempts, 0);
        Ok(())
    }

    /// A direction that opens a record at sequence N expects N + 1 next, and
    /// is locked on.
    #[test]
    fn a_record_that_opens_advances_its_direction_past_it() -> Result<(), TestError> {
        let (mut d, key, iv) = tls13_decryptor_and_client_keys()?;
        let client: IpAddr = "10.0.0.1".parse()?;
        let server: IpAddr = "10.0.0.2".parse()?;
        let first = seal_tls13_record(&key, &iv, 0, b"OPTIONS sip:x@y SIP/2.0\r\n\r\n")?;

        assert!(d.try_decrypt(&first, client, server).is_some());

        let session = d.sessions.values().next().ok_or("a session must exist")?;
        assert!(session.locked_client);
        assert_eq!(session.sequence_client, 1);
        assert_eq!(session.client_addr, Some(client));
        Ok(())
    }

    /// Feed `d` one TLS 1.2 handshake: the ClientHello of `cr` from `client`
    /// and the ServerHello of `sr` (AES-128-GCM) back to it.
    fn tls12_handshake(
        d: &mut TlsDecryptor,
        cr: &[u8; 32],
        sr: &[u8; 32],
        client: SocketAddr,
    ) -> Result<(), TestError> {
        d.process_record(&client_hello_record(cr), client, server_sock()?);
        d.process_record(
            &handshake_record(server_hello_with_random(0x009C, 0, sr)),
            server_sock()?,
            client,
        );
        Ok(())
    }

    /// A CLIENT_RANDOM entry the key log held from the start, for `cr`.
    fn client_random_entry(cr: &[u8; 32], seed: &str) -> KeyLogEntry {
        KeyLogEntry {
            label: "CLIENT_RANDOM".to_string(),
            client_random: cr.to_vec(),
            secret: crate::test_material::bytes_for(seed, 48),
        }
    }

    /// SUCCESS. A key log read once at startup holds the keys of two TLS 1.2
    /// connections; the second connection's handshake comes after the first
    /// connection's records were read. Both connections get a session, and
    /// the first keeps the one it had.
    #[test]
    fn a_second_tls12_handshake_after_the_first_records_gets_its_session() -> Result<(), TestError>
    {
        let (cr1, cr2) = ([0x31u8; 32], [0x32u8; 32]);
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog.push(client_random_entry(
            &cr1,
            "decrypt-second-tls12-handshake-1",
        ));
        d.keylog.push(client_random_entry(
            &cr2,
            "decrypt-second-tls12-handshake-2",
        ));

        tls12_handshake(&mut d, &cr1, &[0x41; 32], client_sock()?)?;
        d.ensure_sessions_populated(); // the first connection's first record
        let first = TlsSessionKey { client_random: cr1 };
        assert!(
            d.sessions.contains_key(&first),
            "the first connection is keyed"
        );

        tls12_handshake(&mut d, &cr2, &[0x42; 32], "10.0.0.3:51002".parse()?)?;
        d.ensure_sessions_populated(); // the second connection's first record

        assert!(
            d.sessions
                .contains_key(&TlsSessionKey { client_random: cr2 }),
            "the second connection's handshake must key its session"
        );
        assert!(
            d.sessions.contains_key(&first),
            "the second handshake must not take the first connection's session away"
        );
        Ok(())
    }

    /// Feed `d` a ServerHello of `sr` on `client`'s connection with no
    /// ClientHello before it, so its client random is unknown.
    fn unpaired_server_hello(
        d: &mut TlsDecryptor,
        sr: &[u8; 32],
        client: SocketAddr,
    ) -> Result<(), TestError> {
        d.process_record(
            &handshake_record(server_hello_with_random(0x009C, 0, sr)),
            server_sock()?,
            client,
        );
        Ok(())
    }

    /// SUCCESS. A TLS 1.2 session bound by the fallback to a ServerHello whose
    /// ClientHello was not seen is bound again, to its own handshake, when
    /// that handshake arrives; it is then final.
    #[test]
    fn a_fallback_session_is_bound_again_by_its_own_handshake() -> Result<(), TestError> {
        let cr = [0x51u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog
            .push(client_random_entry(&cr, "decrypt-fallback-bound-again"));
        unpaired_server_hello(&mut d, &[0x61; 32], "10.0.0.4:51004".parse()?)?;
        d.ensure_sessions_populated();
        let key = TlsSessionKey { client_random: cr };
        let fallback_key = d
            .sessions
            .get(&key)
            .ok_or("a fallback session")?
            .client_write_key
            .clone();
        assert!(d.sessions[&key].rederivable, "bound by the fallback");

        tls12_handshake(&mut d, &cr, &[0x62; 32], client_sock()?)?;
        d.ensure_sessions_populated();

        let session = d.sessions.get(&key).ok_or("still a session")?;
        assert_ne!(
            session.client_write_key, fallback_key,
            "bound to its own ServerHello"
        );
        assert!(!session.rederivable, "and final");
        Ok(())
    }

    /// SUCCESS. A ServerHello whose client random has a final session leaves
    /// the handshake list, which is then not a list of every connection.
    #[test]
    fn a_final_session_releases_its_server_hello() -> Result<(), TestError> {
        let cr = [0x52u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog
            .push(client_random_entry(&cr, "decrypt-final-releases-hello"));
        tls12_handshake(&mut d, &cr, &[0x63; 32], client_sock()?)?;

        d.ensure_sessions_populated();

        assert!(
            d.sessions
                .contains_key(&TlsSessionKey { client_random: cr }),
            "keyed"
        );
        assert!(
            d.observed_handshakes.is_empty(),
            "its ServerHello is not kept"
        );
        Ok(())
    }

    /// FAILURE. The handshake list holds at most its bound: the oldest go and
    /// are counted in the report.
    #[test]
    fn the_handshake_bound_drops_the_oldest_and_counts_them() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.handshake_limit = 8;
        for i in 0..9u8 {
            unpaired_server_hello(
                &mut d,
                &[i; 32],
                format!("10.0.0.9:{}", 52000 + u16::from(i)).parse()?,
            )?;
        }

        assert_eq!(d.observed_handshakes.len(), 8, "within the bound");
        assert_eq!(
            d.observed_handshakes.first().and_then(|h| h.server_random),
            Some([1; 32]),
            "the oldest went"
        );
        assert_eq!(d.report().handshakes_dropped, 1, "and is counted");
        Ok(())
    }

    /// Give `d` the TLS 1.3 traffic secrets of client random `[b; 32]`.
    fn tls13_keys(d: &mut TlsDecryptor, b: u8) {
        for label in ["CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"] {
            d.keylog.push(KeyLogEntry {
                label: label.to_string(),
                client_random: vec![b; 32],
                secret: crate::test_material::bytes_for("decrypt-tls13-keys", 32),
            });
        }
    }

    /// Feed `d` the ClientHello of `[b; 32]` and a TLS 1.3 ServerHello back,
    /// on a connection of its own.
    fn tls13_handshake(d: &mut TlsDecryptor, b: u8) -> Result<(), TestError> {
        let client: SocketAddr = format!("10.0.1.{b}:53000").parse()?;
        d.process_record(&client_hello_record(&[b; 32]), client, server_sock()?);
        d.process_record(
            &handshake_record(server_hello_with_random(0x1301, 0, &[0x70; 32])),
            server_sock()?,
            client,
        );
        Ok(())
    }

    /// FAILURE. A ServerHello whose client random already has a final
    /// session, as every connection of a key log read at startup does, is
    /// not kept: the handshake bound never drops it, and the report never
    /// counts it as a handshake no key arrived for.
    #[test]
    fn a_server_hello_of_a_session_keyed_before_it_is_not_kept() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.handshake_limit = 8;
        for b in 0..12 {
            tls13_keys(&mut d, b);
        }
        d.ensure_sessions_populated(); // at startup, before any packet
        assert_eq!(d.sessions.len(), 12, "every connection keyed at startup");

        for b in 0..12 {
            tls13_handshake(&mut d, b)?;
            d.ensure_sessions_populated(); // the connection's first record
        }

        assert!(
            d.observed_handshakes.is_empty(),
            "no ServerHello of a keyed session is kept, found {}",
            d.observed_handshakes.len()
        );
        assert_eq!(
            d.report().handshakes_dropped,
            0,
            "a key had arrived for every one of them"
        );
        Ok(())
    }

    /// SUCCESS. A decryptor that dropped nothing reports no bound count, and
    /// the key bound it keeps.
    #[test]
    fn a_fresh_decryptor_reports_no_drop_and_its_key_bound() -> Result<(), TestError> {
        let tmp = tempfile::NamedTempFile::new()?;
        let d = TlsDecryptor::new(
            Some(tmp.path()),
            Box::new(MockCrypto {
                decrypt_result: None,
            }),
        )?;
        let report = d.report();
        assert_eq!(
            (
                report.keylog_entries_dropped,
                report.handshakes_dropped,
                report.sessions_evicted
            ),
            (0, 0, 0),
            "nothing dropped"
        );
        assert_eq!(
            report.keylog_entry_bound, MAX_KEYLOG_ENTRIES,
            "the default key bound"
        );
        Ok(())
    }

    /// EDGE. A key log read at startup larger than the key bound is the
    /// bound, and the report says so.
    #[test]
    fn the_report_gives_the_key_bound_a_large_startup_file_set() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let entries = (0..10u8)
            .map(|b| client_random_entry(&[b; 32], "decrypt-report-key-bound"))
            .collect();
        d.keylog = KeylogStore::from_startup(entries, 4);

        assert_eq!(d.report().keylog_entry_bound, 10, "the file's size");
    }

    /// EDGE. The warning for keys the bound dropped names the bound the run
    /// kept, which a large startup file raised past the default.
    #[test]
    fn the_key_bound_warning_names_the_bound_the_run_kept() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let entries = (0..10u8)
            .map(|b| client_random_entry(&[b; 32], "decrypt-key-bound-warning"))
            .collect();
        d.keylog = KeylogStore::from_startup(entries, 4);
        d.keylog
            .push(client_random_entry(&[10; 32], "decrypt-key-bound-warning"));

        let message = d.enforce_keylog_limit().unwrap_or_default();

        assert!(
            message.contains("to stay within 10 entries"),
            "the bound kept, not the default: {message:?}"
        );
    }

    /// SUCCESS. Three TLS 1.2 connections whose handshakes interleave each
    /// get the session of their own handshake, final.
    #[test]
    fn interleaved_tls12_handshakes_each_key_their_own_connection() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        let crs = [[0x81u8; 32], [0x82; 32], [0x83; 32]];
        let clients: Vec<SocketAddr> = vec![
            "10.0.2.1:54001".parse()?,
            "10.0.2.2:54002".parse()?,
            "10.0.2.3:54003".parse()?,
        ];
        for cr in &crs {
            d.keylog
                .push(client_random_entry(cr, "decrypt-interleaved-tls12"));
        }
        for (cr, client) in crs.iter().zip(&clients) {
            d.process_record(&client_hello_record(cr), *client, server_sock()?);
        }
        for i in [2usize, 0, 1] {
            d.process_record(
                &handshake_record(server_hello_with_random(0x009C, 0, &[0x90 + i as u8; 32])),
                server_sock()?,
                clients[i],
            );
            d.ensure_sessions_populated();
        }

        for cr in &crs {
            let session = d
                .sessions
                .get(&TlsSessionKey { client_random: *cr })
                .ok_or("each connection is keyed")?;
            assert!(!session.rederivable, "bound to its own handshake");
        }
        assert!(d.observed_handshakes.is_empty(), "no ServerHello is kept");
        Ok(())
    }

    /// FAILURE. A session the session bound dropped is not derived again:
    /// its keys went with it, so a later mark finds nothing.
    #[test]
    fn a_session_the_bound_dropped_is_not_derived_again() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.session_limit = 8;
        for b in 0..9 {
            tls13_keys(&mut d, b);
        }
        d.ensure_sessions_populated();
        let evicted: Vec<u8> = (0..9)
            .filter(|b| {
                !d.sessions.contains_key(&TlsSessionKey {
                    client_random: [*b; 32],
                })
            })
            .collect();
        assert_eq!(evicted.len(), 2, "two dropped: {evicted:?}");

        for b in &evicted {
            d.keylog.mark(&[*b; 32]);
        }
        d.keylog.mark_every_unkeyed(usize::MAX);
        d.ensure_sessions_populated();

        assert_eq!(d.sessions.len(), 7, "nothing derived again");
        assert_eq!(d.report().sessions_evicted, 2, "counted once");
    }

    /// EDGE. A session map at exactly its bound drops nothing.
    #[test]
    fn a_session_map_at_its_bound_drops_nothing() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.session_limit = 8;
        for b in 0..8 {
            tls13_keys(&mut d, b);
        }
        d.ensure_sessions_populated();

        assert_eq!(d.sessions.len(), 8, "all eight kept");
        assert_eq!(d.report().sessions_evicted, 0, "nothing dropped");
    }

    /// EDGE. A handshake list at exactly its bound drops nothing.
    #[test]
    fn a_handshake_list_at_its_bound_drops_nothing() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.handshake_limit = 8;
        for i in 0..8u8 {
            unpaired_server_hello(
                &mut d,
                &[i; 32],
                format!("10.0.0.9:{}", 55000 + u16::from(i)).parse()?,
            )?;
        }

        assert_eq!(d.observed_handshakes.len(), 8, "all eight kept");
        assert_eq!(d.report().handshakes_dropped, 0, "nothing dropped");
        Ok(())
    }

    /// EDGE. A handshake bound below eight drops one ServerHello at a time,
    /// never none.
    #[test]
    fn a_small_handshake_bound_drops_one_at_a_time() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.handshake_limit = 3;
        for i in 0..5u8 {
            unpaired_server_hello(
                &mut d,
                &[i; 32],
                format!("10.0.0.9:{}", 56000 + u16::from(i)).parse()?,
            )?;
        }

        assert_eq!(d.observed_handshakes.len(), 3, "within the bound");
        assert_eq!(
            d.report().handshakes_dropped,
            2,
            "one per ServerHello past it"
        );
        Ok(())
    }

    /// FAILURE. The session map holds at most its bound: the sessions that
    /// opened a record longest ago go, with their keys, and are counted.
    #[test]
    fn the_session_bound_drops_the_least_recently_used() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.session_limit = 8;
        let tls13 = |d: &mut TlsDecryptor, b: u8| {
            for label in ["CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"] {
                d.keylog.push(KeyLogEntry {
                    label: label.to_string(),
                    client_random: vec![b; 32],
                    secret: crate::test_material::bytes_for("decrypt-session-bound-lru", 32),
                });
            }
        };
        for b in 0..8 {
            tls13(&mut d, b);
        }
        d.ensure_sessions_populated();
        // Client random 0 opened a record just now.
        if let Some(s) = d.sessions.get_mut(&TlsSessionKey {
            client_random: [0; 32],
        }) {
            s.last_used = TlsDecryptor::next_tick(&mut d.session_tick);
        }

        tls13(&mut d, 8);
        d.ensure_sessions_populated();

        assert_eq!(d.sessions.len(), 7, "down to seven eighths of the bound");
        assert!(
            d.sessions.contains_key(&TlsSessionKey {
                client_random: [0; 32]
            }),
            "recently used stays"
        );
        assert!(
            !d.sessions.contains_key(&TlsSessionKey {
                client_random: [1; 32]
            }),
            "least recent goes"
        );
        assert!(d.keylog.group(&[1; 32]).is_none(), "its keys go with it");
        assert_eq!(d.report().sessions_evicted, 2, "counted");
    }

    /// SECURITY. One ServerHello with no ClientHello makes a guess for every
    /// key without a session, as many as there is room for, and none of them
    /// costs a session that has opened a record, then or when more real
    /// sessions arrive.
    #[test]
    fn fallback_sessions_never_evict_a_session_that_has_decrypted() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.session_limit = 16;
        let key = |b: u8| TlsSessionKey {
            client_random: [b; 32],
        };
        d.keylog
            .push(client_random_entry(&[0xF0; 32], "decrypt-opened-session"));
        tls12_handshake(&mut d, &[0xF0; 32], &[0x71; 32], client_sock()?)?;
        d.ensure_sessions_populated();
        d.sessions
            .get_mut(&key(0xF0))
            .ok_or("its session")?
            .lock_on(true, 0, client_sock()?.ip(), server_sock()?.ip());

        for b in 0..40 {
            d.keylog
                .push(client_random_entry(&[b; 32], "decrypt-many-unused-keys"));
        }
        d.ensure_sessions_populated();
        for n in 0..3u16 {
            unpaired_server_hello(
                &mut d,
                &[0x72; 32],
                format!("10.0.0.6:{}", 57000 + n).parse()?,
            )?;
            d.ensure_sessions_populated();
        }
        assert!(
            d.sessions.contains_key(&key(0xF0)),
            "the session that opened a record stays"
        );
        assert_eq!(d.sessions.len(), 16, "guesses take the room there is");

        // A real connection arrives while guesses fill the table.
        tls13_keys(&mut d, 0xF1);
        d.ensure_sessions_populated();

        assert!(d.sessions.contains_key(&key(0xF0)), "it still stays");
        assert!(
            d.sessions.contains_key(&key(0xF1)),
            "and so does the new one"
        );
        assert_eq!(
            d.report().sessions_evicted,
            0,
            "a guess that went is no connection lost"
        );
        assert!(
            (0..40).all(|b| d.keylog.group(&[b; 32]).is_some()),
            "no guess takes its keys with it"
        );

        // The own handshake of any of them still keys it.
        tls12_handshake(&mut d, &[0; 32], &[0x73; 32], "10.0.0.6:58000".parse()?)?;
        d.ensure_sessions_populated();
        let own = d.sessions.get(&key(0)).ok_or("keyed by its handshake")?;
        assert!(!own.rederivable, "and final");
        Ok(())
    }

    /// SECURITY. A ServerHello with no ClientHello that chose a suite no
    /// CLIENT_RANDOM key can have marks no key and is not kept, so any number
    /// of them costs nothing; and once a usable one has made its guesses, the
    /// next marks nothing either.
    #[test]
    fn an_unpaired_unsupported_server_hello_does_not_rescan_every_key() -> Result<(), TestError> {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        for b in 0..4 {
            d.keylog
                .push(client_random_entry(&[b; 32], "decrypt-rescan-keys"));
        }
        // A key TLS 1.2 cannot use never gets a session, whatever arrives.
        d.keylog.push(KeyLogEntry {
            label: "EXPORTER_SECRET".to_string(),
            client_random: vec![9; 32],
            secret: crate::test_material::bytes_for("decrypt-rescan-exporter", 32),
        });
        d.ensure_sessions_populated();

        for code in [0x1303, 0xCCA8, 0x002F, 0x1301] {
            let hello = handshake_record(server_hello_with_random(code, 0, &[0x74; 32]));
            d.process_record(&hello, server_sock()?, client_sock()?);
            assert!(
                d.keylog.take_dirty(|_| false).is_empty(),
                "suite 0x{code:04X} marks no key"
            );
        }
        assert!(d.observed_handshakes.is_empty(), "and none is kept");

        unpaired_server_hello(&mut d, &[0x75; 32], client_sock()?)?;
        d.ensure_sessions_populated();
        assert_eq!(d.sessions.len(), 4, "a usable one keys the TLS 1.2 keys");

        unpaired_server_hello(&mut d, &[0x76; 32], client_sock()?)?;
        assert!(
            d.keylog.take_dirty(|_| false).is_empty(),
            "every key has been tried, so the next one marks none"
        );
        Ok(())
    }

    /// FAILURE. Keys arriving during the run past the key bound, with no
    /// session to hold them, are dropped and counted in the report, and the
    /// unmatched count is then not known.
    #[test]
    fn keys_past_the_key_bound_are_counted_in_the_report() {
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog = KeylogStore::with_limit(4);
        let text: String = (0..6u8)
            .map(|b| {
                format!(
                    "CLIENT_RANDOM {} {}\n",
                    format!("{b:02x}").repeat(32),
                    "cd".repeat(48)
                )
            })
            .collect();

        assert_eq!(d.add_keylog_text(&text), 6, "six keys read");

        let report = d.report();
        assert_eq!(report.keylog_entries, 6, "loaded counts every key");
        assert_eq!(report.keylog_entries_dropped, 2, "two dropped and counted");
        assert_eq!(
            report.keylog_unmatched_entries, None,
            "the match count is not known"
        );
    }

    /// EDGE. A key that found no handshake is keyed by a ServerHello whose
    /// ClientHello was not seen, when that ServerHello arrives later.
    #[test]
    fn a_key_without_a_handshake_is_keyed_by_a_later_unpaired_server_hello() -> Result<(), TestError>
    {
        let cr = [0x55u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog.push(client_random_entry(
            &cr,
            "decrypt-key-before-unpaired-hello",
        ));
        d.ensure_sessions_populated();
        assert!(d.sessions.is_empty(), "no handshake yet, no session");

        unpaired_server_hello(&mut d, &[0x65; 32], client_sock()?)?;
        d.ensure_sessions_populated();

        assert!(
            d.sessions
                .contains_key(&TlsSessionKey { client_random: cr }),
            "the later ServerHello keys it"
        );
        Ok(())
    }

    /// EDGE. A fallback session derived again to the same keys is kept as it
    /// was, sequence state included.
    #[test]
    fn a_rederivation_to_the_same_keys_keeps_the_session_state() -> Result<(), TestError> {
        let cr = [0x53u8; 32];
        let mut d = decryptor_with(Box::new(MockCrypto {
            decrypt_result: None,
        }));
        d.keylog
            .push(client_random_entry(&cr, "decrypt-same-keys-keep-state"));
        unpaired_server_hello(&mut d, &[0x64; 32], client_sock()?)?;
        d.ensure_sessions_populated();
        let key = TlsSessionKey { client_random: cr };
        d.sessions
            .get_mut(&key)
            .ok_or("a fallback session")?
            .sequence_client = 5;

        d.keylog
            .push(client_random_entry(&cr, "decrypt-same-keys-keep-state"));
        d.ensure_sessions_populated();

        assert_eq!(
            d.sessions[&key].sequence_client, 5,
            "the same session, its state kept"
        );
        Ok(())
    }

    /// EDGE. Keys a watched key log delivers leave a final TLS 1.2 session
    /// alone. (Every TLS 1.2 session used to be dropped on each new batch.)
    #[test]
    fn a_watched_key_batch_keeps_a_final_tls12_session() -> Result<(), TestError> {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new()?;
        let mut d = TlsDecryptor::new(
            Some(tmp.path()),
            Box::new(MockCrypto {
                decrypt_result: None,
            }),
        )?;
        let keys = || (vec![0; 16], vec![0; 16], vec![0; 4], vec![0; 4]);
        let key = TlsSessionKey {
            client_random: [0x54; 32],
        };
        d.sessions.insert(
            key.clone(),
            TlsSession::at_stream_start(
                SessionVersion::Tls12,
                keys(),
                CipherSuite::Aes128Gcm,
                true,
            ),
        );
        writeln!(tmp, "CLIENT_RANDOM {} {}", "ee".repeat(32), "cd".repeat(48))?;
        tmp.flush()?;

        assert_eq!(d.poll_keylog_file()?, 1, "one key delivered");

        assert!(d.sessions.contains_key(&key), "the final session is kept");
        Ok(())
    }

    /// The handshake-eviction warning is said once, however many handshakes
    /// are evicted.
    #[test]
    #[cfg(feature = "native")]
    fn the_handshake_eviction_warning_is_said_once() {
        let warned = std::sync::atomic::AtomicBool::new(false);
        let first = crate::test_utils::capture_logs(tracing::Level::WARN, || {
            warn_handshake_eviction(&warned);
        });
        assert_eq!(
            first.matches("waiting for a ServerHello").count(),
            1,
            "the first eviction is warned about: {first}"
        );
        let later = crate::test_utils::capture_logs(tracing::Level::WARN, || {
            warn_handshake_eviction(&warned);
            warn_handshake_eviction(&warned);
        });
        assert!(later.is_empty(), "later evictions are not: {later}");
    }
}
