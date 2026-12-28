// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! HEP (Homer Encapsulation Protocol) v1/v2/v3 receiver and HEP v3 sender.
//!
//! HEP is used by SIP servers (OpenSIPS, Kamailio, FreeSWITCH, etc.) to mirror
//! SIP traffic to a capture server. sipnab acts as a HEP receiver (like
//! Homer/heplify-server) when invoked with `-L`, and as a HEP sender when
//! invoked with `-H`.
//!
//! ## Wire formats
//!
//! **HEP v3** (RFC-style, chunk-based):
//! ```text
//! "HEP3" magic (4 bytes) | total length (2 bytes, big-endian)
//! followed by variable-length chunks, each:
//!   vendor_id (2) | type (2) | length (2, includes 6-byte header) | data (N)
//! ```
//!
//! **HEP v1 and v2** (legacy, fixed header; see `parse_hep_v12` for the
//! byte offsets and the references):
//! ```text
//! version (1, 0x01 or 0x02) | header_length (1) | family (1) | IP protocol (1)
//! src_port (2) | dst_port (2)
//! src_ip | dst_ip: 4 bytes each (family 2) or 16 bytes each (family 10)
//! v2 only: tv_sec (4) | tv_usec (4) | captid (2) | padding (2)
//! payload follows
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::time::{Duration, Instant};

use super::channel::PacketTx;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, TimeZone, Utc};

use super::CaptureConfig;
use super::hep_roster::{HepRefusal, HepRoster, RosterState, SenderTrust, Sweep};
use super::packet::{Packet, PreParsed};
use super::parse::ParsedPacket;
use crate::net::TransportProto;
use crate::signals;
use crate::tls_files::expiry;

// ── HEP v3 chunk type constants (vendor 0x0000) ─────────────────────

/// Chunk type: IP protocol family (1 byte: 2=IPv4, 10=IPv6).
const CHUNK_IP_FAMILY: u16 = 0x0001;
/// Chunk type: IP protocol ID (1 byte: 6=TCP, 17=UDP, 132=SCTP). OpenSIPS and
/// Kamailio also send 22 for TLS and 50 for WebSocket, which the parser reads,
/// with the top Via, on this path only (see `hep_transport` in
/// `capture::parse`).
const CHUNK_IP_PROTO: u16 = 0x0002;
/// Chunk type: Source IPv4 address (4 bytes).
const CHUNK_SRC_IPV4: u16 = 0x0003;
/// Chunk type: Destination IPv4 address (4 bytes).
const CHUNK_DST_IPV4: u16 = 0x0004;
/// Chunk type: Source IPv6 address (16 bytes).
const CHUNK_SRC_IPV6: u16 = 0x0005;
/// Chunk type: Destination IPv6 address (16 bytes).
const CHUNK_DST_IPV6: u16 = 0x0006;
/// Chunk type: Source port (2 bytes, big-endian).
const CHUNK_SRC_PORT: u16 = 0x0007;
/// Chunk type: Destination port (2 bytes, big-endian).
const CHUNK_DST_PORT: u16 = 0x0008;
/// Chunk type: Timestamp seconds since epoch (4 bytes, big-endian).
const CHUNK_TS_SEC: u16 = 0x0009;
/// Chunk type: Timestamp microseconds (4 bytes, big-endian).
const CHUNK_TS_USEC: u16 = 0x000a;
/// Chunk type: Protocol type (1 byte: 1=SIP, 5=RTCP, 32=RTP).
const CHUNK_PROTO_TYPE: u16 = 0x000b;
/// Chunk type: Capture agent ID (4 bytes, big-endian).
const CHUNK_CAPTURE_ID: u16 = 0x000c;
/// Chunk type: Authenticate key / password (variable length) — Homer's
/// per-capture-agent shared secret.
const CHUNK_AUTH_KEY: u16 = 0x000e;
/// Chunk type: Payload — the actual SIP/RTP message (variable length).
const CHUNK_PAYLOAD: u16 = 0x000f;
/// Chunk type: Correlation ID — typically the Call-ID (variable length).
const CHUNK_CORRELATION_ID: u16 = 0x0011;

/// HEP v3 magic bytes.
const HEP3_MAGIC: &[u8; 4] = b"HEP3";
/// HEP v3 fixed header length (magic + total length).
const HEP3_HEADER_LEN: usize = 6;
/// Minimum chunk size: 6-byte header with no data.
const CHUNK_HEADER_LEN: usize = 6;

/// HEP v1 version byte.
const HEP1_VERSION: u8 = 0x01;
/// HEP v2 version byte.
const HEP2_VERSION: u8 = 0x02;
/// Length of the HEP v1/v2 fixed header, captagent's `struct hep_hdr`:
/// version, length, family, IP protocol, source port, destination port.
const HEP12_FIXED_HEADER: usize = 8;
/// The family byte of an IPv4 HEP v1/v2 packet: `AF_INET` on Linux.
const HEP12_FAMILY_IPV4: u8 = 2;
/// The family byte of an IPv6 HEP v1/v2 packet: `AF_INET6` on Linux.
const HEP12_FAMILY_IPV6: u8 = 10;
/// Length of `struct hep_iphdr`: IPv4 source and destination.
const HEP12_IPV4_BLOCK: usize = 8;
/// Length of `struct hep_ip6hdr`: IPv6 source and destination.
const HEP12_IPV6_BLOCK: usize = 32;
/// Length of the HEP v2 time header, `struct hep_timehdr`: `tv_sec` (4),
/// `tv_usec` (4), `captid` (2), and two bytes of trailing padding. The
/// struct is not packed, so its size is 12 on the x86-64 and AArch64 ABIs,
/// and both the senders and Kamailio's receiver advance by that size.
const HEP2_TIME_HEADER: usize = 12;

// ── HEP→Packet conversion ────────────────────────────────────────────

// The sender's name lives beside the roster keyed on it, so the roster and
// every frame pointer name a sender with one function.
pub(crate) use super::hep_roster::hep_source_label;

/// Convert a parsed [`HepPacket`] into a [`Packet`] tagged with
/// `pre_parsed` metadata. The downstream parser short-circuits on
/// `pre_parsed`, treating `data` as the transport-layer payload only
/// — no link-layer or IP/UDP/TCP headers are fabricated. The HEP
/// chunks (src/dst addr, src/dst port, IP protocol) flow straight
/// into [`PreParsed`].
///
/// Without this, a HEP-sourced packet would arrive at the parser as
/// `link_type = DLT_RAW` plus payload-only data, which `etherparse`
/// would mis-interpret as an IPv4 header (e.g. `INVITE`'s first byte
/// `0x49` parses as IPv4 IHL=9), silently dropping every HEP message.
///
/// The inner addresses and ports come from the HEP chunks rather than an IP
/// header walk, and `source` names where the frame came from — see
/// [`hep_source_label`], which is what makes a multi-node fan-in
/// distinguishable.
///
/// # Arguments
///
/// * `hep` — the parsed HEP packet whose payload and metadata to convert.
/// * `source` — the sender, as [`hep_source_label`] names it, recorded as
///   interface `"hep:{source}"`.
/// * `received` — when the packet arrived, the packet's time when it
///   carries none ([`HepPacket::timestamp`] is `None`).
///
/// # Returns
///
/// A `Packet` whose `data` is the HEP payload, whose time is the one the
/// packet carries or else `received`, and whose `pre_parsed` carries the
/// HEP-asserted addressing.
fn hep_to_packet(hep: HepPacket, source: &str, received: DateTime<Utc>) -> Packet {
    Packet::with_pre_parsed(
        hep.timestamp.unwrap_or(received),
        hep.payload,
        Some(format!("hep:{source}")),
        PreParsed {
            src_addr: hep.src_addr,
            dst_addr: hep.dst_addr,
            src_port: hep.src_port,
            dst_port: hep.dst_port,
            ip_protocol: hep.ip_protocol,
            // Carried, not dropped. `protocol` is how rtpengine's mirrored
            // control plane announces itself, and `correlation_id` is the only
            // thing that names the call on an `ng` reply.
            hep: Some(crate::capture::packet::HepOrigin {
                protocol: hep.protocol.to_byte(),
                correlation_id: hep.correlation_id.clone(),
                sniffed_on_port: None,
                json_event: false,
                capture_id: hep.capture_id,
            }),
            vcon: None,
        },
    )
}

// ── Receiver-side authentication & bind policy ───────────────────────

/// Decide whether a received HEP packet's auth-key chunk satisfies the
/// configured receiver secret.
///
/// * `expected = None` — no receiver secret configured: accept everything
///   (backward compatible; HEP was previously unauthenticated on receive).
/// * `expected = Some(secret)` — the packet must carry an auth-key chunk
///   whose bytes equal `secret`. A missing chunk or any mismatch is
///   rejected. The comparison is constant time so a network attacker
///   cannot recover the secret byte-by-byte from timing (SN-01, CWE-345).
///
/// # Arguments
///
/// * `expected` — the configured receiver secret, if any.
/// * `presented` — the raw bytes of the packet's `0x000e` auth-key chunk,
///   if the packet carried one.
///
/// # Returns
///
/// `true` when the packet should be accepted, `false` when it must be
/// dropped.
pub fn hep_auth_ok(expected: Option<&str>, presented: Option<&[u8]>) -> bool {
    plain_auth_check(expected, presented).is_ok()
}

/// [`hep_auth_ok`], saying WHICH of its two refusals it made.
///
/// The two have different fixes: a packet with no auth chunk comes from a
/// sender nobody gave a key to, and one whose chunk does not match comes from
/// a sender given the wrong key. A listener that counted them together could
/// only tell the operator "authentication failed".
///
/// # Errors
///
/// [`HepRefusal::AuthMissing`] when a secret is configured and the packet
/// carried no `0x000e` chunk; [`HepRefusal::AuthMismatch`] when its bytes do
/// not equal the secret.
fn plain_auth_check(
    expected: Option<&str>,
    presented: Option<&[u8]>,
) -> std::result::Result<(), HepRefusal> {
    match expected {
        None => Ok(()),
        Some(secret) => match presented {
            Some(bytes) if crate::crypto::constant_time_eq(secret.as_bytes(), bytes) => Ok(()),
            Some(_) => Err(HepRefusal::AuthMismatch),
            None => Err(HepRefusal::AuthMissing),
        },
    }
}

/// Enforce the HEP listener bind policy, mirroring the REST API / MCP HTTP
/// rule (D18): a non-loopback bind is refused unless the deployment has
/// constrained who or what it will trust — either receiver-side
/// authentication (`has_auth`) or a non-empty source allowlist
/// (`allowlist_len > 0`). A loopback bind is always permitted.
///
/// [`classify_hep_bind`] decides what `bind_addr` is, from its syntax alone,
/// and each class has its own answer:
///
/// * a literal loopback address is accepted.
/// * a literal routable address is accepted with a secret or an allowlist,
///   and refused without either.
/// * a host name with a port is not resolved, so it cannot be accepted as
///   loopback. It is accepted with a secret or an allowlist and refused
///   without either (fail closed), in words that say a name is not resolved.
/// * a value that is not an address is refused whatever else is configured:
///   a secret or an allowlist constrains who may send, and neither makes the
///   value something a socket can bind.
///
/// # Arguments
///
/// * `bind_addr` — the listener bind address, as the operator gave it.
/// * `has_auth` — whether a receiver-side shared secret is configured.
/// * `allowlist_len` — number of configured source CIDR ranges.
///
/// # Errors
///
/// Returns a human-readable refusal message when `bind_addr` is not an
/// address, or is not a literal loopback address while neither `has_auth`
/// nor a non-empty allowlist applies.
pub fn enforce_hep_bind_policy(
    bind_addr: &str,
    has_auth: bool,
    allowlist_len: usize,
) -> Result<(), String> {
    let guarded = has_auth || allowlist_len > 0;
    match classify_hep_bind(bind_addr) {
        // Quoted with `{:?}`: the value is anything the operator typed, and
        // may be empty or hold a space or a control character.
        HepBindClass::NotAnAddress => Err(format!(
            "HEP listener refuses to start: --hep-listen {bind_addr:?} is not an address. \
             Give it as IP:PORT, for example 127.0.0.1:9060."
        )),
        HepBindClass::Loopback => Ok(()),
        HepBindClass::Routable | HepBindClass::Hostname if guarded => Ok(()),
        HepBindClass::Hostname => Err(format!(
            "HEP listener refuses to start: --hep-listen {bind_addr} names a host, and \
             sipnab does not resolve a name to decide whether it is loopback. Neither a \
             shared secret (--hep-auth / --hep-auth-file) nor a source allowlist \
             (--hep-allow) was configured. Use a literal address such as 127.0.0.1:9060, \
             add an allowlist, or set a secret."
        )),
        HepBindClass::Routable => Err(format!(
            "HEP listener refuses to start: --hep-listen {bind_addr} is non-loopback but \
             neither a shared secret (--hep-auth / --hep-auth-file) nor a source allowlist \
             (--hep-allow) was configured. Bind to 127.0.0.1, add an allowlist, or set a \
             secret to accept HEP from a routable address."
        )),
    }
}

/// What the text given to `--hep-listen` is, decided from its syntax alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HepBindClass {
    /// A literal loopback address with a port: `127.0.0.1:9060`,
    /// `[::1]:9060`.
    Loopback,
    /// A literal address with a port that is not loopback: `192.0.2.1:9060`,
    /// `0.0.0.0:9060`.
    Routable,
    /// A host name with a port: `localhost:9060`. sipnab does not resolve
    /// it, so it is not known to be loopback.
    Hostname,
    /// Neither of the forms above: `x`, the empty string, `0`, `:9060`,
    /// `127.0.0.1` with no port.
    NotAnAddress,
}

/// The class of `bind_addr`, the one rule the bind policy and the listener's
/// startup warnings both read.
///
/// The rule is syntactic. No name is resolved: a DNS lookup inside this
/// security decision could block startup or be steered by a spoofed record.
///
/// 1. A value the standard library parses as a socket address (`IP:PORT`,
///    with an IPv6 address in brackets, port 0 to 65535) is a literal. It is
///    [`HepBindClass::Loopback`] when the address is a loopback address and
///    [`HepBindClass::Routable`] otherwise. Port 0 asks the system for a
///    free port and is a port like any other here.
/// 2. Any other value is split at its last colon into a host and a port. It
///    is a [`HepBindClass::Hostname`] when the port is ASCII digits only
///    with a value of 0 to 65535, and the host holds only ASCII letters,
///    digits, `-`, `.` and `_`, with at least one letter.
/// 3. Everything else is [`HepBindClass::NotAnAddress`]. That covers a value
///    with no colon, an empty host or port, a port out of range, an IPv6
///    address without brackets, and a host of digits and dots only, which is
///    an IPv4 address that did not parse and not a name.
#[must_use]
pub fn classify_hep_bind(bind_addr: &str) -> HepBindClass {
    if let Ok(literal) = bind_addr.parse::<std::net::SocketAddr>() {
        return if literal.ip().is_loopback() {
            HepBindClass::Loopback
        } else {
            HepBindClass::Routable
        };
    }
    let Some((host, port)) = bind_addr.rsplit_once(':') else {
        return HepBindClass::NotAnAddress;
    };
    let port_is_a_port =
        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok();
    let host_is_a_name = host.bytes().any(|b| b.is_ascii_alphabetic())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    if port_is_a_port && host_is_a_name {
        HepBindClass::Hostname
    } else {
        HepBindClass::NotAnAddress
    }
}

/// The address a bound listener names in its log lines: the one its socket
/// reports, which carries the port the system assigned when the operator
/// asked for port 0 and the address a host name resolved to.
///
/// # Arguments
///
/// * `local` — what the socket's `local_addr()` returned.
/// * `configured` — the listen address as the operator gave it, named only
///   when the socket could not report its own.
fn bound_addr_text(local: std::io::Result<std::net::SocketAddr>, configured: &str) -> String {
    local.map_or_else(|_| configured.to_string(), |addr| addr.to_string())
}

/// The line a listener logs when it stops.
///
/// # Arguments
///
/// * `bound` — the address the listener bound, from [`bound_addr_text`].
/// * `received` — how many packets it received.
fn listener_finished_line(bound: &str, received: u64) -> String {
    format!("HEP listener on {bound} finished: {received} packets received")
}

// ── Per-peer rate-limit ergonomics ───────────────────────────────────

/// One-line description of the active HEP rate limiters for the startup
/// log, so an operator can see at a glance whether the per-peer cap is on.
///
/// `global` is the packets/second ceiling across all peers; `per_peer` is
/// the per-source cap. Either knob renders as "disabled" when 0, so both read
/// consistently. Returns the formatted summary string.
pub fn describe_hep_limiters(global: u64, per_peer: u64) -> String {
    let render = |limit: u64| {
        if limit == 0 {
            "disabled".to_string()
        } else {
            format!("{limit}/s")
        }
    };
    format!(
        "HEP rate limiting: global {}, per-peer {}",
        render(global),
        render(per_peer)
    )
}

// ── HMAC authentication mode (opt-in, sipnab↔sipnab) ──────────────────
//
// `HepAuthMode` lives in `crate::cli` (always compiled) so the CLI struct
// can name it without the `hep` feature; the crypto below is HEP-only.

use crate::cli::{HepAuthMode, HepTransport};

/// Wire-format version byte of the HMAC auth token.
///
/// **2, not 1.** Version 1 computed its MAC over `version || timestamp ||
/// nonce || payload` and nothing else, which left every HEP chunk carrying
/// the addressing OUTSIDE the signature. A packet signed by a legitimate
/// sender could be replayed with extra `0x0003`/`0x0004`/`0x0008` chunks
/// appended — no key needed, because the payload the MAC covered was
/// untouched — and the last-wins chunk walk recorded the attacker's
/// addresses. Those are the fields `--hep-allow-kill` aims a kill response
/// at, so a forged chunk pointed sipnab at a third party.
///
/// Version 2 signs the WHOLE datagram (see `hmac_over_datagram`), so a
/// v1 token cannot be upgraded in place and a v2 receiver must be able to
/// tell the two apart. It refuses v1 outright — see
/// [`HmacAuthError::UnsupportedVersion`] for why there is no compatibility
/// mode.
#[cfg(feature = "hep")]
pub const HMAC_TOKEN_VERSION: u8 = 2;
/// The one superseded token version, refused with a distinct error so the
/// rejection names the cause instead of looking like a corrupt packet.
#[cfg(feature = "hep")]
const HMAC_TOKEN_VERSION_UNBOUND: u8 = 1;
/// Token length: version(1) + timestamp(8) + nonce(16) + HMAC-SHA256(32).
#[cfg(feature = "hep")]
pub const HMAC_TOKEN_LEN: usize = 1 + 8 + 16 + 32;
/// Offset of the 32-byte MAC field within the token — the only part of the
/// datagram the MAC does not cover, because it is where the MAC goes.
#[cfg(feature = "hep")]
const HMAC_MAC_OFFSET: usize = 1 + 8 + 16;
/// Default acceptance window (seconds) for a token timestamp, each side of
/// `now`.
///
/// Thirty seconds is generous for a pair of hosts running NTP and useless for a
/// pair that are not: on an agent/collector pair with a drifted clock EVERY
/// packet is rejected as out-of-window, and what the operator sees is a
/// collector receiving nothing — a symptom they will attribute to routing, to a
/// firewall, or to a dead agent long before they suspect a clock.
///
/// So the window is settable, with `--hep-hmac-window` or
/// `[security] hep_hmac_window_secs`, and it is capped: widening it is a
/// SECURITY trade, because the window is exactly how long a packet an on-path
/// attacker captured stays acceptable, and it is also how far back the nonce
/// cache must remember. [`crate::config::MAX_HEP_HMAC_WINDOW_SECS`] holds the
/// ceiling and the reasoning for where it sits.
#[cfg(feature = "hep")]
pub const DEFAULT_HMAC_WINDOW_SECS: u64 = 30;

/// Why an HMAC auth token was rejected.
#[cfg(feature = "hep")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacAuthError {
    /// Wrong length, or a version byte that names no scheme at all.
    BadFormat,
    /// A token from the superseded version-1 scheme, whose MAC covered only
    /// the payload and left the addressing chunks forgeable.
    ///
    /// Refused, with no compatibility switch. Accepting v1 would recreate the
    /// exact hole v2 exists to close while the receiver reported HMAC
    /// authentication as active, and a security mode that silently downgrades
    /// is worse than one that visibly refuses: the operator of a v1 sender
    /// sees a named rejection and upgrades, where a silent acceptance would
    /// have left them believing addresses were authenticated when they were
    /// not. `--hep-auth-mode hmac` is opt-in and sipnab-to-sipnab, so both
    /// ends move together.
    UnsupportedVersion,
    /// Timestamp is further than the acceptance window from now.
    TimestampOutOfWindow,
    /// HMAC did not match (wrong key, or a tampered datagram — payload,
    /// addressing chunks, ports, correlation id, anything).
    BadMac,
    /// A token with this nonce was already accepted within the window.
    Replay,
}

#[cfg(feature = "hep")]
impl HmacAuthError {
    /// Every variant, so the listener can prove its refusal vocabulary covers
    /// this one. [`Self::position`] holds the list complete: a new variant
    /// fails to compile there until it is given a slot, and a test checks each
    /// slot names its own variant.
    pub const ALL: [Self; 5] = [
        Self::BadFormat,
        Self::UnsupportedVersion,
        Self::TimestampOutOfWindow,
        Self::BadMac,
        Self::Replay,
    ];

    /// This variant's position in [`Self::ALL`].
    #[must_use]
    pub const fn position(self) -> usize {
        match self {
            Self::BadFormat => 0,
            Self::UnsupportedVersion => 1,
            Self::TimestampOutOfWindow => 2,
            Self::BadMac => 3,
            Self::Replay => 4,
        }
    }
}

/// The verifier's reasons, in the listener's vocabulary.
///
/// Exhaustive, with no wildcard arm: a new [`HmacAuthError`] variant fails to
/// compile here until somebody decides what an operator should be told about
/// it, rather than being counted under a neighbor's name.
#[cfg(feature = "hep")]
impl From<HmacAuthError> for HepRefusal {
    fn from(e: HmacAuthError) -> Self {
        match e {
            HmacAuthError::BadFormat => Self::HmacBadFormat,
            HmacAuthError::UnsupportedVersion => Self::HmacUnsupportedVersion,
            HmacAuthError::TimestampOutOfWindow => Self::HmacTimestampOutOfWindow,
            HmacAuthError::BadMac => Self::HmacBadMac,
            HmacAuthError::Replay => Self::HmacReplay,
        }
    }
}

/// The rate limiter's reasons, in the listener's vocabulary. Exhaustive for
/// the same reason as the HMAC mapping above.
impl From<crate::rate_limit::Refusal> for HepRefusal {
    fn from(r: crate::rate_limit::Refusal) -> Self {
        use crate::rate_limit::Refusal;
        match r {
            Refusal::Global => Self::RateLimitGlobal,
            Refusal::PerPeer => Self::RateLimitPerPeer,
            Refusal::TrackingFull => Self::PeerTrackingFull,
        }
    }
}

/// The MAC of a whole HEP datagram: every byte of it except the 32-byte MAC
/// field itself, which is fed as 32 zeros so both sides compute over the
/// same bytes.
///
/// # What this covers, and why it is the whole datagram
///
/// `"HEP3"`, the total-length field, EVERY chunk in wire order — address
/// family, IP protocol, source and destination address, source and
/// destination port, timestamps, protocol type, capture id, correlation id,
/// any unknown chunk, and the payload — plus the token's own version,
/// timestamp and nonce. Only `datagram[mac_start..mac_start + 32]` is
/// excluded.
///
/// Version 1 signed `version || ts || nonce || payload`. The addressing lived
/// entirely outside that, so an observed packet could be re-sent with extra
/// address chunks appended and the receiver, walking chunks last-wins,
/// recorded whatever the appended ones said — with the payload, and therefore
/// the MAC, untouched. Signing a hand-picked list of "the fields that matter"
/// would have left the same shape of hole open for the next chunk type
/// somebody starts trusting, so the region is the datagram, not a list.
///
/// # Arguments
///
/// * `key` — the shared HMAC secret.
/// * `datagram` — the complete HEP datagram, exactly as received or as about
///   to be sent.
/// * `mac_start` — offset of the 32-byte MAC field inside `datagram`.
///
/// # Returns
///
/// The 32-byte tag, or an all-zero tag if `mac_start + 32` is out of range —
/// which can never equal a real MAC, so it fails closed.
#[cfg(feature = "hep")]
fn hmac_over_datagram(key: &[u8], datagram: &[u8], mac_start: usize) -> [u8; 32] {
    let Some(mac_end) = mac_start.checked_add(32) else {
        return [0u8; 32];
    };
    if mac_end > datagram.len() {
        return [0u8; 32];
    }
    const ZERO_MAC: [u8; 32] = [0u8; 32];
    crate::crypto::hmac_sha256(
        key,
        &[&datagram[..mac_start], &ZERO_MAC, &datagram[mac_end..]],
    )
}

/// What one HEP datagram's HMAC token is made from.
///
/// The three travel together into every signed datagram, and the tag is only
/// valid for all three at once: the key that signs it, the time the replay
/// window is measured from, and the nonce that makes the datagram unique.
#[cfg(feature = "hep")]
#[derive(Clone, Copy)]
pub struct HepHmacSigning<'a> {
    /// The shared HMAC secret.
    pub key: &'a [u8],
    /// Token timestamp, seconds since the Unix epoch. The replay window is
    /// measured against this, not against the capture timestamp.
    pub token_ts: u64,
    /// A 16-byte nonce, unique per message.
    pub nonce: &'a [u8; 16],
}

/// Build a complete HEP v3 datagram whose `0x000e` chunk carries a version-2
/// HMAC token computed over the finished datagram.
///
/// Two passes, because the token cannot be built before the bytes it signs
/// exist: the packet is assembled with a zero-filled token of the exact final
/// length, the version/timestamp/nonce are written into it, the MAC is taken
/// over the whole datagram with the MAC field read as zeros, and the tag is
/// written into that field. The length never changes between the passes, so
/// no length field is disturbed.
///
/// # Arguments
///
/// * `endpoint` — source/destination addresses and ports of the original flow.
/// * `timestamp` — capture time, encoded as TS_SEC/TS_USEC chunks.
/// * `protocol` — application protocol type chunk (SIP/RTCP/RTP/...).
/// * `capture_id` — capture agent ID chunk value.
/// * `signing` — the key, token timestamp and nonce the tag is made from.
/// * `payload` — the encapsulated message bytes.
///
/// # Returns
///
/// The complete wire-format HEP v3 datagram, signed.
#[cfg(feature = "hep")]
pub fn build_hep_v3_hmac(
    endpoint: &HepEndpoint,
    timestamp: DateTime<Utc>,
    protocol: HepProtocol,
    capture_id: u32,
    signing: &HepHmacSigning<'_>,
    payload: &[u8],
) -> Vec<u8> {
    build_hep_v3_hmac_correlated(
        endpoint, timestamp, protocol, capture_id, signing, None, payload,
    )
}

/// [`build_hep_v3_hmac`] with a correlation ID, written as
/// [`build_hep_v3_correlated`] writes it.
///
/// The chunk is written before the token is computed, so the signature
/// covers it like every other byte of the datagram: a correlation ID altered
/// in flight fails verification.
#[cfg(feature = "hep")]
fn build_hep_v3_hmac_correlated(
    endpoint: &HepEndpoint,
    timestamp: DateTime<Utc>,
    protocol: HepProtocol,
    capture_id: u32,
    signing: &HepHmacSigning<'_>,
    correlation_id: Option<&[u8]>,
    payload: &[u8],
) -> Vec<u8> {
    let HepHmacSigning {
        key,
        token_ts,
        nonce,
    } = *signing;
    let placeholder = [0u8; HMAC_TOKEN_LEN];
    let mut pkt = build_hep_v3_correlated(
        endpoint,
        timestamp,
        protocol,
        capture_id,
        Some(&placeholder),
        correlation_id,
        payload,
    );
    // Locate the token by parsing back what was just built, rather than by
    // arithmetic over the builder's chunk order. The offset then cannot drift
    // when a chunk is added, and a builder that somehow emitted no auth chunk
    // yields an unsigned packet the receiver refuses rather than a signature
    // over the wrong bytes.
    let Some((start, end)) = find_auth_chunk_span(&pkt) else {
        return pkt;
    };
    if end.saturating_sub(start) != HMAC_TOKEN_LEN {
        return pkt;
    }
    pkt[start] = HMAC_TOKEN_VERSION;
    pkt[start + 1..start + 9].copy_from_slice(&token_ts.to_be_bytes());
    pkt[start + 9..start + HMAC_MAC_OFFSET].copy_from_slice(nonce);
    let mac_start = start + HMAC_MAC_OFFSET;
    let mac = hmac_over_datagram(key, &pkt, mac_start);
    pkt[mac_start..end].copy_from_slice(&mac);
    pkt
}

/// The byte span of the `0x000e` auth chunk's DATA in a HEP v3 datagram, or
/// `None` when there is no such chunk (or the datagram does not parse).
///
/// Shared by the builder and the tests; the receiver gets the same span from
/// [`HepPacket::auth_span`], recorded during the parse it already performs.
#[cfg(feature = "hep")]
fn find_auth_chunk_span(datagram: &[u8]) -> Option<(usize, usize)> {
    parse_hep(datagram).ok()?.auth_span
}

/// Verify a received version-2 HMAC token against the configured key and the
/// datagram it arrived in, rejecting stale timestamps, bad MACs, and replays.
///
/// The MAC is checked *before* the replay cache is consulted or updated, so
/// a forged token can never seed the cache with an attacker-chosen nonce.
///
/// # Arguments
///
/// * `key` — the shared HMAC secret.
/// * `datagram` — the complete datagram as received, byte for byte. Trailing
///   bytes past the HEP total-length are inside the MAC too: a datagram is
///   authenticated as a whole, and anything appended to one is a modification.
/// * `auth_span` — byte range of the `0x000e` chunk's data within `datagram`,
///   from [`HepPacket::auth_span`].
/// * `now` — current time, seconds since the Unix epoch.
/// * `window` — acceptance window in seconds, applied on each side of `now`.
/// * `seen` — mutable replay cache of recently accepted nonces.
///
/// # Errors
///
/// `BadFormat` for a span of the wrong length or a version byte naming no
/// scheme; `UnsupportedVersion` for a version-1 token; `TimestampOutOfWindow`
/// when the token timestamp is more than `window` seconds from `now`;
/// `BadMac` when the HMAC does not match anything about the datagram;
/// `Replay` when the nonce was already accepted within the window.
///
/// # Side effects
///
/// On reaching the replay stage, prunes expired entries from `seen` (at most
/// once per second — see `HmacNonceCache::should_prune`), and on success
/// records the token's nonce there.
#[cfg(feature = "hep")]
pub fn verify_hmac_datagram(
    key: &[u8],
    datagram: &[u8],
    auth_span: (usize, usize),
    now: u64,
    window: u64,
    seen: &mut HmacNonceCache,
) -> Result<(), HmacAuthError> {
    let (start, end) = auth_span;
    if end > datagram.len() || start > end || end - start != HMAC_TOKEN_LEN {
        return Err(HmacAuthError::BadFormat);
    }
    let token = &datagram[start..end];
    match token[0] {
        HMAC_TOKEN_VERSION => {}
        HMAC_TOKEN_VERSION_UNBOUND => return Err(HmacAuthError::UnsupportedVersion),
        _ => return Err(HmacAuthError::BadFormat),
    }
    // Length is exactly HMAC_TOKEN_LEN (checked above), so these fixed-size
    // copies cannot panic and need no unwrap/expect.
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&token[1..9]);
    let ts = u64::from_be_bytes(ts_bytes);
    if now.abs_diff(ts) > window {
        return Err(HmacAuthError::TimestampOutOfWindow);
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&token[9..HMAC_MAC_OFFSET]);

    // Verify the MAC before touching the replay cache, so a forged token
    // cannot record its (attacker-chosen) nonce and lock out a legitimate one.
    let mac_start = start + HMAC_MAC_OFFSET;
    let expected = hmac_over_datagram(key, datagram, mac_start);
    if !crate::crypto::constant_time_eq(&expected, &datagram[mac_start..end]) {
        return Err(HmacAuthError::BadMac);
    }

    // Amortize the O(n) prune to at most once per second. Correctness does
    // not depend on it: any nonce old enough to prune is also old enough that
    // its token fails the timestamp-window check above, so a lingering stale
    // entry can never be replayed.
    if seen.should_prune(Instant::now()) {
        seen.prune(now.saturating_sub(window));
    }
    if seen.contains(&nonce) {
        return Err(HmacAuthError::Replay);
    }
    seen.insert(nonce, ts);
    Ok(())
}

/// Bounded record of recently accepted token nonces, used to reject replays
/// within the acceptance window. Entries older than the window are pruned,
/// so memory is bounded by the authentic packet rate times the window.
#[cfg(feature = "hep")]
#[derive(Default)]
pub struct HmacNonceCache {
    /// Accepted nonces mapped to their token timestamps (epoch seconds),
    /// used both for replay lookups and for window-based pruning.
    seen: std::collections::HashMap<[u8; 16], u64>,
    /// When the map was last pruned, so the O(n) sweep is amortized to at
    /// most once per second instead of running on every accepted packet.
    /// `None` until the first prune.
    last_prune: Option<Instant>,
}

#[cfg(feature = "hep")]
impl HmacNonceCache {
    /// A fresh, empty replay cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `nonce` was already accepted (and not yet pruned).
    fn contains(&self, nonce: &[u8; 16]) -> bool {
        self.seen.contains_key(nonce)
    }

    /// Record `nonce` as accepted with its token timestamp `ts` (epoch
    /// seconds), mutating the cache.
    fn insert(&mut self, nonce: [u8; 16], ts: u64) {
        self.seen.insert(nonce, ts);
    }

    /// Drop nonces whose timestamp is older than `min_ts`; those can no
    /// longer pass the timestamp check, so they cannot be replayed.
    fn prune(&mut self, min_ts: u64) {
        self.seen.retain(|_, ts| *ts >= min_ts);
    }

    /// Whether a prune is due at monotonic instant `now`. The first call
    /// always returns `true`; afterwards it returns `true` at most once per
    /// second, recording `now` as the last-prune marker each time it does.
    ///
    /// Amortizing is safe because pruning is a memory optimization only: an
    /// expired nonce can never pass the timestamp-window check in
    /// [`verify_hmac_datagram`], so a not-yet-pruned stale entry cannot be
    /// replayed.
    fn should_prune(&mut self, now: Instant) -> bool {
        match self.last_prune {
            Some(prev) if now.duration_since(prev) < Duration::from_secs(1) => false,
            _ => {
                self.last_prune = Some(now);
                true
            }
        }
    }
}

/// Receiver-side gate for `--hep-auth-mode hmac`. Mirrors [`hep_auth_ok`]'s
/// contract: with no configured secret every packet passes; otherwise the
/// packet must carry a valid, fresh, unreplayed HMAC token over the WHOLE
/// datagram — payload, addressing chunks and all.
///
/// # Arguments
///
/// * `expected` — the configured shared HMAC key, if any.
/// * `datagram` — the complete datagram as received.
/// * `auth_span` — byte range of the packet's `0x000e` chunk data, from
///   [`HepPacket::auth_span`]; `None` when the packet carried no auth chunk.
/// * `window_secs` — acceptance window each side of now, from
///   [`HepListenerOpts::hmac_window_secs`].
/// * `cache` — mutable per-listener replay cache.
///
/// # Errors
///
/// [`HepRefusal::AuthMissing`] when a key is configured and the packet
/// carried no token, or the [`HmacAuthError`] the verifier returned, mapped
/// onto the listener's refusal vocabulary.
///
/// # Side effects
///
/// Reads the system clock, mutates `cache` (prune/insert) during
/// verification, and logs a `tracing::debug` line on rejection — plus a
/// once-per-process `tracing::warn` for clock skew and for a superseded
/// version-1 sender, the two rejections that drop every packet from a peer
/// and so present as "the collector receives nothing".
#[cfg(feature = "hep")]
fn hmac_auth_ok(
    expected: Option<&str>,
    datagram: &[u8],
    auth_span: Option<(usize, usize)>,
    window_secs: u64,
    cache: &mut HmacNonceCache,
) -> std::result::Result<(), HepRefusal> {
    match (expected, auth_span) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(HepRefusal::AuthMissing),
        (Some(key), Some(span)) => {
            let now = chrono::Utc::now().timestamp().max(0) as u64;
            verify_hmac_datagram(key.as_bytes(), datagram, span, now, window_secs, cache).map_err(
                |e| {
                    log_hmac_rejection(e, window_secs, &HMAC_SENDER_WIDE_WARNED);
                    HepRefusal::from(e)
                },
            )
        }
    }
}

/// Whether `flag` is being claimed for the first time in this process.
///
/// The once-per-process warnings use it: a condition that persists produces
/// the same refusal on every packet, and a line per packet is its own outage.
/// Returns `true` exactly once per flag, setting it.
#[inline]
fn first_claim(flag: &std::sync::atomic::AtomicBool) -> bool {
    !flag.swap(true, std::sync::atomic::Ordering::Relaxed)
}

/// Which of the two sender-wide HMAC rejections have already been warned
/// about: one flag each, claimed by [`first_claim`].
struct HmacSenderWideWarned {
    /// Clock skew: a timestamp outside the acceptance window.
    skew: std::sync::atomic::AtomicBool,
    /// A superseded version-1 token.
    version_one: std::sync::atomic::AtomicBool,
}

impl HmacSenderWideWarned {
    /// Neither rejection warned about yet.
    const fn new() -> Self {
        Self {
            skew: std::sync::atomic::AtomicBool::new(false),
            version_one: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// The process-wide flags behind [`hmac_auth_ok`]'s once-per-process warnings.
static HMAC_SENDER_WIDE_WARNED: HmacSenderWideWarned = HmacSenderWideWarned::new();

/// Log one HEP HMAC rejection: a `debug` line always, plus a `warn`, the
/// first time its flag in `warned` is claimed, for each of the two rejections
/// that drop every packet from a sender.
///
/// # Side effects
///
/// Logs, and claims the flag in `warned` of the rejection it warns about.
#[cfg(feature = "hep")]
fn log_hmac_rejection(e: HmacAuthError, window_secs: u64, warned: &HmacSenderWideWarned) {
    match e {
        HmacAuthError::TimestampOutOfWindow => warn_hmac_clock_skew(window_secs, &warned.skew),
        HmacAuthError::UnsupportedVersion => warn_hmac_version_one_sender(&warned.version_one),
        _ => {}
    }
    tracing::debug!("HEP HMAC auth rejected: {e:?}");
}

/// Warn, the first time `warned` is claimed, that HMAC auth is dropping a
/// sender's packets because its timestamp is outside the acceptance window.
///
/// A skew rejection drops EVERY packet from that sender and presents as "the
/// collector receives nothing", which is the hardest symptom to attribute —
/// the operator suspects routing, the firewall, the sender's config, and only
/// then a clock. It logged at debug, so nothing said so at the default level.
///
/// Warned once per process rather than per packet: a drifted sender produces
/// this on every datagram, and a line per packet is its own outage.
#[cfg(feature = "hep")]
fn warn_hmac_clock_skew(window_secs: u64, warned: &std::sync::atomic::AtomicBool) {
    if first_claim(warned) {
        tracing::warn!(
            "HEP HMAC auth is rejecting packets because the \
             sender's timestamp is outside the {window_secs}s \
             acceptance window — check NTP on the sender, or \
             widen it with --hep-hmac-window. Every packet from \
             a clock-drifted peer is dropped, so this looks like \
             a collector that receives nothing."
        );
    }
}

/// Warn, the first time `warned` is claimed, that HMAC auth is refusing a
/// version-1 sender.
///
/// The same "receives nothing" symptom as clock skew, from the other cause an
/// operator cannot guess: a sender still speaking the version-1 token, whose
/// MAC covered only the payload and left the addressing chunks forgeable.
/// Refused rather than accepted, and SAID rather than merely counted, because
/// the alternative is a receiver reporting HMAC authentication as active over
/// addresses nothing signed.
#[cfg(feature = "hep")]
fn warn_hmac_version_one_sender(warned: &std::sync::atomic::AtomicBool) {
    if first_claim(warned) {
        tracing::warn!(
            "HEP HMAC auth is REFUSING version-1 tokens: that \
             scheme signed only the payload, so the source and \
             destination chunks a sender asserts were not \
             authenticated and could be appended to a captured \
             packet by anyone. There is no compatibility switch \
             — upgrade the sending sipnab to a build that emits \
             version {HMAC_TOKEN_VERSION} tokens. Every packet \
             from a version-1 sender is dropped, so this looks \
             like a collector that receives nothing."
        );
    }
}

// ── Public types ─────────────────────────────────────────────────────

/// Protocol type carried inside a HEP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HepProtocol {
    /// SIP signaling (protocol type 1).
    Sip,
    /// RTCP control packets (protocol type 5).
    Rtcp,
    /// RTP media packets (protocol type 32).
    Rtp,
    /// Unrecognized protocol type.
    Unknown(u8),
}

impl HepProtocol {
    /// Decode a HEP protocol type byte into the enum.
    fn from_byte(b: u8) -> Self {
        match b {
            1 => Self::Sip,
            5 => Self::Rtcp,
            32 => Self::Rtp,
            other => Self::Unknown(other),
        }
    }

    /// Encode the enum back to a HEP protocol type byte.
    ///
    /// Public because the capture path has to ask what protocol a HEP packet
    /// declares before deciding whether to claim it — rtpengine's mirrored
    /// `ng` control plane arrives under its own protocol number, and
    /// `Unknown(0x3d)` is a meaningful answer rather than a parse failure.
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Sip => 1,
            Self::Rtcp => 5,
            Self::Rtp => 32,
            Self::Unknown(b) => b,
        }
    }
}

/// A parsed HEP packet with extracted metadata and payload.
#[derive(Debug, Clone)]
pub struct HepPacket {
    /// HEP version (1, 2 or 3).
    pub version: u8,
    /// Source IP address from the original SIP/RTP flow.
    pub src_addr: IpAddr,
    /// Destination IP address from the original SIP/RTP flow.
    pub dst_addr: IpAddr,
    /// Source transport port.
    pub src_port: u16,
    /// Destination transport port.
    pub dst_port: u16,
    /// The capture time the packet carries: the `TS_SEC`/`TS_USEC` chunks of
    /// a HEP v3 packet, or the `tv_sec`/`tv_usec` fields of a HEP v2 time
    /// header. `None` when the packet carries none: a v3 packet without a
    /// `TS_SEC` chunk, and every HEP v1 packet, whose header has no time
    /// field. Each consumer supplies its own time then: `--hep-listen` the
    /// time the packet arrived, `-E` the time the wrapper was captured.
    pub timestamp: Option<DateTime<Utc>>,
    /// Application protocol type (SIP, RTP, RTCP, etc.) — from the HEP
    /// `CHUNK_PROTO_TYPE` chunk. Distinct from `ip_protocol` below.
    pub protocol: HepProtocol,
    /// IANA IP protocol number (17 = UDP, 6 = TCP, 132 = SCTP) — from
    /// the HEP v3 `CHUNK_IP_PROTO` chunk, or the IP protocol byte of a v1/v2
    /// header. Defaults to UDP when a v3 packet has no such chunk (the
    /// common case for SIP/RTP HEP traffic).
    pub ip_protocol: u8,
    /// The encapsulated payload (SIP message, RTP packet, etc.).
    pub payload: Vec<u8>,
    /// Correlation ID (typically Call-ID), if present (v3 only).
    pub correlation_id: Option<String>,
    /// Capture agent ID: the v3 `CAPTURE_ID` chunk, or the `captid` field of
    /// a v2 time header. `None` for v1 and for a v3 packet without the chunk.
    pub capture_id: Option<u32>,
    /// Authenticate-key / shared secret from the HEP `0x000e` chunk, if
    /// present (v3 only). Retained so the receiver can authenticate the
    /// sender; compared in constant time via [`hep_auth_ok`].
    pub auth_key: Option<Vec<u8>>,
    /// Byte range of the `0x000e` chunk's DATA within the datagram this was
    /// parsed from (v3 only; `None` when there is no such chunk).
    ///
    /// The span, not just the bytes, because `--hep-auth-mode hmac` signs the
    /// WHOLE datagram with the token's own MAC field read as zeros, and the
    /// verifier therefore has to know where in the received bytes that field
    /// sits. Recording it during the parse the receiver already performs
    /// costs two `usize` and saves a second walk.
    pub auth_span: Option<(usize, usize)>,
}

// ── Parsing ──────────────────────────────────────────────────────────

/// Whether `data` starts the way a HEP packet does: `"HEP3"`, or a first
/// byte of `0x01` or `0x02`. [`parse_hep`] refuses everything else with this
/// same test.
///
/// For a caller that reads every datagram as a possible HEP packet (RTP
/// included): asking here first turns away a datagram that cannot be HEP
/// without building the error value `parse_hep` returns for it, an
/// allocation and a backtrace capture per packet.
#[must_use]
#[inline]
pub fn looks_like_hep(data: &[u8]) -> bool {
    data.starts_with(HEP3_MAGIC) || matches!(data.first(), Some(&(HEP1_VERSION | HEP2_VERSION)))
}

/// Parse a HEP packet from raw bytes.
///
/// Detects the version automatically:
/// - First 4 bytes == `"HEP3"` → HEP v3 (chunk-based)
/// - First byte == `0x01` or `0x02` → HEP v1 or v2 (fixed header)
///
/// # Errors
///
/// Returns an error if the packet is malformed, truncated, or
/// uses an unrecognized version.
pub fn parse_hep(data: &[u8]) -> Result<HepPacket> {
    if !looks_like_hep(data) {
        bail!("Not a HEP packet: unrecognized magic/version byte");
    }
    if data.starts_with(HEP3_MAGIC) {
        parse_hep_v3(data)
    } else {
        parse_hep_v12(data)
    }
}

/// Parse a HEP v3 (chunk-based) packet.
///
/// Walks the chunk list after the 6-byte `"HEP3"` + total-length header,
/// collecting addresses, ports, timestamp, protocol, payload, and optional
/// correlation/capture/auth chunks. Unknown chunk types are skipped (with a
/// `tracing::trace` line) for forward compatibility. An out-of-range
/// `TS_USEC` is clamped rather than rejected. A packet with no `TS_SEC`
/// chunk carries no time, and its `timestamp` is `None` (a `TS_USEC` alone
/// names no second).
///
/// # One chunk of each known type, or the packet is refused
///
/// Every known HEP v3 chunk type is a singleton, and the walk used to take
/// the LAST one it saw. That made a signed packet forgeable by anyone who
/// could observe one: append a second `0x0003`/`0x0004`/`0x0007`/`0x0008`
/// after the originals and the recorded source and destination became the
/// appended values, while the payload — the only thing the version-1 HMAC
/// covered — stayed byte-identical, so the packet still authenticated. Those
/// are the fields `--hep-allow-kill` aims a kill response at.
///
/// So a repeat is a hard error rather than an overwrite, in EVERY auth mode
/// including none, because the sniffed and unwrapped HEP paths read the same
/// chunks and have no token at all. Source and destination are refused on
/// their second assertion whichever family carries it: `SRC_IPV4` followed by
/// `SRC_IPV6` is two different claims about one field, not two fields.
/// Unknown chunk types are still skipped, repeats included — nothing reads
/// them, so nothing can be steered by them.
///
/// # Arguments
///
/// * `data` — the full received datagram, starting at the `"HEP3"` magic.
///
/// # Returns
///
/// The extracted `HepPacket` with `version = 3`.
///
/// # Errors
///
/// Returns an error when the packet or any chunk is truncated, a chunk's
/// declared length is smaller than its 6-byte header or overflows the
/// packet, a known chunk type appears more than once, or a required
/// source/destination address chunk is missing.
fn parse_hep_v3(data: &[u8]) -> Result<HepPacket> {
    ensure!(
        data.len() >= HEP3_HEADER_LEN,
        "HEP v3 packet too short: {} bytes (minimum {})",
        data.len(),
        HEP3_HEADER_LEN,
    );

    let total_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    ensure!(
        total_len <= data.len(),
        "HEP v3 total_length ({total_len}) exceeds packet size ({})",
        data.len(),
    );
    // The field counts the six bytes of the header it sits in --
    // `build_hep_v3_bytes` computes exactly `HEP3_HEADER_LEN + chunks.len()` --
    // so anything below six is a length the format cannot express and this
    // tree's own writer can never emit.
    //
    // What this changes is the REASON, not the verdict. Such a packet was
    // already refused: the chunk walk found nothing, and the required-chunk
    // check below then failed on the missing source address. So an operator
    // debugging a feed that sends a bad length was told its packets lacked a
    // source address, and went looking at the sender's addressing rather than
    // at its length field. A refusal that names a symptom sends the reader to
    // the wrong place.
    ensure!(
        total_len >= HEP3_HEADER_LEN,
        "HEP v3 total_length ({total_len}) is shorter than the header it counts ({})",
        HEP3_HEADER_LEN,
    );
    // And six exactly is arithmetically possible while carrying nothing: no
    // address, no timestamp, no payload. Same treatment for the same reason --
    // it was refused already, further down, for the wrong-sounding cause.
    ensure!(
        total_len > HEP3_HEADER_LEN,
        "HEP v3 packet carries no chunks, so it asserts no address, timestamp or payload",
    );

    // Walk chunks
    let mut src_addr: Option<IpAddr> = None;
    let mut dst_addr: Option<IpAddr> = None;
    let mut src_port: u16 = 0;
    let mut dst_port: u16 = 0;
    let mut ts_sec: Option<u32> = None;
    let mut ts_usec: u32 = 0;
    let mut protocol = HepProtocol::Unknown(0);
    let mut ip_protocol: u8 = 17; // Default to UDP — most HEP traffic is SIP/UDP or RTP/UDP.
    let mut payload: Vec<u8> = Vec::new();
    let mut correlation_id: Option<String> = None;
    let mut capture_id: Option<u32> = None;
    let mut auth_key: Option<Vec<u8>> = None;
    let mut auth_span: Option<(usize, usize)> = None;
    // Which known chunk types have already been seen, so a repeat is refused
    // instead of overwriting what the first one said. A bitmask over the
    // fifteen defined types rather than a set: no allocation on a path that
    // runs per datagram.
    let mut seen_types: u32 = 0;
    // Source and destination are one field each, asserted by either of two
    // chunk types. Tracked separately so `SRC_IPV4` then `SRC_IPV6` is
    // refused as the second claim about the source that it is.
    let mut seen_src_addr = false;
    let mut seen_dst_addr = false;

    let mut offset = HEP3_HEADER_LEN;
    while offset + CHUNK_HEADER_LEN <= total_len {
        let _vendor = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let chunk_type = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        let chunk_len = u16::from_be_bytes([data[offset + 4], data[offset + 5]]) as usize;

        ensure!(
            chunk_len >= CHUNK_HEADER_LEN,
            "HEP v3 chunk length ({chunk_len}) is smaller than header ({})",
            CHUNK_HEADER_LEN,
        );
        ensure!(
            offset + chunk_len <= total_len,
            "HEP v3 chunk at offset {offset} overflows packet (chunk_len={chunk_len}, remaining={})",
            total_len - offset,
        );

        let chunk_data = &data[offset + CHUNK_HEADER_LEN..offset + chunk_len];

        // A known chunk type may appear once. `known_chunk_bit` returns
        // `None` for anything this parser does not read, so unknown chunks
        // stay repeatable and forward-compatible.
        if let Some(bit) = known_chunk_bit(chunk_type) {
            ensure!(
                seen_types & bit == 0,
                "HEP v3 chunk type {chunk_type:#06x} appears more than once; \
                  a repeated chunk lets an appended copy overwrite what the \
                  first one asserted",
            );
            seen_types |= bit;
        }

        match chunk_type {
            CHUNK_IP_FAMILY => {
                // 1 byte: 2=IPv4, 10=IPv6 — informational, addresses come
                // from dedicated chunks.
            }
            CHUNK_IP_PROTO => {
                ensure!(!chunk_data.is_empty(), "IP_PROTO chunk too short");
                ip_protocol = chunk_data[0];
            }
            CHUNK_SRC_IPV4 => {
                ensure!(chunk_data.len() >= 4, "SRC_IPV4 chunk too short");
                ensure!(
                    !seen_src_addr,
                    "HEP v3 packet asserts a source address twice"
                );
                seen_src_addr = true;
                src_addr = Some(IpAddr::V4(Ipv4Addr::new(
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                )));
            }
            CHUNK_DST_IPV4 => {
                ensure!(chunk_data.len() >= 4, "DST_IPV4 chunk too short");
                ensure!(
                    !seen_dst_addr,
                    "HEP v3 packet asserts a destination address twice"
                );
                seen_dst_addr = true;
                dst_addr = Some(IpAddr::V4(Ipv4Addr::new(
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                )));
            }
            CHUNK_SRC_IPV6 => {
                ensure!(chunk_data.len() >= 16, "SRC_IPV6 chunk too short");
                ensure!(
                    !seen_src_addr,
                    "HEP v3 packet asserts a source address twice"
                );
                seen_src_addr = true;
                let octets: [u8; 16] =
                    chunk_data[..16].try_into().context("SRC_IPV6 conversion")?;
                src_addr = Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            CHUNK_DST_IPV6 => {
                ensure!(chunk_data.len() >= 16, "DST_IPV6 chunk too short");
                ensure!(
                    !seen_dst_addr,
                    "HEP v3 packet asserts a destination address twice"
                );
                seen_dst_addr = true;
                let octets: [u8; 16] =
                    chunk_data[..16].try_into().context("DST_IPV6 conversion")?;
                dst_addr = Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            CHUNK_SRC_PORT => {
                ensure!(chunk_data.len() >= 2, "SRC_PORT chunk too short");
                src_port = u16::from_be_bytes([chunk_data[0], chunk_data[1]]);
            }
            CHUNK_DST_PORT => {
                ensure!(chunk_data.len() >= 2, "DST_PORT chunk too short");
                dst_port = u16::from_be_bytes([chunk_data[0], chunk_data[1]]);
            }
            CHUNK_TS_SEC => {
                ensure!(chunk_data.len() >= 4, "TS_SEC chunk too short");
                ts_sec = Some(u32::from_be_bytes([
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                ]));
            }
            CHUNK_TS_USEC => {
                ensure!(chunk_data.len() >= 4, "TS_USEC chunk too short");
                ts_usec = u32::from_be_bytes([
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                ]);
            }
            CHUNK_PROTO_TYPE => {
                ensure!(!chunk_data.is_empty(), "PROTO_TYPE chunk too short");
                protocol = HepProtocol::from_byte(chunk_data[0]);
            }
            CHUNK_CAPTURE_ID => {
                ensure!(chunk_data.len() >= 4, "CAPTURE_ID chunk too short");
                capture_id = Some(u32::from_be_bytes([
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                ]));
            }
            CHUNK_AUTH_KEY => {
                auth_key = Some(chunk_data.to_vec());
                auth_span = Some((offset + CHUNK_HEADER_LEN, offset + chunk_len));
            }
            CHUNK_PAYLOAD => {
                payload = chunk_data.to_vec();
            }
            CHUNK_CORRELATION_ID => {
                correlation_id = Some(
                    String::from_utf8_lossy(chunk_data)
                        .trim_end_matches('\0')
                        .to_string(),
                );
            }
            _ => {
                // Unknown chunk — skip silently for forward compatibility.
                tracing::trace!(
                    "Skipping unknown HEP v3 chunk: vendor={_vendor:#06x}, type={chunk_type:#06x}"
                );
            }
        }

        offset += chunk_len;
    }

    let timestamp = ts_sec.and_then(|sec| hep_carried_time(sec, ts_usec));

    Ok(HepPacket {
        version: 3,
        src_addr: src_addr.context("HEP v3 packet missing source address chunk")?,
        dst_addr: dst_addr.context("HEP v3 packet missing destination address chunk")?,
        src_port,
        dst_port,
        timestamp,
        protocol,
        ip_protocol,
        payload,
        correlation_id,
        capture_id,
        auth_key,
        auth_span,
    })
}

/// The single-bit mask a known HEP v3 chunk type occupies in the
/// duplicate-detection set, or `None` for a type this parser does not read.
///
/// Only the types whose value is USED get a bit: an unknown chunk steers
/// nothing, so repeating one is harmless and must stay allowed for forward
/// compatibility.
#[cfg(feature = "hep")]
fn known_chunk_bit(chunk_type: u16) -> Option<u32> {
    let index = match chunk_type {
        CHUNK_IP_FAMILY => 0,
        CHUNK_IP_PROTO => 1,
        CHUNK_SRC_IPV4 => 2,
        CHUNK_DST_IPV4 => 3,
        CHUNK_SRC_IPV6 => 4,
        CHUNK_DST_IPV6 => 5,
        CHUNK_SRC_PORT => 6,
        CHUNK_DST_PORT => 7,
        CHUNK_TS_SEC => 8,
        CHUNK_TS_USEC => 9,
        CHUNK_PROTO_TYPE => 10,
        CHUNK_CAPTURE_ID => 11,
        CHUNK_AUTH_KEY => 12,
        CHUNK_PAYLOAD => 13,
        CHUNK_CORRELATION_ID => 14,
        _ => return None,
    };
    Some(1u32 << index)
}

/// The time a HEP packet carries, from its seconds and microseconds fields:
/// the v3 `TS_SEC`/`TS_USEC` chunks and the v2 `tv_sec`/`tv_usec` fields.
///
/// `usec` is attacker-controlled; it is widened and clamped before the
/// microsecond-to-nanosecond conversion so it cannot overflow `u32` (a panic
/// in debug builds, a wrap in release builds).
///
/// # Returns
///
/// The instant, or `None` when chrono cannot represent it.
fn hep_carried_time(sec: u32, usec: u32) -> Option<DateTime<Utc>> {
    let nanos = (u64::from(usec) * 1000).min(999_999_999) as u32;
    Utc.timestamp_opt(i64::from(sec), nanos).single()
}

/// Parse a HEP v1 or v2 (fixed-header) packet.
///
/// The layout is the one sipcapture's own agent writes and Kamailio's
/// `sipcapture` module reads: captagent's `struct hep_hdr`, `struct
/// hep_iphdr`, `struct hep_ip6hdr` and `struct hep_timehdr` in
/// `src/modules/transport/hep/transport_hep.h`, written by `send_hepv2` in
/// `transport_hep.c`, and the same structs in Kamailio's
/// `src/modules/sipcapture/hep.h`, read by `hepv2_received` in `hep.c`.
///
/// ```text
/// offset  size  field
///  0       1    version (1 or 2)
///  1       1    header length: not read (see below)
///  2       1    address family: 2 (AF_INET) or 10 (AF_INET6)
///  3       1    IP protocol (6 TCP, 17 UDP, 22 and 50 as proxy tracers use)
///  4       2    source port, big-endian
///  6       2    destination port, big-endian
///  8       8    IPv4 source, IPv4 destination        (family 2)
///  8      32    IPv6 source, IPv6 destination        (family 10)
/// version 2 only, after the address block:
///  +0      4    tv_sec, little-endian
///  +4      4    tv_usec, little-endian
///  +8      2    captid, little-endian
///  +10     2    padding (the struct is not packed)
/// then the payload, to the end of the datagram
/// ```
///
/// The time fields are little-endian because Kamailio's `siptrace` writes
/// them through `to_le` and its `sipcapture` reads them through `to_le`
/// (a byte swap on a big-endian host only), and captagent copies its native
/// struct, which is little-endian on the hosts it runs on. `captid` is
/// copied in native order by every sender, little-endian on those hosts.
///
/// The header length byte is not read: the header size follows from the
/// family byte alone, as in Kamailio's `hepv2_received`, which never reads
/// `hp_l`. Senders disagree on it. captagent and Kamailio's `siptrace` write 8
/// plus the address block, but sngrep's `capture_eep_send_v2`
/// (`src/capture_eep.c`) computes the total datagram length and writes
/// `hdr.hp_l = htons(tlen);` into the 8-bit field, which keeps one byte of the
/// total length. Checking it would refuse every packet sngrep sends.
///
/// Version 1 has no time header: `timestamp` and `capture_id` are `None`,
/// and the consumer supplies the time. Neither version has a protocol-type
/// or auth-key field, so `protocol` is SIP and there is no `auth_key`. The
/// transport is the IP protocol byte, read downstream by the rule a v3
/// packet's `IP_PROTO` chunk is read by.
///
/// # Arguments
///
/// * `data` — the full received datagram, starting at the version byte.
///
/// # Returns
///
/// The extracted `HepPacket` with `version` 1 or 2.
///
/// # Errors
///
/// Returns an error when the packet is shorter than the fixed header, the
/// family is neither IPv4 nor IPv6, or the packet ends inside the address
/// block or (version 2) the time header.
fn parse_hep_v12(data: &[u8]) -> Result<HepPacket> {
    let version = data.first().copied().context("HEP v1/v2 packet is empty")?;
    ensure!(
        data.len() >= HEP12_FIXED_HEADER,
        "HEP v{version} packet too short: {} bytes, the fixed header is {HEP12_FIXED_HEADER}",
        data.len(),
    );
    let family = data[2];
    let ip_protocol = data[3];
    let src_port = u16::from_be_bytes([data[4], data[5]]);
    let dst_port = u16::from_be_bytes([data[6], data[7]]);

    let block_len = match family {
        HEP12_FAMILY_IPV4 => HEP12_IPV4_BLOCK,
        HEP12_FAMILY_IPV6 => HEP12_IPV6_BLOCK,
        other => bail!(
            "HEP v{version} address family {other} is neither IPv4 \
             ({HEP12_FAMILY_IPV4}) nor IPv6 ({HEP12_FAMILY_IPV6})"
        ),
    };
    let header_len = HEP12_FIXED_HEADER + block_len;
    ensure!(
        data.len() >= header_len,
        "HEP v{version} packet truncated: {} bytes, the header with its addresses is {header_len}",
        data.len(),
    );

    let block = &data[HEP12_FIXED_HEADER..header_len];
    let (src_addr, dst_addr) = if family == HEP12_FAMILY_IPV4 {
        let src: [u8; 4] = block[..4].try_into().context("IPv4 source")?;
        let dst: [u8; 4] = block[4..8].try_into().context("IPv4 destination")?;
        (IpAddr::from(src), IpAddr::from(dst))
    } else {
        let src: [u8; 16] = block[..16].try_into().context("IPv6 source")?;
        let dst: [u8; 16] = block[16..32].try_into().context("IPv6 destination")?;
        (IpAddr::from(src), IpAddr::from(dst))
    };

    let (payload_start, timestamp, capture_id) = if version == HEP2_VERSION {
        let time_end = header_len + HEP2_TIME_HEADER;
        ensure!(
            data.len() >= time_end,
            "HEP v2 packet truncated inside the time header: {} bytes, the header with \
             its addresses and time header is {time_end}",
            data.len(),
        );
        let t = &data[header_len..time_end];
        let tv_sec = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
        let tv_usec = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
        let captid = u16::from_le_bytes([t[8], t[9]]);
        (
            time_end,
            hep_carried_time(tv_sec, tv_usec),
            Some(u32::from(captid)),
        )
    } else {
        (header_len, None, None)
    };

    Ok(HepPacket {
        version,
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        timestamp,
        protocol: HepProtocol::Sip, // v1 and v2 carry no protocol-type field
        ip_protocol,
        payload: data[payload_start..].to_vec(),
        correlation_id: None,
        capture_id,
        // HEP v1/v2 headers have no auth-key field; receiver-side
        // authentication therefore applies to v3 senders only.
        auth_key: None,
        auth_span: None,
    })
}

/// The time header of a test HEP v2 packet: the three fields of captagent's
/// `struct hep_timehdr`, as a test writes them.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct ReferenceHepTime {
    /// `tv_sec`: seconds since the epoch.
    pub(crate) tv_sec: u32,
    /// `tv_usec`: microseconds within that second (not range-checked, so a
    /// test can send an out-of-range value).
    pub(crate) tv_usec: u32,
    /// `captid`: the capture node ID.
    pub(crate) captid: u16,
}

/// The fields of a test HEP v1 or v2 packet.
#[cfg(test)]
pub(crate) struct ReferenceHep12<'a> {
    /// The version byte, 1 or 2.
    pub(crate) version: u8,
    /// Source address and port of the carried message.
    pub(crate) src: std::net::SocketAddr,
    /// Destination address and port; the same family as `src`.
    pub(crate) dst: std::net::SocketAddr,
    /// The IP protocol byte (`hp_p`).
    pub(crate) ip_protocol: u8,
    /// The time header: `Some` for version 2, `None` for version 1.
    pub(crate) time: Option<ReferenceHepTime>,
    /// The carried message.
    pub(crate) payload: &'a [u8],
}

/// A HEP v1 or v2 datagram written byte by byte as captagent's `send_hepv2`
/// (`src/modules/transport/hep/transport_hep.c`) writes it on a
/// little-endian Linux host. Test support for the tests here and in
/// `crate::pipeline`.
///
/// Deliberately independent of the parser's constants, so a wrong constant
/// in the parser cannot be mirrored here and pass:
///
/// * `struct hep_hdr`, 8 bytes: version, `hp_l`, family (2 for IPv4, 10 for
///   IPv6), IP protocol, then both ports big-endian (`htons`).
/// * `struct hep_iphdr` (two 4-byte addresses) or `struct hep_ip6hdr` (two
///   16-byte addresses). `hp_l` counts `hep_hdr` and this block.
/// * Version 2 only: `struct hep_timehdr`, memcpy'd from a native struct of
///   `u_int32_t tv_sec; u_int32_t tv_usec; u_int16_t captid;`, so the
///   fields are little-endian and the struct is padded to 12 bytes. captagent
///   never writes the two padding bytes; this writes them as `0xAA` so a
///   parser that reads them as payload is caught.
/// * The payload.
///
/// # Errors
///
/// `src` and `dst` are of different families, or `time` is present for
/// version 1 or absent for version 2.
#[cfg(test)]
pub(crate) fn reference_hep12_datagram(
    r: &ReferenceHep12<'_>,
) -> std::result::Result<Vec<u8>, String> {
    let (family, block_len): (u8, u8) = match (r.src.ip(), r.dst.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (2, 8),
        (IpAddr::V6(_), IpAddr::V6(_)) => (10, 32),
        _ => return Err("source and destination are of different families".to_string()),
    };
    match (r.version, r.time.is_some()) {
        (1, false) | (2, true) => {}
        (v, has) => return Err(format!("version {v} with a time header present: {has}")),
    }
    let mut d = vec![r.version, 8 + block_len, family, r.ip_protocol];
    d.extend_from_slice(&r.src.port().to_be_bytes());
    d.extend_from_slice(&r.dst.port().to_be_bytes());
    for ip in [r.src.ip(), r.dst.ip()] {
        match ip {
            IpAddr::V4(a) => d.extend_from_slice(&a.octets()),
            IpAddr::V6(a) => d.extend_from_slice(&a.octets()),
        }
    }
    if let Some(t) = r.time {
        d.extend_from_slice(&t.tv_sec.to_le_bytes());
        d.extend_from_slice(&t.tv_usec.to_le_bytes());
        d.extend_from_slice(&t.captid.to_le_bytes());
        d.extend_from_slice(&[0xAA, 0xAA]);
    }
    d.extend_from_slice(r.payload);
    Ok(d)
}

// ── HEP v3 builder (for sender) ─────────────────────────────────────

/// What [`HepSender::forward_parsed`] did with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forwarded {
    /// Sent as HEP protocol type 1.
    Sip,
    /// Sent as HEP protocol type 5.
    Rtcp,
    /// RTCP whose call is unknown (no SDP named its media endpoint): nothing
    /// was sent, since HOMER stores RTCP only under a call's Call-ID.
    RtcpWithoutCall,
    /// RTCP heplify would not encode, such as a datagram that opens with BYE:
    /// nothing was sent.
    RtcpNotEncodable,
    /// Neither SIP nor RTCP: nothing was sent.
    Nothing,
}

/// Say once, per process, that RTCP with no known call is not forwarded.
///
/// Once, because a capture that misses the signaling misses it for every
/// report, and a line per report would bury everything else. Said at all,
/// because otherwise a capture on the media ports alone forwards nothing and
/// nothing explains why.
fn note_rtcp_without_call() {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::info!(
            "--hep-send: RTCP whose call is unknown is not forwarded. HOMER stores RTCP \
             only under the call's Call-ID, which sipnab learns from the SDP that set up \
             the media; heplify and captagent drop the same reports (said once)"
        );
    }
}

/// Network endpoint pair for HEP packet construction.
pub struct HepEndpoint {
    /// Source IP address of the original packet.
    pub src_addr: IpAddr,
    /// Destination IP address of the original packet.
    pub dst_addr: IpAddr,
    /// Source transport port.
    pub src_port: u16,
    /// Destination transport port.
    pub dst_port: u16,
    /// Transport the original packet rode on.
    ///
    /// The fifth element of the 5-tuple this struct already models, and the
    /// value HEP's `IP protocol` chunk carries. It was not a field: the chunk
    /// was written as a literal 17, so SIP captured over TCP — and SIP
    /// recovered from TLS, which the pipeline goes out of its way to stamp as
    /// [`TransportProto::Tls`] "so the pipeline parses (and reports) the true
    /// transport origin" — both reached the collector labeled UDP.
    pub transport: TransportProto,
}

impl From<&ParsedPacket> for HepEndpoint {
    /// The 5-tuple of a captured packet, as the collector should record it.
    fn from(pp: &ParsedPacket) -> Self {
        Self {
            src_addr: pp.src_addr,
            dst_addr: pp.dst_addr,
            src_port: pp.src_port,
            dst_port: pp.dst_port,
            transport: pp.transport,
        }
    }
}

impl HepEndpoint {
    /// The IANA IP protocol number for this endpoint's transport.
    ///
    /// TLS and WebSocket report 6: the chunk answers "what was on the wire",
    /// and both ride TCP, so a collector filtering `proto=tcp` must find them.
    /// The number comes from [`TransportProto::ip_proto_number`], the one
    /// place that rule lives.
    fn ip_protocol(&self) -> u8 {
        self.transport.ip_proto_number()
    }
}

/// Build a HEP v3 packet from components.
///
/// Constructs a valid HEP v3 byte sequence with all required chunks.
/// Used by [`HepSender`] and by round-trip tests.
///
/// # Arguments
///
/// * `endpoint` — source/destination addresses and ports of the original flow.
/// * `timestamp` — capture time, encoded as TS_SEC/TS_USEC chunks.
/// * `protocol` — application protocol type chunk (SIP/RTCP/RTP/...).
/// * `capture_id` — capture agent ID chunk value.
/// * `auth_key` — optional Homer shared secret, emitted verbatim as the
///   `0x000e` chunk when `Some`.
/// * `payload` — the encapsulated message bytes.
///
/// # Returns
///
/// The complete wire-format HEP v3 packet bytes.
pub fn build_hep_v3(
    endpoint: &HepEndpoint,
    timestamp: DateTime<Utc>,
    protocol: HepProtocol,
    capture_id: u32,
    auth_key: Option<&str>,
    payload: &[u8],
) -> Vec<u8> {
    build_hep_v3_bytes(
        endpoint,
        timestamp,
        protocol,
        capture_id,
        auth_key.map(str::as_bytes),
        payload,
    )
}

/// Like [`build_hep_v3`] but the `0x000e` auth chunk carries arbitrary
/// bytes, so `--hep-auth-mode hmac` can stamp a binary token there instead
/// of a cleartext key.
///
/// Same arguments and return value as `build_hep_v3`, except `auth_key`
/// is raw bytes (e.g. a binary HMAC token) rather than a UTF-8 secret.
pub fn build_hep_v3_bytes(
    endpoint: &HepEndpoint,
    timestamp: DateTime<Utc>,
    protocol: HepProtocol,
    capture_id: u32,
    auth_key: Option<&[u8]>,
    payload: &[u8],
) -> Vec<u8> {
    build_hep_v3_correlated(
        endpoint, timestamp, protocol, capture_id, auth_key, None, payload,
    )
}

/// Like [`build_hep_v3_bytes`], and writes the correlation-ID chunk
/// (`0x0011`) when given a non-empty one.
///
/// The correlation ID is how HOMER joins a report to its call: heplify-server
/// stores protocol types 2 and up only when it is non-empty
/// (`database/postgres.go`, line 187, sipcapture/heplify-server at 95a97868),
/// keyed by it as the row's `sid`. heplify writes the chunk only when it has
/// one (`src/hep/encoder.go`, lines 136-138, sipcapture/heplify at 47e9064b),
/// so `None` and an empty ID both leave the datagram byte-identical to
/// [`build_hep_v3_bytes`].
///
/// The chunk sits after the auth chunk and before the payload, where heplify
/// puts it. HEP v3 chunks are self-describing, so a receiver reads them in
/// any order; the placement only keeps the payload last.
///
/// Same arguments and return value as `build_hep_v3_bytes`, plus
/// `correlation_id`, typically a SIP Call-ID.
pub fn build_hep_v3_correlated(
    endpoint: &HepEndpoint,
    timestamp: DateTime<Utc>,
    protocol: HepProtocol,
    capture_id: u32,
    auth_key: Option<&[u8]>,
    correlation_id: Option<&[u8]>,
    payload: &[u8],
) -> Vec<u8> {
    let src_addr = endpoint.src_addr;
    let dst_addr = endpoint.dst_addr;
    let src_port = endpoint.src_port;
    let dst_port = endpoint.dst_port;
    let mut chunks: Vec<u8> = Vec::with_capacity(256 + payload.len());

    // IP protocol family
    let family: u8 = match src_addr {
        IpAddr::V4(_) => 2,
        IpAddr::V6(_) => 10,
    };
    append_chunk(&mut chunks, 0x0000, CHUNK_IP_FAMILY, &[family]);

    // IP protocol, from the transport actually observed — not a literal 17.
    // The address family two chunks up was already derived from the address;
    // this one was pinned, so every TCP and TLS capture was forwarded as UDP.
    append_chunk(
        &mut chunks,
        0x0000,
        CHUNK_IP_PROTO,
        &[endpoint.ip_protocol()],
    );

    // Source/destination addresses
    match src_addr {
        IpAddr::V4(v4) => {
            append_chunk(&mut chunks, 0x0000, CHUNK_SRC_IPV4, &v4.octets());
        }
        IpAddr::V6(v6) => {
            append_chunk(&mut chunks, 0x0000, CHUNK_SRC_IPV6, &v6.octets());
        }
    }
    match dst_addr {
        IpAddr::V4(v4) => {
            append_chunk(&mut chunks, 0x0000, CHUNK_DST_IPV4, &v4.octets());
        }
        IpAddr::V6(v6) => {
            append_chunk(&mut chunks, 0x0000, CHUNK_DST_IPV6, &v6.octets());
        }
    }

    // Ports
    append_chunk(&mut chunks, 0x0000, CHUNK_SRC_PORT, &src_port.to_be_bytes());
    append_chunk(&mut chunks, 0x0000, CHUNK_DST_PORT, &dst_port.to_be_bytes());

    // Timestamp. The HEP TS_SEC chunk is a fixed 32-bit seconds-since-epoch
    // field on the wire, so capture times before 1970-01-01 or after
    // 2106-02-07 06:28:15 UTC cannot be represented. Clamp into the u32 range
    // rather than let `as u32` silently truncate a post-2106 time or wrap a
    // pre-1970 one into a bogus far-future value, and log once (not per
    // packet) so the wire-format constraint is visible without flooding logs.
    let ts_raw = timestamp.timestamp();
    let ts_sec = ts_raw.clamp(0, u32::MAX as i64) as u32;
    if ts_raw != i64::from(ts_sec) {
        static TS_CLAMP_WARNED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if !TS_CLAMP_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::debug!(
                "HEP TS_SEC is a fixed u32 seconds field; capture time {ts_raw}s is outside \
                 1970-01-01..2106-02-07 and was clamped to {ts_sec}s (logged once)"
            );
        }
    }
    let ts_usec = timestamp.timestamp_subsec_micros();
    append_chunk(&mut chunks, 0x0000, CHUNK_TS_SEC, &ts_sec.to_be_bytes());
    append_chunk(&mut chunks, 0x0000, CHUNK_TS_USEC, &ts_usec.to_be_bytes());

    // Protocol type
    append_chunk(&mut chunks, 0x0000, CHUNK_PROTO_TYPE, &[protocol.to_byte()]);

    // Capture agent ID
    append_chunk(
        &mut chunks,
        0x0000,
        CHUNK_CAPTURE_ID,
        &capture_id.to_be_bytes(),
    );

    // Authenticate key (Homer shared secret) or HMAC token, when configured.
    if let Some(key) = auth_key {
        append_chunk(&mut chunks, 0x0000, CHUNK_AUTH_KEY, key);
    }

    // Correlation ID, when there is one. Left out, rather than written with
    // a wrapped length, if it could not fit beside an empty payload chunk in
    // the u16 the HEP3 total length allows.
    if let Some(cid) = correlation_id.filter(|cid| !cid.is_empty())
        && HEP3_HEADER_LEN + chunks.len() + 2 * CHUNK_HEADER_LEN + cid.len() <= u16::MAX as usize
    {
        append_chunk(&mut chunks, 0x0000, CHUNK_CORRELATION_ID, cid);
    }

    // Payload. HEP3 length fields (both the per-chunk length and the total)
    // are u16, so the whole packet must fit in 65535 bytes. Truncate an
    // oversized payload to what remains rather than emit a wrapped, corrupt
    // length that the receiver would misframe. (HMAC auth over a truncated
    // payload will fail verification on the receiver, which is the safe
    // outcome — a dropped packet, not a mis-parsed one.)
    let fixed = HEP3_HEADER_LEN + chunks.len() + CHUNK_HEADER_LEN;
    let max_payload = (u16::MAX as usize).saturating_sub(fixed);
    let payload = if payload.len() > max_payload {
        &payload[..max_payload]
    } else {
        payload
    };
    append_chunk(&mut chunks, 0x0000, CHUNK_PAYLOAD, payload);

    // Build final packet: magic + total_length + chunks. total now fits u16.
    let total_len = (HEP3_HEADER_LEN + chunks.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(HEP3_MAGIC);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&chunks);
    pkt
}

/// Append a single HEP v3 chunk to `buf`: a 6-byte header (`vendor`,
/// `chunk_type`, and a length that includes the header) followed by `data`
/// verbatim. All header fields are big-endian. Mutates `buf` in place.
fn append_chunk(buf: &mut Vec<u8>, vendor: u16, chunk_type: u16, data: &[u8]) {
    let len = (CHUNK_HEADER_LEN + data.len()) as u16;
    buf.extend_from_slice(&vendor.to_be_bytes());
    buf.extend_from_slice(&chunk_type.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

/// `datagram`, a HEP v3 packet, with its `TS_SEC` and `TS_USEC` chunks
/// removed and its total length rewritten: the packet a sender that stamps
/// no time sends. Test support for the tests here and in `crate::pipeline`.
///
/// # Errors
///
/// `datagram` is not a HEP v3 packet whose chunks fill it exactly.
#[cfg(test)]
pub(crate) fn hep3_without_time(datagram: &[u8]) -> std::result::Result<Vec<u8>, String> {
    if datagram.len() < 6 || &datagram[..4] != HEP3_MAGIC {
        return Err("not a HEP v3 packet".to_string());
    }
    let mut chunks = Vec::new();
    let mut offset = 6;
    while offset < datagram.len() {
        let header = datagram
            .get(offset..offset + CHUNK_HEADER_LEN)
            .ok_or("truncated chunk header")?;
        let chunk_type = u16::from_be_bytes([header[2], header[3]]);
        let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let chunk = datagram
            .get(offset..offset + len)
            .ok_or("chunk runs past the datagram")?;
        if len < CHUNK_HEADER_LEN {
            return Err("chunk shorter than its header".to_string());
        }
        if chunk_type != CHUNK_TS_SEC && chunk_type != CHUNK_TS_USEC {
            chunks.extend_from_slice(chunk);
        }
        offset += len;
    }
    let total = u16::try_from(6 + chunks.len()).map_err(|e| e.to_string())?;
    let mut out = HEP3_MAGIC.to_vec();
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&chunks);
    Ok(out)
}

// ── CIDR allowlist ──────────────────────────────────────────────────

// `CidrRange` lives in `crate::net` now. The filter DSL's `in_subnet` needs
// exactly this rule and cannot depend on a `hep`-gated module, so it had its
// own -- weaker -- copy: it refused IPv4-mapped IPv6 addresses this one
// accepts, and refused a bare address where this one reads a host route. An
// agent admitted by `--hep-allow` was then invisible to a filter over the same
// prefix. Re-exported so existing callers keep their path.
pub use crate::net::CidrRange;

/// Fixed-window rate limiter for HEP input, with both a global ceiling and a
/// per-peer cap.
///
/// The counting is [`crate::rate_limit::FixedWindowLimiter`], shared with the
/// MCP server's per-peer call limit rather than written twice: the memory
/// bound on tracked peers, the window reset and the "0 disables this half"
/// convention are one implementation, and a fix to any of them reaches both
/// surfaces. What stays here is the part that is genuinely HEP's — the wording
/// of the drop lines an operator greps for, and the `bool` the receive loop
/// wants instead of a reason it has nothing to do with.
struct HepRateLimiter {
    /// Global-ceiling and per-peer counting, keyed by source address.
    inner: crate::rate_limit::FixedWindowLimiter<IpAddr>,
}

impl HepRateLimiter {
    /// `global_max` caps total packets/second across all peers; `per_peer_max`
    /// caps packets/second from any single source IP. A zero value disables
    /// the corresponding limiter: `per_peer_max == 0` leaves only the global
    /// ceiling, and `global_max == 0` leaves only the per-peer cap (or no
    /// limiting at all when both are 0). `max_tracked_peers` bounds how many
    /// distinct source IPs one window may hold.
    fn new(global_max: u64, per_peer_max: u64, max_tracked_peers: usize) -> Self {
        Self {
            inner: crate::rate_limit::FixedWindowLimiter::new(
                global_max,
                per_peer_max,
                max_tracked_peers,
            ),
        }
    }

    /// Whether a packet from `peer` may be processed, and if not, which bound
    /// refused it: the global ceiling, the per-peer cap, or a full tracking
    /// table.
    ///
    /// # Side effects
    ///
    /// Reads the monotonic clock; counts the packet; and on a drop, logs a
    /// `tracing::debug` line naming which bound refused it and the running
    /// total.
    fn allow(&mut self, peer: IpAddr) -> std::result::Result<(), crate::rate_limit::Refusal> {
        let Err(refusal) = self.inner.check(peer, Instant::now()) else {
            return Ok(());
        };
        static FULL_WARNED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        self.log_refusal(refusal, peer, &FULL_WARNED);
        Err(refusal)
    }

    /// Log why a packet from `peer` was refused, naming the bound and the
    /// running total of drops.
    ///
    /// # Side effects
    ///
    /// Logs a `tracing::debug` line, plus, for a full tracking table, the
    /// `warn` that claiming `full_warned` the first time allows.
    fn log_refusal(
        &self,
        refusal: crate::rate_limit::Refusal,
        peer: IpAddr,
        full_warned: &std::sync::atomic::AtomicBool,
    ) {
        use crate::rate_limit::Refusal;
        let dropped = self.inner.refused_total();
        match refusal {
            Refusal::TrackingFull => {
                self.warn_tracking_full(peer, full_warned);
                tracing::debug!(
                    "HEP per-peer tracking full ({} peers); dropping new peer {peer} (total dropped: {dropped})",
                    self.inner.max_tracked_peers()
                );
            }
            Refusal::PerPeer => tracing::debug!(
                "HEP per-peer rate limit exceeded ({}/s) for {peer}, dropping (total dropped: {dropped})",
                self.inner.per_peer_max()
            ),
            Refusal::Global => tracing::debug!(
                "HEP global rate limit exceeded ({}/s), dropping packet (total dropped: {dropped})",
                self.inner.global_max()
            ),
        }
    }

    /// Warn, the first time `warned` is claimed, that a full tracking table is
    /// refusing new peers.
    ///
    /// TrackingFull refuses a LEGITIMATE peer — one inside every rate budget,
    /// turned away because the tracking table is full. It is not the same
    /// event as exceeding a limit you set, and `--hep-rate-limit` cannot
    /// relieve it, because that bounds rate and this bounds capacity. A
    /// collector fronting a large fleet hits it and sees nothing at the
    /// default log level.
    ///
    /// Warned once: the condition persists for the whole window and a line per
    /// refused packet would bury the one that matters.
    fn warn_tracking_full(&self, peer: IpAddr, warned: &std::sync::atomic::AtomicBool) {
        if first_claim(warned) {
            tracing::warn!(
                "HEP peer tracking is full at {} distinct peers in one second, \
                 so packets from NEW peers are being dropped even though they \
                 are inside every rate limit. --hep-rate-limit does not help: \
                 it bounds rate, this bounds how many peers can be tracked at \
                 once — raise [limits] max_tracked_peers. First refused peer: \
                 {peer}.",
                self.inner.max_tracked_peers()
            );
        }
    }
}

// ── HEP capture (receiver) ──────────────────────────────────────────

// The silence threshold and the watch that measures it live in
// `capture::hep_roster`, beside the state that READS them from outside this
// feature. Re-exported so `capture::hep::IdleWatch` still names the one type.
pub use super::hep_roster::{HEP_IDLE_WARN_AFTER, IdleWatch};

/// Whether a `recv_from` error is transient (retry) rather than fatal. The
/// read-timeout poll makes `WouldBlock`/`TimedOut` routine, and a signal can
/// interrupt the blocking call (`Interrupted`/EINTR) at any time — none of these
/// mean the socket is broken, so the listener must retry, not die.
fn is_transient_recv_error(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

/// Where the leading HEP v3 packet in a stream buffer ends, if it has all
/// arrived.
///
/// A datagram socket delivers packet boundaries; a stream does not, and HEP is
/// the only thing that can supply them here. HEP v3 declares its own total
/// length in bytes 4..6 of its header, which is precisely what makes "packets
/// laid end to end" a complete framing — no length prefix of sipnab's
/// invention, and none of Homer's agents send one.
///
/// # Arguments
///
/// * `buf` — everything read from this connection and not yet consumed.
///
/// # Returns
///
/// `Ok(Some(n))` when the first `n` bytes are one whole HEP v3 packet;
/// `Ok(None)` when more bytes are needed — a header split across segments, or
/// a declared body still in flight.
///
/// # Errors
///
/// The buffer does not begin with the `HEP3` magic, or declares a total below
/// the header it sits in. Both end the connection rather than being skipped: a
/// stream offers no resynchronization point, so a reader that guessed past bad
/// bytes would be misaligned for every packet afterwards, and a declared total
/// of zero would never advance it at all — a hang, not a dropped packet.
///
/// HEP v2 fails the magic check, which is correct and not incidental: v2
/// carries no total length, so it cannot be delimited on a stream by any
/// means. `--hep-listen-transport tcp` is HEP v3 only, and says so.
pub(crate) fn hep_stream_frame(buf: &[u8]) -> Result<Option<usize>> {
    if buf.len() < HEP3_HEADER_LEN {
        return Ok(None);
    }
    ensure!(
        &buf[..4] == HEP3_MAGIC,
        "HEP stream does not start with the HEP3 magic (got {:02x?}); HEP v2 \
         declares no total length and cannot be framed on a stream",
        &buf[..4]
    );
    let total = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    ensure!(
        total >= HEP3_HEADER_LEN,
        "HEP v3 header declares a total of {total} bytes, below its own \
         {HEP3_HEADER_LEN}-byte header"
    );
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some(total))
}

/// Options for the HEP listener, grouped so [`capture_hep`] keeps a small
/// signature. Borrows the allowlist and secret from the caller.
pub struct HepListenerOpts<'a> {
    /// CIDR allowlist for the outer UDP source (empty = allow any source).
    pub allowlist: &'a [CidrRange],
    /// Global ceiling: maximum HEP packets/second across all peers.
    pub rate_limit: u64,
    /// Per-peer cap: maximum HEP packets/second from any one source IP
    /// (0 = disabled; the global ceiling still applies).
    pub per_peer_rate_limit: u64,
    /// Distinct source IPs one counting window may hold at once
    /// (`[limits] max_tracked_peers`). Past it a source sipnab has not
    /// already seen this second is refused.
    pub max_tracked_peers: usize,
    /// Receiver-side shared secret. When `Some`, incoming packets must carry
    /// a matching 0x000e auth-key chunk (constant-time compared) or be dropped.
    pub auth_key: Option<&'a str>,
    /// How the 0x000e chunk is interpreted: a verbatim shared secret
    /// (`Plain`) or a per-message HMAC token (`Hmac`).
    pub auth_mode: HepAuthMode,
    /// Seconds either side of now a `Hmac` token's timestamp may fall
    /// (`[security] hep_hmac_window_secs`). Ignored in `Plain` mode, which
    /// carries no timestamp at all.
    pub hmac_window_secs: u64,
    /// Which transport this listener accepts (`--hep-listen-transport`).
    pub transport: HepTransport,
    /// Server certificate chain (`--hep-tls-cert`), required by and only used
    /// by [`HepTransport::Tls`].
    pub tls_cert: Option<&'a std::path::Path>,
    /// Private key for [`Self::tls_cert`] (`--hep-tls-key`).
    pub tls_key: Option<&'a std::path::Path>,
    /// How long the listener may go without admitting a packet before it
    /// warns (`--hep-silence-warn`, default [`HEP_IDLE_WARN_AFTER`]). Zero
    /// disables the warning.
    pub silence_warn_after: Duration,
}

/// How long a stream connection blocks in `read` before the listener rechecks
/// shutdown, the capture limits, and the clock. The same 100 ms the datagram
/// listener uses, and for the same reason.
const HEP_STREAM_READ_TIMEOUT: Duration = Duration::from_millis(100);

/// What the log calls this listener over TLS.
const TLS_SURFACE: &str = "HEP TLS";

/// How long the accept loop sleeps between polls of a non-blocking listener.
const HEP_ACCEPT_POLL: Duration = Duration::from_millis(20);

/// Bytes read from a stream connection at a time. Comfortably above the 65535
/// a HEP v3 packet can declare, so the common case is one read per packet.
const HEP_STREAM_READ_CHUNK: usize = 16 * 1024;

/// Concurrent stream connections one listener will serve.
///
/// A bound rather than a configuration knob because it exists to stop an
/// unauthenticated peer spawning threads, and a knob whose safe value is "the
/// default" is a knob that gets raised by whoever hits it. Well past any real
/// estate: a proxy fleet feeding one collector is tens of agents, not hundreds.
const HEP_MAX_STREAM_CONNECTIONS: usize = 256;

/// Connections one address may hold before each has delivered a packet.
///
/// Half of [`HEP_MAX_STREAM_CONNECTIONS`], so one host that connects and says
/// nothing leaves the other half to everyone else. A connection that has
/// delivered a packet the listener admitted no longer counts, and a proxy that
/// opens one per worker process stays far below it.
///
/// Also the most an address may hold of a full listener and keep them all: see
/// [`longest_quiet`].
const HEP_MAX_UNPROVEN_PER_PEER: usize = HEP_MAX_STREAM_CONNECTIONS / 2;

/// How long a connection that has delivered nothing keeps its place once
/// another needs it.
///
/// It is not closed for being silent: an exporter connects when it starts and
/// may have nothing to say for hours. Only when the listener is full, or the
/// address has [`HEP_MAX_UNPROVEN_PER_PEER`], does one of them past this age
/// give way. Three TLS handshakes fit into it.
const HEP_FIRST_PACKET_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a connection of an address with more than half of the listener may
/// deliver nothing before it gives way to another of the same address.
///
/// Five minutes: a proxy with that many connections sends on each of them far
/// more often, and a sender whose connection was closed opens a new one with
/// its next message. Behind one address may be several senders, all of them on
/// a loopback listener, so this one is longer than the time between addresses.
const HEP_QUIET_TIMEOUT: Duration = Duration::from_secs(300);

/// One stream connection a listener serves.
struct HepConnection {
    /// The outer source address, for provenance and the allowlist.
    peer: IpAddr,
    /// When it was accepted.
    since: Instant,
    /// When its last packet was admitted (past the allowlist, the parser and
    /// the shared secret, where one is set): milliseconds after `since`, plus
    /// one. Zero while none was.
    delivered: std::sync::atomic::AtomicU64,
    /// Set when its place was given to another connection. The reader polls it
    /// on its read timeout and ends.
    closing: std::sync::atomic::AtomicBool,
}

impl HepConnection {
    /// A connection from `peer` accepted at `since`, with nothing read yet.
    fn new(peer: IpAddr, since: Instant) -> Self {
        Self {
            peer,
            since,
            delivered: std::sync::atomic::AtomicU64::new(0),
            closing: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether a packet of it was admitted.
    fn is_proven(&self) -> bool {
        self.delivered.load(std::sync::atomic::Ordering::Relaxed) > 0
    }

    /// Note that a packet of it was admitted at `now`.
    fn note_delivery(&self, now: Instant) {
        let after = now.saturating_duration_since(self.since).as_millis();
        let after = u64::try_from(after).unwrap_or(u64::MAX).saturating_add(1);
        self.delivered
            .store(after, std::sync::atomic::Ordering::Relaxed);
    }

    /// How long it has delivered nothing at `now`.
    fn quiet_for(&self, now: Instant) -> Duration {
        let delivered = self.delivered.load(std::sync::atomic::Ordering::Relaxed);
        now.saturating_duration_since(self.since)
            .saturating_sub(Duration::from_millis(delivered.saturating_sub(1)))
    }

    /// Whether its place was given to another connection.
    fn is_closing(&self) -> bool {
        self.closing.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// The connection among `served` that gives way to a new one from `peer` when
/// the listener is full and no silent one can.
///
/// One admitted packet used to make a place permanent, so one host could hold
/// the whole listener with a packet on each connection. An address that holds
/// more than half of it now gives up the connection that has been quiet
/// longest: after [`HEP_FIRST_PACKET_TIMEOUT`] to another address, and after
/// [`HEP_QUIET_TIMEOUT`] to itself. Every other connection that delivered a
/// packet keeps its place, however long it is quiet. So does every one on a
/// listener with a secret: only its holders deliver packets there, and a host
/// without it must not be able to close their connections.
fn longest_quiet<'c>(
    served: impl Iterator<Item = &'c std::sync::Arc<HepConnection>> + Clone,
    peer: IpAddr,
    now: Instant,
) -> Option<&'c std::sync::Arc<HepConnection>> {
    let mut held = std::collections::HashMap::new();
    for c in served.clone() {
        *held.entry(c.peer).or_insert(0_usize) += 1;
    }
    let (holder, _) = held
        .into_iter()
        .find(|(_, count)| *count > HEP_MAX_UNPROVEN_PER_PEER)?;
    let patience = if holder == peer {
        HEP_QUIET_TIMEOUT
    } else {
        HEP_FIRST_PACKET_TIMEOUT
    };
    served
        .filter(|c| c.peer == holder && c.is_proven() && c.quiet_for(now) >= patience)
        .max_by_key(|c| c.quiet_for(now))
}

/// The per-packet half of the listener: everything that happens to a HEP
/// packet between arriving and reaching the pipeline.
///
/// Extracted from the datagram loop because a stream listener does exactly the
/// same work on bytes from a different source, and from several threads at
/// once. Written twice it would have drifted, and the drift would be silent:
/// an allowlist honored on UDP and forgotten on TCP is a security hole that no
/// passing UDP test says anything about.
struct HepIngest<'a> {
    /// CIDR allowlist for the outer source address (empty = allow any).
    allowlist: &'a [CidrRange],
    /// Receiver-side shared secret, or `None` for an unauthenticated listener.
    auth_key: Option<&'a str>,
    /// How the `0x000e` chunk is interpreted.
    auth_mode: HepAuthMode,
    /// Seconds either side of now an `Hmac` token's timestamp may fall.
    hmac_window_secs: u64,
    /// Global ceiling plus per-peer fairness.
    rate_limiter: HepRateLimiter,
    /// Per-listener replay cache for HMAC auth mode.
    hmac_nonce_cache: HmacNonceCache,
    /// Who is feeding this listener, how long since it last admitted
    /// anything and what it turned away meanwhile — and each sender's own
    /// frame numbering, which is the same per-sender table. Shared with every
    /// surface that reports senders.
    roster: HepRoster,
}

/// The roster a listener with these options keeps: its trust from the
/// configured secret and mode, its bound from the peer-tracking bound, its
/// silence threshold from `--hep-silence-warn`.
///
/// # Arguments
///
/// * `opts` — the listener's options.
/// * `now`, `wall` — the listener's start, on the monotonic and wall clocks.
fn listener_roster(opts: &HepListenerOpts<'_>, now: Instant, wall: DateTime<Utc>) -> HepRoster {
    let trust = match (opts.auth_key, opts.auth_mode) {
        (None, _) => SenderTrust::Unauthenticated,
        (Some(_), HepAuthMode::Plain) => SenderTrust::SharedSecretPlain,
        (Some(_), HepAuthMode::Hmac) => SenderTrust::SharedSecretHmac,
    };
    HepRoster::new(RosterState::new(
        trust,
        opts.max_tracked_peers,
        opts.silence_warn_after,
        now,
        wall,
    ))
}

/// What became of one received HEP packet.
struct Received {
    /// The packet for the pipeline, or `None` when it was refused.
    packet: Option<Packet>,
    /// How long the listener had gone without admitting anything, when this
    /// packet ends a quiet period it already warned about.
    resumed_after: Option<Duration>,
    /// The sender, and how long it had been silent, when this packet ends a
    /// silence that sender was already reported for.
    sender_resumed: Option<(String, Duration)>,
}

impl<'a> HepIngest<'a> {
    /// The ingest state one listener starts with, from the operator's options.
    ///
    /// # Arguments
    ///
    /// * `opts` — the operator's listener options.
    /// * `roster` — the roster this listener feeds, from [`listener_roster`].
    fn new(opts: &HepListenerOpts<'a>, roster: HepRoster) -> Self {
        Self {
            roster,
            allowlist: opts.allowlist,
            auth_key: opts.auth_key,
            auth_mode: opts.auth_mode,
            hmac_window_secs: opts.hmac_window_secs,
            rate_limiter: HepRateLimiter::new(
                opts.rate_limit,
                opts.per_peer_rate_limit,
                opts.max_tracked_peers,
            ),
            hmac_nonce_cache: HmacNonceCache::new(),
        }
    }

    /// Whether `peer` is on the source allowlist (or there is none).
    ///
    /// Separate from [`Self::admit`] because a stream listener answers this
    /// question once, at accept, rather than once per packet: a peer nobody
    /// allowed must not get a reader thread it can hold open by saying
    /// nothing.
    fn peer_allowed(&self, peer: IpAddr) -> bool {
        self.allowlist.is_empty() || self.allowlist.iter().any(|cidr| cidr.contains(peer))
    }

    /// One received HEP packet, through the listener's checks and its silence
    /// watch.
    ///
    /// The one place both transports hand a packet to, so the order of
    /// "check it" and "count it as traffic" is written once — and the order is
    /// the point. Only an ADMITTED packet is traffic. The watch used to be fed
    /// every arrival before the checks ran, so a sender whose every packet
    /// failed authentication kept the "no packets" warning quiet while nothing
    /// it sent reached the capture (HEP1).
    ///
    /// # Arguments
    ///
    /// * `datagram` — exactly one HEP packet, however it was delimited.
    /// * `peer` — the outer source address the bytes came from.
    /// * `now` — when it arrived.
    ///
    /// # Side effects
    ///
    /// Those of [`Self::admit`], plus the roster's: an admitted packet is
    /// counted against its sender and restarts both watches; a refused one is
    /// counted against its address and its reason.
    fn receive(&mut self, datagram: &[u8], peer: IpAddr, now: Instant) -> Received {
        // A JSON body is an OpenSIPS E_SIPNAB_TH_MAP event, not HEP: HEP v3
        // starts with "HEP3", and HEP v1/v2 with a version byte of 1 or 2.
        if datagram.first() == Some(&b'{') {
            return self.receive_event(datagram, peer, now);
        }
        match self.admit(datagram, peer) {
            Ok(hep) => {
                // Provenance is the SENDER, not this listener — see
                // hep_source_label. The roster keys on the same string.
                let source = hep_source_label(hep.capture_id, peer);
                let admission = self
                    .roster
                    .lock()
                    .admitted(hep.capture_id, peer, &source, now);
                let mut packet = hep_to_packet(hep, &source, Utc::now());
                // The other half of the pointer. Stamped from the SENDER's
                // counter, not the listener's, and before the send for the
                // same reason the offline readers stamp before theirs: once
                // the packet is on the shared channel this thread cannot amend
                // it, and the live member of a composite is interleaving its
                // own packets onto the same channel, so arrival order says
                // nothing about position.
                packet.origin = admission.origin;
                Received {
                    packet: Some(packet),
                    resumed_after: admission.listener_resumed,
                    sender_resumed: admission.sender_resumed.map(|d| (source, d)),
                }
            }
            Err(reason) => {
                self.roster.lock().refused(reason, peer, now);
                Received {
                    packet: None,
                    resumed_after: None,
                    sender_resumed: None,
                }
            }
        }
    }

    /// One JSON event datagram (`E_SIPNAB_TH_MAP`), through the checks an
    /// event can be put to.
    ///
    /// An event carries no HEP auth chunk, so `--hep-auth` cannot vouch for
    /// it, and the allowlist is the only check of who sent it: a listener
    /// with no `--hep-allow` refuses every event
    /// ([`HepRefusal::EventSenderNotListed`]), even when it admits HEP from
    /// anyone holding the key. The rate limiter applies as to any packet. An
    /// admitted event is traffic from its sender, so it restarts the silence
    /// watch: on a host that captures SIP off the wire, the events may be
    /// all the listener receives. The body is not parsed here; the pipeline
    /// parses and counts it (`crate::sip::th_mapping`).
    fn receive_event(&mut self, datagram: &[u8], peer: IpAddr, now: Instant) -> Received {
        let refusal = if self.allowlist.is_empty() {
            Some(HepRefusal::EventSenderNotListed)
        } else if !self.peer_allowed(peer) {
            Some(HepRefusal::Allowlist)
        } else {
            self.rate_limiter.allow(peer).err().map(HepRefusal::from)
        };
        if let Some(reason) = refusal {
            tracing::debug!(
                "Dropping E_SIPNAB_TH_MAP datagram from {peer}: {}",
                reason.as_str()
            );
            self.roster.lock().refused(reason, peer, now);
            return Received {
                packet: None,
                resumed_after: None,
                sender_resumed: None,
            };
        }
        let source = hep_source_label(None, peer);
        let admission = self.roster.lock().admitted(None, peer, &source, now);
        let mut packet = Packet::with_pre_parsed(
            Utc::now(),
            datagram.to_vec(),
            Some(format!("hep:{source}")),
            PreParsed {
                src_addr: peer,
                // The listener's own address is not asserted by anything
                // the datagram carries; the unspecified address says so.
                dst_addr: match peer {
                    IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                },
                src_port: 0,
                dst_port: 0,
                ip_protocol: 17,
                hep: Some(crate::capture::packet::HepOrigin {
                    protocol: 0,
                    correlation_id: None,
                    sniffed_on_port: None,
                    json_event: true,
                    capture_id: None,
                }),
                vcon: None,
            },
        );
        packet.origin = admission.origin;
        Received {
            packet: Some(packet),
            resumed_after: admission.listener_resumed,
            sender_resumed: admission.sender_resumed.map(|d| (source, d)),
        }
    }

    /// Poll the roster for silence at `now`: the listener's, and each
    /// sender's.
    fn sweep(&mut self, now: Instant) -> Sweep {
        self.roster.lock().sweep(now)
    }

    /// The listener's checks on one received HEP packet, in the order it asks
    /// them: who sent it, how fast, whether it parses, whether it proves it
    /// came from a trusted producer.
    ///
    /// # Arguments
    ///
    /// * `datagram` — exactly one HEP packet, however it was delimited.
    /// * `peer` — the outer source address the bytes came from.
    ///
    /// # Returns
    ///
    /// The parsed packet, admitted.
    ///
    /// # Errors
    ///
    /// Which of the allowlist, the rate limiter, the parser or authentication
    /// turned it away, and why.
    ///
    /// # Side effects
    ///
    /// Advances the rate limiter's window and, in `Hmac` mode, the replay
    /// cache.
    fn admit(
        &mut self,
        datagram: &[u8],
        peer: IpAddr,
    ) -> std::result::Result<HepPacket, HepRefusal> {
        if !self.peer_allowed(peer) {
            tracing::debug!("Dropping HEP packet from non-allowed source {peer}");
            return Err(HepRefusal::Allowlist);
        }
        self.rate_limiter.allow(peer).map_err(HepRefusal::from)?;
        let hep = parse_admitted(datagram, parse_hep)?;

        // Receiver-side authentication (SN-01): when a secret is configured,
        // the sender must prove it via the 0x000e auth-key chunk. This binds
        // the attacker-asserted inner src/dst metadata to a trusted producer.
        // Plain mode compares the secret verbatim; Hmac mode verifies a
        // per-message token (timestamp + nonce + HMAC-SHA256 over the WHOLE
        // packet), which also resists on-path replay and an observed packet
        // being re-sent with address chunks appended to it.
        let auth = match self.auth_mode {
            HepAuthMode::Plain => plain_auth_check(self.auth_key, hep.auth_key.as_deref()),
            HepAuthMode::Hmac => hmac_auth_ok(
                self.auth_key,
                datagram,
                hep.auth_span,
                self.hmac_window_secs,
                &mut self.hmac_nonce_cache,
            ),
        };
        if let Err(reason) = auth {
            tracing::debug!(
                "Dropping HEP packet from {peer}: failed {:?} auth ({})",
                self.auth_mode,
                reason.as_str()
            );
            return Err(reason);
        }
        Ok(hep)
    }
}

/// [`HepIngest::admit`]'s parse of one received packet, with the parser
/// passed in so a test can hand it one that panics: no real packet is known to
/// make the parser panic.
///
/// The parse runs in a containment scope (PANIC-ABORT-HOSTILE-INPUT), so a
/// panic in it refuses that one packet instead of ending the process.
///
/// # Errors
///
/// [`HepRefusal::Malformed`] when the packet does not parse, or its parser
/// panics.
fn parse_admitted(
    datagram: &[u8],
    parse: impl FnOnce(&[u8]) -> Result<HepPacket>,
) -> std::result::Result<HepPacket, HepRefusal> {
    let parsed = crate::capture::contained("HEP datagram", || parse(datagram))
        .unwrap_or_else(|message| Err(anyhow::anyhow!("the parser panicked: {message}")));
    parsed.map_err(|e| {
        tracing::debug!(
            "Skipping malformed HEP packet ({} bytes): {e}",
            datagram.len()
        );
        HepRefusal::Malformed
    })
}

/// The TLS configuration a `--hep-listen-transport tls` listener serves.
///
/// Built before the socket is bound, so a certificate sipnab cannot read, or a
/// key it will not accept, ends the run while the operator is still looking at
/// the terminal rather than when the first agent connects.
///
/// # Arguments
///
/// * `cert` — `--hep-tls-cert`, the chain leaf first.
/// * `key` — `--hep-tls-key`, its private key.
///
/// # Errors
///
/// Either path is missing, unreadable, world-readable (the key), holds no
/// certificate or key, or the pair does not match.
///
/// # Side effects
///
/// Reads and stats both files.
fn hep_tls_server_config(
    cert: Option<&std::path::Path>,
    key: Option<&std::path::Path>,
) -> Result<std::sync::Arc<rustls::ServerConfig>> {
    let cert = cert.context("--hep-listen-transport tls needs --hep-tls-cert")?;
    let key_path = key.context("--hep-listen-transport tls needs --hep-tls-key")?;
    // No ALPN: HEP over TLS is HEP v3 packets end to end, not a protocol an
    // agent negotiates.
    crate::tls_files::server_config(
        cert,
        key_path,
        TLS_SURFACE,
        ("--hep-tls-cert", "--hep-tls-key"),
        Vec::new(),
    )
}

/// [`crate::tls_files::pem_private_keys`] with the HEP listener named in its
/// errors: the key-label tests below drive it under the name they were
/// written against.
///
/// # Errors
///
/// As [`crate::tls_files::pem_private_keys`].
#[cfg(test)]
fn pem_private_keys(
    path: &std::path::Path,
) -> Result<Vec<rustls::pki_types::PrivateKeyDer<'static>>> {
    crate::tls_files::pem_private_keys(path, "HEP TLS")
}

/// The state every stream connection of one listener shares.
///
/// One copy per listener, borrowed by every reader thread: a rate limiter or a
/// replay cache kept per connection would be no limit and no cache at all,
/// since a peer could simply open another socket.
struct HepStreamShared<'a, 'o> {
    /// The per-packet half of the listener (allowlist, limits, auth,
    /// ordinals), and its silence watch — "no packets for 30s" is a property
    /// of the listener, not of a connection.
    ingest: parking_lot::Mutex<HepIngest<'o>>,
    /// Packets RECEIVED across every connection — what `--count` counts.
    received: std::sync::atomic::AtomicU64,
    /// Set when the listener is winding down; every reader polls it on its
    /// read timeout, which is what bounds teardown.
    stop: std::sync::atomic::AtomicBool,
    /// Connections currently being served, against
    /// [`HEP_MAX_STREAM_CONNECTIONS`].
    connections: parking_lot::Mutex<Vec<std::sync::Arc<HepConnection>>>,
    /// The capture limits.
    config: &'a CaptureConfig,
    /// When the listener began, for `--duration`.
    start: Instant,
    /// The address the listener bound, for log lines.
    bind_addr: &'a str,
    /// How long a TLS peer has to finish its handshake before no stop has
    /// been seen: [`HEP_TLS_HANDSHAKE_TIMEOUT`] in every run, from
    /// [`HepListenerStart::tls_handshake_timeout`].
    tls_handshake_timeout: Duration,
}

/// Read one stream connection to its end, handing whole HEP packets to
/// `ingest` and the pipeline.
///
/// Generic over the reader so the TCP and TLS paths are one body: a
/// `TcpStream` and a `rustls::StreamOwned` over one differ in how bytes are
/// obtained and in nothing else that matters here.
///
/// # Arguments
///
/// * `stream` — the connection, with a read timeout already set.
/// * `conn` — the listener's record of it, with the outer source address.
/// * `shared` — the listener-wide state every connection updates, so the rate
///   limiter, the replay cache and the idle watch see the whole listener
///   rather than one peer.
/// * `tx` — the pipeline channel.
///
/// # Side effects
///
/// Reads the connection, forwards packets to `tx` (blocking on backpressure),
/// and sets `stop` if the pipeline's receiving side has gone.
fn serve_hep_stream<R: std::io::Read>(
    stream: &mut R,
    conn: &HepConnection,
    shared: &HepStreamShared<'_, '_>,
    tx: &PacketTx,
) {
    let mut buf: Vec<u8> = Vec::with_capacity(HEP_STREAM_READ_CHUNK);
    let mut chunk = vec![0u8; HEP_STREAM_READ_CHUNK];
    loop {
        if shared.stopping() {
            // What the peer delivered before the stop is part of the run:
            // forward it rather than drop it with the connection (CAP-2).
            drain_hep_stream(stream, &mut chunk, &mut buf, conn, shared, tx);
            return;
        }
        // Everything whole in the buffer, before asking for more bytes.
        if shared.forward_whole_packets(&mut buf, conn, tx).is_break() {
            return;
        }
        // Final, even when its first packet came just now: its place is gone,
        // and a reader that stayed would be one past the limit.
        if conn.is_closing() {
            tracing::debug!(
                "Closing HEP connection from {}: it was quiet and another needs its place",
                conn.peer
            );
            return;
        }
        if read_stream_chunk(stream, &mut chunk, &mut buf, conn.peer).is_break() {
            return;
        }
    }
}

/// The longest a reader spends forwarding what a connection already holds
/// once the listener stops. A peer that keeps sending cannot hold the stop
/// past it.
///
/// At a `--duration` stop it also bounds how long the accept loop goes on
/// taking connections from its backlog ([`accepts_after_stop`]) and how long
/// a TLS handshake under way goes on ([`tls_handshake_given_up`]).
const HEP_STREAM_DRAIN_BUDGET: Duration = Duration::from_secs(1);

/// Forward what a stream connection holds when the listener stops: the whole
/// packets already in `buf`, then what the socket has buffered, read until a
/// read finds nothing within [`HEP_STREAM_READ_TIMEOUT`], the peer closes, or
/// [`HEP_STREAM_DRAIN_BUDGET`] runs out.
///
/// A `--count` stop still ends at the count: [`HepStreamShared::forward_whole_packets`]
/// breaks there, and so does a pipeline that has gone.
///
/// # Side effects
///
/// Reads the connection and forwards packets to `tx`, as the reader does.
fn drain_hep_stream<R: std::io::Read>(
    stream: &mut R,
    chunk: &mut [u8],
    buf: &mut Vec<u8>,
    conn: &HepConnection,
    shared: &HepStreamShared<'_, '_>,
    tx: &PacketTx,
) {
    let peer = conn.peer;
    let deadline = Instant::now() + HEP_STREAM_DRAIN_BUDGET;
    loop {
        if shared.forward_whole_packets(buf, conn, tx).is_break() {
            return;
        }
        if Instant::now() >= deadline {
            tracing::debug!("HEP stream from {peer}: stop reached with data still arriving");
            return;
        }
        match DrainRead::of(stream.read(chunk)) {
            DrainRead::Data(n) => buf.extend_from_slice(&chunk[..n]),
            DrainRead::Again => {}
            DrainRead::Closed | DrainRead::Quiet => return,
            DrainRead::Failed(e) => {
                tracing::debug!("HEP stream from {peer}: read failed while draining: {e}");
                return;
            }
        }
    }
}

/// What one read of a connection being drained means for the drain.
#[derive(Debug)]
enum DrainRead {
    /// That many bytes arrived.
    Data(usize),
    /// The peer closed: nothing more will come.
    Closed,
    /// The read timeout ran out with nothing new: the socket is drained.
    Quiet,
    /// A signal interrupted the read. Nothing is known about the socket, so
    /// the drain reads again; its budget still bounds it.
    Again,
    /// The read failed. The connection is of no further use.
    Failed(std::io::Error),
}

impl DrainRead {
    /// Classify the result of one read.
    fn of(read: std::io::Result<usize>) -> Self {
        match read {
            Ok(0) => Self::Closed,
            Ok(n) => Self::Data(n),
            Err(e) => match e.kind() {
                std::io::ErrorKind::Interrupted => Self::Again,
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => Self::Quiet,
                _ => Self::Failed(e),
            },
        }
    }
}

/// Read once from a stream connection, appending what arrived to `buf`.
///
/// # Arguments
///
/// * `stream` — the connection, with a read timeout already set.
/// * `chunk` — scratch space for one read, reused across reads.
/// * `buf` — everything read from this connection and not yet consumed.
/// * `peer` — the outer source address, for log lines.
///
/// # Returns
///
/// `Continue` after bytes arrived or the read timeout ticked; `Break` when
/// the peer closed the connection or a non-transient read error ended it.
///
/// # Side effects
///
/// Reads the connection; logs a `tracing::debug` line when the connection
/// ends mid-packet or on an error.
#[inline]
fn read_stream_chunk<R: std::io::Read>(
    stream: &mut R,
    chunk: &mut [u8],
    buf: &mut Vec<u8>,
    peer: IpAddr,
) -> std::ops::ControlFlow<()> {
    use std::ops::ControlFlow;
    match stream.read(chunk) {
        Ok(0) => {
            if !buf.is_empty() {
                tracing::debug!(
                    "HEP peer {peer} closed mid-packet; {} buffered bytes discarded",
                    buf.len()
                );
            }
            ControlFlow::Break(())
        }
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            ControlFlow::Continue(())
        }
        Err(ref e) if is_transient_recv_error(e.kind()) => ControlFlow::Continue(()),
        Err(e) => {
            tracing::debug!("HEP stream from {peer} ended: {e}");
            ControlFlow::Break(())
        }
    }
}

impl HepStreamShared<'_, '_> {
    /// The record of a connection just accepted from `peer`, when it may have
    /// a reader thread: its source is allowed, the socket accepted its read
    /// timeout and `TCP_NODELAY`, and [`Self::claim_place`] has a place for
    /// it. The caller hands it to [`Self::release_place`] when the reader ends.
    ///
    /// # Side effects
    ///
    /// Sets the socket's read timeout and `TCP_NODELAY`; logs each refusal,
    /// those for want of a place at the first and each tenfold.
    /// A refused connection is closed when the caller drops `sock`.
    fn admit_connection(
        &self,
        sock: &std::net::TcpStream,
        peer: IpAddr,
        now: Instant,
    ) -> Option<std::sync::Arc<HepConnection>> {
        // The allowlist is answered HERE, not per packet: a source nobody
        // allowed must not get a reader thread it can hold open by saying
        // nothing at all.
        if !self.ingest.lock().peer_allowed(peer) {
            tracing::debug!("Refusing HEP connection from non-allowed source {peer}");
            return None;
        }
        if let Err(e) = sock
            .set_read_timeout(Some(HEP_STREAM_READ_TIMEOUT))
            .and_then(|()| sock.set_nodelay(true))
        {
            tracing::warn!("Dropping HEP connection from {peer}: {e}");
            return None;
        }
        self.claim_place(peer, now)
    }

    /// A place among the connections served, for one from `peer` accepted at
    /// `now`.
    ///
    /// `None` when [`HEP_MAX_STREAM_CONNECTIONS`] are served, or
    /// [`HEP_MAX_UNPROVEN_PER_PEER`] from this address have delivered nothing,
    /// and none of those that delivered nothing is older than
    /// [`HEP_FIRST_PACKET_TIMEOUT`]. When one is, the address that holds the
    /// most of them gives its oldest up, so a standby proxy with nothing to
    /// say yet is not the first to go when others fill the listener. A
    /// connection that has delivered an admitted packet gives way only as
    /// [`longest_quiet`] says.
    ///
    /// The age is required of every one. A reader looks at `closing` only
    /// between two steps, so a rule that closes new connections as fast as
    /// others come would leave more threads and sockets behind than the limit.
    ///
    /// # Side effects
    ///
    /// Counts each connection refused or closed for this, and warns by
    /// `super::tally_warning_due`.
    fn claim_place(&self, peer: IpAddr, now: Instant) -> Option<std::sync::Arc<HepConnection>> {
        let keyed = self.ingest.lock().auth_key.is_some();
        let mut connections = self.connections.lock();
        let served = connections.iter().filter(|c| !c.is_closing());
        let full = served.clone().count() >= HEP_MAX_STREAM_CONNECTIONS;
        let silent = served.clone().filter(|c| !c.is_proven());
        let crowded =
            silent.clone().filter(|c| c.peer == peer).count() >= HEP_MAX_UNPROVEN_PER_PEER;
        if full || crowded {
            let mut held = std::collections::HashMap::new();
            for c in silent.clone() {
                *held.entry(c.peer).or_insert(0_usize) += 1;
            }
            let given_up = silent
                .filter(|c| !crowded || c.peer == peer)
                .filter(|c| now.saturating_duration_since(c.since) >= HEP_FIRST_PACKET_TIMEOUT)
                .min_by_key(|c| (std::cmp::Reverse(held.get(&c.peer)), c.since))
                .or_else(|| {
                    if crowded || keyed {
                        return None;
                    }
                    longest_quiet(served, peer, now)
                });
            if let Some(total) = super::input_limits::InputLimit::HepConnections.note_warning_due()
            {
                tracing::warn!(
                    "HEP listener on {}: {total} connection(s) refused, or closed while they \
                     were quiet, because {HEP_MAX_STREAM_CONNECTIONS} are served at once and \
                     one address may hold {HEP_MAX_UNPROVEN_PER_PEER} that delivered nothing; \
                     the latest came from {peer}",
                    self.bind_addr
                );
            }
            given_up?
                .closing
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let conn = std::sync::Arc::new(HepConnection::new(peer, now));
        connections.push(std::sync::Arc::clone(&conn));
        Some(conn)
    }

    /// Give the place of a connection whose reader has ended to the next.
    fn release_place(&self, conn: &std::sync::Arc<HepConnection>) {
        self.connections
            .lock()
            .retain(|c| !std::sync::Arc::ptr_eq(c, conn));
    }

    /// Whether a reader should stop: the listener is winding down, a
    /// shutdown was requested, or a capture limit has been reached.
    fn stopping(&self) -> bool {
        self.stop.load(std::sync::atomic::Ordering::Relaxed) || self.limit().is_some()
    }

    /// The stop [`listener_stop`] names for this listener now, if any.
    fn limit(&self) -> Option<ListenerStop> {
        listener_stop(
            self.config,
            self.received.load(std::sync::atomic::Ordering::Relaxed),
            self.start,
        )
    }

    /// Whether a TLS handshake with `peer` must be given up before its next
    /// step, by [`tls_handshake_given_up`] on this listener's state now.
    ///
    /// # Arguments
    ///
    /// * `deadline` — the handshake's own deadline.
    /// * `stop_seen` — when this handshake first saw the listener stop;
    ///   set here the first time it does.
    /// * `peer` — the outer source address, for log lines.
    ///
    /// # Side effects
    ///
    /// Reads the stop flag, the process-wide shutdown flag and the monotonic
    /// clock; logs a `tracing::warn` line when the deadline has passed and a
    /// `tracing::debug` line when a stop ends the handshake.
    fn tls_handshake_cut_short(
        &self,
        deadline: Instant,
        stop_seen: &mut Option<Instant>,
        peer: IpAddr,
    ) -> bool {
        let check = || {
            (
                self.limit(),
                self.stop.load(std::sync::atomic::Ordering::Relaxed),
            )
        };
        match handshake_step(
            check,
            Instant::now,
            stop_seen,
            deadline,
            HEP_STREAM_DRAIN_BUDGET,
        ) {
            HandshakeStep::Go => false,
            HandshakeStep::DeadlinePassed => {
                tracing::warn!(
                    "HEP TLS handshake with {peer} did not finish within {:?}",
                    self.tls_handshake_timeout
                );
                true
            }
            HandshakeStep::StopReached => {
                tracing::debug!("HEP TLS handshake with {peer} given up: the listener stopped");
                true
            }
        }
    }

    /// Hand every whole HEP packet at the front of `buf` to the ingest path
    /// and the pipeline, removing each from `buf` as it goes.
    ///
    /// # Arguments
    ///
    /// * `buf` — everything read from this connection and not yet consumed.
    /// * `conn` — the connection, with the outer source address.
    /// * `tx` — the pipeline channel.
    ///
    /// # Returns
    ///
    /// `Continue` when `buf` holds no further whole packet and the reader
    /// should read more; `Break` when the connection must end — bytes that
    /// cannot be framed, a pipeline that has gone, or the `--count` limit
    /// reached.
    ///
    /// # Side effects
    ///
    /// Notes on the connection when its last admitted packet came.
    /// Counts every packet received while `--count` leaves a place for it
    /// ([`next_received`]), leaving a packet past the count in `buf`; forwards
    /// admitted ones to `tx` (blocking on backpressure); sets `stop` if the
    /// pipeline's receiving
    /// side has gone; logs resumptions and the reason a connection ends.
    fn forward_whole_packets(
        &self,
        buf: &mut Vec<u8>,
        conn: &HepConnection,
        tx: &PacketTx,
    ) -> std::ops::ControlFlow<()> {
        use std::ops::ControlFlow;
        use std::sync::atomic::Ordering;
        let peer = conn.peer;
        loop {
            let total = match hep_stream_frame(buf) {
                Ok(Some(total)) => total,
                Ok(None) => return ControlFlow::Continue(()),
                Err(e) => {
                    // No resynchronization point on a stream: once the reader
                    // is off by a byte every later length is garbage, so the
                    // connection ends rather than silently discarding the rest
                    // of what this peer sends.
                    tracing::debug!("Closing HEP stream from {peer}: {e}");
                    return ControlFlow::Break(());
                }
            };
            // Count every packet received off the connection, not only those
            // ultimately forwarded: `--count N` means "stop after receiving N
            // packets", so a run whose packets are dropped by the allowlist,
            // rate limiter, parser or auth still makes progress toward the
            // limit rather than appearing to stall.
            //
            // The place is claimed before the packet is taken, in one atomic
            // step, so a packet at or past `--count` is neither counted nor
            // forwarded, however many connections reach the count at once
            // (CAP-2-COUNT-OVERSHOOT).
            if self
                .received
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |received| {
                    next_received(received, self.config.count)
                })
                .is_err()
            {
                return ControlFlow::Break(());
            }
            let now = Instant::now();
            let outcome = self.ingest.lock().receive(&buf[..total], peer, now);
            buf.drain(..total);
            if outcome.packet.is_some() {
                conn.note_delivery(now);
            }
            if forward_received(outcome, self.bind_addr, tx).is_break() {
                self.stop.store(true, Ordering::Relaxed);
                return ControlFlow::Break(());
            }
            if count_limit_reached(self.config, self.received.load(Ordering::Relaxed)).is_some() {
                return ControlFlow::Break(());
            }
        }
    }
}

/// Why a HEP listener loop stopped of its own accord.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenerStop {
    /// A shutdown signal was received.
    Shutdown,
    /// `--count`: this many packets have been received.
    Count(u64),
    /// `--duration`: the listener has run this long.
    Duration(Duration),
}

impl ListenerStop {
    /// Log the stop at `debug`, naming the limit that was reached.
    fn log(self) {
        match self {
            Self::Shutdown => tracing::debug!("Shutdown requested, stopping HEP listener"),
            Self::Count(max_count) => tracing::debug!("Reached packet count limit ({max_count})"),
            Self::Duration(duration) => {
                tracing::debug!("Reached duration limit ({duration:?})")
            }
        }
    }
}

/// The packet count after one more packet, when `count` (`--count`) leaves
/// a place for it; `None` when `received` packets have already met it.
///
/// One rule for every stream reader: the packet is counted, and forwarded,
/// only when this returns a place for it.
#[inline]
fn next_received(received: u64, count: Option<u64>) -> Option<u64> {
    if count.is_some_and(|max_count| received >= max_count) {
        return None;
    }
    received.checked_add(1)
}

/// The `--count` limit in `config`, when `received` packets have met it;
/// `None` when they have not, or no count is set.
#[inline]
fn count_limit_reached(config: &CaptureConfig, received: u64) -> Option<u64> {
    config.count.filter(|&max_count| received >= max_count)
}

/// Which capture limit in `config`, if any, a listener that began at `start`
/// and has received `received` packets has reached. The count is asked
/// first; the clock is read only when a duration is set.
fn capture_limit_reached(
    config: &CaptureConfig,
    received: u64,
    start: Instant,
) -> Option<ListenerStop> {
    if let Some(max_count) = count_limit_reached(config, received) {
        return Some(ListenerStop::Count(max_count));
    }
    if let Some(duration) = config.duration
        && start.elapsed() >= duration
    {
        return Some(ListenerStop::Duration(duration));
    }
    None
}

/// Whether a listener should stop: a shutdown was requested, or
/// [`capture_limit_reached`] names a limit.
///
/// # Side effects
///
/// Reads the process-wide shutdown flag and, when a duration is set, the
/// monotonic clock.
#[inline]
fn listener_stop(config: &CaptureConfig, received: u64, start: Instant) -> Option<ListenerStop> {
    if signals::shutdown_requested() {
        return Some(ListenerStop::Shutdown);
    }
    capture_limit_reached(config, received, start)
}

/// Whether a stream listener stopped by `stop` still finishes what its peers
/// sent before it: `--duration` does; `--count` has every packet it asked
/// for, and a signal does not wait for peers that go on sending.
#[inline]
fn stop_finishes_what_was_sent(stop: ListenerStop) -> bool {
    matches!(stop, ListenerStop::Duration(_))
}

/// Whether the accept loop of a stream listener stopped by `stop` at
/// `stopped_at` takes another connection from its backlog at `now` (CAP-2).
///
/// A connection the kernel completed before the stop holds what its peer
/// sent before the deadline, and closing it unaccepted loses all of it. The
/// loop takes such connections for `budget` after the stop, so a peer that
/// keeps connecting cannot hold the stop open.
///
/// # Arguments
///
/// * `stop` — the limit the listener reached.
/// * `stopped_at` — when the accept loop saw it.
/// * `now` — the time of this pass.
/// * `budget` — how long after the stop the backlog is taken.
#[inline]
fn accepts_after_stop(
    stop: ListenerStop,
    stopped_at: Instant,
    now: Instant,
    budget: Duration,
) -> bool {
    stop_finishes_what_was_sent(stop) && now.saturating_duration_since(stopped_at) < budget
}

/// Run `check`, which reads a stream listener's limits, and date what it
/// found by `clock` (CAP-2).
///
/// The one rule for every place a stream listener dates a stop: the drain
/// budgets of [`accepts_after_stop`] and [`tls_handshake_given_up`] count
/// from the time this returns. The clock is read after the check, never
/// before: a reading taken first is older than the stop by however long the
/// process was frozen or not scheduled between the two (SIGSTOP, job
/// control, a loaded host), and a budget counted from it could end before
/// the stop was seen. A loop that dated the stop that way ended at a
/// `--duration` stop without accepting the connection waiting in its
/// backlog, and lost everything its peer had sent (2026-11-15).
///
/// # Returns
///
/// What `check` found, and the time `clock` gave after it.
#[inline]
fn checked_then_dated<T>(
    check: impl FnOnce() -> T,
    clock: impl FnOnce() -> Instant,
) -> (T, Instant) {
    let found = check();
    (found, clock())
}

/// What one pass of a stream listener's accept loop does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptPass {
    /// No limit has been reached: sweep the roster at this time, then accept.
    Serve(Instant),
    /// This pass saw the limit: log it, then go on to the next pass.
    Stopped(ListenerStop),
    /// A stop that finishes what was sent, within its budget: take one more
    /// connection from the backlog.
    Drain,
    /// End the loop.
    End,
}

/// Decide one pass of a stream listener's accept loop (CAP-2).
///
/// Before a stop, the limits are read by `limit` and dated by `clock`
/// through [`checked_then_dated`]; a limit found is recorded in `stopped`
/// with that time. After it, [`accepts_after_stop`] decides at `clock`'s
/// time whether the backlog is still taken; `limit` is not read again.
///
/// # Arguments
///
/// * `stopped` — the stop the loop has seen and when; set on the pass that
///   first sees one.
/// * `limit` — reads the listener's limits.
/// * `clock` — the time of this pass.
/// * `budget` — how long after the stop the backlog is taken.
#[inline]
fn accept_pass(
    stopped: &mut Option<(ListenerStop, Instant)>,
    limit: impl FnOnce() -> Option<ListenerStop>,
    clock: impl FnOnce() -> Instant,
    budget: Duration,
) -> AcceptPass {
    if let Some((stop, at)) = *stopped {
        return if accepts_after_stop(stop, at, clock(), budget) {
            AcceptPass::Drain
        } else {
            AcceptPass::End
        };
    }
    match checked_then_dated(limit, clock) {
        (Some(stop), now) => {
            *stopped = Some((stop, now));
            AcceptPass::Stopped(stop)
        }
        (None, now) => AcceptPass::Serve(now),
    }
}

/// Whether a TLS handshake goes on at this step, and if not, why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeStep {
    /// The handshake goes on.
    Go,
    /// The handshake's own deadline has passed.
    DeadlinePassed,
    /// The listener stopped and the handshake's share of the stop is used up.
    StopReached,
}

/// Decide one step of a TLS handshake on a stream listener (CAP-2).
///
/// The listener's limit and stop flag are read by `check` and dated by
/// `clock` through [`checked_then_dated`]; the first step that sees either
/// records that time in `stop_seen`. [`tls_handshake_given_up`] then decides.
///
/// # Arguments
///
/// * `check` — reads the limit the listener reached, if any, and its stop
///   flag.
/// * `clock` — the time of this step.
/// * `stop_seen` — when this handshake first saw a stop; set here the first
///   time it does.
/// * `deadline` — the handshake's own deadline.
/// * `budget` — how long a handshake goes on after it first saw the stop.
#[inline]
fn handshake_step(
    check: impl FnOnce() -> (Option<ListenerStop>, bool),
    clock: impl FnOnce() -> Instant,
    stop_seen: &mut Option<Instant>,
    deadline: Instant,
    budget: Duration,
) -> HandshakeStep {
    let ((stop, wound_down), now) = checked_then_dated(check, clock);
    if stop_seen.is_none() && (stop.is_some() || wound_down) {
        *stop_seen = Some(now);
    }
    if !tls_handshake_given_up(stop, wound_down, *stop_seen, now, deadline, budget) {
        HandshakeStep::Go
    } else if now >= deadline {
        HandshakeStep::DeadlinePassed
    } else {
        HandshakeStep::StopReached
    }
}

/// Whether a TLS handshake under way is given up before its next step.
///
/// Before any stop the handshake goes on until `deadline`. At a stop that
/// finishes what was sent ([`stop_finishes_what_was_sent`]) it goes on for
/// `budget` after the handshake first saw the stop, so the peer of a
/// connection taken from the backlog can send what it queued before the
/// deadline (CAP-2). At any other stop, or when the listener winds down with
/// no limit reached, it is given up at once.
///
/// # Arguments
///
/// * `stop` — the limit the listener has reached, if any.
/// * `wound_down` — the listener's stop flag: its accept loop has ended or
///   its pipeline has gone.
/// * `stop_seen` — when this handshake first saw `stop` or `wound_down`.
/// * `now` — the time of this step.
/// * `deadline` — the handshake's own deadline.
/// * `budget` — how long a handshake goes on after it first saw the stop.
#[inline]
fn tls_handshake_given_up(
    stop: Option<ListenerStop>,
    wound_down: bool,
    stop_seen: Option<Instant>,
    now: Instant,
    deadline: Instant,
    budget: Duration,
) -> bool {
    if now >= deadline {
        return true;
    }
    match stop {
        Some(stop) if stop_finishes_what_was_sent(stop) => {
            stop_seen.is_none_or(|seen| now.saturating_duration_since(seen) >= budget)
        }
        Some(_) => true,
        None => wound_down,
    }
}

/// Log the resumptions one received packet reported, then hand its packet,
/// if it was admitted, to the pipeline.
///
/// # Returns
///
/// `Break` when the pipeline's receiving side has gone, so the listener must
/// stop; `Continue` otherwise.
///
/// # Side effects
///
/// Logs; sends on `tx`, blocking on backpressure.
#[inline]
fn forward_received(
    received: Received,
    bind_addr: &str,
    tx: &PacketTx,
) -> std::ops::ControlFlow<()> {
    log_resumed(&received, bind_addr);
    if let Some(packet) = received.packet
        && tx.send(packet).is_err()
    {
        tracing::debug!("Receiver dropped, stopping HEP listener");
        return std::ops::ControlFlow::Break(());
    }
    std::ops::ControlFlow::Continue(())
}

/// Let no further datagram into `socket` and make its reads return at once, so
/// a stopped listener can read what arrived before the stop and be done.
/// `false` where that cannot be arranged, and the listener just stops.
fn stop_receiving(socket: &UdpSocket) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd as _;
        super::live::reject_all(socket.as_fd()) && socket.set_nonblocking(true).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        false
    }
}

/// Receive one datagram into `buf`.
///
/// # Returns
///
/// `Ok(Some((len, peer)))` for a datagram; `Ok(None)` when the read timed out
/// or was interrupted, so the caller polls its limits and tries again.
///
/// # Errors
///
/// A non-transient receive error, which ends the listener.
///
/// # Side effects
///
/// Reads the socket (blocking up to its read timeout); logs a
/// `tracing::error` line on a fatal error.
#[inline]
fn recv_datagram(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> Result<Option<(usize, std::net::SocketAddr)>> {
    match socket.recv_from(buf) {
        Ok(pair) => Ok(Some(pair)),
        // EINTR: a signal interrupted the blocking recv — retry immediately,
        // silently. Treating it as fatal let a single stray signal kill the
        // listener (the read-timeout poll makes EINTR routine here).
        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => Ok(None),
        Err(ref e) if is_transient_recv_error(e.kind()) => Ok(None),
        Err(e) => {
            tracing::error!("HEP socket recv error: {e}");
            Err(e).context("Fatal HEP socket error")
        }
    }
}

/// Log what one sweep of the roster found. One place for the wording, so the
/// datagram and stream listeners cannot describe the same silence twice.
///
/// Each sender is named once per silence, at most
/// [`crate::capture::hep_roster::HEP_SILENCE_LINES_PER_SWEEP`] per sweep with
/// the rest counted in one line. "Silent", never "down": a PBX with no calls
/// at night may legitimately send nothing.
fn log_sweep(sweep: Sweep, bind_addr: &str, datagram: bool) {
    if let Some(warning) = sweep.listener {
        tracing::warn!("{}", warning.render(bind_addr, datagram));
    }
    for silent in sweep.silent {
        tracing::warn!(
            "HEP listener on {bind_addr}: sender {} silent for {}s — nothing from it \
             admitted in that time; capture is still listening",
            silent.source,
            silent.idle.as_secs()
        );
    }
    if sweep.silent_not_listed > 0 {
        tracing::warn!(
            "HEP listener on {bind_addr}: {} more sender(s) went silent in the same \
             sweep; --hep-senders, GET /v1/hep/senders or the MCP hep_senders tool \
             lists them",
            sweep.silent_not_listed
        );
    }
}

/// Log the resumptions one received packet reported.
fn log_resumed(received: &Received, bind_addr: &str) {
    if let Some(outage) = received.resumed_after {
        tracing::info!(
            "HEP listener on {bind_addr}: traffic resumed after {}s idle",
            outage.as_secs()
        );
    }
    if let Some((source, outage)) = &received.sender_resumed {
        tracing::info!(
            "HEP listener on {bind_addr}: sender {source} resumed after {}s silent",
            outage.as_secs()
        );
    }
}

/// Serve HEP over TCP or TLS: accept connections and read each as a stream of
/// length-prefixed HEP v3 packets.
///
/// One thread per connection, inside a [`std::thread::scope`] so no reader can
/// outlive the listener that spawned it — and so the shared allowlist, secret
/// and ingest state need no `Arc`. Every reader polls `stop` on its read
/// timeout, which bounds teardown at [`HEP_STREAM_READ_TIMEOUT`].
///
/// At a `--duration` stop the loop goes on taking the connections already
/// waiting in its backlog, until one accept finds none or
/// [`HEP_STREAM_DRAIN_BUDGET`] has passed ([`accepts_after_stop`]); each is
/// read as every other connection is at a stop (CAP-2).
///
/// # Errors
///
/// The socket cannot be bound or configured, or a non-transient accept error
/// occurs.
///
/// # Side effects
///
/// Binds and polls a TCP socket; spawns a thread per accepted connection;
/// forwards packets to `tx`; logs startup, limit, drop and idle events.
fn capture_hep_stream(
    start: HepListenerStart<'_, '_>,
    tx: PacketTx,
    tls: Option<std::sync::Arc<rustls::ServerConfig>>,
) -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let HepListenerStart {
        bind_addr,
        source,
        config,
        opts,
        roster,
        ready_tx,
        tls_handshake_timeout,
    } = start;

    let bound = match source {
        HepSocketSource::Address => std::net::TcpListener::bind(bind_addr)
            .with_context(|| format!("Failed to bind HEP listener on '{bind_addr}'")),
        #[cfg(test)]
        HepSocketSource::Tcp(l) => Ok(l),
        #[cfg(test)]
        HepSocketSource::Udp(_) => Err(anyhow::anyhow!(
            "a UDP socket was handed to the {} listener",
            opts.transport
        )),
    };
    let listener = match bound.and_then(|l| {
        l.set_nonblocking(true)
            .context("Failed to put the HEP listener into non-blocking mode")?;
        Ok(l)
    }) {
        Ok(l) => l,
        Err(e) => {
            if let Some(ready) = ready_tx {
                let _ = ready.send(Err(format!("{e:#}")));
            }
            return Err(e);
        }
    };
    // The listener is bound: nothing this thread does from here needs a
    // capability.
    crate::privilege::shed_thread_capabilities_or_warn("HEP listener");
    if let Some(ready) = ready_tx {
        let _ = ready.send(Ok(()));
    }

    // Every line logged from here on names the address the socket bound, not
    // the configured text: with port 0 the system assigns the port, and the
    // configured text would name ":0" (TH-SMALL-DRIFT). The configured name
    // is shadowed so no later line can reach it.
    let actual_addr = bound_addr_text(listener.local_addr(), bind_addr);
    let bind_addr = actual_addr.as_str();
    tracing::info!("HEP listener started on {bind_addr} ({})", opts.transport);

    let shared = HepStreamShared {
        ingest: parking_lot::Mutex::new(HepIngest::new(opts, roster)),
        received: AtomicU64::new(0),
        stop: AtomicBool::new(false),
        connections: parking_lot::Mutex::new(Vec::new()),
        config,
        start: Instant::now(),
        bind_addr,
        tls_handshake_timeout,
    };
    let mut fatal: Option<anyhow::Error> = None;

    std::thread::scope(|scope| {
        // The stop the loop has seen, and when. From then on the loop only
        // takes what is waiting in the backlog (CAP-2).
        let mut stopped: Option<(ListenerStop, Instant)> = None;
        // When the loop last looked at the end of the certificate.
        let mut looked = Instant::now();
        // Until the pipeline wants nothing more.
        while !tx.finish_requested() {
            match accept_pass(
                &mut stopped,
                || shared.limit(),
                Instant::now,
                HEP_STREAM_DRAIN_BUDGET,
            ) {
                AcceptPass::End => break,
                AcceptPass::Stopped(stop) => {
                    stop.log();
                    continue;
                }
                AcceptPass::Drain => {}
                AcceptPass::Serve(now) => {
                    // Every pass, as the datagram loop does: readers on other
                    // threads feed the watch, and this loop is the one that
                    // polls it. Taken as a value so the ingest lock is not held
                    // while the line is written.
                    let sweep = shared.ingest.lock().sweep(now);
                    log_sweep(sweep, bind_addr, false);
                    if tls.is_some() && now.duration_since(looked) >= expiry::LOOK_EVERY {
                        looked = now;
                        expiry::check(TLS_SURFACE, Utc::now());
                    }
                }
            }

            let (sock, peer) = match listener.accept() {
                Ok(pair) => pair,
                // After the stop, an empty backlog ends the loop: every
                // connection the kernel completed before it has been taken.
                Err(ref e) if stopped.is_some() && e.kind() == std::io::ErrorKind::WouldBlock => {
                    break;
                }
                Err(ref e) if is_transient_recv_error(e.kind()) => {
                    std::thread::sleep(HEP_ACCEPT_POLL);
                    continue;
                }
                Err(e) => {
                    tracing::error!("HEP accept error: {e}");
                    fatal = Some(anyhow::Error::new(e).context("Fatal HEP socket error"));
                    break;
                }
            };
            let Some(conn) = shared.admit_connection(&sock, peer.ip(), Instant::now()) else {
                continue;
            };

            let conn_tx = tx.clone();
            let tls = tls.clone();
            let shared = &shared;
            scope.spawn(move || {
                serve_hep_connection(sock, &conn, tls, shared, &conn_tx);
                shared.release_place(&conn);
            });
        }
        // Every reader polls this on its read timeout, so the scope's join
        // costs at most one HEP_STREAM_READ_TIMEOUT.
        shared.stop.store(true, Ordering::Relaxed);
    });

    tracing::info!(
        "{}",
        listener_finished_line(bind_addr, shared.received.load(Ordering::Relaxed))
    );
    match fatal {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Complete the TLS handshake on an accepted connection, or give it up.
///
/// Done in the connection's own thread rather than in the accept loop: a peer
/// that opens a socket and then says nothing would otherwise stall every other
/// agent behind it. The budget is [`HEP_TLS_HANDSHAKE_TIMEOUT`], because a
/// stalled handshake still costs a thread.
///
/// # Returns
///
/// The established stream, or `None` — the handshake failed, timed out, or
/// was given up at a stop ([`tls_handshake_given_up`]) — in which case it has
/// already been logged.
///
/// # Side effects
///
/// Reads and writes the socket for as long as the handshake takes; reads the
/// listener's stop flag, the process-wide shutdown flag and the monotonic
/// clock.
fn hep_tls_accept(
    sock: std::net::TcpStream,
    peer: IpAddr,
    cfg: std::sync::Arc<rustls::ServerConfig>,
    shared: &HepStreamShared<'_, '_>,
) -> Option<rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>> {
    let mut conn = match rustls::ServerConnection::new(cfg) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("HEP TLS session for {peer} could not be created: {e}");
            return None;
        }
    };
    let mut sock = sock;
    let deadline = Instant::now() + shared.tls_handshake_timeout;
    let mut stop_seen = None;
    while conn.is_handshaking() {
        if shared.tls_handshake_cut_short(deadline, &mut stop_seen, peer)
            || !tls_handshake_step(&mut conn, &mut sock, peer)
        {
            return None;
        }
    }
    tracing::debug!("HEP TLS session established with {peer}");
    crate::tls_files::unapproved::accepted(Some(peer), &conn);
    Some(rustls::StreamOwned::new(conn, sock))
}

/// Move one round of handshake bytes between `conn` and `sock`.
///
/// # Returns
///
/// `true` when the handshake may continue — bytes moved, or the read timeout
/// ticked while the peer was thinking; `false` when the peer has gone or the
/// handshake failed.
///
/// # Side effects
///
/// Reads and writes the socket; logs a `tracing::debug` line on failure.
#[inline]
fn tls_handshake_step<S: std::io::Read + std::io::Write>(
    conn: &mut rustls::ServerConnection,
    sock: &mut S,
    peer: IpAddr,
) -> bool {
    match conn.complete_io(sock) {
        // No bytes moved and still handshaking: the peer has gone.
        Ok((0, 0)) => false,
        Ok(_) => true,
        // The read timeout ticked while the peer was thinking.
        Err(ref e) if is_transient_recv_error(e.kind()) => true,
        Err(e) => {
            tracing::debug!(
                "HEP TLS handshake with {peer} failed: {}",
                crate::tls_files::describe(&e)
            );
            false
        }
    }
}

/// Serve one accepted stream connection: over TLS when `tls` is set, after
/// the handshake completes, otherwise as plain TCP.
///
/// # Side effects
///
/// Those of [`hep_tls_accept`] and [`serve_hep_stream`].
fn serve_hep_connection(
    sock: std::net::TcpStream,
    conn: &HepConnection,
    tls: Option<std::sync::Arc<rustls::ServerConfig>>,
    shared: &HepStreamShared<'_, '_>,
    tx: &PacketTx,
) {
    let mut sock = sock;
    match tls {
        None => serve_hep_stream(&mut sock, conn, shared, tx),
        Some(cfg) => {
            if let Some(mut stream) = hep_tls_accept(sock, conn.peer, cfg, shared) {
                serve_hep_stream(&mut stream, conn, shared, tx);
            }
        }
    }
}

/// HEP listener: accept HEP packets over the transport the operator named.
///
/// Each received HEP packet is parsed and converted via `hep_to_packet`
/// into a [`Packet`] carrying `pre_parsed` metadata (src/dst addr+port and
/// IP protocol). The parser short-circuits on `pre_parsed`, treating the
/// HEP payload as the transport-layer message bytes directly.
///
/// The listener checks [`signals::shutdown_requested`] each iteration and
/// respects the `count` and `duration` limits from `config`. Source
/// filtering, rate limiting, and receiver-side authentication come from
/// [`HepListenerOpts`] and are identical on every transport — they are one
/// ingest path, not one per socket type.
///
/// # Transports
///
/// `udp` reads datagrams, which carry their own boundaries. `tcp` and `tls`
/// accept connections and read each as HEP v3 packets laid end to end,
/// delimited by the total length in each header; HEP v2
/// declares no total length and therefore cannot travel on a stream at all.
///
/// # Default bind address
///
/// Per design decision D18, the default bind address is `127.0.0.1:9060`.
/// A non-loopback bind is refused unless `opts.auth_key` or a non-empty
/// `opts.allowlist` is configured (SN-01), on every transport: TLS encrypts
/// the path and says nothing about who the peer is, since sipnab asks
/// connecting agents for no certificate of their own.
///
/// # Arguments
///
/// * `bind_addr` — address to bind (host:port; port 0 = ephemeral).
/// * `config` — capture limits (`count` = max packets *received*, counted
///   before allowlist/rate-limit/auth drops; `duration` = max runtime);
///   either being reached stops the listener cleanly.
/// * `tx` — pipeline channel each converted `Packet` is sent to; the loop
///   ends when the receiving side is dropped.
/// * `opts` — transport, TLS material, allowlist, rate limits, and
///   receiver-side auth settings.
/// * `ready_tx` — optional one-shot channel that receives `Ok(())` once the
///   socket is bound (or `Err(reason)` on startup failure), letting the
///   spawning thread await readiness.
///
/// # Returns
///
/// `Ok(())` after a clean stop (shutdown signal, count/duration limit, or
/// receiver dropped).
///
/// # Errors
///
/// Returns an error if the bind policy is violated, the TLS certificate or key
/// cannot be loaded, the socket cannot be bound or configured, or a
/// non-transient socket error occurs.
///
/// # Side effects
///
/// Binds a socket and reads it (blocking, with a 100 ms timeout); for a stream
/// transport spawns one thread per accepted connection; logs
/// startup/limit/drop/idle events via `tracing`; sends readiness on
/// `ready_tx`; forwards accepted packets to `tx` (blocking on channel
/// backpressure); and maintains rate-limiter and HMAC replay-cache state for
/// the life of the listener.
pub fn capture_hep(
    bind_addr: &str,
    config: &CaptureConfig,
    tx: PacketTx,
    opts: &HepListenerOpts<'_>,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
) -> Result<()> {
    serve_hep(
        bind_addr,
        HepSocketSource::Address,
        config,
        tx,
        opts,
        ready_tx,
        HEP_TLS_HANDSHAKE_TIMEOUT,
    )
}

/// Where the listener's socket comes from.
///
/// An operator's listener always binds its address. A test hands in a socket
/// it already holds: binding a port, reading the number, closing it and
/// asking the listener to bind the number again leaves a gap in which any
/// parallel test can take the port, and CI's coverage run lost that race
/// ("Address already in use", PORT-RACE-HEP).
enum HepSocketSource {
    /// Bind the listen address given alongside.
    Address,
    /// A TCP listener the caller already bound (TCP and TLS transports).
    #[cfg(test)]
    Tcp(std::net::TcpListener),
    /// A UDP socket the caller already bound (UDP transport).
    #[cfg(test)]
    Udp(UdpSocket),
}

/// [`capture_hep`] on a socket the caller already bound, so the port is never
/// released between choosing it and serving it. The bind policy and every
/// log line see the socket's own address.
///
/// # Errors
///
/// As [`capture_hep`], plus a socket whose address cannot be read or whose
/// kind does not match `opts.transport`.
#[cfg(test)]
fn capture_hep_on(
    socket: HepSocketSource,
    config: &CaptureConfig,
    tx: PacketTx,
    opts: &HepListenerOpts<'_>,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    tls_handshake_timeout: Duration,
) -> Result<()> {
    let addr = match &socket {
        HepSocketSource::Address => Err(anyhow::anyhow!("capture_hep_on needs a bound socket")),
        HepSocketSource::Tcp(l) => l.local_addr().context("read the listener's address"),
        HepSocketSource::Udp(u) => u.local_addr().context("read the socket's address"),
    };
    let addr = match addr {
        Ok(a) => a.to_string(),
        Err(e) => {
            if let Some(ready) = ready_tx {
                let _ = ready.send(Err(format!("{e:#}")));
            }
            return Err(e);
        }
    };
    serve_hep(
        &addr,
        socket,
        config,
        tx,
        opts,
        ready_tx,
        tls_handshake_timeout,
    )
}

/// The body of [`capture_hep`], with the socket's source made explicit.
///
/// # Errors
///
/// As [`capture_hep`].
fn serve_hep(
    bind_addr: &str,
    source: HepSocketSource,
    config: &CaptureConfig,
    tx: PacketTx,
    opts: &HepListenerOpts<'_>,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    tls_handshake_timeout: Duration,
) -> Result<()> {
    let tls = match hep_listener_preflight(bind_addr, opts) {
        Ok(tls) => tls,
        Err(e) => return startup_failed(ready_tx, e),
    };
    log_hep_admission_policy(opts);
    warn_on_unverified_bind(bind_addr, opts);

    // One roster per listener, hung on the capture meter every surface already
    // holds, so `--hep-senders`, REST, MCP and the TUI all read this one.
    let roster = listener_roster(opts, Instant::now(), Utc::now());
    if !tx.meter().attach_hep_roster(roster.clone()) {
        tracing::debug!(
            "HEP listener on {bind_addr}: this capture channel already carries a sender \
             roster, so this listener's is not the one its surfaces report"
        );
    }

    let start = HepListenerStart {
        bind_addr,
        source,
        config,
        opts,
        roster,
        ready_tx,
        tls_handshake_timeout,
    };
    match opts.transport {
        HepTransport::Udp => capture_hep_udp(start, tx),
        HepTransport::Tcp | HepTransport::Tls => capture_hep_stream(start, tx, tls),
    }
}

/// What a HEP listener of either transport starts with, once the preflight
/// has passed: where it listens, its limits and policy, the sender roster its
/// surfaces read, and who awaits its readiness.
struct HepListenerStart<'a, 'o> {
    /// The listen address as the operator gave it, for binding and log lines.
    bind_addr: &'a str,
    /// Where the socket comes from: bound here, or handed in by a test.
    source: HepSocketSource,
    /// The capture limits (`--count`, `--duration`).
    config: &'a CaptureConfig,
    /// Allowlist, rate limits and receiver-side authentication.
    opts: &'a HepListenerOpts<'o>,
    /// The listener's sender roster.
    roster: HepRoster,
    /// Receives `Ok(())` once the socket is bound, or the startup failure.
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    /// How long a TLS peer has to finish its handshake before no stop has
    /// been seen: [`HEP_TLS_HANDSHAKE_TIMEOUT`] from [`capture_hep`]. Not in
    /// the public [`HepListenerOpts`]: only a test sets another (an hour, so
    /// a handshake given up at a stop is told from one given up at this
    /// deadline by the outcome alone).
    tls_handshake_timeout: Duration,
}

/// The checks a HEP listener makes before it touches a socket.
///
/// # Returns
///
/// The TLS configuration a `tls` listener serves, or `None` for any other
/// transport.
///
/// # Errors
///
/// The bind policy refuses the address, or the TLS certificate or key cannot
/// be loaded.
///
/// # Side effects
///
/// For a `tls` listener, reads and stats the certificate and key files.
fn hep_listener_preflight(
    bind_addr: &str,
    opts: &HepListenerOpts<'_>,
) -> Result<Option<std::sync::Arc<rustls::ServerConfig>>> {
    // Fail closed on an unguarded non-loopback bind before touching the
    // socket (SN-01, D18): a routable HEP listener must be constrained by a
    // shared secret or a source allowlist. Ahead of the transport split
    // because it is a property of the ADDRESS, and a TLS listener earns no
    // exemption — encrypting the path says nothing about who is on it.
    enforce_hep_bind_policy(bind_addr, opts.auth_key.is_some(), opts.allowlist.len())
        .map_err(|reason| anyhow::anyhow!(reason))?;

    // Before the bind, so a certificate sipnab cannot read ends the run while
    // the operator is still looking at the terminal.
    match opts.transport {
        HepTransport::Tls => hep_tls_server_config(opts.tls_cert, opts.tls_key).map(Some),
        _ => Ok(None),
    }
}

/// Report a listener startup failure to whoever awaits readiness on
/// `ready_tx`, then return it.
///
/// # Errors
///
/// Always: `e`, unchanged.
///
/// # Side effects
///
/// Sends `Err` with `e` rendered in full (`{e:#}`) on `ready_tx`, if set.
fn startup_failed<T>(
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    e: anyhow::Error,
) -> Result<T> {
    if let Some(ready) = ready_tx {
        let _ = ready.send(Err(format!("{e:#}")));
    }
    Err(e)
}

/// Log which source allowlist and rate limits a listener applies.
fn log_hep_admission_policy(opts: &HepListenerOpts<'_>) {
    if !opts.allowlist.is_empty() {
        tracing::info!(
            "HEP allowlist active: {} CIDR range(s)",
            opts.allowlist.len()
        );
    }
    tracing::info!(
        "{}",
        describe_hep_limiters(opts.rate_limit, opts.per_peer_rate_limit)
    );
}

/// Log how far the listener can trust who is sending to it: whether its
/// address could be classified as loopback, and whether packets must carry a
/// key.
fn warn_on_unverified_bind(bind_addr: &str, opts: &HepListenerOpts<'_>) {
    // Loopback classification is purely syntactic (no DNS in a security
    // check), so a hostname bind cannot be verified as loopback and is
    // treated as routable. enforce_hep_bind_policy already fail-closes it
    // when no auth or allowlist is set; when it is allowed, warn and suggest a
    // literal so the operator knows the loopback shortcut did not apply.
    // The class comes from the function the policy reads, so the two cannot
    // disagree about what the value is. A value that is not an address does
    // not reach here: the preflight refused it.
    let class = classify_hep_bind(bind_addr);
    if class == HepBindClass::Hostname {
        tracing::warn!(
            "HEP listen address '{bind_addr}' is not a literal IP; sipnab does not resolve \
             it to decide loopback vs routable (a DNS lookup in a security check could block \
             or be spoofed) and treats it as non-loopback. Use a literal such as \
             127.0.0.1:PORT or 0.0.0.0:PORT."
        );
    }
    log_hep_authentication(bind_addr, class, opts);
}

/// Log whether packets must carry a key, and warn when none is required
/// off loopback or when the key crosses the network in clear text.
fn log_hep_authentication(bind_addr: &str, class: HepBindClass, opts: &HepListenerOpts<'_>) {
    if opts.auth_key.is_some() {
        tracing::info!("HEP receiver authentication active: packets must carry a matching key");
        if let Some(warning) =
            plain_secret_warning(bind_addr, class, opts.auth_mode, opts.transport)
        {
            tracing::warn!("{warning}");
        }
    } else if class != HepBindClass::Loopback {
        tracing::warn!(
            "HEP listener on {bind_addr} is non-loopback and unauthenticated — the inner \
             src/dst addresses a sender asserts are trusted verbatim; prefer --hep-auth."
        );
    }
}

/// The warning for a keyed listener whose shared secret crosses the network
/// in clear text, or `None` when it does not.
///
/// In `plain` mode each packet carries the secret itself, so on a
/// non-loopback bind anyone on the path can read it and replay it; nothing
/// stops a replay. TLS hides the secret on the wire, and `hmac` mode sends a
/// per-packet token instead, so neither warns. The listener still starts:
/// Kamailio's `siptrace` speaks only `plain`.
///
/// Takes the mode and the transport, never the secret, so nothing derived
/// from the secret reaches the log.
fn plain_secret_warning(
    bind_addr: &str,
    class: HepBindClass,
    mode: HepAuthMode,
    transport: HepTransport,
) -> Option<String> {
    let in_clear = mode == HepAuthMode::Plain
        && transport != HepTransport::Tls
        && class != HepBindClass::Loopback;
    in_clear.then(|| {
        format!(
            "HEP listener on {bind_addr} is non-loopback and takes --hep-auth-mode plain \
             without TLS: each packet carries the shared secret in clear text, so anyone on \
             the path can read it and replay packets. Use --hep-auth-mode hmac when the \
             sender is sipnab, --hep-listen-transport tls, or keep the HEP path on a \
             network you trust."
        )
    })
}

/// Bind the UDP socket a datagram listener reads, with the read timeout that
/// lets it poll for shutdown.
///
/// # Errors
///
/// The address cannot be bound, the read timeout cannot be set, or (in
/// tests) the socket handed in is a TCP listener.
fn bind_hep_udp(bind_addr: &str, source: HepSocketSource) -> Result<UdpSocket> {
    let socket = match source {
        HepSocketSource::Address => UdpSocket::bind(bind_addr)
            .with_context(|| format!("Failed to bind HEP listener on '{bind_addr}'")),
        #[cfg(test)]
        HepSocketSource::Udp(u) => Ok(u),
        #[cfg(test)]
        HepSocketSource::Tcp(_) => Err(anyhow::anyhow!(
            "a TCP listener was handed to the UDP listener"
        )),
    }?;
    // 100ms timeout so we can check shutdown_requested() frequently
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .context("Failed to set socket read timeout")?;
    Ok(socket)
}

/// The datagram half of [`capture_hep`]: bind a UDP socket and read it.
///
/// Every datagram carries its own boundary, so there is no framing here — the
/// bytes off one `recv_from` are one HEP packet, handed straight to
/// [`HepIngest::admit`]. The policy checks, the readiness signal and the
/// startup logging all happen in [`capture_hep`] before this is reached.
///
/// # Errors
///
/// The socket cannot be bound or configured, or a non-transient receive error
/// occurs.
///
/// # Side effects
///
/// Binds and reads a UDP socket (blocking, with a 100 ms read timeout); sends
/// readiness on `ready_tx`; forwards accepted packets to `tx`, blocking on
/// channel backpressure.
fn capture_hep_udp(start: HepListenerStart<'_, '_>, tx: PacketTx) -> Result<()> {
    let HepListenerStart {
        bind_addr,
        source,
        config,
        opts,
        roster,
        ready_tx,
        tls_handshake_timeout: _,
    } = start;
    let socket = match bind_hep_udp(bind_addr, source) {
        Ok(s) => s,
        Err(e) => return startup_failed(ready_tx, e),
    };

    crate::privilege::shed_thread_capabilities_or_warn("HEP listener");
    // Signal that the HEP socket is bound and ready.
    if let Some(ready) = ready_tx {
        let _ = ready.send(Ok(()));
    }

    let start = Instant::now();
    let mut count: u64 = 0;
    let mut buf = vec![0u8; 65535];
    let mut ingest = HepIngest::new(opts, roster);

    // Log the actual bound address: with port 0 the OS assigns an ephemeral
    // port, so logging the configured text would print ":0" (mirrors the REST
    // API). Every line logged from here on names it, and the configured name
    // is shadowed so no later line can reach it (TH-SMALL-DRIFT).
    let actual_addr = bound_addr_text(socket.local_addr(), bind_addr);
    let bind_addr = actual_addr.as_str();
    tracing::info!("HEP listener started on {bind_addr}");

    // When a stopped listener has to be done with what its socket still holds.
    let mut drain_until: Option<Instant> = None;
    loop {
        if drain_until.is_none()
            && let Some(stop) = listener_stop(config, count, start)
        {
            stop.log();
            if matches!(stop, ListenerStop::Count(_)) || !stop_receiving(&socket) {
                break;
            }
            drain_until = Some(Instant::now() + HEP_STREAM_DRAIN_BUDGET);
        }
        if drain_until.is_some_and(|by| Instant::now() >= by)
            || count_limit_reached(config, count).is_some()
            || tx.finish_requested()
        {
            break;
        }

        // Polled on EVERY pass, not only when a read times out. A sender whose
        // refused packets arrive faster than the read timeout would otherwise
        // starve the check, and the warning it exists to raise is exactly the
        // one that sender needs.
        log_sweep(ingest.sweep(Instant::now()), bind_addr, true);

        let Some((n, peer)) = recv_datagram(&socket, &mut buf)? else {
            if drain_until.is_some() {
                break;
            }
            continue;
        };

        // Count every datagram received off the socket, not only those
        // ultimately forwarded to the pipeline: `--count N` means "stop after
        // receiving N packets", so a run whose packets are dropped by the
        // allowlist, rate limiter, parser, or auth still makes progress
        // toward the limit rather than appearing to stall.
        count += 1;

        // The DATAGRAM, not the payload, reaches `admit`: in Hmac mode the
        // token authenticates every byte that arrived on this socket, so the
        // src/dst chunks are inside the signature rather than beside it.
        let received = ingest.receive(&buf[..n], peer.ip(), Instant::now());
        if forward_received(received, bind_addr, &tx).is_break() {
            break;
        }
    }

    tracing::info!("{}", listener_finished_line(bind_addr, count));
    Ok(())
}

// ── Deliberate export: a destination the operator named ──────────────
//
// `--hep-send` is the one place sipnab originates traffic outside the
// scanner-kill path, and it is a *different* question from the one
// [`crate::security::transmit_guard::TransmitPermit`] answers.
//
// The kill path aims at an address read out of a packet. On a capture file
// those addresses are historical third parties who never asked to hear from
// this tool, so that path is refused offline and there is no flag to reopen
// it. `--hep-send` aims at a collector the operator typed on the command
// line — their own infrastructure, chosen deliberately — so refusing it on a
// file would break replaying an archived capture into a Homer instance, a
// real workflow. It stays allowed.
//
// What it still owes the operator is a type that says which of those two
// things it is, and a sentence saying what will happen. `HepExportPermit`
// is the type. [`file_export_notice`] is the sentence.
//
// See `docs/design/outbound-transmit-capability.md` for the shape these
// follow, in particular why the two permits must never be interconvertible.

// ── HEP over a stream: the pieces TCP and TLS share ──────────────────

use super::hep_delivery::{DeliveryOpts, HepDelivery, HepLink, SinkFailure};
use super::hep_export::ExportFailure;
use std::net::TcpStream;

/// TLS handshake budget for one HEP connection, either direction.
///
/// A peer that opens a connection and then says nothing would otherwise hold a
/// listener thread for as long as it liked, and a sender would block startup on
/// a collector that answers the TCP SYN and nothing else.
const HEP_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The name a collector's certificate is checked against: the host the
/// operator dialed, without the port.
///
/// Whatever they wrote is what gets verified. A name is offered as a name, so
/// the certificate's SAN must match it; a bare address is offered as an
/// address, which is what a certificate for an IP must carry. Deriving this
/// from anything else — a reverse lookup, the address the name resolved to —
/// is how a client ends up validating a name nobody asked for.
///
/// # Arguments
///
/// * `target` — the `--hep-send` value, `host:port` as the operator wrote it.
///
/// # Returns
///
/// The host part, with a bracketed IPv6 literal unwrapped; `None` when
/// `target` carries no numeric port, since then the colon was not a host/port
/// separator and there is nothing to trust.
fn server_name_of(target: &str) -> Option<String> {
    let (host, port) = target.rsplit_once(':')?;
    if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
    )
}

/// The roots a collector's certificate is checked against.
///
/// With `--hep-tls-ca` named, ONLY that file. A private collector's issuer is
/// the whole trust store, and quietly adding the host's public roots beside
/// it would widen what this sender accepts far past what the operator asked
/// for. A path that cannot be read, or that holds no certificate, is an error
/// rather than an empty store.
///
/// With `--hep-tls-extra-ca` named, the host's CA bundle AND that file. This
/// is the explicit, separate choice for an operator whose collector's private
/// issuer should be trusted in addition to the public roots; it never comes
/// about by default. The file must hold at least one certificate, and the
/// host must have a bundle to add it to.
///
/// With neither, the host's CA bundle ([`crate::tls_files::host_ca_bundle`]). Individual
/// certificates a system bundle carries that rustls declines are skipped,
/// because one unsupported root in a 140-certificate bundle must not take the
/// other 139 with it; a bundle from which nothing at all loads is an error.
///
/// # Arguments
///
/// * `ca` — the `--hep-tls-ca` path.
/// * `extra` — the `--hep-tls-extra-ca` path.
///
/// # Errors
///
/// Both options named; a named file that cannot be read or holds no
/// certificate; or no host bundle where one is needed, in which case the
/// message names `--hep-tls-ca` as the way out.
///
/// # Side effects
///
/// Reads `$SSL_CERT_FILE` and stats the candidate bundle paths, then reads
/// the files that apply.
fn hep_tls_roots(
    ca: Option<&std::path::Path>,
    extra: Option<&std::path::Path>,
) -> Result<rustls::RootCertStore> {
    hep_tls_roots_from(ca, extra, crate::tls_files::host_ca_bundle().as_deref())
}

/// The HEP sender's TLS client configuration (`--hep-send-transport tls`),
/// trusting `roots`: the shared provider, so the sender offers and prefers
/// X25519MLKEM768 as every other sipnab TLS client does.
///
/// # Errors
///
/// The provider supports no protocol version rustls considers safe.
fn hep_tls_client_config(
    roots: rustls::RootCertStore,
) -> Result<std::sync::Arc<rustls::ClientConfig>> {
    Ok(std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(crate::tls_files::provider())
            .with_safe_default_protocol_versions()
            .context("HEP TLS sender: no usable protocol versions")?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// [`hep_tls_roots`] with the host's bundle passed in, so the rule can be
/// driven with any bundle (or none) rather than the one this machine has.
///
/// # Arguments
///
/// * `ca` — the `--hep-tls-ca` path: the whole store.
/// * `extra` — the `--hep-tls-extra-ca` path: added to `host_bundle`.
/// * `host_bundle` — the host's CA bundle, if it has one.
///
/// # Errors
///
/// As [`hep_tls_roots`].
fn hep_tls_roots_from(
    ca: Option<&std::path::Path>,
    extra: Option<&std::path::Path>,
    host_bundle: Option<&std::path::Path>,
) -> Result<rustls::RootCertStore> {
    crate::tls_files::trust_roots(ca, extra, host_bundle, &HEP_TRUST)
}

/// What the HEP sender's trust refusals call its settings and its peer.
const HEP_TRUST: crate::tls_files::TrustNames<'static> = crate::tls_files::TrustNames {
    ca: "--hep-tls-ca",
    extra: "--hep-tls-extra-ca",
    issuer: "the collector's issuer",
};

/// The flag an operator types to ask for the HEP export, quoted verbatim in
/// [`file_export_notice`] so the message names what they wrote.
pub const HEP_SEND_FLAG: &str = "--hep-send";
/// Re-exported from the module it moved to when a second capability needed it.
pub use crate::security::operator_destination::OperatorDestination;

/// Proof that the operator, in this run, named the destination sipnab is
/// about to originate traffic at.
///
/// Constructible only by [`Self::for_destination`], which needs an
/// [`OperatorDestination`], which in turn cannot be built from anything the
/// capture supplied. The private unit field is what makes that the only route.
///
/// **This is not a [`crate::security::transmit_guard::TransmitPermit`] and
/// never converts into one, in either direction.** That permit proves the run
/// watches a live source and licenses answering an address read out of it.
/// This one proves an operator named a destination and licenses nothing about
/// the capture's contents beyond exporting them where they asked. Collapsing
/// the two would silently let a capture-derived address become an export
/// target, with no compile error to mark the loss.
#[derive(Debug, Clone, Copy)]
pub struct HepExportPermit(());

impl HepExportPermit {
    /// Grant the export because `destination` came from the operator.
    ///
    /// There is no failing case: the proof is the argument's *type*, not any
    /// check performed here. Holding an [`OperatorDestination`] already means
    /// the address came through a flag or a config file rather than out of a
    /// packet.
    pub fn for_destination(destination: &OperatorDestination) -> Self {
        // Bound to the destination by construction; nothing further to inspect.
        let _ = destination;
        Self(())
    }
}

/// How many capture file names the export notice lists before summarizing the
/// rest. Enough to recognize the input at a glance, few enough that a
/// `tcpdump -C -W` ring of forty files does not bury the sentence that matters.
const NOTICE_MAX_NAMED_FILES: usize = 3;

/// What an operator must be told when `--hep-send` is pointed at a run that is
/// reading capture FILES: that the contents of those files are what leaves.
///
/// `sipnab -I customer.pcap --hep-send collector:9060` used to log a single
/// line naming the socket — "HEP sender targeting …" — which describes the
/// plumbing, not the consequence. An engineer smoke-testing a HEP pipeline
/// against a customer capture has no reason to read that as "every SIP message
/// in this file is about to leave the machine", and the flag's name says
/// nothing about files. The export is legitimate. The silence was not.
///
/// Deliberately *not* a refusal. The destination is the operator's own, they
/// typed it, and replaying an archive into a collector is a supported
/// workflow — see the module comment above [`OperatorDestination`].
///
/// # Arguments
///
/// * `destination` — the collector the operator named, quoted with its flag.
/// * `paths` — the capture files this run reads, in read order.
///
/// # Returns
///
/// The message to log before the first packet is read. Returns `None` when
/// `paths` is empty, which means the run is not reading files and has nothing
/// to announce.
pub fn file_export_notice(
    destination: &OperatorDestination,
    paths: &[std::path::PathBuf],
) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let named: Vec<String> = paths
        .iter()
        .take(NOTICE_MAX_NAMED_FILES)
        .map(|p| {
            // A member of an archive is named by its label, not by the file
            // it was extracted to.
            let shown = crate::capture::archive::source_name(p);
            std::path::Path::new(&shown)
                .file_name()
                .map_or_else(|| shown.clone(), |n| n.to_string_lossy().into_owned())
        })
        .collect();
    let listed = named.join(", ");
    let remainder = paths.len().saturating_sub(named.len());
    let files = if paths.len() == 1 {
        format!("a capture FILE ({listed})")
    } else if remainder == 0 {
        format!("{} capture FILES ({listed})", paths.len())
    } else {
        format!(
            "{} capture FILES ({listed}, and {remainder} more)",
            paths.len()
        )
    };
    Some(format!(
        "{} {} forwards every SIP message this run reads, and the RTCP reports \
         of the calls in it, to that address, and this run is reading {files}. \
         The signaling in those captures leaves this machine: request lines, \
         headers, URIs, and any message bodies they hold. The RTCP carries the \
         media quality summary alongside it — SSRCs, loss, jitter, the \
         endpoints reporting them and the Call-ID they belong to — but not the \
         audio, which is never forwarded. sipnab redacts nothing. \
         Point {} at a collector you control, or drop it to analyze the \
         captures without forwarding them.",
        destination.flag(),
        destination.as_str(),
        destination.flag(),
    ))
}

// ── HEP sender ───────────────────────────────────────────────────────

/// HEP v3 sender: encapsulates SIP messages as HEP v3 and sends via UDP.
///
/// Create one `HepSender` per destination. Each [`send`](HepSender::send)
/// call builds a HEP v3 packet and transmits it over UDP.
///
/// Every sender carries a [`HepExportPermit`], minted at construction from the
/// [`OperatorDestination`] it targets, and the only function that touches the
/// socket takes that permit. So the export is inside the permit system rather
/// than beside it: an auditor asking "what can put a packet on the network"
/// finds two permits, not one, and neither is reachable without proving
/// something first.
pub struct HepSender {
    /// Where finished packets go: the queue in front of the delivery thread
    /// that owns the connection. The packet path only ever pushes; the
    /// thread writes, reconnects and replays. See `capture::hep_delivery`.
    delivery: HepDelivery,
    /// The local address the first connection bound, kept because a stream
    /// link rebuilds its connection and the original socket is not there to
    /// ask.
    local_addr: std::net::SocketAddr,
    /// Which transport the link speaks, for the startup log line.
    transport: HepTransport,
    /// Bound on each dial and write; also sets how long the end of a run
    /// waits for an unreachable collector.
    timeout: Duration,
    /// Capture agent ID included in every HEP packet.
    capture_id: u32,
    /// Optional Homer authenticate key (0x000e chunk) added to every packet.
    auth_key: Option<String>,
    /// How the auth key is presented: verbatim (`Plain`) or as a per-message
    /// HMAC token (`Hmac`).
    auth_mode: HepAuthMode,
    /// Per-sender salt for HMAC-token nonces, mixing time and PID so nonces
    /// do not collide across senders or restarts. The nonce need only be
    /// unique (replay protection), not unpredictable — the HMAC provides
    /// unforgeability — so a salt+counter is sufficient and needs no RNG dep.
    nonce_salt: u64,
    /// Monotonic per-message counter forming the low half of each nonce.
    nonce_counter: std::sync::atomic::AtomicU64,
    /// What this exporter has delivered and what failed, by kind. Shared with
    /// the runtime collector and the metrics exposition through the capture
    /// meter.
    counters: super::hep_export::HepExportCounters,
    /// Proof that the operator named this destination, minted once at
    /// construction and required by [`Self::transmit`]. Held rather than
    /// passed in from outside for the same reason the scanner-kill worker
    /// holds its `TransmitPermit` in a field: the permit is a property of the
    /// thing that was built, and nothing can build this one without it.
    permit: HepExportPermit,
}

use crate::cli::{DEFAULT_HEP_SEND_QUEUE_MIB, DEFAULT_HEP_SEND_TIMEOUT};

/// The first retry delay after a failed delivery attempt; it doubles per
/// consecutive failure up to [`HEP_SEND_BACKOFF_CAP`].
const HEP_SEND_BACKOFF_FIRST: Duration = Duration::from_millis(100);

/// The longest a sender waits between attempts on an unreachable collector,
/// and so the longest after it comes back before the replay starts.
const HEP_SEND_BACKOFF_CAP: Duration = Duration::from_secs(5);

/// Everything a [`HepSender`] needs beyond the destination itself.
///
/// A struct rather than five positional arguments: `transport` and `tls_ca`
/// arrived together and would otherwise have made a seven-argument
/// constructor whose `None`s a reader has to count.
#[derive(Debug, Clone)]
pub struct HepSenderOpts<'a> {
    /// Capture agent id stamped into every packet (`--hep-id`).
    pub capture_id: u32,
    /// Optional shared secret for the `0x000e` chunk.
    pub auth_key: Option<String>,
    /// How the secret is presented (`Plain` or `Hmac`).
    pub auth_mode: HepAuthMode,
    /// Which transport carries the feed (`--hep-send-transport`).
    pub transport: HepTransport,
    /// Certificate authority the collector is verified against under
    /// [`HepTransport::Tls`] (`--hep-tls-ca`), REPLACING the host's bundle;
    /// `None` uses the host's bundle.
    pub tls_ca: Option<&'a std::path::Path>,
    /// Certificate authority trusted IN ADDITION to the host's bundle under
    /// [`HepTransport::Tls`] (`--hep-tls-extra-ca`). Exclusive with `tls_ca`.
    pub tls_extra_ca: Option<&'a std::path::Path>,
    /// Packet bytes queued while the collector is unreachable before the
    /// oldest is dropped (`--hep-send-queue`).
    pub queue_bytes: usize,
    /// Bound on each TCP dial and write (`--hep-send-timeout`).
    pub timeout: Duration,
}

impl Default for HepSenderOpts<'_> {
    fn default() -> Self {
        Self {
            capture_id: 0,
            auth_key: None,
            auth_mode: HepAuthMode::default(),
            transport: HepTransport::default(),
            tls_ca: None,
            tls_extra_ca: None,
            queue_bytes: DEFAULT_HEP_SEND_QUEUE_MIB << 20,
            timeout: DEFAULT_HEP_SEND_TIMEOUT,
        }
    }
}

/// Whether the collector has closed or reset this connection, asked without
/// waiting and without consuming anything.
///
/// A collector that stops closes its sockets: a FIN, or an RST if data was
/// unread. A write into such a connection still succeeds locally -- the bytes
/// are buffered and the error only comes back with the peer's RST -- so the
/// packet that discovers the break would be lost. Asking first turns the
/// common case, a collector stopped and restarted, into a reconnect that
/// loses nothing. A collector that vanishes without closing (power, network)
/// sends nothing to find, and is out of reach of this check.
///
/// # Returns
///
/// True on a pending end of stream or a pending error; false when the
/// connection is quiet, or carries data waiting to be read (a TLS collector
/// may send a session ticket, which is not a close).
#[cfg(unix)]
fn peer_closed(sock: &TcpStream) -> bool {
    let mut byte = [std::mem::MaybeUninit::uninit()];
    let peek = libc::MSG_PEEK | libc::MSG_DONTWAIT;
    match socket2::SockRef::from(sock).recv_with_flags(&mut byte, peek) {
        Ok(n) => n == 0,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ),
    }
}

/// Elsewhere the check is not made, and a stopped collector costs the packet
/// that discovers it.
#[cfg(not(unix))]
fn peer_closed(_sock: &TcpStream) -> bool {
    false
}

/// Dial `dest` within `timeout`, and bound every later write by the same
/// timeout so a collector that stops reading fails the write rather than
/// holding the delivery thread for the kernel's retransmission timeout.
///
/// A connect that runs out of time is a `connect` failure, as a refused one
/// is.
fn dial_tcp(
    dest: std::net::SocketAddr,
    timeout: Duration,
) -> std::result::Result<TcpStream, SinkFailure> {
    let connect = |e| SinkFailure::at(ExportFailure::Connect, e);
    let s = TcpStream::connect_timeout(&dest, timeout).map_err(connect)?;
    s.set_nodelay(true).map_err(connect)?;
    s.set_write_timeout(Some(timeout)).map_err(connect)?;
    Ok(s)
}

/// A TCP collector: whole HEP packets laid end to end on one connection,
/// rebuilt by the delivery thread when it breaks.
///
/// `TCP_NODELAY` is set because these are small packets whose whole value is
/// timeliness; Nagle would hold a SIP message back waiting for company.
struct TcpLink {
    /// The resolved collector address.
    dest: std::net::SocketAddr,
    /// Bound on the dial and on every write.
    timeout: Duration,
    /// The live connection, if any.
    conn: Option<TcpStream>,
}

impl HepLink for TcpLink {
    fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    fn connect(&mut self) -> std::result::Result<(), SinkFailure> {
        self.conn = Some(dial_tcp(self.dest, self.timeout)?);
        Ok(())
    }

    fn send(&mut self, pkt: &[u8]) -> std::result::Result<(), SinkFailure> {
        use std::io::Write;
        let write = |e| SinkFailure::at(ExportFailure::Write, e);
        let Some(s) = self.conn.as_mut() else {
            return Err(write(std::io::ErrorKind::NotConnected.into()));
        };
        let r = if peer_closed(s) {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "the collector closed the connection",
            ))
        } else {
            s.write_all(pkt)
        };
        r.map_err(|e| {
            self.conn = None;
            write(e)
        })
    }

    fn abort_handle(&self) -> Option<TcpStream> {
        self.conn.as_ref().and_then(|s| s.try_clone().ok())
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.conn
            .as_ref()
            .ok_or(std::io::ErrorKind::NotConnected)?
            .local_addr()
    }
}

/// A TLS collector: [`TcpLink`] with a verified session on top.
///
/// The handshake completes inside [`HepLink::connect`] rather than on the
/// first write. rustls is lazy by default: without this the connection
/// "succeeds" and the first SIP message is what discovers the certificate
/// was never acceptable.
struct TlsLink {
    /// The resolved collector address.
    dest: std::net::SocketAddr,
    /// Bound on the dial and on every write. The handshake has its own,
    /// [`HEP_TLS_HANDSHAKE_TIMEOUT`].
    timeout: Duration,
    /// Roots and protocol versions, shared by every session.
    config: std::sync::Arc<rustls::ClientConfig>,
    /// The name the certificate must carry, from [`server_name_of`].
    name: rustls::pki_types::ServerName<'static>,
    /// The live session, if any.
    conn: Option<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>,
}

impl HepLink for TlsLink {
    fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    /// Connect and complete the handshake, naming which of the two failed:
    /// the TCP connection is `Connect`, everything after it `TlsHandshake`.
    fn connect(&mut self) -> std::result::Result<(), SinkFailure> {
        let handshake = |e| SinkFailure::at(ExportFailure::TlsHandshake, e);
        let mut sock = dial_tcp(self.dest, self.timeout)?;
        sock.set_read_timeout(Some(HEP_TLS_HANDSHAKE_TIMEOUT))
            .map_err(handshake)?;
        sock.set_write_timeout(Some(HEP_TLS_HANDSHAKE_TIMEOUT))
            .map_err(handshake)?;
        let mut conn = rustls::ClientConnection::new(self.config.clone(), self.name.clone())
            .map_err(|e| handshake(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock)
                .map_err(|e| handshake(crate::tls_files::explain_io(e)))?;
        }
        crate::tls_files::unapproved::connected(&self.name, &conn);
        sock.set_read_timeout(None).map_err(handshake)?;
        sock.set_write_timeout(Some(self.timeout))
            .map_err(handshake)?;
        self.conn = Some(rustls::StreamOwned::new(conn, sock));
        Ok(())
    }

    fn send(&mut self, pkt: &[u8]) -> std::result::Result<(), SinkFailure> {
        use std::io::Write;
        let write = |e| SinkFailure::at(ExportFailure::Write, e);
        let Some(s) = self.conn.as_mut() else {
            return Err(write(std::io::ErrorKind::NotConnected.into()));
        };
        let r = if peer_closed(&s.sock) {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "the collector closed the connection",
            ))
        } else {
            s.write_all(pkt).and_then(|()| s.flush())
        };
        r.map_err(|e| {
            self.conn = None;
            write(e)
        })
    }

    fn abort_handle(&self) -> Option<TcpStream> {
        self.conn.as_ref().and_then(|s| s.sock.try_clone().ok())
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.conn
            .as_ref()
            .ok_or(std::io::ErrorKind::NotConnected)?
            .sock
            .local_addr()
    }
}

/// A UDP collector: one unconnected socket that addresses each datagram with
/// `send_to`.
///
/// Unconnected on purpose. On a connected UDP socket the kernel reports an
/// ICMP port-unreachable on the NEXT send, which then fails with
/// `ECONNREFUSED`; an unconnected socket is not told, so a collector that is
/// down produces no failure here at all. The delivery thread therefore never
/// sees a UDP outage, and has nothing to hold or replay over UDP: an outage
/// that must be survived is what TCP or TLS are for.
struct UdpLink {
    /// The bound, unconnected socket.
    socket: UdpSocket,
    /// The resolved collector address every datagram is sent to.
    dest: std::net::SocketAddr,
}

impl HepLink for UdpLink {
    fn is_connected(&self) -> bool {
        true
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.socket.local_addr()
    }

    fn connect(&mut self) -> std::result::Result<(), SinkFailure> {
        Ok(())
    }

    fn send(&mut self, pkt: &[u8]) -> std::result::Result<(), SinkFailure> {
        self.socket
            .send_to(pkt, self.dest)
            .map(|_| ())
            .map_err(|e| SinkFailure::at(ExportFailure::Write, e))
    }
}

impl HepSender {
    /// Create a new HEP sender targeting `dest_addr` (e.g., `"10.0.0.50:9060"`)
    /// over UDP.
    ///
    /// The narrow entry point: `dest_addr` is the raw value of the operator's
    /// `--hep-send` argument, wrapped here into an [`OperatorDestination`], and
    /// the transport is the default one. Anything that has a
    /// [`HepSenderOpts`] to offer — anything that can be asked for TCP or TLS
    /// — calls [`Self::for_destination`] directly.
    ///
    /// # Arguments
    ///
    /// * `dest_addr` — destination HEP collector address (host:port), **as the
    ///   operator supplied it**. Never an address formatted out of captured
    ///   traffic.
    /// * `capture_id` — capture agent ID stamped into every packet.
    /// * `auth_key` — optional shared secret for the `0x000e` chunk.
    /// * `auth_mode` — how the secret is presented (`Plain` or `Hmac`).
    ///
    /// # Errors
    ///
    /// Returns an error if the destination cannot be resolved or the socket
    /// cannot be created or connected.
    ///
    /// # Side effects
    ///
    /// Those of [`Self::for_destination`].
    pub fn new(
        dest_addr: &str,
        capture_id: u32,
        auth_key: Option<String>,
        auth_mode: HepAuthMode,
    ) -> Result<Self> {
        Self::for_destination(
            &OperatorDestination::from_cli_flag(HEP_SEND_FLAG, dest_addr),
            HepSenderOpts {
                capture_id,
                auth_key,
                auth_mode,
                transport: HepTransport::Udp,
                ..HepSenderOpts::default()
            },
        )
    }

    /// Create a HEP sender for a destination the operator named.
    ///
    /// Builds the link `opts.transport` asks for, mints the
    /// [`HepExportPermit`] the delivery thread is started with, and starts
    /// that thread. Taking an [`OperatorDestination`] rather than a bare
    /// address is what stops a future call site exporting to something it
    /// read out of a packet.
    ///
    /// The first connection is made HERE, within `opts.timeout`, rather than
    /// on the first packet: a collector that is unreachable, or whose
    /// certificate this sender will not accept, is an error the operator sees
    /// while still looking at the terminal. Once the sender has started, an
    /// outage is the delivery thread's to wait out: it keeps dialing with
    /// backoff while the capture's packets queue.
    ///
    /// # Arguments
    ///
    /// * `destination` — the collector the operator named.
    /// * `opts` — capture id, authentication, transport, TLS roots, queue
    ///   bound and timeout.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination cannot be resolved, the UDP socket
    /// cannot be created or the destination has no route, the TLS roots or
    /// server name cannot be assembled, the first TCP connection is refused
    /// or not made within `opts.timeout`, the TLS handshake fails, or the
    /// delivery thread cannot be spawned.
    ///
    /// # Side effects
    ///
    /// Resolves the destination (may perform a blocking DNS lookup for a
    /// hostname); binds a UDP socket on `[::]:0` for an IPv6 destination or
    /// `0.0.0.0:0` for IPv4 — the bind family must follow the destination or
    /// the route check fails with EAFNOSUPPORT — or dials TCP and, for TLS,
    /// completes a handshake; spawns the `hep-send` delivery thread; reads
    /// the system clock and process ID to derive the HMAC nonce salt.
    pub fn for_destination(
        destination: &OperatorDestination,
        opts: HepSenderOpts<'_>,
    ) -> Result<Self> {
        use std::net::ToSocketAddrs;
        let HepSenderOpts {
            capture_id,
            auth_key,
            auth_mode,
            transport,
            tls_ca,
            tls_extra_ca,
            queue_bytes,
            timeout,
        } = opts;
        let permit = HepExportPermit::for_destination(destination);
        let dest_addr = destination.as_str();
        let dest = dest_addr
            .to_socket_addrs()
            .with_context(|| format!("Failed to resolve HEP destination '{dest_addr}'"))?
            .next()
            .with_context(|| format!("HEP destination '{dest_addr}' resolved to no addresses"))?;
        let mut link: Box<dyn HepLink> = match transport {
            HepTransport::Udp => {
                let local = if dest.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                let socket = UdpSocket::bind(local).with_context(|| {
                    format!("Failed to bind ephemeral UDP socket ({local}) for HEP sender")
                })?;
                // A destination with no route is still refused at startup:
                // a second socket connects to it (no packet is sent) and is
                // dropped. The sending socket stays unconnected; see
                // `UdpLink`.
                UdpSocket::bind(local)
                    .and_then(|probe| probe.connect(dest))
                    .with_context(|| format!("Failed to connect HEP sender to '{dest_addr}'"))?;
                Box::new(UdpLink { socket, dest })
            }
            HepTransport::Tcp => Box::new(TcpLink {
                dest,
                timeout,
                conn: None,
            }),
            HepTransport::Tls => {
                let name = server_name_of(dest_addr).with_context(|| {
                    format!(
                        "--hep-send '{dest_addr}' has no host:port to take a certificate name from"
                    )
                })?;
                let config = hep_tls_client_config(hep_tls_roots(tls_ca, tls_extra_ca)?)?;
                let name = rustls::pki_types::ServerName::try_from(name.clone())
                    .with_context(|| {
                        format!("--hep-send host '{name}' is not a valid certificate name")
                    })?
                    .to_owned();
                Box::new(TlsLink {
                    dest,
                    timeout,
                    config,
                    name,
                    conn: None,
                })
            }
        };
        let refused = match transport {
            HepTransport::Tls => format!("Failed to establish a TLS session with '{dest}'"),
            _ => format!("Failed to connect HEP sender to '{dest_addr}' over TCP"),
        };
        let local_addr = first_connection(link.as_mut()).context(refused)?;
        let counters = super::hep_export::HepExportCounters::new(transport.as_str());
        let delivery = HepDelivery::start(
            &permit,
            link,
            counters.clone(),
            DeliveryOpts {
                queue_bytes,
                backoff_first: HEP_SEND_BACKOFF_FIRST,
                backoff_cap: HEP_SEND_BACKOFF_CAP,
                stop_requested: std::sync::Arc::new(signals::shutdown_requested),
                label: dest_addr.to_string(),
            },
        )
        .context("Failed to start the HEP delivery thread")?;
        let nonce_salt = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ (std::process::id() as u64).rotate_left(32);
        Ok(Self {
            delivery,
            local_addr,
            transport,
            timeout,
            capture_id,
            auth_key,
            auth_mode,
            nonce_salt,
            nonce_counter: std::sync::atomic::AtomicU64::new(0),
            counters,
            permit,
        })
    }

    /// This exporter's delivery counters: a handle on the same atomics every
    /// send counts into.
    #[must_use]
    pub fn counters(&self) -> super::hep_export::HepExportCounters {
        self.counters.clone()
    }

    /// The local address this sender's socket bound.
    ///
    /// Recorded at construction rather than read back from the socket: a
    /// stream link replaces its connection when the collector restarts, and
    /// the socket that answered this question is gone by then.
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    /// Which transport this sender speaks, for the startup log line.
    pub fn transport(&self) -> HepTransport {
        self.transport
    }

    /// The next token nonce: this sender's salt in the high half, its
    /// monotonic counter in the low half.
    ///
    /// The nonce need only be unique (it is what the receiver's replay cache
    /// keys on), not unpredictable — the MAC provides unforgeability — so a
    /// salt plus a counter is sufficient and needs no RNG dependency.
    ///
    /// # Side effects
    ///
    /// Increments the sender's atomic `nonce_counter`; each call consumes one
    /// nonce.
    fn next_nonce(&self) -> [u8; 16] {
        use std::sync::atomic::Ordering;
        let counter = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&self.nonce_salt.to_be_bytes());
        nonce[8..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    /// Encapsulate and send a SIP message as a HEP v3 packet.
    ///
    /// Builds the HEP v3 envelope from the SIP message's network metadata
    /// (addresses, ports, timestamp) and the raw SIP bytes, then sends it
    /// through the sender's transport.
    ///
    /// # Errors
    ///
    /// Returns an error if the UDP send fails.
    ///
    /// # Side effects
    ///
    /// Transmits one packet through the sender's transport (one datagram
    /// over UDP); in `Hmac` auth mode also reads the clock and increments the
    /// atomic nonce counter.
    pub fn send(&self, msg: &crate::sip::message::SipMessage) -> Result<()> {
        let endpoint = HepEndpoint {
            src_addr: msg.src_addr,
            dst_addr: msg.dst_addr,
            src_port: msg.src_port,
            dst_port: msg.dst_port,
            transport: msg.transport,
        };
        self.send_payload(&endpoint, msg.timestamp, HepProtocol::Sip, &msg.raw)
    }

    /// Forward one RTCP datagram as HEP protocol type 5, in the form HOMER
    /// keeps: heplify's JSON body, and `call_id` as the correlation ID.
    ///
    /// Signaling alone is half an answer. A remote viewer that receives only
    /// SIP can say a call connected and nothing about whether it sounded like
    /// anything — no MOS, no jitter, no loss — which makes it *worse* than
    /// running a capture tool on the box, because that at least sees the media.
    ///
    /// The form is not a choice. sipnab sent the binary datagram with no
    /// correlation ID, and HOMER kept none of it: heplify-server stores type 5
    /// only under a non-empty correlation ID (`database/postgres.go`, line 187),
    /// and homer-ui reads the stored body with `JSON.parse`. heplify and
    /// captagent both send JSON keyed by the call's Call-ID; see
    /// [`crate::capture::hep_rtcp`] for the shape.
    ///
    /// RTP is deliberately NOT forwarded. RTCP is a control channel that
    /// [RFC 3550 section 6.2](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.2) holds to a small fraction of session bandwidth
    /// (conventionally 5%, with a minimum reporting interval), so it carries
    /// the quality summary at a rate a WAN link and a UDP feed can absorb.
    /// Media itself is the opposite on both counts, and forwarding it would
    /// turn a monitoring feed into a call recorder aimed at somebody's laptop.
    ///
    /// # Returns
    ///
    /// [`Forwarded::Rtcp`] when sent; [`Forwarded::RtcpNotEncodable`] when
    /// heplify would send nothing for these bytes, and
    /// [`Forwarded::RtcpWithoutCall`] when `call_id` is empty, neither of
    /// which sends anything.
    ///
    /// # Errors
    ///
    /// Returns an error if the send fails.
    pub fn send_rtcp(
        &self,
        endpoint: &HepEndpoint,
        timestamp: DateTime<Utc>,
        call_id: &str,
        rtcp: &[u8],
    ) -> Result<Forwarded> {
        self.send_rtcp_of_call(endpoint, timestamp, rtcp, || Some(call_id.to_owned()))
    }

    /// Forward one captured packet: SIP as HEP protocol type 1, RTCP as type
    /// 5, and anything else not at all.
    ///
    /// The whole of what `--hep-send` does with a packet, in one place a test
    /// can reach with a [`ParsedPacket`] built by hand. It lived inline in
    /// the batch loop, nine hundred lines long, where the transport it stamped
    /// was a literal no test could see: the loop re-parsed each SIP message
    /// with `TransportProto::Udp` and handed the sender that, so a TCP or TLS
    /// trunk reached the collector recorded as UDP. The endpoint is built from
    /// the packet the pipeline delivered -- addresses, ports, transport and
    /// timestamp -- exactly as the RTCP branch always did. SIP goes as the
    /// wire carried it; nothing is parsed twice.
    ///
    /// Two questions about the same bytes, asked in order: SIP first, then
    /// RTCP. RTP is deliberately not forwarded; see [`Self::send_rtcp`].
    ///
    /// `call_of_rtcp` names the call an RTCP report belongs to, from the
    /// media endpoints its SDP set up. It runs only for RTCP heplify would
    /// encode, so a SIP message or an RTP packet costs no lookup. A report
    /// it names no call for is not sent, as heplify and captagent do not send
    /// it: HOMER would store none of it.
    ///
    /// SIP carries no correlation ID, as heplify and captagent send it.
    /// heplify-server derives one from the message, preferring `X-CID` to
    /// `Call-ID` (`decoder/sip.go`, lines 33-42); a sender that stamped the
    /// Call-ID would override that preference and unlink every B-leg an
    /// `X-CID` ties to its A-leg.
    ///
    /// # Errors
    ///
    /// Returns an error if the send fails.
    pub fn forward_parsed(
        &self,
        pp: &ParsedPacket,
        call_of_rtcp: impl FnOnce(&ParsedPacket) -> Option<String>,
    ) -> Result<Forwarded> {
        let endpoint = HepEndpoint::from(pp);
        if crate::sip::is_sip_message(&pp.payload) {
            self.send_payload(&endpoint, pp.timestamp, HepProtocol::Sip, &pp.payload)
                .context("forwarding SIP")?;
            return Ok(Forwarded::Sip);
        }
        if crate::pipeline::is_rtcp_packet(&pp.payload, pp.dst_port) {
            return self
                .send_rtcp_of_call(&endpoint, pp.timestamp, &pp.payload, || call_of_rtcp(pp))
                .context("forwarding RTCP");
        }
        Ok(Forwarded::Nothing)
    }

    /// The one rule for RTCP, shared by [`Self::send_rtcp`] and
    /// [`Self::forward_parsed`]: encode first, as heplify does, then ask for
    /// the call, and send only when both answered.
    fn send_rtcp_of_call(
        &self,
        endpoint: &HepEndpoint,
        timestamp: DateTime<Utc>,
        rtcp: &[u8],
        call_of: impl FnOnce() -> Option<String>,
    ) -> Result<Forwarded> {
        let Some(body) = super::hep_rtcp::rtcp_to_heplify_json(rtcp) else {
            return Ok(Forwarded::RtcpNotEncodable);
        };
        let Some(call_id) = call_of().filter(|id| !id.is_empty()) else {
            note_rtcp_without_call();
            return Ok(Forwarded::RtcpWithoutCall);
        };
        self.send_correlated(
            endpoint,
            timestamp,
            HepProtocol::Rtcp,
            Some(call_id.as_bytes()),
            body.as_bytes(),
        )?;
        Ok(Forwarded::Rtcp)
    }

    /// [`Self::send_correlated`] with no correlation ID.
    fn send_payload(
        &self,
        endpoint: &HepEndpoint,
        timestamp: DateTime<Utc>,
        protocol: HepProtocol,
        payload: &[u8],
    ) -> Result<()> {
        self.send_correlated(endpoint, timestamp, protocol, None, payload)
    }

    /// Shared by every public send. The permit-guarded [`Self::transmit`] is
    /// reached from here and nowhere else, so adding a protocol does not add a
    /// second answer to "what can put bytes on the network".
    fn send_correlated(
        &self,
        endpoint: &HepEndpoint,
        timestamp: DateTime<Utc>,
        protocol: HepProtocol,
        correlation_id: Option<&[u8]>,
        payload: &[u8],
    ) -> Result<()> {
        // `Hmac` builds through its own entry point rather than handing an
        // auth chunk to the generic builder: the token signs the finished
        // datagram, so it cannot exist until the datagram does.
        let pkt = match (self.auth_key.as_deref(), self.auth_mode) {
            (Some(key), HepAuthMode::Hmac) => {
                let ts = chrono::Utc::now().timestamp().max(0) as u64;
                build_hep_v3_hmac_correlated(
                    endpoint,
                    timestamp,
                    protocol,
                    self.capture_id,
                    &HepHmacSigning {
                        key: key.as_bytes(),
                        token_ts: ts,
                        nonce: &self.next_nonce(),
                    },
                    correlation_id,
                    payload,
                )
            }
            (auth, _) => build_hep_v3_correlated(
                endpoint,
                timestamp,
                protocol,
                self.capture_id,
                auth.map(str::as_bytes),
                correlation_id,
                payload,
            ),
        };

        self.transmit(&self.permit, pkt);
        Ok(())
    }

    /// The only door from this module to the network.
    ///
    /// It takes the permit so that "what can transmit" has a single answer an
    /// auditor can reach from the type: reaching the collector needs a
    /// [`HepExportPermit`], which needs an [`OperatorDestination`], which
    /// cannot be built from anything the capture supplied. `_permit` is unread
    /// on purpose — the proof is in holding one, exactly as in the
    /// scanner-kill path's `RawKillSocket::open`. The delivery thread that
    /// does the writing was itself started with the same permit.
    ///
    /// The packet is MOVED into the queue: no copy, and no wait on the
    /// network. Whether it is delivered, replayed or dropped is counted by
    /// the delivery side, never reported here.
    ///
    /// # Side effects
    ///
    /// Queues one packet for the delivery thread, dropping the oldest queued
    /// packet(s) if the queue is at its bound.
    fn transmit(&self, _permit: &HepExportPermit, pkt: Vec<u8>) {
        self.delivery.push(pkt);
    }

    /// The run was stopped: discard everything queued and send nothing more.
    /// No flush, by design — captured SIP that outlives a stop is data the
    /// operator believed was gone.
    ///
    /// # Returns
    ///
    /// How many packets were discarded (also counted as `stopped`).
    pub fn stop(&self) -> u64 {
        self.delivery.stop()
    }

    /// The input ended (a file read to its end, `-c`, `--duration`): deliver
    /// what is queued, then end the delivery thread.
    ///
    /// Waits while the collector keeps taking packets. Gives up once none has
    /// been delivered for two timeouts plus the longest backoff — time for at
    /// least one full attempt — and discards the rest as `unsent_at_exit`. A
    /// stop signal while waiting discards at once, as `stopped`.
    ///
    /// # Returns
    ///
    /// How many packets were discarded.
    pub fn finish(&self) -> u64 {
        self.delivery
            .finish(self.timeout.saturating_mul(2) + HEP_SEND_BACKOFF_CAP)
    }
}

/// Make the first connection, at startup.
///
/// A collector that refuses it, does not answer within the timeout, or
/// presents a certificate this sender will not accept stops the run before
/// it starts, with exit 2: the operator asked for forwarding, and a run that
/// cannot begin it has not done what it was asked. Outages AFTER this are the
/// delivery thread's to wait out.
///
/// # Returns
///
/// The local address the connection bound.
///
/// # Errors
///
/// The dial or the TLS handshake failed, or the local address cannot be
/// read.
fn first_connection(link: &mut dyn HepLink) -> std::io::Result<std::net::SocketAddr> {
    if !link.is_connected() {
        link.connect().map_err(|f| f.error)?;
    }
    link.local_addr()
}

// ── Tests ────────────────────────────────────────────────────────────

/// Tests for HEP v1/v2/v3 parsing and building, receiver-side auth (plain and
/// HMAC), bind policy, rate limiting, and the idle watch.
#[cfg(test)]
mod tests {
    type TestError = Box<dyn std::error::Error>;

    /// A HEP v3 datagram whose declared total length is `total_len`, with no
    /// chunks after the header.
    fn hep3_with_total_len(total_len: u16) -> Vec<u8> {
        let mut d = Vec::from(*b"HEP3");
        d.extend_from_slice(&total_len.to_be_bytes());
        d
    }

    /// One well-formed chunk, for building packets that are wrong in exactly
    /// one place.
    fn chunk(chunk_type: u16, data: &[u8]) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&0u16.to_be_bytes());
        c.extend_from_slice(&chunk_type.to_be_bytes());
        c.extend_from_slice(&((CHUNK_HEADER_LEN + data.len()) as u16).to_be_bytes());
        c.extend_from_slice(data);
        c
    }

    /// The chunks a minimal, valid HEP v3 packet needs.
    fn valid_chunks() -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&chunk(CHUNK_SRC_IPV4, &[10, 0, 0, 1]));
        c.extend_from_slice(&chunk(CHUNK_DST_IPV4, &[10, 0, 0, 2]));
        c.extend_from_slice(&chunk(CHUNK_SRC_PORT, &5060u16.to_be_bytes()));
        c.extend_from_slice(&chunk(CHUNK_DST_PORT, &5060u16.to_be_bytes()));
        c.extend_from_slice(&chunk(CHUNK_PAYLOAD, b"OPTIONS sip:a@b SIP/2.0"));
        c
    }

    /// `looks_like_hep` is the test `parse_hep` refuses with, so a caller that
    /// asks it first turns away nothing `parse_hep` would read.
    #[test]
    fn looks_like_hep_names_the_starts_parse_hep_reads() {
        for (bytes, expected) in [
            (&b"HEP3"[..], true),
            (&b"HEP3\x00\x00rest"[..], true),
            (&[0x01, 0, 0, 0][..], true),
            (&[0x02][..], true),
            (&[][..], false),
            (&b"H"[..], false),
            (&b"HEP"[..], false),
            (&b"HEP2rest"[..], false),
            (&b"hep3rest"[..], false),
            (&[0x00, 0x01][..], false),
            (&[0x03][..], false),
            (&[0x80, 0x00, 0x12, 0x34][..], false),
            (&b"OPTIONS sip:x SIP/2.0\r\n\r\n"[..], false),
        ] {
            assert_eq!(
                super::looks_like_hep(bytes),
                expected,
                "looks_like_hep({bytes:02x?})"
            );
        }
    }

    /// Every first byte: `parse_hep` refuses each one `looks_like_hep`
    /// refuses, with the refusal it always gave.
    #[test]
    fn parse_hep_refuses_every_start_looks_like_hep_refuses() {
        for first in 0u8..=255 {
            let mut d = vec![first];
            d.extend_from_slice(&valid_chunks());
            if super::looks_like_hep(&d) {
                assert!(
                    matches!(first, 0x01 | 0x02),
                    "first byte {first:#04x} passes"
                );
                continue;
            }
            let err = super::parse_hep(&d).err().map(|e| e.to_string());
            assert_eq!(
                err.as_deref(),
                Some("Not a HEP packet: unrecognized magic/version byte"),
                "first byte {first:#04x}"
            );
        }
    }

    /// A well-formed HEP v3 packet still parses, through the same check.
    #[test]
    fn a_valid_hep_v3_packet_still_parses() -> Result<(), TestError> {
        let body = valid_chunks();
        let mut d = hep3_with_total_len((6 + body.len()) as u16);
        d.extend_from_slice(&body);
        assert!(super::looks_like_hep(&d), "starts like HEP");
        let hep = super::parse_hep(&d)?;
        assert_eq!(
            &hep.payload[..],
            b"OPTIONS sip:a@b SIP/2.0",
            "the payload is read"
        );
        Ok(())
    }

    /// Every way a packet can be malformed, with the word its refusal must
    /// carry.
    ///
    /// A refusal is only diagnostic if it names the thing that is wrong. The
    /// HEP reader refused a below-minimum total length correctly and said
    /// "missing source address", because the length check ran after the chunk
    /// walk — so a feed with a broken length field sent its operator to look
    /// at the sender's addressing. The verdict was right and the sentence was
    /// not, which is a defect a test asserting `is_err()` cannot see.
    fn malformations() -> Vec<(&'static str, Vec<u8>, &'static str)> {
        let mut cases: Vec<(&'static str, Vec<u8>, &'static str)> = Vec::new();

        cases.push(("magic", b"NOPE\x00\x08ab".to_vec(), "magic"));

        let mut over = Vec::from(*HEP3_MAGIC);
        over.extend_from_slice(&999u16.to_be_bytes());
        over.extend_from_slice(&valid_chunks());
        cases.push((
            "total length past the datagram",
            over,
            "exceeds packet size",
        ));

        cases.push((
            "total length below the header",
            hep3_with_total_len(3),
            "shorter than the header",
        ));
        cases.push((
            "no chunks at all",
            hep3_with_total_len(HEP3_HEADER_LEN as u16),
            "no chunks",
        ));

        let mut short_chunk = Vec::new();
        short_chunk.extend_from_slice(&0u16.to_be_bytes());
        short_chunk.extend_from_slice(&CHUNK_SRC_IPV4.to_be_bytes());
        short_chunk.extend_from_slice(&3u16.to_be_bytes());
        cases.push((
            "chunk shorter than its own header",
            assemble_v3(&short_chunk),
            "smaller than header",
        ));

        let mut over_chunk = Vec::new();
        over_chunk.extend_from_slice(&0u16.to_be_bytes());
        over_chunk.extend_from_slice(&CHUNK_SRC_IPV4.to_be_bytes());
        over_chunk.extend_from_slice(&64u16.to_be_bytes());
        over_chunk.extend_from_slice(&[0u8; 4]);
        cases.push((
            "chunk running past the packet",
            assemble_v3(&over_chunk),
            "overflows",
        ));

        let mut duplicated = Vec::new();
        duplicated.extend_from_slice(&chunk(CHUNK_SRC_IPV4, &[10, 0, 0, 1]));
        duplicated.extend_from_slice(&chunk(CHUNK_SRC_IPV4, &[10, 0, 0, 9]));
        cases.push((
            "a known chunk twice",
            assemble_v3(&duplicated),
            "more than once",
        ));

        let mut no_src = Vec::new();
        no_src.extend_from_slice(&chunk(CHUNK_DST_IPV4, &[10, 0, 0, 2]));
        no_src.extend_from_slice(&chunk(CHUNK_PAYLOAD, b"x"));
        cases.push(("no source address", assemble_v3(&no_src), "source address"));

        let mut no_dst = Vec::new();
        no_dst.extend_from_slice(&chunk(CHUNK_SRC_IPV4, &[10, 0, 0, 1]));
        no_dst.extend_from_slice(&chunk(CHUNK_PAYLOAD, b"x"));
        cases.push((
            "no destination address",
            assemble_v3(&no_dst),
            "destination address",
        ));

        cases
    }

    /// Every malformation is refused by a message that names it.
    #[test]
    fn every_malformation_is_refused_by_a_message_that_names_it() -> Result<(), TestError> {
        for (what, data, expected) in malformations() {
            let err = parse_hep(&data)
                .map(|_| ())
                .err()
                .ok_or_else(|| format!("{what} must be refused"))?;
            let msg = err.to_string().to_ascii_lowercase();
            assert!(
                msg.contains(&expected.to_ascii_lowercase()),
                "{what}: the refusal does not name the cause. Expected \
                 {expected:?}, got {msg:?}"
            );
        }
        Ok(())
    }

    /// And no two malformations share a refusal.
    ///
    /// The property that makes a message diagnostic rather than decorative: if
    /// two different faults read the same, the message narrows nothing and an
    /// operator is back to guessing.
    #[test]
    fn no_two_malformations_share_a_refusal() -> Result<(), TestError> {
        let mut seen: std::collections::BTreeMap<String, &'static str> =
            std::collections::BTreeMap::new();
        for (what, data, _) in malformations() {
            let Err(err) = parse_hep(&data).map(|_| ()) else {
                return Err(format!("{what} must be refused").into());
            };
            let msg = err.to_string();
            if let Some(first) = seen.insert(msg.clone(), what) {
                return Err(format!("{first} and {what} are refused identically: {msg}").into());
            }
        }
        Ok(())
    }

    /// A bad length is never reported as a missing address, and a missing
    /// address always is.
    ///
    /// The regression, asserted directly and in both directions. One arm alone
    /// would pass over a reader that had simply stopped mentioning addresses
    /// at all.
    #[test]
    fn a_bad_length_is_never_reported_as_a_missing_address() -> Result<(), TestError> {
        let bad_length = parse_hep(&hep3_with_total_len(3))
            .map(|_| ())
            .err()
            .ok_or("refused")?;
        assert!(
            !bad_length
                .to_string()
                .to_ascii_lowercase()
                .contains("address"),
            "a length fault must not send the reader to the sender's \
             addressing: {bad_length}"
        );

        let mut no_src = Vec::new();
        no_src.extend_from_slice(&chunk(CHUNK_DST_IPV4, &[10, 0, 0, 2]));
        no_src.extend_from_slice(&chunk(CHUNK_PAYLOAD, b"x"));
        let missing = parse_hep(&assemble_v3(&no_src))
            .map(|_| ())
            .err()
            .ok_or("refused")?;
        assert!(
            missing
                .to_string()
                .to_ascii_lowercase()
                .contains("source address"),
            "a genuinely missing source address must still say so: {missing}"
        );
        Ok(())
    }

    /// A packet that supplies a field is never told the field is missing.
    ///
    /// The other half of the same rule. A packet carrying a perfectly good
    /// source address, broken only in a later chunk, must be refused for the
    /// later chunk — naming the address would be describing a fault the
    /// datagram does not have.
    #[test]
    fn a_supplied_field_is_never_named_as_the_missing_one() -> Result<(), TestError> {
        let mut chunks = Vec::new();
        chunks.extend_from_slice(&chunk(CHUNK_SRC_IPV4, &[10, 0, 0, 1]));
        chunks.extend_from_slice(&chunk(CHUNK_DST_IPV4, &[10, 0, 0, 2]));
        // A chunk claiming far more than the packet holds.
        chunks.extend_from_slice(&0u16.to_be_bytes());
        chunks.extend_from_slice(&CHUNK_PAYLOAD.to_be_bytes());
        chunks.extend_from_slice(&900u16.to_be_bytes());
        chunks.extend_from_slice(b"short");

        let err = parse_hep(&assemble_v3(&chunks))
            .map(|_| ())
            .err()
            .ok_or("refused")?;
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("overflows"),
            "the real fault must be named: {msg}"
        );
        assert!(
            !msg.contains("missing"),
            "this packet supplied both addresses; nothing is missing: {msg}"
        );
        Ok(())
    }

    /// Every refusal is a sentence, not a word.
    ///
    /// The quality bar under all of the above. "invalid" and "error" are
    /// verdicts an operator cannot act on, and a message that carries only one
    /// of them names nothing however precise the check behind it was.
    #[test]
    fn every_refusal_says_more_than_that_something_was_wrong() -> Result<(), TestError> {
        for (what, data, _) in malformations() {
            let Err(err) = parse_hep(&data).map(|_| ()) else {
                return Err(format!("{what} must be refused").into());
            };
            let msg = err.to_string();
            assert!(
                msg.split_whitespace().count() >= 4,
                "{what}: {msg:?} is too short to send anyone anywhere"
            );
            let bare = ["invalid", "error", "failed", "bad packet", "parse error"];
            assert!(
                !bare.contains(&msg.trim().to_ascii_lowercase().as_str()),
                "{what}: {msg:?} is a verdict without a cause"
            );
        }
        Ok(())
    }

    /// A total length shorter than the header it sits in is refused.
    ///
    /// The field counts the six bytes of the `"HEP3"` header itself —
    /// `build_hep_v3_bytes` computes exactly `HEP3_HEADER_LEN + chunks.len()`
    /// — so a value below six is a length the format cannot express and this
    /// tree's own writer can never emit.
    ///
    /// **This changes the reason, not the verdict**, and the distinction is
    /// worth stating because the first version of this comment got it wrong.
    /// Such a packet was already refused — the chunk walk found nothing and
    /// the required-chunk check failed on the missing source address, as
    /// `parse_hep_v3_total_len_below_header` had asserted since long before
    /// this. What was wrong was the sentence the operator got: a feed sending
    /// a bad length was told its packets lacked a source address, which sends
    /// the reader to the sender's addressing instead of its length field.
    #[test]
    fn a_total_length_shorter_than_the_header_is_refused() -> Result<(), TestError> {
        for total_len in 0u16..HEP3_HEADER_LEN as u16 {
            let err = parse_hep(&hep3_with_total_len(total_len))
                .err()
                .ok_or_else(|| format!("total_length {total_len} cannot be true"))?;
            let msg = err.to_string();
            assert!(
                msg.contains("total_length") || msg.contains("total length"),
                "the refusal must name the field: {msg}"
            );
        }
        Ok(())
    }

    /// And a header with no chunks at all is refused too.
    ///
    /// Six is arithmetically possible and carries nothing: no address, no
    /// timestamp, no payload. Refused here for the same reason as the values
    /// below it — it was already refused further down, and the cause it named
    /// was not the one an operator needs.
    #[test]
    fn a_packet_carrying_no_chunks_is_refused() -> Result<(), TestError> {
        let err = parse_hep(&hep3_with_total_len(HEP3_HEADER_LEN as u16))
            .err()
            .ok_or("a chunkless HEP packet asserts nothing")?;
        assert!(
            err.to_string().contains("no chunks"),
            "the refusal must say what is missing: {err}"
        );
        Ok(())
    }

    /// The writer's own output round-trips.
    ///
    /// The control that keeps the two halves one rule: a reader made stricter
    /// than the writer would refuse this tree's own `--hep-send` output, and
    /// nothing else in the suite compares them.
    #[test]
    fn the_writers_own_packet_still_parses() -> Result<(), TestError> {
        let endpoint = HepEndpoint {
            src_addr: "10.0.0.1".parse().map_err(|e| format!("addr: {e:?}"))?,
            dst_addr: "10.0.0.2".parse().map_err(|e| format!("addr: {e:?}"))?,
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        let bytes = build_hep_v3_bytes(
            &endpoint,
            chrono::Utc::now(),
            HepProtocol::Sip,
            42,
            None,
            b"OPTIONS sip:a@b SIP/2.0\r\n\r\n",
        );
        let parsed =
            parse_hep(&bytes).map_err(|e| format!("the writer's own packet must parse: {e:?}"))?;
        assert!(
            !parsed.payload.is_empty(),
            "the payload survived the round trip"
        );
        Ok(())
    }

    /// Trailing bytes after the declared length are still allowed.
    ///
    /// The regression control. `total_len <= data.len()` is deliberate — a
    /// datagram may carry padding — and a rule that demanded equality would
    /// refuse those. This asserts the new floor did not become a ceiling.
    #[test]
    fn bytes_after_the_declared_length_do_not_refuse_the_packet() -> Result<(), TestError> {
        let endpoint = HepEndpoint {
            src_addr: "10.0.0.1".parse().map_err(|e| format!("addr: {e:?}"))?,
            dst_addr: "10.0.0.2".parse().map_err(|e| format!("addr: {e:?}"))?,
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        let mut bytes = build_hep_v3_bytes(
            &endpoint,
            chrono::Utc::now(),
            HepProtocol::Sip,
            42,
            None,
            b"PING",
        );
        bytes.extend_from_slice(&[0xAA; 16]);
        assert!(
            parse_hep(&bytes).is_ok(),
            "padding after the declared length is legal and must stay so"
        );
        Ok(())
    }
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// How long a transport test waits for something that must already be on
    /// its way. Every wire fixture is bounded by it so a mutation that stops
    /// the bytes moving fails loudly instead of hanging the suite.
    const MUST_ARRIVE: Duration = Duration::from_secs(10);

    /// Accept one connection within `MUST_ARRIVE`, or fail the test.
    ///
    /// A bare blocking `accept()` turns "the sender never reconnected" into a
    /// hang, and a hung test is not a failing test: a mutation that removes
    /// the reconnect would look like an infrastructure timeout rather than a
    /// caught defect.
    /// Accept the connection a sender rebuilds, feeding it packets until it
    /// does.
    ///
    /// [`accept_within`] alone cannot express this: the sender only rebuilds
    /// when a write fails, a write only fails once the peer's RST is back, and
    /// how many writes that takes is the kernel's business. Sending a fixed
    /// number first and accepting afterwards encodes one platform's timing as
    /// if it were the behavior under test.
    ///
    /// A sender that never rebuilds still fails here, on the deadline, which
    /// is what the test is for.
    fn accept_rebuilt_while_sending(
        listener: &std::net::TcpListener,
        mut send_one: impl FnMut(),
    ) -> Result<std::net::TcpStream, TestError> {
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("poll rather than block: {e:?}"))?;
        let deadline = Instant::now() + MUST_ARRIVE;
        loop {
            send_one();
            match listener.accept() {
                Ok((sock, _)) => {
                    sock.set_nonblocking(false)
                        .map_err(|e| format!("back to blocking reads: {e:?}"))?;
                    return Ok(sock);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "the rebuilt connection: the sender offered packets for \
                         {MUST_ARRIVE:?} and never reconnected"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("the rebuilt connection: accept failed: {e}").into()),
            }
        }
    }

    fn accept_within(
        listener: &std::net::TcpListener,
        what: &str,
    ) -> Result<std::net::TcpStream, TestError> {
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("poll rather than block: {e:?}"))?;
        let deadline = Instant::now() + MUST_ARRIVE;
        loop {
            match listener.accept() {
                Ok((sock, _)) => {
                    sock.set_nonblocking(false)
                        .map_err(|e| format!("back to blocking reads: {e:?}"))?;
                    return Ok(sock);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "{what}: no connection within {MUST_ARRIVE:?}"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("{what}: accept failed: {e}").into()),
            }
        }
    }

    /// Read `want` whole HEP v3 packets off a stream, framing them exactly as
    /// the listener does. Bounded by a read timeout so a mutation that stops
    /// the sender writing fails the test instead of hanging it.
    fn read_framed(
        stream: &mut std::net::TcpStream,
        want: usize,
    ) -> Result<Vec<Vec<u8>>, TestError> {
        use std::io::Read;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| format!("bound the read: {e:?}"))?;
        let mut buf: Vec<u8> = Vec::new();
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut chunk = [0u8; 4096];
        while out.len() < want {
            while let Some(total) =
                hep_stream_frame(&buf).map_err(|e| format!("the stream frames: {e:?}"))?
            {
                out.push(buf[..total].to_vec());
                buf.drain(..total);
                if out.len() == want {
                    return Ok(out);
                }
            }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(format!("read: {e}").into()),
            }
        }
        Ok(out)
    }

    /// A TCP sender lays whole HEP v3 packets end to end, and every one of
    /// them parses back.
    ///
    /// The interesting failure is not "nothing arrived" but "one packet
    /// arrived and the rest were swallowed": a sender that framed the stream
    /// itself, or a receiver that read one datagram's worth per read, would
    /// pass a single-packet test and lose traffic in production. Three
    /// messages in one connection is what distinguishes them.
    /// A dual-stack listener sees an IPv4 peer as `::ffff:a.b.c.d`, and an
    /// IPv4 allowlist must still admit it.
    ///
    /// `--hep-listen [::]:9060` accepts IPv4 connections, and the kernel
    /// reports the peer as an IPv4-mapped IPv6 address. An operator who wrote
    /// `--hep-allow 10.0.0.0/8` means the host at 10.0.0.40 regardless of
    /// which socket family carried it. If the mapped form does not match, the
    /// allowlist rejects every legitimate agent and the operator's next move
    /// is to widen it or turn it off -- an allowlist that is wrong in the
    /// strict direction still ends in a weaker configuration.
    #[test]
    fn an_ipv4_allowlist_admits_the_mapped_form_a_dual_stack_socket_reports()
    -> Result<(), TestError> {
        let range = CidrRange::parse("10.0.0.0/8").map_err(|e| format!("cidr parses: {e:?}"))?;
        let plain: IpAddr = "10.0.0.40".parse()?;
        let mapped: IpAddr = "::ffff:10.0.0.40".parse()?;

        assert!(range.contains(plain), "the plain form matches");
        assert!(
            range.contains(mapped),
            "and so must the mapped form: a dual-stack listener reports the \
             same host this way, and the operator named the host, not the \
             socket family"
        );
        Ok(())
    }

    /// A mapped address outside the range is still outside it.
    ///
    /// The paired half of the test above: admitting the mapped form must not
    /// admit mapped addresses generally.
    #[test]
    fn a_mapped_address_outside_the_range_is_still_refused() -> Result<(), TestError> {
        let range = CidrRange::parse("10.0.0.0/8").map_err(|e| format!("cidr parses: {e:?}"))?;
        assert!(
            !range.contains("::ffff:192.0.2.5".parse::<IpAddr>()?),
            "192.0.2.5 is not in 10.0.0.0/8 in either form"
        );
        assert!(
            !range.contains("2001:db8::1".parse::<IpAddr>()?),
            "and a genuine IPv6 address is not in an IPv4 range"
        );
        Ok(())
    }

    /// The mask a range is built with is the mask it matches with.
    ///
    /// `parse_inner` and `contains` each compute the prefix mask, from the
    /// same rule written twice. Two copies of one rule on an allowlist is the
    /// shape that admits a host nobody named. Driven across every prefix
    /// length rather than a sample, because the disagreement would be at one
    /// boundary and a sample is how a boundary gets missed.
    #[test]
    fn every_ipv4_prefix_length_matches_its_own_network_address() -> Result<(), TestError> {
        for prefix in 0u8..=32 {
            let range = CidrRange::parse(&format!("10.20.30.40/{prefix}"))
                .map_err(|e| format!("/{prefix} parses: {e}"))?;
            // The network address of the range must be inside the range: if
            // the two mask computations disagree, this is where it shows.
            let net_v4 = range.network_addr();
            assert!(
                range.contains(net_v4),
                "/{prefix}: the network address {net_v4} is not inside its own \
                 range -- the mask used to build it and the mask used to match \
                 it disagree"
            );
        }
        Ok(())
    }

    /// Every IPv6 prefix length matches its own network address, too.
    #[test]
    fn every_ipv6_prefix_length_matches_its_own_network_address() -> Result<(), TestError> {
        for prefix in 0u8..=128 {
            let range = CidrRange::parse(&format!("2001:db8:1234:5678::1/{prefix}"))
                .map_err(|e| format!("/{prefix} parses: {e}"))?;
            let net_v6 = range.network_addr();
            assert!(
                range.contains(net_v6),
                "/{prefix}: the network address {net_v6} is not inside its own range"
            );
        }
        Ok(())
    }

    #[test]
    fn a_tcp_sender_lays_whole_packets_end_to_end() -> Result<(), TestError> {
        let collector = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("bind collector: {e:?}"))?;
        let dest = collector
            .local_addr()
            .map_err(|e| format!("collector addr: {e:?}"))?
            .to_string();

        let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &dest);
        let sender = HepSender::for_destination(
            &destination,
            HepSenderOpts {
                capture_id: 7,
                transport: HepTransport::Tcp,
                ..HepSenderOpts::default()
            },
        )
        .map_err(|e| {
            format!("a TCP collector that is listening must accept the connection: {e:?}")
        })?;

        let bodies: [&[u8]; 3] = [
            b"OPTIONS sip:a@b SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n",
            b"INVITE sip:a@b SIP/2.0\r\nCSeq: 2 INVITE\r\n\r\n",
            b"BYE sip:a@b SIP/2.0\r\nCSeq: 3 BYE\r\n\r\n",
        ];
        let endpoint = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        for body in bodies {
            sender
                .send_payload(&endpoint, Utc::now(), HepProtocol::Sip, body)
                .map_err(|e| format!("send over TCP: {e:?}"))?;
        }

        let mut conn = accept_within(&collector, "the TCP sender")?;
        let frames = read_framed(&mut conn, bodies.len())?;
        assert_eq!(frames.len(), bodies.len(), "every packet must arrive");
        for (frame, body) in frames.iter().zip(bodies) {
            let pkt = parse_hep(frame)
                .map_err(|e| format!("each frame is a whole HEP v3 packet: {e:?}"))?;
            assert_eq!(pkt.payload, body, "the payload crosses verbatim");
            assert_eq!(pkt.capture_id, Some(7));
        }
        Ok(())
    }

    /// A collector that restarts gets the feed back on the next packet.
    ///
    /// Without this the first `EPIPE` stops the feed for the life of the
    /// process while the operator watches a counter climb — and the collector
    /// they just restarted receives nothing, which reads as a sipnab fault.
    /// The delivery thread redials on a backoff, never in a tight loop: a
    /// collector that is simply down must not turn the forwarding path into a
    /// spin.
    #[test]
    fn a_tcp_sender_reconnects_after_the_collector_drops_the_connection() -> Result<(), TestError> {
        let collector = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("bind collector: {e:?}"))?;
        let dest = collector
            .local_addr()
            .map_err(|e| format!("collector addr: {e:?}"))?
            .to_string();
        let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &dest);
        let sender = HepSender::for_destination(
            &destination,
            HepSenderOpts {
                capture_id: 3,
                transport: HepTransport::Tcp,
                ..HepSenderOpts::default()
            },
        )
        .map_err(|e| format!("connect: {e:?}"))?;

        let endpoint = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        sender
            .send_payload(&endpoint, Utc::now(), HepProtocol::Sip, b"first")
            .map_err(|e| format!("first packet: {e:?}"))?;
        let mut first = accept_within(&collector, "the first connection")?;
        assert_eq!(
            read_framed(&mut first, 1)?.len(),
            1,
            "the first packet arrives on the first connection"
        );
        super::test_sockets::close_stream_now(first);

        // A write into a socket the peer has closed is buffered locally and
        // only fails once the RST comes back, so the packet that discovers the
        // break is allowed to be lost. What must not be lost is every packet
        // after it.
        //
        // How MANY packets it takes to discover the break is the kernel's
        // business, not this crate's: on Linux the RST is back before the
        // second write, and on macOS it is not, so a fixed three-packet burst
        // passed here and failed on the macOS runner with no connection inside
        // ten seconds. The claim is that the sender rebuilds when the collector
        // comes back, not that it rebuilds on any particular packet -- so keep
        // offering it packets until it does, and let the deadline be what
        // fails.
        let mut second = accept_rebuilt_while_sending(&collector, || {
            let _ = sender.send_payload(&endpoint, Utc::now(), HepProtocol::Sip, b"after");
        })?;
        let frames = read_framed(&mut second, 1)?;
        assert_eq!(
            frames.len(),
            1,
            "a packet must cross the rebuilt connection"
        );
        assert!(
            parse_hep(&frames[0])
                .map_err(|e| format!("parse: {e:?}"))?
                .payload
                != b"first",
            "the rebuilt connection carries a LATER packet, not a replay"
        );
        Ok(())
    }

    // ── Export counters: what the sending side can say about itself ──────

    /// A small SIP-shaped payload sent through `sender` as HEP.
    fn send_one(sender: &HepSender) -> Result<()> {
        let endpoint = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        sender.send_payload(&endpoint, Utc::now(), HepProtocol::Sip, b"OPTIONS")
    }

    /// Keep offering `sender` packets until `done` holds or the deadline
    /// passes; the kernel decides how many writes it takes to notice a broken
    /// connection, so no fixed count is right on every platform.
    fn send_until(sender: &HepSender, done: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + MUST_ARRIVE;
        while Instant::now() < deadline {
            if done() {
                return true;
            }
            let _ = send_one(sender);
            std::thread::sleep(Duration::from_millis(20));
        }
        done()
    }

    /// Wait for `counters` to show `n` packets sent, within the deadline.
    fn send_until_counted(
        counters: &crate::capture::hep_export::HepExportCounters,
        n: u64,
    ) -> bool {
        let deadline = Instant::now() + MUST_ARRIVE;
        while Instant::now() < deadline {
            if counters.snapshot().sent >= n {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// **A collector that goes away counts as a `connect` failure** once the
    /// sender tries to dial it again.
    ///
    /// A second socket binds the collector's port with `SO_REUSEPORT` while
    /// the collector is still listening, and keeps it bound and not listening
    /// after the collector closes. The port is never free, so the redial is
    /// refused on the spot and no other test's listener can take the number
    /// in between: a refused connection must be this sender's own collector
    /// refusing, not a race.
    #[test]
    fn a_refused_reconnect_counts_as_a_connect_failure() -> Result<(), TestError> {
        use crate::capture::hep_export::ExportFailure;
        let reuse_port_socket = || -> Result<socket2::Socket, TestError> {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                .map_err(|e| format!("socket: {e:?}"))?;
            socket
                .set_reuse_port(true)
                .map_err(|e| format!("reuse port: {e:?}"))?;
            Ok(socket)
        };
        let listening = reuse_port_socket()?;
        listening
            .bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .map_err(|e| format!("bind collector: {e:?}"))?;
        listening.listen(16).map_err(|e| format!("listen: {e:?}"))?;
        let collector = std::net::TcpListener::from(listening);
        let addr = collector
            .local_addr()
            .map_err(|e| format!("collector addr: {e:?}"))?;
        let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &addr.to_string());
        let sender = HepSender::for_destination(
            &destination,
            HepSenderOpts {
                transport: HepTransport::Tcp,
                ..HepSenderOpts::default()
            },
        )
        .map_err(|e| format!("connect: {e:?}"))?;
        send_one(&sender)
            .map_err(|e| format!("the first packet crosses the live connection: {e:?}"))?;
        // The delivery thread writes it; the collector goes only after.
        assert!(
            send_until_counted(&sender.counters(), 1),
            "the first packet was never written"
        );
        let first = accept_within(&collector, "the first connection")?;
        let hold = reuse_port_socket()?;
        hold.bind(&addr.into())
            .map_err(|e| format!("hold the port, not listening: {e:?}"))?;
        super::test_sockets::close_stream_now(first);
        super::test_sockets::close_listener_now(collector);

        let intruder = std::net::TcpListener::bind(addr);
        assert!(
            matches!(&intruder, Err(e) if e.kind() == std::io::ErrorKind::AddrInUse),
            "no other socket may bind the collector's port between the two phases: {intruder:?}"
        );
        drop(intruder);

        let counters = sender.counters();
        assert!(
            send_until(&sender, || counters.failures(ExportFailure::Connect) > 0),
            "a redial refused by the collector's port must count as a connect failure: {:?}",
            counters.snapshot()
        );
        let snap = counters.snapshot();
        assert!(snap.sent >= 1, "the first packet counted as sent: {snap:?}");
        assert_eq!(
            snap.failures[ExportFailure::TlsHandshake.index()],
            0,
            "a plain TCP exporter never fails a handshake: {snap:?}"
        );
        Ok(())
    }

    // ── A collector that drops the SYN: every connect is bounded ─────────

    /// A loopback collector that accepts connections until
    /// [`SynDroppingCollector::start_dropping`], and from then on drops every
    /// SYN: no RST, no answer, a connect that waits. That is what a
    /// firewalled collector looks like from the sender. No firewall rule and no
    /// off-host address are involved.
    ///
    /// Which socket state drops a SYN differs by platform, measured in CI:
    ///
    /// * Linux drops a SYN to a listener whose accept queue is full, so a
    ///   backlog of 0 with one connection queued and never accepted drops every
    ///   further SYN. A socket that is bound but not listening is refused at once.
    /// * macOS answers a SYN to a full backlog-0 listener (the connect succeeded
    ///   on the macos-latest runner), and drops a SYN to a socket that is bound
    ///   but not listening (a connect to one timed out there). So the listener
    ///   is replaced by such a socket, bound to the same port with
    ///   `SO_REUSEPORT` before the listener closes, so the port is never free.
    ///
    /// [`SynDroppingCollector::start_dropping`] proves the premise on every
    /// platform with a probe connect that must run out of its own short bound,
    /// so a host that answered instead fails the fixture with that message.
    struct SynDroppingCollector {
        listener: Option<std::net::TcpListener>,
        addr: std::net::SocketAddr,
        /// What keeps the port dropping SYNs: the queued connection on Linux,
        /// the bound non-listening socket on macOS.
        _hold: Option<Box<dyn std::any::Any>>,
    }

    impl SynDroppingCollector {
        fn new() -> Result<Self, TestError> {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                .map_err(|e| format!("socket: {e:?}"))?;
            #[cfg(target_os = "macos")]
            socket
                .set_reuse_port(true)
                .map_err(|e| format!("SO_REUSEPORT on the collector: {e:?}"))?;
            socket
                .bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
                .map_err(|e| format!("bind collector: {e:?}"))?;
            socket.listen(0).map_err(|e| format!("listen: {e:?}"))?;
            let listener = std::net::TcpListener::from(socket);
            let addr = listener
                .local_addr()
                .map_err(|e| format!("collector addr: {e:?}"))?;
            Ok(Self {
                listener: Some(listener),
                addr,
                _hold: None,
            })
        }

        /// The listener, for a test that accepts a first connection.
        fn listener(&self) -> Result<&std::net::TcpListener, TestError> {
            self.listener
                .as_ref()
                .ok_or_else(|| "the collector already drops SYNs".into())
        }

        /// From now on every SYN to [`Self::addr`] is dropped; proven by a probe.
        fn start_dropping(&mut self) -> Result<(), TestError> {
            #[cfg(target_os = "macos")]
            {
                let hold = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                    .map_err(|e| format!("hold socket: {e:?}"))?;
                hold.set_reuse_port(true)
                    .map_err(|e| format!("SO_REUSEPORT on the hold socket: {e:?}"))?;
                hold.bind(&self.addr.into())
                    .map_err(|e| format!("bind the hold socket while the listener lives: {e:?}"))?;
                self.listener = None;
                self._hold = Some(Box::new(hold));
            }
            #[cfg(not(target_os = "macos"))]
            {
                let queued = std::net::TcpStream::connect_timeout(&self.addr, MUST_ARRIVE)
                    .map_err(|e| format!("the connection that fills the accept queue: {e:?}"))?;
                self._hold = Some(Box::new(queued));
            }
            let probe =
                std::net::TcpStream::connect_timeout(&self.addr, Duration::from_millis(300));
            assert!(
                matches!(&probe, Err(e) if e.kind() == std::io::ErrorKind::TimedOut),
                "fixture: the collector must drop the next SYN on this host, so a \
                 connect to it times out; got {probe:?}"
            );
            Ok(())
        }
    }

    /// Run `work` on its own thread and wait at most `bound` for it.
    ///
    /// An unbounded connect to a collector that drops the SYN blocks for the
    /// operating system's limit, about 127 seconds on Linux. Waiting on the
    /// test thread would turn the defect into a slow pass; this turns it into
    /// a failure at `bound`. A thread that is still blocked is left behind,
    /// and its connect ends when the test drops the listener.
    fn finishes_within<T: Send + 'static>(
        bound: Duration,
        what: &str,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, TestError> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        rx.recv_timeout(bound)
            .map_err(|e| format!("{what}: not finished within {bound:?} ({e})").into())
    }

    /// The kind of the I/O error at the bottom of a sender construction
    /// error, or the whole chain when there is none.
    fn root_io_kind(e: &anyhow::Error) -> Result<std::io::ErrorKind, String> {
        e.root_cause()
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind)
            .ok_or_else(|| format!("{e:#}"))
    }

    /// **The startup connect to a collector that drops the SYN fails within
    /// [`DEFAULT_HEP_SEND_TIMEOUT`]**, as a timeout, over `tcp`.
    ///
    /// Before the bound, `--hep-send` to such a collector sat in `connect` for
    /// the operating system's limit before the operator heard anything.
    #[test]
    fn a_tcp_startup_connect_to_a_collector_that_drops_the_syn_times_out_within_the_bound()
    -> Result<(), TestError> {
        let mut collector = SynDroppingCollector::new()?;
        let addr = collector.addr;
        collector.start_dropping()?;
        let outcome = finishes_within(
            2 * DEFAULT_HEP_SEND_TIMEOUT,
            "the startup TCP connect to a collector that drops the SYN",
            move || {
                HepSender::for_destination(
                    &OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &addr.to_string()),
                    HepSenderOpts {
                        transport: HepTransport::Tcp,
                        ..HepSenderOpts::default()
                    },
                )
                .map(|_| ())
                .map_err(|e| root_io_kind(&e))
            },
        )?;
        assert_eq!(
            outcome,
            Err(Ok(std::io::ErrorKind::TimedOut)),
            "a collector that never answers the SYN is a connect that timed out"
        );
        Ok(())
    }

    /// **The same bound holds over `tls`**: the TCP connect under the
    /// handshake is the one that waits, and it gives up as the plain one does.
    #[test]
    fn a_tls_startup_connect_to_a_collector_that_drops_the_syn_times_out_within_the_bound()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, _, _) = test_chain(dir.path())?;
        let mut collector = SynDroppingCollector::new()?;
        let addr = collector.addr;
        collector.start_dropping()?;
        let outcome = finishes_within(
            2 * DEFAULT_HEP_SEND_TIMEOUT,
            "the startup TLS connect to a collector that drops the SYN",
            move || {
                HepSender::for_destination(
                    &OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &addr.to_string()),
                    HepSenderOpts {
                        transport: HepTransport::Tls,
                        tls_ca: Some(&ca),
                        ..HepSenderOpts::default()
                    },
                )
                .map(|_| ())
                .map_err(|e| root_io_kind(&e))
            },
        )?;
        assert_eq!(
            outcome,
            Err(Ok(std::io::ErrorKind::TimedOut)),
            "a collector that never answers the SYN is a connect that timed out"
        );
        Ok(())
    }

    /// **A redial that the collector never answers counts as a `connect`
    /// failure within [`DEFAULT_HEP_SEND_TIMEOUT`]**, as a refused one does.
    ///
    /// The collector accepts the first connection, then its accept queue is
    /// filled and the connection dropped, so the sender's redial meets a
    /// dropped SYN. The redial runs on the delivery thread, and is bounded so
    /// a collector that never answers is noticed and retried on the backoff.
    #[test]
    fn a_redial_to_a_collector_that_drops_the_syn_counts_as_a_connect_failure_within_the_bound()
    -> Result<(), TestError> {
        use crate::capture::hep_export::ExportFailure;
        let mut collector = SynDroppingCollector::new()?;
        let addr = collector.addr;
        let sender = HepSender::for_destination(
            &OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &addr.to_string()),
            HepSenderOpts {
                transport: HepTransport::Tcp,
                ..HepSenderOpts::default()
            },
        )
        .map_err(|e| format!("connect: {e:?}"))?;
        send_one(&sender)
            .map_err(|e| format!("the first packet crosses the live connection: {e:?}"))?;
        let first = accept_within(collector.listener()?, "the first connection")?;
        collector.start_dropping()?;
        super::test_sockets::close_stream_now(first);

        // The write that finds the dropped connection fails first, and the
        // link then redials. Stop at the second failure of ANY kind, so a
        // timeout counted under the wrong kind fails on the assertion that
        // names the kind rather than on the deadline.
        let counters = sender.counters();
        let watched = counters.clone();
        let failed = finishes_within(
            2 * DEFAULT_HEP_SEND_TIMEOUT,
            "a redial to a collector that drops the SYN",
            move || {
                send_until(&sender, || {
                    watched.snapshot().failures.iter().sum::<u64>() > 1
                })
            },
        )?;
        let snap = counters.snapshot();
        assert!(failed, "the redial never failed: {snap:?}");
        assert!(
            snap.failures[ExportFailure::Connect.index()] > 0,
            "a redial the collector never answers must count as a connect failure: {snap:?}"
        );
        assert!(snap.sent >= 1, "the first packet counted as sent: {snap:?}");
        Ok(())
    }

    /// **A collector the sender no longer trusts counts as a `tls_handshake`
    /// failure.**
    ///
    /// The first collector presents a certificate from the CA the sender was
    /// given; it goes away and a second one comes up on the same port with a
    /// certificate from a stranger CA — a collector replaced, or an impostor.
    /// The TCP connection succeeds and the handshake does not, and that is
    /// what the count must say rather than "connect".
    #[test]
    fn a_collector_the_sender_no_longer_trusts_counts_as_a_tls_handshake_failure()
    -> Result<(), TestError> {
        use crate::capture::hep_export::ExportFailure;
        let trusted = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, cert, key) = test_chain(trusted.path())?;
        let stranger = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_, other_cert, other_key) = test_chain(stranger.path())?;

        // One socket for both collectors: the port stays bound from the first
        // collector's start to the second's, so no parallel test can take it
        // in between. Connections that arrive between them wait in its
        // accept queue for the second.
        let (held, bind) = loopback_tcp_listener()?;
        let first = CaptureConfig {
            duration: Some(Duration::from_secs(2)),
            ..CaptureConfig::default()
        };
        let (_rx1, done1) = start_listener(
            HepSocketSource::Tcp(
                held.try_clone()
                    .map_err(|e| format!("a second handle on the port: {e:?}"))?,
            ),
            HepTransport::Tls,
            Some((cert, key)),
            vec![],
            None,
            first,
        );
        let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &bind);
        let sender = HepSender::for_destination(
            &destination,
            HepSenderOpts {
                transport: HepTransport::Tls,
                tls_ca: Some(&ca),
                ..HepSenderOpts::default()
            },
        )
        .map_err(|e| format!("the trusted collector's handshake: {e:?}"))?;
        send_one(&sender)
            .map_err(|e| format!("the first packet crosses the trusted session: {e:?}"))?;
        // The second collector serves the same socket, so the first must be
        // gone: two collectors accepting from one queue would split the
        // connections between them.
        let first_exit = done1.recv_timeout(MUST_ARRIVE);
        assert!(
            matches!(first_exit, Ok(Ok(()))),
            "the first collector must have exited before its port is reused: {first_exit:?}"
        );

        let second = CaptureConfig {
            duration: Some(Duration::from_secs(15)),
            ..CaptureConfig::default()
        };
        let (_rx2, _done2) = start_listener(
            HepSocketSource::Tcp(held),
            HepTransport::Tls,
            Some((other_cert, other_key)),
            vec![],
            None,
            second,
        );
        let counters = sender.counters();
        assert!(
            send_until(&sender, || counters.failures(ExportFailure::TlsHandshake)
                > 0),
            "a collector presenting an untrusted certificate must count as a TLS \
             handshake failure: {:?}",
            counters.snapshot()
        );
        Ok(())
    }

    // Every failure kind under its own count is pinned against a scripted
    // link in `capture::hep_delivery`, where a failed attempt is retried
    // rather than lost.

    /// **A UDP exporter counts sends and claims nothing about delivery.** The
    /// kernel takes every datagram whether or not anything listens, so the
    /// count is of sends, and the snapshot says so in words.
    #[test]
    fn a_udp_sender_counts_sends_and_claims_no_delivery() -> Result<(), TestError> {
        let collector =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind collector: {e:?}"))?;
        let dest = collector
            .local_addr()
            .map_err(|e| format!("addr: {e:?}"))?
            .to_string();
        let sender = HepSender::new(&dest, 1, None, HepAuthMode::Plain)
            .map_err(|e| format!("sender: {e:?}"))?;
        for _ in 0..3 {
            send_one(&sender).map_err(|e| format!("send: {e:?}"))?;
        }
        // The delivery thread sends; wait for it rather than racing it.
        let counters = sender.counters();
        assert!(
            send_until_counted(&counters, 3),
            "three sends never counted: {:?}",
            counters.snapshot()
        );
        let snap = counters.snapshot();
        assert_eq!(snap.transport, "udp");
        assert_eq!(snap.sent, 3);
        assert_eq!(snap.failed(), 0);
        assert!(
            snap.delivery().contains("no delivery"),
            "{}",
            snap.delivery()
        );
        Ok(())
    }

    /// The certificate is checked against the host the operator dialed, with
    /// the port removed and a bracketed IPv6 literal unwrapped.
    ///
    /// Deriving it from anything else — the resolved address, a reverse lookup
    /// — is how a client ends up validating a name nobody asked for.
    #[test]
    fn the_verified_name_is_the_host_the_operator_dialed() -> Result<(), TestError> {
        assert_eq!(
            server_name_of("collector.example:9060").as_deref(),
            Some("collector.example")
        );
        assert_eq!(
            server_name_of("[2001:db8::1]:9060").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            server_name_of("192.0.2.10:9060").as_deref(),
            Some("192.0.2.10")
        );
        assert_eq!(
            server_name_of("collector.example").as_deref(),
            None,
            "a target with no port has no host/port split to trust"
        );
        assert_eq!(
            server_name_of("collector.example:sip").as_deref(),
            None,
            "a non-numeric port means the colon was not the port separator"
        );
        Ok(())
    }

    /// A private CA and an end-entity certificate for `127.0.0.1`, written as
    /// PEM into `dir` and returned as `(ca.pem, cert.pem, key.pem)`.
    ///
    /// A real chain, because rustls refuses a self-signed CA certificate
    /// offered as a server certificate (`CaUsedAsEndEntity`) — so a fixture
    /// that took the shortcut would prove the TLS path works only for a shape
    /// no collector actually has. The leaf carries `CA:FALSE`,
    /// `extendedKeyUsage=serverAuth` and the address the test dials, which is
    /// exactly what a certificate for a HEP collector needs.
    fn test_chain(
        dir: &std::path::Path,
    ) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf), TestError> {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose, SanType,
        };
        let ca_key = KeyPair::generate().map_err(|e| format!("CA key: {e:?}"))?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "sipnab HEP test CA");
        let ca_cert = ca_params
            .clone()
            .self_signed(&ca_key)
            .map_err(|e| format!("self-signed CA: {e:?}"))?;
        let issuer = Issuer::new(ca_params, &ca_key);

        let ee_key = KeyPair::generate().map_err(|e| format!("collector key: {e:?}"))?;
        let mut ee = CertificateParams::default();
        ee.is_ca = IsCa::ExplicitNoCa;
        ee.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        ee.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        ee.distinguished_name
            .push(DnType::CommonName, "sipnab HEP test collector");
        let ee_cert = ee
            .signed_by(&ee_key, &issuer)
            .map_err(|e| format!("issue the leaf: {e:?}"))?;

        let ca_path = dir.join("ca.pem");
        let cert_path = dir.join("collector.pem");
        let key_path = dir.join("collector.key");
        std::fs::write(&ca_path, ca_cert.pem()).map_err(|e| format!("write ca.pem: {e:?}"))?;
        std::fs::write(&cert_path, ee_cert.pem())
            .map_err(|e| format!("write collector.pem: {e:?}"))?;
        std::fs::write(&key_path, ee_key.serialize_pem())
            .map_err(|e| format!("write collector.key: {e:?}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod the key: {e:?}"))?;
        }
        Ok((ca_path, cert_path, key_path))
    }

    /// A TLS listener and a TLS sender carry a HEP packet end to end, over a
    /// handshake that really happened.
    ///
    /// The whole transport in one assertion: certificate loading, the server
    /// handshake, the client's verification against `--hep-tls-ca`, the
    /// framing inside the encrypted stream, and the packet arriving at the
    /// pipeline with its payload intact.
    #[test]
    fn a_tls_listener_and_sender_carry_a_packet_end_to_end() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, cert, key) = test_chain(dir.path())?;
        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            count: Some(2),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, done) = start_listener(
            socket,
            HepTransport::Tls,
            Some((cert, key)),
            vec![],
            None,
            config,
        );

        let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &bind);
        let sender = HepSender::for_destination(
            &destination,
            HepSenderOpts {
                capture_id: 23,
                transport: HepTransport::Tls,
                tls_ca: Some(&ca),
                ..HepSenderOpts::default()
            },
        )
        .map_err(|e| format!("the collector's certificate is issued by the named CA: {e:?}"))?;
        let endpoint = v4_endpoint();
        for body in [&b"ENCRYPTED-1"[..], b"ENCRYPTED-2"] {
            sender
                .send_payload(&endpoint, Utc::now(), HepProtocol::Sip, body)
                .map_err(|e| format!("send over TLS: {e:?}"))?;
        }

        let got = drain_payloads(&rx, 2)?;
        assert_eq!(got[0].as_slice(), b"ENCRYPTED-1");
        assert_eq!(got[1].as_slice(), b"ENCRYPTED-2");
        assert!(
            matches!(done.recv_timeout(MUST_ARRIVE), Ok(Ok(()))),
            "the TLS listener stops cleanly once the count is reached"
        );
        Ok(())
    }

    /// A collector whose certificate this sender will not accept is an error
    /// at STARTUP, not a counter climbing an hour later.
    ///
    /// rustls handshakes lazily: without completing it at construction the
    /// connection "succeeds", the operator is told forwarding is up, and the
    /// first SIP message is what discovers the certificate was never
    /// acceptable.
    #[test]
    fn a_collector_the_sender_will_not_trust_fails_at_startup() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_ca, cert, key) = test_chain(dir.path())?;
        // A second, unrelated CA: the collector's certificate is perfectly
        // valid and simply not issued by the one the operator named.
        let stranger = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (other_ca, _, _) = test_chain(stranger.path())?;

        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            duration: Some(Duration::from_secs(5)),
            ..CaptureConfig::default()
        };
        let (_rx, _done) = start_listener(
            socket,
            HepTransport::Tls,
            Some((cert, key)),
            vec![],
            None,
            config,
        );

        let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &bind);
        let err = match HepSender::for_destination(
            &destination,
            HepSenderOpts {
                transport: HepTransport::Tls,
                tls_ca: Some(&other_ca),
                ..HepSenderOpts::default()
            },
        ) {
            Ok(_) => return Err("a certificate from an unnamed issuer must not be accepted".into()),
            Err(e) => e,
        };
        let text = format!("{err:#}");
        assert!(
            text.contains("TLS session"),
            "the failure must name the handshake, not something further on: {text}"
        );
        Ok(())
    }

    /// A named CA is the WHOLE trust store, and a path that names nothing
    /// usable is an error rather than an empty one.
    ///
    /// Quietly adding the host's public roots beside a private collector's
    /// issuer would widen what this sender accepts far past what the operator
    /// asked for; quietly accepting an empty store would refuse every
    /// collector, which reads as a broken far end rather than a typo.
    #[test]
    fn a_named_ca_replaces_the_trust_store_rather_than_joining_it() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, _cert, _key) = test_chain(dir.path())?;

        let only = hep_tls_roots(Some(&ca), None).map_err(|e| format!("one CA loads: {e:?}"))?;
        assert_eq!(
            only.len(),
            1,
            "a named CA is the whole store — the host's roots must not join it"
        );

        let missing = dir.path().join("absent.pem");
        assert!(
            hep_tls_roots(Some(&missing), None).is_err(),
            "a CA path that cannot be read is an error, not an empty store"
        );

        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, b"# no certificate here\n").map_err(|e| format!("write: {e:?}"))?;
        let err = hep_tls_roots(Some(&empty), None)
            .err()
            .ok_or("a file with no certificate is an error")?;
        assert!(
            format!("{err:#}").contains("no certificate"),
            "the refusal must say what was missing: {err:#}"
        );
        Ok(())
    }

    /// `--hep-tls-extra-ca` ADDS its certificates to the host's bundle: the
    /// store holds both. The negative control is the same bundle without the
    /// extra file, which holds one.
    #[test]
    fn an_extra_ca_joins_the_host_bundle_rather_than_replacing_it() -> Result<(), TestError> {
        let host = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let extra = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (host_ca, _, _) = test_chain(host.path())?;
        let (extra_ca, _, _) = test_chain(extra.path())?;

        let joined = hep_tls_roots_from(None, Some(&extra_ca), Some(&host_ca))
            .map_err(|e| format!("the host bundle and the extra CA load: {e:?}"))?;
        assert_eq!(joined.len(), 2, "host root plus the extra CA");

        let host_only = hep_tls_roots_from(None, None, Some(&host_ca))
            .map_err(|e| format!("host bundle: {e:?}"))?;
        assert_eq!(
            host_only.len(),
            1,
            "without the extra CA only the host root"
        );
        Ok(())
    }

    /// `--hep-tls-ca` still REPLACES the store when a host bundle exists:
    /// adding `--hep-tls-extra-ca` as a second option must not have changed
    /// the first.
    #[test]
    fn a_named_ca_still_ignores_the_host_bundle() -> Result<(), TestError> {
        let host = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let named = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (host_ca, _, _) = test_chain(host.path())?;
        let (named_ca, _, _) = test_chain(named.path())?;
        let only = hep_tls_roots_from(Some(&named_ca), None, Some(&host_ca))
            .map_err(|e| format!("loads: {e:?}"))?;
        assert_eq!(only.len(), 1, "the named CA is the whole store");
        Ok(())
    }

    /// An extra CA on a host with no bundle is refused, naming both options:
    /// the operator asked for "the host's roots and this one", and silently
    /// trusting only this one would be the replace behavior they did not
    /// choose.
    #[test]
    fn an_extra_ca_with_no_host_bundle_is_refused_naming_both_options() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (extra_ca, _, _) = test_chain(dir.path())?;
        let err = hep_tls_roots_from(None, Some(&extra_ca), None)
            .err()
            .ok_or("no host bundle to add to")?;
        let text = format!("{err:#}");
        assert!(
            text.contains("--hep-tls-extra-ca") && text.contains("--hep-tls-ca"),
            "the refusal must name the option given and the one to use instead: {text}"
        );
        Ok(())
    }

    /// An extra CA file with no certificate in it is an error, not a no-op.
    #[test]
    fn an_extra_ca_file_with_no_certificate_is_refused() -> Result<(), TestError> {
        let host = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (host_ca, _, _) = test_chain(host.path())?;
        let empty = host.path().join("empty-extra.pem");
        std::fs::write(&empty, b"# no certificate here\n").map_err(|e| format!("write: {e:?}"))?;
        let err = hep_tls_roots_from(None, Some(&empty), Some(&host_ca))
            .err()
            .ok_or("an empty extra CA is an error")?;
        let text = format!("{err:#}");
        assert!(
            text.contains("no certificate") && text.contains("empty-extra.pem"),
            "the refusal must name the file and what was missing: {text}"
        );
        Ok(())
    }

    /// Both options at once are refused, naming both: one says "only this
    /// CA", the other "the host's roots and this CA".
    #[test]
    fn a_named_ca_and_an_extra_ca_together_are_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, _, _) = test_chain(dir.path())?;
        let err = hep_tls_roots_from(Some(&ca), Some(&ca), Some(&ca))
            .err()
            .ok_or("replace and add at once is contradictory")?;
        let text = format!("{err:#}");
        assert!(
            text.contains("--hep-tls-ca") && text.contains("--hep-tls-extra-ca"),
            "the refusal must name both options: {text}"
        );
        Ok(())
    }

    /// Through the real sender: a collector whose certificate is issued by
    /// the extra CA is accepted on a host whose bundle does not hold that CA.
    /// Without a host bundle (a minimal container) the sender refuses at
    /// startup instead, and that refusal is asserted.
    #[test]
    fn the_sender_trusts_a_collector_issued_by_the_extra_ca() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, cert, key) = test_chain(dir.path())?;
        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            count: Some(1),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, _done) = start_listener(
            socket,
            HepTransport::Tls,
            Some((cert, key)),
            vec![],
            None,
            config,
        );
        let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &bind);
        let sent = HepSender::for_destination(
            &destination,
            HepSenderOpts {
                transport: HepTransport::Tls,
                tls_extra_ca: Some(&ca),
                ..HepSenderOpts::default()
            },
        );
        match crate::tls_files::host_ca_bundle() {
            Some(_) => {
                let sender = sent.map_err(|e| {
                    format!("the extra CA issued the collector's certificate: {e:?}")
                })?;
                sender
                    .send_payload(&v4_endpoint(), Utc::now(), HepProtocol::Sip, b"EXTRA-CA")
                    .map_err(|e| format!("send over TLS: {e:?}"))?;
                assert_eq!(drain_payloads(&rx, 1)?[0].as_slice(), b"EXTRA-CA");
            }
            None => {
                let text = match sent {
                    Ok(_) => return Err("no host bundle: an extra CA has nothing to join".into()),
                    Err(e) => format!("{e:#}"),
                };
                assert!(text.contains("--hep-tls-ca"), "{text}");
            }
        }
        Ok(())
    }

    /// An unreadable `--hep-tls-key` is refused naming the flag, the path
    /// and the reason, by the rule the other TLS listeners use.
    #[test]
    fn an_unreadable_hep_tls_key_names_the_flag_and_reason() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_ca, cert, _key) = test_chain(dir.path())?;
        let absent = dir.path().join("absent.key");
        let err = hep_tls_server_config(Some(&cert), Some(&absent))
            .err()
            .ok_or("an unreadable key must be refused")?
            .to_string();
        assert!(err.starts_with("--hep-tls-key: "), "names the flag: {err}");
        assert!(
            err.contains(&*absent.to_string_lossy()),
            "names the path: {err}"
        );
        assert!(err.contains("No such file or directory"), "says why: {err}");
        Ok(())
    }

    /// A private key any local account can read is refused.
    ///
    /// A tool that loads it anyway lets the operator believe the HEP listener
    /// is theirs alone while any user on the host can impersonate it.
    /// Group-readable stays allowed on purpose: `root:sipnab 0640` is how a
    /// key is normally handed to a service account.
    #[cfg(unix)]
    #[test]
    fn a_world_readable_tls_key_is_refused() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (_ca, cert, key) = test_chain(dir.path())?;

        hep_tls_server_config(Some(&cert), Some(&key))
            .map_err(|e| format!("mode 600 is acceptable: {e:?}"))?;

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod: {e:?}"))?;
        let err = hep_tls_server_config(Some(&cert), Some(&key))
            .err()
            .ok_or("a world-readable key must be refused")?;
        let text = format!("{err:#}");
        assert!(
            text.contains("can be read by every user"),
            "the refusal must say what is wrong with the file: {text}"
        );

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640))
            .map_err(|e| format!("chmod: {e:?}"))?;
        hep_tls_server_config(Some(&cert), Some(&key))
            .map_err(|e| format!("group-readable is how a key reaches a service account: {e:?}"))?;
        Ok(())
    }

    /// A loopback TCP listener on a port the kernel chose, and its address.
    ///
    /// The socket stays bound until the listener under test takes it over, so
    /// no parallel test can be given the port in between.
    fn loopback_tcp_listener() -> Result<(std::net::TcpListener, String), TestError> {
        let l = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("bind a loopback port: {e:?}"))?;
        let addr = l
            .local_addr()
            .map_err(|e| format!("local_addr: {e:?}"))?
            .to_string();
        Ok((l, addr))
    }

    /// [`loopback_tcp_listener`], ready to hand to [`start_listener`].
    fn loopback_tcp() -> Result<(HepSocketSource, String), TestError> {
        let (l, addr) = loopback_tcp_listener()?;
        Ok((HepSocketSource::Tcp(l), addr))
    }

    /// A loopback UDP socket on a port the kernel chose, and its address,
    /// ready to hand to [`start_listener`] or [`capture_hep_on`].
    fn loopback_udp() -> Result<(HepSocketSource, String), TestError> {
        let u =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind a loopback port: {e:?}"))?;
        let addr = u
            .local_addr()
            .map_err(|e| format!("local_addr: {e:?}"))?
            .to_string();
        Ok((HepSocketSource::Udp(u), addr))
    }

    /// A HEP v3 packet with `body` as its payload and `capture_id` stamped on
    /// it, ready to be written straight onto a stream.
    fn hep3_from(capture_id: u32, auth: Option<&str>, body: &[u8]) -> Vec<u8> {
        build_hep_v3(
            &v4_endpoint(),
            Utc.timestamp_opt(1_700_000_000, 0)
                .single()
                .unwrap_or_default(),
            HepProtocol::Sip,
            capture_id,
            auth,
            body,
        )
    }

    // ── The test harness's port reservation (PORT-RACE-HEP) ─────────────
    //
    // CI's Coverage job on b7aa8344 failed
    // `a_collector_the_sender_no_longer_trusts_counts_as_a_tls_handshake_failure`
    // with "Failed to bind HEP listener on '127.0.0.1:24447': Address already
    // in use". The harness reserved a port by binding it, read the number,
    // DROPPED the socket, and asked the listener to bind the number again; in
    // that gap any parallel test could take it. Each test below puts a
    // parallel test's bind INTO the gap, so the race is not left to timing.

    /// A TCP listener the harness starts is still the one serving its port
    /// when another test tries to bind that port first.
    #[test]
    fn a_tcp_test_listener_keeps_its_port_from_a_parallel_bind() -> Result<(), TestError> {
        use std::io::Write;
        let (socket, bind) = loopback_tcp()?;
        // What a parallel test does in the gap. It may only fail.
        let _intruder = std::net::TcpListener::bind(&bind);
        let config = CaptureConfig {
            count: Some(1),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, _done) = start_listener(socket, HepTransport::Tcp, None, vec![], None, config);
        let mut agent =
            std::net::TcpStream::connect(&bind).map_err(|e| format!("agent connects: {e:?}"))?;
        agent
            .write_all(&hep3_from(1, None, b"MINE"))
            .map_err(|e| format!("write: {e:?}"))?;
        assert_eq!(drain_payloads(&rx, 1)?, vec![b"MINE".to_vec()]);
        Ok(())
    }

    /// A UDP listener the harness starts is still the one serving its port
    /// when another test tries to bind that port first.
    #[test]
    fn a_udp_test_listener_keeps_its_port_from_a_parallel_bind() -> Result<(), TestError> {
        let (socket, bind) = loopback_udp()?;
        // What a parallel test does in the gap. It may only fail.
        let _intruder = UdpSocket::bind(&bind);
        let config = CaptureConfig {
            count: Some(1),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, _done) = start_listener(socket, HepTransport::Udp, None, vec![], None, config);
        let sender = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind sender: {e:?}"))?;
        sender
            .send_to(&hep3_from(1, None, b"MINE"), &bind)
            .map_err(|e| format!("send: {e:?}"))?;
        assert_eq!(drain_payloads(&rx, 1)?, vec![b"MINE".to_vec()]);
        Ok(())
    }

    /// A collector replaced on the same address — the shape of the test that
    /// failed — keeps the port between the first collector's exit and the
    /// second one's start.
    #[test]
    fn a_replaced_test_collector_keeps_its_port_from_a_parallel_bind() -> Result<(), TestError> {
        use std::io::Write;
        let (held, bind) = loopback_tcp_listener()?;
        let first = CaptureConfig {
            duration: Some(Duration::from_millis(300)),
            ..CaptureConfig::default()
        };
        let (_rx1, done1) = start_listener(
            HepSocketSource::Tcp(
                held.try_clone()
                    .map_err(|e| format!("a second handle on the port: {e:?}"))?,
            ),
            HepTransport::Tcp,
            None,
            vec![],
            None,
            first,
        );
        let first_exit = done1.recv_timeout(MUST_ARRIVE);
        assert!(
            matches!(first_exit, Ok(Ok(()))),
            "the first collector must have exited: {first_exit:?}"
        );
        // What a parallel test does between the two collectors.
        let _intruder = std::net::TcpListener::bind(&bind);
        let second = CaptureConfig {
            count: Some(1),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx2, _done2) = start_listener(
            HepSocketSource::Tcp(held),
            HepTransport::Tcp,
            None,
            vec![],
            None,
            second,
        );
        let mut agent =
            std::net::TcpStream::connect(&bind).map_err(|e| format!("agent connects: {e:?}"))?;
        agent
            .write_all(&hep3_from(1, None, b"MINE"))
            .map_err(|e| format!("write: {e:?}"))?;
        assert_eq!(drain_payloads(&rx2, 1)?, vec![b"MINE".to_vec()]);
        Ok(())
    }

    /// Start a real listener on `socket` and hand back the pipeline it feeds.
    ///
    /// The socket is one the test already bound (see [`loopback_tcp`] and
    /// [`loopback_udp`]): handing the listener a port NUMBER instead leaves the
    /// port free between the test choosing it and the listener binding it.
    ///
    /// Every field the caller does not care about takes the value the CLI
    /// defaults would give it, so a test that says "TCP, no auth" is reading
    /// the same listener an operator gets.
    fn start_listener(
        socket: HepSocketSource,
        transport: HepTransport,
        tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
        allowlist: Vec<CidrRange>,
        auth_key: Option<String>,
        config: CaptureConfig,
    ) -> (
        crate::capture::channel::PacketRx,
        std::sync::mpsc::Receiver<std::result::Result<(), String>>,
    ) {
        start_listener_with_handshake(
            socket,
            transport,
            tls,
            allowlist,
            auth_key,
            config,
            HEP_TLS_HANDSHAKE_TIMEOUT,
        )
    }

    /// [`start_listener`] with a TLS handshake deadline of `handshake`.
    fn start_listener_with_handshake(
        socket: HepSocketSource,
        transport: HepTransport,
        tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
        allowlist: Vec<CidrRange>,
        auth_key: Option<String>,
        config: CaptureConfig,
        handshake: Duration,
    ) -> (
        crate::capture::channel::PacketRx,
        std::sync::mpsc::Receiver<std::result::Result<(), String>>,
    ) {
        use std::sync::mpsc;
        let (tx, rx) = crate::capture::channel::packet_channel(64);
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let opts = HepListenerOpts {
                allowlist: &allowlist,
                rate_limit: 1_000_000,
                per_peer_rate_limit: 0,
                max_tracked_peers: crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS,
                auth_key: auth_key.as_deref(),
                auth_mode: HepAuthMode::Plain,
                hmac_window_secs: DEFAULT_HMAC_WINDOW_SECS,
                transport,
                tls_cert: tls.as_ref().map(|(c, _)| c.as_path()),
                tls_key: tls.as_ref().map(|(_, k)| k.as_path()),
                silence_warn_after: HEP_IDLE_WARN_AFTER,
            };
            let r = capture_hep_on(socket, &config, tx, &opts, Some(ready_tx), handshake);
            let _ = done_tx.send(r.map_err(|e| format!("{e:#}")));
        });
        let ready = ready_rx.recv_timeout(MUST_ARRIVE);
        assert!(
            matches!(ready, Ok(Ok(()))),
            "the listener must report a successful start: {ready:?}"
        );
        (rx, done_rx)
    }

    /// The payloads that reached the pipeline, in arrival order.
    fn drain_payloads(
        rx: &crate::capture::channel::PacketRx,
        want: usize,
    ) -> Result<Vec<Vec<u8>>, TestError> {
        let mut got = Vec::new();
        for _ in 0..want {
            match rx.recv_timeout(MUST_ARRIVE) {
                Ok(p) => got.push(p.data.to_vec()),
                Err(e) => {
                    return Err(format!("expected {want} packets, got {}: {e}", got.len()).into());
                }
            }
        }
        Ok(got)
    }

    /// A TCP listener reads a stream of HEP packets and delivers every one of
    /// them, from a sender that is the real `--hep-send` code path.
    ///
    /// Both halves of the feature in one assertion: a sender that framed the
    /// stream its own way, or a listener that read one packet per `read()`,
    /// would each fail here while a single-packet test passed.
    #[test]
    fn a_tcp_listener_delivers_every_packet_a_real_sender_writes() -> Result<(), TestError> {
        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            count: Some(3),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, done) = start_listener(socket, HepTransport::Tcp, None, vec![], None, config);

        let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &bind);
        let sender = HepSender::for_destination(
            &destination,
            HepSenderOpts {
                capture_id: 11,
                transport: HepTransport::Tcp,
                ..HepSenderOpts::default()
            },
        )
        .map_err(|e| format!("the listener is up, so the connection must succeed: {e:?}"))?;
        let endpoint = v4_endpoint();
        let bodies: [&[u8]; 3] = [
            b"OPTIONS sip:a@b SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n",
            b"INVITE sip:a@b SIP/2.0\r\nCSeq: 2 INVITE\r\n\r\n",
            b"BYE sip:a@b SIP/2.0\r\nCSeq: 3 BYE\r\n\r\n",
        ];
        for body in bodies {
            sender
                .send_payload(&endpoint, Utc::now(), HepProtocol::Sip, body)
                .map_err(|e| format!("send over TCP: {e:?}"))?;
        }

        let got = drain_payloads(&rx, bodies.len())?;
        for (payload, body) in got.iter().zip(bodies) {
            assert_eq!(payload.as_slice(), body, "the payload crosses verbatim");
        }
        assert!(
            matches!(done.recv_timeout(MUST_ARRIVE), Ok(Ok(()))),
            "the listener stops cleanly once the count is reached"
        );
        Ok(())
    }

    /// A TCP listener stopped by `--duration` delivers every packet that
    /// reached it before the deadline (CAP-2).
    ///
    /// The pipeline holds 64 packets and nothing reads it until the deadline
    /// has passed, so at the stop the rest sit in the reader's buffer and the
    /// socket. The reader used to check the stop before forwarding them, and
    /// returned with them unread: a run lost the packets its sender had
    /// already delivered.
    #[test]
    fn a_duration_stop_delivers_what_the_peer_sent_before_it() -> Result<(), TestError> {
        duration_stop_delivers_a_burst(HepTransport::Tcp, None, |bind| {
            // A plain socket, so "sent" means written to the kernel, not
            // queued in a sender thread.
            Ok(Box::new(std::net::TcpStream::connect(bind)?))
        })
    }

    /// The same over TLS: the reader drains through the TLS session.
    #[test]
    fn a_duration_stop_delivers_what_a_tls_peer_sent_before_it() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, cert, key) = test_chain(dir.path())?;
        duration_stop_delivers_a_burst(HepTransport::Tls, Some((cert, key)), move |bind| {
            let mut roots = rustls::RootCertStore::empty();
            for c in crate::tls_files::pem_certificates(&ca)? {
                roots.add(c)?;
            }
            let cfg = rustls::ClientConfig::builder_with_provider(crate::tls_files::provider())
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from("127.0.0.1")?;
            let conn = rustls::ClientConnection::new(std::sync::Arc::new(cfg), name)?;
            Ok(Box::new(rustls::StreamOwned::new(
                conn,
                std::net::TcpStream::connect(bind)?,
            )))
        })
    }

    /// Start a listener on `transport` with a 1.5 s `--duration`, write up to
    /// 300 packets through the stream `connect` opens while the deadline has
    /// not passed, read nothing until it has, and require every packet
    /// written.
    ///
    /// What is required is COUNTED, not assumed: the test once wrote all 300
    /// and asserted, as a precondition, that it had done so inside the 1.5 s,
    /// a bet that a loaded host can lose before a single packet is wrong.
    /// Now each packet is written, and flushed to the kernel, only while the
    /// test's own clock is short of the deadline; the listener started after
    /// that clock did, so every packet counted was sent before the
    /// listener's deadline. An attempt that wrote nothing in time is no
    /// evidence and is made again, up to [`BURST_ATTEMPTS`].
    fn duration_stop_delivers_a_burst(
        transport: HepTransport,
        tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
        connect: impl Fn(&str) -> Result<Box<dyn std::io::Write>, TestError>,
    ) -> Result<(), TestError> {
        for _ in 0..BURST_ATTEMPTS {
            if let Some((got, sent, written, stopped)) =
                duration_stop_burst_once(transport, tls.clone(), &connect)?
            {
                assert!(
                    (sent..=written).contains(&got),
                    "every packet sent before the deadline is delivered, and no \
                     more than were written ({transport}): {got} delivered, {sent} \
                     sent in time, {written} written"
                );
                assert!(stopped, "the listener stops cleanly at the deadline");
                return Ok(());
            }
        }
        Err(format!(
            "no packet could be written inside the 1.5 s deadline in {BURST_ATTEMPTS} \
             attempts ({transport}): this host was too slow to OBSERVE the stop's drain"
        )
        .into())
    }

    /// What opens the peer's stream to a listener's bound address.
    type BurstPeer<'a> = dyn Fn(&str) -> Result<Box<dyn std::io::Write>, TestError> + 'a;

    /// Attempts of [`duration_stop_delivers_a_burst`] before it gives up.
    const BURST_ATTEMPTS: usize = 3;

    /// One attempt of [`duration_stop_delivers_a_burst`].
    ///
    /// # Returns
    ///
    /// `None` when no packet was written before the deadline; else the
    /// packets delivered, the packets written before the deadline, the
    /// packets written in all (one more when the last write ended past the
    /// deadline), and whether the listener stopped cleanly.
    fn duration_stop_burst_once(
        transport: HepTransport,
        tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
        connect: &BurstPeer<'_>,
    ) -> Result<Option<(usize, usize, usize, bool)>, TestError> {
        const MOST: usize = 300;
        let (socket, bind) = loopback_tcp()?;
        let deadline = Duration::from_millis(1500);
        let config = CaptureConfig {
            duration: Some(deadline),
            ..CaptureConfig::default()
        };
        let started = Instant::now();
        let until = started + deadline;
        let (rx, done) = start_listener(socket, transport, tls, vec![], None, config);
        let mut peer = connect(&bind)?;
        let endpoint = v4_endpoint();
        let mut sent = 0usize;
        let mut written = 0usize;
        for n in 0..MOST {
            let body = format!("OPTIONS sip:a@b SIP/2.0\r\nCSeq: {n} OPTIONS\r\n\r\n");
            let frame = build_hep_v3(
                &endpoint,
                Utc::now(),
                HepProtocol::Sip,
                12,
                None,
                body.as_bytes(),
            );
            if Instant::now() >= until {
                break;
            }
            peer.write_all(&frame)?;
            peer.flush()?;
            written += 1;
            if Instant::now() >= until {
                // Written, but perhaps after the deadline: allowed, not
                // required. Nothing more is written.
                break;
            }
            sent += 1;
        }
        // Read nothing until the deadline has passed (a lower bound only:
        // the channel holds 64, so the rest stay unread in the socket).
        std::thread::sleep(
            (until + Duration::from_millis(500)).saturating_duration_since(Instant::now()),
        );
        let (got, stopped) = deliveries_until_stopped(&rx, &done);
        // Held open to here: the stop, not the peer, ends the connection.
        drop(peer);
        if sent == 0 {
            return Ok(None);
        }
        Ok(Some((got, sent, written, stopped)))
    }

    /// A HEP v3 frame carrying OPTIONS number `n` between RFC 5737 addresses.
    fn backlog_frame(n: usize) -> Vec<u8> {
        let endpoint = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        let body = format!("OPTIONS sip:a@example.com SIP/2.0\r\nCSeq: {n} OPTIONS\r\n\r\n");
        build_hep_v3(
            &endpoint,
            Utc::now(),
            HepProtocol::Sip,
            12,
            None,
            body.as_bytes(),
        )
    }

    /// `count` frames, numbered from `first`, laid end to end.
    fn backlog_burst(first: usize, count: usize) -> Vec<u8> {
        (first..first + count).flat_map(backlog_frame).collect()
    }

    /// A `--duration` that has passed when the listener starts.
    ///
    /// The CLI refuses a zero `--duration`; the listener is handed one here
    /// only to place its stop before its first accept.
    ///
    /// The accept loop's first pass finds the deadline reached before it has
    /// accepted anything, so a connection the test made before the start is,
    /// at the stop, one the kernel completed and sipnab had not accepted,
    /// however loaded the host is. A later deadline would race the accept
    /// loop, which takes a waiting connection within [`HEP_ACCEPT_POLL`].
    fn stopped_at_start() -> CaptureConfig {
        CaptureConfig {
            duration: Some(Duration::ZERO),
            ..CaptureConfig::default()
        }
    }

    /// Read the pipeline until every sender has gone, then take the
    /// listener's own result.
    ///
    /// The bound is twice [`MUST_ARRIVE`], far above the drain budgets, so a
    /// loaded host does not trip it; a listener that never stops trips it.
    ///
    /// # Returns
    ///
    /// The number of packets delivered, and whether the listener stopped
    /// cleanly within the bound.
    fn deliveries_until_stopped(
        rx: &crate::capture::channel::PacketRx,
        done: &std::sync::mpsc::Receiver<std::result::Result<(), String>>,
    ) -> (usize, bool) {
        let bound = Instant::now() + 2 * MUST_ARRIVE;
        let mut got = 0usize;
        while Instant::now() < bound {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(_) => got += 1,
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            }
        }
        let left = bound.saturating_duration_since(Instant::now());
        (got, matches!(done.recv_timeout(left), Ok(Ok(()))))
    }

    /// A `--duration` stop serves a TCP connection the kernel had completed
    /// and sipnab had not yet accepted, and delivers what its peer sent
    /// before the deadline (CAP-2).
    ///
    /// The accept loop used to stop accepting at the deadline, so such a
    /// connection was closed with everything on it unread: 0 of 300.
    #[test]
    fn a_duration_stop_serves_a_connection_waiting_in_the_backlog() -> Result<(), TestError> {
        use std::io::Write;
        const SENT: usize = 300;
        let (socket, bind) = loopback_tcp()?;
        let mut peer = std::net::TcpStream::connect(&bind)?;
        peer.write_all(&backlog_burst(0, SENT))?;
        let (rx, done) = start_listener(
            socket,
            HepTransport::Tcp,
            None,
            vec![],
            None,
            stopped_at_start(),
        );
        let (got, stopped) = deliveries_until_stopped(&rx, &done);
        drop(peer);
        assert_eq!(
            got, SENT,
            "every packet on the waiting connection is delivered"
        );
        assert!(stopped, "the listener stops cleanly");
        Ok(())
    }

    /// The same for every connection waiting in the backlog, not only the
    /// first.
    #[test]
    fn a_duration_stop_serves_every_connection_waiting_in_the_backlog() -> Result<(), TestError> {
        use std::io::Write;
        const PEERS: usize = 5;
        const EACH: usize = 60;
        let (socket, bind) = loopback_tcp()?;
        let mut peers = Vec::with_capacity(PEERS);
        for p in 0..PEERS {
            let mut peer = std::net::TcpStream::connect(&bind)?;
            peer.write_all(&backlog_burst(p * EACH, EACH))?;
            peers.push(peer);
        }
        let (rx, done) = start_listener(
            socket,
            HepTransport::Tcp,
            None,
            vec![],
            None,
            stopped_at_start(),
        );
        let (got, stopped) = deliveries_until_stopped(&rx, &done);
        drop(peers);
        assert_eq!(
            got,
            PEERS * EACH,
            "every packet on every waiting connection is delivered"
        );
        assert!(stopped, "the listener stops cleanly");
        Ok(())
    }

    /// A waiting connection whose peer sent nothing holds the stop no longer
    /// than one read timeout, and delivers nothing.
    #[test]
    fn a_backlogged_peer_that_sent_nothing_does_not_hold_the_stop() -> Result<(), TestError> {
        let (socket, bind) = loopback_tcp()?;
        let peer = std::net::TcpStream::connect(&bind)?;
        let (rx, done) = start_listener(
            socket,
            HepTransport::Tcp,
            None,
            vec![],
            None,
            stopped_at_start(),
        );
        let (got, stopped) = deliveries_until_stopped(&rx, &done);
        // Held open to here: the stop, not the peer, ends the connection.
        drop(peer);
        assert_eq!(got, 0, "a silent peer delivers nothing");
        assert!(stopped, "a silent waiting peer does not hold the stop");
        Ok(())
    }

    /// A waiting connection whose peer goes on sending after the stop
    /// delivers what it sent before it and cannot hold the stop open: the
    /// reader's drain budget ends it.
    #[test]
    fn a_backlogged_peer_that_keeps_sending_cannot_hold_the_stop() -> Result<(), TestError> {
        use std::io::Write;
        const BEFORE: usize = 50;
        let (socket, bind) = loopback_tcp()?;
        let mut peer = std::net::TcpStream::connect(&bind)?;
        peer.write_all(&backlog_burst(0, BEFORE))?;
        let mut writer = peer.try_clone()?;
        let (rx, done) = start_listener(
            socket,
            HepTransport::Tcp,
            None,
            vec![],
            None,
            stopped_at_start(),
        );
        // Writes until the listener closes the connection.
        let sender = std::thread::spawn(move || {
            let mut n = BEFORE;
            while writer.write_all(&backlog_frame(n)).is_ok() {
                n += 1;
            }
        });
        let (got, stopped) = deliveries_until_stopped(&rx, &done);
        drop(peer);
        assert!(
            stopped,
            "a peer that never stops sending does not hold the stop"
        );
        assert!(
            got >= BEFORE,
            "what the peer sent before the stop is delivered: {got} of {BEFORE}"
        );
        sender.join().map_err(|_| "the sender thread panicked")?;
        Ok(())
    }

    /// A TLS client for the chain under `ca`, whose handshake starts on a
    /// connection to `bind` before the listener has accepted it.
    ///
    /// The ClientHello is written and `payload` is queued in the session.
    /// TLS sends no application data before the handshake completes, so
    /// this is all a TLS peer can have sent on a connection nobody has
    /// accepted.
    fn tls_peer_in_backlog(
        ca: &std::path::Path,
        bind: &str,
        payload: &[u8],
    ) -> Result<(rustls::ClientConnection, std::net::TcpStream), TestError> {
        use std::io::Write;
        let mut roots = rustls::RootCertStore::empty();
        for c in crate::tls_files::pem_certificates(ca)? {
            roots.add(c)?;
        }
        let cfg = rustls::ClientConfig::builder_with_provider(crate::tls_files::provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1")?;
        let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(cfg), name)?;
        conn.writer().write_all(payload)?;
        let mut sock = std::net::TcpStream::connect(bind)?;
        while conn.wants_write() {
            conn.write_tls(&mut sock)?;
        }
        Ok((conn, sock))
    }

    /// The TLS twin of
    /// [`a_duration_stop_serves_a_connection_waiting_in_the_backlog`]: the
    /// handshake on the waiting connection is completed, and what the peer
    /// queued before the deadline is delivered.
    ///
    /// Two rules lost it: the accept loop stopped accepting at the deadline,
    /// and a handshake was given up as soon as the listener wound down.
    #[test]
    fn a_duration_stop_serves_a_tls_connection_waiting_in_the_backlog() -> Result<(), TestError> {
        const SENT: usize = 200;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, cert, key) = test_chain(dir.path())?;
        let (socket, bind) = loopback_tcp()?;
        let (mut conn, mut sock) = tls_peer_in_backlog(&ca, &bind, &backlog_burst(0, SENT))?;
        let (rx, done) = start_listener(
            socket,
            HepTransport::Tls,
            Some((cert, key)),
            vec![],
            None,
            stopped_at_start(),
        );
        // The peer answers the handshake and sends what it queued. An error
        // here is a listener that closed the connection, which the count
        // below reports.
        let client = std::thread::spawn(move || {
            while conn.is_handshaking() || conn.wants_write() {
                if conn.complete_io(&mut sock).is_err() {
                    return;
                }
            }
            // Held open until the listener closes it.
            let mut sink = [0u8; 256];
            while matches!(std::io::Read::read(&mut sock, &mut sink), Ok(n) if n > 0) {}
        });
        let (got, stopped) = deliveries_until_stopped(&rx, &done);
        client.join().map_err(|_| "the TLS peer thread panicked")?;
        assert_eq!(
            got, SENT,
            "every packet the TLS peer queued before the deadline is delivered"
        );
        assert!(stopped, "the listener stops cleanly");
        Ok(())
    }

    /// A waiting TLS connection whose peer never answers the handshake holds
    /// the stop for the drain budget, not for the whole handshake timeout.
    ///
    /// The handshake timeout is made an hour here, so a stop that waited for
    /// it would not end inside [`deliveries_until_stopped`]'s bound (twice
    /// [`MUST_ARRIVE`]), and that bound only ends a hang: no clock is read
    /// by the test. (It once asserted "under the 10 s
    /// [`HEP_TLS_HANDSHAKE_TIMEOUT`]", a margin a host under a signal storm
    /// used up at 14.1 s.)
    #[test]
    fn a_backlogged_tls_peer_that_stalls_its_handshake_cannot_hold_the_stop()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let (ca, cert, key) = test_chain(dir.path())?;
        let (socket, bind) = loopback_tcp()?;
        // The ClientHello is sent and the peer then says nothing more.
        let (_conn, sock) = tls_peer_in_backlog(&ca, &bind, b"")?;
        let (rx, done) = start_listener_with_handshake(
            socket,
            HepTransport::Tls,
            Some((cert, key)),
            vec![],
            None,
            stopped_at_start(),
            Duration::from_secs(3600),
        );
        let (got, stopped) = deliveries_until_stopped(&rx, &done);
        drop(sock);
        assert_eq!(got, 0, "a stalled handshake delivers nothing");
        assert!(
            stopped,
            "the listener did not stop: a stalled handshake held the stop past the \
             drain budget"
        );
        Ok(())
    }

    /// Several agents share one TCP listener, and each keeps its own identity.
    ///
    /// A listener that served one connection at a time would pass every
    /// single-peer test and then, in an estate, silently hold the second proxy
    /// at the accept queue until the first one restarted.
    #[test]
    fn a_tcp_listener_serves_several_agents_at_once() -> Result<(), TestError> {
        use std::io::Write;
        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            count: Some(4),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, _done) = start_listener(socket, HepTransport::Tcp, None, vec![], None, config);

        let mut a = std::net::TcpStream::connect(&bind)
            .map_err(|e| format!("first agent connects: {e:?}"))?;
        let mut b = std::net::TcpStream::connect(&bind)
            .map_err(|e| format!("second agent connects: {e:?}"))?;
        // Interleaved on purpose: if the listener finished one connection
        // before starting the next, `b`'s first packet could not arrive
        // between `a`'s two.
        a.write_all(&hep3_from(1, None, b"A1"))
            .map_err(|e| format!("a1: {e:?}"))?;
        b.write_all(&hep3_from(2, None, b"B1"))
            .map_err(|e| format!("b1: {e:?}"))?;
        a.write_all(&hep3_from(1, None, b"A2"))
            .map_err(|e| format!("a2: {e:?}"))?;
        b.write_all(&hep3_from(2, None, b"B2"))
            .map_err(|e| format!("b2: {e:?}"))?;

        let mut got: Vec<Vec<u8>> = drain_payloads(&rx, 4)?;
        got.sort();
        assert_eq!(
            got,
            vec![
                b"A1".to_vec(),
                b"A2".to_vec(),
                b"B1".to_vec(),
                b"B2".to_vec()
            ],
            "both agents must be served"
        );
        Ok(())
    }

    /// A packet split across two writes is one packet, not two broken ones.
    ///
    /// TCP is free to segment anywhere, so this is not an exotic case: it is
    /// what a large `INVITE` does on a busy link. The listener must hold the
    /// fragment and wait rather than parse what it has.
    #[test]
    fn a_packet_split_across_two_writes_is_reassembled() -> Result<(), TestError> {
        use std::io::Write;
        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            count: Some(1),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, _done) = start_listener(socket, HepTransport::Tcp, None, vec![], None, config);

        let pkt = hep3_from(5, None, b"INVITE sip:split@example SIP/2.0\r\n\r\n");
        let cut = 4; // mid-magic: even the header is not whole yet
        let mut peer =
            std::net::TcpStream::connect(&bind).map_err(|e| format!("connect: {e:?}"))?;
        peer.set_nodelay(true)
            .map_err(|e| format!("nodelay: {e:?}"))?;
        peer.write_all(&pkt[..cut])
            .map_err(|e| format!("first half: {e:?}"))?;
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "a partial packet must produce nothing at all"
        );
        peer.write_all(&pkt[cut..])
            .map_err(|e| format!("second half: {e:?}"))?;

        let got = drain_payloads(&rx, 1)?;
        assert_eq!(
            got[0].as_slice(),
            b"INVITE sip:split@example SIP/2.0\r\n\r\n"
        );
        Ok(())
    }

    /// A packet whose header is whole but whose body is still arriving is
    /// held until the body lands.
    ///
    /// The sibling above cuts at byte four, mid-magic, which the "is there
    /// even a header yet" guard answers before the length is ever read. This
    /// cuts after the header instead: the total length is known, and the
    /// listener must compare it against what it holds and wait. Removing that
    /// comparison leaves the sibling passing and this one failing, which is
    /// why both exist.
    #[test]
    fn a_packet_whose_body_is_still_arriving_is_held_until_it_lands() -> Result<(), TestError> {
        use std::io::Write;
        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            count: Some(1),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, _done) = start_listener(socket, HepTransport::Tcp, None, vec![], None, config);
        let body = b"INVITE sip:body-split@example SIP/2.0\r\n\r\n";
        let pkt = hep3_from(5, None, body);
        // Past the six-octet header, so `total` is readable and larger than
        // what has arrived.
        let cut = HEP3_HEADER_LEN + 4;
        assert!(cut < pkt.len(), "the fixture must be longer than the cut");
        let mut peer =
            std::net::TcpStream::connect(&bind).map_err(|e| format!("connect: {e:?}"))?;
        peer.set_nodelay(true)
            .map_err(|e| format!("nodelay: {e:?}"))?;
        peer.write_all(&pkt[..cut])
            .map_err(|e| format!("header and a little body: {e:?}"))?;
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "a packet whose declared length has not arrived must produce nothing"
        );
        peer.write_all(&pkt[cut..])
            .map_err(|e| format!("the rest of the body: {e:?}"))?;
        let got = drain_payloads(&rx, 1)?;
        assert_eq!(got[0].as_slice(), body);
        Ok(())
    }

    /// A peer that vanishes mid-packet costs its own connection and nothing
    /// else.
    ///
    /// The fragment is dropped — there is no way to complete it — but the
    /// listener must keep serving. A collector that exited here would be
    /// killable by any agent that lost power at the wrong moment.
    #[test]
    fn a_peer_that_disconnects_mid_packet_does_not_take_the_listener_with_it()
    -> Result<(), TestError> {
        use std::io::Write;
        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            count: Some(1),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, done) = start_listener(socket, HepTransport::Tcp, None, vec![], None, config);

        {
            let truncated = hep3_from(9, None, b"INVITE sip:gone@example SIP/2.0\r\n\r\n");
            let mut doomed =
                std::net::TcpStream::connect(&bind).map_err(|e| format!("connect: {e:?}"))?;
            doomed
                .write_all(&truncated[..truncated.len() / 2])
                .map_err(|e| format!("half a packet: {e:?}"))?;
        }

        let mut survivor = std::net::TcpStream::connect(&bind)
            .map_err(|e| format!("a later agent connects: {e:?}"))?;
        survivor
            .write_all(&hep3_from(9, None, b"ALIVE"))
            .map_err(|e| format!("a whole packet: {e:?}"))?;
        assert_eq!(
            drain_payloads(&rx, 1)?[0].as_slice(),
            b"ALIVE",
            "the listener must still be serving after the truncated peer"
        );
        assert!(
            matches!(done.recv_timeout(MUST_ARRIVE), Ok(Ok(()))),
            "and must still stop cleanly"
        );
        Ok(())
    }

    /// Receiver-side authentication is a property of the listener, not of the
    /// datagram socket: it must hold over TCP exactly as it does over UDP.
    #[test]
    fn a_tcp_peer_without_the_secret_is_dropped() -> Result<(), TestError> {
        use std::io::Write;
        let (socket, bind) = loopback_tcp()?;
        let config = CaptureConfig {
            count: Some(2),
            duration: Some(Duration::from_secs(20)),
            ..CaptureConfig::default()
        };
        let (rx, done) = start_listener(
            socket,
            HepTransport::Tcp,
            None,
            vec![],
            Some("s3cr3t".to_string()),
            config,
        );

        let mut peer =
            std::net::TcpStream::connect(&bind).map_err(|e| format!("connect: {e:?}"))?;
        peer.write_all(&hep3_from(1, Some("wrong"), b"IMPOSTOR"))
            .map_err(|e| format!("write the unauthenticated packet: {e:?}"))?;
        peer.write_all(&hep3_from(1, Some("s3cr3t"), b"GENUINE"))
            .map_err(|e| format!("write the authenticated packet: {e:?}"))?;

        let got = drain_payloads(&rx, 1)?;
        assert_eq!(
            got[0].as_slice(),
            b"GENUINE",
            "the packet carrying the wrong key must never reach the pipeline"
        );
        assert!(
            matches!(done.recv_timeout(MUST_ARRIVE), Ok(Ok(()))),
            "both packets still COUNT toward --count, dropped or not"
        );
        Ok(())
    }

    /// The source allowlist governs a TCP connection at accept time.
    ///
    /// Refusing at accept rather than per packet is what makes it worth
    /// anything on a stream: a peer outside the allowlist must not be able to
    /// hold a reader thread open by sending nothing.
    #[test]
    fn a_tcp_peer_outside_the_allowlist_is_refused_before_it_can_speak() -> Result<(), TestError> {
        use std::io::Write;
        let (socket, bind) = loopback_tcp()?;
        // Not `count: Some(1)`: serve_hep_stream counts every packet it reads
        // off the connection toward --count, dropped ones included, so a
        // one-packet budget ends the reader thread the moment the allowlist
        // rejects the packet -- and the connection closes for that reason
        // rather than the one under test. With the budget out of reach, an
        // accept-time refusal is the only thing that can end this connection.
        let config = CaptureConfig {
            count: Some(10),
            duration: Some(Duration::from_secs(3)),
            ..CaptureConfig::default()
        };
        let (rx, _done) = start_listener(
            socket,
            HepTransport::Tcp,
            None,
            vec![CidrRange::parse("10.0.0.0/8").map_err(|e| format!("cidr: {e:?}"))?],
            None,
            config,
        );

        let mut peer = std::net::TcpStream::connect(&bind)
            .map_err(|e| format!("the TCP handshake completes: {e:?}"))?;
        // Before the write, not after it. macOS returns EINVAL from
        // setsockopt(SO_RCVTIMEO) once the peer has reset the connection, and
        // a refusal racing our write is precisely what this test arranges --
        // so setting the timeout afterwards failed on the macOS runner while
        // passing everywhere else. Linux tolerates the late call; the ordering
        // that does not depend on which side wins the race is to ask for the
        // timeout while the socket is still plainly healthy.
        peer.set_read_timeout(Some(Duration::from_millis(750)))
            .map_err(|e| format!("the peer socket takes a read timeout: {e:?}"))?;
        // The write may or may not fail depending on when the reset lands;
        // what matters is that nothing reaches the pipeline.
        let _ = peer.write_all(&hep3_from(1, None, b"NOT ALLOWED"));
        assert!(
            rx.recv_timeout(Duration::from_secs(1)).is_err(),
            "a source outside the allowlist must reach no packet to the pipeline"
        );

        // And that alone proves nothing about WHERE it was refused: `admit`
        // asks the allowlist again per packet, so dropping the accept-time
        // check leaves this test green while every refused source still gets
        // a reader thread it can hold open by saying nothing. Read the socket
        // instead. Refused at accept, the listener drops it and the peer sees
        // EOF; admitted and filtered later, the connection stays up until the
        // stream read timeout and this read times out instead.
        let mut buf = [0u8; 1];
        let seen = std::io::Read::read(&mut peer, &mut buf);
        // Two endings, both meaning the same thing, and which one arrives is a
        // race: the listener drops the socket with our write still unread in
        // its receive queue, and the kernel answers that with RST rather than
        // FIN. Asserting EOF alone made this test flaky, three runs in four.
        // The property is that the connection ENDED -- a peer that was
        // admitted and filtered later would still be there, and this read
        // would time out instead.
        let ended = match seen {
            Ok(0) => true,
            Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset => true,
            _ => false,
        };
        assert!(
            ended,
            "a source outside the allowlist must be dropped at accept, before it \
             is given a reader thread it could hold open by saying nothing; the \
             read saw {seen:?}"
        );
        Ok(())
    }

    /// A HEP v3 packet the operator can hand to the framer, with `n` payload
    /// bytes so a test can vary the declared length.
    fn hep3_bytes(payload: &[u8]) -> Vec<u8> {
        let endpoint = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        build_hep_v3_bytes(&endpoint, Utc::now(), HepProtocol::Sip, 1, None, payload)
    }

    /// A stream carries no packet boundaries, so the framer takes them from
    /// the HEP v3 header's own total-length field — and reports "not yet"
    /// rather than guessing whenever the buffer holds less than that.
    ///
    /// The three "not yet" cases are the whole difficulty of reading HEP off
    /// TCP: a header split across two segments, a header whose declared body
    /// has not arrived, and a peer that stopped talking mid-packet. Each must
    /// leave the buffer untouched for the next read.
    #[test]
    fn the_stream_framer_takes_each_boundary_from_the_declared_length() -> Result<(), TestError> {
        let pkt = hep3_bytes(b"OPTIONS sip:a@b SIP/2.0\r\n\r\n");
        assert!(pkt.len() > HEP3_HEADER_LEN);

        for short in 0..HEP3_HEADER_LEN {
            assert_eq!(
                hep_stream_frame(&pkt[..short])
                    .map_err(|e| format!("a short header is not yet an error: {e:?}"))?,
                None,
                "{short} bytes cannot carry the 6-byte HEP v3 header"
            );
        }
        assert_eq!(
            hep_stream_frame(&pkt[..pkt.len() - 1])
                .map_err(|e| format!("a partial body is not yet an error: {e:?}"))?,
            None,
            "the declared total has not arrived"
        );
        assert_eq!(
            hep_stream_frame(&pkt).map_err(|e| format!("a whole packet frames: {e:?}"))?,
            Some(pkt.len()),
            "the frame is exactly the declared total"
        );

        let mut two = pkt.clone();
        two.extend_from_slice(&hep3_bytes(b"BYE sip:a@b SIP/2.0\r\n\r\n"));
        assert_eq!(
            hep_stream_frame(&two).map_err(|e| format!("back-to-back packets frame: {e:?}"))?,
            Some(pkt.len()),
            "the framer must take the FIRST packet, not the whole buffer — a \
             collector that swallowed both would parse one and lose the other"
        );
        Ok(())
    }

    /// Anything that is not HEP v3 ends the connection rather than being
    /// skipped.
    ///
    /// A stream has no resynchronization point: once the reader is off by one
    /// byte every subsequent length is garbage, so "skip and continue" would
    /// silently discard every packet the peer sends afterwards. HEP v2 is
    /// refused for the same reason — it declares no total length, so it cannot
    /// be delimited on a stream at all.
    #[test]
    fn a_stream_that_is_not_hep_v3_is_refused_rather_than_resynchronized() -> Result<(), TestError>
    {
        let hep2 = hep12(
            2,
            ("192.0.2.1:5060", "192.0.2.2:5060"),
            17,
            Some(REF_TIME),
            b"OPTIONS sip:x SIP/2.0\r\n\r\n",
        )?;
        let err = hep_stream_frame(&hep2)
            .err()
            .ok_or("HEP v2 declares no total length and cannot be framed")?;
        assert!(
            err.to_string().contains("HEP3"),
            "the refusal must name what the stream had to start with: {err}"
        );

        let mut truncating = hep3_bytes(b"x");
        truncating[4] = 0;
        truncating[5] = 1;
        assert!(
            hep_stream_frame(&truncating).is_err(),
            "a declared total below the header itself would never advance the \
             reader, and looping on it is a hang, not a drop"
        );
        Ok(())
    }

    /// `send_rtcp` puts protocol type 5 on the wire, the report as heplify's
    /// JSON body, and the call's Call-ID in the correlation chunk.
    ///
    /// Asserts the EFFECT — a real datagram, received off a real socket and
    /// parsed back — rather than that a builder was handed an enum. Each of
    /// the three is required for HOMER to keep the report: type 1 sends it to
    /// the SIP parser, a binary body is unreadable to homer-ui's `JSON.parse`,
    /// and heplify-server stores type 5 only when the correlation ID is
    /// non-empty (`database/postgres.go`, line 187).
    #[test]
    fn send_rtcp_puts_json_type_5_with_the_call_id_on_the_wire() -> Result<(), TestError> {
        let collector =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind collector: {e:?}"))?;
        collector
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .map_err(|e| format!("set read timeout: {e:?}"))?;
        let dest = collector
            .local_addr()
            .map_err(|e| format!("collector addr: {e:?}"))?
            .to_string();

        let sender = HepSender::new(&dest, 42, None, HepAuthMode::Plain)
            .map_err(|e| format!("build sender: {e:?}"))?;

        let rtcp = crate::capture::hep_rtcp::CAPTURED_SR_SDES;
        let endpoint = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5001,
            dst_port: 5003,
            transport: TransportProto::Udp,
        };
        let what = sender
            .send_rtcp(&endpoint, Utc::now(), RTCP_CALL_ID, rtcp)
            .map_err(|e| format!("send_rtcp: {e:?}"))?;
        assert_eq!(what, Forwarded::Rtcp);

        let mut buf = [0u8; 2048];
        let n = collector
            .recv(&mut buf)
            .map_err(|e| format!("receive the forwarded datagram: {e:?}"))?;
        let pkt = parse_hep(&buf[..n]).map_err(|e| format!("parse what we just sent: {e:?}"))?;

        assert_eq!(
            pkt.protocol,
            HepProtocol::Rtcp,
            "RTCP must be stamped protocol type 5; type 1 sends it to the SIP \
             parser, which drops it"
        );
        assert_eq!(
            Some(pkt.payload),
            crate::capture::hep_rtcp::rtcp_to_heplify_json(rtcp).map(String::into_bytes),
            "the body must be heplify's JSON for the report, not the binary datagram"
        );
        assert_eq!(pkt.correlation_id.as_deref(), Some(RTCP_CALL_ID));
        assert_eq!(pkt.src_port, 5001, "inner endpoint must survive");
        assert_eq!(pkt.dst_port, 5003, "inner endpoint must survive");
        Ok(())
    }

    /// The SIP path still stamps type 1 after `send` was refactored to share
    /// `send_payload` with `send_rtcp`.
    ///
    /// Without this, a swapped argument in the shared helper would send every
    /// SIP message as RTCP and no existing test would notice: both paths would
    /// still put a well-formed HEP datagram on the wire.
    #[test]
    fn send_still_stamps_sip_as_protocol_type_1() -> Result<(), TestError> {
        let collector =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind collector: {e:?}"))?;
        collector
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .map_err(|e| format!("set read timeout: {e:?}"))?;
        let dest = collector
            .local_addr()
            .map_err(|e| format!("collector addr: {e:?}"))?
            .to_string();

        let sender = HepSender::new(&dest, 7, None, HepAuthMode::Plain)
            .map_err(|e| format!("build sender: {e:?}"))?;

        let raw = b"OPTIONS sip:a@b SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";
        let msg = crate::sip::parse_sip(
            raw,
            Utc::now(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            5060,
            5060,
            crate::capture::parse::TransportProto::Udp,
        )
        .map_err(|e| format!("parse the SIP fixture: {e:?}"))?;
        sender.send(&msg).map_err(|e| format!("send: {e:?}"))?;

        let mut buf = [0u8; 2048];
        let n = collector
            .recv(&mut buf)
            .map_err(|e| format!("receive: {e:?}"))?;
        let pkt = parse_hep(&buf[..n]).map_err(|e| format!("parse: {e:?}"))?;

        assert_eq!(
            pkt.protocol,
            HepProtocol::Sip,
            "SIP must stay protocol type 1"
        );
        Ok(())
    }

    /// A captured packet carrying `payload` on `transport` to `dst_port`,
    /// with no provenance: the shape the batch loop hands `forward_parsed`.
    fn captured(payload: &[u8], transport: TransportProto, dst_port: u16) -> ParsedPacket {
        ParsedPacket {
            timestamp: Utc::now(),
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port,
            transport,
            payload: bytes::Bytes::copy_from_slice(payload),
            frame: None,
            frame_bytes: None,
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 0,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        }
    }

    /// A collector on loopback that gives up after `wait`, and a sender
    /// aimed at it.
    fn collector_and_sender(
        wait: std::time::Duration,
    ) -> Result<(UdpSocket, HepSender), TestError> {
        let collector =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind collector: {e:?}"))?;
        collector
            .set_read_timeout(Some(wait))
            .map_err(|e| format!("set read timeout: {e:?}"))?;
        let dest = collector
            .local_addr()
            .map_err(|e| format!("collector addr: {e:?}"))?
            .to_string();
        let sender = HepSender::new(&dest, 7, None, HepAuthMode::Plain)
            .map_err(|e| format!("build sender: {e:?}"))?;
        Ok((collector, sender))
    }

    /// Forward `pp` to a fresh collector and parse the datagram that arrives.
    ///
    /// Every RTCP report belongs to [`RTCP_CALL_ID`] here; the tests about an
    /// unknown call build their own lookup.
    fn forward_and_receive(pp: &ParsedPacket) -> Result<(Forwarded, HepPacket), TestError> {
        let (collector, sender) = collector_and_sender(std::time::Duration::from_secs(5))?;
        let what = sender
            .forward_parsed(pp, |_| Some(RTCP_CALL_ID.to_owned()))
            .map_err(|e| format!("forward: {e:?}"))?;
        let mut buf = [0u8; 2048];
        let n = collector
            .recv(&mut buf)
            .map_err(|e| format!("a datagram reaches the collector: {e:?}"))?;
        Ok((
            what,
            parse_hep(&buf[..n]).map_err(|e| format!("parse the datagram: {e:?}"))?,
        ))
    }

    /// A SIP request as the wire carries it.
    const OPTIONS: &[u8] = b"OPTIONS sip:a@b SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";

    /// A UDP exporter aimed at a port with no listener loses no later
    /// datagram to the ICMP port-unreachable the kernel gets back
    /// (HEP-SEND1). The sender used a connected socket, so each ICMP error
    /// was reported on the NEXT send, which failed with ECONNREFUSED and
    /// dropped that datagram: `-H` to a closed loopback port reported
    /// "4 packet(s) sent, 3 failed (write 3)", and the first datagram after
    /// a collector started was lost the same way.
    #[test]
    fn a_udp_exporter_loses_nothing_to_a_closed_port() -> Result<(), TestError> {
        const EACH: usize = 4;
        // A loopback port with nothing bound to it: bound to learn a free
        // number, then closed.
        let dest = UdpSocket::bind("127.0.0.1:0")
            .map_err(|e| format!("reserve a port: {e:?}"))?
            .local_addr()
            .map_err(|e| format!("reserved addr: {e:?}"))?;
        let sender = HepSender::new(&dest.to_string(), 7, None, HepAuthMode::Plain)
            .map_err(|e| format!("build sender: {e:?}"))?;
        let pp = captured(OPTIONS, TransportProto::Udp, 5060);
        let mut errors = Vec::new();
        for _ in 0..EACH {
            if let Err(e) = sender.forward_parsed(&pp, |_| None) {
                errors.push(format!("{e:#}"));
            }
        }

        // Sent to the closed port before the collector starts: the delivery
        // thread sends them, so wait for it.
        assert!(
            send_until_counted(&sender.counters(), EACH as u64),
            "the datagrams to the closed port were never sent"
        );

        // The collector starts on that port, and every later datagram reaches it.
        let collector = UdpSocket::bind(dest).map_err(|e| format!("bind collector: {e:?}"))?;
        collector
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| format!("set read timeout: {e:?}"))?;
        for _ in 0..EACH {
            if let Err(e) = sender.forward_parsed(&pp, |_| None) {
                errors.push(format!("{e:#}"));
            }
        }
        let mut buf = [0u8; 2048];
        let mut received = 0;
        while received < EACH {
            match collector.recv(&mut buf) {
                Ok(_) => received += 1,
                Err(_) => break,
            }
        }

        // The delivery thread sends; wait for every offer to be counted
        // rather than race it.
        let counters = sender.counters();
        let all_counted = send_until_counted(&counters, 2 * EACH as u64);
        let counted = counters.snapshot();
        assert!(all_counted, "not every datagram was sent: {counted:?}");
        assert!(errors.is_empty(), "no send may fail: {errors:?}");
        assert_eq!(
            counted.sent,
            2 * EACH as u64,
            "every datagram counts as sent"
        );
        assert_eq!(counted.failed(), 0, "none counts as failed");
        assert_eq!(
            received, EACH,
            "every datagram sent after the collector started reaches it"
        );
        Ok(())
    }

    /// The failure this shipped with. `-d eth0 --hep-send homer:9060` on a
    /// TCP trunk: the batch loop re-parsed every message with a literal
    /// `TransportProto::Udp` before handing it to the sender, so the IP
    /// protocol chunk read 17 for every message and the collector recorded
    /// the trunk as UDP. The endpoint had already learned to carry the
    /// transport; the loop threw it away one line earlier. TCP SIP reaches
    /// this point reassembled and stamped `Tcp`, so the chunk must read 6.
    #[test]
    fn forward_parsed_stamps_a_tcp_message_as_ip_protocol_6() -> Result<(), TestError> {
        let (what, pkt) = forward_and_receive(&captured(OPTIONS, TransportProto::Tcp, 5060))?;
        assert_eq!(what, Forwarded::Sip);
        assert_eq!(pkt.protocol, HepProtocol::Sip, "SIP stays protocol type 1");
        assert_eq!(
            pkt.ip_protocol, 6,
            "SIP captured over TCP reached the collector stamped IP protocol {}: a TCP \
             trunk recorded as UDP",
            pkt.ip_protocol
        );
        Ok(())
    }

    /// SIP recovered from TLS is stamped `Tls` by the pipeline so the true
    /// transport is reported; on the wire it rode TCP, and a collector
    /// filtering `proto=tcp` must find it.
    #[test]
    fn forward_parsed_stamps_a_tls_message_as_ip_protocol_6() -> Result<(), TestError> {
        let (what, pkt) = forward_and_receive(&captured(OPTIONS, TransportProto::Tls, 5061))?;
        assert_eq!(what, Forwarded::Sip);
        assert_eq!(pkt.protocol, HepProtocol::Sip, "SIP stays protocol type 1");
        assert_eq!(
            pkt.ip_protocol, 6,
            "SIP recovered from TLS reached the collector stamped IP protocol {}",
            pkt.ip_protocol
        );
        assert_eq!(pkt.dst_port, 5061, "the inner endpoint survives");
        Ok(())
    }

    /// Control: a UDP message still stamps 17, so the fix is not "always 6".
    #[test]
    fn forward_parsed_stamps_a_udp_message_as_ip_protocol_17() -> Result<(), TestError> {
        let (what, pkt) = forward_and_receive(&captured(OPTIONS, TransportProto::Udp, 5060))?;
        assert_eq!(what, Forwarded::Sip);
        assert_eq!(pkt.protocol, HepProtocol::Sip, "SIP stays protocol type 1");
        assert_eq!(pkt.ip_protocol, 17, "SIP over UDP is IP protocol 17");
        assert_eq!(pkt.payload, OPTIONS, "the message crosses verbatim");
        Ok(())
    }

    /// The Call-ID every RTCP report in these tests belongs to.
    const RTCP_CALL_ID: &str = "a84b4c76e66710@pc33.atlanta.example.com";

    /// A captured RTCP report on the classic odd port goes as protocol type 5,
    /// with its own transport, as heplify's JSON body, and with the Call-ID of
    /// the call that owns the stream in the correlation chunk — through the
    /// same entry point the batch loop uses.
    #[test]
    fn forward_parsed_sends_rtcp_as_json_type_5_carrying_the_call_id() -> Result<(), TestError> {
        let rtcp = crate::capture::hep_rtcp::CAPTURED_SR_SDES;
        let (what, pkt) = forward_and_receive(&captured(rtcp, TransportProto::Udp, 5001))?;
        assert_eq!(what, Forwarded::Rtcp);
        assert_eq!(pkt.protocol, HepProtocol::Rtcp, "RTCP is protocol type 5");
        assert_eq!(pkt.ip_protocol, 17);
        let body =
            String::from_utf8(pkt.payload).map_err(|e| format!("the body is text: {e:?}"))?;
        assert_eq!(
            Some(body),
            crate::capture::hep_rtcp::rtcp_to_heplify_json(rtcp),
            "the body is heplify's JSON for the report"
        );
        assert_eq!(
            pkt.correlation_id.as_deref(),
            Some(RTCP_CALL_ID),
            "without the call's Call-ID heplify-server stores no RTCP at all"
        );
        Ok(())
    }

    /// RTCP whose call is unknown is not sent, as heplify and captagent do
    /// not send it: heplify-server would store none of it (an empty
    /// correlation ID fails its `pkt.CID != ""` test), so sending it would
    /// put traffic on the wire that the collector throws away.
    #[test]
    fn forward_parsed_sends_no_rtcp_for_an_unknown_call() -> Result<(), TestError> {
        let rtcp = crate::capture::hep_rtcp::CAPTURED_SR_SDES;
        let (collector, sender) = collector_and_sender(std::time::Duration::from_millis(200))?;
        let what = sender
            .forward_parsed(&captured(rtcp, TransportProto::Udp, 5001), |_| None)
            .map_err(|e| format!("forward: {e:?}"))?;
        assert_eq!(what, Forwarded::RtcpWithoutCall);
        let mut buf = [0u8; 2048];
        assert!(
            collector.recv(&mut buf).is_err(),
            "RTCP with no known call reached the collector"
        );
        Ok(())
    }

    /// RTCP heplify would not encode (here a datagram that opens with BYE) is
    /// not sent either, even when its call is known.
    #[test]
    fn forward_parsed_sends_no_rtcp_heplify_would_not_encode() -> Result<(), TestError> {
        let bye: &[u8] = &[0x81, 203, 0x00, 0x01, 0x90, 0x2f, 0x9e, 0x2e];
        let (collector, sender) = collector_and_sender(std::time::Duration::from_millis(200))?;
        let what = sender
            .forward_parsed(&captured(bye, TransportProto::Udp, 5001), |_| {
                Some(RTCP_CALL_ID.to_owned())
            })
            .map_err(|e| format!("forward: {e:?}"))?;
        assert_eq!(what, Forwarded::RtcpNotEncodable);
        let mut buf = [0u8; 2048];
        assert!(
            collector.recv(&mut buf).is_err(),
            "an RTCP datagram heplify sends nothing for reached the collector"
        );
        Ok(())
    }

    /// SIP goes without a correlation chunk, as heplify and captagent send it.
    ///
    /// heplify-server fills an empty correlation ID from the message itself,
    /// preferring `X-CID` to `Call-ID` (`decoder/sip.go`, lines 33-42). A
    /// sender that stamped the Call-ID would switch that preference off and
    /// unlink every B-leg an `X-CID` ties to its A-leg. And the lookup that
    /// finds an RTCP report's call is not consulted for SIP at all.
    #[test]
    fn forward_parsed_sends_sip_without_a_correlation_id() -> Result<(), TestError> {
        let (collector, sender) = collector_and_sender(std::time::Duration::from_secs(5))?;
        let looked_up = std::cell::Cell::new(false);
        let what = sender
            .forward_parsed(&captured(OPTIONS, TransportProto::Udp, 5060), |_| {
                looked_up.set(true);
                Some(RTCP_CALL_ID.to_owned())
            })
            .map_err(|e| format!("forward: {e:?}"))?;
        assert_eq!(what, Forwarded::Sip);
        assert!(
            !looked_up.get(),
            "the RTCP call lookup ran for a SIP message"
        );
        let mut buf = [0u8; 2048];
        let n = collector
            .recv(&mut buf)
            .map_err(|e| format!("the SIP message arrives: {e:?}"))?;
        assert!(
            chunk_list(&buf[..n])
                .iter()
                .all(|(_, kind, _)| *kind != CHUNK_CORRELATION_ID),
            "SIP carried a correlation chunk"
        );
        Ok(())
    }

    /// RTP is neither SIP nor RTCP and must not leave the machine: nothing is
    /// sent, the sender says so, and no call lookup is made for it.
    #[test]
    fn forward_parsed_sends_nothing_for_rtp() -> Result<(), TestError> {
        // RTP: version 2, PT 0 (PCMU), sequence 1, on the even media port.
        let rtp: &[u8] = &[
            0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0xff,
        ];
        let (collector, sender) = collector_and_sender(std::time::Duration::from_millis(200))?;
        let what = sender
            .forward_parsed(&captured(rtp, TransportProto::Udp, 5000), |_| {
                Some(RTCP_CALL_ID.to_owned())
            })
            .map_err(|e| format!("forward: {e:?}"))?;
        assert_eq!(what, Forwarded::Nothing);
        let mut buf = [0u8; 2048];
        assert!(
            collector.recv(&mut buf).is_err(),
            "a datagram reached the collector for an RTP packet: media is being forwarded"
        );
        Ok(())
    }

    /// Every chunk of a HEP v3 datagram in wire order, as `(vendor, type,
    /// data)`.
    ///
    /// Walks the length fields itself rather than calling `parse_hep`, so a
    /// test sees order and repetition, which the parser folds away. Asserts
    /// the framing on the way: the declared total is the datagram's length,
    /// and every chunk fits inside it.
    fn chunk_list(datagram: &[u8]) -> Vec<(u16, u16, Vec<u8>)> {
        assert_eq!(&datagram[..4], b"HEP3", "HEP v3 magic");
        let total = usize::from(u16::from_be_bytes([datagram[4], datagram[5]]));
        assert_eq!(total, datagram.len(), "the total length is the datagram");
        let mut chunks = Vec::new();
        let mut at = HEP3_HEADER_LEN;
        while at < total {
            let vendor = u16::from_be_bytes([datagram[at], datagram[at + 1]]);
            let kind = u16::from_be_bytes([datagram[at + 2], datagram[at + 3]]);
            let len = usize::from(u16::from_be_bytes([datagram[at + 4], datagram[at + 5]]));
            assert!(
                len >= CHUNK_HEADER_LEN && at + len <= total,
                "chunk {kind:#06x} at {at} declares length {len}"
            );
            chunks.push((
                vendor,
                kind,
                datagram[at + CHUNK_HEADER_LEN..at + len].to_vec(),
            ));
            at += len;
        }
        chunks
    }

    /// The flow these builder tests stamp.
    fn rtcp_flow() -> HepEndpoint {
        HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 20001,
            dst_port: 30001,
            transport: TransportProto::Udp,
        }
    }

    /// The builder writes chunk 0x0011 when it is given a correlation ID:
    /// once, generic vendor, the ID's bytes exactly, ahead of the payload,
    /// and readable back by the parser.
    #[test]
    fn the_builder_writes_the_correlation_id_it_is_given() -> Result<(), TestError> {
        let ts = Utc
            .timestamp_opt(1_700_000_000, 0)
            .single()
            .ok_or("a fixed timestamp")?;
        let built = build_hep_v3_correlated(
            &rtcp_flow(),
            ts,
            HepProtocol::Rtcp,
            7,
            None,
            Some(RTCP_CALL_ID.as_bytes()),
            b"{}",
        );
        let chunks = chunk_list(&built);
        let cid: Vec<_> = chunks
            .iter()
            .filter(|(_, kind, _)| *kind == CHUNK_CORRELATION_ID)
            .collect();
        assert_eq!(cid.len(), 1, "exactly one correlation chunk: {chunks:?}");
        assert_eq!(cid[0].0, 0x0000, "the generic vendor");
        assert_eq!(
            cid[0].2,
            RTCP_CALL_ID.as_bytes(),
            "the Call-ID, byte for byte"
        );
        assert_eq!(
            chunks.last().map(|(_, kind, _)| *kind),
            Some(CHUNK_PAYLOAD),
            "the payload stays the last chunk"
        );
        assert_eq!(
            parse_hep(&built)
                .map_err(|e| format!("parses: {e:?}"))?
                .correlation_id
                .as_deref(),
            Some(RTCP_CALL_ID)
        );
        Ok(())
    }

    /// Without a correlation ID — or with an empty one, which heplify also
    /// leaves out — the datagram is byte-identical to what the builder wrote
    /// before the chunk existed.
    #[test]
    fn without_a_correlation_id_the_datagram_is_unchanged() -> Result<(), TestError> {
        let ts = Utc
            .timestamp_opt(1_700_000_000, 0)
            .single()
            .ok_or("a fixed timestamp")?;
        let before = build_hep_v3_bytes(&rtcp_flow(), ts, HepProtocol::Sip, 7, None, b"x");
        for cid in [None, Some(&b""[..])] {
            let built =
                build_hep_v3_correlated(&rtcp_flow(), ts, HepProtocol::Sip, 7, None, cid, b"x");
            assert_eq!(built, before, "correlation ID {cid:?}");
        }
        assert!(
            chunk_list(&before)
                .iter()
                .all(|(_, kind, _)| *kind != CHUNK_CORRELATION_ID)
        );
        Ok(())
    }

    /// An HMAC-signed datagram carries the correlation ID INSIDE what the
    /// token signs: it verifies as sent, and altering one byte of the ID
    /// makes it fail.
    #[test]
    fn an_hmac_signed_datagram_signs_the_correlation_id() -> Result<(), TestError> {
        let ts = Utc
            .timestamp_opt(1_700_000_000, 0)
            .single()
            .ok_or("a fixed timestamp")?;
        let key = crate::test_material::key_bytes("hep-correlation-hmac");
        let now = 1_700_000_000u64;
        let built = build_hep_v3_hmac_correlated(
            &rtcp_flow(),
            ts,
            HepProtocol::Rtcp,
            7,
            &HepHmacSigning {
                key,
                token_ts: now,
                nonce: &crate::test_material::array_for("hep-correlation-nonce"),
            },
            Some(RTCP_CALL_ID.as_bytes()),
            b"{}",
        );
        let parsed = parse_hep(&built).map_err(|e| format!("parses: {e:?}"))?;
        assert_eq!(parsed.correlation_id.as_deref(), Some(RTCP_CALL_ID));
        let span = parsed.auth_span.ok_or("an auth chunk")?;
        verify_hmac_datagram(key, &built, span, now, 30, &mut HmacNonceCache::new())
            .map_err(|e| format!("the signed datagram verifies: {e:?}"))?;

        let at = built
            .windows(RTCP_CALL_ID.len())
            .position(|w| w == RTCP_CALL_ID.as_bytes())
            .ok_or("the ID is on the wire")?;
        let mut altered = built.clone();
        altered[at] ^= 0x01;
        assert_eq!(
            verify_hmac_datagram(key, &altered, span, now, 30, &mut HmacNonceCache::new()),
            Err(HmacAuthError::BadMac),
            "an altered correlation ID still verified"
        );
        Ok(())
    }

    /// Two nodes feeding one collector must not collapse into one identity.
    ///
    /// The listener recorded `hep:{bind_addr}` — the address IT listens on —
    /// so every sender in a fan-in produced the same provenance string. A
    /// dialog from the SBC and a dialog from the PBX were indistinguishable by
    /// origin, which is precisely the question a multi-node collector exists to
    /// answer: "which node did this leg come from, and is any node silent?"
    ///
    /// `--hep-id` already exists to distinguish an agent, and the receiver
    /// parsed it (chunk 0x000c) and threw it away.
    #[test]
    fn two_hep_senders_get_distinct_provenance() -> Result<(), TestError> {
        let first_node = hep_source_label(Some(7), "192.0.2.10".parse()?);
        let second_node = hep_source_label(Some(9), "192.0.2.11".parse()?);
        assert_ne!(
            first_node, second_node,
            "two senders collapsed to one source label"
        );

        // Same box, different agents (two sipnab instances on one host) must
        // still separate — that is what the capture-agent id is for.
        let agent_7 = hep_source_label(Some(7), "192.0.2.10".parse()?);
        let agent_8 = hep_source_label(Some(8), "192.0.2.10".parse()?);
        assert_ne!(
            agent_7, agent_8,
            "same host, different --hep-id collapsed together"
        );

        // A sender that sets no id is still identified by where it came from,
        // rather than by the listener it happened to reach.
        let unnamed_10 = hep_source_label(None, "192.0.2.10".parse()?);
        let unnamed_11 = hep_source_label(None, "192.0.2.11".parse()?);
        assert_ne!(
            unnamed_10, unnamed_11,
            "id-less senders collapsed to one source label"
        );
        assert!(
            unnamed_10.contains("192.0.2.10"),
            "an id-less sender must still name its address, got {unnamed_10:?}"
        );
        Ok(())
    }

    /// The label must not name the listener: that is the bug, and a label that
    /// merely ADDED the sender while keeping the bind address would still make
    /// every node share a prefix that reads like the origin.
    #[test]
    fn hep_provenance_names_the_sender_not_the_listener() -> Result<(), TestError> {
        let label = hep_source_label(Some(7), "192.0.2.10".parse()?);
        assert!(
            !label.contains("0.0.0.0") && !label.contains("9060"),
            "the source label leaks the listener bind address: {label:?}"
        );
        assert!(
            label.contains('7'),
            "the capture-agent id is missing: {label:?}"
        );
        Ok(())
    }

    /// EINTR / WouldBlock / TimedOut are transient recv errors (retry);
    /// genuine socket failures are not.
    #[test]
    fn eintr_and_read_timeouts_are_transient_not_fatal() -> Result<(), TestError> {
        use std::io::ErrorKind;
        // EINTR (a signal interrupting the blocking recv) must be retried, not
        // treated as a fatal socket error — a single SIGCHLD/SIGWINCH would
        // otherwise kill the HEP listener (regression: it did).
        assert!(is_transient_recv_error(ErrorKind::Interrupted));
        // Read-timeout polling errors are also transient.
        assert!(is_transient_recv_error(ErrorKind::WouldBlock));
        assert!(is_transient_recv_error(ErrorKind::TimedOut));
        // A genuinely broken socket is fatal.
        assert!(!is_transient_recv_error(ErrorKind::ConnectionReset));
        assert!(!is_transient_recv_error(ErrorKind::AddrNotAvailable));
        Ok(())
    }

    /// The two HEP v3 timestamp chunks, carried exactly as a test writes
    /// them: `usec` is not range-checked, so a test can send a crafted one.
    #[derive(Clone, Copy)]
    struct TestTimestamp {
        /// `CHUNK_TS_SEC`: seconds since the epoch.
        sec: u32,
        /// `CHUNK_TS_USEC`: microseconds within that second.
        usec: u32,
    }

    /// Helper: build a minimal valid HEP v3 packet with the given fields.
    ///
    /// `src_sock` and `dst_sock` supply both the address and the port
    /// chunks; the IP family follows `src_sock`.
    fn make_hep_v3(
        src_sock: std::net::SocketAddr,
        dst_sock: std::net::SocketAddr,
        ts: TestTimestamp,
        proto: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let (src, src_port) = (src_sock.ip(), src_sock.port());
        let (dst, dst_port) = (dst_sock.ip(), dst_sock.port());
        let TestTimestamp {
            sec: ts_sec,
            usec: ts_usec,
        } = ts;
        let mut chunks = Vec::new();

        // IP family
        let family: u8 = match src {
            IpAddr::V4(_) => 2,
            IpAddr::V6(_) => 10,
        };
        append_chunk(&mut chunks, 0, CHUNK_IP_FAMILY, &[family]);

        // IP proto (UDP)
        append_chunk(&mut chunks, 0, CHUNK_IP_PROTO, &[17]);

        // Addresses
        match src {
            IpAddr::V4(v4) => append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &v4.octets()),
            IpAddr::V6(v6) => append_chunk(&mut chunks, 0, CHUNK_SRC_IPV6, &v6.octets()),
        }
        match dst {
            IpAddr::V4(v4) => append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &v4.octets()),
            IpAddr::V6(v6) => append_chunk(&mut chunks, 0, CHUNK_DST_IPV6, &v6.octets()),
        }

        // Ports
        append_chunk(&mut chunks, 0, CHUNK_SRC_PORT, &src_port.to_be_bytes());
        append_chunk(&mut chunks, 0, CHUNK_DST_PORT, &dst_port.to_be_bytes());

        // Timestamp
        append_chunk(&mut chunks, 0, CHUNK_TS_SEC, &ts_sec.to_be_bytes());
        append_chunk(&mut chunks, 0, CHUNK_TS_USEC, &ts_usec.to_be_bytes());

        // Protocol type
        append_chunk(&mut chunks, 0, CHUNK_PROTO_TYPE, &[proto]);

        // Capture ID
        append_chunk(&mut chunks, 0, CHUNK_CAPTURE_ID, &42u32.to_be_bytes());

        // Payload
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, payload);

        // Assemble final packet
        let total_len = (HEP3_HEADER_LEN + chunks.len()) as u16;
        let mut pkt = Vec::new();
        pkt.extend_from_slice(HEP3_MAGIC);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&chunks);
        pkt
    }

    /// A well-formed IPv4 HEP v3 packet parses with every field intact.
    #[test]
    fn parse_valid_hep_v3_ipv4() -> Result<(), TestError> {
        let sip_payload = b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n";
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let data = make_hep_v3(
            std::net::SocketAddr::new(src, 5060),
            std::net::SocketAddr::new(dst, 5061),
            TestTimestamp {
                sec: 1700000000,
                usec: 123456,
            },
            1,
            sip_payload,
        );

        let hep = parse_hep(&data).map_err(|e| format!("parse should succeed: {e:?}"))?;
        assert_eq!(hep.version, 3);
        assert_eq!(hep.src_addr, src);
        assert_eq!(hep.dst_addr, dst);
        assert_eq!(hep.src_port, 5060);
        assert_eq!(hep.dst_port, 5061);
        assert_eq!(hep.protocol, HepProtocol::Sip);
        assert_eq!(hep.payload[..], sip_payload[..]);
        assert_eq!(hep.capture_id, Some(42));
        assert_eq!(hep.timestamp.map(|t| t.timestamp()), Some(1700000000));
        Ok(())
    }

    /// A well-formed IPv6 HEP v3 packet parses with the right addresses.
    #[test]
    fn parse_valid_hep_v3_ipv6() -> Result<(), TestError> {
        let src = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let dst = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        let payload = b"SIP/2.0 200 OK\r\n\r\n";

        let data = make_hep_v3(
            std::net::SocketAddr::new(src, 5060),
            std::net::SocketAddr::new(dst, 5080),
            TestTimestamp {
                sec: 1700000000,
                usec: 0,
            },
            1,
            payload,
        );

        let hep = parse_hep(&data).map_err(|e| format!("parse should succeed: {e:?}"))?;
        assert_eq!(hep.version, 3);
        assert_eq!(hep.src_addr, src);
        assert_eq!(hep.dst_addr, dst);
        assert_eq!(hep.src_port, 5060);
        assert_eq!(hep.dst_port, 5080);
        Ok(())
    }

    // ── HEP v1/v2: captagent's `hep_hdr` layout ──────────────────────

    /// A reference-layout HEP v1 or v2 datagram, as `reference_hep12_datagram`
    /// writes it.
    fn hep12(
        version: u8,
        (src, dst): (&str, &str),
        ip_protocol: u8,
        time: Option<ReferenceHepTime>,
        payload: &[u8],
    ) -> Result<Vec<u8>, TestError> {
        Ok(reference_hep12_datagram(&ReferenceHep12 {
            version,
            src: src.parse()?,
            dst: dst.parse()?,
            ip_protocol,
            time,
            payload,
        })?)
    }

    /// A time header whose every field is asymmetric, so a byte-order or
    /// offset error cannot reproduce the value.
    const REF_TIME: ReferenceHepTime = ReferenceHepTime {
        tv_sec: 1_700_000_000,
        tv_usec: 123_456,
        captid: 0x0102,
    };

    /// The time `REF_TIME` names.
    fn ref_time() -> Result<DateTime<Utc>, TestError> {
        Ok(Utc
            .timestamp_opt(1_700_000_000, 123_456_000)
            .single()
            .ok_or("a valid instant")?)
    }

    /// A HEP v2 IPv4/UDP packet written byte by byte, without the test
    /// builder: the layout itself, as one reads it in captagent's
    /// `transport_hep.h` and `send_hepv2`.
    #[test]
    fn hep_v2_ipv4_packet_byte_by_byte_parses_every_field() -> Result<(), TestError> {
        let payload = b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n";
        let mut data = vec![
            // struct hep_hdr: hp_v, hp_l (8 + 8), hp_f (AF_INET), hp_p (UDP)
            0x02, 16, 2, 17, //
            // hp_sport 5060, hp_dport 5080, big-endian
            0x13, 0xc4, 0x13, 0xd8, //
            // struct hep_iphdr: hp_src 192.0.2.10, hp_dst 198.51.100.20
            192, 0, 2, 10, 198, 51, 100, 20,
        ];
        // struct hep_timehdr, little-endian, padded to 12 bytes.
        data.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        data.extend_from_slice(&123_456u32.to_le_bytes());
        data.extend_from_slice(&0x0102u16.to_le_bytes());
        data.extend_from_slice(&[0xAA, 0xAA]);
        assert_eq!(data.len(), 28, "8 + 8 + 12 bytes of header");
        data.extend_from_slice(payload);

        let hep = parse_hep(&data)?;
        assert_eq!(hep.version, 2);
        assert_eq!(hep.src_addr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(hep.dst_addr, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)));
        assert_eq!(hep.src_port, 5060);
        assert_eq!(hep.dst_port, 5080);
        assert_eq!(hep.ip_protocol, 17);
        assert_eq!(hep.protocol, HepProtocol::Sip);
        assert_eq!(hep.timestamp, Some(ref_time()?));
        assert_eq!(hep.capture_id, Some(0x0102));
        assert_eq!(hep.payload, payload.to_vec());
        assert_eq!(hep.correlation_id, None);
        assert_eq!(hep.auth_key, None);
        assert_eq!(hep.auth_span, None);
        Ok(())
    }

    /// HEP v2 over IPv6 and TCP: the 32-byte address block, then the time
    /// header, then the payload.
    #[test]
    fn hep_v2_ipv6_tcp_parses_every_field() -> Result<(), TestError> {
        let payload = b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n";
        let data = hep12(
            2,
            ("[2001:db8::10]:5061", "[2001:db8:1::20]:40123"),
            6,
            Some(REF_TIME),
            payload,
        )?;
        assert_eq!(data.len(), 8 + 32 + 12 + payload.len());
        let hep = parse_hep(&data)?;
        assert_eq!(hep.version, 2);
        assert_eq!(hep.src_addr, "2001:db8::10".parse::<IpAddr>()?);
        assert_eq!(hep.dst_addr, "2001:db8:1::20".parse::<IpAddr>()?);
        assert_eq!(hep.src_port, 5061);
        assert_eq!(hep.dst_port, 40123);
        assert_eq!(hep.ip_protocol, 6);
        assert_eq!(hep.timestamp, Some(ref_time()?));
        assert_eq!(hep.capture_id, Some(0x0102));
        assert_eq!(hep.payload, payload.to_vec());
        Ok(())
    }

    /// HEP v1 has no time header: its payload starts right after the
    /// addresses, and it carries no time and no capture ID.
    #[test]
    fn hep_v1_ipv4_has_no_time_header() -> Result<(), TestError> {
        let payload = b"OPTIONS sip:a@example.com SIP/2.0\r\n\r\n";
        let data = hep12(
            1,
            ("192.0.2.1:5060", "198.51.100.2:5062"),
            17,
            None,
            payload,
        )?;
        assert_eq!(data.len(), 16 + payload.len());
        let hep = parse_hep(&data)?;
        assert_eq!(hep.version, 1);
        assert_eq!(hep.src_addr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(hep.dst_addr, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
        assert_eq!(hep.src_port, 5060);
        assert_eq!(hep.dst_port, 5062);
        assert_eq!(hep.ip_protocol, 17);
        assert_eq!(hep.protocol, HepProtocol::Sip);
        assert_eq!(hep.timestamp, None);
        assert_eq!(hep.capture_id, None);
        assert_eq!(hep.payload, payload.to_vec());
        Ok(())
    }

    /// HEP v1 over IPv6 and TCP.
    #[test]
    fn hep_v1_ipv6_tcp_parses_every_field() -> Result<(), TestError> {
        let payload = b"BYE sip:a@example.com SIP/2.0\r\n\r\n";
        let data = hep12(
            1,
            ("[2001:db8::1]:5060", "[2001:db8::2]:5070"),
            6,
            None,
            payload,
        )?;
        assert_eq!(data.len(), 40 + payload.len());
        let hep = parse_hep(&data)?;
        assert_eq!(hep.version, 1);
        assert_eq!(hep.src_addr, "2001:db8::1".parse::<IpAddr>()?);
        assert_eq!(hep.dst_addr, "2001:db8::2".parse::<IpAddr>()?);
        assert_eq!(hep.src_port, 5060);
        assert_eq!(hep.dst_port, 5070);
        assert_eq!(hep.ip_protocol, 6);
        assert_eq!(hep.timestamp, None);
        assert_eq!(hep.payload, payload.to_vec());
        Ok(())
    }

    /// The IP protocol byte is carried as the sender wrote it, the
    /// non-standard numbers proxy tracers use (22 for TLS, 50 for WebSocket)
    /// included, so the transport is decided by the rule v3 uses.
    #[test]
    fn hep12_ip_protocol_is_the_header_byte() -> Result<(), TestError> {
        for proto in [6u8, 17, 22, 50, 132] {
            for version in [1u8, 2] {
                let time = (version == 2).then_some(REF_TIME);
                let data = hep12(
                    version,
                    ("192.0.2.1:5060", "192.0.2.2:5060"),
                    proto,
                    time,
                    b"x",
                )?;
                assert_eq!(parse_hep(&data)?.ip_protocol, proto, "v{version}");
            }
        }
        Ok(())
    }

    /// An out-of-range `tv_usec` is clamped as the v3 `TS_USEC` chunk is,
    /// not overflowed.
    #[test]
    fn hep_v2_out_of_range_usec_is_clamped() -> Result<(), TestError> {
        let time = ReferenceHepTime {
            tv_usec: u32::MAX,
            ..REF_TIME
        };
        let data = hep12(2, ("192.0.2.1:1", "192.0.2.2:2"), 17, Some(time), b"x")?;
        let ts = parse_hep(&data)?.timestamp.ok_or("a time")?;
        assert_eq!(ts.timestamp(), 1_700_000_000);
        assert_eq!(ts.timestamp_subsec_nanos(), 999_999_999);
        Ok(())
    }

    /// A family byte other than 2 (IPv4) or 10 (IPv6) is refused by name:
    /// without it the address block has no known length.
    #[test]
    fn hep12_unknown_family_is_refused() -> Result<(), TestError> {
        for family in [0u8, 1, 7, 23, 0x13] {
            let mut data = hep12(
                2,
                ("192.0.2.1:5060", "192.0.2.2:5060"),
                17,
                Some(REF_TIME),
                b"x",
            )?;
            data[2] = family;
            let err = parse_hep(&data)
                .err()
                .ok_or_else(|| format!("family {family} must be refused"))?;
            assert!(
                err.to_string().contains("address family"),
                "family {family}: {err}"
            );
        }
        Ok(())
    }

    /// A HEP v2 datagram written as sngrep's `capture_eep_send_v2`
    /// (`src/capture_eep.c`) writes it on a little-endian host. It is the
    /// captagent layout except for the header length byte: sngrep computes
    /// the total datagram length and stores `hdr.hp_l = htons(tlen);` into the
    /// 8-bit field, which keeps the low byte of the byte-swapped value, the
    /// HIGH byte of the total length.
    fn sngrep_hep_v2(
        (src, dst): (&str, &str),
        ip_protocol: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, TestError> {
        let src: std::net::SocketAddr = src.parse()?;
        let dst: std::net::SocketAddr = dst.parse()?;
        let (family, mut addrs) = match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => (2u8, [s.octets(), d.octets()].concat()),
            (IpAddr::V6(s), IpAddr::V6(d)) => (10u8, [s.octets(), d.octets()].concat()),
            _ => return Err("one family".into()),
        };
        // tlen = sizeof(struct hep_hdr) + sizeof(struct hep_timehdr), plus the
        // address block, plus the payload.
        let tlen = u16::try_from(8 + 12 + addrs.len() + payload.len())?;
        let hp_l = tlen.to_be_bytes()[0];
        let mut d = vec![2u8, hp_l, family, ip_protocol];
        d.extend_from_slice(&src.port().to_be_bytes());
        d.extend_from_slice(&dst.port().to_be_bytes());
        d.append(&mut addrs);
        d.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        d.extend_from_slice(&123_456u32.to_le_bytes());
        d.extend_from_slice(&0x0102u16.to_le_bytes());
        d.extend_from_slice(&[0xAA, 0xAA]);
        d.extend_from_slice(payload);
        assert_eq!(d.len(), usize::from(tlen));
        Ok(d)
    }

    /// sngrep's HEP v2 packets parse, IPv4 and IPv6, although their header
    /// length byte holds the high byte of the total length rather than the
    /// header length.
    #[test]
    fn sngrep_hep_v2_packets_parse() -> Result<(), TestError> {
        // Long enough that the total length's high byte is not zero.
        let mut payload = b"INVITE sip:bob@example.com SIP/2.0\r\nX-Pad: ".to_vec();
        payload.resize(700, b'a');
        payload.extend_from_slice(b"\r\n\r\n");
        for (src, dst, proto, hp_l) in [
            ("192.0.2.10:5060", "198.51.100.20:5080", 17u8, 2u8),
            ("[2001:db8::10]:5062", "[2001:db8:1::20]:5064", 6, 2),
        ] {
            let data = sngrep_hep_v2((src, dst), proto, &payload)?;
            assert_eq!(
                data[1],
                hp_l,
                "sngrep's byte for a {}-byte datagram",
                data.len()
            );
            let hep = parse_hep(&data).map_err(|e| format!("{src}: {e}"))?;
            let src: std::net::SocketAddr = src.parse()?;
            let dst: std::net::SocketAddr = dst.parse()?;
            assert_eq!(hep.version, 2);
            assert_eq!(hep.src_addr, src.ip());
            assert_eq!(hep.dst_addr, dst.ip());
            assert_eq!(hep.src_port, src.port());
            assert_eq!(hep.dst_port, dst.port());
            assert_eq!(hep.ip_protocol, proto);
            assert_eq!(hep.protocol, HepProtocol::Sip);
            assert_eq!(hep.timestamp, Some(ref_time()?));
            assert_eq!(hep.capture_id, Some(0x0102));
            assert_eq!(hep.payload, payload);
        }
        Ok(())
    }

    /// The header length byte is not consulted: with a valid family and
    /// enough bytes, every value of it parses to the same packet, because
    /// sngrep writes the high byte of the total length there and Kamailio's
    /// receiver never reads it.
    #[test]
    fn hep12_header_length_byte_is_not_consulted() -> Result<(), TestError> {
        let v4 = hep12(
            2,
            ("192.0.2.1:5060", "192.0.2.2:5060"),
            17,
            Some(REF_TIME),
            b"OPTIONS sip:x SIP/2.0\r\n\r\n",
        )?;
        let v6 = hep12(
            1,
            ("[2001:db8::1]:5060", "[2001:db8::2]:5060"),
            6,
            None,
            b"OPTIONS sip:x SIP/2.0\r\n\r\n",
        )?;
        for base in [v4, v6] {
            let reference = parse_hep(&base)?;
            for hp_l in 0..=u8::MAX {
                let mut data = base.clone();
                data[1] = hp_l;
                let hep = parse_hep(&data).map_err(|e| format!("hp_l {hp_l}: {e}"))?;
                assert_eq!(hep.src_addr, reference.src_addr, "hp_l {hp_l}");
                assert_eq!(hep.dst_addr, reference.dst_addr, "hp_l {hp_l}");
                assert_eq!(hep.timestamp, reference.timestamp, "hp_l {hp_l}");
                assert_eq!(hep.payload, reference.payload, "hp_l {hp_l}");
            }
        }
        Ok(())
    }

    /// A packet that ends inside its family's address block is refused by a
    /// message that says so, whatever its header length byte says.
    #[test]
    fn hep12_packet_too_short_for_its_addresses_is_refused() -> Result<(), TestError> {
        let v4 = hep12(1, ("192.0.2.1:5060", "192.0.2.2:5060"), 17, None, b"")?;
        let v6 = hep12(
            1,
            ("[2001:db8::1]:5060", "[2001:db8::2]:5060"),
            17,
            None,
            b"",
        )?;
        for (full, cut) in [(&v4, 15usize), (&v4, 8), (&v6, 39), (&v6, 16)] {
            let mut data = full[..cut].to_vec();
            data[1] = 0;
            let err = parse_hep(&data)
                .err()
                .ok_or_else(|| format!("{cut} of {} bytes must be refused", full.len()))?;
            assert!(err.to_string().contains("truncated"), "{cut}: {err}");
        }
        Ok(())
    }

    /// Every prefix shorter than the full header is refused, for both
    /// versions and both families, and the time header's truncation is
    /// named.
    #[test]
    fn hep12_every_truncated_header_is_refused() -> Result<(), TestError> {
        let cases = [
            hep12(1, ("192.0.2.1:5060", "192.0.2.2:5060"), 17, None, b"")?,
            hep12(
                1,
                ("[2001:db8::1]:5060", "[2001:db8::2]:5060"),
                17,
                None,
                b"",
            )?,
            hep12(
                2,
                ("192.0.2.1:5060", "192.0.2.2:5060"),
                17,
                Some(REF_TIME),
                b"",
            )?,
            hep12(
                2,
                ("[2001:db8::1]:5060", "[2001:db8::2]:5060"),
                17,
                Some(REF_TIME),
                b"",
            )?,
        ];
        for full in cases {
            assert!(
                parse_hep(&full)?.payload.is_empty(),
                "the header alone parses"
            );
            for n in 0..full.len() {
                assert!(
                    parse_hep(&full[..n]).is_err(),
                    "v{} {} bytes of {} must be refused",
                    full[0],
                    n,
                    full.len()
                );
            }
        }
        let v2 = hep12(
            2,
            ("192.0.2.1:5060", "192.0.2.2:5060"),
            17,
            Some(REF_TIME),
            b"",
        )?;
        let err = parse_hep(&v2[..16]).err().ok_or("no time header")?;
        assert!(err.to_string().contains("time header"), "{err}");
        let err = parse_hep(&v2[..7]).err().ok_or("no fixed header")?;
        assert!(err.to_string().contains("too short"), "{err}");
        Ok(())
    }

    /// A packet in the layout this parser used to read (ports at bytes 2..6,
    /// addresses at 6..14, header length 16) is refused: byte 2 there is the
    /// high byte of the source port, which names no address family.
    #[test]
    fn the_previously_assumed_v2_layout_is_refused() -> Result<(), TestError> {
        let mut old = vec![
            0x02, 16, 0x13, 0xc4, 0x13, 0xc4, 192, 0, 2, 1, 192, 0, 2, 2, 0, 0,
        ];
        old.extend_from_slice(b"OPTIONS sip:x SIP/2.0\r\n\r\n");
        let err = parse_hep(&old)
            .err()
            .ok_or("the old layout must be refused")?;
        assert!(err.to_string().contains("address family"), "{err}");
        Ok(())
    }

    /// Version bytes other than 1 and 2 (outside the `HEP3` magic) are not
    /// HEP.
    #[test]
    fn only_versions_1_and_2_take_the_fixed_header() -> Result<(), TestError> {
        let mut data = hep12(1, ("192.0.2.1:5060", "192.0.2.2:5060"), 17, None, b"x")?;
        for version in [0u8, 3, 4, 0x48] {
            data[0] = version;
            assert!(parse_hep(&data).is_err(), "version {version}");
        }
        Ok(())
    }

    /// A HEP v3 packet shorter than its 6-byte header is rejected.
    #[test]
    fn parse_truncated_hep_v3_errors() -> Result<(), TestError> {
        // Too short to even have the header
        let data = b"HEP3\x00";
        assert!(parse_hep(data).is_err());
        Ok(())
    }

    /// A declared total_length larger than the received bytes is rejected.
    #[test]
    fn parse_hep_v3_bad_total_length() -> Result<(), TestError> {
        // total_length claims 1000 bytes but we only have 6
        let mut data = Vec::new();
        data.extend_from_slice(b"HEP3");
        data.extend_from_slice(&1000u16.to_be_bytes());
        assert!(parse_hep(&data).is_err());
        Ok(())
    }

    /// A v3 packet without any source-address chunk fails with an error
    /// naming the missing source address.
    #[test]
    fn parse_hep_v3_missing_src_addr() -> Result<(), TestError> {
        // Build a v3 packet with no source address chunks
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, b"test");

        let total_len = (HEP3_HEADER_LEN + chunks.len()) as u16;
        let mut data = Vec::new();
        data.extend_from_slice(HEP3_MAGIC);
        data.extend_from_slice(&total_len.to_be_bytes());
        data.extend_from_slice(&chunks);

        let err = parse_hep(&data).err().ok_or("expected an error, got Ok")?;
        assert!(
            format!("{err}").contains("source address"),
            "Error should mention missing source address, got: {err}"
        );
        Ok(())
    }

    /// Empty input and non-HEP bytes (unknown magic/version) are rejected.
    #[test]
    fn parse_non_hep_data_errors() -> Result<(), TestError> {
        assert!(parse_hep(b"").is_err());
        assert!(parse_hep(b"\x00\x00\x00\x00").is_err());
        assert!(parse_hep(b"HTTP/1.1 200 OK").is_err());
        Ok(())
    }

    /// An IPv4 packet built by `build_hep_v3` parses back with every field
    /// (including microsecond timestamp precision) preserved.
    #[test]
    fn build_and_parse_round_trip_ipv4() -> Result<(), TestError> {
        let src = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2));
        let ts = Utc
            .timestamp_opt(1700000000, 500_000_000)
            .single()
            .ok_or("a valid UTC time")?;
        let payload = b"INVITE sip:alice@example.com SIP/2.0\r\n\r\n";

        let endpoint = HepEndpoint {
            src_addr: src,
            dst_addr: dst,
            src_port: 5060,
            dst_port: 5061,
            transport: TransportProto::Udp,
        };
        let built = build_hep_v3(&endpoint, ts, HepProtocol::Sip, 99, None, payload);
        let parsed =
            parse_hep(&built).map_err(|e| format!("round-trip parse should succeed: {e:?}"))?;

        assert_eq!(parsed.version, 3);
        assert_eq!(parsed.src_addr, src);
        assert_eq!(parsed.dst_addr, dst);
        assert_eq!(parsed.src_port, 5060);
        assert_eq!(parsed.dst_port, 5061);
        assert_eq!(parsed.protocol, HepProtocol::Sip);
        assert_eq!(parsed.capture_id, Some(99));
        assert_eq!(parsed.payload[..], payload[..]);
        let carried = parsed.timestamp.ok_or("the packet carries a time")?;
        assert_eq!(carried.timestamp(), 1700000000);
        // Microsecond precision: 500_000_000 ns = 500_000 us
        assert_eq!(carried.timestamp_subsec_micros(), 500_000);
        Ok(())
    }

    /// The `IP protocol` chunk reports the transport sipnab actually observed.
    ///
    /// It was a literal `17`. Every SIP captured over TCP — and every SIP
    /// recovered from TLS, which `try_tls_decrypt` deliberately stamps as
    /// `Tls` "so the pipeline parses (and reports) the true transport origin" —
    /// reached the collector labeled UDP. A Homer filter on transport was
    /// given a wrong answer with nothing to indicate it.
    ///
    /// Asserted against the wire bytes rather than through `parse_hep`: the
    /// reader defaults a MISSING chunk to UDP, so round-tripping would report
    /// success for a chunk that was never written.
    #[test]
    fn hep_ip_protocol_chunk_follows_the_observed_transport() -> Result<(), TestError> {
        for (transport, expected, why) in [
            (TransportProto::Udp, 17u8, "UDP"),
            (TransportProto::Tcp, 6, "TCP"),
            (TransportProto::Tls, 6, "TLS rides TCP"),
            (TransportProto::Ws, 6, "WebSocket rides TCP"),
            (
                TransportProto::Wss,
                6,
                "secure WebSocket rides TLS over TCP",
            ),
            (TransportProto::Sctp, 132, "SCTP"),
        ] {
            let endpoint = HepEndpoint {
                src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                src_port: 5060,
                dst_port: 5060,
                transport,
            };
            let pkt = build_hep_v3(&endpoint, Utc::now(), HepProtocol::Sip, 1, None, b"INVITE");
            let proto = find_hep_chunk(&pkt, 0x0000, CHUNK_IP_PROTO)
                .ok_or("a HEP packet must carry an IP protocol chunk")?;
            assert_eq!(
                proto,
                vec![expected],
                "{why}: the IP protocol chunk must report the transport observed, \
                 not a constant"
            );
        }
        Ok(())
    }

    /// Walk HEP3 chunks and return the data of the first (vendor,type) match.
    fn find_hep_chunk(pkt: &[u8], vendor: u16, ctype: u16) -> Option<Vec<u8>> {
        let mut i = HEP3_HEADER_LEN;
        while i + CHUNK_HEADER_LEN <= pkt.len() {
            let v = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
            let t = u16::from_be_bytes([pkt[i + 2], pkt[i + 3]]);
            let len = u16::from_be_bytes([pkt[i + 4], pkt[i + 5]]) as usize;
            if len < CHUNK_HEADER_LEN || i + len > pkt.len() {
                break;
            }
            if v == vendor && t == ctype {
                return Some(pkt[i + CHUNK_HEADER_LEN..i + len].to_vec());
            }
            i += len;
        }
        None
    }

    /// Helper: a fixed 10.0.0.1:5060 → 10.0.0.2:5060 IPv4 endpoint pair.
    fn v4_endpoint() -> HepEndpoint {
        HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        }
    }

    /// With a key configured, the builder emits the `0x000e` auth chunk
    /// carrying the key verbatim.
    #[test]
    fn hep_auth_chunk_emitted_when_key_present() -> Result<(), TestError> {
        let ts = Utc
            .timestamp_opt(1700000000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(
            &v4_endpoint(),
            ts,
            HepProtocol::Sip,
            42,
            Some("s3cr3t"),
            b"INVITE",
        );
        // The 0x000e auth-key chunk carries the key verbatim.
        assert_eq!(
            find_hep_chunk(&pkt, 0x0000, 0x000e).as_deref(),
            Some(b"s3cr3t".as_slice())
        );
        // The configured capture/agent id still round-trips.
        assert_eq!(parse_hep(&pkt)?.capture_id, Some(42));
        Ok(())
    }

    /// The parser surfaces the `0x000e` auth-key chunk to the receiver.
    #[test]
    fn parse_captures_auth_key_chunk() -> Result<(), TestError> {
        // The receiver must be able to READ the 0x000e auth-key chunk, not
        // just the sender write it — this is what enables receiver-side
        // authentication (SN-01).
        let ts = Utc
            .timestamp_opt(1700000000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(
            &v4_endpoint(),
            ts,
            HepProtocol::Sip,
            1,
            Some("s3cr3t"),
            b"INVITE",
        );
        let parsed = parse_hep(&pkt)?;
        assert_eq!(parsed.auth_key.as_deref(), Some(b"s3cr3t".as_slice()));
        Ok(())
    }

    /// With no auth chunk on the wire, the parsed `auth_key` is `None`.
    #[test]
    fn parse_auth_key_none_when_absent() -> Result<(), TestError> {
        let ts = Utc
            .timestamp_opt(1700000000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(&v4_endpoint(), ts, HepProtocol::Sip, 1, None, b"INVITE");
        assert_eq!(parse_hep(&pkt)?.auth_key, None);
        Ok(())
    }

    /// A sender toward an IPv6 collector must bind an IPv6 local socket:
    /// an unconditional `0.0.0.0:0` (IPv4-only) bind makes the connect to
    /// an IPv6 destination fail, so `--hep-send [::1]:9060` cannot work.
    #[test]
    fn hep_sender_to_ipv6_dest_binds_ipv6_socket() -> Result<(), TestError> {
        let sender = HepSender::new("[::1]:9060", 1, None, HepAuthMode::Plain)
            .map_err(|e| format!("sender toward an IPv6 collector must construct: {e:?}"))?;
        let local = sender.local_addr();
        assert!(
            local.is_ipv6(),
            "local bind family must be IPv6, got {local}"
        );
        Ok(())
    }

    /// The IPv4 destination path is unchanged: local bind stays IPv4.
    #[test]
    fn hep_sender_to_ipv4_dest_binds_ipv4_socket() -> Result<(), TestError> {
        let sender = HepSender::new("127.0.0.1:9060", 1, None, HepAuthMode::Plain)
            .map_err(|e| format!("sender toward an IPv4 collector must construct: {e:?}"))?;
        let local = sender.local_addr();
        assert!(
            local.is_ipv4(),
            "local bind family must be IPv4, got {local}"
        );
        Ok(())
    }

    /// A destination the operator named reaches the sender through
    /// `for_destination`, and the sender it builds carries the export permit.
    /// Without the permit in the field, [`HepSender::transmit`] could not be
    /// called at all, so this is what puts the export inside the permit system.
    #[test]
    fn a_sender_built_from_an_operator_destination_carries_its_permit() -> Result<(), TestError> {
        let dest = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, "127.0.0.1:9060");
        assert_eq!(dest.flag(), "--hep-send");
        assert_eq!(dest.as_str(), "127.0.0.1:9060");

        let sender = HepSender::for_destination(&dest, HepSenderOpts::default())
            .map_err(|e| format!("an operator-named destination must construct a sender: {e:?}"))?;
        // `transmit` is the only path to the socket and it needs the permit;
        // that this compiles is the assertion.
        sender.transmit(&sender.permit, b"HEP3\x00\x06".to_vec());
        Ok(())
    }

    /// The notice names the flag, the destination and the capture, and says
    /// what leaves. A message that named only the socket is what this
    /// replaces — an operator smoke-testing a HEP pipeline against a customer
    /// capture reads "HEP sender targeting …" without hearing "the capture is
    /// about to leave this machine".
    #[test]
    fn the_file_export_notice_names_the_flag_the_destination_and_the_capture()
    -> Result<(), TestError> {
        let dest = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, "collector.example:9060");
        let paths = vec![std::path::PathBuf::from("/cases/4711/customer.pcap")];
        let msg = file_export_notice(&dest, &paths).ok_or("a file source must produce a notice")?;

        assert!(msg.contains("--hep-send"), "must name the flag: {msg}");
        assert!(
            msg.contains("collector.example:9060"),
            "must name where the capture goes: {msg}"
        );
        assert!(
            msg.contains("customer.pcap"),
            "must name the capture that leaves: {msg}"
        );
        assert!(
            msg.contains("capture FILE"),
            "must say the source is a file: {msg}"
        );
        assert!(
            msg.contains("redacts nothing"),
            "must say the contents are forwarded as recorded: {msg}"
        );
        Ok(())
    }

    /// A `tcpdump -C -W` ring is summarized rather than listed in full: the
    /// count is exact, the first few names are shown, and the sentence stays
    /// readable.
    #[test]
    fn the_file_export_notice_summarizes_a_capture_ring() -> Result<(), TestError> {
        let dest = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, "10.0.0.5:9060");
        let paths: Vec<std::path::PathBuf> = (0..40)
            .map(|i| std::path::PathBuf::from(format!("/cases/ring/tg.pcap{i}")))
            .collect();
        let msg = file_export_notice(&dest, &paths).ok_or("a file source must produce a notice")?;

        assert!(
            msg.contains("40 capture FILES"),
            "must give the count: {msg}"
        );
        assert!(msg.contains("tg.pcap0"), "must name the first files: {msg}");
        assert!(
            msg.contains("and 37 more"),
            "must summarize the remainder rather than list 40 names: {msg}"
        );
        assert!(
            !msg.contains("tg.pcap39"),
            "must not list the whole ring: {msg}"
        );
        Ok(())
    }

    /// No files, no notice. A live or HEP-fed run forwards traffic the
    /// operator is already watching go past, which is what `--hep-send` reads
    /// like; there is nothing surprising to announce.
    #[test]
    fn a_run_reading_no_files_has_nothing_to_announce() -> Result<(), TestError> {
        let dest = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, "10.0.0.5:9060");
        assert!(
            file_export_notice(&dest, &[]).is_none(),
            "only a file source forwards a stored capture"
        );
        Ok(())
    }

    /// With no receiver secret configured, every packet passes auth.
    #[test]
    fn verify_hep_auth_accepts_all_when_no_secret_configured() -> Result<(), TestError> {
        // Backward compatible: with no receiver secret, any packet passes
        // (with or without an auth chunk).
        assert!(hep_auth_ok(None, Some(b"anything")));
        assert!(hep_auth_ok(None, None));
        Ok(())
    }

    /// With a secret configured, only an exact key match passes; missing,
    /// wrong, and prefix-extended keys are rejected.
    #[test]
    fn verify_hep_auth_requires_matching_key_when_secret_configured() -> Result<(), TestError> {
        assert!(
            hep_auth_ok(Some("secret"), Some(b"secret")),
            "exact match accepted"
        );
        assert!(
            !hep_auth_ok(Some("secret"), Some(b"wrong")),
            "mismatch rejected"
        );
        assert!(!hep_auth_ok(Some("secret"), None), "missing chunk rejected");
        assert!(
            !hep_auth_ok(Some("secret"), Some(b"secretX")),
            "prefix not accepted"
        );
        Ok(())
    }

    /// An unguarded non-loopback bind (no auth, no allowlist) is refused.
    #[test]
    fn hep_bind_policy_refuses_non_loopback_without_auth_or_allowlist() -> Result<(), TestError> {
        let err = enforce_hep_bind_policy("0.0.0.0:9060", false, 0)
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(err.contains("non-loopback"), "got: {err}");
        Ok(())
    }

    /// IPv4 and IPv6 loopback binds are allowed without auth or allowlist.
    #[test]
    fn hep_bind_policy_allows_loopback_unauthenticated() -> Result<(), TestError> {
        assert!(enforce_hep_bind_policy("127.0.0.1:9060", false, 0).is_ok());
        assert!(enforce_hep_bind_policy("[::1]:9060", false, 0).is_ok());
        Ok(())
    }

    /// Either a shared secret or a non-empty allowlist permits a
    /// non-loopback bind.
    #[test]
    fn hep_bind_policy_allows_non_loopback_with_auth_or_allowlist() -> Result<(), TestError> {
        assert!(
            enforce_hep_bind_policy("0.0.0.0:9060", true, 0).is_ok(),
            "auth suffices"
        );
        assert!(
            enforce_hep_bind_policy("0.0.0.0:9060", false, 1).is_ok(),
            "allowlist suffices"
        );
        Ok(())
    }

    /// Loopback classification is purely syntactic: literal loopback IPs are
    /// loopback; routable literals are not. No DNS resolution happens.
    #[test]
    fn hep_bind_loopback_classifies_literals() -> Result<(), TestError> {
        assert_eq!(
            classify_hep_bind("127.0.0.1:9060"),
            HepBindClass::Loopback,
            "IPv4 loopback"
        );
        assert_eq!(
            classify_hep_bind("[::1]:9060"),
            HepBindClass::Loopback,
            "IPv6 loopback"
        );
        assert_eq!(
            classify_hep_bind("0.0.0.0:9060"),
            HepBindClass::Routable,
            "the wildcard address is not loopback"
        );
        assert_eq!(
            classify_hep_bind("192.0.2.1:9060"),
            HepBindClass::Routable,
            "a routable literal"
        );
        Ok(())
    }

    /// A hostname is NOT resolved to decide loopback-ness (no blocking DNS in
    /// a security check); it is treated conservatively as non-loopback, and
    /// `enforce_hep_bind_policy` therefore fail-closes it without auth/allowlist.
    #[test]
    fn hep_bind_hostname_is_conservatively_non_loopback() -> Result<(), TestError> {
        assert_eq!(
            classify_hep_bind("localhost:9060"),
            HepBindClass::Hostname,
            "a hostname must not be resolved and must not count as loopback"
        );
        // Unguarded hostname bind is refused (fail closed), same as any other
        // non-loopback address.
        assert!(
            enforce_hep_bind_policy("localhost:9060", false, 0).is_err(),
            "hostname bind without auth or allowlist must be refused"
        );
        // With auth it is permitted (the warning about the non-literal is a
        // startup log, not a refusal).
        assert!(enforce_hep_bind_policy("localhost:9060", true, 0).is_ok());
        Ok(())
    }

    // ── What the `--hep-listen` text is (HEP-LISTEN-NOT-AN-ADDRESS-MESSAGE) ──

    /// The three values the report named. None holds a host and a port.
    const REPORTED_NOT_ADDRESSES: [&str; 3] = ["x", "", "0"];

    /// Values one edit away from an address, each missing a part or carrying
    /// one too many.
    const MALFORMED_NEIGHBORS: [&str; 16] = [
        ":9060",
        "127.0.0.1",
        "127.0.0.1:",
        "127.0.0.1:99999",
        "[::1]",
        "host:port:extra",
        "host:9060:extra",
        " ",
        "localhost:",
        "localhost:65536",
        "localhost:+80",
        "localhost: 9060",
        "::1:9060",
        "256.0.0.1:9060",
        "a b:9060",
        "127.0.0.1:9060 ",
    ];

    /// The refusal of a value that is not an address, as the policy words it.
    fn not_an_address_refusal(value: &str) -> String {
        format!(
            "HEP listener refuses to start: --hep-listen {value:?} is not an address. \
             Give it as IP:PORT, for example 127.0.0.1:9060."
        )
    }

    #[test]
    fn hep_bind_class_of_a_literal_loopback_address() -> Result<(), TestError> {
        for value in [
            "127.0.0.1:9060",
            "[::1]:9060",
            "127.0.0.1:0",
            "127.255.255.254:65535",
        ] {
            assert_eq!(
                classify_hep_bind(value),
                HepBindClass::Loopback,
                "{value:?} is a literal loopback address with a port"
            );
        }
        Ok(())
    }

    #[test]
    fn hep_bind_class_of_a_literal_routable_address() -> Result<(), TestError> {
        for value in [
            "192.0.2.1:9060",
            "0.0.0.0:9060",
            "0.0.0.0:0",
            "[2001:db8::1]:9060",
            "[::]:9060",
        ] {
            assert_eq!(
                classify_hep_bind(value),
                HepBindClass::Routable,
                "{value:?} is a literal address that is not loopback"
            );
        }
        Ok(())
    }

    /// A name is classed from its spelling. Nothing is resolved, so
    /// `localhost` is a host name and not a loopback address.
    #[test]
    fn hep_bind_class_of_a_host_name_with_a_port() -> Result<(), TestError> {
        for value in [
            "localhost:9060",
            "collector.example.com:9060",
            "sipnab_collector:9060",
            "hep-1.example.com.:9060",
            "LOCALHOST:65535",
            "localhost:0",
            "x:1",
        ] {
            assert_eq!(
                classify_hep_bind(value),
                HepBindClass::Hostname,
                "{value:?} is a host name with a port"
            );
        }
        Ok(())
    }

    #[test]
    fn hep_bind_class_of_the_reported_values_is_not_an_address() -> Result<(), TestError> {
        for value in REPORTED_NOT_ADDRESSES {
            assert_eq!(
                classify_hep_bind(value),
                HepBindClass::NotAnAddress,
                "{value:?} holds no host and port"
            );
        }
        Ok(())
    }

    #[test]
    fn hep_bind_class_of_a_malformed_neighbor_is_not_an_address() -> Result<(), TestError> {
        for value in MALFORMED_NEIGHBORS {
            assert_eq!(
                classify_hep_bind(value),
                HepBindClass::NotAnAddress,
                "{value:?} is not IP:PORT and not HOST:PORT"
            );
        }
        Ok(())
    }

    /// The reported case: the refusal says the value is not an address and
    /// shows the form, and does not describe the value as a routable address.
    #[test]
    fn a_value_that_is_not_an_address_is_refused_as_such() -> Result<(), TestError> {
        for value in REPORTED_NOT_ADDRESSES {
            let refusal = enforce_hep_bind_policy(value, false, 0)
                .err()
                .ok_or_else(|| format!("{value:?} was accepted"))?;
            assert_eq!(
                refusal,
                not_an_address_refusal(value),
                "the refusal of {value:?}"
            );
            assert!(
                !refusal.contains("non-loopback"),
                "{value:?} is not an address, so it is not a non-loopback one: {refusal}"
            );
        }
        Ok(())
    }

    /// A secret or an allowlist constrains who may send. Neither makes a
    /// value an address, so the refusal is the same with them.
    #[test]
    fn a_value_that_is_not_an_address_is_refused_with_a_secret_or_an_allowlist()
    -> Result<(), TestError> {
        for value in REPORTED_NOT_ADDRESSES.iter().chain(&MALFORMED_NEIGHBORS) {
            for (has_auth, allowlist_len) in [(false, 0), (true, 0), (false, 1), (true, 3)] {
                let refusal = enforce_hep_bind_policy(value, has_auth, allowlist_len)
                    .err()
                    .ok_or_else(|| {
                        format!(
                            "{value:?} was accepted (secret {has_auth}, allowlist {allowlist_len})"
                        )
                    })?;
                assert_eq!(
                    refusal,
                    not_an_address_refusal(value),
                    "the refusal of {value:?} (secret {has_auth}, allowlist {allowlist_len})"
                );
            }
        }
        Ok(())
    }

    /// A host name with no secret and no allowlist stays refused, and the
    /// refusal says why a name cannot be accepted as loopback.
    #[test]
    fn a_host_name_without_a_secret_or_an_allowlist_is_refused_in_its_own_words()
    -> Result<(), TestError> {
        for value in ["localhost:9060", "collector.example.com:9060"] {
            let refusal = enforce_hep_bind_policy(value, false, 0)
                .err()
                .ok_or_else(|| format!("{value:?} was accepted with nothing guarding it"))?;
            assert_eq!(
                refusal,
                format!(
                    "HEP listener refuses to start: --hep-listen {value} names a host, and \
                     sipnab does not resolve a name to decide whether it is loopback. Neither \
                     a shared secret (--hep-auth / --hep-auth-file) nor a source allowlist \
                     (--hep-allow) was configured. Use a literal address such as \
                     127.0.0.1:9060, add an allowlist, or set a secret."
                ),
                "the refusal of the host name {value:?}"
            );
            assert!(
                !refusal.contains("is non-loopback"),
                "sipnab did not decide that {value:?} is non-loopback: {refusal}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_host_name_with_a_secret_or_an_allowlist_is_accepted() -> Result<(), TestError> {
        for (has_auth, allowlist_len) in [(true, 0), (false, 1), (true, 2)] {
            assert_eq!(
                enforce_hep_bind_policy("collector.example.com:9060", has_auth, allowlist_len),
                Ok(()),
                "a guarded host name binds (secret {has_auth}, allowlist {allowlist_len})"
            );
        }
        Ok(())
    }

    /// The refusal of a literal routable address is the text it had before
    /// the other classes got words of their own.
    #[test]
    fn a_literal_routable_address_keeps_its_refusal_text() -> Result<(), TestError> {
        for value in ["192.0.2.1:9060", "0.0.0.0:9060", "[2001:db8::1]:9060"] {
            assert_eq!(
                enforce_hep_bind_policy(value, false, 0),
                Err(format!(
                    "HEP listener refuses to start: --hep-listen {value} is non-loopback but \
                     neither a shared secret (--hep-auth / --hep-auth-file) nor a source \
                     allowlist (--hep-allow) was configured. Bind to 127.0.0.1, add an \
                     allowlist, or set a secret to accept HEP from a routable address."
                )),
                "the refusal of the routable address {value:?}"
            );
        }
        Ok(())
    }

    /// Port 0 asks the system for a free port. It is a port, so a literal
    /// address with it is classed by its address alone.
    #[test]
    fn port_zero_with_a_literal_address_is_classed_by_the_address() -> Result<(), TestError> {
        for value in ["127.0.0.1:0", "[::1]:0"] {
            assert_eq!(
                enforce_hep_bind_policy(value, false, 0),
                Ok(()),
                "{value:?} is loopback and needs no secret"
            );
        }
        assert_eq!(
            enforce_hep_bind_policy("0.0.0.0:0", false, 1),
            Ok(()),
            "a routable address with port 0 binds behind an allowlist"
        );
        let refusal = enforce_hep_bind_policy("0.0.0.0:0", false, 0)
            .err()
            .ok_or("0.0.0.0:0 was accepted with nothing guarding it")?;
        assert!(
            refusal.contains("--hep-listen 0.0.0.0:0 is non-loopback"),
            "0.0.0.0:0 is an address, and a routable one: {refusal}"
        );
        Ok(())
    }

    /// A listener started without planning applies the same rule before it
    /// binds: with a secret set, `x` used to pass the policy and fail in the
    /// bind with the resolver's error.
    #[test]
    fn a_listener_given_a_value_that_is_not_an_address_refuses_before_it_binds()
    -> Result<(), TestError> {
        for value in ["x", "", "0", "127.0.0.1"] {
            let (tx, _rx) = crate::capture::channel::packet_channel(1);
            let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
            let opts = keyed_opts(right_key(), Duration::from_secs(30));
            let refused = capture_hep(value, &CaptureConfig::default(), tx, &opts, Some(ready_tx))
                .err()
                .ok_or_else(|| format!("a listener on {value:?} started"))?;
            assert_eq!(
                refused.to_string(),
                not_an_address_refusal(value),
                "what the listener returns for {value:?}"
            );
            assert_eq!(
                ready_rx.recv_timeout(Duration::from_secs(5))?,
                Err(not_an_address_refusal(value)),
                "what the listener reports to the thread that awaits it for {value:?}"
            );
        }
        Ok(())
    }

    /// What a listener on `bind_addr` logs about how far it can trust its
    /// senders, with a shared secret (`keyed`) or with an allowlist only.
    fn bind_warnings(bind_addr: &str, keyed: bool) -> Result<String, TestError> {
        let allow = [CidrRange::parse("192.0.2.0/24").map_err(|e| format!("cidr: {e:?}"))?];
        let opts = if keyed {
            keyed_opts(right_key(), Duration::from_secs(30))
        } else {
            unkeyed_allowlisted_opts(&allow)
        };
        Ok(crate::test_utils::capture_logs(
            tracing::Level::INFO,
            || {
                warn_on_unverified_bind(bind_addr, &opts);
            },
        ))
    }

    /// The startup warnings read the class the policy reads. A literal
    /// loopback address draws neither warning.
    #[test]
    fn a_literal_loopback_listener_draws_no_bind_warning() -> Result<(), TestError> {
        for bind_addr in ["127.0.0.1:9060", "[::1]:9060", "127.0.0.1:0"] {
            let logs = bind_warnings(bind_addr, false)?;
            assert!(
                !logs.contains("is not a literal IP") && !logs.contains("non-loopback"),
                "{bind_addr} is a literal loopback address:\n{logs}"
            );
        }
        Ok(())
    }

    /// A literal routable address with no secret is warned as unauthenticated
    /// and is not described as a name.
    #[test]
    fn a_literal_routable_listener_without_a_secret_is_warned() -> Result<(), TestError> {
        for bind_addr in ["192.0.2.1:9060", "0.0.0.0:9060"] {
            let logs = bind_warnings(bind_addr, false)?;
            assert!(
                logs.contains(&format!(
                    "HEP listener on {bind_addr} is non-loopback and unauthenticated"
                )),
                "{bind_addr} is routable and has no secret:\n{logs}"
            );
            assert!(
                !logs.contains("is not a literal IP"),
                "{bind_addr} is a literal address:\n{logs}"
            );
        }
        Ok(())
    }

    /// A host name is warned as a value sipnab did not resolve, with or
    /// without a secret, and as unauthenticated only without one.
    #[test]
    fn a_host_name_listener_is_warned_that_the_name_is_not_resolved() -> Result<(), TestError> {
        let unkeyed = bind_warnings("collector.example.com:9060", false)?;
        assert!(
            unkeyed.contains("HEP listen address 'collector.example.com:9060' is not a literal IP"),
            "a host name is not resolved:\n{unkeyed}"
        );
        assert!(
            unkeyed.contains("is non-loopback and unauthenticated"),
            "a host name with no secret is not known to be loopback:\n{unkeyed}"
        );
        let keyed = bind_warnings("collector.example.com:9060", true)?;
        assert!(
            keyed.contains("is not a literal IP"),
            "the secret does not make the name a literal address:\n{keyed}"
        );
        assert!(
            !keyed.contains("unauthenticated"),
            "a listener with a secret is authenticated:\n{keyed}"
        );
        Ok(())
    }

    // ── The address a bound listener logs (TH-SMALL-DRIFT) ───────────────

    #[test]
    fn the_finished_line_names_the_bound_address_and_the_count() -> Result<(), TestError> {
        assert_eq!(
            listener_finished_line("127.0.0.1:40123", 7),
            "HEP listener on 127.0.0.1:40123 finished: 7 packets received",
            "the line a listener logs when it stops"
        );
        assert_eq!(
            listener_finished_line("[::1]:9060", 0),
            "HEP listener on [::1]:9060 finished: 0 packets received",
            "the same line for a listener that received nothing"
        );
        Ok(())
    }

    #[test]
    fn a_bound_listener_logs_the_address_the_socket_reports() -> Result<(), TestError> {
        assert_eq!(
            bound_addr_text(Ok("127.0.0.1:40123".parse()?), "127.0.0.1:0"),
            "127.0.0.1:40123",
            "the bound port, not the 0 that asked for one"
        );
        assert_eq!(
            bound_addr_text(Ok("[::1]:40123".parse()?), "localhost:0"),
            "[::1]:40123",
            "the bound address, not the name that was resolved"
        );
        Ok(())
    }

    #[test]
    fn a_listener_whose_socket_reports_no_address_logs_the_configured_text() -> Result<(), TestError>
    {
        assert_eq!(
            bound_addr_text(
                Err(std::io::Error::from(std::io::ErrorKind::NotConnected)),
                "127.0.0.1:0"
            ),
            "127.0.0.1:0",
            "the configured text is all there is to name"
        );
        Ok(())
    }

    /// Run a listener on `127.0.0.1:0` on this thread until a short
    /// `--duration` stops it, and return what it logged at INFO and above.
    ///
    /// On this thread because `capture_logs` records the calling thread only.
    /// The port is not known to the test in advance: the system picks it, and
    /// the log is where the listener says which one it got.
    fn log_of_a_listener_on_port_zero(
        transport: HepTransport,
        silence: Duration,
    ) -> Result<String, TestError> {
        let (tx, _rx) = crate::capture::channel::packet_channel(8);
        let config = CaptureConfig {
            duration: Some(Duration::from_millis(400)),
            ..CaptureConfig::default()
        };
        let opts = HepListenerOpts {
            transport,
            ..keyed_opts(right_key(), silence)
        };
        let mut result = None;
        let logs = crate::test_utils::capture_logs(tracing::Level::INFO, || {
            result = Some(capture_hep("127.0.0.1:0", &config, tx, &opts, None));
        });
        result
            .ok_or("the listener did not run")?
            .map_err(|e| format!("the listener failed: {e:#}"))?;
        Ok(logs)
    }

    /// The address in the listener's "started on" line.
    fn started_address(logs: &str) -> Result<std::net::SocketAddr, TestError> {
        let marker = "HEP listener started on ";
        let rest = logs
            .split_once(marker)
            .map(|(_, rest)| rest)
            .ok_or_else(|| format!("no {marker:?} line in:\n{logs}"))?;
        let address = rest.split_whitespace().next().ok_or("an address")?;
        Ok(address.parse()?)
    }

    /// Fails unless every "HEP listener on" line in `logs` names `bound`, and
    /// the finished line is among them.
    fn every_listener_line_names(logs: &str, bound: std::net::SocketAddr) -> Result<(), TestError> {
        assert_ne!(bound.port(), 0, "the system assigned a port:\n{logs}");
        let finished = listener_finished_line(&bound.to_string(), 0);
        assert!(
            logs.lines().any(|line| line.ends_with(&finished)),
            "no line ends with {finished:?} in:\n{logs}"
        );
        for line in logs.lines().filter(|l| l.contains("HEP listener on ")) {
            assert!(
                line.contains(&format!("HEP listener on {bound}")),
                "a line logged after the bind names another address than {bound}: {line}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_udp_listener_on_port_zero_logs_the_port_it_bound_when_it_finishes() -> Result<(), TestError>
    {
        let logs = log_of_a_listener_on_port_zero(HepTransport::Udp, Duration::from_secs(30))?;
        every_listener_line_names(&logs, started_address(&logs)?)
    }

    #[test]
    fn a_tcp_listener_on_port_zero_logs_the_port_it_bound_when_it_finishes() -> Result<(), TestError>
    {
        let logs = log_of_a_listener_on_port_zero(HepTransport::Tcp, Duration::from_secs(30))?;
        every_listener_line_names(&logs, started_address(&logs)?)
    }

    /// The silence warning is logged after the bind, so it names the bound
    /// port too.
    #[test]
    fn a_listener_on_port_zero_names_the_port_it_bound_in_its_silence_warning()
    -> Result<(), TestError> {
        for transport in [HepTransport::Udp, HepTransport::Tcp] {
            let logs = log_of_a_listener_on_port_zero(transport, Duration::from_millis(50))?;
            let bound = started_address(&logs)?;
            assert!(
                logs.contains(&format!("HEP listener on {bound}: no packets for ")),
                "the {transport} listener's silence warning names {bound}:\n{logs}"
            );
            every_listener_line_names(&logs, bound)?;
        }
        Ok(())
    }

    /// The global ceiling drops the excess packet regardless of which peer
    /// sends it.
    #[test]
    fn per_peer_limiter_global_ceiling_drops_excess() -> Result<(), TestError> {
        // Global ceiling of 2/s: the third packet in a window is dropped
        // regardless of peer.
        let mut lim = HepRateLimiter::new(2, 100, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS);
        let a: IpAddr = "10.0.0.1".parse()?;
        let b: IpAddr = "10.0.0.2".parse()?;
        assert!(lim.allow(a).is_ok());
        assert!(lim.allow(b).is_ok());
        assert_eq!(
            lim.allow(a),
            Err(crate::rate_limit::Refusal::Global),
            "global ceiling of 2 reached"
        );
        Ok(())
    }

    /// The per-peer cap throttles a flooding peer without consuming a
    /// quiet peer's allowance.
    #[test]
    fn per_peer_limiter_isolates_noisy_peer() -> Result<(), TestError> {
        // Per-peer cap of 1 with a generous global ceiling: a flooding peer
        // is throttled without consuming another peer's allowance.
        let mut lim = HepRateLimiter::new(1000, 1, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS);
        let noisy: IpAddr = "10.0.0.1".parse()?;
        let quiet: IpAddr = "10.0.0.2".parse()?;
        assert!(lim.allow(noisy).is_ok());
        assert_eq!(
            lim.allow(noisy),
            Err(crate::rate_limit::Refusal::PerPeer),
            "noisy peer hit its per-peer cap"
        );
        assert!(
            lim.allow(quiet).is_ok(),
            "quiet peer still gets its own allowance"
        );
        Ok(())
    }

    /// Once the per-peer tracking map is full, a brand-new peer is dropped
    /// rather than bypassing the per-peer cap — a many-source-IP flood must
    /// not get a free pass just because it exhausted the tracking table.
    #[test]
    fn per_peer_limiter_full_map_drops_new_peer() -> Result<(), TestError> {
        // Effectively unlimited global ceiling so only the per-peer path (and
        // the map-full guard) can drop.
        let mut lim =
            HepRateLimiter::new(u64::MAX, 1, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS);
        // Fill the tracking map with the maximum number of distinct peers;
        // each fresh peer's first packet is allowed.
        for i in 0..crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS as u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(i));
            assert!(
                lim.allow(ip).is_ok(),
                "first packet from fresh peer {i} allowed"
            );
        }
        // A new peer beyond the tracking cap must be dropped, not waved
        // through the (now-skipped) per-peer check.
        let newcomer = IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(
            lim.allow(newcomer),
            Err(crate::rate_limit::Refusal::TrackingFull),
            "new peer past the tracking cap must be dropped, not bypass the cap"
        );
        Ok(())
    }

    /// The startup summary renders per-peer 0 as "disabled" and non-zero
    /// values as a rate.
    #[test]
    fn describe_limiters_reports_per_peer_state() -> Result<(), TestError> {
        assert_eq!(
            describe_hep_limiters(50000, 0),
            "HEP rate limiting: global 50000/s, per-peer disabled"
        );
        assert_eq!(
            describe_hep_limiters(40000, 10000),
            "HEP rate limiting: global 40000/s, per-peer 10000/s"
        );
        Ok(())
    }

    /// A global ceiling of 0 means DISABLED (matching the per-peer knob),
    /// not "drop everything": every packet passes when only the global limit
    /// is 0.
    #[test]
    fn global_rate_limit_zero_disables_ceiling() -> Result<(), TestError> {
        let mut lim = HepRateLimiter::new(0, 0, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS);
        let p: IpAddr = "10.0.0.1".parse()?;
        for _ in 0..10_000 {
            assert!(
                lim.allow(p).is_ok(),
                "global 0 must disable the ceiling, not drop"
            );
        }
        Ok(())
    }

    /// The startup summary renders a global ceiling of 0 as "disabled" so the
    /// knob reads consistently with the per-peer summary.
    #[test]
    fn describe_limiters_reports_global_disabled() -> Result<(), TestError> {
        assert_eq!(
            describe_hep_limiters(0, 0),
            "HEP rate limiting: global disabled, per-peer disabled"
        );
        assert_eq!(
            describe_hep_limiters(0, 5000),
            "HEP rate limiting: global disabled, per-peer 5000/s"
        );
        Ok(())
    }

    /// The three PEM labels `pem_private_keys` accepts, spelled exactly.
    ///
    /// # The defect this exists for
    ///
    /// On 2026-09-09 a blanket rename of a test fixture constant -- `KEY` to
    /// `key()` -- was applied to this file with a regex that did not stop at
    /// string boundaries. It rewrote the PEM labels in PRODUCTION code:
    /// `"PRIVATE KEY"` became `"PRIVATE key()"`, and so did the error message
    /// naming all three. Every TLS key in the tree stopped loading.
    ///
    /// Three TLS tests caught it, and all three caught it INCIDENTALLY: they
    /// happen to load a key on their way to asserting something else, so the
    /// failure arrived as "a world-readable key was accepted" rather than as
    /// "the label table is wrong". Nothing pinned the labels themselves.
    #[test]
    fn every_pem_private_key_label_is_accepted() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        // A body that base64-decodes; `pem_private_keys` reads the first
        // block whose LABEL matches, and does not parse the DER.
        let body = "AAECAwQFBgcICQoLDA0ODw==";
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            let path = dir.path().join(format!("{}.key", label.replace(' ', "-")));
            std::fs::write(
                &path,
                format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"),
            )
            .map_err(|e| format!("write key: {e:?}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("chmod 600: {e:?}"))?;
            }
            assert!(
                pem_private_keys(&path).is_ok(),
                "{label} must load; a rename that lands inside this string \
                 stops every TLS key in the tree from loading"
            );
        }
        Ok(())
    }

    /// A label that is none of the three is refused, and the refusal names all
    /// three.
    ///
    /// The negative half. Without it the table could be widened to accept
    /// anything and the positive test above would still pass -- and the error
    /// text is the other string the rename corrupted, so it is asserted rather
    /// than assumed.
    #[test]
    fn an_unknown_pem_label_is_refused_by_a_message_naming_all_three() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("certificate.pem");
        std::fs::write(
            &path,
            "-----BEGIN CERTIFICATE-----\nAAECAwQFBgcICQoLDA0ODw==\n-----END CERTIFICATE-----\n",
        )
        .map_err(|e| format!("write pem: {e:?}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod 600: {e:?}"))?;
        }
        let err = pem_private_keys(&path)
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            assert!(
                err.contains(label),
                "the refusal must name {label} so an operator knows what to \
                 convert to; got: {err}"
            );
        }
        Ok(())
    }

    /// Tests for the HMAC datagram build/verify cycle: format, version,
    /// timestamp window, MAC binding over the whole datagram, and replay
    /// protection.
    #[cfg(feature = "hep")]
    mod hmac_auth {
        use super::super::*;

        type TestError = Box<dyn std::error::Error>;

        /// Shared HMAC key used by every test in this module.
        ///
        /// Minted at runtime: a literal here is scanned like production code
        /// and is an open `rust/hard-coded-cryptographic-value` alert. These
        /// tests assert that the right key verifies and a different one does
        /// not, which per-label material satisfies exactly.
        fn key() -> &'static [u8] {
            crate::test_material::key_bytes("hep-hmac-shared")
        }
        /// One 16-byte nonce shared by these tests (uniqueness not needed here),
        /// minted at runtime like [`key`].
        fn fixture_nonce() -> [u8; 16] {
            crate::test_material::array_for("hep-hmac-nonce")
        }
        /// Fixed "current time" (epoch seconds) the tests verify against.
        const NOW: u64 = 1_700_000_000;

        /// The endpoint every signed datagram in this module asserts.
        fn endpoint() -> HepEndpoint {
            HepEndpoint {
                src_addr: "10.0.0.1"
                    .parse()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                dst_addr: "10.0.0.2"
                    .parse()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                src_port: 5060,
                dst_port: 5060,
                transport: TransportProto::Udp,
            }
        }

        /// A signed datagram carrying `payload`, stamped `ts`, nonced `nonce`.
        fn signed(payload: &[u8], ts: u64, nonce: &[u8; 16]) -> Vec<u8> {
            build_hep_v3_hmac(
                &endpoint(),
                chrono::Utc::now(),
                HepProtocol::Sip,
                1,
                &HepHmacSigning {
                    key: key(),
                    token_ts: ts,
                    nonce,
                },
                payload,
            )
        }

        /// The auth-chunk data span of a datagram this module built.
        fn span(pkt: &[u8]) -> (usize, usize) {
            parse_hep(pkt)
                .ok()
                .and_then(|h| h.auth_span)
                .unwrap_or((0, 0))
        }

        /// A freshly built datagram carries a full-length version-2 token and
        /// verifies against the same key and time.
        #[test]
        fn token_round_trips_and_verifies() -> Result<(), TestError> {
            let payload = b"REGISTER sip:example.com SIP/2.0\r\n";
            let pkt = signed(payload, NOW, &fixture_nonce());
            let (start, end) = span(&pkt);
            assert_eq!(end - start, HMAC_TOKEN_LEN, "token is 57 bytes");
            assert_eq!(
                pkt[start], HMAC_TOKEN_VERSION,
                "the sender stamps the current token version"
            );
            let mut cache = HmacNonceCache::new();
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &pkt,
                    (start, end),
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Ok(())
            );
            Ok(())
        }

        /// A span of the wrong length, and a version byte naming no scheme,
        /// are both refused as malformed.
        #[test]
        fn verify_rejects_bad_length_and_version() -> Result<(), TestError> {
            let pkt = signed(b"p", NOW, &fixture_nonce());
            let (start, end) = span(&pkt);
            let mut cache = HmacNonceCache::new();
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &pkt,
                    (start, end - 1),
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Err(HmacAuthError::BadFormat),
                "short token rejected"
            );
            let mut bumped = pkt.clone();
            bumped[start] = 99;
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &bumped,
                    (start, end),
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Err(HmacAuthError::BadFormat),
                "unknown version rejected"
            );
            Ok(())
        }

        /// The superseded version-1 token is refused by NAME, not lumped in
        /// with corrupt input — the receiver has to be able to tell an
        /// out-of-date sender from a broken one, and it must never fall back
        /// to the payload-only scheme.
        #[test]
        fn verify_refuses_the_superseded_version_one_token() -> Result<(), TestError> {
            let pkt = signed(b"p", NOW, &fixture_nonce());
            let (start, end) = span(&pkt);
            let mut downgraded = pkt.clone();
            downgraded[start] = 1;
            let mut cache = HmacNonceCache::new();
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &downgraded,
                    (start, end),
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Err(HmacAuthError::UnsupportedVersion),
                "a v1 token is refused with its own error, never accepted"
            );
            Ok(())
        }

        /// Timestamps outside the window, on either side of now, are refused.
        #[test]
        fn verify_rejects_stale_and_future_timestamps() -> Result<(), TestError> {
            let payload = b"INVITE sip:x SIP/2.0\r\n";
            let mut cache = HmacNonceCache::new();
            let stale = signed(payload, NOW - 100, &fixture_nonce());
            let sp = span(&stale);
            assert_eq!(
                verify_hmac_datagram(key(), &stale, sp, NOW, 30, &mut cache),
                Err(HmacAuthError::TimestampOutOfWindow),
                "100s in the past is outside a 30s window"
            );
            let future = signed(payload, NOW + 100, &fixture_nonce());
            let fp = span(&future);
            assert_eq!(
                verify_hmac_datagram(key(), &future, fp, NOW, 30, &mut cache),
                Err(HmacAuthError::TimestampOutOfWindow),
                "100s in the future is outside a 30s window"
            );
            Ok(())
        }

        /// Tampering with the payload, or signing with a different key,
        /// fails the MAC.
        #[test]
        fn verify_rejects_tampered_payload_and_wrong_key() -> Result<(), TestError> {
            let pkt = signed(b"original-payload", NOW, &fixture_nonce());
            let (start, end) = span(&pkt);
            let mut cache = HmacNonceCache::new();
            // Flip one payload byte in place: same length, so every offset in
            // the datagram is unchanged and only the content differs.
            let mut tampered = pkt.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xff;
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &tampered,
                    (start, end),
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Err(HmacAuthError::BadMac),
                "a modified payload no longer verifies"
            );
            assert_eq!(
                verify_hmac_datagram(
                    crate::test_material::key_bytes("hep-hmac-different"),
                    &pkt,
                    (start, end),
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Err(HmacAuthError::BadMac),
                "a different key does not verify"
            );
            Ok(())
        }

        /// Two DIFFERENT senders' packets are both accepted.
        ///
        /// The liveness half of replay protection, and it was missing. Every
        /// nonce test sent one packet or the same packet twice, so nothing
        /// noticed if the verifier stopped reading the nonce from the token at
        /// all: hard-coding it makes every packet carry the same nonce, the
        /// first is accepted, and the SECOND is refused as a replay. HEP ingest
        /// dies after one datagram and every existing test still passes.
        ///
        /// Found triaging CodeQL alert #339, `rust/hard-coded-cryptographic-
        /// value`, which flags `let mut nonce = [0u8; 16];` on the line before
        /// `copy_from_slice` overwrites it. The alert is a false positive -- the
        /// nonce comes from the token -- but making it TRUE broke no test,
        /// which is the part worth fixing. An alert being wrong about today
        /// says nothing about whether tomorrow is guarded.
        #[test]
        fn two_packets_with_different_nonces_are_both_accepted() -> Result<(), TestError> {
            let a = signed(
                b"INVITE sip:a SIP/2.0\r\n",
                NOW,
                &crate::test_material::array_for::<16>("hep-two-nonces-a"),
            );
            let b = signed(
                b"INVITE sip:b SIP/2.0\r\n",
                NOW,
                &crate::test_material::array_for::<16>("hep-two-nonces-b"),
            );
            let mut cache = HmacNonceCache::new();
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &a,
                    span(&a),
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Ok(()),
                "the first packet must verify"
            );
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &b,
                    span(&b),
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Ok(()),
                "a second packet carrying a DIFFERENT nonce must also verify. \
                 If this fails, the verifier is not reading the nonce out of \
                 the token -- every packet looks like a replay of the first and \
                 ingest stops after one datagram."
            );
            Ok(())
        }

        /// The same nonce twice inside the window is a replay.
        #[test]
        fn verify_rejects_replayed_nonce() -> Result<(), TestError> {
            let pkt = signed(b"BYE sip:x SIP/2.0\r\n", NOW, &fixture_nonce());
            let sp = span(&pkt);
            let mut cache = HmacNonceCache::new();
            assert_eq!(
                verify_hmac_datagram(key(), &pkt, sp, NOW, DEFAULT_HMAC_WINDOW_SECS, &mut cache),
                Ok(()),
                "first use accepted"
            );
            assert_eq!(
                verify_hmac_datagram(key(), &pkt, sp, NOW, DEFAULT_HMAC_WINDOW_SECS, &mut cache),
                Err(HmacAuthError::Replay),
                "identical replay rejected"
            );
            Ok(())
        }

        /// End to end: the token stamped into the `0x000e` chunk survives the
        /// wire round trip, and the parse hands the verifier the span it needs.
        #[test]
        fn hep_v3_round_trips_through_build_parse_verify() -> Result<(), TestError> {
            let payload = b"OPTIONS sip:probe SIP/2.0\r\n";
            let pkt = signed(payload, NOW, &fixture_nonce());
            let parsed = parse_hep(&pkt).map_err(|e| format!("valid HEP v3: {e:?}"))?;
            assert_eq!(parsed.payload, payload);
            assert_eq!(
                parsed.src_addr,
                "10.0.0.1"
                    .parse::<IpAddr>()
                    .map_err(|e| format!("literal: {e:?}"))?
            );
            let sp = parsed.auth_span.ok_or("an auth chunk was emitted")?;
            let mut cache = HmacNonceCache::new();
            assert_eq!(
                verify_hmac_datagram(key(), &pkt, sp, NOW, DEFAULT_HMAC_WINDOW_SECS, &mut cache),
                Ok(())
            );
            Ok(())
        }

        /// Pruning is amortized: the first call prunes, then at most once per
        /// second, so an accepted-packet burst does not walk the whole nonce
        /// map on every packet.
        #[test]
        fn nonce_cache_amortizes_pruning() -> Result<(), TestError> {
            let mut cache = HmacNonceCache::new();
            let t0 = Instant::now();
            assert!(cache.should_prune(t0), "first prune always runs");
            assert!(
                !cache.should_prune(t0 + Duration::from_millis(200)),
                "no second prune within the same second"
            );
            assert!(
                !cache.should_prune(t0 + Duration::from_millis(999)),
                "still within a second of the last prune"
            );
            assert!(
                cache.should_prune(t0 + Duration::from_millis(1000)),
                "prune runs again once a full second has elapsed"
            );
            assert!(
                !cache.should_prune(t0 + Duration::from_millis(1500)),
                "and not again until the next second"
            );
            Ok(())
        }

        /// A nonce old enough to prune but still in the map cannot be
        /// replayed: the timestamp-window check refuses it first, which is
        /// what makes the amortized prune safe.
        #[test]
        fn expired_unpruned_nonce_still_rejected_by_window() -> Result<(), TestError> {
            let pkt = signed(b"p", NOW, &fixture_nonce());
            let sp = span(&pkt);
            let mut cache = HmacNonceCache::new();
            assert_eq!(
                verify_hmac_datagram(key(), &pkt, sp, NOW, 30, &mut cache),
                Ok(()),
                "accepted at its own timestamp"
            );
            assert_eq!(
                verify_hmac_datagram(key(), &pkt, sp, NOW + 3600, 30, &mut cache),
                Err(HmacAuthError::TimestampOutOfWindow),
                "an hour later the window refuses it before the cache is asked"
            );
            Ok(())
        }

        /// A forged token cannot seed the replay cache with its nonce and so
        /// cannot lock out the authentic packet that uses the same one.
        #[test]
        fn forged_token_does_not_poison_replay_cache() -> Result<(), TestError> {
            let payload = b"INVITE sip:victim SIP/2.0\r\n";
            let mut cache = HmacNonceCache::new();
            let forged = build_hep_v3_hmac(
                &endpoint(),
                chrono::Utc::now(),
                HepProtocol::Sip,
                1,
                &HepHmacSigning {
                    key: crate::test_material::key_bytes("hep-hmac-wrong"),
                    token_ts: NOW,
                    nonce: &fixture_nonce(),
                },
                payload,
            );
            let fp = span(&forged);
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &forged,
                    fp,
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Err(HmacAuthError::BadMac),
                "forged token rejected"
            );
            let authentic = signed(payload, NOW, &fixture_nonce());
            let ap = span(&authentic);
            assert_eq!(
                verify_hmac_datagram(
                    key(),
                    &authentic,
                    ap,
                    NOW,
                    DEFAULT_HMAC_WINDOW_SECS,
                    &mut cache
                ),
                Ok(()),
                "authentic token with the same nonce still accepted"
            );
            Ok(())
        }
    }

    /// An auth key containing backslashes/colons/slashes round-trips
    /// verbatim in the `0x000e` chunk.
    #[test]
    fn hep_auth_chunk_handles_special_bytes() -> Result<(), TestError> {
        // An auth key with backslashes / colons / slashes must round-trip
        // verbatim in the 0x000e chunk (no escaping or truncation).
        let ts = Utc
            .timestamp_opt(1700000000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let key = "k3y\\with:special/chars"; // material: fixture -- the key-file parser under test must accept these bytes
        let pkt = build_hep_v3(&v4_endpoint(), ts, HepProtocol::Sip, 7, Some(key), b"X");
        assert_eq!(
            find_hep_chunk(&pkt, 0x0000, 0x000e).as_deref(),
            Some(key.as_bytes())
        );
        Ok(())
    }

    /// A non-default capture agent ID is emitted and parses back intact.
    #[test]
    fn hep_custom_capture_id_round_trips() -> Result<(), TestError> {
        // A non-default capture/agent id is emitted and parses back.
        let ts = Utc
            .timestamp_opt(1700000000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(&v4_endpoint(), ts, HepProtocol::Sip, 4242, None, b"X");
        assert_eq!(parse_hep(&pkt)?.capture_id, Some(4242));
        Ok(())
    }

    /// With no key configured, the builder omits the `0x000e` chunk while
    /// still producing a valid packet.
    #[test]
    fn hep_no_auth_chunk_when_key_absent() -> Result<(), TestError> {
        let ts = Utc
            .timestamp_opt(1700000000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(&v4_endpoint(), ts, HepProtocol::Sip, 1, None, b"INVITE");
        assert!(
            find_hep_chunk(&pkt, 0x0000, 0x000e).is_none(),
            "no auth chunk should be emitted without a key"
        );
        // The packet is still a valid HEP3 message.
        assert!(parse_hep(&pkt).is_ok());
        Ok(())
    }

    /// TS_SEC is a fixed u32 seconds-since-epoch wire field; a capture time
    /// outside 1970-01-01..2106-02-07 clamps to the u32 range instead of
    /// silently wrapping through `as u32`.
    #[test]
    fn hep_ts_sec_clamps_to_u32_range() -> Result<(), TestError> {
        // Post-2106: seconds beyond u32::MAX clamp to u32::MAX, not wrap.
        let far_future = Utc
            .timestamp_opt(5_000_000_000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(&v4_endpoint(), far_future, HepProtocol::Sip, 1, None, b"X");
        assert_eq!(
            find_hep_chunk(&pkt, 0x0000, CHUNK_TS_SEC).as_deref(),
            Some(&u32::MAX.to_be_bytes()[..]),
            "post-2106 timestamp must clamp to u32::MAX"
        );
        // Pre-1970: negative seconds clamp to 0, not wrap to a huge u32.
        let pre_epoch = Utc
            .timestamp_opt(-100, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(&v4_endpoint(), pre_epoch, HepProtocol::Sip, 1, None, b"X");
        assert_eq!(
            find_hep_chunk(&pkt, 0x0000, CHUNK_TS_SEC).as_deref(),
            Some(&0u32.to_be_bytes()[..]),
            "pre-1970 timestamp must clamp to 0"
        );
        // A normal, in-range timestamp is unchanged.
        let normal = Utc
            .timestamp_opt(1_700_000_000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(&v4_endpoint(), normal, HepProtocol::Sip, 1, None, b"X");
        assert_eq!(
            find_hep_chunk(&pkt, 0x0000, CHUNK_TS_SEC).as_deref(),
            Some(&1_700_000_000u32.to_be_bytes()[..]),
            "in-range timestamp must pass through unchanged"
        );
        Ok(())
    }

    /// An IPv6 RTP packet built by `build_hep_v3` parses back with its
    /// addresses and ports preserved.
    #[test]
    fn build_and_parse_round_trip_ipv6() -> Result<(), TestError> {
        let src = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let dst = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
        let ts = Utc
            .timestamp_opt(1700000000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let payload = b"BYE sip:test@example.com SIP/2.0\r\n\r\n";

        let endpoint = HepEndpoint {
            src_addr: src,
            dst_addr: dst,
            src_port: 6000,
            dst_port: 7000,
            transport: TransportProto::Udp,
        };
        let built = build_hep_v3(&endpoint, ts, HepProtocol::Rtp, 1, None, payload);
        let parsed =
            parse_hep(&built).map_err(|e| format!("round-trip parse should succeed: {e:?}"))?;

        assert_eq!(parsed.src_addr, src);
        assert_eq!(parsed.dst_addr, dst);
        assert_eq!(parsed.src_port, 6000);
        assert_eq!(parsed.dst_port, 7000);
        assert_eq!(parsed.protocol, HepProtocol::Rtp);
        Ok(())
    }

    /// `HepProtocol` byte encode/decode is a bijection for known and
    /// unknown protocol values.
    #[test]
    fn hep_protocol_round_trip() -> Result<(), TestError> {
        assert_eq!(HepProtocol::from_byte(1), HepProtocol::Sip);
        assert_eq!(HepProtocol::from_byte(5), HepProtocol::Rtcp);
        assert_eq!(HepProtocol::from_byte(32), HepProtocol::Rtp);
        assert_eq!(HepProtocol::from_byte(99), HepProtocol::Unknown(99));

        assert_eq!(HepProtocol::Sip.to_byte(), 1);
        assert_eq!(HepProtocol::Rtcp.to_byte(), 5);
        assert_eq!(HepProtocol::Rtp.to_byte(), 32);
        assert_eq!(HepProtocol::Unknown(42).to_byte(), 42);
        Ok(())
    }

    /// A chunk claiming more bytes than the packet holds is rejected.
    #[test]
    fn hep_v3_chunk_overflow_rejected() -> Result<(), TestError> {
        // Build a packet where a chunk claims to be longer than remaining data
        let mut data = Vec::new();
        data.extend_from_slice(HEP3_MAGIC);
        // total_len = 6 (header) + 6 (one chunk header that claims 100 bytes) = 12
        // but the chunk says it's 100 bytes, which overflows
        let total_len: u16 = 12;
        data.extend_from_slice(&total_len.to_be_bytes());
        // chunk: vendor=0, type=1, length=100
        data.extend_from_slice(&0u16.to_be_bytes());
        data.extend_from_slice(&1u16.to_be_bytes());
        data.extend_from_slice(&100u16.to_be_bytes());

        assert!(parse_hep(&data).is_err());
        Ok(())
    }

    /// Issue #5 regression: verify the HEP→Packet conversion preserves
    /// addressing as `pre_parsed` metadata so the parser can short-circuit.
    /// Previously the listener tagged DLT_RAW with payload-only data,
    /// causing the parser to mis-read the SIP body as an IP header.
    /// The wrapper's own claims survive the unwrap.
    ///
    /// The listener strips HEP before the parser runs, so a chunk that does
    /// not travel in `PreParsed` is gone. Two were dropped on the floor for as
    /// long as `--hep-listen` existed, and the documentation offered the method
    /// anyway: the capture protocol, which is how rtpengine announces a
    /// mirrored `ng` datagram, and the correlation id, which is the only thing
    /// naming the call on an `ng` reply.
    ///
    /// The integration tests in `tests/hep_listen_ng_test.rs` build `PreParsed`
    /// by hand, so they prove the PIPELINE reads these and cannot prove the
    /// LISTENER writes them. Mutation showed exactly that gap: forcing the
    /// protocol to SIP here left every one of them green. This is the test that
    /// dies.
    #[test]
    fn hep_to_packet_carries_the_capture_protocol_and_correlation_id() -> Result<(), TestError> {
        let hep = HepPacket {
            version: 3,
            src_addr: "192.0.2.10".parse()?,
            dst_addr: "192.0.2.20".parse()?,
            src_port: 22222,
            dst_port: 2223,
            timestamp: Some(
                Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                    .single()
                    .ok_or("a valid UTC time")?,
            ),
            // rtpengine's own capture protocol for a mirrored `ng` datagram.
            protocol: HepProtocol::Unknown(0x3d),
            payload: b"cookie1 d7:command5:offere".to_vec(),
            correlation_id: Some("km-670bd208@sipnab".to_string()),
            capture_id: None,
            auth_key: None,
            auth_span: None,
            ip_protocol: 17,
        };
        let packet = hep_to_packet(hep, "0.0.0.0:9060", Utc::now());
        let origin = packet
            .pre_parsed
            .as_ref()
            .ok_or("pre_parsed must be set")?
            .hep
            .as_ref()
            .ok_or("a packet from a HEP source must say what the wrapper said")?;

        assert_eq!(
            origin.protocol, 0x3d,
            "the capture protocol is how the relay declares its control plane; \
             without it a body this build cannot parse reads as media"
        );
        assert_eq!(
            origin.correlation_id.as_deref(),
            Some("km-670bd208@sipnab"),
            "an ng reply carries no call-id of its own, so dropping this \
             leaves the relay's allocated port belonging to no call"
        );
        Ok(())
    }

    #[test]
    fn hep_to_packet_attaches_pre_parsed_metadata() -> Result<(), TestError> {
        let payload = b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n";
        let hep = HepPacket {
            version: 3,
            src_addr: "192.0.2.10".parse()?,
            dst_addr: "192.0.2.20".parse()?,
            src_port: 5060,
            dst_port: 5060,
            timestamp: Some(
                Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                    .single()
                    .ok_or("a valid UTC time")?,
            ),
            protocol: HepProtocol::Sip,
            payload: payload.to_vec(),
            correlation_id: None,
            capture_id: None,
            auth_key: None,
            auth_span: None,
            ip_protocol: 17,
        };
        let packet = hep_to_packet(hep, "0.0.0.0:9060", Utc::now());
        let meta = packet
            .pre_parsed
            .as_ref()
            .ok_or("pre_parsed must be set so parser short-circuits")?;
        assert_eq!(meta.src_addr, "192.0.2.10".parse::<IpAddr>()?);
        assert_eq!(meta.dst_addr, "192.0.2.20".parse::<IpAddr>()?);
        assert_eq!(meta.src_port, 5060);
        assert_eq!(meta.dst_port, 5060);
        assert_eq!(meta.ip_protocol, 17);
        assert_eq!(&packet.data[..], &payload[..]);
        Ok(())
    }

    /// HEP packets that carry TCP-borne SIP must surface `ip_protocol = 6`
    /// so downstream consumers see TransportProto::Tcp.
    #[test]
    fn hep_to_packet_preserves_tcp_protocol() -> Result<(), TestError> {
        let hep = HepPacket {
            version: 3,
            src_addr: "192.168.1.10".parse()?,
            dst_addr: "192.168.1.20".parse()?,
            src_port: 5060,
            dst_port: 5061,
            timestamp: Some(
                Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
                    .single()
                    .ok_or("a valid UTC time")?,
            ),
            protocol: HepProtocol::Sip,
            payload: b"REGISTER sip:carol SIP/2.0\r\n\r\n".to_vec(),
            correlation_id: None,
            capture_id: None,
            auth_key: None,
            auth_span: None,
            ip_protocol: 6,
        };
        let packet = hep_to_packet(hep, "0.0.0.0:9060", Utc::now());
        let meta = packet.pre_parsed.as_ref().ok_or("pre_parsed is set")?;
        assert_eq!(meta.ip_protocol, 6);
        Ok(())
    }

    /// Default IP protocol when a HEP packet omits CHUNK_IP_PROTO is UDP,
    /// matching the most common HEP payload (SIP/UDP, RTP/UDP).
    #[test]
    fn parse_hep_defaults_ip_protocol_to_udp_when_chunk_missing() -> Result<(), TestError> {
        // Build a HEP v3 packet that intentionally omits CHUNK_IP_PROTO.
        let payload = b"OPTIONS sip:test SIP/2.0\r\n\r\n";
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_IP_FAMILY, &[2]);
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &[10, 0, 0, 2]);
        append_chunk(&mut chunks, 0, CHUNK_SRC_PORT, &5060u16.to_be_bytes());
        append_chunk(&mut chunks, 0, CHUNK_DST_PORT, &5060u16.to_be_bytes());
        append_chunk(&mut chunks, 0, CHUNK_TS_SEC, &0u32.to_be_bytes());
        append_chunk(&mut chunks, 0, CHUNK_TS_USEC, &0u32.to_be_bytes());
        append_chunk(&mut chunks, 0, CHUNK_PROTO_TYPE, &[1]);
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, payload);

        let mut data = Vec::new();
        data.extend_from_slice(HEP3_MAGIC);
        let total_len = (HEP3_HEADER_LEN + chunks.len()) as u16;
        data.extend_from_slice(&total_len.to_be_bytes());
        data.extend_from_slice(&chunks);

        let parsed = parse_hep(&data).map_err(|e| format!("HEP parse: {e:?}"))?;
        assert_eq!(parsed.ip_protocol, 17);
        Ok(())
    }

    // ── Malformed / edge HEP v3 parsing ──────────────────────────────

    /// Helper: assemble a HEP v3 packet from a pre-built chunk buffer,
    /// computing the magic + total_length header. Lets a test craft
    /// individual (possibly malformed) chunks precisely.
    fn assemble_v3(chunks: &[u8]) -> Vec<u8> {
        let total_len = (HEP3_HEADER_LEN + chunks.len()) as u16;
        let mut pkt = Vec::new();
        pkt.extend_from_slice(HEP3_MAGIC);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(chunks);
        pkt
    }

    /// A chunk whose declared length is below the 6-byte header minimum
    /// must be rejected (guards against an offset that never advances).
    #[test]
    fn parse_hep_v3_chunk_len_below_header_rejected() -> Result<(), TestError> {
        let mut chunks = Vec::new();
        // vendor=0, type=SRC_IPV4, length=3 (illegal: < CHUNK_HEADER_LEN)
        chunks.extend_from_slice(&0u16.to_be_bytes());
        chunks.extend_from_slice(&CHUNK_SRC_IPV4.to_be_bytes());
        chunks.extend_from_slice(&3u16.to_be_bytes());
        let data = assemble_v3(&chunks);
        let err = parse_hep(&data).err().ok_or("expected an error, got Ok")?;
        assert!(
            format!("{err}").contains("smaller than header"),
            "expected header-min error, got: {err}"
        );
        Ok(())
    }

    /// A zero-length declared chunk is the degenerate case of the
    /// below-header check and must also be rejected (it would otherwise
    /// loop forever without advancing `offset`).
    #[test]
    fn parse_hep_v3_zero_length_chunk_rejected() -> Result<(), TestError> {
        let mut chunks = Vec::new();
        chunks.extend_from_slice(&0u16.to_be_bytes());
        chunks.extend_from_slice(&CHUNK_IP_FAMILY.to_be_bytes());
        chunks.extend_from_slice(&0u16.to_be_bytes()); // length = 0
        let data = assemble_v3(&chunks);
        assert!(parse_hep(&data).is_err());
        Ok(())
    }

    /// `total_length` smaller than the 6-byte header is refused, and refused
    /// for the length rather than for a downstream symptom.
    ///
    /// This asserted "missing source address" until 2026-09-10, and that was
    /// the true behavior: the chunk walk had nothing to walk, so the failure
    /// surfaced at the required-chunk check. The verdict was right and the
    /// sentence sent an operator to the sender's addressing. `parse_hep_v3`
    /// now names the length, and this test follows the message rather than
    /// pinning the old one.
    #[test]
    fn parse_hep_v3_total_len_below_header() -> Result<(), TestError> {
        let mut data = Vec::new();
        data.extend_from_slice(HEP3_MAGIC);
        data.extend_from_slice(&3u16.to_be_bytes()); // total_len = 3 < header
        // pad so the slice itself is long enough to read the header
        data.extend_from_slice(&[0u8, 0u8]);
        let err = parse_hep(&data).err().ok_or("expected an error, got Ok")?;
        assert!(
            format!("{err}").contains("total_length"),
            "the refusal must name the length that cannot be true, got: {err}"
        );
        Ok(())
    }

    /// A v3 packet carrying source but no destination address chunk must
    /// fail with a destination-address error (mirrors the src-addr test).
    #[test]
    fn parse_hep_v3_missing_dst_addr() -> Result<(), TestError> {
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, b"test");
        let data = assemble_v3(&chunks);
        let err = parse_hep(&data).err().ok_or("expected an error, got Ok")?;
        assert!(
            format!("{err}").contains("destination address"),
            "expected missing-destination error, got: {err}"
        );
        Ok(())
    }

    /// Each fixed-width chunk has a minimum-length guard. A truncated
    /// chunk body (e.g. a 3-byte SRC_IPV4) must be rejected rather than
    /// reading past the declared data.
    #[test]
    fn parse_hep_v3_short_fixed_chunks_rejected() -> Result<(), TestError> {
        // (chunk_type, too-short data, expected error fragment)
        let cases: &[(u16, &[u8], &str)] = &[
            (CHUNK_IP_PROTO, &[], "IP_PROTO chunk too short"),
            (CHUNK_SRC_IPV4, &[1, 2, 3], "SRC_IPV4 chunk too short"),
            (CHUNK_DST_IPV4, &[1, 2, 3], "DST_IPV4 chunk too short"),
            (CHUNK_SRC_IPV6, &[0; 8], "SRC_IPV6 chunk too short"),
            (CHUNK_DST_IPV6, &[0; 8], "DST_IPV6 chunk too short"),
            (CHUNK_SRC_PORT, &[1], "SRC_PORT chunk too short"),
            (CHUNK_DST_PORT, &[1], "DST_PORT chunk too short"),
            (CHUNK_TS_SEC, &[1, 2], "TS_SEC chunk too short"),
            (CHUNK_TS_USEC, &[1, 2], "TS_USEC chunk too short"),
            (CHUNK_PROTO_TYPE, &[], "PROTO_TYPE chunk too short"),
            (CHUNK_CAPTURE_ID, &[1, 2], "CAPTURE_ID chunk too short"),
        ];
        for (ty, body, frag) in cases {
            let mut chunks = Vec::new();
            append_chunk(&mut chunks, 0, *ty, body);
            let data = assemble_v3(&chunks);
            let err = parse_hep(&data).err().ok_or("expected an error, got Ok")?;
            assert!(
                format!("{err}").contains(frag),
                "chunk type {ty:#06x}: expected `{frag}`, got: {err}"
            );
        }
        Ok(())
    }

    /// Unknown vendor chunks and the informational IP_FAMILY chunk are
    /// skipped without aborting the parse: a packet that mixes them with
    /// the required chunks still parses cleanly.
    #[test]
    fn parse_hep_v3_skips_unknown_and_family_chunks() -> Result<(), TestError> {
        let mut chunks = Vec::new();
        // Informational family chunk (a no-op branch in the parser).
        append_chunk(&mut chunks, 0, CHUNK_IP_FAMILY, &[2]);
        // Unknown chunk type with a non-zero vendor — must be skipped.
        append_chunk(&mut chunks, 0x1234, 0x7fff, b"ignored-vendor-data");
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &[10, 0, 0, 2]);
        append_chunk(&mut chunks, 0, CHUNK_SRC_PORT, &5060u16.to_be_bytes());
        append_chunk(&mut chunks, 0, CHUNK_DST_PORT, &5061u16.to_be_bytes());
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, b"PING");
        let data = assemble_v3(&chunks);

        let hep =
            parse_hep(&data).map_err(|e| format!("unknown chunks should be skipped: {e:?}"))?;
        assert_eq!(hep.src_addr, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(hep.dst_addr, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(hep.src_port, 5060);
        assert_eq!(hep.dst_port, 5061);
        assert_eq!(&hep.payload[..], b"PING");
        // No capture-id chunk present.
        assert_eq!(hep.capture_id, None);
        Ok(())
    }

    /// The correlation-id chunk decodes as UTF-8 with trailing NULs
    /// trimmed (senders often NUL-pad the Call-ID).
    #[test]
    fn parse_hep_v3_correlation_id_trims_trailing_nuls() -> Result<(), TestError> {
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &[10, 0, 0, 2]);
        append_chunk(&mut chunks, 0, CHUNK_CORRELATION_ID, b"call-abc-123\0\0\0");
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, b"X");
        let data = assemble_v3(&chunks);

        let hep = parse_hep(&data).map_err(|e| format!("parse should succeed: {e:?}"))?;
        assert_eq!(hep.correlation_id.as_deref(), Some("call-abc-123"));
        Ok(())
    }

    /// Invalid UTF-8 in the correlation-id is lossily decoded (never an
    /// error) so a single bad byte can't drop an otherwise-valid packet.
    #[test]
    fn parse_hep_v3_correlation_id_invalid_utf8_is_lossy() -> Result<(), TestError> {
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &[10, 0, 0, 2]);
        append_chunk(&mut chunks, 0, CHUNK_CORRELATION_ID, &[0xff, 0xfe, b'!']);
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, b"X");
        let data = assemble_v3(&chunks);

        let hep = parse_hep(&data).map_err(|e| format!("lossy decode, not an error: {e:?}"))?;
        let cid = hep.correlation_id.ok_or("correlation id present")?;
        // U+FFFD replacement char for each invalid byte, then the '!'.
        assert!(cid.ends_with('!'), "got: {cid:?}");
        assert!(cid.contains('\u{fffd}'), "got: {cid:?}");
        Ok(())
    }

    /// IPv6 source/destination chunks decode to the right addresses,
    /// exercising the 16-byte address branches directly (not via builder).
    #[test]
    fn parse_hep_v3_ipv6_chunks_decode() -> Result<(), TestError> {
        let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xaa);
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xbb);
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV6, &src.octets());
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV6, &dst.octets());
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, b"Y");
        let data = assemble_v3(&chunks);

        let hep = parse_hep(&data).map_err(|e| format!("parse should succeed: {e:?}"))?;
        assert_eq!(hep.src_addr, IpAddr::V6(src));
        assert_eq!(hep.dst_addr, IpAddr::V6(dst));
        Ok(())
    }

    /// An empty payload chunk yields an empty payload Vec (not an error),
    /// and an absent payload chunk leaves the payload empty by default.
    #[test]
    fn parse_hep_v3_empty_and_absent_payload() -> Result<(), TestError> {
        // Empty payload chunk.
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &[10, 0, 0, 2]);
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, b"");
        let data = assemble_v3(&chunks);
        let hep = parse_hep(&data).map_err(|e| format!("empty payload is valid: {e:?}"))?;
        assert!(hep.payload.is_empty());

        // No payload chunk at all.
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &[10, 0, 0, 2]);
        let data = assemble_v3(&chunks);
        let hep = parse_hep(&data).map_err(|e| format!("absent payload is valid: {e:?}"))?;
        assert!(hep.payload.is_empty());
        Ok(())
    }

    /// RTCP and Unknown protocol-type bytes decode correctly through the
    /// parser (covers the non-SIP arms of HepProtocol::from_byte in situ).
    #[test]
    fn parse_hep_v3_rtcp_and_unknown_proto_types() -> Result<(), TestError> {
        let make = |proto: u8| {
            let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
            let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
            make_hep_v3(
                std::net::SocketAddr::new(src, 1),
                std::net::SocketAddr::new(dst, 2),
                TestTimestamp { sec: 0, usec: 0 },
                proto,
                b"Z",
            )
        };
        assert_eq!(parse_hep(&make(5))?.protocol, HepProtocol::Rtcp);
        assert_eq!(parse_hep(&make(32))?.protocol, HepProtocol::Rtp);
        assert_eq!(parse_hep(&make(200))?.protocol, HepProtocol::Unknown(200));
        Ok(())
    }

    /// A chunk header that begins inside `total_length` but whose 6-byte
    /// header does not fully fit before `total_length` ends is silently
    /// left unwalked (loop guard `offset + CHUNK_HEADER_LEN <= total_len`).
    /// The required chunks before it still parse.
    #[test]
    fn parse_hep_v3_trailing_partial_chunk_header_ignored() -> Result<(), TestError> {
        let mut chunks = Vec::new();
        append_chunk(&mut chunks, 0, CHUNK_SRC_IPV4, &[10, 0, 0, 1]);
        append_chunk(&mut chunks, 0, CHUNK_DST_IPV4, &[10, 0, 0, 2]);
        append_chunk(&mut chunks, 0, CHUNK_PAYLOAD, b"OK");
        // Append 3 trailing bytes — not enough for a full chunk header.
        chunks.extend_from_slice(&[0xde, 0xad, 0xbe]);
        let data = assemble_v3(&chunks);

        let hep =
            parse_hep(&data).map_err(|e| format!("partial trailing header is ignored: {e:?}"))?;
        assert_eq!(&hep.payload[..], b"OK");
        Ok(())
    }

    // ── Malformed / edge HEP v1/v2 parsing ───────────────────────────

    /// A HEP v2 packet whose header fills the whole datagram has an empty
    /// payload and still carries its time, capture ID and IP protocol.
    #[test]
    fn parse_hep_v2_empty_payload() -> Result<(), TestError> {
        let data = hep12(
            2,
            ("192.0.2.4:100", "192.0.2.8:200"),
            6,
            Some(REF_TIME),
            b"",
        )?;
        let hep = parse_hep(&data).map_err(|e| format!("parse should succeed: {e:?}"))?;
        assert_eq!(hep.version, 2);
        assert!(hep.payload.is_empty());
        assert_eq!(hep.ip_protocol, 6);
        assert_eq!(hep.protocol, HepProtocol::Sip);
        assert_eq!(hep.correlation_id, None);
        assert_eq!(hep.capture_id, Some(0x0102));
        assert_eq!(hep.timestamp, Some(ref_time()?));
        Ok(())
    }

    // ── Builder structure & round-trips ──────────────────────────────

    /// `build_hep_v3` must emit the magic, a `total_length` equal to the
    /// real byte count, and (for IPv4) the IPv4 family/address chunk types
    /// rather than the IPv6 variants.
    #[test]
    fn build_hep_v3_header_and_length_consistent() -> Result<(), TestError> {
        let endpoint = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 5060,
            dst_port: 5061,
            transport: TransportProto::Udp,
        };
        let ts = Utc
            .timestamp_opt(1700000000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let built = build_hep_v3(&endpoint, ts, HepProtocol::Sip, 7, None, b"hello");

        assert_eq!(&built[..4], HEP3_MAGIC);
        let declared = u16::from_be_bytes([built[4], built[5]]) as usize;
        assert_eq!(
            declared,
            built.len(),
            "declared total_length must equal real byte count"
        );

        // IPv4 build path must not emit IPv6 address chunk types.
        let v4_src = CHUNK_SRC_IPV4.to_be_bytes();
        assert!(
            built.windows(2).any(|w| w == v4_src),
            "IPv4 src chunk type should be present"
        );
        let v6_src = CHUNK_SRC_IPV6.to_be_bytes();
        // Search only the chunk region (after the 6-byte header) for the
        // IPv6 type marker; it must be absent for an IPv4 endpoint.
        assert!(
            !built[HEP3_HEADER_LEN..].chunks(2).any(|w| w == v6_src),
            "IPv6 src chunk type must be absent for IPv4 endpoint"
        );
        Ok(())
    }

    /// A payload larger than the HEP3 u16 length field is truncated so the
    /// declared total length matches the actual packet size (and stays within
    /// 65535) instead of wrapping into a corrupt header.
    #[test]
    fn build_hep_v3_oversized_payload_does_not_wrap_length() -> Result<(), TestError> {
        use std::net::IpAddr;
        let endpoint = HepEndpoint {
            src_addr: "10.0.0.1".parse::<IpAddr>()?,
            dst_addr: "10.0.0.2".parse::<IpAddr>()?,
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        };
        let payload = vec![0x41u8; 70_000]; // > u16::MAX
        let pkt = build_hep_v3_bytes(
            &endpoint,
            chrono::Utc::now(),
            HepProtocol::Sip,
            1,
            None,
            &payload,
        );

        let declared = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        assert_eq!(
            declared,
            pkt.len(),
            "declared total_len must match the actual packet size"
        );
        assert!(
            pkt.len() <= u16::MAX as usize,
            "packet must fit the u16 length field"
        );
        // The truncated packet must still parse.
        assert!(parse_hep(&pkt).is_ok(), "truncated HEP packet must parse");
        Ok(())
    }

    /// `append_chunk` writes a 6-byte header (vendor, type, length) where
    /// length counts the header plus the data, followed by the data verbatim.
    #[test]
    fn append_chunk_layout() -> Result<(), TestError> {
        let mut buf = Vec::new();
        append_chunk(&mut buf, 0xabcd, 0x0011, &[0xde, 0xad]);
        assert_eq!(buf.len(), CHUNK_HEADER_LEN + 2);
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0xabcd); // vendor
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 0x0011); // type
        assert_eq!(
            u16::from_be_bytes([buf[4], buf[5]]) as usize,
            CHUNK_HEADER_LEN + 2
        );
        assert_eq!(&buf[6..], &[0xde, 0xad]);
        Ok(())
    }

    /// Round-trip an RTCP packet with sub-second timestamp precision and
    /// verify the correlation/capture metadata survives when present.
    #[test]
    fn build_and_parse_round_trip_rtcp_with_usec() -> Result<(), TestError> {
        let endpoint = HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 6)),
            src_port: 40000,
            dst_port: 40001,
            transport: TransportProto::Udp,
        };
        let ts = Utc
            .timestamp_opt(1234567890, 250_000_000)
            .single()
            .ok_or("a valid UTC time")?;
        let payload = &[0x80, 0xc8, 0x00, 0x06]; // RTCP SR header start
        let built = build_hep_v3(&endpoint, ts, HepProtocol::Rtcp, 1000, None, payload);
        let parsed = parse_hep(&built).map_err(|e| format!("round-trip: {e:?}"))?;

        assert_eq!(parsed.protocol, HepProtocol::Rtcp);
        assert_eq!(parsed.ip_protocol, 17);
        assert_eq!(parsed.capture_id, Some(1000));
        assert_eq!(&parsed.payload[..], payload);
        let carried = parsed.timestamp.ok_or("the packet carries a time")?;
        assert_eq!(carried.timestamp(), 1234567890);
        assert_eq!(carried.timestamp_subsec_micros(), 250_000);
        Ok(())
    }

    /// A crafted TS_USEC far outside the microsecond range must not
    /// overflow the ns conversion; the packet still parses.
    #[test]
    fn parse_hep_v3_huge_ts_usec_does_not_panic() -> Result<(), TestError> {
        // A crafted HEP packet can carry a TS_USEC far outside [0, 1_000_000).
        // The microsecond→nanosecond conversion (`ts_usec * 1000`) must not
        // overflow u32 (panics in debug / wraps in release); the packet should
        // still parse cleanly.
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let data = make_hep_v3(
            std::net::SocketAddr::new(src, 5060),
            std::net::SocketAddr::new(dst, 5061),
            TestTimestamp {
                sec: 1_700_000_000,
                usec: u32::MAX,
            },
            1,
            b"hello",
        );
        let hep = parse_hep(&data)
            .map_err(|e| format!("packet with garbage ts_usec must still parse: {e:?}"))?;
        assert_eq!(hep.src_addr, src);
        Ok(())
    }

    /// The `--count` limit counts packets RECEIVED, not only those forwarded
    /// to the pipeline: a listener whose packets are all dropped (here by the
    /// source allowlist) still stops once `count` datagrams have arrived,
    /// instead of running until the duration limit.
    #[test]
    fn count_limit_counts_received_not_only_forwarded() -> Result<(), TestError> {
        use std::sync::mpsc;
        // A socket bound here and handed to the listener, so the test knows
        // where to send without scraping logs and the port is never free.
        let (socket, bind) = loopback_udp()?;

        let (tx, rx) = crate::capture::channel::packet_channel(64);
        let config = CaptureConfig {
            count: Some(2),
            // Safety net so a forward-only impl still terminates the thread
            // instead of hanging the test.
            duration: Some(Duration::from_secs(4)),
            ..CaptureConfig::default()
        };
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
        let (done_tx, done_rx) = mpsc::channel();
        // Allowlist excludes 127.0.0.1, so every received datagram is
        // dropped before it can be forwarded — yet it must still count.
        let allow = vec![CidrRange::parse("10.0.0.0/8").map_err(|e| format!("cidr: {e:?}"))?];
        std::thread::spawn(move || {
            let opts = HepListenerOpts {
                allowlist: &allow,
                rate_limit: 1_000_000,
                per_peer_rate_limit: 0,
                max_tracked_peers: crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS,
                auth_key: None,
                auth_mode: HepAuthMode::Plain,
                hmac_window_secs: DEFAULT_HMAC_WINDOW_SECS,
                transport: HepTransport::Udp,
                tls_cert: None,
                tls_key: None,
                silence_warn_after: HEP_IDLE_WARN_AFTER,
            };
            let r = capture_hep_on(
                socket,
                &config,
                tx,
                &opts,
                Some(ready_tx),
                HEP_TLS_HANDSHAKE_TIMEOUT,
            );
            let _ = done_tx.send(r.is_ok());
        });

        assert!(
            matches!(ready_rx.recv_timeout(Duration::from_secs(5)), Ok(Ok(()))),
            "listener must report a successful bind"
        );

        let sender = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind sender: {e:?}"))?;
        let ts = Utc
            .timestamp_opt(1_700_000_000, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let pkt = build_hep_v3(
            &v4_endpoint(),
            ts,
            HepProtocol::Sip,
            1,
            None,
            b"INVITE sip:x SIP/2.0\r\n\r\n",
        );
        for _ in 0..2 {
            sender
                .send_to(&pkt, &bind)
                .map_err(|e| format!("send datagram: {e:?}"))?;
            std::thread::sleep(Duration::from_millis(20));
        }

        // Received-counting: the listener stops promptly after 2 datagrams,
        // well before the 4s duration net.
        let finished = done_rx.recv_timeout(Duration::from_secs(2));
        assert!(
            matches!(finished, Ok(true)),
            "listener must stop after receiving `count` datagrams even when all are dropped"
        );
        // Confirm the drops really happened: nothing reached the pipeline.
        assert!(
            rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "allowlist drops everything; no packet should reach the pipeline"
        );
        Ok(())
    }

    // ── Silence: what counts as traffic (HEP1) ───────────────────────────

    /// The shared secret these listener tests hold, minted at runtime: a
    /// literal here is scanned like production code and is an open
    /// `rust/hard-coded-cryptographic-value` alert (see `crate::test_material`).
    fn right_key() -> &'static str {
        crate::test_material::key_str("hep-roster-right")
    }

    /// A secret the listener does not hold.
    fn wrong_key() -> &'static str {
        crate::test_material::key_str("hep-roster-wrong")
    }

    /// Listener options as the CLI defaults build them, with a shared secret
    /// and the silence threshold the caller names.
    fn keyed_opts(key: &'static str, silence: Duration) -> HepListenerOpts<'static> {
        HepListenerOpts {
            allowlist: &[],
            rate_limit: 1_000_000,
            per_peer_rate_limit: 0,
            max_tracked_peers: crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS,
            auth_key: Some(key),
            auth_mode: HepAuthMode::Plain,
            hmac_window_secs: DEFAULT_HMAC_WINDOW_SECS,
            transport: HepTransport::Udp,
            tls_cert: None,
            tls_key: None,
            silence_warn_after: silence,
        }
    }

    /// A `plain` secret off a routable bind, without TLS, warns; the same
    /// secret on loopback, inside TLS or as an `hmac` key does not.
    #[test]
    fn a_plain_secret_in_clear_text_off_the_host_warns() {
        let (plain, udp) = (HepAuthMode::Plain, HepTransport::Udp);
        let warning = plain_secret_warning("0.0.0.0:9060", HepBindClass::Routable, plain, udp);
        assert!(
            warning
                .as_deref()
                .is_some_and(|w| w.contains("0.0.0.0:9060") && w.contains("--hep-auth-mode hmac")),
            "a routable plain listener names its address and the fix"
        );
        assert!(
            plain_secret_warning("host.example:9060", HepBindClass::Hostname, plain, udp).is_some(),
            "a host name is not known to be loopback, so it warns"
        );
        assert!(
            plain_secret_warning(
                "0.0.0.0:9060",
                HepBindClass::Routable,
                plain,
                HepTransport::Tcp
            )
            .is_some(),
            "plain TCP carries the secret in clear text too"
        );
        assert_eq!(
            plain_secret_warning("127.0.0.1:9060", HepBindClass::Loopback, plain, udp),
            None,
            "the secret never leaves the host on loopback"
        );
        assert_eq!(
            plain_secret_warning(
                "0.0.0.0:9060",
                HepBindClass::Routable,
                plain,
                HepTransport::Tls
            ),
            None,
            "TLS hides the secret on the wire"
        );
        assert_eq!(
            plain_secret_warning(
                "0.0.0.0:9060",
                HepBindClass::Routable,
                HepAuthMode::Hmac,
                udp
            ),
            None,
            "an hmac token is not the secret"
        );
    }

    /// The OpenSIPS `E_SIPNAB_TH_MAP` datagram, byte for byte as OpenSIPS
    /// 4.0.2's `event_datagram` sent it in
    /// `tests/fixtures/th-mapping/opensips-4.0-events.pcap`.
    const TH_MAP_EVENT: &[u8] = br#"{"jsonrpc":"2.0","method":"E_SIPNAB_TH_MAP","params":{"callee_call_id":"DLGCH_fl0RBn4kMSMPFR0PPjk8NmETCgM-","caller_call_id":"1-th-map@example.com"}}"#;

    /// Listener options with an allowlist and no secret.
    fn unkeyed_allowlisted_opts(allowlist: &[CidrRange]) -> HepListenerOpts<'_> {
        HepListenerOpts {
            allowlist,
            auth_key: None,
            ..keyed_opts(right_key(), Duration::from_secs(30))
        }
    }

    /// Whether `packet` is one the listener marked as a JSON event.
    fn marked_as_event(packet: &Packet) -> bool {
        packet
            .pre_parsed
            .as_ref()
            .and_then(|p| p.hep.as_ref())
            .is_some_and(|h| h.json_event)
    }

    /// An `E_SIPNAB_TH_MAP` event from a sender `--hep-allow` lists goes on
    /// to the pipeline unchanged, marked as an event, under its sender's
    /// address.
    #[test]
    fn a_mapping_event_from_a_listed_sender_is_handed_on_marked() -> Result<(), TestError> {
        let allow = [CidrRange::parse("192.0.2.0/24").map_err(|e| format!("cidr: {e:?}"))?];
        let opts = unkeyed_allowlisted_opts(&allow);
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&opts, listener_roster(&opts, t0, Utc::now()));
        let peer: IpAddr = "192.0.2.10"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        let packet = ingest
            .receive(TH_MAP_EVENT, peer, t0)
            .packet
            .ok_or("an event from a listed sender must reach the pipeline")?;
        assert!(
            marked_as_event(&packet),
            "the listener marks it as an event"
        );
        assert_eq!(&packet.data[..], TH_MAP_EVENT, "the bytes go on unchanged");
        assert_eq!(
            packet.pre_parsed.as_ref().map(|p| p.src_addr),
            Some(peer),
            "the event carries its sender's address"
        );
        Ok(())
    }

    /// An event carries no HEP auth chunk, so only the allowlist vouches for
    /// it: a listener with no `--hep-allow` refuses every event, even one
    /// that admits HEP from anyone with the key, and says why. A sender
    /// outside a list is refused as any packet from it is.
    #[test]
    fn a_mapping_event_needs_a_listed_sender() -> Result<(), TestError> {
        let open = keyed_opts(right_key(), Duration::from_secs(30));
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&open, listener_roster(&open, t0, Utc::now()));
        let peer: IpAddr = "192.0.2.10"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        assert!(
            ingest.receive(TH_MAP_EVENT, peer, t0).packet.is_none(),
            "a listener with no allowlist must refuse an event"
        );
        let counts = ingest.roster.lock().counters();
        assert_eq!(
            counts.refused_by_reason[HepRefusal::EventSenderNotListed.index()],
            1,
            "the refusal is counted under its own reason"
        );

        let allow = [CidrRange::parse("198.51.100.0/24").map_err(|e| format!("cidr: {e:?}"))?];
        let listed = unkeyed_allowlisted_opts(&allow);
        let mut ingest = HepIngest::new(&listed, listener_roster(&listed, t0, Utc::now()));
        assert!(
            ingest.receive(TH_MAP_EVENT, peer, t0).packet.is_none(),
            "a sender outside the list is refused"
        );
        let counts = ingest.roster.lock().counters();
        assert_eq!(
            counts.refused_by_reason[HepRefusal::Allowlist.index()],
            1,
            "as any packet from outside the list is"
        );
        Ok(())
    }

    /// HEP from a listed sender is still HEP: not marked as an event.
    #[test]
    fn hep_from_a_listed_sender_is_not_marked_as_an_event() -> Result<(), TestError> {
        let allow = [CidrRange::parse("192.0.2.0/24").map_err(|e| format!("cidr: {e:?}"))?];
        let opts = unkeyed_allowlisted_opts(&allow);
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&opts, listener_roster(&opts, t0, Utc::now()));
        let peer: IpAddr = "192.0.2.10"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        let hep = hep3_from(7, None, b"OPTIONS sip:x SIP/2.0\r\n\r\n");
        let packet = ingest
            .receive(&hep, peer, t0)
            .packet
            .ok_or("HEP from a listed sender is admitted")?;
        assert!(!marked_as_event(&packet), "a HEP packet is not an event");
        Ok(())
    }

    /// **A sender whose every packet is refused does not keep the silence
    /// warning quiet.**
    ///
    /// The defect: the listener's idle watch was reset by every datagram that
    /// ARRIVED, before the allowlist, rate limiter, parser or authentication
    /// looked at it. A sender with the wrong key, sending once a second, kept
    /// the "no packets for 30s" warning quiet forever while nothing it sent
    /// reached the capture — contradicting `docs/mcp-estate.md`, which tells
    /// operators that warning is how they learn the feed is not getting
    /// through.
    ///
    /// Driven on an injected clock through the one path both transports hand
    /// packets to, so the test takes no time and covers UDP and stream alike.
    #[test]
    fn a_sender_whose_every_packet_is_refused_still_trips_the_silence_warning()
    -> Result<(), TestError> {
        let opts = keyed_opts(right_key(), Duration::from_secs(30));
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&opts, listener_roster(&opts, t0, Utc::now()));
        let peer: IpAddr = "192.0.2.7".parse().map_err(|e| format!("literal: {e:?}"))?;
        let wrong = hep3_from(7, Some(wrong_key()), b"OPTIONS sip:x SIP/2.0\r\n\r\n");

        let mut warning = None;
        for s in 1..=35 {
            let now = t0 + Duration::from_secs(s);
            let received = ingest.receive(&wrong, peer, now);
            assert!(
                received.packet.is_none(),
                "control: a packet with the wrong key must be refused"
            );
            if warning.is_none() {
                warning = ingest.sweep(now).listener;
            }
        }

        let warning = warning.ok_or(
            "thirty-five seconds of packets that were ALL refused must trip the \
             thirty-second silence warning; arrivals that nothing admitted are \
             not traffic",
        )?;
        assert_eq!(
            warning.idle,
            Duration::from_secs(30),
            "the warning fires when the threshold is crossed, measured from the \
             listener's start because nothing was ever admitted"
        );
        assert_eq!(
            warning.refused, 30,
            "every packet in the quiet period was refused, and the warning counts them"
        );
        assert_eq!(
            warning.dominant,
            Some((HepRefusal::AuthMismatch, peer)),
            "the warning names why they were refused and who sent them"
        );
        let line = warning.render("0.0.0.0:9060", true);
        for needle in ["no packets admitted for 30s", "auth_mismatch", "192.0.2.7"] {
            assert!(line.contains(needle), "`{needle}` missing from: {line}");
        }
        Ok(())
    }

    /// A HEP v3 packet carries a time only when it has a `TS_SEC` chunk:
    /// without one `timestamp` is `None`, not 1970-01-01 (HEP-TS2).
    #[test]
    fn a_hep_v3_packet_without_ts_sec_carries_no_time() -> Result<(), TestError> {
        let timed = hep3_from(9, None, b"OPTIONS sip:x SIP/2.0\r\n\r\n");
        assert_eq!(
            parse_hep(&timed)?.timestamp.map(|t| t.timestamp()),
            Some(1_700_000_000),
            "control: the time chunks are read"
        );
        let untimed = hep3_without_time(&timed)?;
        let parsed = parse_hep(&untimed)?;
        assert_eq!(parsed.timestamp, None);
        assert_eq!(
            parsed.payload,
            b"OPTIONS sip:x SIP/2.0\r\n\r\n".to_vec(),
            "the rest of the packet still parses"
        );
        Ok(())
    }

    /// `-L` stamps a HEP v3 packet that carries no `TS_SEC`/`TS_USEC` chunks
    /// with the time it arrived (HEP-TS2). The parser defaulted the missing
    /// seconds to 0, so such a packet was timed 1970-01-01T00:00:00Z. A
    /// packet that carries a time keeps it.
    #[test]
    fn a_hep_v3_packet_without_time_chunks_keeps_its_arrival_time() -> Result<(), TestError> {
        let opts = keyed_opts(right_key(), Duration::from_secs(30));
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&opts, listener_roster(&opts, t0, Utc::now()));
        let peer: IpAddr = "192.0.2.9".parse().map_err(|e| format!("literal: {e:?}"))?;
        let timed = hep3_from(9, Some(right_key()), b"OPTIONS sip:x SIP/2.0\r\n\r\n");
        let untimed = hep3_without_time(&timed)?;
        assert_eq!(
            untimed.len() + 2 * (CHUNK_HEADER_LEN + 4),
            timed.len(),
            "control: exactly the two time chunks are removed"
        );

        let before = Utc::now();
        let packet = ingest
            .receive(&untimed, peer, t0)
            .packet
            .ok_or("the untimed packet is admitted")?;
        let after = Utc::now();
        assert!(
            packet.timestamp >= before && packet.timestamp <= after,
            "a packet with no time chunks is timed by its arrival, between \
             {before} and {after}, not {}",
            packet.timestamp
        );

        let packet = ingest
            .receive(&timed, peer, t0)
            .packet
            .ok_or("the timed packet is admitted")?;
        assert_eq!(
            packet.timestamp.timestamp(),
            1_700_000_000,
            "a packet that carries a time keeps it"
        );
        Ok(())
    }

    /// `-L` stamps a HEP v1 packet with the time it arrived: the v1 header
    /// has no time field.
    #[test]
    fn a_hep_v1_packet_keeps_its_arrival_time() -> Result<(), TestError> {
        let mut opts = keyed_opts(right_key(), Duration::from_secs(30));
        opts.auth_key = None;
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&opts, listener_roster(&opts, t0, Utc::now()));
        let peer: IpAddr = "192.0.2.10"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        let v1 = hep12(
            1,
            ("192.0.2.1:5060", "192.0.2.2:5060"),
            17,
            None,
            b"OPTIONS sip:x SIP/2.0\r\n\r\n",
        )?;
        let before = Utc::now();
        let packet = ingest
            .receive(&v1, peer, t0)
            .packet
            .ok_or("the v1 packet is admitted")?;
        let after = Utc::now();
        assert!(
            packet.timestamp >= before && packet.timestamp <= after,
            "a v1 packet is timed by its arrival, between {before} and {after}, not {}",
            packet.timestamp
        );
        Ok(())
    }

    /// `-L` times a HEP v2 packet by the time its time header carries, not
    /// by its arrival, and records the addressing its header asserts.
    #[test]
    fn a_hep_v2_packet_is_timed_by_its_time_header() -> Result<(), TestError> {
        let mut opts = keyed_opts(right_key(), Duration::from_secs(30));
        opts.auth_key = None;
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&opts, listener_roster(&opts, t0, Utc::now()));
        let peer: IpAddr = "192.0.2.10"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        let v2 = hep12(
            2,
            ("192.0.2.1:5060", "198.51.100.7:5080"),
            6,
            Some(REF_TIME),
            b"OPTIONS sip:x SIP/2.0\r\n\r\n",
        )?;
        let packet = ingest
            .receive(&v2, peer, t0)
            .packet
            .ok_or("the v2 packet is admitted")?;
        assert_eq!(packet.timestamp, ref_time()?);
        let pre = packet.pre_parsed.as_ref().ok_or("HEP addressing")?;
        assert_eq!(pre.src_addr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(pre.dst_addr, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
        assert_eq!((pre.src_port, pre.dst_port), (5060, 5080));
        assert_eq!(pre.ip_protocol, 6);
        assert_eq!(&packet.data[..], b"OPTIONS sip:x SIP/2.0\r\n\r\n");
        Ok(())
    }

    /// An admitted packet IS traffic: it restarts the quiet period, and ends a
    /// warned one with a "resumed" report.
    #[test]
    fn an_admitted_packet_ends_the_quiet_period_it_interrupts() -> Result<(), TestError> {
        let opts = keyed_opts(right_key(), Duration::from_secs(30));
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&opts, listener_roster(&opts, t0, Utc::now()));
        let peer: IpAddr = "192.0.2.8".parse().map_err(|e| format!("literal: {e:?}"))?;
        let right = hep3_from(9, Some(right_key()), b"OPTIONS sip:x SIP/2.0\r\n\r\n");

        assert!(
            ingest
                .sweep(t0 + Duration::from_secs(31))
                .listener
                .is_some(),
            "control: a listener that admitted nothing for 31s warns"
        );
        let received = ingest.receive(&right, peer, t0 + Duration::from_secs(40));
        assert!(received.packet.is_some(), "the right key is admitted");
        assert_eq!(
            received.resumed_after,
            Some(Duration::from_secs(40)),
            "the first admitted packet after a warning reports the outage"
        );
        assert!(
            ingest
                .sweep(t0 + Duration::from_secs(60))
                .listener
                .is_none(),
            "twenty seconds after an admitted packet is inside the threshold"
        );
        Ok(())
    }

    /// Nothing arriving at all keeps the original wording, which operators and
    /// runbooks grep for.
    #[test]
    fn a_listener_that_receives_nothing_keeps_the_original_warning() -> Result<(), TestError> {
        let opts = keyed_opts(right_key(), Duration::from_secs(30));
        let t0 = Instant::now();
        let mut ingest = HepIngest::new(&opts, listener_roster(&opts, t0, Utc::now()));
        let warning = ingest
            .sweep(t0 + Duration::from_secs(30))
            .listener
            .ok_or("thirty seconds of nothing warns")?;
        assert_eq!(warning.refused, 0);
        assert_eq!(warning.dominant, None, "nothing was refused");
        let line = warning.render("0.0.0.0:9060", true);
        assert!(
            line.contains("no packets for 30s") && line.contains("UDP gives no error"),
            "{line}"
        );
        Ok(())
    }

    // ── The roster, as the listener feeds it ─────────────────────────────

    /// PANIC-ABORT-HOSTILE-INPUT: a received packet whose parser panics is
    /// refused as malformed, like one that does not parse, and the listener
    /// goes on with the next packet. The panic comes from the parser handed
    /// in, because no real packet is known to make the parser panic.
    #[test]
    fn a_packet_whose_parser_panics_is_refused_as_malformed() -> Result<(), TestError> {
        let before = crate::crash::contained_panics();
        let got = parse_admitted(&[0u8; 16], |_| -> anyhow::Result<HepPacket> {
            panic!("hostile packet probe")
        });
        assert!(
            matches!(got, Err(HepRefusal::Malformed)),
            "a panicking parser refuses the packet as malformed"
        );
        assert!(
            crate::crash::contained_panics() > before,
            "the panic is counted"
        );
        Ok(())
    }

    /// **Every reason the rate limiter or the HMAC verifier can give lands
    /// under a roster reason of its own, and the roster's vocabulary is
    /// exactly those plus the listener's own five checks.**
    ///
    /// Derived from the two enums' own variant lists rather than a list typed
    /// here, so a variant added to either is covered — or refused — the day it
    /// is added. Two source reasons collapsing onto one roster reason would
    /// count, log and label things an operator fixes differently as one.
    #[test]
    fn every_source_reason_maps_onto_a_roster_reason_of_its_own() -> Result<(), TestError> {
        use crate::rate_limit::Refusal;
        for (i, r) in Refusal::ALL.iter().enumerate() {
            assert_eq!(r.position(), i, "Refusal::ALL out of step at {r:?}");
        }
        for (i, e) in HmacAuthError::ALL.iter().enumerate() {
            assert_eq!(e.position(), i, "HmacAuthError::ALL out of step at {e:?}");
        }
        let mut image: Vec<HepRefusal> = Vec::new();
        image.extend(Refusal::ALL.iter().map(|r| HepRefusal::from(*r)));
        image.extend(HmacAuthError::ALL.iter().map(|e| HepRefusal::from(*e)));
        let mapped = image.len();
        // The five checks the listener makes itself, which no source enum
        // carries.
        image.extend([
            HepRefusal::Allowlist,
            HepRefusal::Malformed,
            HepRefusal::AuthMissing,
            HepRefusal::AuthMismatch,
            HepRefusal::EventSenderNotListed,
        ]);
        let distinct: std::collections::BTreeSet<HepRefusal> = image.iter().copied().collect();
        assert_eq!(
            distinct.len(),
            image.len(),
            "two reasons collapsed onto one roster reason: {image:?}"
        );
        let vocabulary: std::collections::BTreeSet<HepRefusal> =
            HepRefusal::ALL.iter().copied().collect();
        assert_eq!(
            distinct, vocabulary,
            "the roster vocabulary is exactly the {mapped} mapped reasons and the \
             listener's own five"
        );
        Ok(())
    }

    /// Listener options with an allowlist that excludes loopback.
    fn allowlisted_opts(allow: &'static [CidrRange]) -> HepListenerOpts<'static> {
        HepListenerOpts {
            allowlist: allow,
            ..keyed_opts(
                crate::test_material::key_str("hep-roster-unused"),
                Duration::from_secs(30),
            )
        }
    }

    /// **A packet the allowlist refuses is a refused source, never a sender.**
    ///
    /// The allowlist is the first question the listener asks, before the
    /// packet is even parsed, so a packet it refuses has proven nothing about
    /// who sent it. Counting it as an accepted sender — or at all before that
    /// check — would put an address nobody allowed on the roster of who is
    /// feeding the collector.
    #[test]
    fn a_packet_the_allowlist_refuses_is_a_refused_source_and_never_a_sender()
    -> Result<(), TestError> {
        static ALLOW: std::sync::OnceLock<Vec<CidrRange>> = std::sync::OnceLock::new();
        let allow = ALLOW.get_or_init(|| CidrRange::parse("10.0.0.0/8").into_iter().collect());
        let opts = allowlisted_opts(allow);
        let t0 = Instant::now();
        let roster = listener_roster(&opts, t0, Utc::now());
        let mut ingest = HepIngest::new(&opts, roster.clone());
        let outside: IpAddr = "192.0.2.50"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        let pkt = hep3_from(
            7,
            Some(crate::test_material::key_str("hep-roster-unused")),
            b"OPTIONS sip:x SIP/2.0\r\n\r\n",
        );
        for s in 0..3 {
            let got = ingest.receive(&pkt, outside, t0 + Duration::from_secs(s));
            assert!(got.packet.is_none(), "control: the allowlist refuses it");
        }
        let rep = roster.report(usize::MAX);
        assert!(
            rep.senders.is_empty(),
            "an address the allowlist refused is on the roster: {:?}",
            rep.senders
        );
        assert_eq!(rep.packets_admitted, 0);
        assert_eq!(rep.refused_by_reason.get("allowlist").copied(), Some(3));
        assert_eq!(rep.refused_sources.len(), 1);
        assert_eq!(rep.refused_sources[0].peer, "192.0.2.50");
        Ok(())
    }

    /// **Two senders and one wrong-key sender, through the listener's own
    /// path**: two roster entries with their counts, and the wrong key as a
    /// refused source under `auth_mismatch`.
    #[test]
    fn the_listener_path_feeds_the_roster_with_senders_and_refusals() -> Result<(), TestError> {
        let opts = keyed_opts(right_key(), Duration::from_secs(30));
        let t0 = Instant::now();
        let roster = listener_roster(&opts, t0, Utc::now());
        let mut ingest = HepIngest::new(&opts, roster.clone());
        let a: IpAddr = "10.1.0.7".parse().map_err(|e| format!("literal: {e:?}"))?;
        let b: IpAddr = "10.1.0.9".parse().map_err(|e| format!("literal: {e:?}"))?;
        let bad: IpAddr = "10.1.0.66".parse().map_err(|e| format!("literal: {e:?}"))?;
        let body = b"OPTIONS sip:x SIP/2.0\r\n\r\n";
        for s in 0..3 {
            let now = t0 + Duration::from_secs(s);
            assert!(
                ingest
                    .receive(&hep3_from(7, Some(right_key()), body), a, now)
                    .packet
                    .is_some()
            );
            assert!(
                ingest
                    .receive(&hep3_from(9, Some(right_key()), body), b, now)
                    .packet
                    .is_some()
            );
            assert!(
                ingest
                    .receive(&hep3_from(7, Some(wrong_key()), body), bad, now)
                    .packet
                    .is_none()
            );
        }
        assert!(
            ingest
                .receive(&hep3_from(9, Some(right_key()), body), b, t0)
                .packet
                .is_some()
        );
        let rep = roster.report(usize::MAX);
        let rows: Vec<(&str, u64)> = rep
            .senders
            .iter()
            .map(|s| (s.source.as_str(), s.packets))
            .collect();
        assert_eq!(rows, vec![("hep:7@10.1.0.7", 3), ("hep:9@10.1.0.9", 4)]);
        assert_eq!(rep.trust.as_deref(), Some("shared_secret_plain"));
        assert_eq!(rep.refused_sources.len(), 1);
        assert_eq!(rep.refused_sources[0].peer, "10.1.0.66");
        assert_eq!(
            rep.refused_sources[0]
                .by_reason
                .get("auth_mismatch")
                .copied(),
            Some(3)
        );
        assert_eq!(rep.packets_received, 10);
        Ok(())
    }

    /// `capture_hep` hands its roster to the capture channel's meter, which
    /// is how every surface that already holds the meter reaches it.
    #[test]
    fn a_listener_hangs_its_roster_on_the_capture_meter() -> Result<(), TestError> {
        let (socket, bind) = loopback_udp()?;
        let config = CaptureConfig {
            count: Some(2),
            duration: Some(Duration::from_secs(8)),
            ..CaptureConfig::default()
        };
        let (rx, done) = start_listener(socket, HepTransport::Udp, None, Vec::new(), None, config);
        let sender = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind sender: {e:?}"))?;
        for id in [7u32, 9] {
            sender
                .send_to(
                    &hep3_from(id, None, b"OPTIONS sip:x SIP/2.0\r\n\r\n"),
                    &bind,
                )
                .map_err(|e| format!("send: {e:?}"))?;
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = done.recv_timeout(MUST_ARRIVE);
        let roster = rx
            .meter()
            .hep_roster()
            .cloned()
            .ok_or("the listener must attach its roster to the meter")?;
        let rep = roster.report(usize::MAX);
        let sources: Vec<&str> = rep.senders.iter().map(|s| s.source.as_str()).collect();
        assert_eq!(sources, vec!["hep:7@127.0.0.1", "hep:9@127.0.0.1"]);
        assert_eq!(rep.trust.as_deref(), Some("unauthenticated"));
        Ok(())
    }

    // ── Per-source frame ordinals (SRC1 stage 2) ─────────────────────────
    //
    // `Packet::frame_ref` requires BOTH a source name and an ordinal. The HEP
    // listener stamped only the name, so every fact built from a HEP-delivered
    // message reported no opening frame at all.

    /// Drive the real listener and read back the ordinals it stamped.
    ///
    /// Returns `(source label, ordinal)` per packet that reached the pipeline,
    /// in arrival order. One datagram per entry in `capture_ids`, in order, so
    /// a caller can interleave senders.
    fn hep_ordinals_for(capture_ids: &[u32]) -> Result<Vec<(String, Option<u64>)>, TestError> {
        use std::sync::mpsc;

        // A socket bound here and handed to the listener, so the test knows
        // where to send without scraping logs and the port is never free.
        let (socket, bind) = loopback_udp()?;

        let (tx, rx) = crate::capture::channel::packet_channel(64);
        let config = CaptureConfig {
            count: Some(capture_ids.len() as u64),
            // Safety net so a listener that never reaches the count still ends
            // its thread instead of hanging the suite.
            duration: Some(Duration::from_secs(8)),
            ..CaptureConfig::default()
        };
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let opts = HepListenerOpts {
                allowlist: &[],
                rate_limit: 1_000_000,
                per_peer_rate_limit: 0,
                max_tracked_peers: crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS,
                auth_key: None,
                auth_mode: HepAuthMode::Plain,
                hmac_window_secs: DEFAULT_HMAC_WINDOW_SECS,
                transport: HepTransport::Udp,
                tls_cert: None,
                tls_key: None,
                silence_warn_after: HEP_IDLE_WARN_AFTER,
            };
            let r = capture_hep_on(
                socket,
                &config,
                tx,
                &opts,
                Some(ready_tx),
                HEP_TLS_HANDSHAKE_TIMEOUT,
            );
            let _ = done_tx.send(r.is_ok());
        });

        assert!(
            matches!(ready_rx.recv_timeout(Duration::from_secs(5)), Ok(Ok(()))),
            "listener must report a successful bind"
        );

        let sender = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind sender: {e:?}"))?;
        let ts = Utc
            .timestamp_opt(1_700_000_000, 0)
            .single()
            .unwrap_or_default();
        for id in capture_ids {
            let pkt = build_hep_v3(
                &v4_endpoint(),
                ts,
                HepProtocol::Sip,
                *id,
                None,
                b"INVITE sip:x SIP/2.0\r\n\r\n",
            );
            sender
                .send_to(&pkt, &bind)
                .map_err(|e| format!("send datagram: {e:?}"))?;
            // Serialized so arrival order is send order: the assertions are
            // about which COUNTER advanced, never about scheduling.
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut got = Vec::new();
        for _ in 0..capture_ids.len() {
            match rx.recv_timeout(Duration::from_secs(3)) {
                Ok(p) => got.push((
                    p.interface.as_deref().unwrap_or("<none>").to_string(),
                    p.origin.map(|o| o.ordinal),
                )),
                Err(e) => {
                    return Err(format!(
                        "expected {} packets, got {got:?}: {e}",
                        capture_ids.len()
                    )
                    .into());
                }
            }
        }
        let _ = done_rx.recv_timeout(Duration::from_secs(5));
        Ok(got)
    }

    /// **Ordinals are per source and monotonic.**
    ///
    /// One sender, three datagrams: its frames must be numbered 0, 1, 2 within
    /// its own source name. Without an ordinal `Packet::frame_ref` returns
    /// `None` — it requires both halves — so no fact HEP delivered could name
    /// the datagram it came from.
    #[test]
    fn ordinals_are_per_source_and_monotonic() -> Result<(), TestError> {
        let got = hep_ordinals_for(&[7, 7, 7])?;
        let ordinals: Vec<Option<u64>> = got.iter().map(|(_, o)| *o).collect();
        assert_eq!(
            ordinals,
            vec![Some(0), Some(1), Some(2)],
            "one sender's frames must be numbered 0,1,2 within its own \
             source: {got:?}"
        );
        let labels: std::collections::BTreeSet<&str> =
            got.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(
            labels.len(),
            1,
            "one capture id from one peer is ONE source: {labels:?}"
        );
        Ok(())
    }

    /// **Two members interleaving do not share a counter.**
    ///
    /// A frame's identity is its source plus its position in that source, so
    /// two senders alternating through one listener must each count from zero.
    /// One listener-wide counter would number them 0..5 and hand each source a
    /// sequence full of holes — a pointer naming a position no reader of that
    /// source can find, which is worse than no pointer because it looks like
    /// one.
    #[test]
    fn two_members_interleaving_do_not_share_an_ordinal_counter() -> Result<(), TestError> {
        let got = hep_ordinals_for(&[7, 9, 7, 9, 7, 9])?;
        let mut per_source: std::collections::BTreeMap<&str, Vec<Option<u64>>> =
            std::collections::BTreeMap::new();
        for (label, ord) in &got {
            per_source.entry(label.as_str()).or_default().push(*ord);
        }
        assert_eq!(
            per_source.len(),
            2,
            "two capture ids are two sources: {per_source:?}"
        );
        for (label, ordinals) in &per_source {
            assert_eq!(
                *ordinals,
                vec![Some(0), Some(1), Some(2)],
                "'{label}' must count its OWN frames from zero rather than \
                 share a listener-wide counter: {per_source:?}"
            );
        }
        Ok(())
    }

    /// A bare address is a HOST, so `--hep-allow 10.0.0.40` works without the
    /// operator having to know to write `/32`.
    #[test]
    fn a_bare_ipv4_address_is_accepted_as_a_host_route() -> Result<(), TestError> {
        let r = CidrRange::parse("10.0.0.40")
            .map_err(|e| format!("a bare address is a host: {e:?}"))?;
        assert!(r.contains("10.0.0.40".parse()?), "matches itself");
        assert!(
            !r.contains("10.0.0.41".parse()?),
            "and nothing else - a bare address must never widen the allowlist"
        );
        Ok(())
    }

    #[test]
    fn a_bare_ipv6_address_is_accepted_as_a_host_route() -> Result<(), TestError> {
        let r = CidrRange::parse("2001:db8::1")
            .map_err(|e| format!("a bare v6 address is a host: {e:?}"))?;
        assert!(r.contains("2001:db8::1".parse()?));
        assert!(!r.contains("2001:db8::2".parse()?));
        Ok(())
    }

    /// The security-relevant case. An address that LOOKS like a classful
    /// network must still be a single host: inferring /8 from `10.0.0.0` would
    /// silently admit sixteen million addresses the operator never named.
    #[test]
    fn a_bare_address_is_never_inferred_as_a_classful_network() -> Result<(), TestError> {
        let r = CidrRange::parse("10.0.0.0").map_err(|e| format!("parses: {e:?}"))?;
        assert!(r.contains("10.0.0.0".parse()?));
        assert!(
            !r.contains("10.0.0.1".parse()?),
            "10.0.0.0 is one host, not 10.0.0.0/8"
        );
        assert!(!r.contains("10.255.255.255".parse()?));
        Ok(())
    }

    #[test]
    fn explicit_cidr_still_parses_and_still_bounds() -> Result<(), TestError> {
        let r = CidrRange::parse("10.0.0.0/8").map_err(|e| format!("cidr: {e:?}"))?;
        assert!(r.contains("10.1.2.3".parse()?));
        assert!(!r.contains("11.0.0.1".parse()?));
        Ok(())
    }

    /// Malformed input must still be refused with a reason, not silently
    /// treated as a host.
    #[test]
    fn malformed_input_is_still_refused() -> Result<(), TestError> {
        assert!(CidrRange::parse("notanip").is_err(), "not an address");
        assert!(CidrRange::parse("10.0.0.40/").is_err(), "empty prefix");
        assert!(CidrRange::parse("10.0.0.40/33").is_err(), "prefix too long");
        assert!(CidrRange::parse("").is_err(), "empty string");
        Ok(())
    }

    /// The decisions the HEP listener's helpers make, driven directly: the
    /// once-per-process warnings with a fresh flag each, and the capture limits
    /// on a chosen count and start time.
    #[cfg(feature = "native")]
    mod listener_decision_tests {
        use super::super::*;
        use super::test_chain;
        use std::sync::atomic::AtomicBool;

        /// Any error a test can return; `?` converts into it.
        type TestError = Box<dyn std::error::Error>;

        /// How many times `needle` occurs in `haystack`.
        fn occurrences(haystack: &str, needle: &str) -> usize {
            haystack.matches(needle).count()
        }

        #[test]
        fn a_flag_is_claimed_exactly_once() -> Result<(), TestError> {
            let flag = AtomicBool::new(false);
            assert!(first_claim(&flag), "the first claim must succeed");
            assert!(!first_claim(&flag), "a second claim must not");
            assert!(!first_claim(&flag), "nor any later one");
            Ok(())
        }

        /// The WARN lines `f` logs on its first call, and those it logs on two
        /// later calls, captured separately so "once" means "the first time".
        fn first_then_later(f: impl Fn()) -> (String, String) {
            let first = crate::test_utils::capture_logs(tracing::Level::WARN, &f);
            let later = crate::test_utils::capture_logs(tracing::Level::WARN, || {
                f();
                f();
            });
            (first, later)
        }

        #[test]
        fn a_version_one_rejection_warns_once_and_says_why() -> Result<(), TestError> {
            let warned = HmacSenderWideWarned::new();
            let (first, later) = first_then_later(|| {
                log_hmac_rejection(HmacAuthError::UnsupportedVersion, 30, &warned);
            });
            assert_eq!(
                occurrences(&first, "REFUSING version-1 tokens"),
                1,
                "the first version-1 rejection is warned about:\n{first}"
            );
            assert_eq!(
                occurrences(&first, "check NTP on the sender"),
                0,
                "a version-1 rejection is not a clock problem:\n{first}"
            );
            assert!(later.is_empty(), "not per packet:\n{later}");
            Ok(())
        }

        #[test]
        fn a_clock_skew_rejection_warns_once_quoting_the_window() -> Result<(), TestError> {
            let warned = HmacSenderWideWarned::new();
            let (first, later) = first_then_later(|| {
                log_hmac_rejection(HmacAuthError::TimestampOutOfWindow, 45, &warned);
            });
            assert_eq!(
                occurrences(&first, "outside the 45s"),
                1,
                "the first skew rejection is warned about, quoting the window:\n{first}"
            );
            assert_eq!(
                occurrences(&first, "REFUSING version-1 tokens"),
                0,
                "{first}"
            );
            assert!(later.is_empty(), "not per packet:\n{later}");
            Ok(())
        }

        #[test]
        fn a_rejection_that_does_not_drop_a_whole_sender_does_not_warn() -> Result<(), TestError> {
            let warned = HmacSenderWideWarned::new();
            let logs = crate::test_utils::capture_logs(tracing::Level::WARN, || {
                for e in [
                    HmacAuthError::BadFormat,
                    HmacAuthError::BadMac,
                    HmacAuthError::Replay,
                ] {
                    log_hmac_rejection(e, 30, &warned);
                }
            });
            assert!(
                logs.is_empty(),
                "per-packet rejections stay at debug:\n{logs}"
            );
            Ok(())
        }

        #[test]
        fn a_full_tracking_table_warns_once_and_other_refusals_do_not() -> Result<(), TestError> {
            use crate::rate_limit::Refusal;
            let lim = HepRateLimiter::new(0, 0, crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS);
            let warned = AtomicBool::new(false);
            let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
            let others = crate::test_utils::capture_logs(tracing::Level::WARN, || {
                lim.log_refusal(Refusal::PerPeer, peer, &warned);
                lim.log_refusal(Refusal::Global, peer, &warned);
            });
            assert!(others.is_empty(), "rate refusals stay at debug:\n{others}");
            let (first, later) = first_then_later(|| {
                lim.log_refusal(Refusal::TrackingFull, peer, &warned);
            });
            assert_eq!(
                occurrences(&first, "peer tracking is full"),
                1,
                "the first refusal by a full table is warned about:\n{first}"
            );
            assert!(first.contains("First refused peer: 192.0.2.7"), "{first}");
            assert!(later.is_empty(), "not per packet:\n{later}");
            Ok(())
        }

        /// A token the verifier refuses is refused under ITS reason, not as a
        /// missing token: the roster counts refusals by reason, and an operator
        /// reading "auth missing" for a sender that did send a token looks at the
        /// wrong end.
        #[test]
        fn a_refused_hmac_token_is_refused_for_its_own_reason() -> Result<(), TestError> {
            let key = Some(crate::test_material::key_str("hep-refusal-reason"));
            let mut cache = HmacNonceCache::new();
            // Any bytes will do: the refusals below depend on the token's span
            // and presence, not on the datagram. Drawn from test_material so no
            // literal reaches the HMAC path (CodeQL rust/hard-coded-cryptographic-value).
            let datagram = crate::test_material::key_for("hep-refusal-reason-datagram");
            // A span of the wrong length is a malformed token.
            assert_eq!(
                hmac_auth_ok(key, &datagram, Some((0, 4)), 30, &mut cache),
                Err(HepRefusal::HmacBadFormat)
            );
            assert_eq!(
                hmac_auth_ok(key, &datagram, None, 30, &mut cache),
                Err(HepRefusal::AuthMissing)
            );
            assert_eq!(
                hmac_auth_ok(None, &datagram, Some((0, 4)), 30, &mut cache),
                Ok(())
            );
            Ok(())
        }

        /// A capture config with the given limits and every other field default.
        fn limits(count: Option<u64>, duration: Option<Duration>) -> CaptureConfig {
            CaptureConfig {
                count,
                duration,
                ..CaptureConfig::default()
            }
        }

        #[test]
        fn the_count_limit_is_reached_at_the_count_not_after_it() -> Result<(), TestError> {
            let now = Instant::now();
            let cfg = limits(Some(3), None);
            assert_eq!(capture_limit_reached(&cfg, 2, now), None);
            assert_eq!(
                capture_limit_reached(&cfg, 3, now),
                Some(ListenerStop::Count(3))
            );
            assert_eq!(count_limit_reached(&cfg, 4), Some(3));
            assert_eq!(count_limit_reached(&limits(None, None), u64::MAX), None);
            Ok(())
        }

        #[test]
        fn the_duration_limit_is_reached_once_that_long_has_passed() -> Result<(), TestError> {
            let cfg = limits(None, Some(Duration::from_secs(60)));
            assert_eq!(capture_limit_reached(&cfg, 0, Instant::now()), None);
            // A monotonic clock younger than a minute cannot express the
            // start.
            let Some(long_ago) = crate::test_prereq::check(
                "monotonic-uptime",
                crate::test_prereq::MONOTONIC_UPTIME,
                crate::test_prereq::instant_ago(Duration::from_secs(61)),
            )?
            else {
                return Ok(());
            };
            assert_eq!(
                capture_limit_reached(&cfg, 0, long_ago),
                Some(ListenerStop::Duration(Duration::from_secs(60)))
            );
            Ok(())
        }

        #[test]
        fn the_count_is_asked_before_the_duration() -> Result<(), TestError> {
            let Some(long_ago) = crate::test_prereq::check(
                "monotonic-uptime",
                crate::test_prereq::MONOTONIC_UPTIME,
                crate::test_prereq::instant_ago(Duration::from_secs(61)),
            )?
            else {
                return Ok(());
            };
            let cfg = limits(Some(1), Some(Duration::from_secs(60)));
            assert_eq!(
                capture_limit_reached(&cfg, 1, long_ago),
                Some(ListenerStop::Count(1))
            );
            Ok(())
        }

        #[test]
        fn no_limit_set_never_stops_the_listener() -> Result<(), TestError> {
            assert_eq!(
                capture_limit_reached(&limits(None, None), u64::MAX, Instant::now()),
                None
            );
            Ok(())
        }

        /// Listener options with the given allowlist and key; every limit off.
        fn opts<'a>(allowlist: &'a [CidrRange], auth_key: Option<&'a str>) -> HepListenerOpts<'a> {
            HepListenerOpts {
                allowlist,
                rate_limit: 0,
                per_peer_rate_limit: 0,
                max_tracked_peers: crate::rate_limit::DEFAULT_MAX_TRACKED_PEERS,
                auth_key,
                auth_mode: HepAuthMode::Plain,
                hmac_window_secs: DEFAULT_HMAC_WINDOW_SECS,
                transport: HepTransport::Udp,
                tls_cert: None,
                tls_key: None,
                silence_warn_after: HEP_IDLE_WARN_AFTER,
            }
        }

        #[test]
        fn an_unauthenticated_routable_bind_is_warned_about_and_a_loopback_one_is_not()
        -> Result<(), TestError> {
            let routable = crate::test_utils::capture_logs(tracing::Level::WARN, || {
                warn_on_unverified_bind("0.0.0.0:9060", &opts(&[], None));
            });
            assert!(
                routable.contains("non-loopback and unauthenticated"),
                "{routable}"
            );
            assert!(!routable.contains("not a literal IP"), "{routable}");

            let loopback = crate::test_utils::capture_logs(tracing::Level::WARN, || {
                warn_on_unverified_bind("127.0.0.1:9060", &opts(&[], None));
            });
            assert!(loopback.is_empty(), "{loopback}");

            let keyed = crate::test_utils::capture_logs(tracing::Level::INFO, || {
                warn_on_unverified_bind("0.0.0.0:9060", &opts(&[], Some("k")));
            });
            assert!(keyed.contains("authentication active"), "{keyed}");
            assert!(!keyed.contains("unauthenticated"), "{keyed}");
            Ok(())
        }

        #[test]
        fn a_hostname_bind_is_warned_about_as_unverifiable() -> Result<(), TestError> {
            let logs = crate::test_utils::capture_logs(tracing::Level::WARN, || {
                warn_on_unverified_bind("collector.example:9060", &opts(&[], Some("k")));
            });
            assert!(logs.contains("not a literal IP"), "{logs}");
            Ok(())
        }

        #[test]
        fn an_allowlist_is_announced_only_when_one_is_set() -> Result<(), TestError> {
            let range = CidrRange::parse("10.0.0.0/8").map_err(|e| format!("CIDR: {e:?}"))?;
            let with = crate::test_utils::capture_logs(tracing::Level::INFO, || {
                log_hep_admission_policy(&opts(std::slice::from_ref(&range), None));
            });
            assert!(
                with.contains("HEP allowlist active: 1 CIDR range(s)"),
                "{with}"
            );
            let without = crate::test_utils::capture_logs(tracing::Level::INFO, || {
                log_hep_admission_policy(&opts(&[], None));
            });
            assert!(!without.contains("allowlist active"), "{without}");
            Ok(())
        }

        /// One HEP v3 packet as a stream carries it.
        fn stream_packet() -> Vec<u8> {
            let endpoint = HepEndpoint {
                src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                src_port: 5060,
                dst_port: 5060,
                transport: TransportProto::Udp,
            };
            build_hep_v3_bytes(
                &endpoint,
                Utc::now(),
                HepProtocol::Sip,
                1,
                None,
                b"OPTIONS sip:a@b SIP/2.0\r\n\r\n",
            )
        }

        /// The listener-wide state one stream listener shares, with nothing
        /// received yet.
        fn shared<'a, 'o>(
            opts: &'o HepListenerOpts<'o>,
            config: &'a CaptureConfig,
        ) -> HepStreamShared<'a, 'o> {
            use std::sync::atomic::AtomicU64;
            HepStreamShared {
                ingest: parking_lot::Mutex::new(HepIngest::new(
                    opts,
                    listener_roster(opts, Instant::now(), Utc::now()),
                )),
                received: AtomicU64::new(0),
                stop: AtomicBool::new(false),
                connections: parking_lot::Mutex::new(Vec::new()),
                config,
                start: Instant::now(),
                bind_addr: "127.0.0.1:9060",
                tls_handshake_timeout: HEP_TLS_HANDSHAKE_TIMEOUT,
            }
        }

        /// How many packets reached the pipeline.
        fn delivered(rx: &crate::capture::channel::PacketRx) -> usize {
            let mut n = 0;
            while rx.recv_timeout(Duration::from_millis(50)).is_ok() {
                n += 1;
            }
            n
        }

        const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));

        /// A connection from [`PEER`] that has delivered nothing yet.
        fn conn() -> HepConnection {
            HepConnection::new(PEER, Instant::now())
        }

        /// `--count` ends a connection at the count even when more whole packets
        /// are already buffered: "stop after N" does not mean "after N, plus
        /// whatever else arrived in the same read".
        #[test]
        fn a_stream_stops_at_the_count_with_packets_still_buffered() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(Some(2), None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            let one = stream_packet();
            let mut buf = [one.as_slice(), &one, &one].concat();

            let flow = shared.forward_whole_packets(&mut buf, &conn(), &tx);

            assert!(flow.is_break(), "the count reached must end the connection");
            assert_eq!(shared.received.load(Ordering::Relaxed), 2);
            assert_eq!(buf, one, "the packet past the count stays unread");
            assert_eq!(delivered(&rx), 2);
            Ok(())
        }

        /// A reader on a connection that is still draining forwards nothing
        /// once another connection has reached `--count`
        /// (CAP-2-COUNT-OVERSHOOT).
        ///
        /// The count was checked only after a packet had been counted and
        /// forwarded, so a reader that found the count already reached still
        /// forwarded one packet past it.
        #[test]
        fn a_reader_forwards_nothing_once_another_connection_reached_the_count()
        -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(Some(2), None);
            let shared = shared(&opts, &config);
            // Another connection has delivered both packets the run asked for.
            shared.received.store(2, Ordering::Relaxed);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            let one = stream_packet();
            let mut stream = std::io::Cursor::new([one.as_slice(), &one].concat());

            serve_hep_stream(&mut stream, &conn(), &shared, &tx);

            assert_eq!(delivered(&rx), 0, "nothing past --count is forwarded");
            assert_eq!(
                shared.received.load(Ordering::Relaxed),
                2,
                "nothing past --count is counted"
            );
            Ok(())
        }

        /// The same rule where the packets are framed: at the count, a whole
        /// packet in the buffer is left there, uncounted and unforwarded.
        #[test]
        fn whole_packets_at_the_count_are_left_unread() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(Some(3), None);
            let shared = shared(&opts, &config);
            shared.received.store(3, Ordering::Relaxed);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            let one = stream_packet();
            let mut buf = one.clone();

            let flow = shared.forward_whole_packets(&mut buf, &conn(), &tx);

            assert!(flow.is_break(), "the count reached ends the connection");
            assert_eq!(buf, one, "the packet past the count stays in the buffer");
            assert_eq!(delivered(&rx), 0, "nothing past --count is forwarded");
            assert_eq!(
                shared.received.load(Ordering::Relaxed),
                3,
                "nothing past --count is counted"
            );
            Ok(())
        }

        /// Several connections served one after another deliver exactly
        /// `--count` between them (CAP-2-COUNT-OVERSHOOT).
        ///
        /// The first two reach the count; each one served after that used to
        /// forward one packet past it, so this delivered 7 of 5.
        #[test]
        fn several_connections_read_in_turn_deliver_exactly_the_count() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            const COUNT: u64 = 5;
            let opts = opts(&[], None);
            let config = limits(Some(COUNT), None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(64);
            let carried = stream_packet().repeat(3);
            for _ in 0..4 {
                let mut stream = std::io::Cursor::new(carried.clone());
                serve_hep_stream(&mut stream, &conn(), &shared, &tx);
            }
            drop(tx);

            assert_eq!(
                u64::try_from(delivered(&rx))?,
                COUNT,
                "the connections deliver --count between them, no more"
            );
            assert_eq!(
                shared.received.load(Ordering::Relaxed),
                COUNT,
                "the listener counts --count, no more"
            );
            Ok(())
        }

        /// Several connections read at once deliver exactly `--count`
        /// between them.
        ///
        /// Whether readers racing past the count forward more than it depends
        /// on how their threads interleave, so this test does not fail on
        /// every run of a listener with the defect; the test above does.
        #[test]
        fn several_connections_read_at_once_deliver_exactly_the_count() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            const READERS: usize = 4;
            const EACH: usize = 3;
            const COUNT: u64 = 5;
            let opts = opts(&[], None);
            let config = limits(Some(COUNT), None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(64);
            let one = stream_packet();
            let carried = one.repeat(EACH);
            std::thread::scope(|scope| {
                for _ in 0..READERS {
                    let tx = tx.clone();
                    let shared = &shared;
                    let mut stream = std::io::Cursor::new(carried.clone());
                    scope.spawn(move || serve_hep_stream(&mut stream, &conn(), shared, &tx));
                }
            });
            drop(tx);

            assert_eq!(
                u64::try_from(delivered(&rx))?,
                COUNT,
                "the connections deliver --count between them, no more"
            );
            assert_eq!(
                shared.received.load(Ordering::Relaxed),
                COUNT,
                "the listener counts --count, no more"
            );
            Ok(())
        }

        /// `--count 1` over two connections: the first packet ends the run,
        /// and the second connection forwards nothing.
        #[test]
        fn a_count_of_one_takes_one_packet_from_two_connections() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(Some(1), None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            let one = stream_packet();
            let mut first = std::io::Cursor::new([one.as_slice(), &one].concat());
            let mut second = std::io::Cursor::new([one.as_slice(), &one].concat());

            serve_hep_stream(&mut first, &conn(), &shared, &tx);
            serve_hep_stream(&mut second, &conn(), &shared, &tx);

            assert_eq!(delivered(&rx), 1, "--count 1 delivers one packet");
            assert_eq!(
                shared.received.load(Ordering::Relaxed),
                1,
                "--count 1 counts one packet"
            );
            Ok(())
        }

        /// Below `--count` a packet takes the next place; at or past it, none.
        #[test]
        fn a_packet_is_counted_only_below_the_count() {
            assert_eq!(next_received(0, Some(2)), Some(1), "the first of two");
            assert_eq!(next_received(1, Some(2)), Some(2), "the last of two");
            assert_eq!(next_received(2, Some(2)), None, "at the count");
            assert_eq!(next_received(3, Some(2)), None, "past the count");
            assert_eq!(next_received(0, Some(0)), None, "a count of zero");
        }

        /// Without `--count` every packet is counted.
        #[test]
        fn without_a_count_every_packet_is_counted() {
            assert_eq!(next_received(0, None), Some(1), "the first packet");
            assert_eq!(
                next_received(u64::MAX - 1, None),
                Some(u64::MAX),
                "up to the counter's end"
            );
        }

        /// Whole packets are handed on and a partial one is kept for the next
        /// read.
        #[test]
        fn a_partial_packet_waits_for_the_next_read() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            let one = stream_packet();
            let mut buf = [one.as_slice(), &one[..5]].concat();

            let flow = shared.forward_whole_packets(&mut buf, &conn(), &tx);

            assert!(flow.is_continue(), "a partial packet asks for more bytes");
            assert_eq!(shared.received.load(Ordering::Relaxed), 1);
            assert_eq!(buf, &one[..5]);
            assert_eq!(delivered(&rx), 1);
            Ok(())
        }

        /// A pipeline that has gone stops the whole listener, not only this
        /// connection: every other reader polls `stop`.
        #[test]
        fn a_pipeline_that_has_gone_stops_every_reader() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            drop(rx);
            let mut buf = stream_packet();

            let flow = shared.forward_whole_packets(&mut buf, &conn(), &tx);

            assert!(flow.is_break());
            assert!(
                shared.stop.load(Ordering::Relaxed),
                "the listener-wide stop must be raised for the other readers"
            );
            Ok(())
        }

        /// A reader on a listener that is winding down passes on what the
        /// peer had already delivered, then stops (CAP-2).
        ///
        /// This rule used to be "reads nothing more, even with bytes waiting",
        /// which is how a `--duration` stop dropped packets its sender had
        /// delivered. What bounds the stop now is the drain budget, which the
        /// test below holds.
        #[test]
        fn a_reader_winding_down_passes_on_what_is_waiting_then_stops() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            shared.stop.store(true, Ordering::Relaxed);
            let waiting = stream_packet();
            let mut stream = std::io::Cursor::new(waiting.clone());

            serve_hep_stream(&mut stream, &conn(), &shared, &tx);

            assert_eq!(
                shared.received.load(Ordering::Relaxed),
                1,
                "the waiting packet is read"
            );
            assert_eq!(
                stream.position(),
                u64::try_from(waiting.len())?,
                "the reader reads what was waiting, and no further"
            );
            assert_eq!(delivered(&rx), 1, "the waiting packet is passed on");
            Ok(())
        }

        /// A stream whose reads fail with the kinds given, in order, and then
        /// yield `rest` and the end of the stream.
        struct FailsFirst {
            kinds: std::collections::VecDeque<std::io::ErrorKind>,
            rest: std::io::Cursor<Vec<u8>>,
        }

        impl FailsFirst {
            fn new(kinds: &[std::io::ErrorKind], rest: Vec<u8>) -> Self {
                Self {
                    kinds: kinds.iter().copied().collect(),
                    rest: std::io::Cursor::new(rest),
                }
            }
        }

        impl std::io::Read for FailsFirst {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                match self.kinds.pop_front() {
                    Some(kind) => Err(kind.into()),
                    None => self.rest.read(out),
                }
            }
        }

        /// How many packets a reader that is winding down passes on from
        /// `stream`.
        fn drained_from(stream: &mut impl std::io::Read) -> usize {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            shared.stop.store(true, Ordering::Relaxed);
            serve_hep_stream(stream, &conn(), &shared, &tx);
            delivered(&rx)
        }

        /// A signal that interrupts the drain's read does not end the drain:
        /// what the peer sent before the stop is still passed on. The drain
        /// used to take any failed read for an empty socket, so a second
        /// Ctrl-C, a SIGHUP or a SIGCHLD inside its second dropped the
        /// packets the socket still held.
        #[test]
        fn an_interrupted_read_while_draining_still_passes_on_what_the_peer_sent() {
            use std::io::ErrorKind::Interrupted;
            let mut stream = FailsFirst::new(&[Interrupted], stream_packet());
            assert_eq!(
                drained_from(&mut stream),
                1,
                "the packet behind the interrupted read is passed on"
            );
        }

        /// Several interrupted reads in a row change nothing either.
        #[test]
        fn a_run_of_interrupted_reads_does_not_end_the_drain() {
            use std::io::ErrorKind::Interrupted;
            let two = [stream_packet(), stream_packet()].concat();
            let mut stream = FailsFirst::new(&[Interrupted; 7], two);
            assert_eq!(drained_from(&mut stream), 2, "both packets are passed on");
        }

        /// A read timeout with nothing new is what "drained" means: the
        /// drain ends there and reads no further.
        #[test]
        fn a_quiet_read_ends_the_drain() {
            for quiet in [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut] {
                let mut stream = FailsFirst::new(&[quiet], stream_packet());
                assert_eq!(
                    drained_from(&mut stream),
                    0,
                    "{quiet:?}: the socket was empty, so the drain is over"
                );
                assert_eq!(
                    stream.rest.position(),
                    0,
                    "{quiet:?}: nothing is read after the quiet read"
                );
            }
        }

        /// A read that fails for another reason ends the drain as well.
        #[test]
        fn a_failed_read_ends_the_drain() {
            let mut stream =
                FailsFirst::new(&[std::io::ErrorKind::ConnectionReset], stream_packet());
            assert_eq!(drained_from(&mut stream), 0, "the connection is gone");
            assert_eq!(stream.rest.position(), 0, "nothing is read after it");
        }

        /// A stream that only ever interrupts cannot hold the stop: the
        /// drain's budget still ends it.
        #[test]
        fn reads_that_are_always_interrupted_end_at_the_budget() {
            struct AlwaysInterrupted;
            impl std::io::Read for AlwaysInterrupted {
                fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                    Err(std::io::ErrorKind::Interrupted.into())
                }
            }
            let begun = Instant::now();
            assert_eq!(drained_from(&mut AlwaysInterrupted), 0, "nothing arrived");
            assert!(
                begun.elapsed() >= HEP_STREAM_DRAIN_BUDGET,
                "the drain read on for its budget, not less: {:?}",
                begun.elapsed()
            );
        }

        /// Each result of a read has one meaning for the drain, and its log
        /// line tells a drained socket from a failed read.
        #[test]
        fn each_read_result_has_one_meaning_for_the_drain() {
            use std::io::ErrorKind;
            assert!(
                matches!(DrainRead::of(Ok(0)), DrainRead::Closed),
                "the end of the stream is a peer that closed"
            );
            assert!(
                matches!(DrainRead::of(Ok(9)), DrainRead::Data(9)),
                "bytes are data"
            );
            for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
                assert!(
                    matches!(DrainRead::of(Err(kind.into())), DrainRead::Quiet),
                    "{kind:?} is the read timeout: drained"
                );
            }
            assert!(
                matches!(
                    DrainRead::of(Err(ErrorKind::Interrupted.into())),
                    DrainRead::Again
                ),
                "an interrupted read says nothing about the socket"
            );
            for kind in [
                ErrorKind::ConnectionReset,
                ErrorKind::BrokenPipe,
                ErrorKind::InvalidData,
            ] {
                assert!(
                    matches!(
                        DrainRead::of(Err(kind.into())),
                        DrainRead::Failed(ref e) if e.kind() == kind
                    ),
                    "{kind:?} is a failed read, and keeps its error for the log"
                );
            }
        }

        /// A peer that never pauses cannot hold a stop: the reader gives up
        /// draining after the budget.
        ///
        /// The defect is a reader that drains for ever. The stream is endless
        /// up to a ceiling far past the budget, where it ends and records
        /// that it was read that far, so the defect fails the test on the
        /// record instead of hanging it, and the test reads the clock only
        /// from below. (It once asserted "under the budget plus 2 s", a
        /// margin a stalled host can use up.)
        #[test]
        fn a_winding_down_reader_stops_draining_a_peer_that_never_pauses() -> Result<(), TestError>
        {
            use std::sync::atomic::Ordering;
            /// How long the stream stays endless: thirty budgets.
            const CEILING: Duration = Duration::from_secs(30);
            /// A stream that always has another whole packet ready, until
            /// `CEILING` after its first read; then it ends.
            struct Endless {
                packet: Vec<u8>,
                at: usize,
                first_read: Option<Instant>,
                reached_the_ceiling: bool,
            }
            impl std::io::Read for Endless {
                fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                    let first = *self.first_read.get_or_insert_with(Instant::now);
                    if first.elapsed() >= CEILING {
                        self.reached_the_ceiling = true;
                        return Ok(0);
                    }
                    let mut n = 0;
                    while n < out.len() {
                        out[n] = self.packet[self.at % self.packet.len()];
                        self.at += 1;
                        n += 1;
                    }
                    Ok(n)
                }
            }
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            // Read on another thread, so the pipeline never fills and blocks.
            let (tx, rx) = crate::capture::channel::packet_channel(1 << 16);
            shared.stop.store(true, Ordering::Relaxed);
            let mut stream = Endless {
                packet: stream_packet(),
                at: 0,
                first_read: None,
                reached_the_ceiling: false,
            };
            let begun = Instant::now();
            std::thread::scope(|scope| {
                scope.spawn(move || while rx.recv_timeout(Duration::from_secs(5)).is_ok() {});
                serve_hep_stream(&mut stream, &conn(), &shared, &tx);
                drop(tx);
            });
            let took = begun.elapsed();
            assert!(
                took >= HEP_STREAM_DRAIN_BUDGET,
                "the reader drained for its budget, not less: {took:?}"
            );
            assert!(
                !stream.reached_the_ceiling,
                "the reader drained a peer that never pauses for {CEILING:?}, not for its \
                 {HEP_STREAM_DRAIN_BUDGET:?} budget"
            );
            Ok(())
        }

        /// The same reader, not winding down, reads the stream to its end and
        /// delivers what it carried.
        #[test]
        fn a_reader_delivers_a_stream_to_its_end() -> Result<(), TestError> {
            use std::sync::atomic::Ordering;
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let (tx, rx) = crate::capture::channel::packet_channel(16);
            let one = stream_packet();
            let mut stream = std::io::Cursor::new([one.as_slice(), &one].concat());

            serve_hep_stream(&mut stream, &conn(), &shared, &tx);

            assert_eq!(shared.received.load(Ordering::Relaxed), 2);
            assert_eq!(delivered(&rx), 2);
            Ok(())
        }

        /// A connected loopback TCP pair: the accepted side, and the client.
        fn loopback_pair() -> Result<(std::net::TcpStream, std::net::TcpStream), TestError> {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let client = std::net::TcpStream::connect(listener.local_addr()?)?;
            let (server, _) = listener.accept()?;
            Ok((server, client))
        }

        /// The connection cap admits the last connection below it and refuses
        /// the one at it; an admitted socket gets the read timeout every reader
        /// relies on to notice `stop`.
        #[test]
        fn the_connection_cap_refuses_at_the_cap_and_admits_below_it() -> Result<(), TestError> {
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let (sock, _client) = loopback_pair()?;
            let now = Instant::now();

            for n in 1..HEP_MAX_STREAM_CONNECTIONS {
                let served = shared.claim_place(host(n), now).ok_or("a free place")?;
                served.note_delivery(now);
            }
            let last = shared
                .admit_connection(&sock, PEER, now)
                .ok_or("the last place")?;
            last.note_delivery(now);
            assert_eq!(
                sock.read_timeout()
                    .map_err(|e| format!("read timeout: {e:?}"))?,
                Some(HEP_STREAM_READ_TIMEOUT)
            );
            assert!(sock.nodelay().map_err(|e| format!("nodelay: {e:?}"))?);

            let much_later = now + HEP_FIRST_PACKET_TIMEOUT * 100;
            assert!(
                shared.admit_connection(&sock, PEER, much_later).is_none(),
                "a connection that delivered packets keeps its place however long it is quiet"
            );
            shared.release_place(&last);
            assert!(
                shared.admit_connection(&sock, PEER, much_later).is_some(),
                "a place is free again"
            );
            Ok(())
        }

        /// The `n`th of a row of addresses.
        fn host(n: usize) -> IpAddr {
            let [.., high, low] = n.to_be_bytes();
            IpAddr::V4(Ipv4Addr::new(198, 18, high, low))
        }

        /// Connections that say nothing hold every place only as long as the
        /// first packet may take. After that each new connection takes the
        /// place of the oldest of them, and its reader ends.
        #[test]
        fn silent_connections_release_their_slots() -> Result<(), TestError> {
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let now = Instant::now();
            let mut silent = Vec::new();
            for n in 0..HEP_MAX_STREAM_CONNECTIONS {
                silent.push(shared.claim_place(host(n), now).ok_or("a free place")?);
            }
            assert!(
                shared.claim_place(PEER, now).is_none(),
                "each may still be about to send its first packet"
            );
            let later = now + HEP_FIRST_PACKET_TIMEOUT;
            assert!(
                shared.claim_place(PEER, later).is_some(),
                "a silent connection gives its place up"
            );
            assert_eq!(
                silent.iter().filter(|c| c.is_closing()).count(),
                1,
                "one place needed, one connection closed"
            );

            let given_up = silent
                .iter()
                .find(|c| c.is_closing())
                .ok_or("one gave its place up")?;
            let (tx, _rx) = crate::capture::channel::packet_channel(16);
            // A peer that stays connected and never sends.
            let (mut sock, _client) = loopback_pair()?;
            sock.set_read_timeout(Some(HEP_STREAM_READ_TIMEOUT))?;
            serve_hep_stream(&mut sock, given_up, &shared, &tx);
            Ok(())
        }

        /// When others fill the listener, the agent that connected first and
        /// has nothing to say yet keeps its place: the address with the most
        /// silent connections gives one up.
        #[test]
        fn a_quiet_agent_outlasts_the_address_that_fills_the_listener() -> Result<(), TestError> {
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let start = Instant::now();
            let soon = start + Duration::from_secs(1);
            let standby = shared.claim_place(host(1), start).ok_or("a free place")?;
            let mut flood = Vec::new();
            for n in 1..HEP_MAX_STREAM_CONNECTIONS {
                let from = host(2 + n % 2);
                flood.push(shared.claim_place(from, soon).ok_or("a free place")?);
            }
            let later = soon + HEP_FIRST_PACKET_TIMEOUT;
            for newcomers in 1..=3 {
                assert!(
                    shared.claim_place(host(100 + newcomers), later).is_some(),
                    "a silent connection gives its place up"
                );
                assert!(!standby.is_closing(), "its address holds only this one");
                assert_eq!(
                    flood.iter().filter(|c| c.is_closing()).count(),
                    newcomers,
                    "one place needed, one connection closed"
                );
            }
            Ok(())
        }

        /// One address that connects and says nothing leaves places to others,
        /// and one that delivers packets is not held to that.
        #[test]
        fn one_address_cannot_hold_every_connection_silently() -> Result<(), TestError> {
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let now = Instant::now();
            for _ in 0..HEP_MAX_UNPROVEN_PER_PEER {
                shared.claim_place(PEER, now).ok_or("a free place")?;
            }
            assert!(
                shared.claim_place(PEER, now).is_none(),
                "this address holds its share"
            );
            let other = shared.claim_place(host(1), now).ok_or("room for others")?;

            let (tx, _rx) = crate::capture::channel::packet_channel(16);
            let flow = shared.forward_whole_packets(&mut stream_packet(), &other, &tx);
            assert!(flow.is_continue(), "one whole packet keeps the stream open");
            assert!(other.is_proven(), "its packet was admitted");
            Ok(())
        }

        /// SECURITY. One packet on each connection does not give one address
        /// the listener for good: another address takes the place of the
        /// connection that was quiet longest, and no other loses its own.
        #[test]
        fn one_address_that_delivered_once_cannot_keep_every_connection() -> Result<(), TestError> {
            let opts = opts(&[], None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let start = Instant::now();
            let agent = shared.claim_place(host(1), start).ok_or("a free place")?;
            agent.note_delivery(start);
            let mut flood = Vec::new();
            for n in 1..HEP_MAX_STREAM_CONNECTIONS {
                let conn = shared.claim_place(PEER, start).ok_or("a free place")?;
                // The third of them is the one quiet longest.
                conn.note_delivery(start + Duration::from_secs(u64::from(n != 3)));
                flood.push(conn);
            }

            assert!(
                shared.claim_place(host(2), start).is_none(),
                "each delivered a packet just now"
            );
            let later = start + HEP_FIRST_PACKET_TIMEOUT;
            assert!(
                shared.claim_place(PEER, later).is_none(),
                "the address itself waits longer"
            );
            let other = shared
                .claim_place(host(2), later)
                .ok_or("another address gets a place")?;
            other.note_delivery(later);
            assert!(flood[2].is_closing(), "from the one quiet longest");
            assert_eq!(
                flood.iter().filter(|c| c.is_closing()).count(),
                1,
                "one place needed, one connection closed"
            );
            assert!(
                shared
                    .claim_place(PEER, start + HEP_QUIET_TIMEOUT * 2)
                    .is_some(),
                "a sender behind the same address gets in, too"
            );
            assert!(!agent.is_closing(), "an address with one place keeps it");
            assert!(!other.is_closing(), "and so does the other");
            Ok(())
        }

        /// SECURITY. A host without the secret cannot close a connection that
        /// showed it, however long that one is quiet.
        #[test]
        fn a_connection_that_showed_the_secret_is_never_given_up() -> Result<(), TestError> {
            let opts = opts(&[], Some("k"));
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let start = Instant::now();
            for _ in 0..HEP_MAX_STREAM_CONNECTIONS {
                let conn = shared.claim_place(PEER, start).ok_or("a free place")?;
                conn.note_delivery(start);
            }
            assert!(
                shared
                    .claim_place(host(2), start + HEP_QUIET_TIMEOUT * 2)
                    .is_none(),
                "the newcomer is refused"
            );
            Ok(())
        }

        #[test]
        fn a_connection_from_outside_the_allowlist_is_refused() -> Result<(), TestError> {
            let range = CidrRange::parse("10.0.0.0/8").map_err(|e| format!("CIDR: {e:?}"))?;
            let opts = opts(std::slice::from_ref(&range), None);
            let config = limits(None, None);
            let shared = shared(&opts, &config);
            let (sock, _client) = loopback_pair()?;
            let allowed = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
            let now = Instant::now();
            assert!(
                shared.admit_connection(&sock, PEER, now).is_none(),
                "{PEER} is outside 10.0.0.0/8"
            );
            assert!(
                shared.admit_connection(&sock, allowed, now).is_some(),
                "{allowed} is inside 10.0.0.0/8"
            );
            Ok(())
        }

        /// The budget the stop tests below hand the rules: the one the
        /// listener uses.
        const BUDGET: Duration = HEP_STREAM_DRAIN_BUDGET;

        /// A `--duration` stop, the one that finishes what was already sent.
        const DURATION_STOP: ListenerStop = ListenerStop::Duration(Duration::from_secs(5));

        /// A handshake deadline no test below reaches.
        fn far_off(t0: Instant) -> Instant {
            t0 + Duration::from_secs(3600)
        }

        /// A `--duration` stop takes connections from the backlog from the
        /// moment of the stop until just before its budget ends (CAP-2).
        #[test]
        fn a_duration_stop_accepts_the_backlog_within_the_budget() {
            let t0 = Instant::now();
            assert!(
                accepts_after_stop(DURATION_STOP, t0, t0, BUDGET),
                "at the stop"
            );
            assert!(
                accepts_after_stop(DURATION_STOP, t0, t0 + BUDGET / 2, BUDGET),
                "halfway through the budget"
            );
            assert!(
                accepts_after_stop(
                    DURATION_STOP,
                    t0,
                    t0 + BUDGET - Duration::from_millis(1),
                    BUDGET
                ),
                "just before the budget ends"
            );
        }

        /// The backlog closes when the budget ends: a peer that keeps
        /// connecting cannot hold the stop open.
        #[test]
        fn a_duration_stop_stops_accepting_when_its_budget_ends() {
            let t0 = Instant::now();
            assert!(
                !accepts_after_stop(DURATION_STOP, t0, t0 + BUDGET, BUDGET),
                "at the end of the budget"
            );
            assert!(
                !accepts_after_stop(DURATION_STOP, t0, t0 + 10 * BUDGET, BUDGET),
                "long after it"
            );
        }

        /// A zero budget takes nothing from the backlog, even at the stop.
        #[test]
        fn a_zero_budget_accepts_nothing_from_the_backlog() {
            let t0 = Instant::now();
            assert!(
                !accepts_after_stop(DURATION_STOP, t0, t0, Duration::ZERO),
                "a zero budget ends at the stop"
            );
        }

        /// A `--count` stop has every packet it asked for: it takes nothing
        /// more from the backlog.
        #[test]
        fn a_count_stop_accepts_nothing_from_the_backlog() {
            let t0 = Instant::now();
            assert!(
                !accepts_after_stop(ListenerStop::Count(10), t0, t0, BUDGET),
                "a --count stop takes nothing from the backlog"
            );
        }

        /// A signal stop takes nothing from the backlog: the receive loop
        /// ends at a signal without reading what the listener still delivers,
        /// so a connection served then would only delay the exit.
        #[test]
        fn a_signal_stop_accepts_nothing_from_the_backlog() {
            let t0 = Instant::now();
            assert!(
                !accepts_after_stop(ListenerStop::Shutdown, t0, t0, BUDGET),
                "a signal stop takes nothing from the backlog"
            );
        }

        /// Before any stop a handshake goes on until its deadline, and is
        /// given up from the deadline on.
        #[test]
        fn a_handshake_is_given_up_at_its_deadline() {
            let t0 = Instant::now();
            assert!(
                !tls_handshake_given_up(None, false, None, t0, far_off(t0), BUDGET),
                "before its deadline"
            );
            assert!(
                tls_handshake_given_up(None, false, None, t0, t0, BUDGET),
                "at its deadline"
            );
            assert!(
                tls_handshake_given_up(None, false, None, t0 + BUDGET, t0, BUDGET),
                "after its deadline"
            );
        }

        /// A handshake under way at a `--duration` stop goes on for the
        /// drain budget, so the peer of a connection taken from the backlog
        /// can send what it queued before the deadline (CAP-2).
        ///
        /// This rule used to be "given up as soon as the listener winds
        /// down", which closed such a connection unread.
        #[test]
        fn a_handshake_goes_on_through_a_duration_stop_within_the_budget() {
            let t0 = Instant::now();
            let far = far_off(t0);
            let stop = Some(DURATION_STOP);
            assert!(
                !tls_handshake_given_up(stop, false, Some(t0), t0, far, BUDGET),
                "at the stop, before the listener has wound down"
            );
            assert!(
                !tls_handshake_given_up(stop, true, Some(t0), t0, far, BUDGET),
                "at the stop, once the listener has wound down"
            );
            assert!(
                !tls_handshake_given_up(
                    stop,
                    true,
                    Some(t0),
                    t0 + BUDGET - Duration::from_millis(1),
                    far,
                    BUDGET
                ),
                "just before the budget ends"
            );
        }

        /// The drain budget bounds a handshake at a `--duration` stop: a peer
        /// that never finishes it cannot hold the stop.
        #[test]
        fn a_handshake_at_a_duration_stop_is_given_up_when_the_budget_ends() {
            let t0 = Instant::now();
            let far = far_off(t0);
            let stop = Some(DURATION_STOP);
            assert!(
                tls_handshake_given_up(stop, true, Some(t0), t0 + BUDGET, far, BUDGET),
                "at the end of the budget"
            );
            assert!(
                tls_handshake_given_up(stop, true, None, t0, far, BUDGET),
                "a stop with no time seen has no budget left"
            );
        }

        /// The handshake's own deadline holds inside the drain budget too.
        #[test]
        fn a_handshake_is_given_up_at_its_deadline_even_within_the_budget() {
            let t0 = Instant::now();
            assert!(
                tls_handshake_given_up(Some(DURATION_STOP), true, Some(t0), t0, t0, BUDGET),
                "the deadline holds inside the budget"
            );
        }

        /// A `--count` or signal stop gives up a handshake at once: nothing
        /// that connection could send would be read.
        #[test]
        fn a_handshake_is_given_up_at_once_on_a_count_or_signal_stop() {
            let t0 = Instant::now();
            let far = far_off(t0);
            for stop in [ListenerStop::Count(10), ListenerStop::Shutdown] {
                for wound_down in [false, true] {
                    assert!(
                        tls_handshake_given_up(Some(stop), wound_down, Some(t0), t0, far, BUDGET),
                        "{stop:?}, wound down: {wound_down}"
                    );
                }
            }
        }

        /// A listener winding down with no limit reached (its pipeline has
        /// gone, or accept failed) gives up a handshake at once.
        #[test]
        fn a_handshake_is_given_up_when_the_listener_winds_down_for_another_reason() {
            let t0 = Instant::now();
            assert!(
                tls_handshake_given_up(None, true, Some(t0), t0, far_off(t0), BUDGET),
                "a listener winding down with no limit reached"
            );
        }

        /// A transport that hands over `inbound` and then has nothing more to
        /// read, and that accepts no bytes at all: a peer that sent its
        /// ClientHello and went away.
        struct SentThenGone {
            /// What the peer sent.
            inbound: std::io::Cursor<Vec<u8>>,
        }

        impl std::io::Read for SentThenGone {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.inbound.read(buf)? {
                    0 => Err(std::io::ErrorKind::WouldBlock.into()),
                    n => Ok(n),
                }
            }
        }

        impl std::io::Write for SentThenGone {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Ok(0)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        /// A handshake round that moves no bytes at all means the peer has gone:
        /// the step reports it rather than spinning until the deadline.
        #[test]
        fn a_handshake_round_that_moves_no_bytes_ends_the_handshake() -> Result<(), TestError> {
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let (_ca, cert, key) = test_chain(dir.path())?;
            let server_cfg = hep_tls_server_config(Some(&cert), Some(&key))
                .map_err(|e| format!("server config: {e:?}"))?;
            let mut server = rustls::ServerConnection::new(server_cfg)
                .map_err(|e| format!("server session: {e:?}"))?;

            let client_cfg =
                rustls::ClientConfig::builder_with_provider(crate::tls_files::provider())
                    .with_safe_default_protocol_versions()
                    .map_err(|e| format!("protocol versions: {e:?}"))?
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from("127.0.0.1")
                .map_err(|e| format!("IP name: {e:?}"))?;
            let mut client = rustls::ClientConnection::new(std::sync::Arc::new(client_cfg), name)
                .map_err(|e| format!("client session: {e:?}"))?;
            let mut hello = Vec::new();
            client
                .write_tls(&mut hello)
                .map_err(|e| format!("ClientHello: {e:?}"))?;

            let mut io = SentThenGone {
                inbound: std::io::Cursor::new(hello),
            };
            assert!(
                tls_handshake_step(&mut server, &mut io, PEER),
                "reading the ClientHello is progress"
            );
            assert!(server.is_handshaking());
            assert!(
                !tls_handshake_step(&mut server, &mut io, PEER),
                "a round that moves nothing must end the handshake"
            );
            Ok(())
        }

        /// A peer server on `cert` and `key`, accepting `groups` only: a
        /// collector the HEP sender talks to.
        fn peer_collector(
            cert: &std::path::Path,
            key: &std::path::Path,
            groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
        ) -> Result<std::sync::Arc<rustls::ServerConfig>, TestError> {
            use crate::tls_files::post_quantum::{BOTH, peer_provider};
            let chain = crate::tls_files::pem_certificates(cert)
                .map_err(|e| format!("collector chain: {e:#}"))?;
            let key = crate::tls_files::pem_private_keys(key, "collector TLS")
                .map_err(|e| format!("collector key: {e:#}"))?
                .remove(0);
            Ok(std::sync::Arc::new(
                rustls::ServerConfig::builder_with_provider(peer_provider(groups))
                    .with_protocol_versions(BOTH)
                    .map_err(|e| format!("collector versions: {e}"))?
                    .with_no_client_auth()
                    .with_single_cert(chain, key)
                    .map_err(|e| format!("collector certificate: {e}"))?,
            ))
        }

        /// The HEP sender's configuration, trusting only `ca`.
        fn sender_config(
            ca: &std::path::Path,
        ) -> Result<std::sync::Arc<rustls::ClientConfig>, TestError> {
            let roots = hep_tls_roots_from(Some(ca), None, None)
                .map_err(|e| format!("sender roots: {e:#}"))?;
            Ok(hep_tls_client_config(roots).map_err(|e| format!("sender config: {e:#}"))?)
        }

        /// A sipnab HEP sender and a sipnab HEP listener agree on
        /// X25519MLKEM768, on both ends.
        #[test]
        fn the_hep_sender_and_listener_agree_on_the_hybrid_group() -> Result<(), TestError> {
            use crate::tls_files::post_quantum::{HYBRID, handshake};
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let (ca, cert, key) = test_chain(dir.path())?;
            let server = hep_tls_server_config(Some(&cert), Some(&key))
                .map_err(|e| format!("server config: {e:?}"))?;
            let agreed = handshake(server, sender_config(&ca)?)?;
            assert_eq!(
                agreed.server,
                Some(HYBRID),
                "the listener's group: {agreed:?}"
            );
            assert_eq!(
                agreed.client,
                Some(HYBRID),
                "the sender's group: {agreed:?}"
            );
            Ok(())
        }

        /// The HEP listener gives X25519MLKEM768 to a peer agent that prefers
        /// it.
        #[test]
        fn the_hep_listener_agrees_on_the_hybrid_group_with_a_peer_agent() -> Result<(), TestError>
        {
            use crate::tls_files::post_quantum::{BOTH, HYBRID, handshake, peer_provider};
            use rustls::crypto::aws_lc_rs::kx_group;
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let (ca, cert, key) = test_chain(dir.path())?;
            let server = hep_tls_server_config(Some(&cert), Some(&key))
                .map_err(|e| format!("server config: {e:?}"))?;
            let roots = hep_tls_roots_from(Some(&ca), None, None)
                .map_err(|e| format!("agent roots: {e:#}"))?;
            let agent = std::sync::Arc::new(
                rustls::ClientConfig::builder_with_provider(peer_provider(&[
                    kx_group::X25519MLKEM768,
                    kx_group::X25519,
                ]))
                .with_protocol_versions(BOTH)
                .map_err(|e| format!("agent versions: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth(),
            );
            let agreed = handshake(server, agent)?;
            assert_eq!(
                agreed.server,
                Some(HYBRID),
                "the listener's group: {agreed:?}"
            );
            Ok(())
        }

        /// The HEP sender meets a collector without the hybrid group (a
        /// heplify-server built with an older Go, say) on X25519.
        #[test]
        fn the_hep_sender_meets_a_classical_collector_on_x25519() -> Result<(), TestError> {
            use crate::tls_files::post_quantum::handshake;
            use rustls::crypto::aws_lc_rs::kx_group;
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let (ca, cert, key) = test_chain(dir.path())?;
            let collector = peer_collector(
                &cert,
                &key,
                &[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            )?;
            let agreed = handshake(collector, sender_config(&ca)?)?;
            assert_eq!(
                agreed.client,
                Some(rustls::NamedGroup::X25519),
                "the sender's group: {agreed:?}"
            );
            Ok(())
        }

        /// The HEP sender gets X25519MLKEM768 from a collector that has it,
        /// whatever the collector's own order.
        #[test]
        fn the_hep_sender_agrees_on_the_hybrid_group_with_a_peer_collector() -> Result<(), TestError>
        {
            use crate::tls_files::post_quantum::{HYBRID, handshake};
            use rustls::crypto::aws_lc_rs::kx_group;
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let (ca, cert, key) = test_chain(dir.path())?;
            let collector =
                peer_collector(&cert, &key, &[kx_group::X25519, kx_group::X25519MLKEM768])?;
            let agreed = handshake(collector, sender_config(&ca)?)?;
            assert_eq!(
                agreed.client,
                Some(HYBRID),
                "the sender's group: {agreed:?}"
            );
            Ok(())
        }

        /// A collector that answers the hybrid group with a share of the
        /// wrong length is refused by the sender.
        #[test]
        fn the_hep_sender_refuses_a_short_hybrid_share() -> Result<(), TestError> {
            use crate::tls_files::post_quantum::{SHORT_HYBRID, handshake};
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let (ca, cert, key) = test_chain(dir.path())?;
            let collector = peer_collector(&cert, &key, &[&SHORT_HYBRID])?;
            let refused = handshake(collector, sender_config(&ca)?);
            assert!(
                refused.as_ref().is_err_and(|e| e.starts_with("client:")),
                "the sender must refuse a 32-byte X25519MLKEM768 share: {refused:?}"
            );
            Ok(())
        }

        /// A read timeout that ticks while the peer is still composing its
        /// ClientHello is not the end of the handshake.
        #[test]
        fn a_handshake_round_that_times_out_waiting_for_the_peer_goes_on() -> Result<(), TestError>
        {
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let (_ca, cert, key) = test_chain(dir.path())?;
            let server_cfg = hep_tls_server_config(Some(&cert), Some(&key))
                .map_err(|e| format!("server config: {e:?}"))?;
            let mut server = rustls::ServerConnection::new(server_cfg)
                .map_err(|e| format!("server session: {e:?}"))?;
            let mut io = SentThenGone {
                inbound: std::io::Cursor::new(Vec::new()),
            };
            assert!(tls_handshake_step(&mut server, &mut io, PEER));
            Ok(())
        }

        /// The bind policy is asked before any socket is touched, on every
        /// transport: an unguarded routable address fails the preflight.
        #[test]
        fn the_preflight_refuses_an_unguarded_routable_bind() -> Result<(), TestError> {
            let err = hep_listener_preflight("0.0.0.0:9060", &opts(&[], None))
                .err()
                .ok_or("an unguarded routable bind must be refused")?;
            assert_eq!(
                format!("{err:#}"),
                enforce_hep_bind_policy("0.0.0.0:9060", false, 0)
                    .err()
                    .ok_or("the same refusal")?,
                "the preflight reports the policy's own reason"
            );
            assert!(matches!(
                hep_listener_preflight("0.0.0.0:9060", &opts(&[], Some("k"))),
                Ok(None)
            ));
            Ok(())
        }

        /// Whoever awaits readiness hears the failure, in full, and the caller
        /// gets the same error back.
        #[test]
        fn a_startup_failure_reaches_whoever_awaits_readiness() -> Result<(), TestError> {
            let (tx, rx) = crossbeam_channel::bounded(1);
            let e = anyhow::anyhow!("inner cause").context("outer step");
            let r: Result<()> = startup_failed(Some(tx), e);
            assert_eq!(
                rx.try_recv()
                    .map_err(|e| format!("readiness must be reported: {e:?}"))?,
                Err("outer step: inner cause".to_string())
            );
            assert_eq!(
                format!("{:#}", r.err().ok_or("the error comes back")?),
                "outer step: inner cause"
            );
            Ok(())
        }

        /// The datagram socket gets the read timeout the receive loop relies on
        /// to poll for shutdown and its limits; without it a quiet socket would
        /// block the listener for good.
        #[test]
        fn the_datagram_socket_polls_on_a_read_timeout() -> Result<(), TestError> {
            let u = UdpSocket::bind("127.0.0.1:0")
                .map_err(|e| format!("bind a loopback port: {e:?}"))?;
            let socket = bind_hep_udp("127.0.0.1:0", HepSocketSource::Udp(u))
                .map_err(|e| format!("bind: {e:?}"))?;
            assert_eq!(
                socket
                    .read_timeout()
                    .map_err(|e| format!("read timeout: {e:?}"))?,
                Some(Duration::from_millis(100))
            );
            Ok(())
        }

        /// A datagram listener whose time is up reads what its socket already
        /// holds before it ends.
        #[cfg(target_os = "linux")]
        #[test]
        fn a_stopped_datagram_listener_reads_what_it_already_holds() -> Result<(), TestError> {
            let u = UdpSocket::bind("127.0.0.1:0")?;
            let to = u.local_addr()?;
            let sender = UdpSocket::bind("127.0.0.1:0")?;
            for _ in 0..5 {
                sender.send_to(b"not HEP, and counted all the same", to)?;
            }
            let config = CaptureConfig {
                duration: Some(Duration::ZERO),
                ..Default::default()
            };
            let (tx, _rx) = crate::capture::channel::packet_channel(16);
            let mut ended = None;
            let logs = crate::test_utils::capture_logs(tracing::Level::INFO, || {
                ended = Some(serve_hep(
                    "127.0.0.1:0",
                    HepSocketSource::Udp(u),
                    &config,
                    tx,
                    &opts(&[], None),
                    None,
                    HEP_TLS_HANDSHAKE_TIMEOUT,
                ));
            });
            ended.ok_or("the listener ran")??;
            assert!(
                logs.contains(&listener_finished_line(&to.to_string(), 5)),
                "all five datagrams were read: {logs}"
            );
            Ok(())
        }

        /// A packet that ended a silence says so on its way to the pipeline.
        #[test]
        fn a_packet_that_ends_a_silence_reports_the_resumption() -> Result<(), TestError> {
            let (tx, _rx) = crate::capture::channel::packet_channel(16);
            let logs = crate::test_utils::capture_logs(tracing::Level::INFO, || {
                let flow = forward_received(
                    Received {
                        packet: None,
                        resumed_after: Some(Duration::from_secs(31)),
                        sender_resumed: None,
                    },
                    "127.0.0.1:9060",
                    &tx,
                );
                assert!(
                    flow.is_continue(),
                    "a refused packet does not stop the listener"
                );
            });
            assert!(
                logs.contains("HEP listener on 127.0.0.1:9060: traffic resumed after 31s idle"),
                "{logs}"
            );
            Ok(())
        }
    }
}

/// Closing a test's sockets so that the peer sees the close at once, for the
/// two test modules below.
///
/// Dropping a socket closes this process's descriptor, not the socket. A
/// child process that another test is starting holds a copy of every
/// descriptor this process has open until it executes its program, and
/// through that copy a dropped listener keeps listening and a dropped
/// connection stays open. `shutdown` acts on the socket whatever refers to
/// it. `tests/support/socket_close.rs` states the same rule for the
/// integration tests, which cannot reach this module.
#[cfg(test)]
mod test_sockets {
    /// Close `stream` in both directions now, then drop it.
    pub(super) fn close_stream_now(stream: std::net::TcpStream) {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        drop(stream);
    }

    /// Stop `listener` listening now (Linux; elsewhere the call is refused
    /// and only the drop happens), then drop it.
    pub(super) fn close_listener_now(listener: std::net::TcpListener) {
        let _ = socket2::SockRef::from(&listener).shutdown(std::net::Shutdown::Both);
        drop(listener);
    }

    /// **A connection and a listener closed here are closed while a child
    /// process still holds copies of them.** `try_clone` makes the copies, as
    /// a child being started holds them, so the window is open on every run.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_close_reaches_the_peer_while_a_child_holds_a_copy()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let mut client = std::net::TcpStream::connect(addr)?;
        let (server, _) = listener.accept()?;
        let child_copy = (listener.try_clone()?, server.try_clone()?);
        close_stream_now(server);
        close_listener_now(listener);
        client.set_read_timeout(Some(super::delivery_tests::MUST_HAPPEN))?;
        let mut byte = [0u8; 1];
        let read = client
            .read(&mut byte)
            .map_err(|e| format!("the client never saw the close: {e}"))?;
        assert_eq!(read, 0, "the close is an end of stream");
        let probe = std::net::TcpStream::connect(addr);
        assert!(
            matches!(&probe, Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused),
            "a closed listener must refuse a dial: {probe:?}"
        );
        drop(child_copy);
        Ok(())
    }
}

/// The `--hep-send` delivery path against real sockets: a collector that
/// reads nothing, one that goes away and comes back, and one that closes its
/// connection. The queue's own rules (order, bound,
/// stop) are pinned against a scripted link in `capture::hep_delivery`; these
/// pin that the transports feed it the failures it is built for.
#[cfg(test)]
mod delivery_tests {
    use super::*;
    use crate::capture::hep_export::HepExportSnapshot;
    use std::sync::mpsc;

    type TestError = Box<dyn std::error::Error>;

    /// How long a test waits for something that must happen before calling
    /// it a failure. A hang detector, not a speed claim: every wait polls a
    /// condition and returns the moment it holds.
    pub(super) const MUST_HAPPEN: Duration = Duration::from_secs(60);

    /// A SIP-shaped HEP payload carrying its number, so order is checkable.
    fn numbered(i: usize) -> Vec<u8> {
        format!("OPTIONS sip:{i:06}@b SIP/2.0\r\nCSeq: {i} OPTIONS\r\n\r\n").into_bytes()
    }

    /// The number [`numbered`] put in a payload.
    fn number_of(payload: &[u8]) -> Result<usize, TestError> {
        let digits = payload.get(12..18).ok_or("a numbered payload")?;
        Ok(std::str::from_utf8(digits)?.parse()?)
    }

    /// The endpoint every test packet claims.
    fn endpoint() -> HepEndpoint {
        HepEndpoint {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 5060,
            dst_port: 5060,
            transport: TransportProto::Udp,
        }
    }

    /// Offer packet `body` to `sender`, as the capture loop does.
    fn offer(sender: &HepSender, body: &[u8]) -> Result<(), TestError> {
        sender
            .send_payload(&endpoint(), Utc::now(), HepProtocol::Sip, body)
            .map_err(|e| format!("an offer is never refused: {e:#}").into())
    }

    /// Wait for `cond` over `sender`'s counters, or fail naming `what`.
    fn wait_for(
        sender: &HepSender,
        what: &str,
        cond: impl Fn(&HepExportSnapshot) -> bool,
    ) -> Result<(), TestError> {
        let counters = sender.counters();
        let deadline = Instant::now() + MUST_HAPPEN;
        loop {
            let snap = counters.snapshot();
            if cond(&snap) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!("never happened: {what}: {snap:?}").into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Build a TCP sender for `dest` on another thread, so a constructor
    /// that blocks fails the test on the deadline instead of hanging it.
    fn tcp_sender_within(
        dest: String,
        opts: HepSenderOpts<'static>,
    ) -> Result<HepSender, TestError> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let destination = OperatorDestination::from_cli_flag(HEP_SEND_FLAG, &dest);
            let _ = tx.send(HepSender::for_destination(&destination, opts));
        });
        rx.recv_timeout(MUST_HAPPEN)
            .map_err(|e| format!("building the sender blocked past the deadline: {e}"))?
            .map_err(|e| format!("build the sender: {e:#}").into())
    }

    /// Bring the collector on a port `hold` keeps bound up.
    fn listen(hold: socket2::Socket) -> Result<std::net::TcpListener, TestError> {
        hold.listen(128)?;
        Ok(hold.into())
    }

    /// Read `want` whole HEP packets off `conn` and return their payloads.
    fn payloads(conn: &mut std::net::TcpStream, want: usize) -> Result<Vec<Vec<u8>>, TestError> {
        use std::io::Read;
        conn.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut buf: Vec<u8> = Vec::new();
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        while out.len() < want {
            while let Some(total) =
                hep_stream_frame(&buf).map_err(|e| format!("the stream frames: {e:?}"))?
            {
                out.push(
                    parse_hep(&buf[..total])
                        .map_err(|e| format!("a whole packet: {e:?}"))?
                        .payload,
                );
                buf.drain(..total);
            }
            if out.len() >= want {
                break;
            }
            match conn.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(format!("read after {} packet(s): {e}", out.len()).into()),
            }
        }
        Ok(out)
    }

    /// Accept one connection on `listener` within the deadline.
    fn accept(listener: &std::net::TcpListener) -> Result<std::net::TcpStream, TestError> {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + MUST_HAPPEN;
        loop {
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false)?;
                    return Ok(s);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err("the sender never connected".into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("accept: {e}").into()),
            }
        }
    }

    /// **A collector that accepts the connection and reads nothing never
    /// slows the capture.** The kernel completes the handshake and buffers
    /// what arrives until the collector's receive buffer and this sender's
    /// send buffer are full -- about ten megabytes on loopback -- and then a
    /// write waits for as long as the collector does: forever. Thirty-six
    /// megabytes are offered.
    ///
    /// The control is in the counters: fewer packets than were offered can
    /// have been written, so the blackhole really did hold the writer. Every
    /// offer must still have returned. An offer that waited on the network
    /// would wait on a collector that never reads, so it could never return
    /// at all, and the deadline only turns that hang into a red result.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_collector_that_reads_nothing_never_stalls_the_packet_path() -> Result<(), TestError> {
        const OFFERED: usize = 600;
        let collector = std::net::TcpListener::bind("127.0.0.1:0")?;
        let dest = collector.local_addr()?.to_string();
        let sender = std::sync::Arc::new(tcp_sender_within(
            dest,
            HepSenderOpts {
                transport: HepTransport::Tcp,
                // Long enough that the writer is held by the collector,
                // not released by its own timeout, for the whole test.
                timeout: Duration::from_secs(600),
                ..HepSenderOpts::default()
            },
        )?);
        let body = vec![b'x'; 60_000];
        let (done_tx, done_rx) = mpsc::channel();
        let offering = std::sync::Arc::clone(&sender);
        std::thread::spawn(move || {
            let mut refused = None;
            for _ in 0..OFFERED {
                if let Err(e) = offer(&offering, &body) {
                    refused = Some(e.to_string());
                    break;
                }
            }
            let _ = done_tx.send(refused);
        });
        let refused = done_rx
            .recv_timeout(MUST_HAPPEN)
            .map_err(|_| "the packet path stalled behind a collector that reads nothing")?;
        assert_eq!(refused, None, "an offer was refused");
        let snap = sender.counters().snapshot();
        assert!(
            (snap.sent as usize) < OFFERED,
            "control: the collector never held the writer, so nothing was tested: {snap:?}"
        );
        assert_eq!(snap.queued as usize, OFFERED, "{snap:?}");
        drop(collector);
        Ok(())
    }

    /// A TCP socket with `SO_REUSEPORT`, so a second one can hold the
    /// collector's port bound while the first still listens.
    fn reuse_port_socket() -> Result<socket2::Socket, TestError> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
        socket.set_reuse_port(true)?;
        Ok(socket)
    }

    /// **A TCP collector that goes away gets the whole feed once it listens
    /// again**: the sender holds what is offered while the collector is down,
    /// and replays it in order with every packet counted as replayed.
    ///
    /// The collector's port is held bound and not listening for the whole
    /// outage, so every redial is refused on the spot and no parallel test can
    /// take the number in between.
    #[test]
    fn a_tcp_collector_that_goes_away_gets_every_packet_once_it_listens_again()
    -> Result<(), TestError> {
        const N: usize = 50;
        let listening = reuse_port_socket()?;
        listening.bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
        listening.listen(16)?;
        let collector = std::net::TcpListener::from(listening);
        let addr = collector.local_addr()?;
        let sender = tcp_sender_within(
            addr.to_string(),
            HepSenderOpts {
                capture_id: 9,
                transport: HepTransport::Tcp,
                ..HepSenderOpts::default()
            },
        )?;
        let first = accept(&collector)?;
        let hold = reuse_port_socket()?;
        hold.bind(&addr.into())?;
        super::test_sockets::close_stream_now(first);
        super::test_sockets::close_listener_now(collector);

        for i in 0..N {
            offer(&sender, &numbered(i))?;
        }
        wait_for(&sender, "a failed attempt during the outage", |s| {
            s.failed() > 0
        })?;
        let collector = listen(hold)?;
        let mut conn = accept(&collector)?;
        let mut got = Vec::new();
        for p in payloads(&mut conn, N)? {
            got.push(number_of(&p)?);
        }
        assert_eq!(got, (0..N).collect::<Vec<_>>(), "every packet, in order");
        wait_for(&sender, "every packet counted replayed", |s| {
            s.replayed == N as u64
        })?;
        let snap = sender.counters().snapshot();
        assert_eq!(
            (snap.sent, snap.dropped_total(), snap.reconnects),
            (N as u64, 0, 1)
        );
        Ok(())
    }

    /// **A collector that closes its connection is noticed before the next
    /// write**, so a collector stopped and restarted loses nothing. Without
    /// the check, a write into the closed connection succeeds locally and the
    /// packet is gone when the collector's RST comes back.
    #[test]
    fn a_connection_the_collector_closed_is_noticed_without_writing() -> Result<(), TestError> {
        let collector = std::net::TcpListener::bind("127.0.0.1:0")?;
        let client = std::net::TcpStream::connect(collector.local_addr()?)?;
        let (server, _) = collector.accept()?;
        assert!(
            !peer_closed(&client),
            "a quiet live connection is not closed"
        );
        {
            use std::io::Write;
            let mut s = &server;
            s.write_all(b"ticket")?;
        }
        let deadline = Instant::now() + MUST_HAPPEN;
        // Data waiting to be read is not a close, and is not consumed.
        let mut peek = [0u8; 6];
        while client.peek(&mut peek).unwrap_or(0) < 6 {
            assert!(Instant::now() < deadline, "the data never arrived");
        }
        assert!(!peer_closed(&client), "pending data is not a close");
        super::test_sockets::close_stream_now(server);
        // The FIN follows the data; the check must see it once it lands.
        let mut buf = [0u8; 6];
        {
            use std::io::Read;
            (&client).read_exact(&mut buf)?;
        }
        while !peer_closed(&client) {
            assert!(
                Instant::now() < deadline,
                "a connection the collector closed was never reported closed"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
}

/// How a stream listener dates a stop (HEP-ACCEPT-DRAIN-STOP-TIMED-BEFORE-IT-WAS-SEEN).
///
/// A clock the test moves stands in for `Instant::now`, and a limit check
/// that moves it forward stands in for a listener frozen while it reads its
/// limits: stopped by SIGSTOP or job control, or not scheduled on a loaded
/// host. On 2026-11-15 main's ThreadSanitizer job reported none of 300
/// messages on a connection waiting at a `--duration` stop: the accept loop
/// dated the stop by a clock reading taken before its limit check, so a
/// freeze between the two used up the drain budget before the stop was seen,
/// and the loop ended without one accept. A running listener cannot be
/// frozen at that instant on purpose, so these tests drive the decision the
/// loop and the handshake make at every pass.
#[cfg(test)]
mod stop_dating_tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// The budget the listener uses.
    const BUDGET: Duration = HEP_STREAM_DRAIN_BUDGET;

    /// A `--duration` stop, the one that finishes what was already sent.
    const DURATION_STOP: ListenerStop = ListenerStop::Duration(Duration::from_secs(3));

    /// A `--count` stop.
    const COUNT_STOP: ListenerStop = ListenerStop::Count(10);

    /// The freeze of the failing CI run: its test held sipnab stopped 4 s.
    const FREEZE: Duration = Duration::from_secs(4);

    /// The time between two passes of a listener that is not frozen.
    const STEP: Duration = Duration::from_millis(1);

    /// A clock the test moves, counting how often it is read.
    struct TestClock {
        /// The time the clock started at.
        t0: Instant,
        /// The time it reads now.
        now: Cell<Instant>,
        /// How many times it has been read.
        reads: Cell<u32>,
    }

    impl TestClock {
        fn new() -> Self {
            let t0 = Instant::now();
            Self {
                t0,
                now: Cell::new(t0),
                reads: Cell::new(0),
            }
        }

        fn read(&self) -> Instant {
            self.reads.set(self.reads.get() + 1);
            self.now.get()
        }

        fn advance(&self, by: Duration) {
            self.now.set(self.now.get() + by);
        }

        /// A handshake deadline no test reaches unless it means to.
        fn far_off(&self) -> Instant {
            self.t0 + Duration::from_secs(3600)
        }
    }

    /// One accept pass on `clock` whose limit check takes `freeze` and finds
    /// `found`.
    fn pass(
        stopped: &mut Option<(ListenerStop, Instant)>,
        clock: &TestClock,
        freeze: Duration,
        found: Option<ListenerStop>,
    ) -> AcceptPass {
        pass_within(stopped, clock, freeze, found, BUDGET)
    }

    /// [`pass`] with a budget of the test's choosing.
    fn pass_within(
        stopped: &mut Option<(ListenerStop, Instant)>,
        clock: &TestClock,
        freeze: Duration,
        found: Option<ListenerStop>,
        budget: Duration,
    ) -> AcceptPass {
        accept_pass(
            stopped,
            || {
                clock.advance(freeze);
                found
            },
            || clock.read(),
            budget,
        )
    }

    /// One handshake step on `clock` whose check takes `freeze` and finds
    /// `found` (the limit, and the stop flag).
    fn step(
        seen: &mut Option<Instant>,
        clock: &TestClock,
        freeze: Duration,
        found: (Option<ListenerStop>, bool),
        deadline: Instant,
    ) -> HandshakeStep {
        handshake_step(
            || {
                clock.advance(freeze);
                found
            },
            || clock.read(),
            seen,
            deadline,
            BUDGET,
        )
    }

    /// A `--duration` stop seen by a pass frozen for `freeze` inside its
    /// limit check, then one more pass `STEP` later.
    fn second_pass_after_frozen_stop(freeze: Duration) -> AcceptPass {
        let clock = TestClock::new();
        let mut stopped = None;
        let first = pass(&mut stopped, &clock, freeze, Some(DURATION_STOP));
        assert_eq!(
            first,
            AcceptPass::Stopped(DURATION_STOP),
            "the first pass sees the stop"
        );
        clock.advance(STEP);
        pass(&mut stopped, &clock, Duration::ZERO, None)
    }

    // The shared rule.

    /// Success: what the check found is handed back.
    #[test]
    fn the_rule_hands_back_what_the_check_found() {
        let clock = TestClock::new();
        let (found, _) = checked_then_dated(|| Some(DURATION_STOP), || clock.read());
        assert_eq!(found, Some(DURATION_STOP), "the check's answer");
    }

    /// Success: with no freeze the time is the clock's.
    #[test]
    fn the_rule_dates_an_unfrozen_check_by_the_clock() {
        let clock = TestClock::new();
        let (_, at) = checked_then_dated(|| (), || clock.read());
        assert_eq!(at, clock.t0, "the time the clock reads");
    }

    /// Success: a check frozen 4 s is dated after the freeze.
    #[test]
    fn the_rule_dates_a_frozen_check_after_the_freeze() {
        let clock = TestClock::new();
        let (_, at) = checked_then_dated(|| clock.advance(FREEZE), || clock.read());
        assert_eq!(
            at,
            clock.t0 + FREEZE,
            "a check frozen 4 s is dated when it returned, not when it began"
        );
    }

    /// Edge: the check runs before the clock is read.
    #[test]
    fn the_rule_runs_the_check_before_it_reads_the_clock() {
        let order = RefCell::new(Vec::new());
        let _ = checked_then_dated(
            || order.borrow_mut().push("check"),
            || {
                order.borrow_mut().push("clock");
                Instant::now()
            },
        );
        assert_eq!(
            *order.borrow(),
            ["check", "clock"],
            "the limits are read first, then the clock"
        );
    }

    /// Edge: the clock is read once.
    #[test]
    fn the_rule_reads_the_clock_once() {
        let clock = TestClock::new();
        let _ = checked_then_dated(|| (), || clock.read());
        assert_eq!(clock.reads.get(), 1, "one clock reading per check");
    }

    /// Edge: a day-long freeze is dated a day later.
    #[test]
    fn the_rule_dates_a_day_long_freeze_a_day_later() {
        let clock = TestClock::new();
        let day = Duration::from_secs(86_400);
        let (_, at) = checked_then_dated(|| clock.advance(day), || clock.read());
        assert_eq!(at, clock.t0 + day, "dated when the check returned");
    }

    // The accept loop: the backlog is taken.

    /// Success: the CI run's case. A pass frozen 4 s while it reads its
    /// limits sees the `--duration` stop, and the next pass takes the
    /// connection waiting in the backlog.
    #[test]
    fn a_pass_frozen_4_s_in_its_limit_check_still_takes_the_backlog() {
        assert_eq!(
            second_pass_after_frozen_stop(FREEZE),
            AcceptPass::Drain,
            "a stop seen after a 4 s freeze leaves its whole budget for the backlog"
        );
    }

    /// Success: a freeze as long as the budget.
    #[test]
    fn a_pass_frozen_as_long_as_the_budget_still_takes_the_backlog() {
        assert_eq!(
            second_pass_after_frozen_stop(BUDGET),
            AcceptPass::Drain,
            "a freeze of exactly the budget"
        );
    }

    /// Success: a freeze half again as long as the budget.
    #[test]
    fn a_pass_frozen_past_the_budget_still_takes_the_backlog() {
        assert_eq!(
            second_pass_after_frozen_stop(BUDGET + BUDGET / 2),
            AcceptPass::Drain,
            "a freeze of 1.5 budgets"
        );
    }

    /// Success: a freeze of a minute.
    #[test]
    fn a_pass_frozen_a_minute_still_takes_the_backlog() {
        assert_eq!(
            second_pass_after_frozen_stop(Duration::from_secs(60)),
            AcceptPass::Drain,
            "a freeze of 60 s"
        );
    }

    /// Success: a freeze shorter than the budget.
    #[test]
    fn a_pass_frozen_less_than_the_budget_takes_the_backlog() {
        assert_eq!(
            second_pass_after_frozen_stop(BUDGET / 2),
            AcceptPass::Drain,
            "a freeze of half the budget"
        );
    }

    /// Success: no freeze at all.
    #[test]
    fn an_unfrozen_pass_takes_the_backlog() {
        assert_eq!(
            second_pass_after_frozen_stop(Duration::ZERO),
            AcceptPass::Drain,
            "no freeze"
        );
    }

    /// Success: the stop is recorded at the time the check returned.
    #[test]
    fn the_stop_is_recorded_when_the_frozen_check_returned() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        assert_eq!(
            stopped,
            Some((DURATION_STOP, clock.t0 + FREEZE)),
            "the stop and the time it was seen"
        );
    }

    /// Success: a pass that finds no limit serves, dated after its check.
    #[test]
    fn a_pass_with_no_limit_serves_at_the_time_its_check_returned() {
        let clock = TestClock::new();
        let mut stopped = None;
        assert_eq!(
            pass(&mut stopped, &clock, FREEZE, None),
            AcceptPass::Serve(clock.t0 + FREEZE),
            "the roster is swept at the time the check returned"
        );
    }

    /// Success: half way through the budget the backlog is still taken.
    #[test]
    fn half_way_through_the_budget_the_backlog_is_taken() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        clock.advance(BUDGET / 2);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::Drain,
            "half the budget after the stop was seen"
        );
    }

    /// Success: one millisecond before the budget ends.
    #[test]
    fn just_before_the_budget_ends_the_backlog_is_taken() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        clock.advance(BUDGET - STEP);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::Drain,
            "one millisecond before the budget ends"
        );
    }

    /// Success: the pass that sees the stop says which stop it was.
    #[test]
    fn the_pass_that_sees_a_stop_names_it() {
        let clock = TestClock::new();
        let mut stopped = None;
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, Some(COUNT_STOP)),
            AcceptPass::Stopped(COUNT_STOP),
            "the stop is handed back to be logged"
        );
    }

    /// Success: several passes in a row take the backlog within the budget.
    #[test]
    fn every_pass_within_the_budget_takes_the_backlog() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        for n in 0..5 {
            clock.advance(BUDGET / 10);
            assert_eq!(
                pass(&mut stopped, &clock, Duration::ZERO, None),
                AcceptPass::Drain,
                "pass {n} within the budget"
            );
        }
    }

    /// Success: a drain pass leaves the recorded stop as it was.
    #[test]
    fn a_drain_pass_keeps_the_recorded_stop() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        let recorded = stopped;
        clock.advance(STEP);
        let _ = pass(&mut stopped, &clock, Duration::ZERO, None);
        assert_eq!(stopped, recorded, "the stop is recorded once");
    }

    // The accept loop: the loop ends.

    /// Failure: at the end of the budget the loop ends.
    #[test]
    fn at_the_end_of_the_budget_the_loop_ends() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        clock.advance(BUDGET);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "the budget counts from when the stop was seen and ends"
        );
    }

    /// Failure: long after the budget the loop ends.
    #[test]
    fn long_after_the_budget_the_loop_ends() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, Duration::ZERO, Some(DURATION_STOP));
        clock.advance(10 * BUDGET);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "ten budgets after the stop"
        );
    }

    /// Failure: a freeze after the stop was seen still uses up the budget.
    #[test]
    fn a_freeze_after_the_stop_was_seen_uses_up_the_budget() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, Duration::ZERO, Some(DURATION_STOP));
        clock.advance(FREEZE);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "the budget is time after the stop, frozen or not"
        );
    }

    /// Failure: a `--count` stop takes no backlog.
    #[test]
    fn a_count_stop_ends_the_loop_at_the_next_pass() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, Duration::ZERO, Some(COUNT_STOP));
        clock.advance(STEP);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "a count stop has every packet it asked for"
        );
    }

    /// Failure: a signal stop takes no backlog.
    #[test]
    fn a_signal_stop_ends_the_loop_at_the_next_pass() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(
            &mut stopped,
            &clock,
            Duration::ZERO,
            Some(ListenerStop::Shutdown),
        );
        clock.advance(STEP);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "a signal stops at once"
        );
    }

    /// Failure: a `--count` stop seen after a freeze still takes no backlog.
    #[test]
    fn a_frozen_count_stop_still_ends_the_loop() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(COUNT_STOP));
        clock.advance(STEP);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "the freeze does not change what a count stop keeps"
        );
    }

    /// Failure: a signal stop seen after a freeze still takes no backlog.
    #[test]
    fn a_frozen_signal_stop_still_ends_the_loop() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(ListenerStop::Shutdown));
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "the freeze does not change what a signal stop keeps"
        );
    }

    /// Failure: a zero budget takes no backlog.
    #[test]
    fn a_zero_budget_ends_the_loop_at_the_next_pass() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass_within(
            &mut stopped,
            &clock,
            FREEZE,
            Some(DURATION_STOP),
            Duration::ZERO,
        );
        assert_eq!(
            pass_within(&mut stopped, &clock, Duration::ZERO, None, Duration::ZERO),
            AcceptPass::End,
            "no budget, no backlog"
        );
    }

    /// Failure: after a stop the limits are not read again.
    #[test]
    fn after_a_stop_the_limits_are_not_read_again() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, Duration::ZERO, Some(DURATION_STOP));
        let checks = Cell::new(0);
        let _ = accept_pass(
            &mut stopped,
            || {
                checks.set(checks.get() + 1);
                None
            },
            || clock.read(),
            BUDGET,
        );
        assert_eq!(checks.get(), 0, "a stopped loop does not ask the limits");
    }

    /// Failure: a stop is reported to be logged only once.
    #[test]
    fn a_stop_is_handed_back_to_be_logged_once() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, Duration::ZERO, Some(DURATION_STOP));
        assert_ne!(
            pass(&mut stopped, &clock, Duration::ZERO, Some(DURATION_STOP)),
            AcceptPass::Stopped(DURATION_STOP),
            "the second pass does not see the stop again"
        );
    }

    /// Failure: an ended loop leaves the recorded stop as it was.
    #[test]
    fn an_ended_loop_keeps_the_recorded_stop() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, Duration::ZERO, Some(COUNT_STOP));
        let recorded = stopped;
        let _ = pass(&mut stopped, &clock, Duration::ZERO, None);
        assert_eq!(stopped, recorded, "ending does not change the record");
    }

    /// Failure: a stop the caller recorded long ago ends the loop.
    #[test]
    fn a_stop_recorded_long_ago_ends_the_loop() {
        let clock = TestClock::new();
        let mut stopped = Some((DURATION_STOP, clock.t0));
        clock.advance(FREEZE);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "the rule dates new stops; an old record is not moved"
        );
    }

    // The accept loop: edges.

    /// Edge: a check that finds nothing after a freeze leaves no stop.
    #[test]
    fn a_frozen_pass_with_no_limit_records_no_stop() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, None);
        assert_eq!(stopped, None, "no limit, no stop");
    }

    /// Edge: a pass before a stop reads the clock once.
    #[test]
    fn a_pass_before_a_stop_reads_the_clock_once() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, Duration::ZERO, None);
        assert_eq!(clock.reads.get(), 1, "one reading per pass");
    }

    /// Edge: a pass after a stop reads the clock once.
    #[test]
    fn a_pass_after_a_stop_reads_the_clock_once() {
        let clock = TestClock::new();
        let mut stopped = Some((DURATION_STOP, clock.t0));
        let _ = pass(&mut stopped, &clock, Duration::ZERO, None);
        assert_eq!(clock.reads.get(), 1, "one reading per pass");
    }

    /// Edge: the pass reads its limits before the clock.
    #[test]
    fn a_pass_reads_its_limits_before_the_clock() {
        let order = RefCell::new(Vec::new());
        let mut stopped = None;
        let _ = accept_pass(
            &mut stopped,
            || {
                order.borrow_mut().push("limit");
                None
            },
            || {
                order.borrow_mut().push("clock");
                Instant::now()
            },
            BUDGET,
        );
        assert_eq!(
            *order.borrow(),
            ["limit", "clock"],
            "limits, then the clock"
        );
    }

    /// Edge: the next pass at the very time of the stop takes the backlog.
    #[test]
    fn a_pass_at_the_time_of_the_stop_takes_the_backlog() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::Drain,
            "no time has passed since the stop was seen"
        );
    }

    /// Edge: the largest budget there is.
    #[test]
    fn the_largest_budget_takes_the_backlog_a_day_later() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass_within(
            &mut stopped,
            &clock,
            FREEZE,
            Some(DURATION_STOP),
            Duration::MAX,
        );
        clock.advance(Duration::from_secs(86_400));
        assert_eq!(
            pass_within(&mut stopped, &clock, Duration::ZERO, None, Duration::MAX),
            AcceptPass::Drain,
            "a budget of Duration::MAX"
        );
    }

    /// Edge: a `--duration` of zero is still a stop that drains.
    #[test]
    fn a_zero_duration_stop_takes_the_backlog() {
        let clock = TestClock::new();
        let mut stopped = None;
        let stop = ListenerStop::Duration(Duration::ZERO);
        let _ = pass(&mut stopped, &clock, FREEZE, Some(stop));
        clock.advance(STEP);
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::Drain,
            "--duration 0"
        );
    }

    /// Edge: a frozen serve pass, then a stop: the stop is dated by its own
    /// pass.
    #[test]
    fn a_stop_after_a_frozen_serve_pass_is_dated_by_its_own_pass() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, None);
        clock.advance(STEP);
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        assert_eq!(
            stopped,
            Some((DURATION_STOP, clock.t0 + FREEZE + STEP + FREEZE)),
            "dated when the second check returned"
        );
    }

    /// Edge: the budget is counted from the very instant recorded.
    #[test]
    fn the_budget_ends_exactly_one_budget_after_the_recorded_time() {
        let clock = TestClock::new();
        let mut stopped = None;
        let _ = pass(&mut stopped, &clock, FREEZE, Some(DURATION_STOP));
        clock.advance(BUDGET - Duration::from_nanos(1));
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::Drain,
            "one nanosecond before the budget ends"
        );
        clock.advance(Duration::from_nanos(1));
        assert_eq!(
            pass(&mut stopped, &clock, Duration::ZERO, None),
            AcceptPass::End,
            "the budget ends exactly one budget after the stop was seen"
        );
    }

    // The TLS handshake: it goes on.

    /// Success: a step frozen 4 s while it reads the stop goes on at the
    /// next step.
    #[test]
    fn a_handshake_step_frozen_4_s_in_its_check_goes_on_at_the_next_step() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), false), far);
        clock.advance(STEP);
        assert_eq!(
            step(
                &mut seen,
                &clock,
                Duration::ZERO,
                (Some(DURATION_STOP), false),
                far
            ),
            HandshakeStep::Go,
            "a stop seen after a 4 s freeze leaves the handshake its budget"
        );
    }

    /// Success: the step that sees the stop goes on.
    #[test]
    fn the_handshake_step_that_sees_a_duration_stop_goes_on() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        assert_eq!(
            step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), false), far),
            HandshakeStep::Go,
            "the first step at the stop"
        );
    }

    /// Success: with no stop the handshake goes on.
    #[test]
    fn a_handshake_with_no_stop_goes_on() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        assert_eq!(
            step(&mut seen, &clock, FREEZE, (None, false), far),
            HandshakeStep::Go,
            "nothing has stopped"
        );
    }

    /// Success: half way through the budget the handshake goes on.
    #[test]
    fn half_way_through_the_budget_the_handshake_goes_on() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), false), far);
        clock.advance(BUDGET / 2);
        assert_eq!(
            step(
                &mut seen,
                &clock,
                Duration::ZERO,
                (Some(DURATION_STOP), true),
                far
            ),
            HandshakeStep::Go,
            "half the budget after the stop was seen"
        );
    }

    /// Success: the stop is recorded when the frozen check returned.
    #[test]
    fn the_handshake_records_the_stop_when_the_frozen_check_returned() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), false), far);
        assert_eq!(seen, Some(clock.t0 + FREEZE), "the time the stop was seen");
    }

    /// Success: a stop flag and a `--duration` stop seen after a freeze.
    #[test]
    fn a_frozen_wind_down_at_a_duration_stop_goes_on_at_the_next_step() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), true), far);
        clock.advance(STEP);
        assert_eq!(
            step(
                &mut seen,
                &clock,
                Duration::ZERO,
                (Some(DURATION_STOP), true),
                far
            ),
            HandshakeStep::Go,
            "the accept loop has ended; the handshake keeps its budget"
        );
    }

    // The TLS handshake: it is given up.

    /// Failure: the handshake's own deadline.
    #[test]
    fn a_handshake_past_its_deadline_is_given_up() {
        let clock = TestClock::new();
        let mut seen = None;
        let deadline = clock.t0 + STEP;
        clock.advance(STEP);
        assert_eq!(
            step(&mut seen, &clock, Duration::ZERO, (None, false), deadline),
            HandshakeStep::DeadlinePassed,
            "the deadline has passed"
        );
    }

    /// Failure: a `--duration` stop at the end of the budget.
    #[test]
    fn a_handshake_at_the_end_of_the_budget_is_given_up() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), false), far);
        clock.advance(BUDGET);
        assert_eq!(
            step(
                &mut seen,
                &clock,
                Duration::ZERO,
                (Some(DURATION_STOP), true),
                far
            ),
            HandshakeStep::StopReached,
            "the budget counts from when the stop was seen and ends"
        );
    }

    /// Failure: a `--count` stop gives the handshake up at once.
    #[test]
    fn a_count_stop_gives_a_handshake_up_at_once() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        assert_eq!(
            step(
                &mut seen,
                &clock,
                Duration::ZERO,
                (Some(COUNT_STOP), false),
                far
            ),
            HandshakeStep::StopReached,
            "a count stop"
        );
    }

    /// Failure: a signal gives the handshake up at once.
    #[test]
    fn a_signal_stop_gives_a_handshake_up_at_once() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        assert_eq!(
            step(
                &mut seen,
                &clock,
                Duration::ZERO,
                (Some(ListenerStop::Shutdown), false),
                far
            ),
            HandshakeStep::StopReached,
            "a signal stop"
        );
    }

    /// Failure: a listener winding down with no limit reached.
    #[test]
    fn a_wind_down_with_no_limit_gives_a_handshake_up_at_once() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        assert_eq!(
            step(&mut seen, &clock, Duration::ZERO, (None, true), far),
            HandshakeStep::StopReached,
            "the pipeline has gone or accept failed"
        );
    }

    /// Failure: a check frozen past the deadline gives the handshake up.
    #[test]
    fn a_check_frozen_past_the_deadline_gives_the_handshake_up() {
        let clock = TestClock::new();
        let mut seen = None;
        let deadline = clock.t0 + BUDGET;
        assert_eq!(
            step(&mut seen, &clock, FREEZE, (None, false), deadline),
            HandshakeStep::DeadlinePassed,
            "the deadline passed while the check was frozen"
        );
    }

    /// Failure: a freeze after the stop was seen uses up the budget.
    #[test]
    fn a_freeze_after_the_handshake_saw_the_stop_uses_up_the_budget() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(
            &mut seen,
            &clock,
            Duration::ZERO,
            (Some(DURATION_STOP), false),
            far,
        );
        assert_eq!(
            step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), false), far),
            HandshakeStep::StopReached,
            "the budget is time after the stop, frozen or not"
        );
    }

    // The TLS handshake: edges.

    /// Edge: the first stop seen is kept.
    #[test]
    fn the_handshake_keeps_the_first_time_it_saw_the_stop() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), false), far);
        clock.advance(STEP);
        let _ = step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), true), far);
        assert_eq!(seen, Some(clock.t0 + FREEZE), "the first sighting stands");
    }

    /// Edge: no stop, nothing recorded.
    #[test]
    fn a_handshake_with_no_stop_records_none() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (None, false), far);
        assert_eq!(seen, None, "nothing stopped");
    }

    /// Edge: the deadline itself gives the handshake up.
    #[test]
    fn a_handshake_at_its_deadline_is_given_up() {
        let clock = TestClock::new();
        let mut seen = None;
        let deadline = clock.t0;
        assert_eq!(
            step(&mut seen, &clock, Duration::ZERO, (None, false), deadline),
            HandshakeStep::DeadlinePassed,
            "now equals the deadline"
        );
    }

    /// Edge: a deadline and a stop together are named as the deadline.
    #[test]
    fn a_deadline_and_a_stop_together_name_the_deadline() {
        let clock = TestClock::new();
        let mut seen = None;
        let deadline = clock.t0;
        assert_eq!(
            step(
                &mut seen,
                &clock,
                Duration::ZERO,
                (Some(COUNT_STOP), true),
                deadline
            ),
            HandshakeStep::DeadlinePassed,
            "the deadline is named first"
        );
    }

    /// Edge: the step reads the stop before the clock.
    #[test]
    fn a_handshake_step_reads_the_stop_before_the_clock() {
        let order = RefCell::new(Vec::new());
        let mut seen = None;
        let now = Instant::now();
        let _ = handshake_step(
            || {
                order.borrow_mut().push("check");
                (None, false)
            },
            || {
                order.borrow_mut().push("clock");
                now
            },
            &mut seen,
            now + Duration::from_secs(3600),
            BUDGET,
        );
        assert_eq!(
            *order.borrow(),
            ["check", "clock"],
            "the stop, then the clock"
        );
    }

    /// Edge: a frozen wind-down alone is recorded after the freeze.
    #[test]
    fn a_frozen_wind_down_is_recorded_after_the_freeze() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (None, true), far);
        assert_eq!(seen, Some(clock.t0 + FREEZE), "the time the flag was seen");
    }

    /// Edge: one clock reading per handshake step.
    #[test]
    fn a_handshake_step_reads_the_clock_once() {
        let clock = TestClock::new();
        let mut seen = None;
        let far = clock.far_off();
        let _ = step(&mut seen, &clock, FREEZE, (Some(DURATION_STOP), true), far);
        assert_eq!(clock.reads.get(), 1, "one reading per step");
    }
}
