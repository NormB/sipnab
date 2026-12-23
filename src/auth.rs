// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! HMAC self-describing bearer tokens with expiry, rotation, and revocation.
//!
//! Shared between the REST API (`output::api`) and the HTTP MCP transport
//! (`mcp::transport`). Compiles whenever either the `api` or `mcp` feature is
//! enabled.
//!
//! # Token format
//!
//! `s2.<b64url(payload)>.<b64url(sig)>`
//!
//! - `payload` = compact JSON `{"id":"<jti>","exp":<unix_seconds>,"aud":"<api|mcp>"}`
//!   (no spaces).
//! - `sig` = HMAC-SHA256(signing_key, ASCII of `"s2." + b64url(payload)`).
//! - `b64url` is base64 URL-safe with NO padding.
//!
//! # Audience binding
//!
//! `aud` names the surface the token was minted for. A REST API token is
//! rejected by HTTP MCP and vice versa, so configuring the *same* signing key
//! on both surfaces — an easy mistake, since they are separate flags reading
//! separate env vars — can no longer silently grant cross-surface access.
//! The version prefix is part of the signed input, so an `s2` token cannot be
//! downgraded to `s1` to shed its binding.
//!
//! # Verification (stateless)
//!
//! Verification splits on `.`, requires the `s2` version, b64url-decodes the
//! payload and signature, recomputes the HMAC over `"s2." + payload_b64`, and
//! compares it to the presented signature in **constant time**. It then parses
//! the payload, requiring the audience to match, `exp > now`, and that `id` is
//! not in the revocation denylist. Any parse/format error rejects (fail
//! closed); attacker input never panics.
//!
//! The audience check is unconditional — there is no accepted token version
//! that skips it.
//!
//! # Backward compatibility
//!
//! The pre-`aud` `s1` format is **no longer accepted**. It carried no audience,
//! so an `s1` token authenticated against both surfaces; honoring it would have
//! left the binding above best-effort rather than absolute. An `s1.` value now
//! falls through to the static-secret path and is compared as an opaque string,
//! which a real minted token will never match — so it is simply rejected.
//! Re-mint with `--mint-token`.
//!
//! If the presented value is not a parseable `s2.` token, the verifier falls
//! back to a constant-time comparison against the configured static secret(s).
//! Static secrets have no expiry and no audience.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// HMAC-SHA256 keyed hash used to sign and verify token payloads.
type HmacSha256 = Hmac<Sha256>;

/// The only accepted token version. `s2` tokens carry an `aud` claim binding
/// them to one surface. The pre-`aud` `s1` format is no longer minted *or*
/// accepted: it carried no audience, so an `s1` token authenticated against
/// either surface, which is exactly the weakness `s2` exists to remove.
const VERSION: &str = "s2";

/// Audience value for REST API tokens.
pub const AUDIENCE_API: &str = "api";

/// Audience value for HTTP MCP tokens.
pub const AUDIENCE_MCP: &str = "mcp";

/// Audience value for fleet center tokens (`sipnab fleet serve`): a member's
/// `fleet-report` token and the center's readers. An instance's REST API
/// refuses it, and the center refuses an instance's REST token, even when
/// both were minted with the same key.
pub const AUDIENCE_FLEET: &str = "fleet";

/// Full access: every endpoint of the bound surface. The default for a token
/// minted without an explicit scope, and what every pre-scope token is treated
/// as — so adding this claim cannot revoke access a live token already had.
pub const SCOPE_FULL: &str = "full";

/// Scrape-only access: `GET /metrics` and nothing else.
///
/// A monitoring system needs one endpoint. Without this it had to be trusted
/// with a `full` credential, which on a TLS-decrypting capture tool reads
/// `/v1/dialogs`, `/v1/streams` and their message bodies — the call content
/// itself. That is the least-privilege split worth having; the rest of the
/// surface is one trust domain.
pub const SCOPE_METRICS: &str = "metrics";

/// Read-only access to the MCP surface: tools whose registered annotations
/// carry `read_only_hint = true`, and nothing else — no `export_capture` /
/// `export_audio`, no `shutdown_server`, no `open_capture`, no
/// `save_findings`.
///
/// A diagnostic agent needs to read dialogs and findings; before this scope
/// existed it had to be handed a `full` credential, so the token in a
/// read-only agent's config could also stop the server or point the capture
/// at a different file. Which tools the scope reaches is decided per call in
/// `mcp::server::call_tool` FROM the tool's own `read_only_hint` annotation —
/// the same annotation the client is shown — not from a second hand-kept
/// list that could drift from it.
pub const SCOPE_READ: &str = "read";

/// Everything [`SCOPE_FULL`] reaches, plus the actions that change another
/// system, such as asking TFPS to ban a source.
///
/// The one scope `full` does NOT satisfy. sipnab changes no external system by
/// default: an action needs the server to enable it for the surface
/// (`--allow-action` / `[actions]`) AND a caller holding this scope. Reading
/// must not imply acting, so a dashboard's `full` token, and a static
/// `--api-key` (which is `full`), read everything and act on nothing.
pub const SCOPE_ACTIONS: &str = "actions";

/// [`SCOPE_ACTIONS`], plus lifting a ban another caller placed.
///
/// A ban belongs to the caller that placed it, so one `actions` token cannot
/// undo another's (CWE-639 in `docs/assurance-case.md`). An operator who must
/// lift any ban, for instance one placed by a token since lost, holds this.
pub const SCOPE_ADMIN: &str = "admin";

/// Call audio as it is captured: the REST API's `/v1/calls` routes, and
/// nothing else.
///
/// The one scope no other satisfies, `actions` included. A `full` token reads
/// dialogs and findings; listening to the calls themselves is a different
/// thing to be trusted with, so a transcriber is handed this and an operator's
/// dashboard is not.
pub const SCOPE_AUDIO: &str = "audio";

/// The fleet inventory: `GET /v1/inventory` on the REST API, and
/// `GET /v1/fleet/members` on a fleet center (`sipnab fleet serve`), and
/// nothing else.
///
/// A fleet controller polls every instance it manages. Before this scope it
/// had to hold a `full` token for each, which reads `/v1/dialogs` and the
/// message bodies of every call the instance sees. The inventory carries
/// digests, versions and counters and no call content, so the credential
/// that reads it reaches nothing more. `full` reaches it too, by the rule
/// every narrow scope follows.
pub const SCOPE_INVENTORY: &str = "inventory";

/// A fleet member's heartbeats: `POST /v1/fleet/ingest` on a fleet center
/// (`sipnab fleet serve`) and nothing else.
///
/// It reads nothing: not the center's members list, not any instance's
/// inventory, dialogs or metrics. A member that is compromised can then only
/// report about itself, under its own name. And nothing but this scope
/// reaches the ingest, `full`, `actions` and `admin` included: the token's
/// id is the member's identity, the one fact about a member the center
/// verified, so only a credential minted to name a member may report as one.
pub const SCOPE_FLEET_REPORT: &str = "fleet-report";

/// Changing the fleet from its center: the write routes of a fleet center,
/// none of which exist yet. Exclusive like [`SCOPE_FLEET_REPORT`]: `admin`
/// does not reach it, and it reaches nothing else. A center refuses it unless
/// the request's verified client certificate names the token's id
/// (`--tls-bind-token-to-cert`).
pub const SCOPE_FLEET_ADMIN: &str = "fleet-admin";
/// A fleet center's drill-downs into one member: `GET /v1/fleet/drill` on
/// that member's REST API, and nothing else.
///
/// The member mints it with its own key, with the center as its id, and the
/// center holds it. It reads the calls of a window the member still holds
/// and nothing more: not the dialogs list, the inventory or the metrics. And
/// nothing but this scope reaches the drill route, `full`, `actions` and
/// `admin` included: the route reads capture files on disk at the asker's
/// bidding, and every drill-down is meant to pass through the center that
/// keeps the audit record of it.
pub const SCOPE_FLEET_DRILL: &str = "fleet-drill";

/// Whether a token holding `held` may reach something that requires `required`.
///
/// One rule for every surface. `admin` satisfies everything; `actions`
/// satisfies everything except `admin`; `full` satisfies everything except
/// `actions` and `admin`; a narrower scope satisfies only itself; and only
/// `audio` reaches `audio`, only `fleet-report` reaches `fleet-report`, and
/// only `fleet-drill` reaches `fleet-drill`. `full` stopping short of
/// `actions` is the point: reading must not imply changing another system.
#[must_use]
pub fn scope_satisfies(held: &str, required: &str) -> bool {
    if matches!(
        required,
        SCOPE_AUDIO | SCOPE_FLEET_REPORT | SCOPE_FLEET_ADMIN | SCOPE_FLEET_DRILL
    ) {
        return held == required;
    }
    match held {
        SCOPE_ADMIN => true,
        SCOPE_ACTIONS => required != SCOPE_ADMIN,
        SCOPE_FULL => required != SCOPE_ACTIONS && required != SCOPE_ADMIN,
        _ => held == required,
    }
}

/// Constant-time byte comparison for API keys and token signatures.
///
/// Re-exported from `crate::crypto` (the always-compiled home for this
/// primitive) so the API/MCP auth path and the SRTP auth-tag verifier share a
/// single hardened implementation.
pub use crate::crypto::constant_time_eq;

/// Decoded token payload: a unique id (`jti`), an absolute expiry, and — for
/// `s2` tokens — the audience the token is bound to.
#[derive(Debug, Serialize, Deserialize)]
struct Payload {
    /// Token id used for revocation (denylist).
    id: String,
    /// Expiry as Unix epoch seconds.
    exp: i64,
    /// Surface this token is valid for (`api` or `mcp`). Required: a payload
    /// without it cannot match any configured audience, so it never verifies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aud: Option<String>,
    /// What the token may reach within that surface ([`SCOPE_FULL`],
    /// [`SCOPE_METRICS`], or [`SCOPE_READ`]).
    ///
    /// Optional, and absent means [`SCOPE_FULL`] — unlike `aud`, which fails
    /// closed when missing. The asymmetry is deliberate: `aud` was introduced
    /// with a format bump (`s1` → `s2`) that stopped accepting the old tokens
    /// outright, whereas tokens minted before `scope` existed are still valid
    /// `s2` tokens in the field, and treating them as unscoped-therefore-denied
    /// would revoke live credentials on upgrade. Defaulting to `full` keeps
    /// them working exactly as they did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    /// When the token was minted, Unix epoch seconds. A revocation entry
    /// `<id> not-before=<time>` refuses the tokens of `<id>` minted before
    /// `<time>`, and a token without it. Absent in tokens minted before it
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    iat: Option<i64>,
    /// A value no other token carries: a revocation entry `jti:<value>`
    /// refuses this one token and no other token of its id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
    /// The fleet members a center's reader token reaches, as patterns
    /// ([`MemberScope`]); absent, every member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    members: Option<Vec<String>>,
}

/// What [`mint_claims`] signs.
#[derive(Debug, Clone, Copy)]
pub struct MintClaims<'a> {
    /// The token's id.
    pub id: &'a str,
    /// When it is minted, Unix epoch seconds.
    pub iat_unix: i64,
    /// When it expires, Unix epoch seconds.
    pub exp_unix: i64,
    /// Its audience.
    pub audience: &'a str,
    /// Its scope.
    pub scope: &'a str,
    /// The patterns of the fleet members it reaches ([`MemberScope`]);
    /// empty, every member, and the claim is left out.
    pub members: &'a [String],
}

/// Mint a signed token from `signing_key`, with id `id`, absolute expiry
/// `exp_unix` (Unix epoch seconds), audience `audience` — one of
/// [`AUDIENCE_API`] or [`AUDIENCE_MCP`] — and scope `scope`, one of
/// [`SCOPE_FULL`], [`SCOPE_METRICS`], or [`SCOPE_READ`].
///
/// Produces `s2.<b64url(payload)>.<b64url(sig)>`. The payload is compact JSON
/// `{"id":...,"exp":...,"aud":...}` with no spaces. The version prefix is part
/// of the signed input, so it cannot be rewritten to `s1` to shed the audience
/// binding without invalidating the signature.
///
/// The token carries the time it was minted (`iat`, now) and a `jti` no other
/// token carries, which revocation entries name ([`mint_at`]).
pub fn mint(signing_key: &[u8], id: &str, exp_unix: i64, audience: &str, scope: &str) -> String {
    mint_at(
        signing_key,
        id,
        chrono::Utc::now().timestamp(),
        exp_unix,
        audience,
        scope,
    )
}

/// [`mint`], minted at `iat_unix` (Unix epoch seconds).
///
/// The `jti` is the HMAC under `signing_key` of the id, the time in
/// nanoseconds and a count of the tokens this process minted: distinct for
/// every token, and not one another key holder can predict.
pub fn mint_at(
    signing_key: &[u8],
    id: &str,
    iat_unix: i64,
    exp_unix: i64,
    audience: &str,
    scope: &str,
) -> String {
    mint_claims(
        signing_key,
        &MintClaims {
            id,
            iat_unix,
            exp_unix,
            audience,
            scope,
            members: &[],
        },
    )
}

/// [`mint_at`] with every claim in `claims`, the `members` claim included
/// when `claims.members` holds a pattern.
pub fn mint_claims(signing_key: &[u8], claims: &MintClaims<'_>) -> String {
    static MINTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let MintClaims {
        id,
        iat_unix,
        exp_unix,
        audience,
        scope,
        members,
    } = *claims;
    let count = MINTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let seed = format!("jti\0{id}\0{nanos}\0{count}\0{}", std::process::id());
    let jti = URL_SAFE_NO_PAD.encode(
        hmac_sha256(signing_key, seed.as_bytes())
            .get(..16)
            .unwrap_or_default(),
    );
    let payload = Payload {
        id: id.to_string(),
        exp: exp_unix,
        aud: Some(audience.to_string()),
        // Emitted only when it narrows something. A `full` token stays
        // byte-identical to a pre-scope one, so the claim costs nothing on the
        // common path and its presence always means "restricted".
        scope: (scope != SCOPE_FULL).then(|| scope.to_string()),
        iat: Some(iat_unix),
        jti: Some(jti),
        members: (!members.is_empty()).then(|| members.to_vec()),
    };
    // serde_json::to_string produces compact JSON (no spaces) by default, and
    // serializing this concrete `{id: String, exp: i64}` into an in-memory
    // String is infallible: serde_json only errors on a failing Serialize impl,
    // a non-string map key, or non-UTF-8 output — none of which this type can
    // produce. Handle the Result without unwrap/expect (production forbids
    // them) by failing closed on the unreachable error path. An empty payload
    // yields a token that cannot verify; the earlier hand-built fallback
    // interpolated `id` UNESCAPED (`{"id":"<id>",...}`), so a crafted id
    // carrying a quote/backslash/control char could break the JSON — that
    // dead branch is removed rather than escaped.
    let payload_json = serde_json::to_string(&payload).unwrap_or_default();
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let signing_input = format!("{VERSION}.{payload_b64}");
    let sig = hmac_sha256(signing_key, signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    format!("{signing_input}.{sig_b64}")
}

/// The `exp` claim of a signed token, read without verifying it: for the
/// token's own holder, which has no key to verify with and needs only to
/// know when the token stops working. `None` for a static secret or a token
/// whose payload does not parse.
#[must_use]
pub fn unverified_expiry(token: &str) -> Option<i64> {
    unverified_payload(token).map(|p| p.exp)
}

/// The `id` a minted token's payload claims, read WITHOUT checking its
/// signature, expiry or revocation: for a log line about a refused request
/// only, never to admit one. `None` for a static secret or a payload that
/// does not parse.
#[must_use]
pub fn unverified_id(token: &str) -> Option<String> {
    unverified_payload(token).map(|p| p.id)
}

/// A signed token's payload, read without verifying it.
fn unverified_payload(token: &str) -> Option<Payload> {
    let mut parts = token.split('.');
    let (Some(VERSION), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let json = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice::<Payload>(&json).ok()
}

/// The scope and expiry (Unix seconds) an `s2` token claims, read without
/// its key and so not verified: for a holder that cannot verify it, such as
/// a fleet center holding a member's drill token, to refuse a token of the
/// wrong scope or too long a life before it sends it anywhere. `None` when
/// `token` is not an `s2` token.
#[must_use]
pub fn claimed_scope_and_expiry(token: &str) -> Option<(String, i64)> {
    let (payload_b64, _) = token.strip_prefix("s2.")?.split_once('.')?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let payload: Payload = serde_json::from_slice(&bytes).ok()?;
    Some((
        payload.scope.unwrap_or_else(|| SCOPE_FULL.to_string()),
        payload.exp,
    ))
}

/// Compute HMAC-SHA256 over `msg` with `key`. Never fails (HMAC accepts keys
/// of any length).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length, so `new_from_slice` cannot fail here.
    // Handle the Result without panicking (production code forbids unwrap/
    // expect); on the impossible error path return an empty MAC, which compares
    // unequal to any real signature — i.e. fails closed.
    match HmacSha256::new_from_slice(key) {
        Ok(mut mac) => {
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        Err(_) => Vec::new(),
    }
}

/// Revocation denylist backed by a text file, one entry per line:
///
/// * `<id>` refuses every token of that id;
/// * `jti:<jti>` refuses the one token that carries that `jti`;
/// * `<id> not-before=<RFC 3339 time>` refuses the tokens of that id minted
///   before the time, and those that do not say when they were minted, so a
///   member re-admitted under its old name gets a new token while a stolen
///   one stays refused.
///
/// Blank lines and `#` comments are ignored. The file is re-read whenever its
/// mtime changes (stat per check, reparse only on change), so revocation takes
/// effect without restarting the process.
///
/// A file that cannot be read keeps the list last read from it, with an error
/// logged; before any list was read, every token is refused. A revoked token
/// is never admitted because the file went away or lost its permissions.
struct RevocationList {
    /// Backing denylist file; `None` disables revocation (nothing revoked).
    path: Option<PathBuf>,
    /// Cached parsed ids plus the mtime they were loaded at, behind a mutex.
    cache: Mutex<RevocationCache>,
}

/// The entries of a revocation file ([`RevocationList`]).
#[derive(Debug, Default, PartialEq, Eq)]
struct Revoked {
    /// Ids whose every token is refused.
    ids: HashSet<String>,
    /// The `jti` values of single tokens refused.
    jtis: HashSet<String>,
    /// Per id, the time (Unix epoch seconds) before which its tokens are
    /// refused.
    not_before: std::collections::HashMap<String, i64>,
}

impl Revoked {
    /// Whether these entries refuse the token `payload`.
    fn refuses(&self, payload: &Payload) -> bool {
        self.ids.contains(&payload.id)
            || payload
                .jti
                .as_ref()
                .is_some_and(|jti| self.jtis.contains(jti))
            || self
                .not_before
                .get(&payload.id)
                .is_some_and(|&not_before| payload.iat.is_none_or(|iat| iat < not_before))
    }
}

/// Cached parse of the revocation file plus the mtime it was read at,
/// so unchanged files are not re-read on every verification.
#[derive(Default)]
struct RevocationCache {
    /// The mtime observed when the file was last looked at.
    mtime: Option<SystemTime>,
    /// Whether the file was looked at since that mtime.
    loaded: bool,
    /// The entries last read from the file; `None` until one read succeeds,
    /// and every token is refused until then.
    revoked: Option<Revoked>,
    /// The error of the last read, while the file cannot be read: logged
    /// once per error, not once per request.
    failing: Option<String>,
}

impl RevocationList {
    /// Create a revocation list backed by `path` (or `None` for no denylist).
    /// The file is not read until the first `is_revoked` call.
    fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            cache: Mutex::new(RevocationCache::default()),
        }
    }

    /// Return `true` if the token `payload` is currently revoked. Reloads the
    /// backing file when its mtime has changed since the last check, and
    /// tries again at each check while it cannot be read.
    fn is_revoked(&self, payload: &Payload) -> bool {
        let Some(ref path) = self.path else {
            return false;
        };
        let current_mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        let mut cache = self.cache.lock();
        if !cache.loaded || cache.mtime != current_mtime || cache.failing.is_some() {
            reload(&mut cache, path);
            cache.mtime = current_mtime;
            cache.loaded = true;
        }
        cache
            .revoked
            .as_ref()
            .is_none_or(|revoked| revoked.refuses(payload))
    }
}

/// Read the revocation file at `path` into `cache`: the new entries when it
/// reads, else the error, logged once per error, with the entries last read
/// kept.
fn reload(cache: &mut RevocationCache, path: &std::path::Path) {
    // Bytes, not a string: a byte that is not UTF-8 must not make the
    // file unreadable, which kept no list at all before.
    match std::fs::read(path) {
        Ok(bytes) => {
            let contents = String::from_utf8_lossy(&bytes);
            if cache.failing.take().is_some() {
                tracing::info!("the revocation file '{}' is read again", path.display());
            }
            cache.revoked = Some(parse_revocation_file(&contents, &path.display()));
        }
        Err(e) => {
            let why = e.to_string();
            if cache.failing.as_deref() != Some(why.as_str()) {
                log_unreadable(path, &why, cache.revoked.is_some());
            }
            cache.failing = Some(why);
        }
    }
}

/// Log that the revocation file at `path` cannot be read, `why`, and what
/// stays in force: the list last read when there is one (`kept`), else
/// nothing, so every token is refused.
fn log_unreadable(path: &std::path::Path, why: &str, kept: bool) {
    if kept {
        tracing::error!(
            "the revocation file '{}' cannot be read ({why}): the list last read from it stays \
             in force until it can",
            path.display()
        );
    } else {
        tracing::error!(
            "the revocation file '{}' cannot be read ({why}): every token is refused until it \
             can; create it empty to revoke nothing",
            path.display()
        );
    }
}

/// Parse a revocation file ([`RevocationList`]), ignoring blank lines and
/// lines whose first non-whitespace character is `#`. A `not-before` that
/// is not an RFC 3339 time refuses every token of its id, with a warning
/// naming `shown`, the file.
fn parse_revocation_file(contents: &str, shown: &dyn std::fmt::Display) -> Revoked {
    let mut out = Revoked::default();
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(jti) = line.strip_prefix("jti:") {
            out.jtis.insert(jti.trim().to_string());
            continue;
        }
        let mut words = line.split_whitespace();
        let id = words.next().unwrap_or_default().to_string();
        let Some(rest) = words.next() else {
            out.ids.insert(id);
            continue;
        };
        let time = rest
            .strip_prefix("not-before=")
            .filter(|_| words.next().is_none())
            .and_then(|time| chrono::DateTime::parse_from_rfc3339(time).ok());
        match time {
            Some(time) => {
                let at = time.timestamp();
                let kept = out.not_before.entry(id).or_insert(at);
                *kept = (*kept).max(at);
            }
            None => {
                tracing::warn!(
                    "the revocation file '{shown}': {line:?} is not `<id>`, `jti:<jti>` or \
                     `<id> not-before=<RFC 3339 time>`; every token of '{id}' is refused"
                );
                out.ids.insert(id);
            }
        }
    }
    out
}

/// Resolved authentication configuration for one surface (API or MCP).
#[derive(Debug, Clone, Default)]
pub struct VerifierConfig {
    /// HMAC signing keys. The first is used to mint; ALL are accepted on
    /// verify (signing-key rotation with overlap).
    pub signing_keys: Vec<Vec<u8>>,
    /// Static shared secrets (no expiry), accepted for backward compatibility.
    pub static_keys: Vec<String>,
    /// Optional path to the revocation denylist file.
    pub revoked_file: Option<PathBuf>,
    /// The surface this verifier guards ([`AUDIENCE_API`] / [`AUDIENCE_MCP`]).
    /// An `s2` token is accepted only when its `aud` matches. Left empty, no
    /// `s2` token can ever match — fail closed rather than accept anything.
    pub audience: String,
}

/// Is a surface carrying no credential source at all?
///
/// The single answer behind both `is_unconfigured` methods. It used to be two
/// bodies over parallel fields: `VerifierConfig`'s gates the MCP non-loopback
/// bind refusal, and `TokenVerifier`'s gates the REST bind refusal, the MCP
/// auth layer, and the per-request bypass in `guard()`, which returns `Ok(())`
/// for every request when this is true.
///
/// A third credential source added to one copy and not the other would allow
/// the public bind while every request still short-circuited — unauthenticated
/// REST and MCP on a non-loopback interface. This file already says, of token
/// verification, that "two parallel implementations ... is exactly the kind of
/// divergence that turns into a bypass"; the same sentence applied here and
/// nobody had noticed.
///
/// # Arguments
/// * `signing_keys` — HMAC signing keys.
/// * `static_keys` — static shared secrets.
///
/// # Returns
/// `true` when neither holds anything, so the surface must behave as it did
/// before auth existed: loopback allowed, non-loopback refused.
fn no_credentials_configured(signing_keys: &[Vec<u8>], static_keys: &[String]) -> bool {
    signing_keys.is_empty() && static_keys.is_empty()
}

impl VerifierConfig {
    /// `true` if no signing keys AND no static secrets are configured — i.e.
    /// auth is effectively unconfigured and the surface should behave as it did
    /// before this feature existed (loopback allowed, non-loopback refused).
    pub fn is_unconfigured(&self) -> bool {
        no_credentials_configured(&self.signing_keys, &self.static_keys)
    }
}

/// The fleet members a center's reader token reaches: the patterns of its
/// `members` claim, or every member when it has none.
///
/// A pattern is a member id in which `*` stands for any run of characters
/// and `?` for one: `edge-*` reaches `edge-a` and `edge-b`. A center
/// applies it on every reader route, so a token for one trust domain reads
/// none of another's members.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberScope(Option<Vec<String>>);

impl MemberScope {
    /// A scope of the patterns `patterns`; every member when there are
    /// none.
    #[must_use]
    pub fn of(patterns: Vec<String>) -> Self {
        Self((!patterns.is_empty()).then_some(patterns))
    }

    /// Whether the scope reaches every member.
    #[must_use]
    pub fn is_every(&self) -> bool {
        self.0.is_none()
    }

    /// Whether the scope reaches `member`.
    #[must_use]
    pub fn admits(&self, member: &str) -> bool {
        self.0.as_ref().is_none_or(|patterns| {
            patterns
                .iter()
                .any(|pattern| glob_matches(pattern.as_bytes(), member.as_bytes()))
        })
    }

    /// Refuse a pattern no member id can match: empty, longer than 64
    /// characters, or holding a character other than an ASCII letter, a
    /// digit, `.`, `_`, `-`, `*` and `?`.
    ///
    /// # Errors
    ///
    /// The message names the pattern and what a pattern holds.
    pub fn check_pattern(pattern: &str) -> Result<(), String> {
        let fits = (1..=64).contains(&pattern.len())
            && pattern.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'*' | b'?')
            });
        if fits {
            Ok(())
        } else {
            Err(format!(
                "member pattern {pattern:?}: 1 to 64 letters, digits, '.', '_', '-', '*' (any \
                 run) or '?' (one character)"
            ))
        }
    }
}

/// Whether `text` matches `pattern`, where `*` matches any run of bytes and
/// `?` one byte. Linear in the lengths: a `*` is resumed from its last
/// place only.
fn glob_matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == b'?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp + 1;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// The claims accepted from a verified credential.
///
/// Returned by [`TokenVerifier::verify_claims`] so the caller can enforce
/// scope per-resource (the MCP surface decides per TOOL, which a single
/// `required_scope` argument cannot express). Only claims that survived
/// signature, audience, expiry, and revocation checks ever end up here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedToken {
    /// The scope the credential carries: the token's `scope` claim, or
    /// [`SCOPE_FULL`] when the claim is absent (pre-scope tokens) or the
    /// credential is a static secret (which carries no claims at all).
    pub scope: String,
    /// The verified token's `id` claim — the `jti` the operator set with
    /// `--token-id`, and the string a revocation denylist matches on.
    ///
    /// Returned so an audit record can name WHICH credential made a call.
    /// Without it the strongest thing a log could say was "somebody holding a
    /// valid token, from this socket", which does not separate two agents
    /// sharing a host — and does not tell an operator what to revoke.
    ///
    /// `None` for a static shared secret, which carries no claims and
    /// therefore has no id. Absent rather than an empty string on purpose:
    /// a blank id would be indistinguishable from a token minted with one.
    pub id: Option<String>,
    /// The audience the token was accepted under when it is the verifier's
    /// legacy one ([`TokenVerifier::accepting_legacy_audience`]), so the
    /// caller can warn; `None` for the verifier's own audience and for a
    /// static secret.
    pub legacy_audience: Option<String>,
    /// The fleet members the token reaches: its `members` claim, or every
    /// member for a token without one and for a static secret.
    pub members: MemberScope,
}

/// Outcome of the signed-token path, before the static-secret fallback.
///
/// Three-way rather than `Option<bool>` because the distinction it encodes is
/// the security property: a value that is not token-shaped may fall through
/// to the static-secret comparison, but a value that IS token-shaped and
/// fails must reject outright — otherwise a rejected token would get a second
/// chance against the static secrets.
enum SignedOutcome {
    /// Not structurally one of our tokens; the caller may fall back to the
    /// static-secret comparison.
    NotAToken,
    /// Token-shaped but failed verification (signature, audience, expiry, or
    /// revocation). Never falls through.
    Rejected,
    /// Verified; carries the accepted claims.
    Accepted(AcceptedToken),
}

/// Stateless signed-token verifier. `Send + Sync` for use in async axum
/// handlers.
pub struct TokenVerifier {
    /// HMAC signing keys; all are accepted on verify (rotation with overlap).
    signing_keys: Vec<Vec<u8>>,
    /// Static shared secrets accepted verbatim (no expiry), for compatibility.
    static_keys: Vec<String>,
    /// Revocation denylist consulted for a token's `id` after signature check.
    revocation: RevocationList,
    /// The surface this verifier guards; a token's `aud` must equal it.
    audience: String,
    /// An audience accepted too, for one release, while tokens move to
    /// `audience` ([`Self::accepting_legacy_audience`]).
    legacy_audience: Option<String>,
}

impl TokenVerifier {
    /// Build a verifier from a resolved `VerifierConfig`.
    pub fn new(config: VerifierConfig) -> Self {
        Self {
            signing_keys: config.signing_keys,
            static_keys: config.static_keys,
            revocation: RevocationList::new(config.revoked_file),
            audience: config.audience,
            legacy_audience: None,
        }
    }

    /// This verifier, accepting tokens of `audience` too, each marked
    /// ([`AcceptedToken::legacy_audience`]): the fleet center takes the
    /// `api` tokens minted before [`AUDIENCE_FLEET`] for one release.
    #[must_use]
    pub fn accepting_legacy_audience(mut self, audience: &str) -> Self {
        self.legacy_audience = Some(audience.to_string());
        self
    }

    /// `true` if neither signing keys nor static secrets are configured.
    pub fn is_unconfigured(&self) -> bool {
        no_credentials_configured(&self.signing_keys, &self.static_keys)
    }

    /// Verify a presented Authorization value (the part after `Bearer `),
    /// requiring `required_scope` to be satisfied.
    ///
    /// Returns `true` iff [`verify_claims`](Self::verify_claims) accepts the
    /// credential AND its scope satisfies the requirement — `full` satisfies
    /// anything, a narrower scope satisfies only itself. This is a thin
    /// wrapper over `verify_claims` rather than a second verification path:
    /// two parallel implementations of "is this token valid" is exactly the
    /// kind of divergence that turns into a bypass.
    ///
    /// `now_unix` is the current time in Unix epoch seconds (production passes
    /// `chrono::Utc::now().timestamp()`); injecting it keeps expiry logic
    /// deterministically testable. Fails closed on any parse/format error.
    pub fn verify(&self, presented: &str, now_unix: i64, required_scope: &str) -> bool {
        self.verify_for(presented, now_unix, required_scope)
            .is_some()
    }

    /// [`verify`](Self::verify), returning the accepted credential so the
    /// caller can say WHICH one acted: an action's journal record names the
    /// token's id.
    #[must_use]
    pub fn verify_for(
        &self,
        presented: &str,
        now_unix: i64,
        required_scope: &str,
    ) -> Option<AcceptedToken> {
        // Absent-means-full is resolved inside `verify_claims` — see
        // `Payload::scope` for why that direction is safe and `aud`'s is not.
        self.verify_claims(presented, now_unix)
            .filter(|accepted| scope_satisfies(&accepted.scope, required_scope))
    }

    /// Verify a presented Authorization value and return the accepted claims,
    /// leaving scope enforcement to the caller.
    ///
    /// Applies every check [`verify`](Self::verify) applies — signature over
    /// all configured keys, audience match, expiry, revocation — EXCEPT the
    /// scope comparison, which the caller performs against whatever resource
    /// is being requested. The MCP surface needs this split: its middleware
    /// must admit any valid token so a read-scoped agent can initialize and
    /// list tools, while the per-tool check happens at dispatch where the
    /// requested tool's annotations are in hand.
    ///
    /// Returns `None` when the credential is invalid for any reason; a
    /// returned [`AcceptedToken`] always carries a resolved scope, and the
    /// token's id when the credential had one (see [`AcceptedToken::id`]).
    pub fn verify_claims(&self, presented: &str, now_unix: i64) -> Option<AcceptedToken> {
        match self.verify_signed(presented, now_unix) {
            SignedOutcome::Accepted(accepted) => Some(accepted),
            SignedOutcome::Rejected => None,
            // Fall back to static-secret comparison (no expiry).
            //
            // A static secret carries no claims at all, so it cannot express a
            // scope and is treated as [`SCOPE_FULL`]. Narrowing it here would
            // silently downgrade every existing `--api-key` deployment to
            // scrape-only; an operator who wants least privilege mints a
            // token, which is the mechanism that can carry the claim.
            SignedOutcome::NotAToken => self.verify_static(presented).then(|| AcceptedToken {
                scope: SCOPE_FULL.to_string(),
                // No claims at all means no id to report. See `AcceptedToken::id`.
                id: None,
                legacy_audience: None,
                members: MemberScope::default(),
            }),
        }
    }

    /// Attempt signed-token verification. Returns [`SignedOutcome::NotAToken`]
    /// if `presented` is not a structurally-recognizable `s2.` token (so the
    /// caller can fall back to static secrets); `Rejected`/`Accepted` for a
    /// value that *is* one of our tokens.
    fn verify_signed(&self, presented: &str, now_unix: i64) -> SignedOutcome {
        // Split into exactly 3 dot-parts.
        let mut parts = presented.split('.');
        let (Some(version), Some(payload_b64), Some(sig_b64)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return SignedOutcome::NotAToken;
        };
        if parts.next().is_some() {
            // More than 3 parts — not our format.
            return SignedOutcome::NotAToken;
        }
        if version != VERSION {
            // Not one of our tokens — let static fallback handle it. A legacy
            // `s1.` value lands here and is treated as an opaque string: it can
            // only succeed if it happens to equal a configured static secret,
            // which a real minted token never will.
            return SignedOutcome::NotAToken;
        }
        // From here on this is unambiguously one of our tokens; any failure
        // rejects rather than falling through to the static-secret path.

        // Decode the presented signature.
        let Ok(presented_sig) = URL_SAFE_NO_PAD.decode(sig_b64) else {
            return SignedOutcome::Rejected;
        };

        // Recompute HMAC over "<version>." + payload_b64 and compare in
        // constant time against ALL signing keys (rotation with overlap).
        // The version is part of the signed input, so an `s2` token cannot be
        // downgraded to `s1` (shedding its audience binding) by editing the
        // prefix — the signature would no longer match.
        let signing_input = format!("{version}.{payload_b64}");
        let mut sig_ok = false;
        for key in &self.signing_keys {
            let expected = hmac_sha256(key, signing_input.as_bytes());
            // OR rather than early-return so the comparison cost does not leak
            // which key (if any) matched.
            sig_ok |= constant_time_eq(&presented_sig, &expected);
        }
        if !sig_ok {
            return SignedOutcome::Rejected;
        }

        // Decode + parse the payload.
        let Ok(payload_bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
            return SignedOutcome::Rejected;
        };
        let Ok(payload) = serde_json::from_slice::<Payload>(&payload_bytes) else {
            return SignedOutcome::Rejected;
        };

        // Audience. A token names the surface it was minted for and is rejected
        // by any other — so reusing one signing key across the REST API and
        // HTTP MCP cannot grant cross-surface access. An empty configured
        // audience matches nothing, which fails closed. This is unconditional:
        // there is no version of the format that skips it.
        let legacy_audience = self
            .legacy_audience
            .as_ref()
            .filter(|legacy| payload.aud.as_ref() == Some(*legacy))
            .cloned();
        if (payload.aud.as_deref() != Some(self.audience.as_str()) && legacy_audience.is_none())
            || self.audience.is_empty()
        {
            return SignedOutcome::Rejected;
        }

        // Expiry: require exp strictly greater than now.
        if payload.exp <= now_unix {
            return SignedOutcome::Rejected;
        }

        // Revocation denylist.
        if self.revocation.is_revoked(&payload) {
            return SignedOutcome::Rejected;
        }

        // The scope claim is NOT checked here — it is returned, and the
        // caller compares it against whatever is being requested. Absent
        // means `full`; see `Payload::scope` for why that direction is safe
        // and `aud`'s is not.
        //
        // The id is carried out with it. It has already been consulted above
        // (the revocation check) and was then dropped, which is why an audit
        // record could not name the credential it had just verified.
        SignedOutcome::Accepted(AcceptedToken {
            scope: payload.scope.unwrap_or_else(|| SCOPE_FULL.to_string()),
            id: Some(payload.id),
            legacy_audience,
            members: MemberScope::of(payload.members.unwrap_or_default()),
        })
    }

    /// Constant-time comparison against each configured static secret.
    fn verify_static(&self, presented: &str) -> bool {
        let mut ok = false;
        for key in &self.static_keys {
            ok |= constant_time_eq(presented.as_bytes(), key.as_bytes());
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    //! Token mint/verify, expiry, tampering, rotation, revocation, and
    //! static-secret backward-compat tests, plus the relocated
    //! `constant_time_eq` hardening cases.
    use super::*;

    /// Only an `audio` token reaches call audio: `full` reads everything and
    /// `actions` acts, and neither implies listening to calls. An `audio`
    /// token reaches nothing else.
    #[test]
    fn only_an_audio_token_reaches_audio() {
        assert!(scope_satisfies(SCOPE_AUDIO, SCOPE_AUDIO));
        for held in [SCOPE_FULL, SCOPE_ACTIONS, SCOPE_READ, SCOPE_METRICS] {
            assert!(!scope_satisfies(held, SCOPE_AUDIO), "{held} reaches audio");
        }
        for required in [SCOPE_FULL, SCOPE_ACTIONS, SCOPE_READ, SCOPE_METRICS] {
            assert!(
                !scope_satisfies(SCOPE_AUDIO, required),
                "audio reaches {required}"
            );
        }
        // The rest of the table is unchanged.
        assert!(scope_satisfies(SCOPE_ACTIONS, SCOPE_FULL));
        assert!(scope_satisfies(SCOPE_FULL, SCOPE_METRICS));
        assert!(!scope_satisfies(SCOPE_FULL, SCOPE_ACTIONS));
    }

    /// `admin` reaches what `actions` reaches, so an admin token bans and
    /// unbans like an actions token and also lifts another caller's ban. It
    /// does not reach call audio, and no other scope reaches `admin`.
    #[test]
    fn admin_reaches_what_actions_reaches_and_nothing_else_reaches_admin() {
        for required in [
            SCOPE_FULL,
            SCOPE_ACTIONS,
            SCOPE_READ,
            SCOPE_METRICS,
            SCOPE_ADMIN,
        ] {
            assert!(
                scope_satisfies(SCOPE_ADMIN, required),
                "admin reaches {required}"
            );
        }
        assert!(
            !scope_satisfies(SCOPE_ADMIN, SCOPE_AUDIO),
            "admin reaches audio"
        );
        for held in [
            SCOPE_FULL,
            SCOPE_ACTIONS,
            SCOPE_READ,
            SCOPE_METRICS,
            SCOPE_AUDIO,
        ] {
            assert!(!scope_satisfies(held, SCOPE_ADMIN), "{held} reaches admin");
        }
    }

    /// An `inventory` token reaches the inventory and nothing else; `full`,
    /// `actions` and `admin` reach the inventory; no other narrow scope does.
    #[test]
    fn only_inventory_and_the_broad_scopes_reach_the_inventory() {
        assert_eq!(
            SCOPE_INVENTORY, "inventory",
            "the scope's wire name is what --token-scope inventory mints"
        );
        assert!(
            scope_satisfies(SCOPE_INVENTORY, SCOPE_INVENTORY),
            "an inventory token must reach the inventory"
        );
        for required in [
            SCOPE_FULL,
            SCOPE_ACTIONS,
            SCOPE_READ,
            SCOPE_METRICS,
            SCOPE_ADMIN,
            SCOPE_AUDIO,
        ] {
            assert!(
                !scope_satisfies(SCOPE_INVENTORY, required),
                "inventory reaches {required}"
            );
        }
        for held in [SCOPE_FULL, SCOPE_ACTIONS, SCOPE_ADMIN] {
            assert!(
                scope_satisfies(held, SCOPE_INVENTORY),
                "{held} misses inventory"
            );
        }
        for held in [SCOPE_READ, SCOPE_METRICS, SCOPE_AUDIO] {
            assert!(
                !scope_satisfies(held, SCOPE_INVENTORY),
                "{held} reaches inventory"
            );
        }
    }

    /// A `fleet-report` token reaches the fleet center's ingest and nothing
    /// else, and nothing but a `fleet-report` token reaches the ingest: not
    /// `full`, `actions` or `admin`, because the token's id IS the member's
    /// identity, and a credential minted for something else names no member.
    #[test]
    fn fleet_report_reaches_the_ingest_alone_and_only_it_does() {
        assert_eq!(
            SCOPE_FLEET_REPORT, "fleet-report",
            "the scope's wire name is what --token-scope fleet-report mints"
        );
        assert!(
            scope_satisfies(SCOPE_FLEET_REPORT, SCOPE_FLEET_REPORT),
            "a fleet-report token must reach the ingest"
        );
        let others = [
            SCOPE_FULL,
            SCOPE_ACTIONS,
            SCOPE_READ,
            SCOPE_METRICS,
            SCOPE_ADMIN,
            SCOPE_AUDIO,
            SCOPE_INVENTORY,
        ];
        for other in others {
            assert!(
                !scope_satisfies(SCOPE_FLEET_REPORT, other),
                "fleet-report reaches {other}: it must read nothing"
            );
            assert!(
                !scope_satisfies(other, SCOPE_FLEET_REPORT),
                "{other} reaches the ingest: only a member credential may"
            );
        }
    }

    /// A `fleet-drill` token reaches a member's drill route and nothing
    /// else, and nothing but a `fleet-drill` token reaches it: not `full`,
    /// `actions` or `admin`, so every drill-down passes through the center
    /// that audits it, and not `fleet-report`, the member's own credential.
    #[test]
    fn fleet_drill_reaches_the_drill_route_alone_and_only_it_does() {
        assert_eq!(
            SCOPE_FLEET_DRILL, "fleet-drill",
            "the scope's wire name is what --token-scope fleet-drill mints"
        );
        assert!(
            scope_satisfies(SCOPE_FLEET_DRILL, SCOPE_FLEET_DRILL),
            "a fleet-drill token must reach the drill route"
        );
        let others = [
            SCOPE_FULL,
            SCOPE_ACTIONS,
            SCOPE_READ,
            SCOPE_METRICS,
            SCOPE_ADMIN,
            SCOPE_AUDIO,
            SCOPE_INVENTORY,
            SCOPE_FLEET_REPORT,
        ];
        for other in others {
            assert!(
                !scope_satisfies(SCOPE_FLEET_DRILL, other),
                "fleet-drill reaches {other}: it must read the drill route only"
            );
            assert!(
                !scope_satisfies(other, SCOPE_FLEET_DRILL),
                "{other} reaches the drill route: only the center's drill credential may"
            );
        }
    }

    type TestError = Box<dyn std::error::Error>;

    /// First test signing key.
    ///
    /// Minted at runtime rather than pasted: a `mod tests` inside `src/` is
    /// scanned like production code, and a literal here is an open
    /// `rust/hard-coded-cryptographic-value` alert on the default branch. No
    /// test asserts on these BYTES -- only that one key verifies and another
    /// does not -- so per-label material satisfies every one of them.
    fn key_a() -> &'static [u8] {
        crate::test_material::key_bytes("auth-signing-a")
    }
    /// Second test signing key (for rotation/wrong-key cases).
    fn key_b() -> &'static [u8] {
        crate::test_material::key_bytes("auth-signing-b")
    }

    /// Build a `TokenVerifier` from a config (test-readability wrapper).
    /// Defaults the audience to the API surface so existing cases, which mint
    /// with `AUDIENCE_API`, read unchanged; the audience-specific cases set it
    /// explicitly.
    fn verifier(mut cfg: VerifierConfig) -> TokenVerifier {
        if cfg.audience.is_empty() {
            cfg.audience = AUDIENCE_API.to_string();
        }
        TokenVerifier::new(cfg)
    }

    /// Failing-first evidence for the removed hand-built serialization
    /// fallback: interpolating an unescaped `id` into `{"id":"<id>",...}`
    /// yields INVALID JSON when the id carries a quote/backslash/control char.
    /// The infallible serde path is now the only path, so this reproduction
    /// documents why the branch was dead-code+latent-bug and was dropped.
    #[test]
    fn removed_hand_built_fallback_produced_invalid_json() -> Result<(), TestError> {
        let id = "a\"b\\c\u{0001}";
        let exp = 0i64;
        // Exactly what the removed `unwrap_or_else` branch built by hand.
        let hand_built = format!("{{\"id\":\"{id}\",\"exp\":{exp}}}");
        let parsed: Result<Payload, _> = serde_json::from_str(&hand_built);
        assert!(
            parsed.is_err(),
            "the removed fallback embedded id unescaped and produced invalid \
             JSON — proof it was a latent bug: {hand_built:?}"
        );
        Ok(())
    }

    /// A token id carrying JSON metacharacters and a control character must be
    /// escaped in the payload so the token round-trips: the decoded payload
    /// yields the exact id byte-for-byte and the token still verifies. Locks
    /// in that the (now sole) serde serialization path escapes correctly.
    #[test]
    fn mint_escapes_hostile_id_in_payload() -> Result<(), TestError> {
        let hostile = "id\"with\\meta\tand\u{0001}control";
        let exp = 4_000_000_000i64;
        let token = mint(key_a(), hostile, exp, AUDIENCE_API, SCOPE_FULL);

        // The payload segment must be valid, escaped JSON decoding back to id.
        let payload_b64 = token.split('.').nth(1).ok_or("payload segment")?;
        let bytes = URL_SAFE_NO_PAD.decode(payload_b64)?;
        let decoded: Payload = serde_json::from_slice(&bytes)?;
        assert_eq!(decoded.id, hostile, "id must round-trip byte-for-byte");

        // And the whole token must verify against the signing key.
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        assert!(
            v.verify(&token, exp - 1, SCOPE_FULL),
            "a token minted with a hostile id must still verify"
        );
        Ok(())
    }

    // ── constant_time_eq hardening tests (relocated from output::api) ──

    /// Identical byte slices compare equal.
    #[test]
    fn constant_time_eq_equal_slices() -> Result<(), TestError> {
        assert!(
            constant_time_eq(b"secret-key-12345", b"secret-key-12345"),
            "Identical slices should return true"
        );
        Ok(())
    }

    /// Equal-length but differing slices compare unequal.
    #[test]
    fn constant_time_eq_different_slices() -> Result<(), TestError> {
        assert!(
            !constant_time_eq(b"secret-key-12345", b"secret-key-XXXXX"),
            "Different slices of same length should return false"
        );
        Ok(())
    }

    /// Different-length slices compare unequal in both argument orders.
    #[test]
    fn constant_time_eq_different_lengths() -> Result<(), TestError> {
        assert!(
            !constant_time_eq(b"short", b"much-longer-string"),
            "Different length slices should return false"
        );
        assert!(
            !constant_time_eq(b"much-longer-string", b"short"),
            "Different length slices (reversed) should return false"
        );
        Ok(())
    }

    /// Two empty slices compare equal.
    #[test]
    fn constant_time_eq_empty() -> Result<(), TestError> {
        assert!(
            constant_time_eq(b"", b""),
            "Two empty slices should return true"
        );
        Ok(())
    }

    // ── token format ──────────────────────────────────────────────────

    /// A minted token is `s2.<payload>.<sig>` with the payload decoding to
    /// compact `{"id":...,"exp":...,"aud":...,"iat":...,"jti":...}` JSON, the
    /// `jti` 16 bytes in unpadded base64url.
    #[test]
    fn minted_token_has_expected_shape() -> Result<(), TestError> {
        let token = mint_at(key_a(), "abc", 1_000, 9999999999, AUDIENCE_API, SCOPE_FULL);
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "token should have 3 dot-parts: {token}");
        assert_eq!(parts[0], "s2", "the version prefix");
        let s = String::from_utf8(URL_SAFE_NO_PAD.decode(parts[1])?)?;
        let (head, jti) = s
            .split_once(",\"jti\":\"")
            .ok_or("the payload carries a jti")?;
        assert_eq!(
            head, "{\"id\":\"abc\",\"exp\":9999999999,\"aud\":\"api\",\"iat\":1000",
            "compact JSON, the claims in order: {s}"
        );
        let jti = jti
            .strip_suffix("\"}")
            .ok_or("the jti closes the payload")?;
        assert_eq!(
            URL_SAFE_NO_PAD.decode(jti)?.len(),
            16,
            "the jti is 16 bytes: {s}"
        );
        Ok(())
    }

    // ── valid / accept ─────────────────────────────────────────────────

    /// An unexpired token signed by a configured key verifies.
    #[test]
    fn valid_token_accepted() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        let token = mint(key_a(), "id1", 1_000, AUDIENCE_API, SCOPE_FULL);
        assert!(
            v.verify(&token, 999, SCOPE_FULL),
            "unexpired token should verify"
        );
        Ok(())
    }

    // ── expired ─────────────────────────────────────────────────────────

    /// A token is rejected once `now >= exp` (expiry is strict `exp > now`).
    #[test]
    fn expired_token_rejected() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        let token = mint(key_a(), "id1", 1_000, AUDIENCE_API, SCOPE_FULL);
        // now == exp → reject (exp must be strictly greater than now).
        assert!(
            !v.verify(&token, 1_000, SCOPE_FULL),
            "exp == now should reject"
        );
        // now > exp → reject.
        assert!(
            !v.verify(&token, 1_001, SCOPE_FULL),
            "expired token should reject"
        );
        Ok(())
    }

    // ── tampered payload ────────────────────────────────────────────────

    /// Flipping a byte in the payload breaks the signature and rejects.
    #[test]
    fn tampered_payload_rejected() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        let token = mint(key_a(), "id1", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        let mut parts: Vec<String> = token.split('.').map(String::from).collect();
        // Flip a byte in the payload b64. Pick a char and replace with another.
        let payload = parts[1].clone();
        let mut bytes = payload.into_bytes();
        let idx = bytes.len() / 2;
        bytes[idx] = if bytes[idx] == b'A' { b'B' } else { b'A' };
        parts[1] = String::from_utf8(bytes)?;
        let tampered = parts.join(".");
        assert!(
            !v.verify(&tampered, 1, SCOPE_FULL),
            "tampered payload must fail signature/parse"
        );
        Ok(())
    }

    // ── forged / wrong-key signature ─────────────────────────────────────

    /// A token signed with a non-configured key is rejected.
    #[test]
    fn forged_wrong_key_signature_rejected() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        // Token signed with a DIFFERENT key.
        let forged = mint(key_b(), "id1", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(
            !v.verify(&forged, 1, SCOPE_FULL),
            "token signed with a non-configured key must reject"
        );
        Ok(())
    }

    /// A range of malformed/garbage inputs all reject without panicking.
    #[test]
    fn garbage_token_rejected_no_panic() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        for junk in [
            "",
            "s1",
            "s1.",
            "s1..",
            "s1.@@@.@@@",
            "s2.aaaa.bbbb",
            "s1.aaaa.bbbb.cccc",
            "not-a-token",
            "s1.\0.\0",
        ] {
            assert!(
                !v.verify(junk, 1, SCOPE_FULL),
                "junk {junk:?} must reject without panic"
            );
        }
        Ok(())
    }

    // ── rotation ─────────────────────────────────────────────────────────

    /// With two signing keys configured, tokens signed by either verify.
    #[test]
    fn rotation_accepts_either_key() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec(), key_b().to_vec()],
            ..Default::default()
        });
        let token_a = mint(key_a(), "ida", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        let token_b = mint(key_b(), "idb", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(
            v.verify(&token_a, 1, SCOPE_FULL),
            "token signed by first key accepted"
        );
        assert!(
            v.verify(&token_b, 1, SCOPE_FULL),
            "token signed by second key accepted"
        );
        Ok(())
    }

    /// `mint` signs with the first key, so a verifier lacking it rejects.
    #[test]
    fn mint_uses_first_key() -> Result<(), TestError> {
        // A verifier that only knows key_b() should reject a token minted by the
        // "first key" of a {A,B} config (which is A).
        let mint_cfg_first = key_a();
        let token = mint(mint_cfg_first, "x", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        let v_b_only = verifier(VerifierConfig {
            signing_keys: vec![key_b().to_vec()],
            ..Default::default()
        });
        assert!(!v_b_only.verify(&token, 1, SCOPE_FULL));
        Ok(())
    }

    // ── revocation ───────────────────────────────────────────────────────

    /// A revoked id is rejected despite a valid signature, and removing it from
    /// the file (mtime change) causes a reload that re-accepts it.
    #[test]
    fn revoked_id_rejected_and_reload_works() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revoked.txt");
        std::fs::write(&path, "# comment\n\nrevoked-id-1\n")?;

        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            revoked_file: Some(path.clone()),
            ..Default::default()
        });

        // A token with a revoked id is rejected even though the signature is
        // valid and it is unexpired.
        let revoked = mint(key_a(), "revoked-id-1", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(!v.verify(&revoked, 1, SCOPE_FULL), "revoked id must reject");

        // A fresh token with a different id is accepted.
        let fresh = mint(key_a(), "fresh-id", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(
            v.verify(&fresh, 1, SCOPE_FULL),
            "non-revoked id must accept"
        );

        // Remove the revocation from the file; the previously-revoked id is now
        // accepted (mtime change triggers a reload). Touch mtime explicitly in
        // case the filesystem mtime granularity would otherwise collapse the
        // two writes.
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&path, "# nothing revoked now\n")?;
        let after = mint(key_a(), "revoked-id-1", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(
            v.verify(&after, 1, SCOPE_FULL),
            "after removing from denylist, id should be accepted (reload)"
        );
        Ok(())
    }

    /// The verifier of `key_a` under the revocation file `path`.
    fn revoking(path: &std::path::Path) -> TokenVerifier {
        verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            revoked_file: Some(path.to_path_buf()),
            ..Default::default()
        })
    }

    /// Revoking a `jti` refuses that one token and leaves a token minted
    /// again for the same id valid.
    #[test]
    fn success_a_revoked_jti_refuses_its_token_and_not_a_new_one() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revoked.txt");
        let stolen = mint(key_a(), "edge-a", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        let payload = URL_SAFE_NO_PAD.decode(stolen.split('.').nth(1).ok_or("a payload")?)?;
        let payload: Payload = serde_json::from_slice(&payload)?;
        let jti = payload.jti.ok_or("a minted token carries a jti")?;
        std::fs::write(&path, format!("jti:{jti}\n"))?;
        let v = revoking(&path);
        assert!(
            !v.verify(&stolen, 1, SCOPE_FULL),
            "the revoked jti is refused"
        );
        let again = mint(key_a(), "edge-a", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(
            v.verify(&again, 1, SCOPE_FULL),
            "a token minted again for edge-a carries another jti and is taken"
        );
        Ok(())
    }

    /// `<id> not-before=<time>` refuses the id's tokens minted before the
    /// time and those that carry no `iat`, and takes those minted after.
    #[test]
    fn success_not_before_refuses_older_tokens_only() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revoked.txt");
        std::fs::write(&path, "edge-a not-before=2026-12-19T12:00:00Z\n")?;
        let v = revoking(&path);
        let at = |rfc: &str| chrono::DateTime::parse_from_rfc3339(rfc).map(|t| t.timestamp());
        let before = mint_at(
            key_a(),
            "edge-a",
            at("2026-12-19T11:59:59Z")?,
            2_000_000_000,
            AUDIENCE_API,
            SCOPE_FULL,
        );
        let after = mint_at(
            key_a(),
            "edge-a",
            at("2026-12-19T12:00:00Z")?,
            2_000_000_000,
            AUDIENCE_API,
            SCOPE_FULL,
        );
        let other = mint_at(
            key_a(),
            "edge-b",
            at("2026-12-19T11:00:00Z")?,
            2_000_000_000,
            AUDIENCE_API,
            SCOPE_FULL,
        );
        assert!(
            !v.verify(&before, 1, SCOPE_FULL),
            "a token minted before is refused"
        );
        assert!(
            v.verify(&after, 1, SCOPE_FULL),
            "a token minted at the time is taken"
        );
        assert!(v.verify(&other, 1, SCOPE_FULL), "another id is not touched");
        let no_iat = signed_payload(r#"{"id":"edge-a","exp":2000000000,"aud":"api"}"#);
        assert!(
            !v.verify(&no_iat, 1, SCOPE_FULL),
            "a token that does not say when it was minted is refused"
        );
        Ok(())
    }

    /// A `not-before` that does not parse refuses every token of its id.
    #[test]
    fn failure_a_not_before_that_does_not_parse_refuses_the_id() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revoked.txt");
        std::fs::write(&path, "edge-a not-before=yesterday\n")?;
        let v = revoking(&path);
        let token = mint(key_a(), "edge-a", 2_000_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(!v.verify(&token, 1, SCOPE_FULL), "edge-a is refused");
        Ok(())
    }

    /// A revocation file that cannot be read keeps the list last read, so
    /// a revoked token stays refused; before any read, every token is
    /// refused.
    #[cfg(unix)]
    #[test]
    fn failure_an_unreadable_revocation_file_admits_no_revoked_token() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revoked.txt");
        std::fs::write(&path, "edge-a\n")?;
        let v = revoking(&path);
        let revoked = mint(key_a(), "edge-a", 2_000_000_000, AUDIENCE_API, SCOPE_FULL);
        let fresh = mint(key_a(), "edge-b", 2_000_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(!v.verify(&revoked, 1, SCOPE_FULL), "revoked while readable");
        std::fs::remove_file(&path)?;
        assert!(
            !v.verify(&revoked, 1, SCOPE_FULL),
            "a removed file keeps the list last read"
        );
        assert!(
            v.verify(&fresh, 1, SCOPE_FULL),
            "and what it did not revoke"
        );
        let missing = revoking(&dir.path().join("absent.txt"));
        assert!(
            !missing.verify(&fresh, 1, SCOPE_FULL),
            "no list read yet: every token is refused"
        );
        std::fs::write(&path, "edge-a\n")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))?;
        let unreadable = revoking(&path);
        // Root reads a file of mode 000; the rule is then the readable one.
        if std::fs::read(&path).is_err() {
            assert!(
                !unreadable.verify(&fresh, 1, SCOPE_FULL),
                "a file of mode 000 refuses every token before a read"
            );
        }
        Ok(())
    }

    /// A byte that is not UTF-8 does not make the file unreadable: the ids
    /// around it stay revoked.
    #[test]
    fn failure_a_revocation_file_with_a_non_utf8_byte_still_revokes() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revoked.txt");
        std::fs::write(&path, b"edge-a\n\xff\xfe\nedge-b\n")?;
        let v = revoking(&path);
        for id in ["edge-a", "edge-b"] {
            let token = mint(key_a(), id, 2_000_000_000, AUDIENCE_API, SCOPE_FULL);
            assert!(!v.verify(&token, 1, SCOPE_FULL), "{id} stays revoked");
        }
        let fresh = mint(key_a(), "edge-c", 2_000_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(v.verify(&fresh, 1, SCOPE_FULL), "edge-c is taken");
        Ok(())
    }

    /// The token `payload` signed with `key_a`, as a release that wrote no
    /// `iat` or `jti` minted it.
    fn signed_payload(payload: &str) -> String {
        let input = format!("{VERSION}.{}", URL_SAFE_NO_PAD.encode(payload));
        let sig = URL_SAFE_NO_PAD.encode(hmac_sha256(key_a(), input.as_bytes()));
        format!("{input}.{sig}")
    }

    /// A legacy audience is taken and marked; another is refused; without
    /// the legacy setting only the verifier's own audience is taken.
    #[test]
    fn success_a_legacy_audience_is_taken_and_marked() -> Result<(), TestError> {
        let config = VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            audience: AUDIENCE_FLEET.to_string(),
            ..Default::default()
        };
        let strict = TokenVerifier::new(config.clone());
        let center = TokenVerifier::new(config).accepting_legacy_audience(AUDIENCE_API);
        let api = mint(key_a(), "edge-a", 2_000_000_000, AUDIENCE_API, SCOPE_FULL);
        let fleet = mint(key_a(), "edge-a", 2_000_000_000, AUDIENCE_FLEET, SCOPE_FULL);
        let mcp = mint(key_a(), "edge-a", 2_000_000_000, AUDIENCE_MCP, SCOPE_FULL);
        assert_eq!(
            center
                .verify_claims(&api, 1)
                .and_then(|t| t.legacy_audience),
            Some(AUDIENCE_API.to_string()),
            "an api token is taken at the center and marked"
        );
        assert_eq!(
            center.verify_claims(&fleet, 1).map(|t| t.legacy_audience),
            Some(None),
            "a fleet token is taken unmarked"
        );
        assert!(
            center.verify_claims(&mcp, 1).is_none(),
            "an mcp token is refused"
        );
        assert!(
            strict.verify_claims(&api, 1).is_none(),
            "no legacy: api refused"
        );
        let rest = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        assert!(
            rest.verify_claims(&fleet, 1).is_none(),
            "an instance's REST API refuses a fleet token"
        );
        Ok(())
    }

    /// `fleet-admin` is exclusive: `admin` does not reach it, and it reaches
    /// nothing else.
    #[test]
    fn only_fleet_admin_reaches_fleet_admin() {
        for held in [SCOPE_ADMIN, SCOPE_ACTIONS, SCOPE_FULL, SCOPE_FLEET_REPORT] {
            assert!(
                !scope_satisfies(held, SCOPE_FLEET_ADMIN),
                "{held} reaches fleet-admin"
            );
        }
        assert!(
            scope_satisfies(SCOPE_FLEET_ADMIN, SCOPE_FLEET_ADMIN),
            "fleet-admin reaches itself"
        );
        for required in [SCOPE_FULL, SCOPE_INVENTORY, SCOPE_ADMIN, SCOPE_FLEET_REPORT] {
            assert!(
                !scope_satisfies(SCOPE_FLEET_ADMIN, required),
                "fleet-admin reaches {required}"
            );
        }
    }

    // ── backward compat (static secrets) ────────────────────────────────

    /// A configured static secret matches verbatim and never expires.
    #[test]
    fn static_secret_backward_compat() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            static_keys: vec!["legacy-secret".to_string()],
            ..Default::default()
        });
        assert!(
            v.verify("legacy-secret", 1, SCOPE_FULL),
            "correct static secret accepts"
        );
        assert!(
            !v.verify("wrong-secret", 1, SCOPE_FULL),
            "wrong static secret rejects"
        );
        // Static secrets never expire — now_unix is irrelevant for them.
        assert!(
            v.verify("legacy-secret", i64::MAX, SCOPE_FULL),
            "static secret has no expiry"
        );
        Ok(())
    }

    /// A static secret shaped like an `s1.` token fails the signed path and so
    /// Only the `s2.` prefix is intercepted by the signed-token path. A static
    /// secret shaped like `s2.x.y` is parsed as a (failing) token and never
    /// reaches the static comparison; one shaped like `s1.x.y` is no longer a
    /// recognized version, so it falls through and matches itself.
    #[test]
    fn only_the_s2_prefix_shadows_a_static_secret() -> Result<(), TestError> {
        let s2_shaped = "s2.notreal.notreal";
        let v = verifier(VerifierConfig {
            static_keys: vec![s2_shaped.to_string()],
            ..Default::default()
        });
        assert!(
            !v.verify(s2_shaped, 1, SCOPE_FULL),
            "an s2.-shaped static secret is claimed by the signed path and fails"
        );

        // s1 is no longer a version we recognize, so this is just an opaque
        // string and the static comparison accepts it.
        let s1_shaped = "s1.notreal.notreal";
        let v = verifier(VerifierConfig {
            static_keys: vec![s1_shaped.to_string()],
            ..Default::default()
        });
        assert!(
            v.verify(s1_shaped, 1, SCOPE_FULL),
            "an s1.-shaped static secret now falls through to the static path"
        );
        Ok(())
    }

    /// With both signing keys and static secrets configured, each accepts and
    /// an unknown value rejects.
    #[test]
    fn signing_and_static_both_configured() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            static_keys: vec!["legacy".to_string()],
            ..Default::default()
        });
        let token = mint(key_a(), "id", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(v.verify(&token, 1, SCOPE_FULL), "signed token accepts");
        assert!(v.verify("legacy", 1, SCOPE_FULL), "static secret accepts");
        assert!(!v.verify("nope", 1, SCOPE_FULL), "unknown rejects");
        Ok(())
    }

    /// An unconfigured verifier reports so and rejects everything.
    #[test]
    fn unconfigured_verifier() -> Result<(), TestError> {
        let v = verifier(VerifierConfig::default());
        assert!(v.is_unconfigured());
        // With nothing configured, even a well-formed-looking token rejects
        // (no key to verify against, no static secret to match).
        assert!(!v.verify("anything", 1, SCOPE_FULL));
        Ok(())
    }

    /// A token minted for the REST API must be rejected by the HTTP MCP
    /// surface even when BOTH share one signing key — the exact
    /// misconfiguration audience binding exists to defuse.
    #[test]
    fn api_token_is_rejected_by_the_mcp_surface() -> Result<(), TestError> {
        let shared = key_a();
        let api_token = mint(shared, "id1", 1_000_000, AUDIENCE_API, SCOPE_FULL);

        let api_v = verifier(VerifierConfig {
            signing_keys: vec![shared.to_vec()],
            audience: AUDIENCE_API.to_string(),
            ..Default::default()
        });
        let mcp_v = verifier(VerifierConfig {
            signing_keys: vec![shared.to_vec()],
            audience: AUDIENCE_MCP.to_string(),
            ..Default::default()
        });

        assert!(
            api_v.verify(&api_token, 1_000, SCOPE_FULL),
            "an api token must work on the api surface"
        );
        assert!(
            !mcp_v.verify(&api_token, 1_000, SCOPE_FULL),
            "an api token must NOT work on the mcp surface, even with a shared key"
        );
        Ok(())
    }

    /// And symmetrically, so neither direction is special-cased.
    #[test]
    fn mcp_token_is_rejected_by_the_api_surface() -> Result<(), TestError> {
        let shared = key_a();
        let mcp_token = mint(shared, "id1", 1_000_000, AUDIENCE_MCP, SCOPE_FULL);

        let api_v = verifier(VerifierConfig {
            signing_keys: vec![shared.to_vec()],
            audience: AUDIENCE_API.to_string(),
            ..Default::default()
        });
        let mcp_v = verifier(VerifierConfig {
            signing_keys: vec![shared.to_vec()],
            audience: AUDIENCE_MCP.to_string(),
            ..Default::default()
        });

        assert!(mcp_v.verify(&mcp_token, 1_000, SCOPE_FULL));
        assert!(!api_v.verify(&mcp_token, 1_000, SCOPE_FULL));
        Ok(())
    }

    /// Rewriting an `s2` token's version prefix to `s1` must not strip the
    /// audience check: the version is part of the signed input, so the
    /// downgrade invalidates the signature.
    #[test]
    fn s2_token_cannot_be_downgraded_to_s1() -> Result<(), TestError> {
        let token = mint(key_a(), "id1", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        assert!(
            token.starts_with("s2."),
            "mint must produce s2, got {token}"
        );

        let downgraded = format!("s1.{}", token.trim_start_matches("s2."));
        let mcp_v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            audience: AUDIENCE_MCP.to_string(),
            ..Default::default()
        });
        assert!(
            !mcp_v.verify(&downgraded, 1_000, SCOPE_FULL),
            "a version-downgraded token must fail the signature check"
        );
        Ok(())
    }

    /// A legacy `s1` token (no `aud`) must now be REJECTED. It was accepted
    /// during the transition; honoring it left the audience binding
    /// best-effort, since an `s1` token authenticates against both surfaces.
    #[test]
    fn legacy_s1_token_is_rejected() -> Result<(), TestError> {
        // Hand-build an s1 token: payload without `aud`, signed over "s1.".
        let payload = r#"{"id":"legacy-1","exp":1000000}"#;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let signing_input = format!("s1.{payload_b64}");
        let sig = hmac_sha256(key_a(), signing_input.as_bytes());
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));

        for aud in [AUDIENCE_API, AUDIENCE_MCP] {
            let v = verifier(VerifierConfig {
                signing_keys: vec![key_a().to_vec()],
                audience: aud.to_string(),
                ..Default::default()
            });
            assert!(
                !v.verify(&token, 1_000, SCOPE_FULL),
                "a correctly-signed, unexpired s1 token must be rejected on {aud}"
            );
        }
        Ok(())
    }

    /// The s1 rejection must not be an accident of the static-secret fallback:
    /// even if an operator configured the whole token string as a static
    /// secret it would match, so prove rejection holds with signing keys only.
    #[test]
    fn s1_rejection_is_not_a_static_secret_artifact() -> Result<(), TestError> {
        let payload = r#"{"id":"legacy-2","exp":1000000}"#;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let signing_input = format!("s1.{payload_b64}");
        let sig = hmac_sha256(key_a(), signing_input.as_bytes());
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));

        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            static_keys: vec![],
            audience: AUDIENCE_API.to_string(),
            ..Default::default()
        });
        assert!(!v.verify(&token, 1_000, SCOPE_FULL));
        Ok(())
    }

    /// An empty configured audience must reject every `s2` token rather than
    /// accepting any of them — fail closed on a misconfigured verifier.
    #[test]
    fn empty_audience_rejects_every_s2_token() -> Result<(), TestError> {
        let token = mint(key_a(), "id1", 1_000_000, AUDIENCE_API, SCOPE_FULL);
        // Bypass the test `verifier()` helper, which fills in a default.
        let v = TokenVerifier::new(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            audience: String::new(),
            ..Default::default()
        });
        assert!(!v.verify(&token, 1_000, SCOPE_FULL));
        Ok(())
    }

    /// A `metrics`-scoped token reaches the metrics scope and nothing else.
    ///
    /// This is the whole point of the claim: a monitoring system needs one
    /// endpoint, and before this it had to be trusted with a credential that
    /// also reads `/v1/dialogs` and the message bodies underneath — which, on a
    /// TLS-decrypting capture tool, is the call content.
    #[test]
    fn a_metrics_token_is_refused_where_full_access_is_required() -> Result<(), TestError> {
        let token = mint(key_a(), "scrape", 2_000, AUDIENCE_API, SCOPE_METRICS);
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });

        assert!(
            v.verify(&token, 1_000, SCOPE_METRICS),
            "a metrics token must satisfy a metrics requirement"
        );
        assert!(
            !v.verify(&token, 1_000, SCOPE_FULL),
            "a metrics token must NOT satisfy a full requirement — that is the \
             entire restriction this claim exists to impose"
        );
        Ok(())
    }

    /// A `full` token satisfies every requirement, including the narrow one.
    ///
    /// The asymmetry matters: demanding `full` on a route admits only full
    /// tokens, demanding `metrics` admits both. That is why `full` is the
    /// default requirement for any route that does not say otherwise.
    #[test]
    fn a_full_token_satisfies_both_requirements() -> Result<(), TestError> {
        let token = mint(key_a(), "ops", 2_000, AUDIENCE_API, SCOPE_FULL);
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });

        assert!(v.verify(&token, 1_000, SCOPE_FULL));
        assert!(
            v.verify(&token, 1_000, SCOPE_METRICS),
            "a full token must still reach /metrics — adding this claim must not \
             narrow an existing deployment"
        );
        Ok(())
    }

    /// A token minted before `scope` existed keeps full access.
    ///
    /// Tokens carrying no `scope` claim are live in the field. Treating absent
    /// as "no access" would revoke working credentials on upgrade, so absent
    /// means `full` — the opposite of `aud`, which fails closed when missing.
    /// Asserted against a hand-built payload rather than `mint`, because `mint`
    /// can no longer produce one.
    #[test]
    fn a_pre_scope_token_still_has_full_access() -> Result<(), TestError> {
        let payload = r#"{"id":"legacy","exp":2000,"aud":"api"}"#;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let signing_input = format!("{VERSION}.{payload_b64}");
        let sig = hmac_sha256(key_a(), signing_input.as_bytes());
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));

        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });

        assert!(
            v.verify(&token, 1_000, SCOPE_FULL),
            "a token minted before the scope claim existed must keep working"
        );
        Ok(())
    }

    /// The scope claim is signed: editing it in the payload breaks the token.
    ///
    /// Without this, "restricted" would be a suggestion — a holder could widen
    /// their own credential by rewriting one field.
    #[test]
    fn a_scope_cannot_be_widened_by_editing_the_payload() -> Result<(), TestError> {
        let token = mint(key_a(), "scrape", 2_000, AUDIENCE_API, SCOPE_METRICS);
        let mut parts = token.split('.');
        let version = parts.next().ok_or("version")?;
        let payload_b64 = parts.next().ok_or("payload")?;
        let sig_b64 = parts.next().ok_or("sig")?;

        let decoded = URL_SAFE_NO_PAD.decode(payload_b64)?;
        let json = String::from_utf8(decoded)?;
        assert!(
            json.contains("\"scope\":\"metrics\""),
            "payload names the scope: {json}"
        );
        let widened = json.replace(r#","scope":"metrics""#, "");
        let forged = format!(
            "{version}.{}.{sig_b64}",
            URL_SAFE_NO_PAD.encode(widened.as_bytes())
        );

        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        assert!(
            !v.verify(&forged, 1_000, SCOPE_FULL),
            "stripping the scope claim must invalidate the signature"
        );
        Ok(())
    }

    // ── verify_claims (scope returned, not compared) ─────────────────────

    /// A `read`-scoped token round-trips through `verify_claims` with its
    /// scope intact, so the MCP dispatch layer has the claim to enforce
    /// per-tool.
    #[test]
    fn a_read_token_round_trips_through_verify_claims() -> Result<(), TestError> {
        let token = mint(key_a(), "agent", 2_000, AUDIENCE_API, SCOPE_READ);
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        assert_eq!(
            v.verify_claims(&token, 1_000),
            Some(AcceptedToken {
                scope: SCOPE_READ.to_string(),
                id: Some("agent".to_string()),
                legacy_audience: None,
                members: MemberScope::default(),
            }),
            "the scope claim must come back exactly as minted"
        );
        Ok(())
    }

    /// A token that carries no scope claim comes back as `full` — the same
    /// absent-means-full rule `verify` applies, now visible in the claims.
    #[test]
    fn a_scopeless_token_comes_back_as_full() -> Result<(), TestError> {
        // `mint` omits the claim for `full`, so this payload has no `scope`.
        let token = mint(key_a(), "ops", 2_000, AUDIENCE_API, SCOPE_FULL);
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            ..Default::default()
        });
        assert_eq!(
            v.verify_claims(&token, 1_000).map(|a| a.scope),
            Some(SCOPE_FULL.to_string())
        );
        Ok(())
    }

    /// A static secret comes back as `full`: it carries no claims at all, so
    /// it cannot express a narrower scope — the operator who wants least
    /// privilege mints a token.
    #[test]
    fn a_static_secret_comes_back_as_full() -> Result<(), TestError> {
        let v = verifier(VerifierConfig {
            static_keys: vec!["legacy-secret".to_string()],
            ..Default::default()
        });
        assert_eq!(
            v.verify_claims("legacy-secret", 1_000).map(|a| a.scope),
            Some(SCOPE_FULL.to_string())
        );
        assert_eq!(
            v.verify_claims("wrong-secret", 1_000),
            None,
            "a wrong static secret must yield no claims"
        );
        Ok(())
    }

    /// The `id` a token was minted with survives verification, and a static
    /// secret reports having none.
    ///
    /// This is the claim the MCP audit line names the caller by. It has to be
    /// the id verbatim: it is the same string the operator passed to
    /// `--token-id` and the same string they would write into
    /// `--api-revoked-file`/`--mcp-revoked-file`, so anything else breaks the
    /// hop from "this line" to "revoke that credential". A static secret is
    /// `None` rather than an empty string — the credential genuinely has no
    /// id, and a blank one would read like a token whose id happens to be
    /// empty.
    #[test]
    fn verify_claims_carries_the_token_id_and_a_static_secret_has_none() -> Result<(), TestError> {
        let token = mint(key_a(), "ci-runner-1", 2_000, AUDIENCE_API, SCOPE_READ);
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            static_keys: vec!["legacy-secret".to_string()],
            ..Default::default()
        });
        assert_eq!(
            v.verify_claims(&token, 1_000),
            Some(AcceptedToken {
                scope: SCOPE_READ.to_string(),
                id: Some("ci-runner-1".to_string()),
                legacy_audience: None,
                members: MemberScope::default(),
            }),
            "the id must come back exactly as minted, beside the scope"
        );
        assert_eq!(
            v.verify_claims("legacy-secret", 1_000),
            Some(AcceptedToken {
                scope: SCOPE_FULL.to_string(),
                id: None,
                legacy_audience: None,
                members: MemberScope::default(),
            }),
            "a static secret carries no id at all — absent, not empty"
        );
        Ok(())
    }

    /// A token minted with member patterns comes back reaching the members
    /// they match and no other; one minted without reaches every member.
    #[test]
    fn success_the_members_claim_round_trips_and_bounds_the_members() {
        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            audience: AUDIENCE_FLEET.to_string(),
            ..Default::default()
        });
        let patterns = ["edge-*".to_string(), "core-?".to_string()];
        let scoped = mint_claims(
            key_a(),
            &MintClaims {
                id: "reader-east",
                iat_unix: 1_000,
                exp_unix: 2_000,
                audience: AUDIENCE_FLEET,
                scope: SCOPE_INVENTORY,
                members: &patterns,
            },
        );
        let members = v.verify_claims(&scoped, 1_500).map(|a| a.members);
        assert_eq!(
            members,
            Some(MemberScope::of(patterns.to_vec())),
            "the patterns come back as minted"
        );
        let members = members.unwrap_or_default();
        for (member, reached) in [
            ("edge-a", true),
            ("edge-", true),
            ("core-1", true),
            ("core-12", false),
            ("west-a", false),
            ("xedge-a", false),
        ] {
            assert_eq!(members.admits(member), reached, "{member}");
        }
        let every = mint(key_a(), "reader", 2_000, AUDIENCE_FLEET, SCOPE_INVENTORY);
        assert!(
            v.verify_claims(&every, 1_500)
                .is_some_and(|a| a.members.is_every() && a.members.admits("west-a")),
            "a token without the claim reaches every member"
        );
    }

    /// `*` matches any run, `?` one character, and the rest literally,
    /// with backtracking over a `*` that took too little.
    #[test]
    fn success_member_patterns_match_as_globs() {
        for (pattern, text, want) in [
            ("*", "", true),
            ("*", "a", true),
            ("a*b*c", "aXbYbZc", true),
            ("a*b*c", "aXbYbZ", false),
            ("*-a", "edge-b-a", true),
            ("??", "ab", true),
            ("??", "abc", false),
            ("edge-a", "edge-a", true),
            ("edge-a", "edge-A", false),
        ] {
            assert_eq!(
                glob_matches(pattern.as_bytes(), text.as_bytes()),
                want,
                "{pattern:?} against {text:?}"
            );
        }
        assert!(MemberScope::check_pattern("edge-*").is_ok(), "a pattern");
        let long = "x".repeat(65);
        for bad in ["", "edge a", "edge/a", long.as_str()] {
            assert!(
                MemberScope::check_pattern(bad).is_err(),
                "{bad:?} is refused"
            );
        }
    }

    /// `verify_claims` applies the same non-scope checks as `verify`:
    /// expired, revoked, and wrong-audience tokens all yield no claims.
    /// Returning claims is not a relaxation of anything except the scope
    /// comparison, which the caller now owns.
    #[test]
    fn verify_claims_rejects_expired_revoked_and_wrong_audience() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revoked.txt");
        std::fs::write(&path, "revoked-claims-id\n")?;

        let v = verifier(VerifierConfig {
            signing_keys: vec![key_a().to_vec()],
            revoked_file: Some(path),
            ..Default::default()
        });

        let expired = mint(key_a(), "id1", 1_000, AUDIENCE_API, SCOPE_READ);
        assert_eq!(v.verify_claims(&expired, 1_000), None, "exp == now rejects");

        let revoked = mint(
            key_a(),
            "revoked-claims-id",
            2_000,
            AUDIENCE_API,
            SCOPE_READ,
        );
        assert_eq!(v.verify_claims(&revoked, 1_000), None, "revoked id rejects");

        let wrong_aud = mint(key_a(), "id2", 2_000, AUDIENCE_MCP, SCOPE_READ);
        assert_eq!(
            v.verify_claims(&wrong_aud, 1_000),
            None,
            "an mcp token must yield no claims on the api surface"
        );
        Ok(())
    }
    /// The two `is_unconfigured` answers agree for every credential shape.
    ///
    /// They were separate bodies computing the same predicate over parallel
    /// fields. `VerifierConfig`'s gates the MCP non-loopback bind refusal;
    /// `TokenVerifier`'s gates the REST bind refusal, the MCP auth layer, and
    /// the per-request bypass in `guard()` — which returns `Ok(())` for every
    /// request when it answers true.
    ///
    /// So a third credential source added to one and not the other allows the
    /// public bind while every request still short-circuits: unauthenticated
    /// REST and MCP on a non-loopback interface. Driven over all four states
    /// rather than asserting the two functions are spelled alike, because what
    /// matters is that they never disagree.
    #[test]
    fn both_unconfigured_answers_agree_for_every_credential_shape() -> Result<(), TestError> {
        for (label, signing, statics) in [
            ("neither", vec![], vec![]),
            ("signing only", vec![b"k".to_vec()], vec![]),
            ("static only", vec![], vec!["s".to_string()]),
            ("both", vec![b"k".to_vec()], vec!["s".to_string()]),
        ] {
            let cfg = VerifierConfig {
                signing_keys: signing,
                static_keys: statics,
                revoked_file: None,
                audience: AUDIENCE_API.to_string(),
            };
            let from_config = cfg.is_unconfigured();
            let from_verifier = TokenVerifier::new(cfg).is_unconfigured();
            assert_eq!(
                from_config, from_verifier,
                "{label}: the bind refusal and the per-request bypass must \
                 answer the same question the same way"
            );
        }
        Ok(())
    }

    /// Only the empty shape is unconfigured.
    ///
    /// The half the agreement test cannot see: two functions that both always
    /// answered `true` would agree perfectly and open every surface.
    #[test]
    fn a_configured_verifier_is_not_unconfigured() -> Result<(), TestError> {
        let empty = VerifierConfig {
            signing_keys: vec![],
            static_keys: vec![],
            revoked_file: None,
            audience: AUDIENCE_API.to_string(),
        };
        assert!(empty.is_unconfigured(), "no credentials means unconfigured");

        for (label, signing, statics) in [
            ("signing only", vec![b"k".to_vec()], vec![]),
            ("static only", vec![], vec!["s".to_string()]),
        ] {
            let cfg = VerifierConfig {
                signing_keys: signing,
                static_keys: statics,
                revoked_file: None,
                audience: AUDIENCE_API.to_string(),
            };
            assert!(
                !cfg.is_unconfigured(),
                "{label} is a credential source; treating it as unconfigured \
                 would bypass auth on every request"
            );
            assert!(!TokenVerifier::new(cfg).is_unconfigured(), "{label}");
        }
        Ok(())
    }
}
