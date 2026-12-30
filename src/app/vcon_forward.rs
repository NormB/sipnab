// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The vCon forwarder: `sipnab --vcon-forward <SPOOL_DIR>`.
//!
//! sipnab's capture process writes containers into an `--export-vcon-dir`
//! spool and makes no outbound connection for them. This mode is the separate
//! process that delivers that spool to a vCon store: it POSTs each container,
//! byte for byte, with one authentication header, and moves it out of the
//! spool by what the store answers.
//!
//! | The store answers | The forwarder |
//! |---|---|
//! | `2xx` | moves the container to the delivered directory |
//! | `401` or `403` | stops: sends nothing more, moves nothing, logs the status and the start of the answer, and exits 3 |
//! | `409`: the store holds another vCon with the uuid | compares the two, and replaces the stored one only with a container that holds everything it does (below) |
//! | any other `4xx` | moves it to the failed directory beside `<name>.error.json` |
//! | `5xx`, a timeout, or no connection | leaves it, and retries with a doubling delay |
//!
//! Before a container is sent, sipnab's own check reads it
//! ([`crate::output::query::vcon_validate`], what `--vcon-validate` runs). One
//! that breaks a rule is refused without being sent.
//!
//! # A uuid the store holds
//!
//! sipnab writes a call again when it has more to say of it, under the uuid
//! of the first version ([`crate::app::vcon_versions`]). A store answers `409`
//! to that. [`crate::app::vcon_contents::Contents::covers`] then decides from
//! the two containers:
//!
//! - The stored one holds everything this one does: nothing is sent, and the
//!   container counts as delivered.
//! - This one holds everything the stored one does, and more: it replaces it,
//!   with a `PUT` that names the version it replaces in `If-Match`
//!   ([RFC 9110 section 13.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.1)).
//! - Each holds something the other lacks, or the stored one cannot be read:
//!   it is refused, and the reason says so.
//!
//! What the store holds is known from two sources. The answer to an accepted
//! container names its place and version (`Location`, `ETag`), which the
//! forwarder keeps in the delivered directory as `<uuid>.etag` with what the
//! container held (a `Receipt`); the key then needs no scope but the one to
//! write. Without it the forwarder reads the stored vCon, which needs a key
//! that may.
//!
//! Every number it works by is a setting with a flag and a `[vcon_forward]`
//! key (see [`ForwardPlan::resolve`]), except the constants below, each of
//! which says why it is not one. A store kind ([`STORE_KINDS`]) supplies the
//! values a store of that kind needs, and an explicit setting overrides each.
//!
//! A `2xx` means the store ACCEPTED the container. It does not mean the store
//! kept it: the self-hosted conserver once answered `204` for a container it
//! then failed to store. So the forwarder reports "delivered", never "stored".
//!
//! The contract it reads the spool by is the one `docs/vcon-deliver.md` states: a
//! container appears whole, by rename, under a stable name, and a dot-prefixed
//! name is sipnab's staging file. A container sipnab rewrites under the same
//! name (the call changed) is a new container to the forwarder, and goes out
//! again.

use std::collections::HashMap;
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::app::vcon_contents::Contents;

// The spool's rules live in `spool`, shared with the fleet member's heartbeat
// spool, so the two read and write a spool the same way.
pub use crate::app::spool::{Verdict, backoff_delay, classify, pending};
pub(crate) use crate::app::spool::{sleep_unless_stopped, write_atomically};

// The HTTP client lives in `https_client`, shared with `sipnab g729 install`.
pub use crate::app::https_client::{Endpoint, UrlUse};
pub(crate) use crate::app::https_client::{
    TlsClient, client_config, client_config_with_cert, exchange, header_value, read_body,
    read_body_parts, read_head, read_quoted_body, status_of,
};

/// The most of a store's answer the stop reason quotes, in bytes.
///
/// Not a setting: the quote goes into one log line, and its only purpose is
/// to make the answer recognizable there (a CDN's `error code: 1010`). Nothing
/// is kept from a halted answer, so no deployment loses data by its length.
const MAX_HALT_BODY: usize = 200;

/// The largest credential the forwarder reads from a file, in bytes.
///
/// Not a setting: the file holds one header line, and common HTTP servers
/// refuse a longer one (Apache httpd's `LimitRequestFieldSize` defaults to
/// 8190 bytes, nginx's `large_client_header_buffers` to 8 KiB per line). The
/// same figure bounds how far past the kept part of an answer the forwarder
/// reads, so the credential is removed before the cut.
pub const MAX_AUTH_FILE: usize = 8 * 1024;

/// The longest container `uuid` the forwarder puts into a replace URL's path.
///
/// Not a setting: it describes the value, not the store. A vCon `uuid` is a
/// UUID, 36 characters in its text form; the limit refuses a value long
/// enough to be something else before it reaches a URL.
const MAX_UUID_LEN: usize = 64;

/// The shortest last word of the credential that [`AuthHeader::scrub`] also
/// removes on its own (the token of `Bearer <token>`).
///
/// Not a setting: a shorter word would remove ordinary words from a store's
/// answer, and a token shorter than this is not one a store issues.
const MIN_SCRUBBED_WORD: usize = 8;

/// What replaces the auth value in any text the forwarder keeps.
const REMOVED: &str = "[auth value removed]";

// The `User-Agent` every request carries lives in `https_client`, shared
// with the fleet member.
pub(crate) use crate::app::https_client::USER_AGENT;
use crate::tls_files::identity::{CertFiles, CertNames};

/// The flag that bounds an answer's status line and headers, quoted when an
/// answer passes it.
const MAX_HEAD_FLAG: &str = "--vcon-forward-max-response-head";

/// The flag that names the auth file, quoted in its errors.
const AUTH_FLAG: &str = "--vcon-forward-auth-file";

/// The key that names the auth file, quoted in its errors.
const AUTH_KEY: &str = "[vcon_forward] auth_file";

/// The flag and the environment variable that carry the credential itself,
/// quoted in their errors.
const AUTH_INLINE: &str = "--vcon-forward-auth (or SIPNAB_VCON_FORWARD_AUTH)";

/// Headers the forwarder writes itself, so the auth file may not name them.
///
/// Not a setting: they frame the HTTP request and are computed from it.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-type",
    "content-length",
    "transfer-encoding",
    "connection",
    "user-agent",
    "expect",
];

/// The one header that authenticates the forwarder to the store.
///
/// The value is a credential. Nothing prints it: `Debug` shows the name
/// alone, no error quotes it, and [`AuthHeader::scrub`] removes it from the
/// store's answers before the forwarder keeps them.
#[derive(Clone)]
pub struct AuthHeader {
    /// The header's name, as the file wrote it.
    name: String,
    /// The credential. Written to the request and nowhere else.
    value: String,
}

impl AuthHeader {
    /// Parse `Header-Name: value`, one header on one line.
    ///
    /// Spaces around the name and the value, and the line ending, are not
    /// part of either. Blank lines are passed over.
    ///
    /// # Errors
    ///
    /// No header, more than one, a name that is not an HTTP field name or is
    /// one the forwarder writes itself, an empty value, or a control
    /// character in the value. No message quotes the line: a file holding
    /// only a token is the commonest mistake, and the token is the secret.
    pub fn parse(text: &str) -> Result<Self, String> {
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let line = match lines.as_slice() {
            [one] => *one,
            [] => return Err("holds no header; write one line, `Header-Name: value`".into()),
            _ => {
                return Err(
                    "holds more than one line; the forwarder sends one header, `Header-Name: value`"
                        .into(),
                );
            }
        };
        let (name, value) = line
            .split_once(':')
            .ok_or("is not `Header-Name: value` (no colon on the line)")?;
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() || !name.bytes().all(is_field_name_byte) {
            return Err("names no valid HTTP header before the colon".into());
        }
        if RESERVED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(format!(
                "names `{name}`, which the forwarder writes itself; name the header that authenticates"
            ));
        }
        if value.is_empty() {
            return Err(format!("gives `{name}` no value"));
        }
        if value.chars().any(char::is_control) {
            return Err(format!(
                "gives `{name}` a value holding a control character"
            ));
        }
        Ok(Self {
            name: name.to_string(),
            value: value.to_string(),
        })
    }

    /// The header a credential stands for, for a store of `kind`: a
    /// `Header-Name: value` line is that header, whatever the kind. A kind
    /// with an auth header ([`KindFacts::auth_header`]) also takes the bare
    /// key, one line, and sends it in that header after the kind's prefix;
    /// the generic kind takes only the full line.
    ///
    /// # Errors
    ///
    /// As [`AuthHeader::parse`] for the generic kind; for another, no key,
    /// more than one line, or a control character. No message quotes the
    /// credential.
    pub fn from_credential(text: &str, kind: StoreKind) -> Result<Self, String> {
        let parsed = Self::parse(text);
        let Some((name, prefix)) = kind.facts().auth_header else {
            return parsed;
        };
        if parsed.is_ok() {
            return parsed;
        }
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let key = match lines.as_slice() {
            [one] => *one,
            [] => return Err("holds no key".into()),
            _ => return Err("holds more than one line; give the key, or one header line".into()),
        };
        if key.chars().any(char::is_control) {
            return Err("holds a key with a control character in it".into());
        }
        Ok(Self {
            name: name.to_string(),
            value: format!("{prefix}{key}"),
        })
    }

    /// Read the header from a secret file, refused when other users can read
    /// it ([`crate::privilege::read_private_file`], the rule every secret file
    /// sipnab reads follows). The generic kind's rule, with the flag named.
    ///
    /// # Errors
    ///
    /// As [`AuthHeader::read_file_for`].
    pub fn read_file(path: &Path) -> Result<Self, String> {
        Self::read_file_for(path, AUTH_FLAG, StoreKind::Generic)
    }

    /// Read the credential for a store of `kind` from a secret file, by
    /// [`AuthHeader::from_credential`]. `from` names the setting that named
    /// the file, for the messages.
    ///
    /// # Errors
    ///
    /// The file is refused, unreadable, larger than [`MAX_AUTH_FILE`], not
    /// UTF-8, or not a credential. Every message names `from` and the path,
    /// never the contents.
    pub fn read_file_for(path: &Path, from: &str, kind: StoreKind) -> Result<Self, String> {
        let shown = path.display();
        // Read before the privilege drop when this run drops; the private-file
        // rule is applied as the user reading it now. See
        // `crate::privilege::read_private_file`.
        let buf = crate::privilege::read_private_file(path, from, MAX_AUTH_FILE as u64 + 1)?;
        if buf.len() > MAX_AUTH_FILE {
            return Err(format!(
                "{from} '{shown}': larger than {MAX_AUTH_FILE} bytes; it holds one line"
            ));
        }
        let text =
            String::from_utf8(buf).map_err(|_| format!("{from} '{shown}': not UTF-8 text"))?;
        Self::from_credential(&text, kind).map_err(|e| format!("{from} '{shown}' {e}"))
    }

    /// The header's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The header line, `Name: value`, without its line ending, for a
    /// request and nowhere else.
    #[must_use]
    pub(crate) fn line(&self) -> String {
        format!("{}: {}", self.name, self.value)
    }

    /// `text` with every occurrence of the value replaced, and of its last
    /// word too: an `Authorization: Bearer <token>` value's token may be
    /// echoed without the scheme in front of it.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        let mut out = text.replace(&self.value, REMOVED);
        if let Some(word) = self.value.split_whitespace().last()
            && word != self.value
            && word.len() >= MIN_SCRUBBED_WORD
        {
            out = out.replace(word, REMOVED);
        }
        out
    }
}

impl std::fmt::Debug for AuthHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {REMOVED}", self.name)
    }
}

/// A `tchar` of [RFC 9110 section 5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): what an HTTP field name is made of.
fn is_field_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The kind of store a forwarder delivers to, or the fetcher
/// (`--vcon-fetch`) reads from: what it supplies for a setting that is not
/// given. One store per process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKind {
    /// Nothing supplied: every setting is explicit. The default.
    Generic,
    /// vcon.store, the hosted store.
    VconStore,
    /// A self-hosted vCon server (conserver), through its external ingress.
    Conserver,
    /// The vcon-mcp server's REST API. Read only: the forwarder does not
    /// deliver to it ([`crate::config::FORWARD_KINDS`] does not name it).
    VconMcp,
}

impl StoreKind {
    /// The kind one of [`crate::config::FETCH_KINDS`] names. The forwarder
    /// accepts only the ones [`crate::config::FORWARD_KINDS`] names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::Generic,
            Self::VconStore,
            Self::Conserver,
            Self::VconMcp,
        ]
        .into_iter()
        .find(|k| k.facts().name == name)
    }

    /// This kind's row of [`STORE_KINDS`].
    #[must_use]
    pub fn facts(self) -> &'static KindFacts {
        match self {
            Self::Generic => &STORE_KINDS[0],
            Self::VconStore => &STORE_KINDS[1],
            Self::Conserver => &STORE_KINDS[2],
            Self::VconMcp => &STORE_KINDS[3],
        }
    }
}

/// What a store wraps around the container its read endpoint returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Envelope {
    /// The answer is the container.
    Bare,
    /// The answer is the container with this top-level member added; the
    /// fetcher removes it.
    AddedMember(&'static str),
    /// The answer is an object holding the container in this member.
    Wrapped(&'static str),
}

/// What a store of one kind needs, as measured. An explicit setting
/// overrides each value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindFacts {
    /// The kind's name in `--vcon-forward-kind` and `[vcon_forward] kind`.
    pub name: &'static str,
    /// The path and query the kind appends to a URL that names no path.
    /// `None`: the URL is the endpoint as written.
    pub ingest_path: Option<&'static str>,
    /// The header a bare key is sent in, and the text before the key in its
    /// value. `None`: the credential is a full `Header-Name: value` line.
    pub auth_header: Option<(&'static str, &'static str)>,
    /// What the store answers for a uuid it already holds: `Some(status)`
    /// when it refuses the duplicate with that status (a replace URL then
    /// applies), `None` when the duplicate replaces the held container, the
    /// store answers it with a status that is not a refusal, or nothing was
    /// measured.
    pub duplicate_status: Option<u16>,
    /// The statuses, inclusive, that count as delivered.
    pub delivered: (u16, u16),
    /// The path the fetcher appends to a base URL to read one container,
    /// `{uuid}` standing for its uuid. `None`: the URL is a template that
    /// holds `{uuid}` itself.
    pub read_path: Option<&'static str>,
    /// What the read endpoint wraps around the container.
    pub envelope: Envelope,
}

/// One row per store kind, in the order of [`crate::config::FETCH_KINDS`].
/// The one place each kind's facts live.
///
/// vcon.store, measured against `https://api.vcon.store` on 2026-10-11:
/// `POST /v1/vcons` with `Authorization: Bearer <key>` answered `201` for a
/// new uuid, including a `recording` Dialog Object with no `parties` and no
/// content, and `409` with `{"error":"vCon already exists",...}` naming
/// `use PUT to replace it` for a uuid it already held. `PUT /v1/vcons/{uuid}`
/// with a body of that uuid answered `200` and replaced the held container,
/// as a read-back showed. So the kind names `409` as its duplicate status, and
/// `--vcon-forward-replace-url <base>/v1/vcons/{uuid}` turns that refusal
/// into a replace; without it the container goes to the failed directory.
/// The replace stays opt-in: overwriting a held container is the operator's
/// decision. On 2026-10-09 the same store answered `500` for a held uuid, and
/// on 2026-10-07 `400` for the `extensions` array and for a Dialog Object
/// without `type` and `parties`.
///
/// conserver, measured against the self-hosted vCon server in the development lab on
/// 2026-10-07: `POST /vcon/external-ingress?ingress_list=sipnab` with
/// `x-conserver-api-token: <key>` answered `204` for a new container, and
/// `GET /vcon/{uuid}` then returned it with an `amended` member added; `204`
/// for the same uuid again, and the read-back then showed the second copy;
/// `422` for a body that is not JSON and for one without `uuid`; `403` with
/// no key or a wrong one. `ingress_list=sipnab` names the ingress list the
/// sipnab setup in `docs/vcon-sipnab.md` creates.
///
/// The read paths, from each store's own description of its API:
///
/// - vcon.store: `GET /v1/vcons/{uuid}` in its OpenAPI document (vendored at
///   `tests/schemas/vcon-store-openapi.json`), `200` with the vCon, `404`
///   when no vCon has that uuid. The answer also carries a top-level `_meta`
///   member the document does not list (measured 2026-10-09), which is the
///   store's and not the container's, so the fetcher removes it.
/// - conserver: `GET /vcon/{vcon_uuid}` in `api/api.py` of
///   `vcon-dev/vcon-server`, behind the same `x-conserver-api-token` check as
///   every other route of its API router: `200` with the vCon itself, `404`
///   when it holds none, `403` for a key it does not hold.
/// - vcon-mcp: `GET /vcons/:uuid` under the REST base path `/api/v1` in
///   `src/api/routes/vcons.ts` and `src/api/rest-router.ts` of
///   `vcon-dev/vcon-mcp`, with `Authorization: Bearer <token>` by default
///   (`src/api/auth.ts`): `200` with `{"success": true, "vcon": {...}}`,
///   `404` when it holds none, `401` for a missing or unknown token. The
///   fetcher keeps the `vcon` member.
pub const STORE_KINDS: [KindFacts; 4] = [
    KindFacts {
        name: "generic",
        ingest_path: None,
        auth_header: None,
        duplicate_status: None,
        delivered: (200, 299),
        read_path: None,
        envelope: Envelope::Bare,
    },
    KindFacts {
        name: "vcon-store",
        ingest_path: Some("/v1/vcons"),
        auth_header: Some(("Authorization", "Bearer ")),
        duplicate_status: Some(409),
        delivered: (200, 299),
        read_path: Some("/v1/vcons/{uuid}"),
        envelope: Envelope::AddedMember("_meta"),
    },
    KindFacts {
        name: "conserver",
        ingest_path: Some("/vcon/external-ingress?ingress_list=sipnab"),
        auth_header: Some(("x-conserver-api-token", "")),
        duplicate_status: None,
        delivered: (200, 299),
        read_path: Some("/vcon/{uuid}"),
        envelope: Envelope::Bare,
    },
    KindFacts {
        name: "vcon-mcp",
        ingest_path: None,
        auth_header: Some(("Authorization", "Bearer ")),
        duplicate_status: None,
        delivered: (200, 299),
        read_path: Some("/api/v1/vcons/{uuid}"),
        envelope: Envelope::Wrapped("vcon"),
    },
];

/// The top-level members of a JSON object, in their order, each value's
/// bytes as written.
pub(crate) struct Members(pub(crate) Vec<(String, Box<serde_json::value::RawValue>)>);

impl<'de> serde::Deserialize<'de> for Members {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        /// Collects the members of one map.
        struct Collect;
        impl<'de> serde::de::Visitor<'de> for Collect {
            type Value = Members;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Members, A::Error> {
                let mut out = Vec::new();
                while let Some(member) = map.next_entry()? {
                    out.push(member);
                }
                Ok(Members(out))
            }
        }
        de.deserialize_map(Collect)
    }
}

/// The most bytes of a gzip format container [`inflated`] takes.
pub(crate) fn inflated_max() -> usize {
    usize::try_from(crate::config::FETCH_MAX_SIZE.default).unwrap_or(usize::MAX)
}

/// The JSON text of `container`: a gzip format container
/// (draft-ietf-vcon-vcon-core-05 section 7.2) inflated, any other as it is.
///
/// # Errors
///
/// It does not inflate, or inflates past [`inflated_max`].
pub(crate) fn inflated(container: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>, String> {
    if container.starts_with(&crate::output::vcon_jose::GZIP_MAGIC) {
        return crate::output::vcon_jose::gunzip_capped(container, inflated_max()).map(Into::into);
    }
    Ok(container.into())
}

/// The `uuid` a container carries, checked for use in a URL path.
///
/// # Errors
///
/// Not JSON, no `uuid`, or a `uuid` that is empty, longer than 64 characters
/// or holds a character outside `[0-9A-Za-z-]`. A gzip format container is
/// inflated first, up to the `--vcon-fetch-max-size` default; one that does
/// not inflate, or inflates past it, is refused.
pub fn container_uuid(container: &[u8]) -> Result<String, String> {
    let doc: serde_json::Value = serde_json::from_slice(&inflated(container)?)
        .map_err(|e| format!("the container is not JSON: {e}"))?;
    // The signed and encrypted forms carry the uuid in a header, readable
    // without the key (draft-ietf-vcon-vcon-core-05 sections 6.2.2 and
    // 5.3.1).
    let uuid = doc
        .get("uuid")
        .or_else(|| doc.get("unprotected").and_then(|h| h.get("uuid")))
        .or_else(|| {
            doc.get("signatures")
                .and_then(|s| s.get(0))
                .and_then(|s| s.get("header"))
                .and_then(|h| h.get("uuid"))
        })
        .and_then(serde_json::Value::as_str)
        .ok_or("the container carries no `uuid`")?;
    if !is_path_uuid(uuid) {
        return Err("the container's `uuid` is not one a URL path may carry".into());
    }
    Ok(uuid.to_string())
}

/// Whether `uuid` is one a URL path may carry: 1 to 64 characters, each in
/// `[0-9A-Za-z-]`. The one rule for a uuid the forwarder puts into a replace
/// URL and the fetcher into a read URL and a file name.
#[must_use]
pub fn is_path_uuid(uuid: &str) -> bool {
    !uuid.is_empty()
        && uuid.len() <= MAX_UUID_LEN
        && uuid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The suffix of the file the forwarder keeps an accepted container's
/// [`Receipt`] in: `<uuid>.etag`. Not `.json`, which every spool reader takes
/// for a container.
const RECEIPT_SUFFIX: &str = ".etag";

/// What a store answered to a container it accepted, and what that container
/// held: enough to replace it with a later version that holds more.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Receipt {
    /// The path of the stored vCon on the store, from `Location`.
    location: String,
    /// The stored version, from `ETag`, quotes included.
    etag: String,
    /// SHA-256 of the bytes sent, in hexadecimal.
    sha256: String,
    /// What the container held.
    contents: Contents,
}

/// The suffix of the record the forwarder writes beside a refused container:
/// `<name>.error.json`.
pub const ERROR_RECORD_SUFFIX: &str = ".error.json";

/// Where delivered containers go when no setting says otherwise.
#[must_use]
pub fn default_done_dir(spool: &Path) -> PathBuf {
    spool.join("delivered")
}

/// Where refused containers go when no setting says otherwise.
#[must_use]
pub fn default_failed_dir(spool: &Path) -> PathBuf {
    spool.join("failed")
}

/// The refused containers in a failed directory, by name, sorted.
///
/// [`pending`]'s rule, less the `<name>.error.json` records that sit beside
/// the containers: a record also ends in `.json`, and is not a container.
///
/// # Errors
///
/// The directory cannot be read.
pub fn failed_containers(dir: &Path) -> std::io::Result<Vec<String>> {
    Ok(pending(dir)?
        .into_iter()
        .filter(|name| !name.ends_with(ERROR_RECORD_SUFFIX))
        .collect())
}

/// The `<name>.error.json` record the forwarder writes beside a refused
/// container.
///
/// One type for the writer and for every reader, so the file and what a
/// reader expects of it cannot drift. Fields are declared in alphabetical
/// order, which is the order the record has always been written in.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct FailureRecord {
    /// When the forwarder wrote the record, RFC 3339 UTC.
    pub at: String,
    /// The start of the store's answer, with the auth value removed. Null when
    /// the container was refused before it was sent.
    pub body: Option<String>,
    /// Whether the forwarder cut `body` to `--vcon-forward-max-error-body`, or
    /// the answer was longer than it read.
    pub body_truncated: bool,
    /// The container's file name.
    pub file: String,
    /// `POST` or `PUT`. Null when the container was refused before it was sent.
    pub method: Option<String>,
    /// Why the container was refused, in words: what the store's answer says,
    /// or what the forwarder found. Null in a record a release before 0.5.303
    /// wrote for a store's answer.
    pub reason: Option<String>,
    /// The status the store answered with. Null when the container was refused
    /// before it was sent.
    pub status: Option<u16>,
    /// The URL the request went to. Null when the container was refused before
    /// it was sent.
    pub url: Option<String>,
}

/// How a container's retries are spaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    /// Seconds before the first retry. See
    /// [`crate::config::FORWARD_BACKOFF_FIRST`].
    pub first_secs: u64,
    /// The longest wait between retries, in seconds. See
    /// [`crate::config::FORWARD_BACKOFF_CAP`].
    pub cap_secs: u64,
}

impl Default for BackoffPolicy {
    /// The declared defaults.
    fn default() -> Self {
        Self {
            first_secs: crate::config::FORWARD_BACKOFF_FIRST.default,
            cap_secs: crate::config::FORWARD_BACKOFF_CAP.default,
        }
    }
}

/// How much of a store's answer the forwarder reads and keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    /// The most bytes of the status line and headers read. See
    /// [`crate::config::FORWARD_MAX_RESPONSE_HEAD`].
    pub response_head: usize,
    /// The most bytes of a refusal's body a failure record keeps. See
    /// [`crate::config::FORWARD_MAX_ERROR_BODY`].
    pub error_body: usize,
}

impl ReadLimits {
    /// The limits from two byte counts. Both settings accept at most
    /// `u32::MAX`, which every target's `usize` holds; a larger count reads
    /// as `usize::MAX`.
    #[must_use]
    pub fn from_bytes(response_head: u64, error_body: u64) -> Self {
        Self {
            response_head: usize::try_from(response_head).unwrap_or(usize::MAX),
            error_body: usize::try_from(error_body).unwrap_or(usize::MAX),
        }
    }
}

impl Default for ReadLimits {
    /// The declared defaults.
    fn default() -> Self {
        Self::from_bytes(
            crate::config::FORWARD_MAX_RESPONSE_HEAD.default,
            crate::config::FORWARD_MAX_ERROR_BODY.default,
        )
    }
}

/// Everything one forwarder needs.
#[derive(Debug, Clone)]
pub struct ForwardSettings {
    /// The `--export-vcon-dir` spool it drains.
    pub spool: PathBuf,
    /// Where it POSTs each container.
    pub url: Endpoint,
    /// Whether `replace_url` may be `http://`, to this machine only.
    pub allow_http: bool,
    /// The URL template a `409` is PUT to, `{uuid}` filled in.
    pub replace_url: Option<String>,
    /// The one authentication header.
    pub auth: AuthHeader,
    /// Where a delivered container goes.
    pub done_dir: PathBuf,
    /// Where a refused container goes, beside its `.error.json` record.
    pub failed_dir: PathBuf,
    /// The connect, read and write timeout.
    pub timeout: Duration,
    /// The only CA file trusted for HTTPS; the host's bundle when `None`.
    pub ca: Option<PathBuf>,
    /// A CA file trusted for HTTPS in addition to the host's bundle.
    pub extra_ca: Option<PathBuf>,
    /// The client certificate (PEM chain) to present to a store that asks
    /// for one.
    pub client_cert: Option<PathBuf>,
    /// The private key (PEM) of `client_cert`.
    pub client_key: Option<PathBuf>,
    /// The kind of store: which statuses count as delivered.
    pub kind: StoreKind,
    /// How retries are spaced.
    pub backoff: BackoffPolicy,
    /// How much of an answer is read and kept.
    pub limits: ReadLimits,
    /// Where lifecycle statements are registered; `None` registers nothing.
    pub scitt: Option<crate::app::vcon_scitt::ScittSettings>,
    /// The `Content-Type` of a JSON container, one of
    /// [`crate::config::FORWARD_CONTENT_TYPES`]. A gzip format container
    /// goes as `application/vcon+gzip` whatever this says
    /// ([`body_content_type`]).
    pub content_type: String,
}

/// Where the credential comes from, resolved but not yet read.
#[derive(Clone)]
pub enum Credential {
    /// The header itself, from `--vcon-forward-auth` or
    /// `SIPNAB_VCON_FORWARD_AUTH`.
    Header(AuthHeader),
    /// A file that holds it, and the setting that named the file.
    File {
        /// The file.
        path: PathBuf,
        /// `--vcon-forward-auth-file` or `[vcon_forward] auth_file`, for
        /// the messages.
        from: &'static str,
        /// Where `from` was given, which sets the exit code when the file
        /// is refused.
        origin: crate::settings::Origin,
    },
}

impl std::fmt::Debug for Credential {
    /// The header's name, or the file's path. Never the value, and not the
    /// setting that named the file: a flag and its key that name the same
    /// file are the same credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header(h) => write!(f, "Header({h:?})"),
            Self::File { path, .. } => write!(f, "File({path:?})"),
        }
    }
}

/// Every forwarder setting, resolved from the flags and the `[vcon_forward]`
/// keys, before any file is read.
#[derive(Debug, Clone)]
pub struct ForwardPlan {
    /// The spool.
    pub spool: PathBuf,
    /// The kind of store.
    pub kind: StoreKind,
    /// Where each container is POSTed.
    pub url: Endpoint,
    /// Whether an `http://` URL to this machine is allowed.
    pub allow_http: bool,
    /// The URL template a `409` is PUT to.
    pub replace_url: Option<String>,
    /// Where the credential comes from.
    pub credential: Credential,
    /// Where a delivered container goes.
    pub done_dir: PathBuf,
    /// Where a refused container goes.
    pub failed_dir: PathBuf,
    /// The connect, read and write timeout.
    pub timeout: Duration,
    /// The wait between passes.
    pub interval: Duration,
    /// The only CA file trusted for HTTPS.
    pub ca: Option<PathBuf>,
    /// A CA file trusted for HTTPS in addition to the host's bundle.
    pub extra_ca: Option<PathBuf>,
    /// The client certificate (PEM chain) to present to a store that asks
    /// for one.
    pub client_cert: Option<PathBuf>,
    /// The private key (PEM) of `client_cert`.
    pub client_key: Option<PathBuf>,
    /// How retries are spaced.
    pub backoff: BackoffPolicy,
    /// How much of an answer is read and kept.
    pub limits: ReadLimits,
    /// The transparency service lifecycle statements are registered with.
    pub scitt: Option<ScittPlan>,
    /// The `Content-Type` of a JSON container.
    pub content_type: String,
}

/// A file a SCITT setting names, the setting that named it, and where that
/// setting was given.
#[derive(Clone)]
pub struct NamedFile {
    /// The file.
    pub path: PathBuf,
    /// The flag or key, for the messages.
    pub from: &'static str,
    /// Where it was given, which sets the exit code when the file is refused.
    pub origin: crate::settings::Origin,
}

/// The SCITT settings, resolved from the flags and the `[vcon_forward]`
/// keys, before any file is read.
#[derive(Debug, Clone)]
pub struct ScittPlan {
    /// The transparency service's base URL.
    pub url: Endpoint,
    /// The file holding its auth header.
    pub auth_file: Option<NamedFile>,
    /// The only CA file trusted for an `https://` service.
    pub ca: Option<PathBuf>,
    /// The PEM private key.
    pub sign_key: NamedFile,
    /// Its PEM certificate chain; without one a statement names the key by
    /// its thumbprint.
    pub sign_cert: Option<NamedFile>,
    /// The statements' `iss`.
    pub issuer: String,
}

/// The path alone: a flag and its key that name the same file are the same
/// setting.
impl std::fmt::Debug for NamedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "File({:?})", self.path)
    }
}

/// The file named by `flag`, else by `key`.
fn named_file(
    flag: Option<&PathBuf>,
    flag_name: &'static str,
    key: Option<&PathBuf>,
    key_name: &'static str,
) -> Option<NamedFile> {
    use crate::settings::Origin;
    flag.map(|p| (p, flag_name, Origin::CommandLine))
        .or_else(|| key.map(|p| (p, key_name, Origin::ConfigFile)))
        .map(|(path, from, origin)| NamedFile {
            path: path.clone(),
            from,
            origin,
        })
}

/// The SCITT settings in force: `None` when no SCITT setting is given.
///
/// # Errors
///
/// A SCITT setting without the URL; the URL without a signing key, its
/// certificate chain or an issuer; a URL that does not parse; an issuer
/// that is not a URI. Each names the flag or key.
fn scitt_plan(
    args: &crate::cli::VconForwardArgs,
    keys: &crate::config::VconForwardConfig,
) -> Result<Option<ScittPlan>, String> {
    let url = pick_text(
        args.vcon_forward_scitt_url.as_deref(),
        "--vcon-forward-scitt-url",
        keys.scitt_url.as_deref(),
        "[vcon_forward] scitt_url",
    );
    let issuer = pick_text(
        args.vcon_forward_scitt_issuer.as_deref(),
        "--vcon-forward-scitt-issuer",
        keys.scitt_issuer.as_deref(),
        "[vcon_forward] scitt_issuer",
    );
    let auth_file = named_file(
        args.vcon_forward_scitt_auth_file.as_ref(),
        "--vcon-forward-scitt-auth-file",
        keys.scitt_auth_file.as_ref(),
        "[vcon_forward] scitt_auth_file",
    );
    let ca = named_file(
        args.vcon_forward_scitt_ca.as_ref(),
        "--vcon-forward-scitt-ca",
        keys.scitt_ca.as_ref(),
        "[vcon_forward] scitt_ca",
    );
    let sign_key = named_file(
        args.vcon_forward_scitt_sign_key.as_ref(),
        "--vcon-forward-scitt-sign-key",
        keys.scitt_sign_key.as_ref(),
        "[vcon_forward] scitt_sign_key",
    );
    let sign_cert = named_file(
        args.vcon_forward_scitt_sign_cert.as_ref(),
        "--vcon-forward-scitt-sign-cert",
        keys.scitt_sign_cert.as_ref(),
        "[vcon_forward] scitt_sign_cert",
    );
    let Some((url_text, url_from)) = url else {
        let given = [
            issuer.map(|(_, from)| from),
            auth_file.as_ref().map(|f| f.from),
            ca.as_ref().map(|f| f.from),
            sign_key.as_ref().map(|f| f.from),
            sign_cert.as_ref().map(|f| f.from),
        ];
        return match given.into_iter().flatten().next() {
            Some(from) => Err(format!(
                "{from} needs --vcon-forward-scitt-url ([vcon_forward] scitt_url): the \
                 transparency service the lifecycle statements go to"
            )),
            None => Ok(None),
        };
    };
    let url = Endpoint::parse(
        url_text,
        UrlUse::FORWARDER_SCITT,
        keys.allow_http.unwrap_or(false),
    )
    .map_err(|e| format!("{url_from} {e}"))?;
    let need = |what: &str, flag: &str| {
        format!(
            "{url_from} needs {flag} ([vcon_forward] {what}): the lifecycle statements are \
             signed"
        )
    };
    let sign_key =
        sign_key.ok_or_else(|| need("scitt_sign_key", "--vcon-forward-scitt-sign-key"))?;
    let (issuer, issuer_from) = issuer.ok_or_else(|| {
        format!(
            "{url_from} needs --vcon-forward-scitt-issuer ([vcon_forward] scitt_issuer): the \
             URI each statement names as its issuer"
        )
    })?;
    if !crate::app::vcon_scitt::is_uri(issuer) {
        return Err(format!(
            "{issuer_from} {issuer:?} is not a URI: give a scheme and more, such as \
             https://pbx.example.com/sipnab, of 1 to {} characters",
            crate::app::vcon_scitt::MAX_ISSUER_LEN
        ));
    }
    Ok(Some(ScittPlan {
        url,
        auth_file,
        ca: ca.map(|f| f.path),
        sign_key,
        sign_cert,
        issuer: issuer.to_owned(),
    }))
}

impl ScittPlan {
    /// The settings to run with, the key, chain and auth file read.
    ///
    /// # Errors
    ///
    /// A file is refused or does not load, with the
    /// [`crate::settings::Origin`] of the setting that named it.
    fn into_settings(
        self,
    ) -> Result<crate::app::vcon_scitt::ScittSettings, (crate::settings::Origin, String)> {
        let key = {
            let f = &self.sign_key;
            let mut text = String::new();
            sipnab_common::private_file::open_private_file(&f.path, f.from)
                .and_then(|mut file| {
                    file.read_to_string(&mut text)
                        .map_err(|e| format!("{} '{}': {e}", f.from, f.path.display()))
                })
                .map_err(|e| (f.origin, e))?;
            text
        };
        let signer = match &self.sign_cert {
            Some(cert) => {
                let chain = std::fs::read_to_string(&cert.path).map_err(|e| {
                    (
                        cert.origin,
                        format!("{} '{}': {e}", cert.from, cert.path.display()),
                    )
                })?;
                crate::app::vcon_scitt::ScittSigner::from_pem(&key, &chain).map_err(|e| {
                    (
                        self.sign_key.origin,
                        format!("{} and {}: {e}", self.sign_key.from, cert.from),
                    )
                })?
            }
            None => crate::app::vcon_scitt::ScittSigner::from_key_pem(&key)
                .map_err(|e| (self.sign_key.origin, format!("{}: {e}", self.sign_key.from)))?,
        };
        tracing::info!(
            "SCITT statements are signed {} by the key with the thumbprint {}",
            signer.algorithm(),
            signer.thumbprint()
        );
        let auth = self
            .auth_file
            .map(|f| {
                AuthHeader::read_file_for(&f.path, f.from, StoreKind::Generic)
                    .map_err(|e| (f.origin, e))
            })
            .transpose()?;
        Ok(crate::app::vcon_scitt::ScittSettings {
            url: self.url,
            auth,
            ca: self.ca,
            signer: Arc::new(signer),
            issuer: self.issuer,
        })
    }
}

/// Which step of [`ForwardPlan::resolve_refusal`] refused a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolveStep {
    /// The store's URL did not parse.
    Url,
    /// The replace URL did not parse.
    ReplaceUrl,
    /// The transparency service's URL did not parse.
    ScittUrl,
    /// Anything else, each of which involves a flag.
    Other,
    /// A refusal of the config file's keys alone.
    Keys,
}

/// What the forwarder's trust refusals call its settings and its peer.
const FORWARD_TRUST: crate::tls_files::TrustNames<'static> = crate::tls_files::TrustNames {
    ca: "--vcon-forward-ca",
    extra: "--vcon-forward-extra-ca",
    issuer: "the store's CA",
};

/// The settings of the client certificate the forwarder presents.
const FORWARD_CERT: CertNames = CertNames {
    cert: "--vcon-forward-client-cert",
    key: "--vcon-forward-client-key",
};

/// The names the transparency service's trust errors carry. The service has
/// no `extra_ca`, so `extra` is never named.
const SCITT_TRUST: crate::tls_files::TrustNames<'static> = crate::tls_files::TrustNames {
    ca: "--vcon-forward-scitt-ca",
    extra: "--vcon-forward-scitt-ca",
    issuer: "the transparency service's CA",
};

/// The value in force of a text setting, and the name of where it came from:
/// the flag, else the key.
fn pick_text<'a>(
    flag: Option<&'a str>,
    flag_name: &'static str,
    key: Option<&'a str>,
    key_name: &'static str,
) -> Option<(&'a str, &'static str)> {
    flag.map(|v| (v, flag_name))
        .or_else(|| key.map(|v| (v, key_name)))
}

/// A whole-number setting's value in force, checked by its one rule, with
/// where it came from.
fn pick_number(
    number: crate::config::ForwardNumber,
    flag: Option<u64>,
    key: Option<u64>,
) -> Result<(u64, String), String> {
    let (value, from) = number.pick(flag, key);
    number.check(value).map_err(|e| format!("{from}: {e}"))?;
    Ok((value, from))
}

impl ForwardPlan {
    /// Resolve every setting: the flag, else the `[vcon_forward]` key, else
    /// the store kind's value, else the declared default. Reads no file.
    ///
    /// # Errors
    ///
    /// No URL or no credential from any source; the credential from more
    /// than one; a URL, replace URL or number its flag's rule refuses; a
    /// first back-off longer than the cap; an unknown kind name.
    /// Each message names the flag or key the value came from, and none
    /// quotes the credential.
    pub fn resolve(
        args: &crate::cli::VconForwardArgs,
        keys: &crate::config::VconForwardConfig,
    ) -> Result<Self, String> {
        Self::resolve_refusal(args, keys).map_err(|(_, message)| message)
    }

    /// [`Self::resolve`], with where a refused value came from.
    ///
    /// Only the URL and the replace URL can be refused here from the config
    /// file alone: a `[vcon_forward]` number or kind name was refused when
    /// the file loaded, and every other refusal involves a flag or is a
    /// setting `--vcon-forward` needs and nothing gave.
    ///
    /// # Errors
    ///
    /// As [`Self::resolve`], each message with its
    /// [`crate::settings::Origin`].
    pub fn resolve_refusal(
        args: &crate::cli::VconForwardArgs,
        keys: &crate::config::VconForwardConfig,
    ) -> Result<Self, (crate::settings::Origin, String)> {
        use crate::settings::Origin;
        let flag = |message: String| (Origin::CommandLine, message);
        let url_origin = Origin::of(args.vcon_forward_url.is_some());
        let replace_origin = Origin::of(args.vcon_forward_replace_url.is_some());
        let scitt_url_origin = Origin::of(args.vcon_forward_scitt_url.is_some());
        Self::resolve_inner(args, keys).map_err(|(step, message)| match step {
            ResolveStep::Url => (url_origin, message),
            ResolveStep::ReplaceUrl => (replace_origin, message),
            ResolveStep::ScittUrl => (scitt_url_origin, message),
            ResolveStep::Other => flag(message),
            ResolveStep::Keys => (Origin::ConfigFile, message),
        })
    }

    /// The body of [`Self::resolve_refusal`]: each refusal with the step that
    /// made it.
    fn resolve_inner(
        args: &crate::cli::VconForwardArgs,
        keys: &crate::config::VconForwardConfig,
    ) -> Result<Self, (ResolveStep, String)> {
        let other = |message: String| (ResolveStep::Other, message);
        use crate::config::{
            FORWARD_BACKOFF_CAP, FORWARD_BACKOFF_FIRST, FORWARD_INTERVAL, FORWARD_MAX_ERROR_BODY,
            FORWARD_MAX_RESPONSE_HEAD, FORWARD_TIMEOUT,
        };
        let spool = args
            .vcon_forward
            .clone()
            .ok_or_else(|| other("--vcon-forward names no spool".to_string()))?;
        let kind = match pick_text(
            args.vcon_forward_kind.as_deref(),
            "--vcon-forward-kind",
            keys.kind.as_deref(),
            "[vcon_forward] kind",
        ) {
            Some((name, from)) => StoreKind::from_name(name)
                .filter(|_| crate::config::FORWARD_KINDS.contains(&name))
                .ok_or_else(|| other(format!("{from}: {name:?} is not a store kind")))?,
            None => StoreKind::Generic,
        };
        let facts = kind.facts();
        let (url_text, url_from) = pick_text(
            args.vcon_forward_url.as_deref(),
            "--vcon-forward-url",
            keys.url.as_deref(),
            "[vcon_forward] url",
        )
        .ok_or_else(|| {
            other(
                "--vcon-forward needs the store's URL: give --vcon-forward-url, or \
                 [vcon_forward] url in the config file"
                    .to_string(),
            )
        })?;
        let allow_http = keys.allow_http.unwrap_or(false);
        let mut url = Endpoint::parse(url_text, UrlUse::FORWARDER, allow_http)
            .map_err(|e| (ResolveStep::Url, format!("{url_from} {e}")))?;
        if let Some(path) = facts.ingest_path
            && url.target == "/"
        {
            path.clone_into(&mut url.target);
        }
        let replace = pick_text(
            args.vcon_forward_replace_url.as_deref(),
            "--vcon-forward-replace-url",
            keys.replace_url.as_deref(),
            "[vcon_forward] replace_url",
        );
        if let Some((template, from)) = replace {
            replace_endpoint(template, "0", allow_http)
                .map_err(|e| (ResolveStep::ReplaceUrl, format!("{from} {e}")))?;
        }
        let credential = credential(args, keys, kind).map_err(other)?;
        // The SCITT URL is parsed first on its own, so its refusal carries
        // the origin of the URL (flag or key) rather than a flag's exit code.
        if let Some((text, from)) = pick_text(
            args.vcon_forward_scitt_url.as_deref(),
            "--vcon-forward-scitt-url",
            keys.scitt_url.as_deref(),
            "[vcon_forward] scitt_url",
        ) {
            Endpoint::parse(text, UrlUse::FORWARDER_SCITT, allow_http)
                .map_err(|e| (ResolveStep::ScittUrl, format!("{from} {e}")))?;
        }
        let scitt = scitt_plan(args, keys).map_err(other)?;
        let interval = pick_number(FORWARD_INTERVAL, args.vcon_forward_interval, keys.interval)
            .map_err(other)?;
        let timeout =
            pick_number(FORWARD_TIMEOUT, args.vcon_forward_timeout, keys.timeout).map_err(other)?;
        let first = pick_number(
            FORWARD_BACKOFF_FIRST,
            args.vcon_forward_backoff_first,
            keys.backoff_first,
        )
        .map_err(other)?;
        let cap = pick_number(
            FORWARD_BACKOFF_CAP,
            args.vcon_forward_backoff_cap,
            keys.backoff_cap,
        )
        .map_err(other)?;
        if let Some(problem) =
            crate::config::forward_backoff_problem((first.0, &first.1), (cap.0, &cap.1))
        {
            return Err(other(problem));
        }
        let head = pick_number(
            FORWARD_MAX_RESPONSE_HEAD,
            args.vcon_forward_max_response_head,
            keys.max_response_head,
        )
        .map_err(other)?;
        let body = pick_number(
            FORWARD_MAX_ERROR_BODY,
            args.vcon_forward_max_error_body,
            keys.max_error_body,
        )
        .map_err(other)?;
        let (ca, extra_ca) = crate::config::trust_pair(
            (
                args.vcon_forward_ca.as_ref(),
                args.vcon_forward_extra_ca.as_ref(),
            ),
            (keys.ca.as_ref(), keys.extra_ca.as_ref()),
        );
        if ca.is_some() && extra_ca.is_some() {
            return Err((
                ResolveStep::Keys,
                crate::config::trust_keys_conflict("vcon_forward", "ca", "extra_ca"),
            ));
        }
        Ok(Self {
            done_dir: args
                .vcon_forward_done
                .clone()
                .or_else(|| keys.done.clone())
                .unwrap_or_else(|| default_done_dir(&spool)),
            failed_dir: args
                .vcon_forward_failed
                .clone()
                .or_else(|| keys.failed.clone())
                .unwrap_or_else(|| default_failed_dir(&spool)),
            ca,
            extra_ca,
            allow_http,
            client_cert: args
                .vcon_forward_client_cert
                .clone()
                .or_else(|| keys.client_cert.clone()),
            client_key: args
                .vcon_forward_client_key
                .clone()
                .or_else(|| keys.client_key.clone()),
            replace_url: replace.map(|(t, _)| t.to_string()),
            spool,
            kind,
            url,
            credential,
            timeout: Duration::from_secs(timeout.0),
            interval: Duration::from_secs(interval.0),
            backoff: BackoffPolicy {
                first_secs: first.0,
                cap_secs: cap.0,
            },
            limits: ReadLimits::from_bytes(head.0, body.0),
            scitt,
            content_type: args
                .vcon_forward_content_type
                .as_deref()
                .or(keys.content_type.as_deref())
                .unwrap_or(crate::config::FORWARD_CONTENT_TYPES[0])
                .to_owned(),
        })
    }

    /// The settings to run with, the credential read, and the wait between
    /// passes.
    ///
    /// # Errors
    ///
    /// The credential's file is refused or holds no credential, with the
    /// [`crate::settings::Origin`] of the setting that named the file:
    /// `--vcon-forward-auth-file` or `[vcon_forward] auth_file`.
    pub fn into_settings(
        self,
    ) -> Result<(ForwardSettings, Duration), (crate::settings::Origin, String)> {
        let auth = match self.credential {
            Credential::Header(h) => h,
            Credential::File { path, from, origin } => {
                AuthHeader::read_file_for(&path, from, self.kind).map_err(|e| (origin, e))?
            }
        };
        let scitt = self.scitt.map(ScittPlan::into_settings).transpose()?;
        Ok((
            ForwardSettings {
                spool: self.spool,
                url: self.url,
                allow_http: self.allow_http,
                replace_url: self.replace_url,
                auth,
                done_dir: self.done_dir,
                failed_dir: self.failed_dir,
                timeout: self.timeout,
                ca: self.ca,
                extra_ca: self.extra_ca,
                client_cert: self.client_cert,
                client_key: self.client_key,
                kind: self.kind,
                backoff: self.backoff,
                limits: self.limits,
                scitt,
                content_type: self.content_type,
            },
            self.interval,
        ))
    }
}

/// Where the credential comes from: exactly one of `--vcon-forward-auth`
/// (or its environment variable), `--vcon-forward-auth-file`, and
/// `[vcon_forward] auth_file`, except that the file flag replaces the key.
///
/// # Errors
///
/// None given, the inline one beside a file, or an inline one that is not a
/// credential for `kind`. No message quotes the value.
fn credential(
    args: &crate::cli::VconForwardArgs,
    keys: &crate::config::VconForwardConfig,
    kind: StoreKind,
) -> Result<Credential, String> {
    match (
        args.vcon_forward_auth.as_deref(),
        args.vcon_forward_auth_file.as_ref(),
        keys.auth_file.as_ref(),
    ) {
        (Some(_), Some(_), _) => Err(format!(
            "{AUTH_INLINE} and {AUTH_FLAG} both name the credential; give one"
        )),
        (Some(_), None, Some(_)) => Err(format!(
            "{AUTH_INLINE} and {AUTH_KEY} both name the credential; give one, or name another \
             file with {AUTH_FLAG}, which replaces the key"
        )),
        (Some(text), None, None) => AuthHeader::from_credential(text, kind)
            .map(Credential::Header)
            .map_err(|e| format!("{AUTH_INLINE} {e}")),
        (None, Some(path), _) => Ok(Credential::File {
            path: path.clone(),
            from: AUTH_FLAG,
            origin: crate::settings::Origin::CommandLine,
        }),
        (None, None, Some(path)) => Ok(Credential::File {
            path: path.clone(),
            from: AUTH_KEY,
            origin: crate::settings::Origin::ConfigFile,
        }),
        (None, None, None) => Err(format!(
            "--vcon-forward needs a credential: give {AUTH_FLAG}, {AUTH_KEY} in the config file, \
             or the SIPNAB_VCON_FORWARD_AUTH environment variable"
        )),
    }
}

/// What one pass over the spool did, by container name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Accepted with a `2xx`, and moved to the delivered directory.
    pub delivered: Vec<String>,
    /// Refused, and moved to the failed directory.
    pub refused: Vec<String>,
    /// Still in the spool: retrying, backing off, rewritten during the send,
    /// or not reached before a stop.
    pub waiting: Vec<String>,
    /// The pass ended early because a stop was asked for.
    pub stopped: bool,
    /// The store refused the credentials or the client (`401`, `403`), so
    /// the pass stopped. The reason, with the status and the start of the
    /// answer, the auth value removed.
    pub halted: Option<String>,
}

/// What became of one container.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// Accepted, and moved to the delivered directory under this name.
    Delivered(String),
    /// Not sent, because the store holds at least as much under the uuid;
    /// moved to the delivered directory.
    Held,
    /// Refused, and moved to the failed directory.
    Refused,
    /// Try again after the back-off.
    Retry,
    /// The same, because what the store holds under the uuid could not be
    /// settled: counted apart ([`MAX_LOOKS`]).
    LookAgain,
    /// Rewritten during the send: try again next pass, no back-off.
    Changed,
    /// Gone before it could be read.
    Gone,
    /// The store refused the credentials or the client: stop the pass and
    /// leave this container and every one after it where they are. The
    /// reason, for the one log line.
    Halted(String),
}

/// A container's retry state.
#[derive(Debug, Clone, Copy)]
struct Backoff {
    /// Failed tries so far.
    attempts: u32,
    /// The earliest time of the next try.
    next: Instant,
}

/// A file's identity: a rewrite by rename changes the inode, and a rewrite in
/// place changes the size or the modification time.
type Identity = (u64, u64, u64, i64, i64);

/// The identity of `meta`.
fn identity(meta: &std::fs::Metadata) -> Identity {
    use std::os::unix::fs::MetadataExt;
    (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
    )
}

/// One HTTP answer: the status, and the start of the body.
struct Answer {
    /// The status code.
    status: u16,
    /// The start of the body; empty for a `2xx`, which is not read.
    body: Vec<u8>,
    /// The body was longer than what was kept.
    truncated: bool,
    /// The `Location` header.
    location: Option<String>,
    /// The `ETag` header.
    etag: Option<String>,
}

/// Why a container went to the failed directory.
enum Refusal<'a> {
    /// The store answered this, which means the last in words.
    Answered(&'a Answer, &'a str, &'a Endpoint, &'a str),
    /// The forwarder refused it before sending.
    Before(&'a str),
}

/// The forwarder: settings, the HTTPS configuration, and each waiting
/// container's back-off.
#[derive(Debug)]
pub struct Forwarder {
    /// What it was started with.
    settings: ForwardSettings,
    /// The TLS client configuration, when a URL is `https://`.
    tls: Option<Arc<TlsClient>>,
    /// The back-off of each container that failed a try, by name.
    waiting: HashMap<String, Backoff>,
    /// How often the store was asked in vain what it holds under the uuid of a
    /// waiting container, by name. Apart from `waiting`: an outage in which no
    /// container was sent says nothing of a stored one.
    looks: HashMap<String, u32>,
    /// The TLS client configuration for an `https://` transparency service.
    scitt_tls: Option<Arc<TlsClient>>,
}

impl Forwarder {
    /// Check the settings and prepare the directories.
    ///
    /// Creates the delivered and failed directories (mode 0700) when they do
    /// not exist. Both must be on the spool's filesystem, so that moving a
    /// container is a rename: a copy across filesystems is a window in which
    /// a container exists twice or half.
    ///
    /// # Errors
    ///
    /// The spool is not a directory; a destination is the spool itself, cannot
    /// be created, or is on another filesystem; the replace URL has no
    /// `{uuid}` or does not parse; or HTTPS is needed and no CA loads.
    pub fn new(settings: ForwardSettings) -> Result<Self, String> {
        Self::new_confined(settings, &|_| Ok(()))
    }

    /// [`Forwarder::new`], with `confine` called once every file the
    /// settings name is read and before a directory is created: where a
    /// forwarder started as root changes user
    /// ([`crate::early_exit::confine`]).
    ///
    /// # Errors
    ///
    /// As [`Forwarder::new`], or what `confine` refused.
    pub fn new_confined(
        settings: ForwardSettings,
        confine: &dyn Fn(&ForwardSettings) -> Result<(), String>,
    ) -> Result<Self, String> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let spool_meta = std::fs::metadata(&settings.spool)
            .map_err(|e| format!("--vcon-forward '{}': {e}", settings.spool.display()))?;
        if !spool_meta.is_dir() {
            return Err(format!(
                "--vcon-forward '{}' is not a directory",
                settings.spool.display()
            ));
        }
        let mut needs_tls = settings.url.tls;
        if let Some(template) = &settings.replace_url {
            needs_tls |= replace_endpoint(template, "0", settings.allow_http)
                .map_err(|e| format!("the replace URL {e}"))?
                .tls;
        }
        let tls = if needs_tls {
            Some(client_config_with_cert(
                settings.ca.as_deref(),
                settings.extra_ca.as_deref(),
                &FORWARD_TRUST,
                CertFiles {
                    cert: settings.client_cert.as_deref(),
                    key: settings.client_key.as_deref(),
                    names: FORWARD_CERT,
                },
            )?)
        } else {
            None
        };
        let scitt_tls = match &settings.scitt {
            Some(scitt) if scitt.url.tls => {
                Some(client_config(scitt.ca.as_deref(), None, &SCITT_TRUST)?)
            }
            _ => None,
        };
        confine(&settings)?;
        for (flag, dir) in [
            (
                "--vcon-forward-done ([vcon_forward] done)",
                &settings.done_dir,
            ),
            (
                "--vcon-forward-failed ([vcon_forward] failed)",
                &settings.failed_dir,
            ),
        ] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("{flag} '{}': {e}", dir.display()))?;
            let meta =
                std::fs::metadata(dir).map_err(|e| format!("{flag} '{}': {e}", dir.display()))?;
            if meta.dev() == spool_meta.dev() && meta.ino() == spool_meta.ino() {
                return Err(format!("{flag} '{}' is the spool itself", dir.display()));
            }
            if meta.dev() != spool_meta.dev() {
                return Err(format!(
                    "{flag} '{}' is on another filesystem from the spool; a move must be a rename",
                    dir.display()
                ));
            }
        }
        Ok(Self {
            settings,
            tls,
            waiting: HashMap::new(),
            looks: HashMap::new(),
            scitt_tls,
        })
    }

    /// One pass over the spool: every container not backing off is sent
    /// once, and moved by the answer.
    ///
    /// A container that draws a `5xx`, a timeout or no connection waits for
    /// its back-off and the pass carries on to the next one, so one bad
    /// container never holds up the rest. `stop` is asked before each send;
    /// once it says yes nothing more is sent and the pass returns.
    ///
    /// # Arguments
    ///
    /// * `now` — the time to judge back-offs by.
    /// * `stop` — whether a stop was asked for.
    pub fn pass(&mut self, now: Instant, stop: &dyn Fn() -> bool) -> PassReport {
        let mut report = PassReport::default();
        let names = match pending(&self.settings.spool) {
            Ok(names) => names,
            Err(e) => {
                tracing::warn!(
                    "cannot read the spool '{}': {e}",
                    self.settings.spool.display()
                );
                return report;
            }
        };
        self.waiting.retain(|name, _| names.contains(name));
        self.looks.retain(|name, _| names.contains(name));
        let mut rest = names.into_iter();
        while let Some(name) = rest.next() {
            if stop() {
                report.stopped = true;
            } else if self.waiting.get(&name).is_none_or(|b| b.next <= now) {
                let outcome = self.forward_one(&name, stop);
                if let Outcome::Halted(why) = outcome {
                    report.halted = Some(why);
                } else {
                    self.record(name, outcome, now, &mut report);
                    continue;
                }
            }
            // Stopped, halted, or backing off: this container stays. After
            // a stop or a halt, so does every one not reached.
            report.waiting.push(name);
            if report.stopped || report.halted.is_some() {
                report.waiting.extend(rest.by_ref());
            }
        }
        report
    }

    /// Say how many refused containers wait in the failed directory for a
    /// person, whichever run refused them, and how to read why.
    fn say_refused(&self) {
        let failed = &self.settings.failed_dir;
        match failed_containers(failed) {
            Ok(names) if names.is_empty() => {}
            Ok(names) => tracing::warn!(
                "{} refused container(s) are in '{}'. Each has a <name>{ERROR_RECORD_SUFFIX} \
                 beside it that says why; sipnab --vcon-spool-status '{}' prints them",
                names.len(),
                failed.display(),
                self.settings.spool.display()
            ),
            Err(e) => {
                tracing::warn!(
                    "cannot list the failed directory '{}': {e}",
                    failed.display()
                );
            }
        }
    }

    /// Account for one container's outcome in the back-offs and the report.
    fn record(&mut self, name: String, outcome: Outcome, now: Instant, report: &mut PassReport) {
        match outcome {
            Outcome::Delivered(_) | Outcome::Held => {
                self.waiting.remove(&name);
                self.looks.remove(&name);
                report.delivered.push(name);
            }
            Outcome::Refused => {
                self.waiting.remove(&name);
                self.looks.remove(&name);
                report.refused.push(name);
            }
            Outcome::Retry | Outcome::LookAgain => {
                if outcome == Outcome::LookAgain {
                    *self.looks.entry(name.clone()).or_insert(0) += 1;
                }
                let attempts = self.waiting.get(&name).map_or(0, |b| b.attempts) + 1;
                let policy = self.settings.backoff;
                let next = now + backoff_delay(attempts, policy.first_secs, policy.cap_secs);
                self.waiting
                    .insert(name.clone(), Backoff { attempts, next });
                report.waiting.push(name);
            }
            Outcome::Changed | Outcome::Halted(_) => report.waiting.push(name),
            Outcome::Gone => {}
        }
    }

    /// Send one container and move it by the answer.
    fn forward_one(&self, name: &str, stop: &dyn Fn() -> bool) -> Outcome {
        let path = self.settings.spool.join(name);
        let (bytes, before) = match read_container(&path) {
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Outcome::Gone,
            Err(e) => {
                tracing::warn!("{name}: cannot read it: {e}; will retry");
                return Outcome::Retry;
            }
        };
        if let Some(fault) = own_check(&bytes) {
            return self.refuse(name, &before, &Refusal::Before(&fault));
        }
        let outcome = self.deliver(name, &before, &bytes);
        if let Outcome::Delivered(kept_as) = &outcome {
            self.register_lifecycle(kept_as, &bytes, stop);
        }
        outcome
    }

    /// Send one container the own check passed: to replace the version the
    /// store accepted before, when a [`Receipt`] says it did, else as a new
    /// one.
    fn deliver(&self, name: &str, before: &Identity, bytes: &[u8]) -> Outcome {
        let uuid = container_uuid(bytes).ok();
        if let Some(uuid) = &uuid
            && let Some(receipt) = self.receipt(uuid)
            && receipt.sha256 != crate::output::vcon::container_digest(bytes)
            && let Some(endpoint) = self.on_the_store(&receipt.location, uuid)
        {
            match self.compare(bytes, &receipt.contents) {
                Compared::Held => return self.keep_held(name, before),
                Compared::More => {
                    if let Some(outcome) =
                        self.replace(name, before, bytes, &endpoint, Some(&receipt.etag))
                    {
                        return outcome;
                    }
                    // The stored version is another one by now, or gone.
                    self.forget_receipt(uuid);
                }
                // What another program added since would not be in the
                // receipt, so the store's own copy is asked below.
                Compared::Neither(_) => {}
            }
        }
        let url = &self.settings.url;
        let answer = match self.send(url, "POST", bytes, None) {
            Ok(answer) => answer,
            Err(e) => {
                tracing::warn!("{name}: {url} not reached: {e}; will retry");
                return Outcome::Retry;
            }
        };
        if let (409, Some(uuid)) = (answer.status, &uuid) {
            return self.held_uuid(name, before, bytes, uuid, &answer);
        }
        self.act_on(name, before, bytes, &answer, "POST", url)
    }

    /// The store answered `409`, `answer`, to the container `bytes`: it holds
    /// another vCon with `uuid`. Read that one and act on what the two hold.
    fn held_uuid(
        &self,
        name: &str,
        before: &Identity,
        bytes: &[u8],
        uuid: &str,
        answer: &Answer,
    ) -> Outcome {
        let url = &self.settings.url;
        let refuse =
            |why: &str| self.refuse(name, before, &Refusal::Answered(answer, "POST", url, why));
        let replace_url = self
            .settings
            .replace_url
            .as_deref()
            .map(|template| replace_endpoint(template, uuid, self.settings.allow_http));
        let target = match &replace_url {
            Some(Ok(endpoint)) => Some(endpoint.clone()),
            Some(Err(e)) => return refuse(&format!("409, and the replace URL {e}")),
            None => None,
        };
        let stored = match self.stored(uuid) {
            Ok(stored) => stored,
            // The operator named a replace URL, for a store whose vCons this
            // key cannot read: replacing unread is what it asks for. Any
            // other failure says nothing of what would be replaced.
            Err(Unread::Scope(_)) if target.is_some() => Stored::default(),
            Err(Unread::Later(why)) if self.may_look_again(name) => {
                tracing::warn!(
                    "{name}: the store holds a vCon with this uuid, and it could not be read \
                     to compare: {why}; will retry"
                );
                return Outcome::LookAgain;
            }
            Err(Unread::Scope(why) | Unread::Later(why) | Unread::Never(why)) => {
                return refuse(&format!(
                    "the store holds another vCon with this uuid, and whether that one holds \
                     as much as this one could not be read: {why}"
                ));
            }
        };
        if stored.bytes == bytes {
            return self.keep_held(name, before);
        }
        let compared = match (&stored.contents, stored.bytes.is_empty()) {
            (Some(contents), _) => self.compare(bytes, contents),
            (None, true) => Compared::More,
            // Nobody without the key can compare two encrypted versions. The
            // rule that writes both under one uuid writes no version that
            // holds less, and a replace URL is the operator's word to replace.
            (None, false) if target.is_some() && Contents::read(bytes).is_none() => Compared::More,
            (None, false) => Compared::Neither("the stored vCon is encrypted".to_owned()),
        };
        let endpoint = target.or(stored.endpoint);
        match (compared, endpoint) {
            (Compared::Held, _) => self.keep_held(name, before),
            (Compared::More, Some(endpoint))
                if stored.etag.is_some() || self.settings.replace_url.is_some() =>
            {
                if let Some(outcome) =
                    self.replace(name, before, bytes, &endpoint, stored.etag.as_deref())
                {
                    return outcome;
                }
                if !self.may_look_again(name) {
                    return refuse(
                        "the store holds an earlier version, and refused each replacement of \
                         the version it named (404 or 412)",
                    );
                }
                tracing::warn!(
                    "{name}: PUT {endpoint}: the stored version changed since it was read; \
                     will look again"
                );
                Outcome::LookAgain
            }
            (Compared::More, _) => refuse(
                "the store holds an earlier version with less in it, and named no version to \
                 replace (no ETag), so it was not replaced",
            ),
            (Compared::Neither(why), _) => refuse(&format!(
                "the store holds another vCon with this uuid, and neither holds all of the \
                 other: {why}"
            )),
        }
    }

    /// Whether the store may be asked once more what it holds under the uuid of
    /// `name` ([`MAX_LOOKS`]).
    fn may_look_again(&self, name: &str) -> bool {
        self.looks.get(name).is_none_or(|looks| *looks < MAX_LOOKS)
    }

    /// How the container `ours` compares with what the store holds.
    fn compare(&self, ours: &[u8], stored: &Contents) -> Compared {
        let Some(ours) = Contents::read(ours) else {
            return Compared::Neither("this one is encrypted".to_owned());
        };
        if stored.covers(&ours) {
            Compared::Held
        } else if ours.covers(stored) || ours.takes_over(stored) {
            Compared::More
        } else {
            Compared::Neither(format!(
                "stored: {}; this one: {}",
                stored.in_words(),
                ours.in_words()
            ))
        }
    }

    /// Read the vCon the store holds under `uuid`.
    ///
    /// # Errors
    ///
    /// The store was not reached, did not answer with that vCon, or answered
    /// with more than [`crate::config::FETCH_MAX_SIZE`]'s default.
    fn stored(&self, uuid: &str) -> Result<Stored, Unread> {
        let endpoint = self
            .read_endpoint(uuid)
            .ok_or_else(|| Unread::Never("no URL to read it at".to_owned()))?;
        let request = request_head(&endpoint, "GET", &self.settings.auth, None);
        let max = usize::try_from(crate::config::FETCH_MAX_SIZE.default).unwrap_or(usize::MAX);
        let head_max = self.settings.limits.response_head;
        let (head, bytes, more) = exchange(
            &endpoint,
            self.settings.timeout,
            self.tls.as_ref(),
            &request,
            |reader| {
                loop {
                    let head = read_head(reader, head_max, MAX_HEAD_FLAG)?;
                    if !(100..200).contains(&status_of(&head)?) {
                        let (body, more) = read_body(reader, &head, max)?;
                        return Ok((head, body, more));
                    }
                }
            },
        )
        .map_err(|e| Unread::Later(format!("GET {endpoint}: {e}")))?;
        let status = status_of(&head).map_err(Unread::Later)?;
        match status {
            200 if more => {
                return Err(Unread::Never("it is larger than sipnab reads".to_owned()));
            }
            200 => {}
            401 | 403 => {
                return Err(Unread::Scope(format!(
                    "GET {endpoint} answered {status}. Give the key the scope to read"
                )));
            }
            // The store lets no vCon be read there, whatever the key.
            405 | 501 => {
                return Err(Unread::Scope(format!(
                    "GET {endpoint} answered {status}: that store lets no vCon be read"
                )));
            }
            408 | 429 | 500..=599 => {
                return Err(Unread::Later(format!("GET {endpoint} answered {status}")));
            }
            _ => return Err(Unread::Never(format!("GET {endpoint} answered {status}"))),
        }
        let bytes =
            crate::app::vcon_fetch::unwrap_container(self.settings.kind, &bytes).unwrap_or(bytes);
        if container_uuid(&bytes).ok().as_deref() != Some(uuid) {
            return Err(Unread::Never(format!(
                "GET {endpoint} did not answer with that vCon"
            )));
        }
        Ok(Stored {
            contents: Contents::read(&bytes),
            etag: header_value(&head, "etag").and_then(strong_tag),
            endpoint: Some(endpoint),
            bytes,
        })
    }

    /// Where the store's vCon with `uuid` is read: at the replace URL, at the
    /// kind's read path, or below the URL containers are sent to.
    fn read_endpoint(&self, uuid: &str) -> Option<Endpoint> {
        if let Some(template) = &self.settings.replace_url {
            return replace_endpoint(template, uuid, self.settings.allow_http).ok();
        }
        let url = &self.settings.url;
        let target = match self.settings.kind.facts().read_path {
            Some(path) => path.replace("{uuid}", uuid),
            None if url.target.contains('?') => return None,
            None => format!("{}/{uuid}", url.target.trim_end_matches('/')),
        };
        Some(Endpoint {
            target,
            ..url.clone()
        })
    }

    /// The endpoint a `Location` names on the store itself; `None` for one on
    /// another server, and one that does not name `uuid`.
    fn on_the_store(&self, location: &str, uuid: &str) -> Option<Endpoint> {
        let url = &self.settings.url;
        let named = if location.starts_with('/') && !location.starts_with("//") {
            Endpoint {
                target: location.to_owned(),
                ..url.clone()
            }
        } else {
            Endpoint::parse_text(location, UrlUse::FORWARDER, self.settings.allow_http).ok()?
        };
        let same_server =
            (named.tls, named.host.as_str(), named.port) == (url.tls, url.host.as_str(), url.port);
        (same_server && named.target.contains(uuid)).then_some(named)
    }

    /// Where the [`Receipt`] of the vCon `uuid` is kept.
    fn receipt_path(&self, uuid: &str) -> PathBuf {
        self.settings
            .done_dir
            .join(format!("{uuid}{RECEIPT_SUFFIX}"))
    }

    /// The [`Receipt`] of the vCon `uuid`, when the store accepted one.
    fn receipt(&self, uuid: &str) -> Option<Receipt> {
        let text = std::fs::read(self.receipt_path(uuid)).ok()?;
        serde_json::from_slice(&text).ok()
    }

    /// Forget the [`Receipt`] of the vCon `uuid`.
    fn forget_receipt(&self, uuid: &str) {
        if let Err(e) = std::fs::remove_file(self.receipt_path(uuid)) {
            tracing::warn!("cannot remove the receipt of {uuid}: {e}");
        }
    }

    /// Keep what the store answered to the container `bytes` it accepted at
    /// `at`, when it named the vCon's place and version. Kept before the
    /// container is moved: a rewrite that landed during the send goes out
    /// next, and replaces this version.
    fn keep_receipt(&self, bytes: &[u8], answer: &Answer, at: &Endpoint) {
        let Ok(uuid) = container_uuid(bytes) else {
            return;
        };
        let location = answer
            .location
            .clone()
            .or_else(|| at.target.contains(&uuid).then(|| at.target.clone()));
        let (Some(location), Some(etag), Some(contents)) = (
            location,
            answer.etag.as_deref().and_then(strong_tag),
            Contents::read(bytes),
        ) else {
            return;
        };
        let receipt = Receipt {
            location,
            etag,
            sha256: crate::output::vcon::container_digest(bytes),
            contents,
        };
        let written = serde_json::to_vec(&receipt)
            .map_err(std::io::Error::other)
            .and_then(|text| write_atomically(&self.receipt_path(&uuid), &text));
        if let Err(e) = written {
            tracing::warn!(
                "cannot keep the store's answer for {uuid}: {e}; a later version of it is \
                 compared with the stored vCon instead"
            );
        }
    }

    /// Move a container out of the spool as delivered without sending it: the
    /// store holds everything it does.
    fn keep_held(&self, name: &str, before: &Identity) -> Outcome {
        let Some(kept_as) = self.settle(name, before, &self.settings.done_dir, false) else {
            return Outcome::Changed;
        };
        tracing::info!(
            "{name}: the store already holds a vCon with this uuid and everything this one \
             does; not sent, moved to '{}' as {kept_as}",
            self.settings.done_dir.display()
        );
        Outcome::Held
    }

    /// Register the delivered container's lifecycle statements, when a
    /// transparency service is set, and write what it answered to
    /// `<name>.scitt` beside the container. A registration that fails is
    /// logged and recorded; the delivery stands. Once `stop` says so, a
    /// receipt being polled is left pending and nothing more is sent.
    fn register_lifecycle(&self, name: &str, bytes: &[u8], stop: &dyn Fn() -> bool) {
        let Some(scitt) = &self.settings.scitt else {
            return;
        };
        let (record, registered) = crate::app::vcon_scitt::register_delivery(
            scitt,
            self.scitt_tls.as_ref(),
            self.settings.timeout,
            bytes,
            &self.settings.url.to_string(),
            stop,
        );
        let record_name = format!("{name}{}", crate::app::vcon_scitt::RECORD_SUFFIX);
        if let Err(e) = write_atomically(
            &self.settings.done_dir.join(&record_name),
            record.as_bytes(),
        ) {
            tracing::error!("{name}: could not write {record_name}: {e}");
        }
        if !registered {
            tracing::warn!(
                "{name}: a lifecycle statement did not register with {}; {record_name} says why",
                scitt.url
            );
        } else {
            tracing::info!("{name}: lifecycle statements registered with {}", scitt.url);
        }
    }

    /// PUT the container to `endpoint` in the place of the version `etag`
    /// names, and act on the answer. `None` when the store holds another
    /// version by now, or none (`404`, `412`).
    fn replace(
        &self,
        name: &str,
        before: &Identity,
        body: &[u8],
        endpoint: &Endpoint,
        etag: Option<&str>,
    ) -> Option<Outcome> {
        match self.send(endpoint, "PUT", body, etag) {
            Ok(answer) if etag.is_some() && matches!(answer.status, 404 | 412) => None,
            Ok(answer) => Some(self.act_on(name, before, body, &answer, "PUT", endpoint)),
            Err(e) => {
                tracing::warn!("{name}: {endpoint} not reached: {e}; will retry");
                Some(Outcome::Retry)
            }
        }
    }

    /// Move the container by what the store answered to it.
    fn act_on(
        &self,
        name: &str,
        before: &Identity,
        body: &[u8],
        answer: &Answer,
        method: &str,
        url: &Endpoint,
    ) -> Outcome {
        let status = answer.status;
        match classify(status, false, self.settings.kind.facts().delivered) {
            Verdict::Delivered => {
                self.keep_receipt(body, answer, url);
                let Some(kept_as) = self.settle(name, before, &self.settings.done_dir, true) else {
                    return Outcome::Changed;
                };
                tracing::info!(
                    "delivered {name}: {method} {url} answered {status}; moved to '{}'",
                    self.settings.done_dir.display()
                );
                Outcome::Delivered(kept_as)
            }
            Verdict::Retry => {
                tracing::warn!("{name}: {method} {url} answered {status}; will retry");
                Outcome::Retry
            }
            Verdict::Halt => Outcome::Halted(self.halt_reason(name, answer, method, url)),
            Verdict::Refused | Verdict::Replace => {
                let why = in_words(status, &self.scrubbed(answer));
                self.refuse(name, before, &Refusal::Answered(answer, method, url, &why))
            }
        }
    }

    /// Move a refused container to the failed directory and write its
    /// record beside it.
    fn refuse(&self, name: &str, before: &Identity, why: &Refusal<'_>) -> Outcome {
        let failed = &self.settings.failed_dir;
        let Some(kept_as) = self.settle(name, before, failed, false) else {
            return Outcome::Changed;
        };
        let record = self.failure_record(&kept_as, why);
        let record_name = format!("{kept_as}{ERROR_RECORD_SUFFIX}");
        if let Err(e) = write_atomically(&failed.join(&record_name), record.as_bytes()) {
            tracing::error!("{name}: could not write {record_name}: {e}");
        }
        match why {
            Refusal::Answered(answer, method, url, words) => tracing::warn!(
                "refused {name}: {method} {url} answered {}; moved to '{}' beside {record_name}. \
                 Why: {words}",
                answer.status,
                failed.display()
            ),
            Refusal::Before(reason) => tracing::warn!(
                "refused {name}: not sent: {reason} Moved to '{}' beside {record_name}",
                failed.display()
            ),
        }
        Outcome::Refused
    }

    /// Why the forwarder stopped: the request, the status, and the start of
    /// the store's answer with the auth value removed, so a CDN's
    /// `error code: 1010` is recognizable from the log line alone.
    fn halt_reason(&self, name: &str, answer: &Answer, method: &str, url: &Endpoint) -> String {
        let text = self.scrubbed(answer);
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let (start, cut) = cut_to(&flat, MAX_HALT_BODY);
        let more = if cut { "…" } else { "" };
        format!(
            "{method} {url} answered {} for {name}: \"{start}{more}\". A {} refuses the \
             credentials or the client for every container alike, so nothing more is sent and \
             every container stays in the spool. Check the credential, and that nothing replaces \
             the User-Agent: a Cloudflare front refuses some clients with a 403 whose body \
             names error code 1010",
            answer.status, answer.status
        )
    }

    /// The text of a store's answer, the auth value removed.
    fn scrubbed(&self, answer: &Answer) -> String {
        self.settings
            .auth
            .scrub(&String::from_utf8_lossy(&answer.body))
    }

    /// The `<name>.error.json` text: the status and the store's answer, or
    /// the forwarder's own reason. The auth value is scrubbed from the answer
    /// before it is cut to [`ReadLimits::error_body`], so a cut cannot leave
    /// part of it behind.
    fn failure_record(&self, name: &str, why: &Refusal<'_>) -> String {
        let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let record = match why {
            Refusal::Answered(answer, method, url, words) => {
                let text = self.scrubbed(answer);
                let (body, cut) = cut_to(&text, self.settings.limits.error_body);
                FailureRecord {
                    at,
                    body: Some(body.to_owned()),
                    body_truncated: cut || answer.truncated,
                    file: name.to_owned(),
                    method: Some((*method).to_owned()),
                    reason: Some((*words).to_owned()),
                    status: Some(answer.status),
                    url: Some(url.to_string()),
                }
            }
            Refusal::Before(reason) => FailureRecord {
                at,
                body: None,
                body_truncated: false,
                file: name.to_owned(),
                method: None,
                reason: Some((*reason).to_owned()),
                status: None,
                url: None,
            },
        };
        serde_json::to_string_pretty(&record)
            .or_else(|_| serde_json::to_string(&record))
            .unwrap_or_default()
    }

    /// Move `name` from the spool into `dir`, if it is still the file that
    /// was read. Returns the name it has there, or `None` when it was not.
    ///
    /// The name is its own, unless another container has it in `dir`: another
    /// call's, or, unless `newer`, another version of this one. Then a number
    /// is added, so no container takes another's place. With `newer` this is
    /// the version the store now holds, and it replaces the earlier one.
    ///
    /// The move comes first and the check after it, on the moved file: a
    /// rewrite that lands between a check and a move would otherwise carry a
    /// container the store never saw out of the queue. When the moved file is
    /// not the one sent, it goes back to the spool (by a link that refuses to
    /// replace a still newer one) and the next pass sends it.
    fn settle(&self, name: &str, before: &Identity, dir: &Path, newer: bool) -> Option<String> {
        let from = self.settings.spool.join(name);
        let kept_as = free_name(&from, dir, name, newer);
        let to = dir.join(&kept_as);
        if let Err(e) = std::fs::rename(&from, &to) {
            tracing::error!("{name}: could not move it to '{}': {e}", dir.display());
            return None;
        }
        let moved = std::fs::symlink_metadata(&to).map(|m| identity(&m));
        if moved.as_ref().is_ok_and(|id| id == before) {
            return Some(kept_as);
        }
        if let Err(e) = std::fs::hard_link(&to, &from)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            tracing::error!("{name}: could not return the rewritten container to the spool: {e}");
            return None;
        }
        let _ = std::fs::remove_file(&to);
        tracing::info!("{name}: rewritten during the send; it goes again on the next pass");
        None
    }

    /// One request to `endpoint`, over TLS when it is `https://`. With
    /// `if_match` it asks for the store's version of that tag alone.
    fn send(
        &self,
        endpoint: &Endpoint,
        method: &str,
        body: &[u8],
        if_match: Option<&str>,
    ) -> Result<Answer, String> {
        let mut request = request_head_typed(
            endpoint,
            method,
            &self.settings.auth,
            if_match,
            Some((
                body.len(),
                body_content_type(body, &self.settings.content_type),
            )),
        );
        request.extend_from_slice(body);
        // Read past the kept part by the most a credential can be, so the
        // credential is removed from the answer before the cut.
        let limits = self.settings.limits;
        let read = ReadLimits {
            error_body: limits.error_body.saturating_add(MAX_AUTH_FILE),
            ..limits
        };
        exchange(
            endpoint,
            self.settings.timeout,
            self.tls.as_ref(),
            &request,
            |reader| answer(reader, read),
        )
    }
}

/// The status line and headers of one request to `endpoint`, the one auth
/// header among them, ending in the blank line. `body_len`: the length of
/// the JSON body that follows, `None` for a request with no body.
pub(crate) fn request_head(
    endpoint: &Endpoint,
    method: &str,
    auth: &AuthHeader,
    body_len: Option<usize>,
) -> Vec<u8> {
    request_head_typed(
        endpoint,
        method,
        auth,
        None,
        body_len.map(|len| (len, crate::config::FORWARD_CONTENT_TYPES[0])),
    )
}

/// The `Content-Type` a container's bytes go with: `application/vcon+gzip`
/// for the gzip format, known by the gzip magic bytes 1f 8b
/// ([RFC 1952 section 2.3.1](https://www.rfc-editor.org/rfc/rfc1952.html#section-2.3.1)),
/// as [draft-ietf-vcon-vcon-core-05 section 6.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.4)
/// says it should be identified "when a media type is available, such as in
/// the \[HTTPS\] Content-Type header"; `json_type` for a JSON container.
#[must_use]
pub fn body_content_type<'a>(body: &[u8], json_type: &'a str) -> &'a str {
    if body.starts_with(&crate::output::vcon_jose::GZIP_MAGIC) {
        crate::output::vcon_jose::CONTENT_TYPE_GZIP
    } else {
        json_type
    }
}

/// [`request_head`], with an `If-Match` and the body's length and
/// `Content-Type`.
pub(crate) fn request_head_typed(
    endpoint: &Endpoint,
    method: &str,
    auth: &AuthHeader,
    if_match: Option<&str>,
    body: Option<(usize, &str)>,
) -> Vec<u8> {
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\n",
        endpoint.target,
        endpoint.host_header(),
    );
    match body {
        Some((len, content_type)) => head.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {len}\r\n"
        )),
        None => head.push_str("Accept: application/json\r\n"),
    }
    if let Some(tag) = if_match {
        head.push_str(&format!("If-Match: {tag}\r\n"));
    }
    head.push_str("Connection: close\r\n");
    head.push_str(&auth.name);
    head.push_str(": ");
    head.push_str(&auth.value);
    head.push_str("\r\n\r\n");
    head.into_bytes()
}

/// The endpoint `template` names for `uuid`.
///
/// # Errors
///
/// The template has no `{uuid}`, or does not parse, or is `http://` without
/// `allow_http`. The caller names the setting the template came from.
fn replace_endpoint(template: &str, uuid: &str, allow_http: bool) -> Result<Endpoint, String> {
    if !template.contains("{uuid}") {
        return Err(format!(
            "'{}' has no {{uuid}} to fill in",
            crate::app::run_provenance::shown_url(template)
        ));
    }
    Endpoint::parse(
        &template.replace("{uuid}", uuid),
        UrlUse::FORWARDER,
        allow_http,
    )
}

/// Read a container without following a symbolic link, with the identity of
/// the file that was read.
fn read_container(path: &Path) -> std::io::Result<(Vec<u8>, Identity)> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let id = identity(&file.metadata()?);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((bytes, id))
}

/// Read the answer: at most `limits.response_head` bytes of status line and
/// headers, and, for an answer other than a `2xx` (whose body is not read),
/// at most `limits.error_body` bytes of its body.
fn answer(reader: &mut dyn BufRead, limits: ReadLimits) -> Result<Answer, String> {
    loop {
        let headers = read_head(reader, limits.response_head, MAX_HEAD_FLAG)?;
        let status = status_of(&headers)?;
        if (100..200).contains(&status) {
            continue;
        }
        let header = |name| header_value(&headers, name).map(str::to_owned);
        let (location, etag) = (header("location"), header("etag"));
        if (200..300).contains(&status) || status == 304 {
            return Ok(Answer {
                status,
                body: Vec::new(),
                truncated: false,
                location,
                etag,
            });
        }
        let (body, truncated) = read_quoted_body(reader, &headers, limits.error_body);
        return Ok(Answer {
            status,
            body,
            truncated,
            location,
            etag,
        });
    }
}

/// How often the store is asked in vain what it holds under a container's uuid
/// before the container is refused. Counted from the forwarder's start.
///
/// Not a setting: with the default back-off it is about half an hour, which
/// outlasts a restart of a store, and then a person is told.
const MAX_LOOKS: u32 = 12;

/// Why the vCon a store holds was not read, with the reason in words.
enum Unread {
    /// The store lets this key read none (`401`, `403`), or no key any (`405`,
    /// `501`).
    Scope(String),
    /// It may work later: not reached, `408`, `429` or `5xx`.
    Later(String),
    /// Another try will not change it.
    Never(String),
}

/// The vCon a store holds, as [`Forwarder::stored`] read it.
#[derive(Default)]
struct Stored {
    /// Its bytes; empty when it was not read.
    bytes: Vec<u8>,
    /// What it holds; `None` for an encrypted one.
    contents: Option<Contents>,
    /// Its version, from `ETag`.
    etag: Option<String>,
    /// Where it was read.
    endpoint: Option<Endpoint>,
}

/// How a container compares with the one the store holds under its uuid.
enum Compared {
    /// The store's holds everything it does.
    Held,
    /// It holds everything the store's does, and more.
    More,
    /// Neither, or it cannot be told: this is why.
    Neither(String),
}

/// `tag` when it is a strong entity tag that can go into `If-Match`: quoted,
/// not weak, and with no control character.
fn strong_tag(tag: &str) -> Option<String> {
    let tag = tag.trim();
    let quoted = tag.len() >= 2 && tag.starts_with('"') && tag.ends_with('"');
    (quoted && !tag.chars().any(char::is_control)).then(|| tag.to_owned())
}

/// The most faults of its own check a refusal names.
///
/// Not a setting: the reason is one log line, and `--vcon-validate` prints
/// every fault.
const MAX_NAMED_FAULTS: usize = 3;

/// Why sipnab's own check refuses the container `bytes`, or `None`.
///
/// The check `--vcon-validate` runs. A container it cannot judge, one with an
/// extension sipnab does not implement for example, is not refused: that is
/// the store's to judge.
fn own_check(bytes: &[u8]) -> Option<String> {
    use crate::output::query::vcon_validate::{NotValidated, validate_bytes};
    let found = match validate_bytes(bytes, crate::capture::vcon_input::MAX_CONTAINER_BYTES) {
        Ok(report) => report.errors,
        Err(e @ (NotValidated::NotJson | NotValidated::NotObject)) => {
            return Some(format!("it is not a vCon: {e}."));
        }
        Err(NotValidated::Unopened(_) | NotValidated::Critical(_)) => return None,
    };
    if found.is_empty() {
        return None;
    }
    let mut named: Vec<String> = found
        .iter()
        .take(MAX_NAMED_FAULTS)
        .map(|f| format!("{} at {}: {}", f.keyword, f.instance_path, f.detail))
        .collect();
    if found.len() > MAX_NAMED_FAULTS {
        named.push(format!("and {} more", found.len() - MAX_NAMED_FAULTS));
    }
    Some(format!(
        "sipnab's own check refuses it (sipnab --vcon-validate): {}.",
        one_line(&named.join("; "))
    ))
}

/// `text` on one line, without control characters: a store's answer is
/// quoted in a log line.
fn one_line(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

/// What a store's refusal says, in words: the members of a problem document
/// ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html)) that say why, or
/// the start of any other answer. `body` has the auth value removed.
fn in_words(status: u16, body: &str) -> String {
    let doc: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let text = |name: &str| doc[name].as_str().filter(|t| !t.is_empty());
    let mut said: Vec<String> = ["title", "error", "message", "detail"]
        .into_iter()
        .filter_map(|name| text(name).map(str::to_owned))
        .collect();
    match (text("rule"), text("pointer")) {
        (Some(rule), Some(at)) => said.push(format!("rule {rule} at {at}")),
        (Some(rule), None) => said.push(format!("rule {rule}")),
        _ => {}
    }
    let said = if said.is_empty() {
        one_line(body)
    } else {
        one_line(&said.join(": "))
    };
    if said.is_empty() {
        return format!("the store answered {status} and said nothing more");
    }
    let (start, cut) = cut_to(&said, MAX_WORDS);
    format!("{start}{}", if cut { "…" } else { "" })
}

/// The most of a store's refusal [`in_words`] quotes, in bytes.
///
/// Not a setting: the record keeps the answer itself
/// (`--vcon-forward-max-error-body`).
const MAX_WORDS: usize = 500;

/// The name the container at `from` gets in `dir`: `name`, or `name` with a
/// number before its ending when another container has it there. With `newer`
/// one of the same uuid gives way.
fn free_name(from: &Path, dir: &Path, name: &str, newer: bool) -> String {
    let taken = |candidate: &str| {
        let Ok(there) = std::fs::read(dir.join(candidate)) else {
            // Nothing there, or nothing a container can be compared with.
            return false;
        };
        let Ok(ours) = std::fs::read(from) else {
            return false;
        };
        let same_uuid = || {
            container_uuid(&there)
                .is_ok_and(|uuid| container_uuid(&ours).is_ok_and(|own| own == uuid))
        };
        there != ours && !(newer && same_uuid())
    };
    if !taken(name) {
        return name.to_owned();
    }
    let ending = [".vcon.json", ".json"]
        .into_iter()
        .find(|ending| name.ends_with(ending))
        .unwrap_or_default();
    let stem = name.strip_suffix(ending).unwrap_or(name);
    (2u32..)
        .map(|n| format!("{stem}.{n}{ending}"))
        .find(|candidate| !taken(candidate))
        .unwrap_or_else(|| name.to_owned())
}

/// `text` cut to at most `max` bytes on a character boundary, and whether it
/// was cut.
fn cut_to(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// Run the forwarder: one pass with `once`, else a pass every `interval`
/// until `stop` says so.
///
/// # Returns
///
/// The exit code: 2 when the settings are refused; 3 when the store refused
/// the credentials or the client (`401`, `403`), in either mode; with `once`,
/// 0 when every container was delivered (or there was none) and 1 when any was
/// refused or is still waiting; without it, 0 once stopped.
///
/// # Side effects
///
/// Creates the delivered and failed directories, connects to the store, and
/// moves files out of the spool.
pub fn run(
    settings: ForwardSettings,
    once: bool,
    interval: Duration,
    stop: &dyn Fn() -> bool,
) -> i32 {
    run_confined(settings, once, interval, stop, &|_| Ok(()))
}

/// [`run`], with `confine` called once the forwarder read its files and
/// before it creates a directory or connects (see
/// [`Forwarder::new_confined`]).
pub fn run_confined(
    settings: ForwardSettings,
    once: bool,
    interval: Duration,
    stop: &dyn Fn() -> bool,
    confine: &dyn Fn(&ForwardSettings) -> Result<(), String>,
) -> i32 {
    let Some(mut forwarder) = start(settings, confine) else {
        return 2;
    };
    let (mut delivered, mut refused) = (0usize, 0usize);
    loop {
        let report = forwarder.pass(Instant::now(), stop);
        delivered = delivered.saturating_add(report.delivered.len());
        refused = refused.saturating_add(report.refused.len());
        if let Some(why) = &report.halted {
            tracing::error!("vCon forwarder stopped: {why}");
        }
        let code = pass_outcome(&report, once);
        if code.is_some() || !sleep_unless_stopped(interval, stop) || report.stopped {
            if code.is_none() {
                tracing::info!(
                    "vCon forwarder stopping: a stop was asked for; nothing more is sent"
                );
            }
            tracing::info!(
                "vCon forwarder: {delivered} delivered, {refused} refused, {} still waiting",
                report.waiting.len()
            );
            forwarder.say_refused();
            return code.unwrap_or(0);
        }
    }
}

/// Build the forwarder from `settings`, logging what it will do, or the
/// reason the settings are refused (`None`).
fn start(
    settings: ForwardSettings,
    confine: &dyn Fn(&ForwardSettings) -> Result<(), String>,
) -> Option<Forwarder> {
    let spool = settings.spool.display().to_string();
    let url = settings.url.to_string();
    match Forwarder::new_confined(settings, confine) {
        Ok(forwarder) => {
            tracing::info!("vCon forwarder watching '{spool}', delivering to {url}");
            if let Some(scitt) = &forwarder.settings.scitt {
                tracing::warn!(
                    "what {} registers can never be deleted: use a log of your own, and \
                     register no call that you may have to delete",
                    scitt.url
                );
            }
            forwarder.say_refused();
            Some(forwarder)
        }
        Err(e) => {
            tracing::error!("{e}");
            None
        }
    }
}

/// What one pass means for the run: an exit code, or `None` to keep polling.
///
/// A halt (the store refused the credentials or the client) is 3 in either
/// mode. With `once` the run ends after the pass: 0 when nothing was refused
/// or left waiting, else 1.
fn pass_outcome(report: &PassReport, once: bool) -> Option<i32> {
    if report.halted.is_some() {
        return Some(3);
    }
    once.then(|| i32::from(!(report.refused.is_empty() && report.waiting.is_empty())))
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// What one pass means for the run: a halt is exit 3 in either mode; with
    /// `once` the run ends, 0 only when nothing was refused or left waiting;
    /// without it the run keeps polling.
    #[test]
    fn a_pass_decides_the_exit_code() {
        let clean = PassReport::default();
        let refused = PassReport {
            refused: vec!["a.json".into()],
            ..PassReport::default()
        };
        let waiting = PassReport {
            waiting: vec!["b.json".into()],
            ..PassReport::default()
        };
        let halted = PassReport {
            halted: Some("401".into()),
            ..PassReport::default()
        };
        assert_eq!(pass_outcome(&clean, true), Some(0));
        assert_eq!(pass_outcome(&refused, true), Some(1));
        assert_eq!(pass_outcome(&waiting, true), Some(1));
        assert_eq!(pass_outcome(&halted, true), Some(3));
        assert_eq!(pass_outcome(&halted, false), Some(3));
        assert_eq!(pass_outcome(&refused, false), None);
        assert_eq!(pass_outcome(&clean, false), None);
    }

    /// `http://` and `https://` parse with their default ports, an explicit
    /// port, an IPv6 literal, and the path with its query intact.
    #[test]
    fn endpoints_parse_scheme_host_port_and_target() -> TestResult {
        let e = Endpoint::parse(
            "http://127.0.0.1:8000/vcon/external-ingress?ingress_list=sipnab",
            UrlUse::FORWARDER,
            true,
        )?;
        assert_eq!(
            e,
            Endpoint {
                tls: false,
                host: "127.0.0.1".into(),
                port: 8000,
                target: "/vcon/external-ingress?ingress_list=sipnab".into(),
            }
        );
        let e = Endpoint::parse("https://api.vcon.store/v1/vcons", UrlUse::FORWARDER, true)?;
        assert_eq!((e.tls, e.port, e.target.as_str()), (true, 443, "/v1/vcons"));
        let e = Endpoint::parse(
            "https://store.example.com/v1?mail=a@b",
            UrlUse::FORWARDER,
            true,
        )?;
        assert_eq!(e.target, "/v1?mail=a@b");
        let e = Endpoint::parse("http://127.0.0.1", UrlUse::FORWARDER, true)?;
        assert_eq!((e.port, e.target.as_str()), (80, "/"));
        let e = Endpoint::parse("https://[2001:db8::1]:8443/x", UrlUse::FORWARDER, true)?;
        assert_eq!((e.host.as_str(), e.port), ("2001:db8::1", 8443));
        assert_eq!(e.to_string(), "https://[2001:db8::1]:8443/x");
        Ok(())
    }

    /// A URL the forwarder cannot use is refused up front: another scheme,
    /// no host, a bad port, credentials in the URL (they would be logged), or
    /// a fragment.
    #[test]
    fn endpoints_refuse_what_the_forwarder_cannot_use() {
        for bad in [
            "ftp://store.example.com/",
            "store.example.com/v1",
            "https:///v1",
            "https://store.example.com:99999/",
            "https://store.example.com:x/",
            "https://user:pw@store.example.com/",
            "https://vcs_live_token@store.example.com/v1",
            "https://store.example.com/v1#frag",
            "https://store.example.com /v1",
        ] {
            assert!(
                Endpoint::parse(bad, UrlUse::FORWARDER, true).is_err(),
                "{bad} accepted"
            );
        }
    }

    /// The scheme and credential refusals name the surface the caller says
    /// it is: the forwarder's own credential flag for the forwarder, the
    /// SCITT one for the transparency service URL, and no setting at all for
    /// a URL read without credentials.
    #[test]
    fn url_refusals_name_the_surface_that_reads_the_url() {
        let cred = "https://user:pw@store.example.com/v1";
        for (user, want) in [
            (
                UrlUse::FORWARDER,
                "put credentials in --vcon-forward-auth-file",
            ),
            (
                UrlUse::FORWARDER_SCITT,
                "put credentials in --vcon-forward-scitt-auth-file",
            ),
            (
                UrlUse::ENRICHER,
                "put credentials in [[vcon.enrich]] auth_file",
            ),
            (
                UrlUse::DOWNLOAD,
                "a URL sipnab reads cannot hold credentials",
            ),
        ] {
            let e = Endpoint::parse(cred, user, true).err().unwrap_or_default();
            assert!(e.contains(want), "{user:?}: {e}");
        }
        let e = Endpoint::parse("ftp://store.example.com/", UrlUse::DOWNLOAD, true)
            .err()
            .unwrap_or_default();
        assert!(e.contains("sipnab speaks https:// only"), "{e}");
    }

    /// A refused URL is quoted in the message with its userinfo replaced by
    /// `[redacted]`, whichever check refuses it: the message reaches the
    /// terminal and the log. That holds for the refusal of the userinfo
    /// itself as well.
    #[test]
    fn a_refused_url_never_echoes_its_userinfo() {
        for bad in [
            "https://user:planted-pw@store.example.com/v1",
            "ftp://user:planted-pw@store.example.com/",
            "user:planted-pw@store.example.com/v1",
            "https://user:planted-pw@store.example.com /v1",
            "https://user:planted-pw@store.example.com/v1#frag",
            "https://user:planted-pw@store.example.com:99999/",
            "https://user:planted-pw#x@store.example.com/v1",
            "https://user:planted-pw?x@store.example.com/v1",
        ] {
            let message = Endpoint::parse(bad, UrlUse::FORWARDER, true)
                .err()
                .unwrap_or_default();
            assert!(!message.is_empty(), "{bad} accepted");
            assert!(!message.contains("planted-pw"), "{bad}: {message}");
            assert!(!message.contains("user:"), "{bad}: {message}");
            assert!(message.contains("[redacted]@"), "{bad}: {message}");
        }
        let message = replace_endpoint("https://user:planted-pw@store.example.com/v1", "0", false)
            .err()
            .unwrap_or_default();
        assert!(!message.contains("planted-pw"), "{message}");
        assert!(message.contains("[redacted]@"), "{message}");
    }

    /// Both header forms the stores use parse, surrounding spaces and the
    /// newline go, and `Debug` never shows the value.
    #[test]
    fn auth_headers_parse_both_forms_and_debug_hides_the_value() -> TestResult {
        let h = AuthHeader::parse("Authorization: Bearer vcs_live_abc123\n")?;
        assert_eq!(h.name(), "Authorization");
        assert_eq!(h.value, "Bearer vcs_live_abc123");
        let h = AuthHeader::parse("  x-conserver-api-token:   k3y  \r\n\n")?;
        assert_eq!(
            (h.name(), h.value.as_str()),
            ("x-conserver-api-token", "k3y")
        );
        let shown = format!("{h:?}");
        assert!(!shown.contains("k3y"), "{shown}");
        assert!(shown.contains("x-conserver-api-token"), "{shown}");
        Ok(())
    }

    /// A malformed auth file is refused, and the error never quotes the line,
    /// which may be the secret itself.
    #[test]
    fn malformed_auth_headers_are_refused_without_quoting_them() -> TestResult {
        for bad in [
            "",
            "\n\n",
            "s3cr3t-only",
            ": s3cr3t-only",
            "Bad Name: s3cr3t-only",
            "Authorization:",
            "Authorization: s3cr3t-only\nx-other: s3cr3t-only",
            "Authorization: s3cr3t\u{7}-only",
            "Content-Length: s3cr3t-only",
            "Host: s3cr3t-only",
        ] {
            match AuthHeader::parse(bad) {
                Ok(_) => return Err(format!("{bad:?} accepted").into()),
                Err(e) => assert!(!e.contains("s3cr3t"), "{e}"),
            }
        }
        Ok(())
    }

    /// The auth value is removed from text the forwarder keeps, such as a
    /// store's answer that echoes the request.
    #[test]
    fn the_auth_value_is_scrubbed_from_kept_text() -> TestResult {
        let h = AuthHeader::parse("Authorization: Bearer vcs_live_abc123")?;
        let kept = h.scrub("echo: Authorization: Bearer vcs_live_abc123; again vcs_live_abc123");
        assert!(!kept.contains("vcs_live_abc123"), "{kept}");
        assert!(kept.contains("[auth value removed]"), "{kept}");
        Ok(())
    }

    /// 2xx delivers; 409 replaces only when a replace URL is set; every other
    /// 4xx refuses; 5xx and anything else retries.
    #[test]
    fn statuses_classify_by_class() {
        const ALL_2XX: (u16, u16) = (200, 299);
        for s in [200, 201, 202, 204, 299] {
            assert_eq!(classify(s, false, ALL_2XX), Verdict::Delivered, "{s}");
        }
        assert_eq!(classify(409, true, ALL_2XX), Verdict::Replace);
        assert_eq!(classify(409, false, ALL_2XX), Verdict::Refused);
        for s in [400, 404, 413, 422, 499] {
            assert_eq!(classify(s, true, ALL_2XX), Verdict::Refused, "{s}");
        }
        for s in [401, 403] {
            assert_eq!(classify(s, true, ALL_2XX), Verdict::Halt, "{s}");
            assert_eq!(classify(s, false, ALL_2XX), Verdict::Halt, "{s}");
        }
        for s in [500, 502, 503, 504, 599, 100, 301, 304] {
            assert_eq!(classify(s, false, ALL_2XX), Verdict::Retry, "{s}");
        }
    }

    /// vcon.store answers a POST of a uuid it already holds with `409`
    /// (measured 2026-10-11). Without a replace URL that is a refusal; with
    /// one, the container is PUT there.
    #[test]
    fn the_vcon_store_kind_names_409_for_a_held_uuid() {
        let facts = StoreKind::VconStore.facts();
        assert_eq!(facts.duplicate_status, Some(409));
        assert_eq!(classify(409, false, facts.delivered), Verdict::Refused);
        assert_eq!(classify(409, true, facts.delivered), Verdict::Replace);
    }

    /// A `500` from vcon.store is retried, replace URL or not: it is what a
    /// store in trouble answers.
    #[test]
    fn a_vcon_store_500_is_retried() {
        let facts = StoreKind::VconStore.facts();
        assert_eq!(classify(500, false, facts.delivered), Verdict::Retry);
        assert_eq!(classify(500, true, facts.delivered), Verdict::Retry);
    }

    /// With the defaults the delay doubles from 2 s and stops at 5 minutes,
    /// and a huge attempt count does not overflow.
    #[test]
    fn backoff_doubles_from_two_seconds_and_caps_at_five_minutes() {
        let delay = |n| {
            backoff_delay(
                n,
                crate::config::FORWARD_BACKOFF_FIRST.default,
                crate::config::FORWARD_BACKOFF_CAP.default,
            )
        };
        assert_eq!(delay(1), Duration::from_secs(2));
        assert_eq!(delay(2), Duration::from_secs(4));
        assert_eq!(delay(3), Duration::from_secs(8));
        assert_eq!(delay(8), Duration::from_secs(256));
        assert_eq!(delay(9), Duration::from_secs(300));
        assert_eq!(delay(u32::MAX), Duration::from_secs(300));
        assert_eq!(delay(0), Duration::from_secs(2));
    }

    /// The delay starts at the configured first delay, doubles, and stops at
    /// the configured cap, whatever the two are.
    #[test]
    fn backoff_follows_the_configured_first_delay_and_cap() {
        assert_eq!(backoff_delay(1, 10, 25), Duration::from_secs(10));
        assert_eq!(backoff_delay(2, 10, 25), Duration::from_secs(20));
        assert_eq!(backoff_delay(3, 10, 25), Duration::from_secs(25));
        assert_eq!(backoff_delay(u32::MAX, 10, 25), Duration::from_secs(25));
        assert_eq!(backoff_delay(1, 7, 7), Duration::from_secs(7));
        assert_eq!(backoff_delay(5, 1, 1000), Duration::from_secs(16));
        let most = u64::from(u32::MAX);
        assert_eq!(backoff_delay(40, most, most), Duration::from_secs(most));
    }

    /// The forwarder flags after `--vcon-forward /srv/spool`, parsed.
    fn flags(extra: &[&str]) -> Result<crate::cli::VconForwardArgs, Box<dyn std::error::Error>> {
        use clap::Parser as _;
        let mut argv = vec!["sipnab", "--vcon-forward", "/srv/spool"];
        argv.extend_from_slice(extra);
        Ok(crate::cli::Cli::try_parse_from(argv)?.vcon_forward_args)
    }

    /// A `[vcon_forward]` section holding `body`.
    fn keys(body: &str) -> Result<crate::config::VconForwardConfig, Box<dyn std::error::Error>> {
        let config: crate::config::Config = toml::from_str(&format!("[vcon_forward]\n{body}\n"))?;
        Ok(config.vcon_forward)
    }

    /// Every `[vcon_forward]` key, each with a value no default has.
    const ALL_KEYS: &str = "kind = \"generic\"\n\
        url = \"https://keys.example.com/v1/vcons\"\n\
        replace_url = \"https://keys.example.com/v1/vcons/{uuid}\"\n\
        auth_file = \"/etc/keys/auth\"\nca = \"/etc/keys/ca.pem\"\n\
        done = \"/srv/keys-done\"\nfailed = \"/srv/keys-failed\"\n\
        interval = 11\ntimeout = 12\n\
        backoff_first = 13\nbackoff_cap = 140\n\
        max_response_head = 15000\nmax_error_body = 1600";

    /// Each `[vcon_forward]` key supplies its setting when its flag is not
    /// given.
    #[test]
    fn every_key_supplies_its_setting() -> TestResult {
        let plan = ForwardPlan::resolve(&flags(&[])?, &keys(ALL_KEYS)?)?;
        assert_eq!(plan.kind, StoreKind::Generic);
        assert_eq!(plan.url.to_string(), "https://keys.example.com/v1/vcons");
        assert_eq!(
            plan.replace_url.as_deref(),
            Some("https://keys.example.com/v1/vcons/{uuid}")
        );
        match &plan.credential {
            Credential::File { path, .. } => assert_eq!(path, Path::new("/etc/keys/auth")),
            Credential::Header(h) => return Err(format!("inline credential {h:?}").into()),
        }
        assert_eq!(plan.ca.as_deref(), Some(Path::new("/etc/keys/ca.pem")));
        assert_eq!(plan.done_dir, Path::new("/srv/keys-done"));
        assert_eq!(plan.failed_dir, Path::new("/srv/keys-failed"));
        assert_eq!(plan.interval, Duration::from_secs(11));
        assert_eq!(plan.timeout, Duration::from_secs(12));
        assert_eq!(
            plan.backoff,
            BackoffPolicy {
                first_secs: 13,
                cap_secs: 140
            }
        );
        assert_eq!(
            plan.limits,
            ReadLimits {
                response_head: 15000,
                error_body: 1600
            }
        );
        Ok(())
    }

    /// Each flag overrides its `[vcon_forward]` key.
    #[test]
    fn every_flag_overrides_its_key() -> TestResult {
        let args = flags(&[
            "--vcon-forward-kind=conserver",
            "--vcon-forward-url=https://flags.example.com/v2/in",
            "--vcon-forward-replace-url=https://flags.example.com/v2/in/{uuid}",
            "--vcon-forward-auth-file=/etc/flags/auth",
            "--vcon-forward-ca=/etc/flags/ca.pem",
            "--vcon-forward-done=/srv/flags-done",
            "--vcon-forward-failed=/srv/flags-failed",
            "--vcon-forward-interval=21",
            "--vcon-forward-timeout=22",
            "--vcon-forward-backoff-first=23",
            "--vcon-forward-backoff-cap=240",
            "--vcon-forward-max-response-head=25000",
            "--vcon-forward-max-error-body=2600",
        ])?;
        let plan = ForwardPlan::resolve(&args, &keys(ALL_KEYS)?)?;
        assert_eq!(plan.kind, StoreKind::Conserver);
        assert_eq!(plan.url.to_string(), "https://flags.example.com/v2/in");
        assert_eq!(
            plan.replace_url.as_deref(),
            Some("https://flags.example.com/v2/in/{uuid}")
        );
        match &plan.credential {
            Credential::File { path, .. } => assert_eq!(path, Path::new("/etc/flags/auth")),
            Credential::Header(h) => return Err(format!("inline credential {h:?}").into()),
        }
        assert_eq!(plan.ca.as_deref(), Some(Path::new("/etc/flags/ca.pem")));
        assert_eq!(plan.done_dir, Path::new("/srv/flags-done"));
        assert_eq!(plan.failed_dir, Path::new("/srv/flags-failed"));
        assert_eq!(plan.interval, Duration::from_secs(21));
        assert_eq!(plan.timeout, Duration::from_secs(22));
        assert_eq!(
            plan.backoff,
            BackoffPolicy {
                first_secs: 23,
                cap_secs: 240
            }
        );
        assert_eq!(
            plan.limits,
            ReadLimits {
                response_head: 25000,
                error_body: 2600
            }
        );
        Ok(())
    }

    /// With neither a flag nor a key, each setting takes its declared
    /// default.
    #[test]
    fn without_a_flag_or_key_each_setting_has_its_default() -> TestResult {
        use crate::config::{
            FORWARD_BACKOFF_CAP, FORWARD_BACKOFF_FIRST, FORWARD_INTERVAL, FORWARD_MAX_ERROR_BODY,
            FORWARD_MAX_RESPONSE_HEAD, FORWARD_TIMEOUT,
        };
        let args = flags(&[
            "--vcon-forward-url=https://127.0.0.1:9/x",
            "--vcon-forward-auth-file=/etc/a",
        ])?;
        let plan = ForwardPlan::resolve(&args, &keys("")?)?;
        assert_eq!(plan.kind, StoreKind::Generic);
        assert_eq!(plan.replace_url, None);
        assert_eq!(plan.ca, None);
        assert_eq!(plan.done_dir, Path::new("/srv/spool/delivered"));
        assert_eq!(plan.failed_dir, Path::new("/srv/spool/failed"));
        assert_eq!(plan.interval, Duration::from_secs(FORWARD_INTERVAL.default));
        assert_eq!(plan.timeout, Duration::from_secs(FORWARD_TIMEOUT.default));
        assert_eq!(
            (plan.backoff.first_secs, plan.backoff.cap_secs),
            (FORWARD_BACKOFF_FIRST.default, FORWARD_BACKOFF_CAP.default)
        );
        assert_eq!(
            (
                plan.limits.response_head as u64,
                plan.limits.error_body as u64
            ),
            (
                FORWARD_MAX_RESPONSE_HEAD.default,
                FORWARD_MAX_ERROR_BODY.default
            )
        );
        Ok(())
    }

    /// The credential has exactly one source. `--vcon-forward-auth` beside
    /// `[vcon_forward] auth_file` is refused naming both; no source at all is
    /// refused naming every one; neither refusal quotes the value.
    #[test]
    fn the_credential_has_one_source() -> TestResult {
        let inline = "--vcon-forward-auth=Authorization: Bearer s3cr3t-value";
        let url = "--vcon-forward-url=https://127.0.0.1:9/x";
        let both = ForwardPlan::resolve(&flags(&[url, inline])?, &keys("auth_file = \"/etc/a\"")?);
        let e = both.err().ok_or("inline beside the key was accepted")?;
        assert!(
            e.contains("--vcon-forward-auth") && e.contains("[vcon_forward] auth_file"),
            "{e}"
        );
        assert!(!e.contains("s3cr3t"), "{e}");
        let none = ForwardPlan::resolve(&flags(&[url])?, &keys("")?);
        let e = none.err().ok_or("no credential was accepted")?;
        for name in [
            "--vcon-forward-auth-file",
            "[vcon_forward] auth_file",
            "SIPNAB_VCON_FORWARD_AUTH",
        ] {
            assert!(e.contains(name), "{name} not in {e}");
        }
        let plan = ForwardPlan::resolve(&flags(&[url, inline])?, &keys("")?)?;
        match &plan.credential {
            Credential::Header(h) => assert_eq!(h.name(), "Authorization"),
            Credential::File { .. } => return Err("the inline credential was not used".into()),
        }
        assert!(!format!("{plan:?}").contains("s3cr3t"), "{plan:?}");
        Ok(())
    }

    /// A URL is checked by one rule, and the refusal names where it came
    /// from: the flag or the key.
    #[test]
    fn a_url_refusal_names_its_source() -> TestResult {
        let auth = "--vcon-forward-auth-file=/etc/a";
        let e = ForwardPlan::resolve(&flags(&[auth, "--vcon-forward-url=x"])?, &keys("")?)
            .err()
            .ok_or("x accepted")?;
        assert!(e.contains("--vcon-forward-url"), "{e}");
        let e = ForwardPlan::resolve(&flags(&[auth])?, &keys("url = \"x\"")?)
            .err()
            .ok_or("x accepted")?;
        assert!(e.contains("[vcon_forward] url"), "{e}");
        let e = ForwardPlan::resolve(&flags(&[auth])?, &keys("")?)
            .err()
            .ok_or("no URL accepted")?;
        assert!(
            e.contains("--vcon-forward-url") && e.contains("[vcon_forward] url"),
            "{e}"
        );
        Ok(())
    }

    /// A back-off pair whose first delay is longer than its cap is refused,
    /// however the two are given, naming both sources.
    #[test]
    fn a_first_delay_longer_than_the_cap_is_refused() -> TestResult {
        let base = [
            "--vcon-forward-url=https://127.0.0.1:9/x",
            "--vcon-forward-auth-file=/etc/a",
        ];
        let mut args = base.to_vec();
        args.push("--vcon-forward-backoff-cap=5");
        let e = ForwardPlan::resolve(&flags(&args)?, &keys("backoff_first = 10")?)
            .err()
            .ok_or("10 > 5 accepted")?;
        assert!(
            e.contains("--vcon-forward-backoff-cap") && e.contains("[vcon_forward] backoff_first"),
            "{e}"
        );
        let mut args = base.to_vec();
        args.push("--vcon-forward-backoff-first=301");
        let e = ForwardPlan::resolve(&flags(&args)?, &keys("")?)
            .err()
            .ok_or("301 > the default 300 accepted")?;
        assert!(
            e.contains("--vcon-forward-backoff-first") && e.contains("the default"),
            "{e}"
        );
        let mut args = base.to_vec();
        args.push("--vcon-forward-backoff-first=300");
        ForwardPlan::resolve(&flags(&args)?, &keys("")?)?;
        Ok(())
    }

    // ── Store kinds ─────────────────────────────────────────────────────

    /// Every kind name the flag and key accept is one the forwarder knows, and the kind table holds one row per kind name the
    /// fetcher accepts, the forwarder's first.
    #[test]
    fn every_kind_name_maps() {
        for name in crate::config::FORWARD_KINDS {
            let kind = StoreKind::from_name(name);
            assert!(kind.is_some(), "{name}");
            assert_eq!(kind.map(|k| k.facts().name), Some(*name));
        }
        let names: Vec<&str> = STORE_KINDS.iter().map(|f| f.name).collect();
        assert_eq!(names, crate::config::FETCH_KINDS);
        // vcon-mcp is read from, never delivered to: no ingest path, and the
        // forwarder's names leave it out.
        assert!(!crate::config::FORWARD_KINDS.contains(&"vcon-mcp"));
        assert_eq!(StoreKind::VconMcp.facts().ingest_path, None);
        assert_eq!(StoreKind::from_name("other"), None);
    }

    /// The vcon-store kind, given the store's base URL and the bare key,
    /// posts to `/v1/vcons` with `Authorization: Bearer <key>`, the endpoint
    /// and header the generic kind takes when both are written out.
    #[test]
    fn the_vcon_store_kind_supplies_its_path_and_header() -> TestResult {
        let plan = ForwardPlan::resolve(
            &flags(&[
                "--vcon-forward-kind=vcon-store",
                "--vcon-forward-url=https://api.vcon.store",
                "--vcon-forward-auth=vcs_live_0123456789",
            ])?,
            &keys("")?,
        )?;
        assert_eq!(plan.url.to_string(), "https://api.vcon.store/v1/vcons");
        let generic = ForwardPlan::resolve(
            &flags(&[
                "--vcon-forward-url=https://api.vcon.store/v1/vcons",
                "--vcon-forward-auth=Authorization: Bearer vcs_live_0123456789",
            ])?,
            &keys("")?,
        )?;
        assert_eq!(plan.url, generic.url);
        let (Credential::Header(by_kind), Credential::Header(by_line)) =
            (&plan.credential, &generic.credential)
        else {
            return Err("inline credentials expected".into());
        };
        assert_eq!(by_kind.name(), "Authorization");
        assert_eq!(by_kind.value, "Bearer vcs_live_0123456789");
        assert_eq!(by_kind.value, by_line.value);
        Ok(())
    }

    /// The conserver kind, given the server's base URL and the bare key,
    /// posts to the `sipnab` external ingress list with
    /// `x-conserver-api-token: <key>`.
    #[test]
    fn the_conserver_kind_supplies_its_path_and_header() -> TestResult {
        let plan = ForwardPlan::resolve(
            &flags(&["--vcon-forward-auth=k3y-0123456789"])?,
            &keys("kind = \"conserver\"\nurl = \"https://127.0.0.1:8000\"")?,
        )?;
        assert_eq!(
            plan.url.to_string(),
            "https://127.0.0.1:8000/vcon/external-ingress?ingress_list=sipnab"
        );
        let Credential::Header(h) = &plan.credential else {
            return Err("inline credential expected".into());
        };
        assert_eq!(
            (h.name(), h.value.as_str()),
            ("x-conserver-api-token", "k3y-0123456789")
        );
        Ok(())
    }

    /// Every value a kind supplies gives way to an explicit one: a URL with a
    /// path is the endpoint as written, and a full header line is sent as
    /// written.
    #[test]
    fn an_explicit_setting_overrides_the_kind_default() -> TestResult {
        let plan = ForwardPlan::resolve(
            &flags(&[
                "--vcon-forward-kind=vcon-store",
                "--vcon-forward-url=https://proxy.example.com/other/path",
                "--vcon-forward-auth=X-Api-Key: k3y-0123456789",
                "--vcon-forward-replace-url=https://proxy.example.com/other/path/{uuid}",
            ])?,
            &keys("")?,
        )?;
        assert_eq!(plan.url.to_string(), "https://proxy.example.com/other/path");
        assert_eq!(
            plan.replace_url.as_deref(),
            Some("https://proxy.example.com/other/path/{uuid}")
        );
        let Credential::Header(h) = &plan.credential else {
            return Err("inline credential expected".into());
        };
        assert_eq!(
            (h.name(), h.value.as_str()),
            ("X-Api-Key", "k3y-0123456789")
        );
        Ok(())
    }

    /// The generic kind keeps today's rule: the credential is a full
    /// `Header-Name: value` line, and a bare key is refused without being
    /// quoted.
    #[test]
    fn the_generic_kind_needs_a_full_header_line() -> TestResult {
        let e = ForwardPlan::resolve(
            &flags(&[
                "--vcon-forward-url=https://127.0.0.1:9/x",
                "--vcon-forward-auth=s3cr3t-bare-key",
            ])?,
            &keys("")?,
        )
        .err()
        .ok_or("a bare key was accepted by the generic kind")?;
        assert!(e.contains("--vcon-forward-auth"), "{e}");
        assert!(!e.contains("s3cr3t"), "{e}");
        let h = AuthHeader::from_credential("s3cr3t-bare-key", StoreKind::Conserver)?;
        assert_eq!(h.name(), "x-conserver-api-token");
        assert!(AuthHeader::from_credential("s3cr3t-bare-key", StoreKind::Generic).is_err());
        Ok(())
    }

    /// The kind key supplies the kind, and the flag overrides it.
    #[test]
    fn the_kind_flag_overrides_the_kind_key() -> TestResult {
        let k = keys("kind = \"conserver\"\nurl = \"https://127.0.0.1:8000\"")?;
        let by_key = ForwardPlan::resolve(&flags(&["--vcon-forward-auth=A: b"])?, &k)?;
        assert_eq!(by_key.kind, StoreKind::Conserver);
        let by_flag = ForwardPlan::resolve(
            &flags(&["--vcon-forward-auth=A: b", "--vcon-forward-kind=generic"])?,
            &k,
        )?;
        assert_eq!(by_flag.kind, StoreKind::Generic);
        assert_eq!(by_flag.url.to_string(), "https://127.0.0.1:8000/");
        Ok(())
    }

    /// A store kind's delivered statuses decide what a 2xx means: a status
    /// outside them is retried, never moved as delivered.
    #[test]
    fn delivered_statuses_come_from_the_kind() {
        assert_eq!(classify(201, false, (201, 201)), Verdict::Delivered);
        assert_eq!(classify(204, false, (201, 201)), Verdict::Retry);
        for facts in &STORE_KINDS {
            assert_eq!(
                classify(201, false, facts.delivered),
                Verdict::Delivered,
                "{}",
                facts.name
            );
            assert_eq!(
                classify(204, false, facts.delivered),
                Verdict::Delivered,
                "{}",
                facts.name
            );
        }
    }

    /// The uuid comes from the container, and only a uuid's characters may go
    /// into a URL path.
    #[test]
    fn the_replace_uuid_is_read_and_checked() {
        assert_eq!(
            container_uuid(br#"{"uuid":"018bcfe5-6800-8a6b-a667-78f1c5213800"}"#).as_deref(),
            Ok("018bcfe5-6800-8a6b-a667-78f1c5213800")
        );
        assert!(container_uuid(br#"{"uuid":"../../admin"}"#).is_err());
        assert!(container_uuid(br#"{"uuid":""}"#).is_err());
        assert!(container_uuid(br#"{"vcon":"0.4.0"}"#).is_err());
        assert!(container_uuid(b"not json").is_err());
    }

    /// A signed or encrypted container carries its uuid where core-05 puts
    /// it for reading without the key: the JWE `unprotected` header and the
    /// JWS signature `header`. The same path checks apply there.
    #[test]
    fn a_signed_or_encrypted_container_s_uuid_is_read_from_its_header() {
        assert_eq!(
            container_uuid(
                br#"{"ciphertext":"x","recipients":[],"unprotected":{"uuid":"018bcfe5-6800-8a6b-a667-78f1c5213800"}}"#
            )
            .as_deref(),
            Ok("018bcfe5-6800-8a6b-a667-78f1c5213800")
        );
        assert_eq!(
            container_uuid(br#"{"payload":"x","signatures":[{"header":{"uuid":"abc-1"}}]}"#)
                .as_deref(),
            Ok("abc-1")
        );
        assert!(
            container_uuid(br#"{"ciphertext":"x","recipients":[],"unprotected":{"uuid":"../x"}}"#)
                .is_err()
        );
        assert!(container_uuid(br#"{"ciphertext":"x","recipients":[]}"#).is_err());
    }
}
