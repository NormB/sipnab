// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Keyed pseudonymization at the serialization boundary.
//!
//! # Why a boolean flag would have been the wrong design
//!
//! A capture tool that masks `From` to `***` has destroyed the only thing the
//! capture was for. Correlation *is* the diagnostic value: "these 40 failures
//! all came from one subscriber", "the media went to a different subnet than
//! the SDP advertised", "this leg and that leg are the same call". Every one of
//! those questions is answered by comparing two identifiers, and every one of
//! them survives a *keyed, structure-preserving* pseudonym.
//!
//! So nothing here masks. Identities become tokens that are stable within a run
//! and equal when the originals were equal (two numbers of fewer than seven
//! digits can share a token); addresses go through a
//! prefix-preserving map, so two pseudonyms share a prefix exactly when the
//! real addresses did and subnet reasoning still works on the output.
//!
//! Some things are deleted rather than tokenized, because no pseudonym of them
//! carries diagnostic value: digest credentials (see [`Redactor::header`]),
//! the keys of an SDP body, message bodies and inline media.
//!
//! # What stays is a list
//!
//! A value stays as it was only when the `allow` module names it: a method, a
//! status, a codec, a parameter from a known vocabulary. Everything else is
//! replaced, so a header, a parameter or an attribute that sipnab has never
//! seen is replaced too. [`header_table`] is that list as the documentation
//! shows it.
//!
//! # String redaction in a 0.5.0 vCon
//!
//! The pseudonyms above are what a container of syntax `0.4.0` carries.
//! Draft-ietf-vcon-vcon-core-05 section 4.1.16 defines its own redaction, and
//! section 5.4 does not recommend keyed pseudonyms, so a `0.5.0` container
//! takes each substring out and leaves a reference ([`REDACTED_REF_PREFIX`]
//! and a number) in its place, with a [`RedactedString`] naming its
//! [`RedactedType`] and never the original. References are numbered per
//! container: they keep "who called whom" within a call and give up the
//! cross-container correlation the pseudonyms keep. [`references`] reads one
//! the way vcon-server 0.5.0 does, since the draft's pattern leaves what its
//! `$` anchors open.
//!
//! # Where this runs
//!
//! At **serialization**, never at parse. The dialog store, the TUI and every
//! in-process analysis keep the real values, so a redacted export and a live
//! triage session are the same capture read two ways. That also means there is
//! exactly one place to test, which is what [`Redacted`] enforces: a sealed
//! value has no accessor and no `Deref`, so the only way to get bytes out of it
//! is [`serde::Serialize`], and the only way to construct one is
//! [`Redacted::seal`].
//!
//! # The prefix-preserving address map
//!
//! [`Redactor::ip`] is the Crypto-PAn construction (Xu, Fan, Ammar and Moon,
//! *Prefix-Preserving IP Address Anonymization*, ICNP 2002). Bit *i* of the
//! output is bit *i* of the input XORed with one bit of a keyed pseudorandom
//! function evaluated over bits *0..i*. Because each output bit depends only on
//! the input bits above it, two addresses agreeing on a *k*-bit prefix produce
//! pseudonyms agreeing on the same *k*-bit prefix — which is the property that
//! keeps "the RTP went somewhere outside the signaled subnet" answerable.
//!
//! # What a token looks like, and why
//!
//! A pseudonymized number keeps its length and carries a literal `x` where the
//! replaced digits start. The length is structure worth preserving — a
//! four-digit extension and an E.164 number are different facts — and the `x`
//! is there because a token that reads as a plain number is one an agent will
//! quote back to an operator as if it were the subscriber's. Nothing in E.164
//! or RFC 3966 admits a letter, so the marker cannot be mistaken for a real
//! number and cannot collide with one.

pub(crate) mod allow;
mod message;
pub(crate) mod sdp;

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Serialize, Serializer};

pub use allow::{UNKNOWN_HEADER, header_names, header_table};

use crate::crypto::{Sha256, hmac_sha256};

/// Length of a redaction key, in bytes.
pub const KEY_BYTES: usize = 32;

// ── Domain separation ────────────────────────────────────────────────────
//
// Every call to the PRF names which KIND of value it is mapping. Without it a
// Call-ID and a hostname that happened to share bytes would map to the same
// token, and a reader could join two unrelated fields into a relationship the
// capture never contained.

/// Subscriber identities: E.164 numbers and SIP user parts.
const DOMAIN_IDENTITY: u8 = 1;
/// Host names.
const DOMAIN_HOST: u8 = 2;
/// Opaque tokens: `Call-ID`, SDP session identifiers, `icid-value`.
const DOMAIN_OPAQUE: u8 = 3;
/// IPv4 addresses.
const DOMAIN_IPV4: u8 = 4;
/// IPv6 addresses.
const DOMAIN_IPV6: u8 = 5;
/// Interconnect operator identifiers.
const DOMAIN_OPERATOR: u8 = 6;
/// Key derivation from an operator-supplied secret.
const DOMAIN_KEY: u8 = 7;
/// Text of no other class: free text, tags, branches, unknown headers.
const DOMAIN_TOKEN: u8 = 8;
/// Container uuids.
#[cfg(feature = "vcon")]
const DOMAIN_UUID: u8 = 9;
/// Sequence numbers.
const DOMAIN_SEQUENCE: u8 = 10;
/// The first sequence number that is replaced: seven digits can be a telephone
/// number.
const LONG_SEQUENCE: u32 = 1_000_000;

/// The marker separating a retained prefix from replaced digits.
///
/// A letter, so a token can never be read back as a dialable number.
const NUMBER_MARKER: char = 'x';

/// Prefix on a pseudonymized non-numeric SIP user part.
const USER_PREFIX: &str = "u-";

/// Prefix on a pseudonymized host name.
const HOST_PREFIX: &str = "h-";

/// Suffix on a pseudonymized host name.
///
/// [RFC 2606 section 2](https://www.rfc-editor.org/rfc/rfc2606.html#section-2) reserves `.invalid`
/// precisely so that a name built for illustration can never resolve. A
/// pseudonymized hostname that looked resolvable is one somebody eventually
/// puts in a DNS query.
const HOST_SUFFIX: &str = ".invalid";

/// What replaces a value that is deleted rather than pseudonymized.
///
/// One marker for every value deleted rather than pseudonymized, so an
/// operator has one string to look for to see what sipnab removed on purpose.
pub const WITHHELD: &str = "[redacted]";

/// The text every reference to a redacted string starts with
/// ([core-05 section 4.1.16](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.16)).
pub const REDACTED_REF_PREFIX: &str = "__REDACTED_REF_";

/// The largest `ref` of a Redacted_string Object, and so the most substrings
/// one vCon may have redacted
/// ([core-05 section 4.8.1](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.8.1)).
pub const MAX_REDACTED_REF: u32 = 99_999;

/// One place in a string where [`REDACTED_REF_PREFIX`] stands, with the
/// longest run of ASCII digits after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference<'a> {
    /// The digits after the prefix, possibly none.
    pub digits: &'a str,
    /// The `ref` they write: 1 to 5 digits with no leading zero. `None` for
    /// any other run, which can name no entry and is literal text.
    pub number: Option<u32>,
}

/// Each reference in `text`, in order, read as vcon-server 0.5.0 reads one:
/// the prefix and the longest run of ASCII digits after it, anywhere in the
/// string.
///
/// The regular expression of section 4.1.16, `__REDACTED_REF_\d{1,5}$`, ends
/// in `$`. The draft replaces a substring, so a reference can stand inside a
/// string, and `$` is taken for the end of the digit run, as vcon-server
/// takes it.
pub fn references(text: &str) -> impl Iterator<Item = Reference<'_>> + '_ {
    let mut from = 0;
    std::iter::from_fn(move || {
        let start = from + text.get(from..)?.find(REDACTED_REF_PREFIX)?;
        let after = start + REDACTED_REF_PREFIX.len();
        let run = text[after..].bytes().take_while(u8::is_ascii_digit).count();
        // The prefix ends with the character it starts with, so another can
        // start inside one that no digit follows.
        from = if run == 0 { start + 1 } else { after + run };
        let digits = &text[after..after + run];
        Some(Reference {
            digits,
            number: reference_number(digits),
        })
    })
}

/// The `ref` that `digits` writes: 1 to 5 digits with no leading zero.
fn reference_number(digits: &str) -> Option<u32> {
    if digits.is_empty() || digits.len() > 5 || digits.starts_with('0') {
        return None;
    }
    digits.parse().ok()
}

/// What a redacted substring was: a `type` of
/// [core-05 section 4.8.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.8.2).
///
/// Only the values the draft defines are written. The draft's "TODO: add IANA
/// registry" leaves the list open; sipnab takes it as vcon-server 0.5.0 does,
/// as the ten values the section names, and needs three of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactedType {
    /// `CONTACT_INFO`: a name, a number, a user part of a URI.
    ContactInfo,
    /// `LOC_INFO`: an IP address or a host name.
    LocInfo,
    /// `UNSPECIFIED`: a correlation identifier (`Call-ID`, `icid-value`, a
    /// Session-ID half), an operator identifier, or any text that no other
    /// value describes.
    Unspecified,
}

impl RedactedType {
    /// The value written.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContactInfo => "CONTACT_INFO",
            Self::LocInfo => "LOC_INFO",
            Self::Unspecified => "UNSPECIFIED",
        }
    }
}

/// A Redacted_string Object
/// ([core-05 section 4.8](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.8)):
/// the `ref` that stands in the vCon's strings for a substring, and the type
/// of information it was. `orig` is never written: the substring is what the
/// redaction removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RedactedString {
    /// `ref`: 1 to [`MAX_REDACTED_REF`].
    #[serde(rename = "ref")]
    pub reference: u32,
    /// `type`.
    #[serde(rename = "type", serialize_with = "redacted_type")]
    pub kind: RedactedType,
}

/// Serialize a [`RedactedType`] as its value.
fn redacted_type<S: Serializer>(kind: &RedactedType, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(kind.as_str())
}

/// The redacted substrings of the one vCon a [`Redactor`] is redacting with
/// references.
#[derive(Debug, Default)]
struct Referenced {
    /// Numbers that stand after the prefix as text of the vCon, and the
    /// leading digits of each: none is given, so that no text a party wrote
    /// reads as a reference.
    literal: std::collections::BTreeSet<u32>,
    /// Each substring, its entry, in the order given, which is the order of
    /// the refs.
    entries: Vec<(String, RedactedString)>,
    /// The ref of each substring.
    refs: HashMap<String, u32>,
    /// The highest ref given so far.
    given: u32,
}

/// The numbers a reference in a string of `value` can be read as, and those
/// its leading digits can: a redaction that keeps leading digits of a number
/// (`--redact-keep-prefix`) can leave the prefix before some of them.
#[must_use]
pub fn literal_references(value: &serde_json::Value) -> std::collections::BTreeSet<u32> {
    let mut out = std::collections::BTreeSet::new();
    each_string(value, &mut |text| {
        for reference in references(text) {
            for end in 1..=reference.digits.len().min(5) {
                out.extend(reference_number(&reference.digits[..end]));
            }
        }
    });
    out
}

/// The `ref` of every reference the strings of `value` hold.
#[must_use]
pub fn held_references(value: &serde_json::Value) -> std::collections::BTreeSet<u32> {
    let mut out = std::collections::BTreeSet::new();
    each_string(value, &mut |text| {
        out.extend(references(text).filter_map(|r| r.number));
    });
    out
}

/// Calls `visit` with each string value in `value`; member names are not
/// values.
fn each_string(value: &serde_json::Value, visit: &mut dyn FnMut(&str)) {
    match value {
        serde_json::Value::String(text) => visit(text),
        serde_json::Value::Array(items) => items.iter().for_each(|item| each_string(item, visit)),
        serde_json::Value::Object(members) => {
            members.values().for_each(|item| each_string(item, visit));
        }
        _ => {}
    }
}

/// How the key for a run was obtained.
///
/// Reported alongside the enabled classes because the two answer different
/// questions and only the pair is actionable. `Ephemeral` means the tokens in
/// this export cannot be joined against any other export and no reversal table
/// exists anywhere unless one was written; `Supplied` means they can, and that
/// whoever holds the secret can reverse them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyMode {
    /// Drawn from the operating system at start-up, and never written down.
    Ephemeral,
    /// Derived from a secret the operator supplied, so tokens are stable across
    /// runs and across hosts.
    Supplied,
}

impl KeyMode {
    /// Lowercase name, for a capability report or a CLI summary.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ephemeral => "ephemeral",
            Self::Supplied => "supplied",
        }
    }
}

/// The secret every pseudonym in a run derives from.
///
/// Holds exactly [`KEY_BYTES`] bytes so the PRF cannot be handed a short key by
/// a caller who read a truncated file. An operator secret of any length is
/// stretched into one through the PRF itself rather than truncated or padded,
/// which would silently discard entropy the operator believed they had
/// supplied.
#[derive(Clone)]
pub struct RedactionKey {
    /// The key material.
    bytes: [u8; KEY_BYTES],
    /// Where it came from.
    mode: KeyMode,
}

impl std::fmt::Debug for RedactionKey {
    /// Prints the mode and never the bytes.
    ///
    /// A derived `Debug` would put the key into any log line, panic message or
    /// `dbg!` that ever touched a policy — which is how key material reaches a
    /// support ticket.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedactionKey")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl RedactionKey {
    /// A fresh key drawn from the operating system.
    ///
    /// # Errors
    ///
    /// The generator gave no numbers. There is no fallback to a weaker source:
    /// a weak key here does not degrade the output gracefully, it makes every
    /// token in the export reversible by anyone holding a phone book.
    pub fn ephemeral() -> std::io::Result<Self> {
        Ok(Self {
            bytes: crate::crypto::random().map_err(std::io::Error::other)?,
            mode: KeyMode::Ephemeral,
        })
    }

    /// A key derived from an operator-supplied secret of any length.
    ///
    /// Stretched through SHA-256 with a domain byte rather than used raw, so a
    /// short passphrase and a 32-byte file both produce a full-width key and
    /// neither is silently truncated.
    #[must_use]
    pub fn from_secret(secret: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update([DOMAIN_KEY]);
        hasher.update(secret);
        Self {
            bytes: hasher.finish(),
            mode: KeyMode::Supplied,
        }
    }

    /// How this key was obtained.
    #[must_use]
    pub fn mode(&self) -> KeyMode {
        self.mode
    }
}

/// What a run redacts, and under which key.
///
/// The retained prefix defaults to **zero digits**, and the default is an
/// argument rather than a convenience. Every digit retained is a digit of a
/// real subscriber number published in the clear, so the number of them is a
/// privacy decision that belongs to whoever is answering for the export.
/// sipnab has no basis for choosing it — an NANP area code is three digits, an
/// E.164 country code is one to three, and a national destination code is
/// anything — so it retains nothing until asked, and
/// `--redact-keep-prefix` is how route analysis is bought back deliberately.
#[derive(Debug, Clone)]
pub struct RedactionPolicy {
    /// The secret behind every token.
    key: RedactionKey,
    /// Leading digits of a number kept verbatim.
    keep_prefix: usize,
}

impl RedactionPolicy {
    /// A policy redacting under `key`, retaining no digits.
    #[must_use]
    pub fn new(key: RedactionKey) -> Self {
        Self {
            key,
            keep_prefix: 0,
        }
    }

    /// Keep `digits` leading digits of a numeric identity verbatim.
    #[must_use]
    pub fn with_keep_prefix(mut self, digits: usize) -> Self {
        self.keep_prefix = digits;
        self
    }

    /// How many leading digits survive.
    #[must_use]
    pub fn keep_prefix(&self) -> usize {
        self.keep_prefix
    }

    /// A redactor bound to this policy.
    #[must_use]
    pub fn redactor(&self) -> Redactor<'_> {
        let redactor = Redactor {
            policy: self,
            mappings: RefCell::new(Mappings::default()),
            versions: RefCell::new(HashMap::new()),
            call: Cell::new(0),
            referenced: RefCell::new(None),
        };
        redactor.begin_call("");
        redactor
    }

    /// What to report to a caller asking whether redaction is on.
    #[must_use]
    pub fn report(&self) -> RedactionReport {
        RedactionReport {
            enabled: true,
            classes: REDACTED_CLASSES,
            key_mode: self.key.mode.as_str(),
            keep_prefix: self.keep_prefix,
        }
    }
}

/// The value classes this implementation rewrites.
///
/// Reported rather than described in prose because a consumer has to be able to
/// tell "sipnab redacted the identities and left the network addresses" from
/// "sipnab redacted everything", and a boolean cannot.
pub const REDACTED_CLASSES: &[&str] = &[
    "identity",
    "network",
    "credential",
    "correlation-id",
    "charging",
    "media",
    "location",
    "device",
    "free-text",
];

/// Whether redaction is on, what it covers, and how reversible it is.
///
/// Emitted so no reader has to guess. Without it an agent handed `+1555x123456`
/// states it as the caller's number, which is a confident false statement about
/// a person — the precise failure this whole module exists to avoid causing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactionReport {
    /// Whether anything was rewritten.
    pub enabled: bool,
    /// Which classes of value were rewritten.
    pub classes: &'static [&'static str],
    /// `ephemeral` or `supplied` — see [`KeyMode`].
    pub key_mode: &'static str,
    /// Leading digits of a numeric identity kept verbatim.
    pub keep_prefix: usize,
}

impl RedactionReport {
    /// The report for a run that redacted nothing.
    ///
    /// A distinct value rather than an absent field. "No redaction key was
    /// reported" and "redaction was off" are different facts, and a consumer
    /// that cannot tell them apart will read an unredacted export as a redacted
    /// one on the day the field is dropped by accident.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            classes: &[],
            key_mode: "none",
            keep_prefix: 0,
        }
    }
}

/// Rewrites capture-derived values under one policy.
///
/// Holds the reverse table for the run, so `--redact-map` can be written from
/// the same object that produced the tokens rather than from a second
/// derivation that could disagree with it.
pub struct Redactor<'a> {
    /// The policy in force.
    policy: &'a RedactionPolicy,
    /// Each pseudonym and the original it stands for.
    mappings: RefCell<Mappings>,
    /// The first `sess-version` seen of each SDP origin.
    versions: RefCell<HashMap<String, u64>>,
    /// The keyed distance the long sequence numbers of the current call move by.
    call: Cell<u32>,
    /// While a vCon of 0.5.0 is redacted: its redacted substrings. Every
    /// value is then replaced by a reference instead of a pseudonym
    /// ([`Self::begin_references`]).
    referenced: RefCell<Option<Referenced>>,
}

/// The reverse table of a run.
#[derive(Debug, Default)]
struct Mappings {
    /// Pseudonym, then original, in first-seen order.
    rows: Vec<(String, String)>,
    /// The pseudonyms in `rows`.
    seen: HashSet<String>,
}

/// Split at `delim`, skipping any that falls inside a quoted string or inside
/// angle brackets.
///
/// [RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1): `qdtext` includes `,` and `;`, `quoted-pair` lets a
/// backslash escape the closing DQUOTE, and a URI inside angle brackets has
/// parameters of its own. None of those separates two values.
fn split_top_level(value: &str, delim: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_depth = 0i32;
    for (i, b) in value.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b'<' if !in_quotes => angle_depth += 1,
            b'>' if !in_quotes => angle_depth -= 1,
            _ if b == delim && !in_quotes && angle_depth <= 0 => {
                parts.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&value[start..]);
    parts
}

/// Byte offset of the DQUOTE that closes a quoted string, given the text that
/// follows the opening one.
///
/// [RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1): `quoted-pair = "\\" (%x00-09 / %x0B-0C / %x0E-7F)`, so a
/// backslash escapes the next byte and `\\"` does NOT close the string. Scanning
/// for the first bare `"` let a sender end the display name early and carry
/// every following byte — the real URI included — past the rewriter.
fn quoted_string_end(after_open_quote: &str) -> Option<usize> {
    let mut escaped = false;
    for (i, b) in after_open_quote.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' => escaped = true,
            b'"' => return Some(i),
            _ => {}
        }
    }
    None
}

impl<'a> Redactor<'a> {
    /// The policy this redactor applies.
    #[must_use]
    pub fn policy(&self) -> &'a RedactionPolicy {
        self.policy
    }

    /// Every pseudonym produced in this run, with the value it replaced.
    ///
    /// The output of `--redact-map`, and the reason that file has to be written
    /// at 0600: it is the reversal of every token in the export, so it is
    /// exactly as sensitive as the capture it came from.
    #[must_use]
    pub fn mappings(&self) -> Vec<(String, String)> {
        self.mappings.borrow().rows.clone()
    }

    /// Record a pseudonym and what it stands for, once.
    pub(crate) fn remember(&self, pseudonym: &str, original: &str) {
        let mut table = self.mappings.borrow_mut();
        if table.seen.contains(pseudonym) {
            return;
        }
        table.seen.insert(pseudonym.to_owned());
        table.rows.push((pseudonym.to_owned(), original.to_owned()));
    }

    /// From here until [`Self::end_references`], replace each value with a
    /// reference to a redacted string, `__REDACTED_REF_n`, instead of a
    /// pseudonym: the string redaction of
    /// [core-05 section 5.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-5.4),
    /// which marks in-place substitution NOT RECOMMENDED. One substring gets
    /// one `ref` wherever it stands; refs are given from 1 in the order the
    /// substrings are met, and none of `literal` is given
    /// ([`literal_references`] of the vCon before redaction), so text a party
    /// wrote that reads as a reference stays text.
    pub fn begin_references(&self, literal: std::collections::BTreeSet<u32>) {
        *self.referenced.borrow_mut() = Some(Referenced {
            literal,
            ..Referenced::default()
        });
    }

    /// The entries of `redacted_strings` for the vCon redacted since
    /// [`Self::begin_references`]: those whose ref `held` has
    /// ([`held_references`] of the redacted vCon), since a value redacted and
    /// then removed leaves no reference. Each is added to the
    /// `--redact-map` table as `<uuid>/__REDACTED_REF_<n>` and the substring,
    /// a ref being the vCon's own.
    pub fn end_references(
        &self,
        held: &std::collections::BTreeSet<u32>,
        uuid: &str,
    ) -> Vec<RedactedString> {
        let Some(referenced) = self.referenced.borrow_mut().take() else {
            return Vec::new();
        };
        let mut kept = Vec::new();
        for (substring, entry) in referenced.entries {
            if held.contains(&entry.reference) {
                self.remember(
                    &format!("{uuid}/{REDACTED_REF_PREFIX}{}", entry.reference),
                    &substring,
                );
                kept.push(entry);
            }
        }
        kept
    }

    /// The reference that replaces `substring`, while references are being
    /// written; `None` otherwise, and the caller writes a pseudonym.
    ///
    /// A substring past the 99999th of the vCon is removed: core-05 section
    /// 4.1.16 allows no more references, and a pseudonym in its place would
    /// be the in-place substitution the vCon otherwise avoids.
    fn reference(&self, substring: &str, kind: RedactedType) -> Option<String> {
        let mut referenced = self.referenced.borrow_mut();
        let referenced = referenced.as_mut()?;
        if substring.is_empty() {
            return Some(String::new());
        }
        let reference = match referenced.refs.get(substring) {
            Some(reference) => *reference,
            None => {
                let free = (referenced.given + 1..=MAX_REDACTED_REF)
                    .find(|n| !referenced.literal.contains(n));
                let Some(reference) = free else {
                    return Some(String::new());
                };
                referenced.given = reference;
                referenced
                    .entries
                    .push((substring.to_owned(), RedactedString { reference, kind }));
                referenced.refs.insert(substring.to_owned(), reference);
                reference
            }
        };
        Some(format!("{REDACTED_REF_PREFIX}{reference}"))
    }

    /// The keyed pseudorandom function every token derives from.
    fn prf(&self, domain: u8, input: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.policy.key.bytes, &[&[domain], input])
    }

    /// Lowercase hexadecimal, `width` characters, from a PRF output.
    fn hex(&self, domain: u8, input: &str, width: usize) -> String {
        self.prf(domain, input.as_bytes())
            .iter()
            .flat_map(|b| [b >> 4, b & 0x0f])
            .take(width)
            .map(|nibble| char::from_digit(u32::from(nibble), 16).unwrap_or('0'))
            .collect()
    }

    /// What replaces a value sipnab lets nothing stay of. Equal values get
    /// equal tokens.
    #[must_use]
    pub fn token(&self, value: &str) -> String {
        if value.is_empty() {
            return String::new();
        }
        if let Some(reference) = self.reference(value, RedactedType::Unspecified) {
            return reference;
        }
        let token = self.hex(DOMAIN_TOKEN, value, 20);
        self.remember(&token, value);
        token
    }

    /// Keyed bits for the uuid of a redacted container.
    #[cfg(feature = "vcon")]
    pub(crate) fn uuid_bits(&self, input: &[u8]) -> [u8; 32] {
        self.prf(DOMAIN_UUID, input)
    }

    /// How far `version` is from the first `sess-version` of the SDP origin
    /// `origin` in this run.
    fn version_step(&self, origin: String, version: u64) -> i128 {
        let first = *self.versions.borrow_mut().entry(origin).or_insert(version);
        i128::from(version) - i128::from(first)
    }

    /// Starts the call `call_id`, whose long sequence numbers
    /// [`Self::sequence`] moves by one keyed distance.
    pub(crate) fn begin_call(&self, call_id: &str) {
        self.call.set(self.distance(call_id));
    }

    /// The keyed distance of the call `call_id`.
    fn distance(&self, call_id: &str) -> u32 {
        let [a, b, c, d, ..] = self.prf(DOMAIN_SEQUENCE, call_id.as_bytes());
        u32::from_be_bytes([a, b, c, d])
    }

    /// A sequence number: itself up to six digits. A longer one can be a
    /// telephone number, so all of a call move by one keyed distance and the
    /// steps between them stay. They wrap below 2^31, the limit of RFC 3261
    /// section 8.1.1.5; that a call meets the wrap is one chance in 2^31 for
    /// each number it advances.
    #[must_use]
    pub fn sequence(&self, number: u32) -> u32 {
        if number < LONG_SEQUENCE {
            return number;
        }
        let range = (1 << 31) - LONG_SEQUENCE;
        let shown = LONG_SEQUENCE + (number % range + self.call.get() % range) % range;
        self.remember(&shown.to_string(), &number.to_string());
        shown
    }

    /// The SSRC of an RTP stream, as a decimal or hexadecimal number: equal
    /// where the number was.
    #[must_use]
    pub fn ssrc(&self, text: &str) -> String {
        let number = match text.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => text.parse(),
        };
        match number {
            Ok(number) => self.token(&format!("0x{number:08x}")),
            Err(_) => self.token(text),
        }
    }

    /// A pseudonym for an opaque correlation identifier.
    ///
    /// `Call-ID`, the SDP `o=` session id, `icid-value`. Every one of them is
    /// documented as meaningless and every one of them routinely embeds a
    /// hostname: [RFC 7315 section 4.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-4.6)'s own
    /// suggested `icid-value` construction concatenates a local value with
    /// "the hostname or IP address of the SIP proxy that generated" it, and SIP
    /// stacks have written `<random>@<fqdn>` into `Call-ID` since RFC 2543.
    #[must_use]
    pub fn opaque(&self, value: &str) -> String {
        if value.is_empty() {
            return String::new();
        }
        if let Some((local, host)) = value.split_once('@')
            && let Some(local) = self.reference(local, RedactedType::Unspecified)
        {
            return format!("{local}@{}", self.host(host));
        }
        if let Some(reference) = self.reference(value, RedactedType::Unspecified) {
            return reference;
        }
        // An `@` half is a host and is redacted as one, so a pseudonymized
        // Call-ID keeps the shape a consumer's parser expects.
        let token = match value.split_once('@') {
            Some((local, host)) => {
                format!("{}@{}", self.hex(DOMAIN_OPAQUE, local, 16), self.host(host))
            }
            None => self.hex(DOMAIN_OPAQUE, value, 24),
        };
        self.remember(&token, value);
        token
    }

    /// A pseudonym for an interconnect operator identifier.
    ///
    /// `orig-ioi`, `term-ioi` and each element of `transit-ioi`.
    /// [RFC 7315 section 5.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-5.6) makes these the names of the operators on each side of an
    /// interconnect, and the `void` convention exists in the same section
    /// precisely because operators treat the transit list as commercially
    /// secret. `void` is passed through unchanged: it is the spec's own way of
    /// saying "no operator", so pseudonymizing it would invent an operator
    /// where the sender deliberately named none.
    #[must_use]
    pub fn operator(&self, value: &str) -> String {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("void") {
            return value.to_string();
        }
        if let Some(reference) = self.reference(trimmed, RedactedType::Unspecified) {
            return reference;
        }
        let token = format!(
            "{HOST_PREFIX}{}{HOST_SUFFIX}",
            self.hex(DOMAIN_OPERATOR, trimmed, 12)
        );
        self.remember(&token, trimmed);
        token
    }

    /// A prefix-preserving pseudonym for an address.
    ///
    /// The unspecified address is returned unchanged, and that exemption is
    /// load-bearing rather than tidy: `0.0.0.0` and `::` in an SDP `c=` line
    /// are the RFC 2543 hold signal ([RFC 3264 section 8.4](https://www.rfc-editor.org/rfc/rfc3264.html#section-8.4)), not anybody's address.
    /// Rewriting them would delete a call state from the export and take
    /// `SDP-3264-8.4-HOLD-CONNECTION-ZERO` with it.
    #[must_use]
    pub fn ip(&self, addr: IpAddr) -> IpAddr {
        match addr {
            IpAddr::V4(v4) if v4.is_unspecified() => addr,
            IpAddr::V6(v6) if v6.is_unspecified() => addr,
            IpAddr::V4(v4) => IpAddr::V4(self.ipv4(v4)),
            IpAddr::V6(v6) => IpAddr::V6(self.ipv6(v6)),
        }
    }

    /// Crypto-PAn over 32 bits.
    fn ipv4(&self, addr: Ipv4Addr) -> Ipv4Addr {
        let original = u32::from(addr);
        let mut pad = 0u32;
        for bit in 0..32u32 {
            // Everything below bit `bit` is cleared, so this evaluation depends
            // only on the prefix — which is what makes the map
            // prefix-preserving. The position travels in the message too, so
            // the 32 bit-functions are independent of each other.
            let prefix = if bit == 0 {
                0
            } else {
                (original >> (32 - bit)) << (32 - bit)
            };
            let mut message = [0u8; 5];
            message[0] = u8::try_from(bit).unwrap_or(0);
            message[1..5].copy_from_slice(&prefix.to_be_bytes());
            pad |= u32::from(self.prf(DOMAIN_IPV4, &message)[0] & 1) << (31 - bit);
        }
        Ipv4Addr::from(original ^ pad)
    }

    /// Crypto-PAn over 128 bits.
    fn ipv6(&self, addr: Ipv6Addr) -> Ipv6Addr {
        let original = u128::from(addr);
        let mut pad = 0u128;
        for bit in 0..128u32 {
            let prefix = if bit == 0 {
                0
            } else {
                (original >> (128 - bit)) << (128 - bit)
            };
            let mut message = [0u8; 17];
            message[0] = u8::try_from(bit).unwrap_or(0);
            message[1..17].copy_from_slice(&prefix.to_be_bytes());
            pad |= u128::from(self.prf(DOMAIN_IPV6, &message)[0] & 1) << (127 - bit);
        }
        Ipv6Addr::from(original ^ pad)
    }

    /// A pseudonym for a host: an address literal, or a name.
    #[must_use]
    pub fn host(&self, host: &str) -> String {
        // An UNBRACKETED IPv6 literal is tried whole before anything splits on
        // a colon. `2001:db8::1` is what an SDP `c=IN IP6` line carries, and a
        // port split reads its last group as a port number and the rest as a
        // hostname — which redacts, but destroys the prefix-preserving map and
        // emits a name where an address belongs.
        if let Ok(addr) = host.parse::<IpAddr>() {
            if addr.is_unspecified() {
                return host.to_string();
            }
            if let Some(reference) = self.reference(host, RedactedType::LocInfo) {
                return reference;
            }
            let pseudo = self.ip(addr);
            if pseudo == addr {
                return host.to_string();
            }
            let mapped = pseudo.to_string();
            self.remember(&mapped, host);
            return mapped;
        }
        let (bare, port) = match host.rsplit_once(':') {
            // Any remaining colon is a port separator: an address that was not
            // one has already returned above.
            // A longer number is no port, and can be somebody's.
            Some((left, right))
                if right.len() <= 5
                    && right.bytes().all(|b| b.is_ascii_digit())
                    && right.parse::<u16>().is_ok() =>
            {
                (left, Some(right))
            }
            _ => (host, None),
        };
        let trimmed = bare.trim_start_matches('[').trim_end_matches(']');
        let mapped = match trimmed.parse::<IpAddr>() {
            // The unspecified address, returned as itself. Nothing was
            // pseudonymized, so nothing goes in the reverse table.
            Ok(addr) if addr.is_unspecified() => return host.to_string(),
            Err(_) if trimmed.is_empty() => return host.to_string(),
            parsed => match self.reference(trimmed, RedactedType::LocInfo) {
                Some(reference) => {
                    let reference = if bare.starts_with('[') {
                        format!("[{reference}]")
                    } else {
                        reference
                    };
                    return match port {
                        Some(p) => format!("{reference}:{p}"),
                        None => reference,
                    };
                }
                None => self.pseudonymous_host(parsed, bare, trimmed),
            },
        };
        self.remember(&mapped, trimmed);
        match port {
            Some(p) => format!("{mapped}:{p}"),
            None => mapped,
        }
    }

    /// The pseudonym of the host `trimmed` that [`Self::host`] writes: a
    /// prefix-preserving address, bracketed as `bare` was, or a keyed name.
    fn pseudonymous_host(
        &self,
        parsed: Result<IpAddr, std::net::AddrParseError>,
        bare: &str,
        trimmed: &str,
    ) -> String {
        match parsed {
            Ok(addr) => {
                let pseudo = self.ip(addr);
                match pseudo {
                    IpAddr::V6(_) if bare.starts_with('[') => format!("[{pseudo}]"),
                    _ => pseudo.to_string(),
                }
            }
            Err(_) => format!(
                "{HOST_PREFIX}{}{HOST_SUFFIX}",
                self.hex(DOMAIN_HOST, trimmed, 12)
            ),
        }
    }

    /// A pseudonym for a subscriber identity, preserving numeric structure.
    ///
    /// A number keeps its length and its retained prefix; everything else
    /// becomes an opaque token. See the module documentation for why the
    /// marker character is there.
    #[must_use]
    pub fn identity(&self, user: &str) -> String {
        if user.is_empty() {
            return String::new();
        }
        let token = match numeric_parts(user) {
            Some((plus, digits)) => {
                // Clamp so at least one digit is always replaced. An operator
                // asking to keep more digits than the number has is asking for
                // no redaction at all, and silently obeying would publish the
                // number under a flag whose name says it is redacting.
                let keep = self.policy.keep_prefix.min(digits.len().saturating_sub(1));
                let plus = if plus { "+" } else { "" };
                // The digits after the kept ones are the substring redacted.
                if let Some(reference) = self.reference(&digits[keep..], RedactedType::ContactInfo)
                {
                    return format!("{plus}{}{reference}", &digits[..keep]);
                }
                let replaced = digits.len() - keep;
                let pseudo = self.digits(user, replaced.saturating_sub(1));
                format!("{plus}{}{NUMBER_MARKER}{pseudo}", &digits[..keep])
            }
            None => match self.reference(user, RedactedType::ContactInfo) {
                Some(reference) => return reference,
                None => format!("{USER_PREFIX}{}", self.hex(DOMAIN_IDENTITY, user, 10)),
            },
        };
        self.remember(&token, user);
        token
    }

    /// `count` decimal digits derived from `seed`.
    fn digits(&self, seed: &str, count: usize) -> String {
        let mut out = String::with_capacity(count);
        let mut block = 0u32;
        let mut bytes = self.prf(DOMAIN_IDENTITY, seed.as_bytes()).to_vec();
        while out.len() < count {
            if bytes.is_empty() {
                block += 1;
                bytes = self
                    .prf(DOMAIN_IDENTITY, format!("{seed}#{block}").as_bytes())
                    .to_vec();
            }
            // Rejection is not needed here: the bias from folding 256 values
            // onto 10 is invisible in a pseudonym, and a rejection loop would
            // make the token length depend on the key.
            if let Some(b) = bytes.pop() {
                out.push(char::from(b'0' + b % 10));
            }
        }
        out
    }
}

/// Split a candidate identity into its optional `+` and its digits.
///
/// Returns `None` for anything that is not `+`-then-digits, which is what sends
/// an alphabetic SIP user down the opaque-token path instead.
fn numeric_parts(user: &str) -> Option<(bool, &str)> {
    let (plus, digits) = match user.strip_prefix('+') {
        Some(rest) => (true, rest),
        None => (false, user),
    };
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some((plus, digits))
}

/// A value that redaction can be applied to in place.
///
/// Implemented by **destructuring** wherever a struct is involved, so that a
/// field added later fails to compile until somebody has decided whether it
/// identifies anybody. That is the whole point: "I forgot to redact this new
/// field" is otherwise a CVE waiting for the next release, and a compiler error
/// is the only reviewer guaranteed to be present.
pub trait Redact {
    /// Rewrite every identifying value in place.
    fn redact(&mut self, redactor: &Redactor<'_>);
}

/// A value that has been through redaction and can only be serialized.
///
/// There is no accessor, no `Deref`, no `into_inner` and no public field.
/// [`Self::seal`] is the only constructor, and it redacts. So the only way to
/// get bytes out of a sealed value is [`serde::Serialize`], and the only bytes
/// available are redacted ones — the property is enforced by the type rather
/// than by everyone remembering.
#[derive(Debug, Clone)]
pub struct Redacted<T> {
    /// The redacted value. Private, and it stays private.
    inner: T,
}

impl<T: Redact> Redacted<T> {
    /// Redact `value` under `policy` and seal it.
    #[must_use]
    pub fn seal(mut value: T, policy: &RedactionPolicy) -> Self {
        value.redact(&policy.redactor());
        Self { inner: value }
    }

    /// Redact `value` with a redactor whose mapping table the caller keeps.
    ///
    /// The form `--redact-map` needs: the reverse table lives on the redactor,
    /// so writing it means holding the redactor that produced the tokens rather
    /// than deriving a second table that could disagree.
    #[must_use]
    pub fn seal_with(mut value: T, redactor: &Redactor<'_>) -> Self {
        value.redact(redactor);
        Self { inner: value }
    }
}

impl<T> Redacted<T> {
    /// Seal a value that is already free of anything identifying.
    ///
    /// The escape hatch for a redaction-disabled run, and it is deliberately
    /// verbose at the call site: `Redacted::pass_through` in a diff is a claim
    /// somebody has to defend in review, which `Redacted::seal` is not.
    #[must_use]
    pub fn pass_through(value: T) -> Self {
        Self { inner: value }
    }
}

impl<T: Serialize> Serialize for Redacted<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(serializer)
    }
}

#[cfg(test)]
mod leak_tests;

/// Tests for the redaction engine.
#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A fixed key, so every expectation below is reproducible.
    fn policy() -> RedactionPolicy {
        RedactionPolicy::new(RedactionKey::from_secret(crate::test_material::key_bytes(
            "sipnab-test-key",
        )))
    }

    /// The same input maps to the same token, which is the whole feature.
    ///
    /// Naive masking destroys this and takes the diagnostic value with it: an
    /// operator asking "how many failures came from one subscriber" is
    /// comparing two identities, and `***` compares equal to everything.
    #[test]
    fn one_identity_maps_to_one_token() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        assert_eq!(r.identity("+15551234567"), r.identity("+15551234567"));
        assert_ne!(r.identity("+15551234567"), r.identity("+15551234568"));
        Ok(())
    }

    /// A different key produces a different token for the same input.
    #[test]
    fn the_key_changes_the_token() -> Result<(), TestError> {
        let a = RedactionPolicy::new(RedactionKey::from_secret(crate::test_material::key_bytes(
            "key-a",
        )));
        let b = RedactionPolicy::new(RedactionKey::from_secret(crate::test_material::key_bytes(
            "key-b",
        )));
        assert_ne!(
            a.redactor().identity("+15551234567"),
            b.redactor().identity("+15551234567")
        );
        Ok(())
    }

    /// A number keeps its length and gains a marker no real number can carry.
    #[test]
    fn a_number_keeps_its_length_and_is_unmistakable() -> Result<(), TestError> {
        let p = policy();
        let token = p.redactor().identity("+15551234567");
        assert_eq!(token.len(), "+15551234567".len(), "{token}");
        assert!(token.contains(NUMBER_MARKER), "{token}");
        assert!(!token.contains("5551234567"), "{token}");
        Ok(())
    }

    /// The retained prefix survives verbatim, and the rest does not.
    #[test]
    fn the_retained_prefix_survives() -> Result<(), TestError> {
        let p = policy().with_keep_prefix(4);
        let token = p.redactor().identity("+15551234567");
        assert!(token.starts_with("+1555"), "{token}");
        assert!(!token.contains("1234567"), "{token}");
        Ok(())
    }

    /// Keeping more digits than the number has still replaces one.
    ///
    /// Silently obeying would publish the number verbatim under a flag whose
    /// name says it is redacting, which is the worst failure this module can
    /// have: it looks exactly like success.
    #[test]
    fn an_oversized_retained_prefix_still_redacts() -> Result<(), TestError> {
        let p = policy().with_keep_prefix(99);
        let token = p.redactor().identity("+15551234567");
        assert_ne!(token, "+15551234567");
        assert!(token.contains(NUMBER_MARKER), "{token}");
        Ok(())
    }

    /// Addresses sharing a prefix keep sharing it, and differing ones do not.
    ///
    /// The property the whole Crypto-PAn construction exists for: without it
    /// "the media went to a subnet the SDP never advertised" stops being
    /// answerable on a redacted capture.
    #[test]
    fn address_prefixes_are_preserved() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        let host_15 = r.ip("10.0.2.15"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        let host_20 = r.ip("10.0.2.20"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        let other_net = r.ip("192.0.2.1"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        let (IpAddr::V4(host_15), IpAddr::V4(host_20), IpAddr::V4(other_net)) =
            (host_15, host_20, other_net)
        else {
            return Err("v4 in, v4 out".into());
        };
        assert_eq!(
            host_15.octets()[..3],
            host_20.octets()[..3],
            "{host_15} {host_20}"
        );
        assert_ne!(
            host_15.octets()[0],
            other_net.octets()[0],
            "{host_15} {other_net}"
        );
        assert_ne!(host_15, host_20, "distinct hosts must stay distinct");
        Ok(())
    }

    /// IPv6 prefixes are preserved the same way.
    #[test]
    fn ipv6_prefixes_are_preserved() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        let a = r.ip("2001:db8::1"
            .parse()
            .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        let b = r.ip("2001:db8::2"
            .parse()
            .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        let (IpAddr::V6(a), IpAddr::V6(b)) = (a, b) else {
            return Err("v6 in, v6 out".into());
        };
        assert_eq!(a.octets()[..8], b.octets()[..8], "{a} {b}");
        assert_ne!(a, b);
        Ok(())
    }

    /// The unspecified address is a protocol signal, not an address.
    ///
    /// [RFC 3264 section 8.4](https://www.rfc-editor.org/rfc/rfc3264.html#section-8.4) hold is `c=IN IP4 0.0.0.0`. Pseudonymizing it deletes a
    /// call state from the export and takes the hold lint rule with it.
    #[test]
    fn the_unspecified_address_is_left_alone() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        assert_eq!(r.host("0.0.0.0"), "0.0.0.0");
        assert_eq!(r.host("::"), "::");
        Ok(())
    }

    /// A digest credential is deleted, not tokenized.
    #[test]
    fn digest_credentials_are_deleted() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        for name in [
            "Authorization",
            "proxy-authorization",
            "WWW-Authenticate",
            "Proxy-Authenticate",
        ] {
            assert_eq!(
                r.header(name, "Digest username=\"alice\", response=\"deadbeef\""),
                None,
                "{name}"
            );
        }
        Ok(())
    }

    /// A quoted `icid-value` containing a `;` is not split.
    ///
    /// [RFC 7315 section 5.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-5.6) gives `icid-value = "icid-value" EQUAL gen-value`, and
    /// [RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1) makes `gen-value` admit a `quoted-string` whose `qdtext`
    /// includes `;` (%x3B). The redactor had its OWN `split(';')` — a second
    /// P-Charging-Vector parser beside `src/sip/charging_vector.rs`, which
    /// gets this right and whose module docs describe this exact attack.
    ///
    /// The consequence was a leak: the tail of the icid emerged in clear, and
    /// the rewritten header was syntactically broken as well.
    #[test]
    fn a_quoted_icid_value_containing_a_semicolon_is_not_split() -> Result<(), TestError> {
        let p = policy();
        let out = p
            .redactor()
            .charging_vector("icid-value=\"aaa;SECRETICID\";icid-generated-at=proxy.example.com");
        assert!(
            !out.contains("SECRETICID"),
            "the second half of the icid must not survive: {out}"
        );
        assert!(
            !out.contains("proxy.example.com"),
            "and the generating proxy is still rewritten: {out}"
        );
        Ok(())
    }

    /// Whitespace before a quoted value does not strip its quotes.
    ///
    /// `EQUAL = SWS "=" SWS`, so `transit-ioi = "a.1, b.2"` is conformant.
    /// The quoted-ness test read the UNTRIMMED value, so a leading space made
    /// it read as unquoted and the mandatory DQUOTEs of [RFC 7315 section 5.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-5.6)'s
    /// `transit-ioi-list` were dropped — leaving embedded COMMAs that any
    /// downstream parser reads as a header-value separator.
    #[test]
    fn whitespace_before_a_quoted_value_keeps_its_quotes() -> Result<(), TestError> {
        let p = policy();
        let out = p
            .redactor()
            .charging_vector("icid-value=abc ; transit-ioi = \"opa.1, opb.2\"");
        // The property, not a spelling: the emitted value is quoted. `EQUAL`
        // admits SWS on either side, so the name may keep a trailing space and
        // an assertion pinned to one spacing would fail on conformant output.
        let ti = out
            .split(';')
            .find(|p| p.trim_start().starts_with("transit-ioi"))
            .ok_or("the parameter survives")?;
        let value = ti.split_once('=').ok_or("it has a value")?.1.trim();
        assert!(
            value.starts_with('"') && value.ends_with('"'),
            "RFC 7315 5.6 makes the DQUOTEs mandatory on transit-ioi-list: {out}"
        );
        assert!(
            !out.contains("opa"),
            "the operator is still rewritten: {out}"
        );
        Ok(())
    }

    /// Every `P-Charging-Vector` parameter is rewritten, `void` excepted.
    #[test]
    fn every_charging_vector_parameter_is_rewritten() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        let raw = "icid-value=\"sbc01.carrier.example-8f2a\";\
                   icid-generated-at=sbc01.carrier.example;\
                   orig-ioi=carrier.example;term-ioi=peer.example;\
                   transit-ioi=transit1.example.1,void.2";
        let out = r.charging_vector(raw);
        for leak in [
            "sbc01",
            "carrier.example",
            "peer.example",
            "transit1.example",
        ] {
            assert!(!out.contains(leak), "{leak} survived: {out}");
        }
        // `8f2a` is all hex, and so is every token this redactor writes, from
        // a key minted per run: as a substring it turns up inside a digest
        // such as `h-aa82d8f2a72e` (9 runs in 10,000 measured). A kept
        // suffix would stand as a word of its own, so it is looked for as one.
        let words: Vec<&str> = out.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        assert!(!words.contains(&"8f2a"), "8f2a survived: {out}");
        assert!(
            out.contains("void.2"),
            "void is the spec's own marker: {out}"
        );
        Ok(())
    }

    /// A `Call-ID` embedding a hostname loses both halves.
    #[test]
    fn a_call_id_loses_its_embedded_hostname() -> Result<(), TestError> {
        let p = policy();
        let out = p.redactor().opaque("a84b4c76e66710@pbx.internal.example");
        assert!(!out.contains("pbx.internal.example"), "{out}");
        assert!(!out.contains("a84b4c76e66710"), "{out}");
        assert!(out.contains('@'), "the shape a parser expects: {out}");
        Ok(())
    }

    /// A two-value `P-Asserted-Identity` redacts BOTH values.
    ///
    /// [RFC 3325 section 9.1](https://www.rfc-editor.org/rfc/rfc3325.html#section-9.1): `PAssertedID = "P-Asserted-Identity" HCOLON
    /// PAssertedID-value *(COMMA PAssertedID-value)`, and the same section says
    /// that when there are two, one MUST be a sip/sips URI and the other a tel
    /// URI. That two-value form is the ordinary shape in an IMS core, not an
    /// exotic one.
    ///
    /// The defect this pins: `name_addr` parsed exactly one value and returned
    /// everything after the comma **verbatim**, so a container the tool calls
    /// redacted carried a real E.164 subscriber number in clear.
    #[test]
    fn both_values_of_a_two_value_identity_header_are_redacted() -> Result<(), TestError> {
        let p = policy();
        let out = p
            .redactor()
            .name_addr("\"Doe, John\" <sip:15551230001@example.com>, <tel:+15551230002>");
        assert!(
            !out.contains("15551230001"),
            "the first identity must not survive: {out}"
        );
        assert!(
            !out.contains("15551230002"),
            "and neither must the second: {out}"
        );
        assert!(out.contains(','), "the list shape survives: {out}");
        Ok(())
    }

    /// A display name may end in an ESCAPED quote, and the URI after it must
    /// still be redacted.
    ///
    /// [RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1): `quoted-string = DQUOTE *(qdtext / quoted-pair) DQUOTE`
    /// and `quoted-pair = "\\" (%x00-09 / %x0B-0C / %x0E-7F)`, so `\"` inside a
    /// quoted string does not close it.
    ///
    /// The sender controls the display name, so this is remotely triggerable:
    /// close the quote early and every byte after it lands past the rewriter.
    #[test]
    fn an_escaped_quote_in_a_display_name_does_not_expose_the_real_uri() -> Result<(), TestError> {
        let p = policy();
        let out = p.redactor().name_addr(
            "\"Doe\\\" <sip:decoy@attacker.example>\" <sip:15551230009@carrier.example>;tag=1",
        );
        assert!(
            !out.contains("15551230009"),
            "the real subscriber number must not survive an escaped quote: {out}"
        );
        assert!(
            !out.contains("carrier.example"),
            "nor the operator's own host: {out}"
        );
        Ok(())
    }

    /// A semicolon inside a quoted parameter value does not split it.
    ///
    /// `header_params` split on every `;`, so a `+sip.instance` whose value
    /// contains one was torn in half and the tail emitted verbatim — the same
    /// shape as the duplicate `P-Charging-Vector` splitter that tore a quoted
    /// `icid-value` and leaked its tail.
    #[test]
    fn a_semicolon_inside_a_quoted_parameter_does_not_split_it() -> Result<(), TestError> {
        let p = policy();
        let out = p
            .redactor()
            .name_addr("<sip:bob@example.com>;+sip.instance=\"urn:uuid:aaa;15551230008\"");
        assert!(
            !out.contains("15551230008"),
            "the whole quoted device id is opaque, tail included: {out}"
        );
        Ok(())
    }

    /// Order does not matter: a `tel:` first still redacts the `sip:` second.
    ///
    /// The leak was order-independent, so the test must be too — checking only
    /// one order would pass against a fix that handled only one.
    #[test]
    fn the_second_value_is_redacted_whichever_scheme_comes_first() -> Result<(), TestError> {
        let p = policy();
        let out = p
            .redactor()
            .name_addr("<tel:+15559990001>, \"Smith, Jane\" <sip:jsmith@secret.example.com>");
        assert!(!out.contains("15559990001"), "{out}");
        assert!(!out.contains("jsmith"), "{out}");
        assert!(!out.contains("secret.example.com"), "{out}");
        Ok(())
    }

    /// The splitter separates values and nothing else.
    ///
    /// Asserted on `split_top_level` directly, because the property is
    /// the SPLIT COUNT and nothing downstream exposes it. An earlier version of
    /// these tests asserted `out.matches("sip:").count() == 1` on the redacted
    /// string, and a mutation proved it vacuous: splitting on every comma tears
    /// `"Doe, John" <sip:a@b>` into `"Doe` and `John" <sip:a@b>`, and the
    /// second piece still contains exactly one `sip:`. The assertion could not
    /// fail, so it was measuring nothing.
    #[test]
    fn the_splitter_separates_values_and_nothing_else() -> Result<(), TestError> {
        // RFC 3261 25.1 puts `,` inside qdtext: one display name, one value.
        assert_eq!(
            split_top_level("\"Doe, John\" <sip:alice@example.com>", b',').len(),
            1,
            "a comma inside a quoted display name is not a separator"
        );
        // A URI header parameter may carry one, inside the angle brackets.
        assert_eq!(
            split_top_level("<sip:alice@example.com?X-H=a,b>", b',').len(),
            1,
            "a comma inside <...> is not a separator"
        );
        // quoted-pair: the backslash escapes the DQUOTE, so the string is
        // still open and the comma after it is still inside it.
        assert_eq!(
            split_top_level("\"Quote \\\" and, comma\" <sip:a@b>", b',').len(),
            1,
            "an escaped DQUOTE does not close the quoted string"
        );
        // And the real separator does separate.
        assert_eq!(
            split_top_level("<sip:a@b>, <tel:+15551230002>", b',').len(),
            2
        );
        assert_eq!(
            split_top_level("<sip:a@b>,<sip:c@d>,<sip:e@f>", b',').len(),
            3,
            "COMMA = SWS \",\" SWS, so the spaces are optional"
        );
        Ok(())
    }

    /// A single value with no comma comes back as exactly one part.
    ///
    /// The boundary the whole fix must not disturb: `From` and `To` are
    /// single-value and appear in every message in every capture.
    #[test]
    fn a_value_with_no_comma_is_one_part() -> Result<(), TestError> {
        let one = split_top_level("<sip:alice@example.com>", b',');
        assert_eq!(one.len(), 1, "one address is one part: {one:?}");
        assert_eq!(split_top_level("", b',').len(), 1, "even an empty value");
        Ok(())
    }

    /// Every routing header that carries a list redacts every element.
    ///
    /// `Path`, `Route`, `Record-Route` and `Service-Route` all have
    /// `*(COMMA value)` grammars and all carry core hostnames. The leak hit
    /// each of them identically, so the fix is asserted on each rather than on
    /// one representative — a per-header dispatch is exactly where a fix
    /// reaches some and not others.
    #[test]
    fn every_list_valued_routing_header_redacts_every_element() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        for header in ["path", "route", "record-route", "service-route"] {
            let (_, out) = r
                .header(
                    header,
                    "<sip:p1@edge1.secret.example.com;lr>, <sip:p2@edge2.secret.example.com;lr>",
                )
                .ok_or("the header stays")?;
            assert!(!out.contains("edge1.secret"), "{header}: {out}");
            assert!(
                !out.contains("edge2.secret"),
                "{header} leaked its second hop: {out}"
            );
            assert!(out.contains(";lr"), "{header} keeps routing params: {out}");
        }
        Ok(())
    }

    /// Every identity-family header that carries a list redacts every element.
    #[test]
    fn every_list_valued_identity_header_redacts_every_element() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        for header in [
            "contact",
            "p-asserted-identity",
            "p-preferred-identity",
            "diversion",
            "history-info",
        ] {
            let (_, out) = r
                .header(
                    header,
                    "<sip:one@first.secret.example.com>, <sip:two@second.secret.example.com>",
                )
                .ok_or("the header stays")?;
            assert!(!out.contains("first.secret"), "{header}: {out}");
            assert!(
                !out.contains("second.secret"),
                "{header} leaked its second value: {out}"
            );
        }
        Ok(())
    }

    /// A single-value header is unchanged by the list handling.
    ///
    /// The regression guard: `From` and `To` are single-value, and the
    /// splitter must be a no-op on them rather than a new way to mangle the
    /// commonest headers in every capture.
    #[test]
    fn a_single_value_header_is_unaffected_by_list_handling() -> Result<(), TestError> {
        let p = policy();
        let out = p.redactor().name_addr(
            "\"Alice Smith\" <sip:+15551234567@pbx.example;transport=tcp>;tag=1928301774",
        );
        assert!(out.starts_with('"'), "{out}");
        assert!(
            !out.contains(','),
            "no comma was there to begin with: {out}"
        );
        Ok(())
    }

    /// A `From` header keeps its grammar and loses its identity.
    #[test]
    fn a_name_addr_keeps_its_shape() -> Result<(), TestError> {
        let p = policy();
        let out = p.redactor().name_addr(
            "\"Alice Smith\" <sip:+15551234567@pbx.example;transport=tcp>;tag=1928301774",
        );
        assert!(out.starts_with('"'), "{out}");
        assert!(out.contains("<sip:"), "{out}");
        assert!(out.contains(";transport=tcp"), "routing survives: {out}");
        assert!(
            out.ends_with(&format!(";tag={}", p.redactor().tag("1928301774"))),
            "equal tags stay equal: {out}"
        );
        assert!(!out.contains("1928301774"), "{out}");
        assert!(!out.contains("Alice Smith"), "{out}");
        assert!(!out.contains("5551234567"), "{out}");
        assert!(!out.contains("pbx.example"), "{out}");
        Ok(())
    }

    /// The SDP origin loses its username, its address and its numbers, and a
    /// second offer still shows as the next version of the first.
    #[test]
    fn the_sdp_origin_is_rewritten_and_the_version_still_counts() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        let offer = |version: &str| {
            r.sdp(&format!(
                "v=0\r\no=alice 2890844526 {version} IN IP4 10.0.2.15\r\nc=IN IP4 10.0.2.15\r\n"
            ))
        };
        let (first, second) = (offer("2890844527"), offer("2890844528"));
        for out in [&first, &second] {
            for gone in ["alice", "10.0.2.15", "28908445"] {
                assert!(!out.contains(gone), "{gone}: {out}");
            }
            assert!(out.contains("c=IN IP4 "), "{out}");
        }
        assert!(first.contains(" 0 IN IP4 "), "{first}");
        assert_eq!(second, first.replace(" 0 IN IP4 ", " 1 IN IP4 "));
        Ok(())
    }

    /// The hold address survives an SDP rewrite.
    #[test]
    fn sdp_hold_survives_redaction() -> Result<(), TestError> {
        let p = policy();
        let out = p.redactor().sdp("v=0\r\nc=IN IP4 0.0.0.0\r\n");
        assert!(out.contains("c=IN IP4 0.0.0.0"), "{out}");
        Ok(())
    }

    /// An ordinary offer keeps what a media diagnosis reads.
    #[test]
    fn an_sdp_offer_keeps_its_media() -> Result<(), TestError> {
        let p = policy();
        let media = "m=audio 40000 RTP/SAVP 0 9 101\r\nb=AS:84\r\na=rtpmap:0 PCMU/8000\r\n\
                     a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-16\r\na=ptime:20\r\n\
                     a=sendrecv\r\na=rtcp-mux\r\na=rtcp:40001\r\n";
        assert_eq!(p.redactor().sdp(media), media);
        Ok(())
    }

    /// A port is a port only up to 65535: a longer number after a colon can be
    /// somebody's.
    #[test]
    fn a_number_in_the_place_of_a_port_is_replaced() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        assert!(r.host("pbx.example:5061").ends_with(":5061"));
        assert!(!r.host("x:15551234567").contains("1234567"));
        Ok(())
    }

    /// A URI is redacted whatever the case of its scheme, and a header inside
    /// it by the rule of that header.
    #[test]
    fn a_uri_scheme_has_no_case_and_its_headers_are_redacted() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        assert_eq!(r.uri("SIP:alice@a.example"), r.uri("sip:alice@a.example"));
        let out = r.uri("sip:bob@b.example?Replaces=call-7%40b.example%3Bto-tag%3Dalice");
        for gone in ["bob", "b.example", "call-7", "alice"] {
            assert!(!out.contains(gone), "{gone}: {out}");
        }
        assert!(out.contains("?Replaces="), "{out}");
        assert!(out.contains("%3Bto-tag%3D"), "{out}");
        Ok(())
    }

    /// An unbracketed IPv6 literal stays an address.
    ///
    /// This is the form an SDP `c=IN IP6` line carries — no brackets, no port.
    /// Splitting it on its last colon reads `1` as a port and the rest as a
    /// name, which redacts and destroys the prefix-preserving map at the same
    /// time.
    #[test]
    fn an_unbracketed_ipv6_literal_is_read_as_an_address() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        let out = r.host("2001:db8::1");
        assert!(
            out.parse::<IpAddr>().is_ok(),
            "an address must pseudonymize to an address, got {out}"
        );
        let sibling = r.host("2001:db8::2");
        let (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) =
            (out.parse::<IpAddr>(), sibling.parse::<IpAddr>())
        else {
            return Err("both must parse as IPv6".into());
        };
        assert_eq!(a.octets()[..8], b.octets()[..8], "{a} {b}");
        assert_ne!(a, b);
        Ok(())
    }

    /// A bracketed IPv6 literal keeps its brackets and its port.
    #[test]
    fn a_bracketed_ipv6_literal_keeps_its_shape() -> Result<(), TestError> {
        let p = policy();
        let out = p.redactor().host("[2001:db8::1]:5060");
        assert!(out.starts_with('['), "{out}");
        assert!(out.ends_with("]:5060"), "{out}");
        // The original prefix, not the bare `db8`: the pseudonym is random hex
        // under a per-process test key and contains `db8` in about 1 run in 140.
        assert!(!out.contains("2001:db8"), "{out}");
        Ok(())
    }

    /// The SDP connection line survives an IPv6 address.
    #[test]
    fn the_sdp_connection_line_handles_ipv6() -> Result<(), TestError> {
        let p = policy();
        let out = p.redactor().sdp("v=0\r\nc=IN IP6 2001:db8::1\r\n");
        assert!(!out.contains("2001:db8::1"), "{out}");
        assert!(out.contains("c=IN IP6 "), "{out}");
        let addr = out
            .lines()
            .find_map(|l| l.strip_prefix("c=IN IP6 "))
            .unwrap_or("");
        assert!(addr.parse::<IpAddr>().is_ok(), "{out}");
        Ok(())
    }

    /// The reverse table maps a token back to what it replaced.
    #[test]
    fn the_reverse_table_records_what_it_replaced() -> Result<(), TestError> {
        let p = policy();
        let r = p.redactor();
        let token = r.identity("+15551234567");
        let table = r.mappings();
        assert!(
            table
                .iter()
                .any(|(k, v)| *k == token && v == "+15551234567"),
            "{table:?}"
        );
        Ok(())
    }

    /// A disabled report and an enabled one are different bytes.
    #[test]
    fn the_report_distinguishes_off_from_unstated() -> Result<(), TestError> {
        let off = RedactionReport::disabled();
        assert!(!off.enabled);
        assert_eq!(off.key_mode, "none");
        let on = policy().report();
        assert!(on.enabled);
        assert_eq!(on.key_mode, KeyMode::Supplied.as_str());
        assert!(on.classes.contains(&"credential"));
        Ok(())
    }

    /// The key never appears in a debug rendering.
    #[test]
    fn the_key_is_not_printable() -> Result<(), TestError> {
        let key = RedactionKey::from_secret(crate::test_material::key_bytes("secret"));
        let shown = format!("{key:?}");
        assert!(shown.contains("Supplied"), "{shown}");
        assert!(!shown.contains("bytes"), "{shown}");
        Ok(())
    }

    /// An ephemeral key is drawn from the system and differs per call.
    #[test]
    fn ephemeral_keys_differ() -> Result<(), TestError> {
        // Every platform this build targets has an OS random source, so a
        // failure to draw from it is a defect, not a skip.
        let a = crate::test_prereq::required(
            "os-random",
            RedactionKey::ephemeral().map_err(|e| format!("{e:?}")),
        )?;
        let b = crate::test_prereq::required(
            "os-random",
            RedactionKey::ephemeral().map_err(|e| format!("{e:?}")),
        )?;
        assert_eq!(a.mode(), KeyMode::Ephemeral);
        assert_ne!(a.bytes, b.bytes);
        Ok(())
    }

    /// Rewriting `Via` keeps the route it records.
    ///
    /// The hops, their order, their protocols and ports stay, and equal
    /// branches stay equal: that is the record of the path the request took
    /// and the handle a reader follows a transaction by.
    #[test]
    fn rewriting_via_keeps_the_route_it_records() -> Result<(), TestError> {
        let policy = policy();
        let r = policy.redactor();
        let original = "SIP/2.0/UDP pbx.internal.example:5060;branch=z9hG4bK1;received=10.11.12.13, \
                        SIP/2.0/TCP edge.internal.example;branch=z9hG4bK2, \
                        SIP/2.0/TLS core.internal.example:5061;branch=z9hG4bK3";
        let out = r.via(original);

        // Every host is gone, including the one in `received`.
        for host in [
            "pbx.internal.example",
            "edge.internal.example",
            "core.internal.example",
            "10.11.12.13",
        ] {
            assert!(!out.contains(host), "`{host}` survived: {out}");
        }

        // Three hops in, three out, in the order they arrived. The order IS
        // the route; reversing it reverses the path the request took.
        let hops: Vec<&str> = out.split(',').map(str::trim).collect();
        assert_eq!(hops.len(), 3, "three via-parms in, three out: {out}");
        for (i, branch) in ["1", "2", "3"].iter().enumerate() {
            let expected = format!("branch=z9hG4bK{}", r.token(branch));
            assert!(
                hops[i].contains(&expected),
                "hop {i} should carry {expected}, got {:?}",
                hops[i]
            );
        }

        // The sent-protocol is not the operator's to hide and is what says
        // which hop ran over TLS.
        for (i, proto) in ["SIP/2.0/UDP", "SIP/2.0/TCP", "SIP/2.0/TLS"]
            .iter()
            .enumerate()
        {
            assert!(
                hops[i].starts_with(proto),
                "hop {i} lost its sent-protocol: {:?}",
                hops[i]
            );
        }

        // The port stays: it distinguishes a 5061 TLS hop from a 5060 one, and
        // a port is not an identity.
        assert!(hops[2].contains(":5061"), "the TLS port was lost: {out}");

        // One host maps to one token, so a reader can still see that two
        // messages went through the same proxy.
        let again = r.via(original);
        assert_eq!(again, out, "the same input must map to the same output");
        Ok(())
    }
}
