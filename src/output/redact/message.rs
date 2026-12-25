// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Redaction of the parts of a SIP message: headers, URIs, parameters.
//!
//! Every function here writes what [`super::allow`] lets stay and a token for
//! the rest. None of them has a branch that returns its input: a value whose
//! grammar does not match is replaced whole.

use super::allow::{
    self, ADDRESS_PARAMS, HeaderRule, Keep, METHODS, Params, TEL_PARAMS, TRANSPORTS,
    UNKNOWN_HEADER, URI_PARAMS, URI_SCHEMES, VIA_PARAMS,
};
use super::{Redactor, numeric_parts, quoted_string_end, split_top_level};
use crate::sip::stack_fingerprint::BRANCH_MAGIC_COOKIE;

/// `text` when it is 1 to `most` ASCII digits.
fn digits(text: &str, most: usize) -> bool {
    (1..=most).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `text` is at most three digits, with at most three after a dot.
fn short_decimal(text: &str) -> bool {
    match text.split_once('.') {
        Some((whole, rest)) => digits(whole, 3) && digits(rest, 3),
        None => digits(text, 3),
    }
}

/// Whether `text` is a `History-Info` index: 1 and then up to two groups of one
/// or two digits between dots. With one more it would read as an IPv4 address.
fn index(text: &str) -> bool {
    let mut groups = text.split('.');
    groups.next() == Some("1")
        && groups.by_ref().take(2).all(|group| digits(group, 2))
        && groups.next().is_none()
}

impl Redactor<'_> {
    /// What replaces `text` where `keep` says what may stay of it.
    pub(crate) fn value(&self, keep: Keep, text: &str) -> String {
        let text = text.trim();
        if text.is_empty() {
            return String::new();
        }
        let kept = match keep {
            Keep::Nothing => None,
            Keep::Number => digits(text, 6).then(|| text.to_owned()),
            Keep::Count => digits(text, 3).then(|| text.to_owned()),
            Keep::Port => text.parse::<u16>().ok().map(|port| port.to_string()),
            Keep::Sequence => text
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| text.parse::<u32>().ok())
                .flatten()
                .map(|n| self.sequence(n).to_string()),
            Keep::Decimal => short_decimal(text).then(|| text.to_owned()),
            Keep::Index => index(text).then(|| text.to_owned()),
            Keep::Word(words) => allow::word(words, text).map(str::to_owned),
            Keep::Phrase => allow::word(allow::PHRASES, text).map(str::to_owned),
            Keep::Product => return self.product(text),
            Keep::Host => return self.host(text),
            Keep::CallId => return self.opaque(text),
            Keep::Identity => return self.identity(text),
            Keep::Operator => return self.operator(text),
            Keep::Tag => return self.tag(text),
            Keep::Branch => return self.branch(text),
            Keep::SessionId => return self.redact_session_id(text),
        };
        kept.unwrap_or_else(|| self.token(text))
    }

    /// A tag or another nonce of the dialog, equal where it was equal.
    #[must_use]
    pub fn tag(&self, tag: &str) -> String {
        self.token(tag)
    }

    /// A `Via` branch: the cookie of RFC 3261 stays, the rest is replaced.
    fn branch(&self, branch: &str) -> String {
        match branch.get(..BRANCH_MAGIC_COOKIE.len()) {
            Some(cookie) if cookie.eq_ignore_ascii_case(BRANCH_MAGIC_COOKIE) => format!(
                "{BRANCH_MAGIC_COOKIE}{}",
                self.token(&branch[BRANCH_MAGIC_COOKIE.len()..])
            ),
            _ => self.token(branch),
        }
    }

    /// One half of an RFC 7989 `Session-ID`. The nil UUID says "no UUID here"
    /// and stays.
    #[must_use]
    pub fn redact_session_id(&self, half: &str) -> String {
        if half.len() == 32 && half.bytes().all(|b| b == b'0') {
            return half.to_owned();
        }
        self.opaque(&half.to_ascii_lowercase())
    }

    /// A `User-Agent` or `Server` value: a product sipnab knows, and a token
    /// for the text after it.
    #[must_use]
    pub fn product(&self, text: &str) -> String {
        let text = text.trim();
        let known = allow::PRODUCTS
            .iter()
            .filter(|name| {
                text.get(..name.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(name))
                    && !text[name.len()..].starts_with(|c: char| c.is_alphanumeric())
            })
            .max_by_key(|name| name.len());
        match known {
            Some(name) if text.len() == name.len() => (*name).to_owned(),
            Some(name) => format!("{name} {}", self.token(text[name.len()..].trim())),
            None => self.token(text),
        }
    }

    /// The parameters of `text`, which starts at the first semicolon: each one
    /// in `known` with what may stay of its value, and a token for any other,
    /// its name included. Text before the first semicolon is no parameter and
    /// is replaced.
    fn params(&self, text: &str, known: Params) -> String {
        let mut out = String::new();
        for (i, param) in split_top_level(text, b';').into_iter().enumerate() {
            let param = param.trim();
            if i == 0 {
                if !param.is_empty() {
                    out.push(' ');
                    out.push_str(&self.token(param));
                }
                continue;
            }
            out.push(';');
            out.push_str(&self.param(param, known));
        }
        out
    }

    /// One parameter, as [`Self::params`] writes it.
    fn param(&self, param: &str, known: Params) -> String {
        let (name, value) = match param.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value.trim())),
            None => (param, None),
        };
        let Some((name, keep)) = known.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) else {
            return self.token(param);
        };
        match value {
            None => (*name).to_owned(),
            Some(value) => format!("{name}={}", self.quotable(*keep, value)),
        }
    }

    /// [`Self::value`] of a value that may be a quoted string, which stays one.
    fn quotable(&self, keep: Keep, value: &str) -> String {
        match value.strip_prefix('"') {
            Some(inner) => {
                let inner = inner.strip_suffix('"').unwrap_or(inner);
                format!("\"{}\"", self.value(keep, inner))
            }
            None => self.value(keep, value),
        }
    }

    /// The host, the user and the unknown parameters of `uri` replaced.
    ///
    /// A `sip:`, `sips:` or `tel:` URI keeps its form. Of any other URI the
    /// scheme stays when sipnab knows it, and nothing else: `https:` paths and
    /// `mailto:` addresses name people.
    #[must_use]
    pub fn uri(&self, uri: &str) -> String {
        let uri = uri.trim();
        if uri.is_empty() || uri == "*" {
            return uri.to_owned();
        }
        let Some((scheme, rest)) = uri.split_once(':') else {
            return self.token(uri);
        };
        match scheme.to_ascii_lowercase().as_str() {
            "sip" => format!("sip:{}", self.sip_uri(rest)),
            "sips" => format!("sips:{}", self.sip_uri(rest)),
            "tel" => format!("tel:{}", self.redact_telephone(rest)),
            _ => match allow::word(URI_SCHEMES, scheme) {
                Some(scheme) => format!("{scheme}:{}", self.token(rest)),
                None => self.token(uri),
            },
        }
    }

    /// `[user[:password]@]host[:port][;params][?headers]`.
    ///
    /// The password is left out: it is a credential.
    fn sip_uri(&self, rest: &str) -> String {
        let (address, headers) = match rest.split_once('?') {
            Some((address, headers)) => (address, Some(headers)),
            None => (rest, None),
        };
        let (user, place) = match address.split_once('@') {
            Some((user, place)) => (Some(user), place),
            None => (None, address),
        };
        let (host, params) = place.split_at(place.find(';').unwrap_or(place.len()));
        let mut out = String::with_capacity(rest.len());
        if let Some(user) = user {
            let user = user.split_once(':').map_or(user, |(user, _)| user);
            out.push_str(&self.redact_telephone(user));
            out.push('@');
        }
        // A URI with no `@` names a host, or is a number somebody wrote
        // without one.
        if user.is_none() && numeric_parts(host).is_some() {
            out.push_str(&self.identity(host));
        } else {
            out.push_str(&self.host(host));
        }
        out.push_str(&self.params(params, URI_PARAMS));
        if let Some(headers) = headers {
            for (i, header) in headers.split('&').enumerate() {
                out.push(if i == 0 { '?' } else { '&' });
                out.push_str(&self.uri_header(header));
            }
        }
        out
    }

    /// One `name=value` of the headers part of a SIP URI, such as the
    /// `Replaces` of a `Refer-To`: decoded, redacted by the header's rule and
    /// encoded again.
    fn uri_header(&self, header: &str) -> String {
        let Some((name, value)) = header.split_once('=') else {
            return self.token(header);
        };
        let decoded = percent_decoded(value);
        match allow::header(name) {
            Some((_, HeaderRule::Remove)) | None => self.token(header),
            Some((name, rule)) => {
                format!("{name}={}", percent_encoded(&self.by_rule(rule, &decoded)))
            }
        }
    }

    /// A number or a user name, and the parameters RFC 3966 puts after it.
    fn redact_telephone(&self, text: &str) -> String {
        let (number, params) = text.split_at(text.find(';').unwrap_or(text.len()));
        format!(
            "{}{}",
            self.identity(number),
            self.params(params, TEL_PARAMS)
        )
    }

    /// A header value of names and URIs separated by commas: `From`,
    /// `Contact`, `P-Asserted-Identity`, `Record-Route` and their like.
    ///
    /// The display name goes through [`Self::identity`] rather than being
    /// dropped: it is often the only identity in the header, and a stable
    /// token keeps "the same person appears on these calls".
    #[must_use]
    pub fn name_addr(&self, value: &str) -> String {
        self.each(value, |part| self.name_addr_one(part, ADDRESS_PARAMS))
    }

    /// `redact` of each value of `list` between commas, joined again.
    fn each(&self, list: &str, redact: impl Fn(&str) -> String) -> String {
        split_top_level(list, b',')
            .into_iter()
            .map(|part| redact(part.trim()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// One name and URI with its parameters.
    fn name_addr_one(&self, value: &str, params: Params) -> String {
        let mut out = String::with_capacity(value.len());
        let mut rest = value;
        if let Some(after) = rest.strip_prefix('"')
            && let Some(end) = quoted_string_end(after)
        {
            out.push('"');
            out.push_str(&self.identity(&after[..end]));
            out.push_str("\" ");
            rest = &after[end + 1..];
        }
        let Some(open) = rest.find('<') else {
            // An addr-spec, with header parameters after it.
            let (uri, tail) = rest.split_at(rest.find(';').unwrap_or(rest.len()));
            out.push_str(&self.uri(uri));
            out.push_str(&self.params(tail, params));
            return out;
        };
        let name = rest[..open].trim();
        if !name.is_empty() {
            out.push_str(&self.identity(name));
            out.push(' ');
        }
        let after = &rest[open + 1..];
        let Some(close) = after.find('>') else {
            out.push_str(&self.token(&rest[open..]));
            return out;
        };
        out.push('<');
        out.push_str(&self.uri(&after[..close]));
        out.push('>');
        out.push_str(&self.params(&after[close + 1..], params));
        out
    }

    /// A `P-Charging-Vector`.
    ///
    /// [RFC 7315 section 5.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-5.6)
    /// has the operators and the proxies of the call in it, and the suggested
    /// `icid-value` ends in a proxy's host name.
    #[must_use]
    pub fn charging_vector(&self, value: &str) -> String {
        // The walker of `sip::charging_vector`: `gen-value` may be a quoted
        // string with a `;` in it, and one RFC production gets one parser.
        crate::sip::charging_vector::params(value)
            .map(|param| self.charging_param(param.trim()))
            .collect::<Vec<_>>()
            .join(";")
    }

    /// One parameter of a `P-Charging-Vector`.
    fn charging_param(&self, param: &str) -> String {
        const KNOWN: Params = &[
            ("icid-value", Keep::CallId),
            ("icid-generated-at", Keep::Host),
            ("related-icid", Keep::CallId),
            ("related-icid-generated-at", Keep::Host),
            ("orig-ioi", Keep::Operator),
            ("term-ioi", Keep::Operator),
        ];
        let Some((name, value)) = param.split_once('=') else {
            return self.token(param);
        };
        if !name.trim().eq_ignore_ascii_case("transit-ioi") {
            return self.param(param, KNOWN);
        }
        // An entry is `<operator>.<sequence>`; the sequence is an order.
        let hops = value
            .trim()
            .trim_matches('"')
            .split(',')
            .map(|hop| match hop.trim().rsplit_once('.') {
                Some((operator, sequence)) if digits(sequence, 3) => {
                    format!("{}.{sequence}", self.operator(operator))
                }
                _ => self.operator(hop.trim()),
            })
            .collect::<Vec<_>>()
            .join(",");
        format!("transit-ioi=\"{hops}\"")
    }

    /// A `Via` value: the protocol of each hop stays, its host is replaced.
    #[must_use]
    pub fn via(&self, value: &str) -> String {
        self.each(value, |hop| {
            let Some((protocol, rest)) = hop.split_once(char::is_whitespace) else {
                return self.token(hop);
            };
            let transport = protocol
                .get(..8)
                .filter(|p| p.eq_ignore_ascii_case("SIP/2.0/"))
                .and_then(|_| allow::word(TRANSPORTS, &protocol[8..]));
            let protocol = transport.map_or_else(
                || self.token(protocol),
                |transport| format!("SIP/2.0/{transport}"),
            );
            let rest = rest.trim();
            let (sent_by, params) = rest.split_at(rest.find(';').unwrap_or(rest.len()));
            format!(
                "{protocol} {}{}",
                self.host(sent_by.trim()),
                self.params(params, VIA_PARAMS)
            )
        })
    }

    /// `CSeq` and `RAck`: sequence numbers, then a method.
    pub(crate) fn cseq(&self, value: &str) -> String {
        let words: Vec<&str> = value.split_whitespace().collect();
        let Some((method, numbers)) = words.split_last() else {
            return String::new();
        };
        numbers
            .iter()
            .map(|n| self.value(Keep::Sequence, n))
            .chain([self.value(Keep::Word(METHODS), method)])
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// `Warning`: `399 host:port "text"`.
    fn warning(&self, value: &str) -> String {
        self.each(value, |one| {
            let mut parts = one.splitn(3, ' ');
            let (code, agent, text) = (
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
            );
            if !digits(code, 3) {
                return self.token(one);
            }
            format!(
                "{code} {} {}",
                self.host(agent),
                self.quotable(Keep::Phrase, text.trim())
            )
            .trim_end()
            .to_owned()
        })
    }

    /// `Retry-After`: `120 (comment);duration=60`.
    fn retry_after(&self, value: &str) -> String {
        const KNOWN: Params = &[("duration", Keep::Number)];
        let end = value
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(value.len());
        let (seconds, rest) = value.split_at(end);
        if !digits(seconds, 6) {
            return self.token(value);
        }
        // A comment can hold a semicolon, so it ends at its bracket.
        let rest = rest.trim();
        let (comment, params) = match rest.rfind(')') {
            Some(close) if rest.starts_with('(') => rest.split_at(close + 1),
            _ => ("", rest),
        };
        let mut out = seconds.to_owned();
        if !comment.is_empty() {
            out.push_str(&format!(
                " ({})",
                self.token(&comment[1..comment.len() - 1])
            ));
        }
        out.push_str(&self.params(params, KNOWN));
        out
    }

    /// What `rule` makes of `value`. [`HeaderRule::Remove`] is the caller's.
    fn by_rule(&self, rule: HeaderRule, value: &str) -> String {
        let value = value.trim();
        match rule {
            HeaderRule::Remove => String::new(),
            HeaderRule::One(keep) => self.value(keep, value),
            HeaderRule::List(keep, params) => self.each(value, |one| {
                let (head, tail) = one.split_at(one.find(';').unwrap_or(one.len()));
                format!("{}{}", self.value(keep, head), self.params(tail, params))
            }),
            HeaderRule::Params(params) => split_top_level(value, b';')
                .into_iter()
                .map(|param| self.param(param.trim(), params))
                .collect::<Vec<_>>()
                .join(";"),
            HeaderRule::Addresses(params) => {
                self.each(value, |one| self.name_addr_one(one, params))
            }
            HeaderRule::Via => self.via(value),
            HeaderRule::ChargingVector => self.charging_vector(value),
            HeaderRule::CSeq => self.cseq(value),
            HeaderRule::Warning => self.warning(value),
            HeaderRule::RetryAfter => self.retry_after(value),
            HeaderRule::Date => chrono::DateTime::parse_from_rfc2822(value).map_or_else(
                |_| self.token(value),
                |date| {
                    date.to_utc()
                        .format("%a, %d %b %Y %H:%M:%S GMT")
                        .to_string()
                },
            ),
        }
    }

    /// The name of a header as text: itself when sipnab knows it.
    #[cfg(feature = "vcon")]
    pub(crate) fn header_name(&self, name: &str) -> String {
        allow::header(name).map_or_else(|| self.token(name), |(name, _)| name.to_owned())
    }

    /// The name and value a header is written with, or `None` for one that is
    /// removed.
    ///
    /// A header outside the table of known headers is written as [`UNKNOWN_HEADER`]
    /// with one token for its name and value together: a name can hold an
    /// identity as well as a value can, and the token still shows that two
    /// messages carried the same line.
    ///
    /// The digest headers are removed and not replaced. `nonce`, `cnonce` and
    /// `response` together let anybody guess the password offline, and no
    /// token of them answers a question the `401` does not.
    #[must_use]
    pub fn header(&self, name: &str, value: &str) -> Option<(&'static str, String)> {
        match allow::header(name) {
            Some((_, HeaderRule::Remove)) => None,
            Some((name, rule)) => Some((name, self.by_rule(rule, value))),
            None => Some((
                UNKNOWN_HEADER,
                self.token(&format!("{}: {}", name.trim(), value.trim())),
            )),
        }
    }
}

/// `text` with each `%` and two hexadecimal digits as the byte they write.
fn percent_decoded(text: &str) -> String {
    let hex = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if let [b'%', high, low, ..] = bytes[at..]
            && let (Some(high), Some(low)) = (hex(high), hex(low))
        {
            out.push(high << 4 | low);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `text` with everything encoded but the characters RFC 3261 calls
/// unreserved.
fn percent_encoded(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
