// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The headers of one SIP message, held as positions in its bytes.
//!
//! A message keeps the bytes it was read from. An owned copy of every header
//! value beside them, with room reserved for 16 headers, was half of the
//! memory a message took. Here a header is where its name and value stand, and
//! text of its own exists only for what the bytes do not hold in one piece: a
//! folded header, and one that came from no bytes.

use std::ops::Range;

use super::parser::long_header_name;

/// A single SIP header: name (normalized to long form) and value, borrowed
/// from the [`SipHeaders`] it is one of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipHeader<'a> {
    /// Header name, normalized to canonical long form (e.g., `"Call-ID"` not `"i"`).
    pub name: &'a str,
    /// Header value with leading/trailing whitespace trimmed.
    pub value: &'a str,
    /// Byte range of the logical header line within
    /// [`SipMessage::raw`](super::SipMessage::raw), from the first byte of the
    /// name to the last byte of the value, CRLF excluded. A folded header spans
    /// every line it was folded from, so the range covers bytes the unfolded
    /// `value` does not reproduce verbatim.
    ///
    /// Recorded by the parser as it walks, which is the whole point: a range
    /// derived by a SECOND walk of the same grammar can part company with the
    /// parse — over a line with no colon, a non-UTF-8 line, an over-long one,
    /// or the per-message header cap — and a range pinned one header early
    /// still resolves, so it reads as evidence.
    ///
    /// `None` for a header that came from no bytes: synthesized in a test, or
    /// built by a transform. A range invented for one of those would point at
    /// bytes that never said it.
    pub line_span: Option<Range<u32>>,
}

/// Where a piece of text stands: its first byte and the byte after its last.
#[derive(Debug, Clone, Copy)]
struct Place {
    /// The first byte.
    start: u32,
    /// The byte after the last one.
    end: u32,
}

impl Place {
    /// `start..end`, or `None` when it does not fit a `u32`.
    fn new(start: usize, end: usize) -> Option<Self> {
        Some(Self {
            start: u32::try_from(start).ok()?,
            end: u32::try_from(end).ok()?,
        })
    }

    /// The same, to index with.
    fn range(self) -> Range<usize> {
        self.start as usize..self.end as usize
    }
}

/// One header by position, in 12 bytes: a stored message has one for each of
/// its headers.
///
/// A line of 64 KiB or more does not fit, and neither does a folded header or
/// one that came from no bytes. Those are [`OwnLine`]s: `start` is then the
/// index among them, and `name_len` is 0, which no name in the bytes is.
#[derive(Debug, Clone, Copy)]
struct Line {
    /// The first byte of the name and of the line.
    start: u32,
    /// The length of the line, from the name to the end of its text.
    len: u16,
    /// The length of the name.
    name_len: u16,
    /// Where the value begins, counted from `start`.
    value: u16,
    /// The length of the value.
    value_len: u16,
}

impl Line {
    /// The header that is the [`OwnLine`] at `index`.
    fn own(index: u32) -> Self {
        Self {
            start: index,
            len: 0,
            name_len: 0,
            value: 0,
            value_len: 0,
        }
    }
}

/// A header whose text the message's bytes do not hold in one piece.
#[derive(Debug, Clone, Copy)]
struct OwnLine {
    /// The name, in [`Own::text`].
    name: Place,
    /// The value, in [`Own::text`].
    value: Place,
    /// [`SipHeader::line_span`]; empty for `None`.
    span: Place,
}

/// The headers of a message that have text of their own.
#[derive(Debug, Clone, Default)]
struct Own {
    /// Their text, one after the other.
    text: String,
    /// Where each stands in it.
    lines: Vec<OwnLine>,
}

/// A header as [`SipHeaders::find`] locates it.
struct Found<'a> {
    /// The text that holds it.
    text: &'a [u8],
    /// The name's place in `text`.
    name: Range<usize>,
    /// The value's place in `text`.
    value: Range<usize>,
    /// The line's place in the message's bytes; empty for none.
    span: Range<u32>,
}

/// All headers of one message, in message order, with compact forms expanded.
///
/// ```
/// use sipnab::net::TransportProto;
/// use sipnab::sip::parse_sip;
///
/// let raw = b"OPTIONS sip:a@example.com SIP/2.0\r\ni: 1@example.com\r\n\r\n";
/// let lo = std::net::IpAddr::from([127, 0, 0, 1]);
/// let msg = parse_sip(raw, chrono::Utc::now(), lo, lo, 5060, 5060, TransportProto::Udp)?;
/// let header = msg.headers.iter().next().ok_or("one header")?;
/// assert_eq!((header.name, header.value), ("Call-ID", "1@example.com"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Default)]
pub struct SipHeaders {
    /// The message's bytes: a shared view, not a copy.
    bytes: bytes::Bytes,
    /// The headers, with no room to spare.
    lines: Box<[Line]>,
    /// The headers that the bytes do not hold in one piece. Few messages have
    /// one.
    own: Option<Box<Own>>,
}

impl SipHeaders {
    /// How many headers there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// The header at `index`, counted in message order from 0.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<SipHeader<'_>> {
        self.lines.get(index).map(|line| self.read(line))
    }

    /// Every header, in message order.
    #[must_use]
    pub fn iter(&self) -> Iter<'_> {
        Iter {
            headers: self,
            lines: self.lines.iter(),
        }
    }

    /// The values of the headers named `name`, in any case, in message order.
    pub fn values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.lines
            .iter()
            .filter(move |line| self.is_named(line, name))
            .map(|line| self.value(line))
    }

    /// The bytes `part` of the value of the header at `index`.
    ///
    /// Reads those bytes and no others, for a caller that has kept where in a
    /// value its answer stands.
    pub(super) fn value_part(&self, index: usize, part: Range<usize>) -> Option<&str> {
        let found = self.find(self.lines.get(index)?);
        let value = found.text.get(found.value)?;
        std::str::from_utf8(value.get(part)?).ok()
    }

    /// Where `line` stands.
    ///
    /// The parser records only places that exist, and neither the bytes nor
    /// the text change afterwards, so the empty header is never an answer.
    #[inline]
    fn find(&self, line: &Line) -> Found<'_> {
        if line.name_len > 0 {
            let start = line.start as usize;
            let value = start + usize::from(line.value);
            return Found {
                text: &self.bytes,
                name: start..start + usize::from(line.name_len),
                value: value..value + usize::from(line.value_len),
                span: line.start..line.start + u32::from(line.len),
            };
        }
        self.own
            .as_deref()
            .and_then(|own| Some((own, own.lines.get(line.start as usize)?)))
            .map_or(
                Found {
                    text: &[],
                    name: 0..0,
                    value: 0..0,
                    span: 0..0,
                },
                |(own, line)| Found {
                    text: own.text.as_bytes(),
                    name: line.name.range(),
                    value: line.value.range(),
                    span: line.span.start..line.span.end,
                },
            )
    }

    /// Whether `line` is named `name`, in any case.
    ///
    /// Every lookup asks this of header after header, so the bytes are
    /// compared as they stand, and a compact name is expanded first.
    #[inline]
    fn is_named(&self, line: &Line, name: &str) -> bool {
        let found = self.find(line);
        let bytes = found.text.get(found.name).unwrap_or_default();
        let long = match bytes {
            [letter] => long_header_name(*letter).map_or(bytes, str::as_bytes),
            _ => bytes,
        };
        long.eq_ignore_ascii_case(name.as_bytes())
    }

    /// The value of `line`.
    fn value(&self, line: &Line) -> &str {
        let found = self.find(line);
        text(found.text, found.value)
    }

    /// `line` as its reader sees it.
    fn read(&self, line: &Line) -> SipHeader<'_> {
        let Found {
            text: bytes,
            name,
            value,
            span,
        } = self.find(line);
        let name = text(bytes, name);
        SipHeader {
            name: match name.as_bytes() {
                [letter] => long_header_name(*letter).unwrap_or(name),
                _ => name,
            },
            value: text(bytes, value),
            line_span: (!span.is_empty()).then_some(span),
        }
    }
}

/// The text at `range` of `bytes`. The parser read it as UTF-8 before it
/// recorded where it stands.
fn text(bytes: &[u8], range: Range<usize>) -> &str {
    bytes
        .get(range)
        .and_then(|text| std::str::from_utf8(text).ok())
        .unwrap_or_default()
}

impl std::fmt::Debug for SipHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self).finish()
    }
}

impl PartialEq for SipHeaders {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other)
    }
}

impl Eq for SipHeaders {}

/// The headers of a message, one after the other: see [`SipHeaders::iter`].
#[derive(Clone)]
pub struct Iter<'a> {
    /// Whose headers these are.
    headers: &'a SipHeaders,
    /// Those not handed out yet.
    lines: std::slice::Iter<'a, Line>,
}

impl<'a> Iterator for Iter<'a> {
    type Item = SipHeader<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.lines.next().map(|line| self.headers.read(line))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.lines.size_hint()
    }
}

impl DoubleEndedIterator for Iter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.lines.next_back().map(|line| self.headers.read(line))
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl<'a> IntoIterator for &'a SipHeaders {
    type Item = SipHeader<'a>;
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

/// The headers of a message while the parser reads them.
#[derive(Default)]
pub(super) struct Builder {
    /// Room for an ordinary message without an allocation.
    lines: smallvec::SmallVec<[Line; 16]>,
    /// See [`SipHeaders::own`].
    own: Own,
}

impl Builder {
    /// How many headers there are.
    pub(super) fn len(&self) -> usize {
        self.lines.len()
    }

    /// Add the header `name: value`, whose line is `line`. Returns `false`,
    /// and adds nothing, for a header past what a `u32` can address.
    ///
    /// `name` and `value` are parts of `line`. The text of a `folded` line is
    /// kept; any other line is the message's own text at `span`.
    pub(super) fn push(
        &mut self,
        line: &str,
        folded: bool,
        name: &str,
        value: &str,
        span: Option<Range<u32>>,
    ) -> bool {
        let in_line = |part: &str| part.as_ptr() as usize - line.as_ptr() as usize;
        // Only a line that is the message's own text can be read back from it.
        if let Some(span) = span.as_ref().filter(|_| !folded && in_line(name) == 0)
            && let (Ok(len), Ok(name_len), Ok(at), Ok(value_len)) = (
                u16::try_from(span.end - span.start),
                u16::try_from(name.len()),
                u16::try_from(in_line(value)),
                u16::try_from(value.len()),
            )
        {
            self.lines.push(Line {
                start: span.start,
                len,
                name_len,
                value: at,
                value_len,
            });
            return true;
        }
        let base = self.own.text.len();
        let place = |part: &str| {
            let at = base + in_line(part);
            Place::new(at, at + part.len())
        };
        let (Some(name), Some(value), Ok(index)) = (
            place(name),
            place(value),
            u32::try_from(self.own.lines.len()),
        ) else {
            return false;
        };
        self.own.text.push_str(line);
        self.own.lines.push(OwnLine {
            name,
            value,
            span: span.map_or(Place { start: 0, end: 0 }, |s| Place {
                start: s.start,
                end: s.end,
            }),
        });
        self.lines.push(Line::own(index));
        true
    }

    /// The headers read, of the message whose bytes are `bytes`. Leaves nothing
    /// for a second call.
    pub(super) fn finish(&mut self, bytes: &bytes::Bytes) -> SipHeaders {
        let mut own = std::mem::take(&mut self.own);
        SipHeaders {
            bytes: bytes.clone(),
            lines: Box::from(self.lines.as_slice()),
            own: (!own.lines.is_empty()).then(|| {
                own.text.shrink_to_fit();
                own.lines.shrink_to_fit();
                Box::new(own)
            }),
        }
    }
}

/// Changes that only a test makes: nothing writes the headers of a message
/// that was read.
#[cfg(test)]
impl SipHeaders {
    /// Put the header `name: value`, which came from no bytes, at `index`.
    pub(crate) fn insert(&mut self, index: usize, name: &str, value: &str) {
        let own = self.own.get_or_insert_default();
        let start = own.text.len();
        own.text.push_str(name);
        let middle = own.text.len();
        own.text.push_str(value);
        let place = |start: usize, end: usize| Place {
            start: start as u32,
            end: end as u32,
        };
        let line = Line::own(own.lines.len() as u32);
        own.lines.push(OwnLine {
            name: place(start, middle),
            value: place(middle, own.text.len()),
            span: place(0, 0),
        });
        let mut lines = std::mem::take(&mut self.lines).into_vec();
        lines.insert(index, line);
        self.lines = lines.into_boxed_slice();
    }

    /// Add the header `name: value`, which came from no bytes.
    pub(crate) fn push(&mut self, name: &str, value: &str) {
        self.insert(self.len(), name, value);
    }

    /// Give the first header named `name`, in any case, the value `value`.
    pub(crate) fn set(&mut self, name: &str, value: &str) {
        let at = self
            .iter()
            .position(|h| h.name.eq_ignore_ascii_case(name))
            .unwrap_or(self.len());
        self.insert(at, name, value);
        let mut lines = std::mem::take(&mut self.lines).into_vec();
        if at + 1 < lines.len() {
            lines.remove(at + 1);
        }
        self.lines = lines.into_boxed_slice();
    }

    /// Keep only the headers `keep` says yes to.
    pub(crate) fn retain(&mut self, keep: impl Fn(&SipHeader<'_>) -> bool) {
        let left = self
            .lines
            .iter()
            .filter(|line| keep(&self.read(line)))
            .copied()
            .collect();
        self.lines = left;
    }

    /// The headers `list`, which came from no bytes.
    pub(crate) fn of(list: &[(&str, &str)]) -> Self {
        let mut headers = Self::default();
        for (name, value) in list {
            headers.push(name, value);
        }
        headers
    }

    /// Where the list of headers is in memory.
    #[cfg(feature = "native")]
    pub(crate) fn address(&self) -> usize {
        self.lines.as_ptr() as usize
    }
}

#[cfg(test)]
mod tests;
