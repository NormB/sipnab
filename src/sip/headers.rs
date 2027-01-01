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

use super::parser::known_header_name;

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
}

/// A header's name: one the parser knows, or the sender's own spelling.
#[derive(Debug, Clone, Copy)]
enum Name {
    /// A name of the parser's tables.
    Known(&'static str),
    /// Any other, as it stands in the header's text.
    At(Place),
}

/// One header by position.
#[derive(Debug, Clone, Copy)]
struct Line {
    /// The name.
    name: Name,
    /// The value.
    value: Place,
    /// [`SipHeader::line_span`]; empty for `None`.
    span: Place,
    /// Whether `name` and `value` are places in [`SipHeaders::own`] instead of
    /// the message's bytes.
    own: bool,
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
    /// The text of the headers that the bytes do not hold in one piece.
    own: Box<str>,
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
            .map(|line| self.text(line.own, line.value))
    }

    /// The bytes `part` of the value of the header at `index`.
    ///
    /// Reads those bytes and no others, for a caller that has kept where in a
    /// value its answer stands.
    pub(super) fn value_part(&self, index: usize, part: Range<usize>) -> Option<&str> {
        let line = self.lines.get(index)?;
        let value = line.value.start as usize..line.value.end as usize;
        let (start, end) = (value.start + part.start, value.start + part.end);
        (start <= end && end <= value.end)
            .then(|| self.slice(line.own, start..end))
            .flatten()
    }

    /// Whether `line` is named `name`, in any case.
    ///
    /// Every lookup asks this of header after header, so the length answers
    /// first: it needs no look at the text.
    #[inline]
    fn is_named(&self, line: &Line, name: &str) -> bool {
        match line.name {
            Name::Known(known) => known.len() == name.len() && known.eq_ignore_ascii_case(name),
            Name::At(place) => {
                (place.end - place.start) as usize == name.len()
                    && self.text(line.own, place).eq_ignore_ascii_case(name)
            }
        }
    }

    /// The text at `place`.
    ///
    /// The parser records only places of text it has read as UTF-8, and
    /// neither the bytes nor the text change afterwards, so the empty string
    /// is never what a header said.
    fn text(&self, own: bool, place: Place) -> &str {
        self.slice(own, place.start as usize..place.end as usize)
            .unwrap_or_default()
    }

    /// The text at `range`, when it is text.
    fn slice(&self, own: bool, range: Range<usize>) -> Option<&str> {
        if own {
            self.own.get(range)
        } else {
            std::str::from_utf8(self.bytes.get(range)?).ok()
        }
    }

    /// The name of `line`.
    fn name(&self, line: &Line) -> &str {
        match line.name {
            Name::Known(name) => name,
            Name::At(place) => self.text(line.own, place),
        }
    }

    /// `line` as its reader sees it.
    fn read(&self, line: &Line) -> SipHeader<'_> {
        SipHeader {
            name: self.name(line),
            value: self.text(line.own, line.value),
            line_span: (line.span.end > line.span.start).then_some(line.span.start..line.span.end),
        }
    }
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
    own: String,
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
        // Only a line that is the message's own text can be read back from it.
        let kept = match &span {
            Some(span) if !folded => Some(span.start as usize),
            _ => None,
        };
        let base = kept.unwrap_or(self.own.len());
        let place = |part: &str| {
            let at = base + (part.as_ptr() as usize - line.as_ptr() as usize);
            Place::new(at, at + part.len())
        };
        let (Some(name_at), Some(value)) = (place(name), place(value)) else {
            return false;
        };
        if kept.is_none() {
            self.own.push_str(line);
        }
        self.lines.push(Line {
            name: known_header_name(name).map_or(Name::At(name_at), Name::Known),
            value,
            span: span.map_or(Place { start: 0, end: 0 }, |s| Place {
                start: s.start,
                end: s.end,
            }),
            own: kept.is_none(),
        });
        true
    }

    /// The headers read, of the message whose bytes are `bytes`. Leaves nothing
    /// for a second call.
    pub(super) fn finish(&mut self, bytes: &bytes::Bytes) -> SipHeaders {
        SipHeaders {
            bytes: bytes.clone(),
            lines: Box::from(self.lines.as_slice()),
            own: std::mem::take(&mut self.own).into_boxed_str(),
        }
    }
}

/// Changes that only a test makes: nothing writes the headers of a message
/// that was read.
#[cfg(test)]
impl SipHeaders {
    /// Put the header `name: value`, which came from no bytes, at `index`.
    pub(crate) fn insert(&mut self, index: usize, name: &str, value: &str) {
        let mut own = std::mem::take(&mut self.own).into_string();
        let start = own.len();
        own.push_str(name);
        let middle = own.len();
        own.push_str(value);
        let place = |start: usize, end: usize| Place {
            start: start as u32,
            end: end as u32,
        };
        let line = Line {
            name: Name::At(place(start, middle)),
            value: place(middle, own.len()),
            span: place(0, 0),
            own: true,
        };
        self.own = own.into_boxed_str();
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
