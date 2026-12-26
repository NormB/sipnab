// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Small UTF-8 text helpers shared across output and TUI code.
//!
//! Byte-offset arithmetic (display truncation, cursor math, payload limits)
//! can land in the middle of a multibyte UTF-8 sequence, and slicing a `str`
//! there panics. The helpers here make such offsets safe to slice with.

/// Largest index `<= index` that lies on a `char` boundary of `s`.
///
/// Stable-Rust stand-in for the unstable `str::floor_char_boundary`: backs an
/// arbitrary byte offset up to the previous character boundary so it can be
/// used as a slice endpoint. Indexes at or past `s.len()` clamp to `s.len()`.
pub fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// `s` cut to at most `max` BYTES, ending in `...` when it was cut, never
/// splitting a character. The ellipsis is counted inside `max`; a `max` under
/// 4 keeps only the whole characters that fit, with no ellipsis. For text
/// bound for a byte-limited place: a log line, an error message, a report
/// column.
#[must_use]
pub fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    if max < 4 {
        return s[..floor_char_boundary(s, max)].to_owned();
    }
    format!("{}...", &s[..floor_char_boundary(s, max - 3)])
}

/// `s` cut to at most `max` DISPLAY COLUMNS, ending in `...` when it was cut,
/// never splitting a glyph. Width comes from `unicode-width`, so a CJK
/// character or an emoji counts 2; a wide glyph that straddles the cut is
/// dropped, so the result may come in under `max`. The ellipsis is counted
/// inside `max`; a `max` of 3 or less keeps only the characters that fit,
/// with no ellipsis. For text drawn on a terminal.
#[cfg(feature = "tui")]
#[must_use]
pub fn truncate_columns(s: &str, max: usize) -> String {
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    if s.width() <= max {
        return s.to_owned();
    }
    let take_columns = |budget: usize| -> String {
        let mut columns = 0usize;
        let mut out = String::new();
        for ch in s.chars() {
            let w = ch.width().unwrap_or(0);
            if columns + w > budget {
                break;
            }
            columns += w;
            out.push(ch);
        }
        out
    };
    if max <= 3 {
        return take_columns(max);
    }
    format!("{}...", take_columns(max - 3))
}

/// Unicode bidirectional formatting controls: they change the order the text
/// around them is shown in.
///
/// `char::is_control` does not cover these: they are general category `Cf`
/// (format), not `Cc`. U+202E RIGHT-TO-LEFT OVERRIDE and its like make a
/// reader see an order the bytes do not have (the "Trojan Source" shape), so
/// a sender can make a transcript show something other than what was sent.
///
/// Nothing in SIP needs them. RFC 3261 header values are `UTF-8` text, and a
/// display name that renders correctly without a directional override renders
/// correctly with it removed. [`BIDI_MARKS`] are not among them.
pub const BIDI_CONTROLS: [char; 9] = [
    '\u{202A}', // LEFT-TO-RIGHT EMBEDDING
    '\u{202B}', // RIGHT-TO-LEFT EMBEDDING
    '\u{202C}', // POP DIRECTIONAL FORMATTING
    '\u{202D}', // LEFT-TO-RIGHT OVERRIDE
    '\u{202E}', // RIGHT-TO-LEFT OVERRIDE
    '\u{2066}', // LEFT-TO-RIGHT ISOLATE
    '\u{2067}', // RIGHT-TO-LEFT ISOLATE
    '\u{2068}', // FIRST STRONG ISOLATE
    '\u{2069}', // POP DIRECTIONAL ISOLATE
];

/// The Unicode bidirectional marks: each is a letter without a shape, of one
/// direction. A Hebrew or Arabic name holds them in ordinary use, beside a
/// digit or a parenthesis. They open nothing that text after them is in, so
/// they cannot turn it round as [`BIDI_CONTROLS`] do.
pub const BIDI_MARKS: [char; 3] = [
    '\u{061C}', // ARABIC LETTER MARK
    '\u{200E}', // LEFT-TO-RIGHT MARK
    '\u{200F}', // RIGHT-TO-LEFT MARK
];

/// Whether `c` acts on the text or the terminal around it instead of being
/// shown: a control character (C0, DEL, C1) or one of [`BIDI_CONTROLS`].
#[must_use]
pub fn is_hostile_control(c: char) -> bool {
    c.is_control() || BIDI_CONTROLS.contains(&c)
}

/// The line structure a text for the terminal keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// None: one value.
    Line,
    /// Line ends and tabs.
    Block,
    /// As a block, and ESC: a log line, whose own colors are escape
    /// sequences. The log library writes an ESC inside a value as text.
    #[cfg(feature = "native")]
    Log,
}

impl Layout {
    /// Whether `c` is kept, `next` being the byte after it. A CR is kept as
    /// half of a line end only: alone it has the terminal write over the line
    /// it just showed.
    fn keeps(self, c: char, next: Option<&u8>) -> bool {
        match c {
            '\n' | '\t' => self != Self::Line,
            '\r' => self != Self::Line && next == Some(&b'\n'),
            #[cfg(feature = "native")]
            '\u{1b}' => self == Self::Log,
            c => !is_hostile_control(c),
        }
    }

    /// `s` with U+FFFD for every character this layout does not keep;
    /// borrowed when it keeps them all, as it does for ordinary text.
    fn show(self, s: &str) -> std::borrow::Cow<'_, str> {
        let bytes = s.as_bytes();
        let mut at = 0;
        let first = loop {
            match bytes.get(at) {
                None => return std::borrow::Cow::Borrowed(s),
                Some(0x20..=0x7e) => at += 1,
                Some(_) => {
                    // `at` moves by whole characters, so it is on a boundary.
                    let Some(c) = s.get(at..).and_then(|rest| rest.chars().next()) else {
                        return std::borrow::Cow::Borrowed(s);
                    };
                    let end = at + c.len_utf8();
                    if !self.keeps(c, bytes.get(end)) {
                        break at;
                    }
                    at = end;
                }
            }
        };
        let (kept, rest) = s.split_at(first);
        let mut out = String::with_capacity(s.len() + 16);
        out.push_str(kept);
        out.extend(rest.char_indices().map(|(i, c)| {
            if self.keeps(c, bytes.get(first + i + c.len_utf8())) {
                c
            } else {
                char::REPLACEMENT_CHARACTER
            }
        }));
        std::borrow::Cow::Owned(out)
    }
}

/// Text of several lines as a terminal may show it: whoever sent the packets
/// wrote part of it, and an escape sequence in it would drive the reader's
/// terminal (hide lines, forge them, set the title, write the clipboard).
///
/// Every control character but tab, LF and the CR of a CRLF becomes U+FFFD,
/// and so does each of [`BIDI_CONTROLS`]. Everything sipnab prints as text
/// that can hold captured text goes through here or [`terminal_line`]; JSON
/// and capture files keep the exact bytes. A report or another answer on
/// standard output goes through [`answer_text`].
#[must_use]
pub fn terminal_block(s: &str) -> std::borrow::Cow<'_, str> {
    Layout::Block.show(s)
}

/// One value as a terminal may show it: [`terminal_block`], and no line end
/// or tab either, so a value cannot begin a line of its own.
#[must_use]
pub fn terminal_line(s: &str) -> std::borrow::Cow<'_, str> {
    Layout::Line.show(s)
}

/// A whole log line as a terminal may show it: [`terminal_block`], with the
/// escape sequences of its own colors kept.
#[cfg(feature = "native")]
pub(crate) fn terminal_log(s: &str) -> std::borrow::Cow<'_, str> {
    Layout::Log.show(s)
}

/// What begins sipnab's own alert line, and what an alert filter looks for.
pub const ALERT_MARK: &str = "[ALERT]";

/// `s` with a backslash put into each `src=` and [`ALERT_MARK`], so that text
/// a sender wrote cannot name the address a log filter bans.
///
/// A filter finds the source of an event by these marks, and one whose
/// pattern begins with a greedy `^.*`, as sipnab's own did up to 0.6.1, takes
/// the LAST place that fits: a `User-Agent` holding a second event chose the
/// address. A reader that knows backslash escapes reads the text as sent.
/// Borrowed when there is nothing to change, as in ordinary text.
#[must_use]
pub fn defuse_ban_marks(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains("src=") && !s.contains(ALERT_MARK) {
        return s.into();
    }
    s.replace("src=", r"src\=")
        .replace(ALERT_MARK, r"[ALERT\]")
        .into()
}

/// A text answer (a report, a table, a listing) as it leaves for standard
/// output: [`terminal_block`], and no `src=` or [`ALERT_MARK`]
/// ([`defuse_ban_marks`]).
///
/// fail2ban can read standard output, and a table begins its rows with
/// captured text: a Call-ID in the first column can read as a whole event,
/// and a journal puts the header of an alert before it. No answer of sipnab's
/// says either mark itself, except a filter it generates. JSON keeps the
/// exact text, and the messages of `-N` are printed as they came.
#[must_use]
pub fn answer_text(s: &str) -> std::borrow::Cow<'_, str> {
    match terminal_block(s) {
        std::borrow::Cow::Borrowed(s) => defuse_ban_marks(s),
        std::borrow::Cow::Owned(s) => defuse_ban_marks(&s).into_owned().into(),
    }
}

/// One log event, or one other line for standard error, as it is written:
/// each further line of it begins with `  | `, and only an `alert` keeps an
/// [`ALERT_MARK`] or a `src=` ([`defuse_ban_marks`]).
///
/// An event may quote text of others. A line end in it must not begin a line
/// that reads as an event of its own, and in an event that is no alert both
/// marks can only have come from such text: no other event of sipnab's says
/// `src=`, nor `ssrc=`, which holds it.
///
/// # Arguments
///
/// * `event` — the whole event, with its line end.
/// * `alert` — whether it is one of sipnab's alerts.
#[must_use]
pub fn one_log_event(event: &str, alert: bool) -> std::borrow::Cow<'_, str> {
    let (body, end) = event
        .strip_suffix('\n')
        .map_or((event, ""), |body| (body, "\n"));
    let text: std::borrow::Cow<'_, str> = if alert {
        body.into()
    } else {
        defuse_ban_marks(body)
    };
    if matches!(text, std::borrow::Cow::Borrowed(_)) && !text.contains('\n') {
        return event.into();
    }
    let mut out = text.replace('\n', "\n  | ");
    out.push_str(end);
    out.into()
}

/// `bytes` as lowercase hexadecimal, two digits a byte.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `word` as one POSIX shell word: bare when every character is one the
/// shell reads as itself, otherwise in single quotes with each `'` written
/// as `'\''`.
#[must_use]
pub fn shell_quote(word: &str) -> String {
    if !word.is_empty() && word.chars().all(is_plain_shell_char) {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// Whether a POSIX shell reads `c` as itself anywhere in a word: ASCII
/// letters, digits and `_ @ % + = : , . / -`. A leading `~` (tilde expansion)
/// and every other punctuation mark are left to the quoted form.
fn is_plain_shell_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c)
}

#[cfg(test)]
mod terminal_text_tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn ordinary_text_is_kept_and_not_copied() {
        for text in ["", "a\tb\r\nc\n", "Ünïcode 日本 🎉\n"] {
            assert!(
                matches!(terminal_block(text), Cow::Borrowed(t) if t == text),
                "{text:?} was copied or changed"
            );
        }
        assert!(
            matches!(terminal_line("Zoë <sip:z@x>"), Cow::Borrowed(_)),
            "a plain value was copied"
        );
    }

    /// A Hebrew name with its marks is shown as it was sent; an override in
    /// the same name is not.
    #[test]
    fn a_hebrew_or_arabic_name_keeps_its_marks() {
        let name = "\u{200F}דנה (שיווק)\u{200F} \u{200E}12\u{200E} سارة\u{061C}";
        assert_eq!(terminal_line(name), name, "a name is one value");
        assert_eq!(terminal_block(name), name, "a name in a message");
        assert_eq!(
            terminal_line("\u{200F}דנה\u{202E}"),
            "\u{200F}דנה\u{FFFD}",
            "the override goes"
        );
    }

    #[test]
    fn what_drives_a_terminal_becomes_a_replacement_character() {
        for c in (0u32..0x20)
            .chain(0x7f..0xa0)
            .filter_map(char::from_u32)
            .chain(BIDI_CONTROLS)
        {
            let text = format!("é{c}x");
            assert_eq!(terminal_line(&text), "é\u{FFFD}x", "{c:?}");
            if c != '\n' && c != '\t' {
                assert_eq!(terminal_block(&text), "é\u{FFFD}x", "{c:?}");
            }
        }
    }

    /// Text that names a source or an alert is changed, other text is not
    /// even copied.
    #[test]
    fn ban_marks_in_text_are_defused() {
        assert_eq!(
            defuse_ban_marks("a [ALERT] scanner src=192.0.2.200 b"),
            r"a [ALERT\] scanner src\=192.0.2.200 b",
            "both marks are broken"
        );
        assert!(
            matches!(
                defuse_ban_marks("Asterisk PBX 20.1 (dst=1)"),
                Cow::Borrowed(_)
            ),
            "ordinary text was copied"
        );
    }

    /// A text answer loses what drives a terminal and what names a source,
    /// keeps its lines, and is not copied when it holds neither.
    #[test]
    fn a_text_answer_drives_no_terminal_and_names_no_source() {
        assert_eq!(
            answer_text("sipnab[1]: reg_flood src=192.0.2.200 count=9\n\u{1b}[ALERT] x src=1\n"),
            "sipnab[1]: reg_flood src\\=192.0.2.200 count=9\n\u{FFFD}[ALERT\\] x src\\=1\n",
            "both, on both lines"
        );
        let report = "Call-ID  From\nabc@192.0.2.1  100\n";
        assert!(
            matches!(answer_text(report), Cow::Borrowed(text) if text == report),
            "an ordinary report was changed or copied"
        );
    }

    /// A line end in an event begins no event of its own, and only an alert
    /// has the alert mark.
    #[test]
    fn a_log_event_cannot_hold_another_one() {
        assert_eq!(
            one_log_event(
                "WARN sipnab::x: a\nWARN sipnab::alert: [ALERT] scanner src=192.0.2.200 b\n",
                false
            ),
            "WARN sipnab::x: a\n  | WARN sipnab::alert: [ALERT\\] scanner src\\=192.0.2.200 b\n",
            "the second line is marked as a part of the first"
        );
        assert_eq!(
            one_log_event(
                "WARN sipnab::x: bad 'sipnab[2]: scanner_detected src=192.0.2.200 ua=a method=b'\n",
                false
            ),
            "WARN sipnab::x: bad 'sipnab[2]: scanner_detected src\\=192.0.2.200 ua=a method=b'\n",
            "text in an event of one line names no source either"
        );
        let alert = "WARN sipnab::alert: [ALERT] scanner src=198.51.100.7 d\n";
        assert!(
            matches!(one_log_event(alert, true), Cow::Borrowed(line) if line == alert),
            "an alert is written as it is"
        );
    }

    /// A CR is kept before an LF only, one at the very end included.
    #[test]
    fn a_lone_carriage_return_is_replaced() {
        assert_eq!(
            terminal_block("a\r\nb\rc\r"),
            "a\r\nb\u{FFFD}c\u{FFFD}",
            "a lone CR goes"
        );
        assert_eq!(
            terminal_line("a\r\nb"),
            "a\u{FFFD}\u{FFFD}b",
            "one value has no line end"
        );
    }

    #[cfg(feature = "native")]
    #[test]
    fn a_log_line_keeps_its_colors() {
        assert_eq!(
            terminal_log("\x1b[33mWARN\x1b[0m a\u{202E}b\x07\n"),
            "\x1b[33mWARN\x1b[0m a\u{FFFD}b\u{FFFD}\n",
            "only the colors of the log itself stay"
        );
    }
}

#[cfg(test)]
mod hex_and_quote_tests {
    use super::{hex, shell_quote};

    #[test]
    fn hex_is_two_lowercase_digits_per_byte() {
        assert_eq!(
            hex(&[0x0a, 0xff, 0x00]),
            "0aff00",
            "leading zeros kept, lowercase"
        );
    }

    #[test]
    fn hex_of_nothing_is_empty() {
        assert_eq!(hex(&[]), "", "no bytes, no digits");
    }

    #[test]
    fn hex_covers_every_byte_value() {
        let all: Vec<u8> = (0..=255).collect();
        let out = hex(&all);
        assert_eq!(out.len(), 512, "two digits for each of 256 bytes");
        assert!(
            out.starts_with("000102") && out.ends_with("fdfeff"),
            "{out}"
        );
    }

    #[test]
    fn a_plain_word_is_left_bare() {
        for word in [
            "INVITE",
            "capture.pcap",
            "/tmp/a-b_c",
            "user@example.com",
            "a=b,c:d+e%f",
        ] {
            assert_eq!(shell_quote(word), word, "{word} needs no quotes");
        }
    }

    #[test]
    fn a_word_with_shell_syntax_is_single_quoted() {
        assert_eq!(
            shell_quote("method == INVITE"),
            "'method == INVITE'",
            "a space"
        );
        assert_eq!(
            shell_quote("<capture.pcap>"),
            "'<capture.pcap>'",
            "redirections"
        );
        assert_eq!(shell_quote("$HOME"), "'$HOME'", "an expansion");
        assert_eq!(shell_quote("~/x"), "'~/x'", "a leading tilde");
    }

    #[test]
    fn a_single_quote_is_closed_escaped_and_reopened() {
        assert_eq!(shell_quote("it's"), "'it'\\''s'", "the POSIX idiom");
    }

    #[test]
    fn the_empty_word_is_a_pair_of_quotes() {
        assert_eq!(
            shell_quote(""),
            "''",
            "an empty argument survives the shell"
        );
    }
}

/// One rule for shortening text, with the measure named at the call: a byte
/// budget for text that goes to a byte-limited place (a log line, a report
/// column), a column budget for text drawn on a terminal.
#[cfg(test)]
mod truncate_tests {
    use proptest::{prop_assert, prop_assert_eq, proptest};

    use super::truncate_bytes;
    #[cfg(feature = "tui")]
    use super::truncate_columns;

    #[test]
    fn text_within_the_byte_budget_is_unchanged() {
        assert_eq!(truncate_bytes("hello", 10), "hello", "shorter");
        assert_eq!(truncate_bytes("hello", 5), "hello", "exactly the budget");
    }

    #[test]
    fn the_byte_ellipsis_is_counted_inside_the_budget() {
        assert_eq!(truncate_bytes("hello world", 8), "hello...", "5 bytes + 3");
        let call_id = "this-is-a-very-long-call-id-string-that-needs-truncation";
        let out = truncate_bytes(call_id, 22);
        assert_eq!(out.len(), 22, "an ASCII cut fills the budget: {out}");
        assert!(out.ends_with("..."), "{out}");
    }

    #[test]
    fn a_byte_cut_never_splits_a_character() {
        // 'é' is 2 bytes: 8 - 3 = 5 bytes lands inside it, so the cut backs up.
        assert_eq!(
            truncate_bytes("héllo wörld", 8),
            "héll...",
            "h é l l = 5 bytes"
        );
        // Each CJK char is 3 bytes: 6 - 3 = 3 bytes keeps one.
        assert_eq!(
            truncate_bytes("日本語テスト", 6),
            "日...",
            "one 3-byte char"
        );
    }

    #[test]
    fn a_byte_budget_too_small_for_the_ellipsis_keeps_whole_chars_only() {
        for max in 0..=3 {
            let out = truncate_bytes("日本語", max);
            assert!(
                out.len() <= max,
                "max={max} gave {} bytes ({out:?})",
                out.len()
            );
        }
        assert_eq!(truncate_bytes("日本語", 3), "日", "one char fits exactly");
        assert_eq!(truncate_bytes("hello", 0), "", "nothing fits");
        assert_eq!(truncate_bytes("hello", 3), "hel", "no room for an ellipsis");
    }

    #[cfg(feature = "tui")]
    #[test]
    fn text_within_the_column_budget_is_unchanged() {
        assert_eq!(truncate_columns("hello", 10), "hello", "shorter");
        assert_eq!(
            truncate_columns("日本", 4),
            "日本",
            "two wide chars in 4 columns"
        );
    }

    #[cfg(feature = "tui")]
    #[test]
    fn the_column_ellipsis_is_counted_inside_the_budget() {
        assert_eq!(
            truncate_columns("hello world foo", 10),
            "hello w...",
            "7 + 3 columns"
        );
        assert_eq!(
            truncate_columns("hello", 3),
            "hel",
            "no room for an ellipsis"
        );
    }

    #[cfg(feature = "tui")]
    #[test]
    fn columns_count_display_width_not_bytes() {
        // Six 2-column chars into 8 columns: two fit before the 3-column "...".
        assert_eq!(
            truncate_columns("日本語テスト", 8),
            "日本...",
            "byte counting kept one"
        );
        assert_eq!(
            truncate_columns("😀😀😀😀😀 x", 8),
            "😀😀...",
            "two 2-column emoji"
        );
        // A wide glyph that straddles the cut is dropped, so the result may
        // come in under the budget.
        assert_eq!(
            truncate_columns("ab日本語", 6),
            "ab...",
            "日 would need columns 3-4"
        );
    }

    proptest! {
        #[test]
        fn a_byte_cut_fits_and_keeps_a_prefix(s in ".{0,40}", max in 0usize..48) {
            let out = truncate_bytes(&s, max);
            if s.len() <= max {
                prop_assert_eq!(&out, &s);
            } else {
                prop_assert!(out.len() <= max, "{} bytes > {max}", out.len());
                let kept = out.strip_suffix("...").unwrap_or(&out);
                prop_assert!(s.starts_with(kept), "{out:?} is not a prefix of {s:?}");
            }
        }

        #[cfg(feature = "tui")]
        #[test]
        // Letters, a space, 2-byte, 3-byte/2-column and 4-byte/2-column
        // chars: each has one width whether measured alone or in a string.
        fn a_column_cut_fits_and_keeps_a_prefix(s in "[a-z é日本語😀]{0,40}", max in 0usize..48) {
            use unicode_width::UnicodeWidthStr;
            let out = truncate_columns(&s, max);
            if s.width() <= max {
                prop_assert_eq!(&out, &s);
            } else {
                prop_assert!(out.width() <= max, "{} columns > {max}", out.width());
                let kept = out.strip_suffix("...").unwrap_or(&out);
                prop_assert!(s.starts_with(kept), "{out:?} is not a prefix of {s:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Boundary indexes are returned unchanged; mid-character indexes back
    /// up; past-the-end indexes clamp to the string length.
    #[test]
    fn floor_char_boundary_clamps_and_backs_up() {
        let s = "aé漢"; // 'a' 1 byte, 'é' 2 bytes, '漢' 3 bytes
        assert_eq!(floor_char_boundary(s, 0), 0);
        assert_eq!(floor_char_boundary(s, 1), 1); // start of 'é'
        assert_eq!(floor_char_boundary(s, 2), 1); // inside 'é'
        assert_eq!(floor_char_boundary(s, 3), 3); // start of '漢'
        assert_eq!(floor_char_boundary(s, 4), 3); // inside '漢'
        assert_eq!(floor_char_boundary(s, 5), 3); // inside '漢'
        assert_eq!(floor_char_boundary(s, 6), 6); // == len
        assert_eq!(floor_char_boundary(s, 100), 6); // past the end
        assert_eq!(floor_char_boundary("", 5), 0);
    }
}
