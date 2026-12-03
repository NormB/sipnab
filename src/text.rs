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
