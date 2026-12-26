// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Wireshark display filter translation and tshark command generation.
//!
//! Converts sipnab's filter DSL field names to Wireshark display filter
//! syntax, and generates tshark CLI commands from capture configuration.

use anyhow::Result;

/// Field name mappings from sipnab DSL to Wireshark display filters.
/// Ordered longest-first to prevent partial replacement.
const FIELD_MAPPINGS: &[(&str, &str)] = &[
    ("from.user", "sip.from.user"),
    ("from.host", "sip.from.host"),
    ("to.user", "sip.to.user"),
    ("to.host", "sip.to.host"),
    ("src_port", "udp.srcport"),
    ("dst_port", "udp.dstport"),
    ("src_ip", "ip.src"),
    ("dst_ip", "ip.dst"),
    ("call_id", "sip.Call-ID"),
    ("method", "sip.Method"),
    ("status", "sip.Status-Code"),
    ("from", "sip.From"),
    ("to", "sip.To"),
    ("ua", "sip.User-Agent"),
    ("contact", "sip.Contact"),
    ("ruri", "sip.r-uri"),
];

/// Check whether the character at a boundary position is a field-name character
/// (alphanumeric, underscore, or dot). Used for word-boundary detection.
fn is_field_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '.'
}

/// Translate a sipnab DSL filter expression to a Wireshark display filter.
///
/// Performs field name substitution and operator translation. The result
/// is a best-effort translation -- complex DSL expressions may need manual
/// adjustment. Field names are only replaced at word boundaries to avoid
/// corrupting longer identifiers.
///
/// # Arguments
///
/// * `filter` — The sipnab DSL expression.
///
/// # Returns
///
/// The translated display filter (`=~` becomes `matches`; `==`, `!=`,
/// `AND`, `OR`, `NOT` pass through). Unmapped identifiers are left
/// untouched.
///
/// # Errors
///
/// Currently never fails; the `Result` is kept for future strict
/// validation.
pub fn dsl_to_wireshark(filter: &str) -> Result<String> {
    let mut result = filter.to_string();

    // Replace field names (longest first to avoid partial matches).
    // Only replace at word boundaries to prevent "custom_field" from being
    // corrupted by the "to" -> "sip.To" mapping.
    for &(sipnab_field, ws_field) in FIELD_MAPPINGS {
        let mut new_result = String::with_capacity(result.len());
        let mut search_from = 0;

        while let Some(pos) = result[search_from..].find(sipnab_field) {
            let abs_pos = search_from + pos;
            let end_pos = abs_pos + sipnab_field.len();

            // Check word boundary on the adjacent *chars*, not raw bytes. The
            // match is ASCII (so `abs_pos`/`end_pos` are char boundaries), but
            // the neighbors may be multibyte: casting a single byte to `char`
            // misreads a UTF-8 continuation/lead byte (e.g. 0x86 of 'φ') and
            // misclassifies the boundary. Decode the actual neighboring char.
            let before_ok = result[..abs_pos]
                .chars()
                .next_back()
                .is_none_or(|c| !is_field_char(c));
            let after_ok = result[end_pos..]
                .chars()
                .next()
                .is_none_or(|c| !is_field_char(c));

            if before_ok && after_ok {
                new_result.push_str(&result[search_from..abs_pos]);
                new_result.push_str(ws_field);
                search_from = end_pos;
            } else {
                new_result.push_str(&result[search_from..end_pos]);
                search_from = end_pos;
            }
        }

        new_result.push_str(&result[search_from..]);
        result = new_result;
    }

    // Translate operators
    result = result.replace("=~", "matches");
    // ==, !=, AND, OR, NOT are the same in Wireshark syntax

    Ok(result)
}

/// Escape a captured value for inclusion inside a Wireshark display-filter
/// double-quoted string. Backslash and double-quote are escaped; control
/// characters (which a display filter cannot carry, and which a Call-ID never
/// legitimately holds) are dropped. Without this a Call-ID such as
/// `a" || sip.method != "b` would close the string and inject filter syntax,
/// silently turning a one-call filter into one that matches almost everything.
///
/// The two marks a fail2ban filter looks for are written with a hex escape
/// that Wireshark reads as the same character
/// ([`crate::text::defuse_ban_marks`] would change the value).
pub fn escape_display_filter_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.replace("src=", r"src\x3d")
        .replace(crate::text::ALERT_MARK, r"[ALERT\x5d")
}

/// Build a Wireshark display filter matching any of `call_ids`, escaping each
/// value so a crafted Call-ID cannot break out of the quoted string. Empty
/// input yields an empty filter.
pub fn call_id_display_filter(call_ids: &[String]) -> String {
    call_ids
        .iter()
        .map(|id| format!("sip.Call-ID == \"{}\"", escape_display_filter_value(id)))
        .collect::<Vec<_>>()
        .join(" || ")
}

/// Generate a tshark command line from capture configuration.
///
/// # Arguments
///
/// * `device` — Capture interface (`-i`), used only when `input_file` is
///   `None`.
/// * `input_file` — Pcap file to read (`-r`); takes precedence over
///   `device`.
/// * `bpf_filter` — Capture filter (`-f`), if any.
/// * `display_filter` — Display filter (`-Y`), if any.
///
/// # Returns
///
/// The assembled single-line command ending in `-V` (verbose decode).
/// File and filter values are single-quoted for the shell; nothing is
/// executed here.
pub fn generate_tshark_command(
    device: Option<&str>,
    input_file: Option<&str>,
    bpf_filter: Option<&str>,
    display_filter: Option<&str>,
) -> String {
    let mut parts = vec!["tshark".to_string()];

    if let Some(file) = input_file {
        parts.push(format!("-r {}", shell_single_quote(file)));
    } else if let Some(dev) = device {
        parts.push(format!("-i {}", shell_single_quote(dev)));
    }

    if let Some(bpf) = bpf_filter {
        parts.push(format!("-f {}", shell_single_quote(bpf)));
    }

    if let Some(df) = display_filter {
        parts.push(format!("-Y {}", shell_single_quote(df)));
    }

    parts.push("-V".to_string());
    parts.join(" ")
}

/// POSIX-quote an arbitrary string for safe inclusion in a `/bin/sh` command
/// line. Wraps the value in single quotes and renders any embedded single
/// quote as the `'\''` idiom (close quote, escaped literal quote, reopen), so
/// the value is always exactly one shell word and cannot inject additional
/// commands. A crafted filename or filter (e.g. `evil'; rm -rf ~; '`) is
/// neutralized to inert data.
fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Tests for DSL→Wireshark field/operator translation and tshark command
/// assembly.
#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A Call-ID that tries to close the display-filter string and OR in a
    /// catch-all is escaped, so the filter still matches only that call.
    #[test]
    fn escape_display_filter_value_neutralizes_a_quote_injection() -> Result<(), TestError> {
        assert_eq!(
            escape_display_filter_value("a\" || sip.method != \"b"),
            "a\\\" || sip.method != \\\"b"
        );
        // Backslash is escaped; control characters are dropped.
        assert_eq!(escape_display_filter_value("a\\b\nc"), "a\\\\bc");
        Ok(())
    }

    /// The marks of a ban event stay the same characters to Wireshark, and are
    /// none to a log filter.
    #[test]
    fn ban_marks_in_a_display_filter_are_hex_escapes() {
        assert_eq!(
            escape_display_filter_value("sipnab[1]: [ALERT] scanner src=192.0.2.200 z"),
            r"sipnab[1]: [ALERT\x5d scanner src\x3d192.0.2.200 z",
            "each mark holds one escape"
        );
    }

    /// The Call-ID filter escapes each value, so a hostile Call-ID cannot break
    /// out of the quoted string.
    #[test]
    fn call_id_display_filter_escapes_each_value() -> Result<(), TestError> {
        assert_eq!(
            call_id_display_filter(&["a\" || x".to_string()]),
            "sip.Call-ID == \"a\\\" || x\""
        );
        Ok(())
    }

    /// A Call-ID that tries to break out of the `-Y '...'` shell quote is
    /// rendered as the `'\''` idiom, so the emitted command stays one -Y word
    /// and the injected shell command is inert data, not a second command.
    #[test]
    fn a_tshark_command_shell_quotes_an_injecting_call_id() -> Result<(), TestError> {
        let filter = call_id_display_filter(&["a'; touch /tmp/pwned; echo '".to_string()]);
        let cmd = generate_tshark_command(None, Some("in.pcap"), None, Some(&filter));
        assert!(
            cmd.contains("'\\''"),
            "the single quote must be shell-escaped so it cannot end the -Y quote, got: {cmd}"
        );
        Ok(())
    }

    /// `method` maps to `sip.Method` with the value untouched.
    #[test]
    fn translate_simple_field() -> Result<(), TestError> {
        let result = dsl_to_wireshark("method == 'INVITE'")?;
        assert_eq!(result, "sip.Method == 'INVITE'");
        Ok(())
    }

    /// Multiple fields in one AND expression each translate.
    #[test]
    fn translate_compound_filter() -> Result<(), TestError> {
        let result = dsl_to_wireshark("from.user == '1001' AND src_ip == '10.0.0.1'")?;
        assert_eq!(result, "sip.from.user == '1001' AND ip.src == '10.0.0.1'");
        Ok(())
    }

    /// The `=~` operator becomes Wireshark's `matches`.
    #[test]
    fn translate_regex_operator() -> Result<(), TestError> {
        let result = dsl_to_wireshark("ua =~ 'friendly-scanner'")?;
        assert_eq!(result, "sip.User-Agent matches 'friendly-scanner'");
        Ok(())
    }

    /// An unmapped identifier (`custom_field`) passes through unmangled —
    /// the word-boundary guard keeps `to` from corrupting it.
    #[test]
    fn no_field_passthrough() -> Result<(), TestError> {
        let result = dsl_to_wireshark("custom_field == 'value'")?;
        assert_eq!(result, "custom_field == 'value'");
        Ok(())
    }

    /// A multibyte char directly preceding a field name is a word boundary:
    /// `φto` is one identifier, so `to` must NOT be replaced. The byte-cast
    /// boundary check read the trailing UTF-8 continuation byte (0x86) as a
    /// non-field char and wrongly substituted `sip.To`.
    #[test]
    fn multibyte_char_before_field_is_word_boundary_aware() -> Result<(), TestError> {
        let result = dsl_to_wireshark("φto == 'x'")?;
        assert_eq!(result, "φto == 'x'");
        Ok(())
    }

    /// A multibyte char directly following a field name is likewise a word
    /// boundary: `toφ` is one identifier, so `to` must NOT be replaced.
    #[test]
    fn multibyte_char_after_field_is_word_boundary_aware() -> Result<(), TestError> {
        let result = dsl_to_wireshark("toφ == 'x'")?;
        assert_eq!(result, "toφ == 'x'");
        Ok(())
    }

    /// A standalone field surrounded by multibyte chars still translates:
    /// `é to é` has `to` as its own word, so it maps to `sip.To`.
    #[test]
    fn field_between_multibyte_separators_translates() -> Result<(), TestError> {
        let result = dsl_to_wireshark("é to é")?;
        assert_eq!(result, "é sip.To é");
        Ok(())
    }

    /// File input yields `-r` plus the display filter and `-V`.
    #[test]
    fn tshark_from_file() -> Result<(), TestError> {
        let cmd =
            generate_tshark_command(None, Some("test.pcap"), None, Some("sip.Method == INVITE"));
        assert_eq!(cmd, "tshark -r 'test.pcap' -Y 'sip.Method == INVITE' -V");
        Ok(())
    }

    /// Device capture yields `-i` plus the BPF filter and `-V`.
    #[test]
    fn tshark_from_device() -> Result<(), TestError> {
        let cmd = generate_tshark_command(Some("eth0"), None, Some("port 5060"), None);
        assert_eq!(cmd, "tshark -i 'eth0' -f 'port 5060' -V");
        Ok(())
    }

    /// With no configuration the command is the bare `tshark -V`.
    #[test]
    fn tshark_no_args() -> Result<(), TestError> {
        let cmd = generate_tshark_command(None, None, None, None);
        assert_eq!(cmd, "tshark -V");
        Ok(())
    }

    /// The POSIX single-quote escaper wraps in quotes and renders embedded
    /// quotes via the `'\''` idiom.
    #[test]
    fn shell_single_quote_escapes_embedded_quotes() -> Result<(), TestError> {
        assert_eq!(shell_single_quote("abc"), "'abc'");
        assert_eq!(shell_single_quote(""), "''");
        assert_eq!(shell_single_quote("a'b"), "'a'\\''b'");
        Ok(())
    }

    /// A filename containing a single quote cannot break out of the quoting
    /// to inject additional shell words.
    #[test]
    fn tshark_command_escapes_single_quote_in_filename() -> Result<(), TestError> {
        let cmd = generate_tshark_command(None, Some("evil'.pcap"), None, None);
        // The embedded quote is rendered as the escaped idiom, so the shell
        // sees one argument, not a quote-break followed by injected text.
        assert_eq!(cmd, "tshark -r 'evil'\\''.pcap' -V");
        Ok(())
    }
}
