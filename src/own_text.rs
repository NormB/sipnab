// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Whether a setting holds the text of a file where the name of the file
//! belongs.
//!
//! The command line (`crate::cli::given`), the configuration file and the
//! hosts file of a fleet take a name there, and refuse a text with a message
//! that names the option or the key.

/// What a PEM block begins with.
const PEM: &[u8] = b"-----BEGIN ";

/// The length of a token's signature: 32 bytes in base64 without padding.
const SIGNATURE: usize = 43;

/// Whether `text` holds the start of a PEM block: a key or a certificate.
pub(crate) fn holds_pem(text: &[u8]) -> bool {
    text.windows(PEM.len()).any(|part| part == PEM)
}

/// The first token of `crate::auth`'s form in `text`: `s2.`, a payload, a
/// dot and a signature, or the same with another version's digit.
fn token(text: &[u8]) -> Option<&[u8]> {
    let symbols = |from: usize| {
        text[from..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            .count()
    };
    (0..text.len()).find_map(|start| {
        let begins = matches!(text[start..], [b's', b'0'..=b'9', b'.', ..])
            && !text[..start]
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric());
        if !begins {
            return None;
        }
        let payload = start + 3;
        let dot = payload + symbols(payload);
        if dot == payload || text.get(dot) != Some(&b'.') {
            return None;
        }
        let end = dot + 1 + symbols(dot + 1);
        (end - dot > SIGNATURE).then(|| &text[start..end])
    })
}

/// Whether `text` holds a token.
pub(crate) fn holds_token(text: &[u8]) -> bool {
    token(text).is_some()
}

/// Whether `text` is a token and nothing else, but for spaces around it.
#[cfg(feature = "native")]
pub(crate) fn is_token(text: &[u8]) -> bool {
    let text = text.trim_ascii();
    token(text) == Some(text)
}

/// Whether `text`, given where the name of a file belongs, is not one: it
/// holds a key, a certificate or a token, or it has more than one line.
pub(crate) fn is_no_file_name(text: &[u8]) -> bool {
    text.iter().any(|b| matches!(b, b'\n' | b'\r')) || holds_pem(text) || holds_token(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A token's form: no token anyone minted.
    fn token_form() -> String {
        format!("s2.{}.{}", "a".repeat(40), "b".repeat(SIGNATURE))
    }

    /// Names of files, addresses and words pass, also those that share a part
    /// of a token's form.
    #[test]
    fn a_file_name_is_one() {
        for name in [
            "/etc/sipnab/tls-rsa.key",
            "s2.example.net",
            "s2.example.pcap.gz",
            "calls2.a.b",
            "C:\\keys\\a.pem",
            "-",
            "",
            "a name with spaces.pem",
        ] {
            assert!(!is_no_file_name(name.as_bytes()), "{name}");
        }
    }

    /// More than one line, and a token alone or inside other text.
    #[test]
    fn text_is_no_file_name() {
        let token = token_form();
        for text in ["a\nb", "a\r\nb", &token, &format!("Bearer {token}\n")] {
            assert!(is_no_file_name(text.as_bytes()), "{text:?}");
        }
    }

    /// A token alone is told from a text that holds one: a hook's command may
    /// hold a token it was given on purpose.
    #[cfg(feature = "native")]
    #[test]
    fn a_token_alone_is_told_from_a_command_with_one() {
        let token = token_form();
        assert!(
            is_token(format!(" {token}\n").as_bytes()),
            "a token with space around it"
        );
        let command = format!("curl -H 'Authorization: Bearer {token}' x");
        assert!(!is_token(command.as_bytes()), "a command is no token");
        assert!(holds_token(command.as_bytes()), "the command holds one");
        assert!(
            !is_token(b"s2.a.b") && !is_token(b""),
            "a short name and nothing are no tokens"
        );
    }
}
