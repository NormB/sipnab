// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What sipnab says about an argument it refuses, without repeating it.
//!
//! A message names the option and the rule, which is what the reader needs to
//! type it right. [`refusal`] stops a run that was given the text of a file
//! for the name of the file, before any parser reads the command line.
//! [`without_value`] gives clap's own errors the same form: the option and
//! the rule.

use std::ffi::{OsStr, OsString};

use clap::error::{ContextKind, ContextValue, ErrorKind};

use super::argv_order::{Arity, Name, Subcommand, arity_of, find_arg};
use crate::own_text::{holds_pem, holds_token, is_no_file_name, is_token};

/// What [`refusal`] says.
pub const NOT_A_FILE_NAME: &str = "an argument holds the text of a file, or a token, where the name \
     of the file belongs. Give the name of the file. Other users \
     of this computer can see the arguments of a command, and the shell can keep them: if it was \
     a private key or a token, make a new one";

/// What stands in a message for a value sipnab does not repeat.
const HIDDEN: &str = "...";

/// What an option takes, as far as [`refusal`] asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Takes {
    /// The name of a file or a directory.
    File,
    /// A secret itself: one of [`super::SECRET_FLAGS`].
    Secret,
    /// Anything else, and a word that belongs to no option.
    Other,
}

/// Whether `value_name`, an option's value name as the help writes it, is
/// that of a file or a directory.
fn names_a_file(value_name: &str) -> bool {
    value_name
        .split(|c: char| !c.is_ascii_uppercase())
        .any(|word| matches!(word, "FILE" | "PATH" | "DIR" | "GLOB" | "OUTPUT"))
}

/// What `arg` takes.
fn takes(arg: &clap::Arg) -> Takes {
    if arg
        .get_long()
        .is_some_and(|long| super::SECRET_FLAGS.contains(&long))
    {
        Takes::Secret
    } else if arg
        .get_value_names()
        .is_some_and(|names| names.iter().any(|name| names_a_file(name)))
    {
        Takes::File
    } else {
        Takes::Other
    }
}

/// Why `argv` (the program name first) is refused before it is parsed, or
/// `None`. The words after `--` are not read.
///
/// Refused: a key or a certificate (PEM) in any argument; a token, unless its
/// option takes a secret itself or the argument is a longer text that holds
/// it, such as the command of a hook; and, for an option that takes a file, a
/// text with more than one line.
#[must_use]
pub fn refusal(argv: &[OsString]) -> Option<&'static str> {
    use clap::CommandFactory as _;
    let own: Vec<&OsStr> = argv
        .iter()
        .skip(1)
        .map(OsString::as_os_str)
        .take_while(|word| *word != "--")
        .collect();
    let any = |is: fn(&[u8]) -> bool| own.iter().any(|word| is(word.as_encoded_bytes()));
    if any(holds_pem) {
        return Some(NOT_A_FILE_NAME);
    }
    // clap's description of the command line is built only for a run that has
    // something to look at.
    if !any(holds_token) && !any(|word| word.iter().any(|b| matches!(b, b'\n' | b'\r'))) {
        return None;
    }
    let mut main = super::Cli::command();
    main.build();
    values(&own, &main, true)
        .into_iter()
        .any(|(takes, value)| match takes {
            Takes::File => is_no_file_name(value),
            Takes::Secret => false,
            Takes::Other => is_token(value),
        })
        .then_some(NOT_A_FILE_NAME)
}

/// Each value among `words`, with what its option takes. `top` is the capture
/// command line, from which a word can lead to a [`Subcommand`].
fn values<'a>(words: &[&'a OsStr], cmd: &clap::Command, top: bool) -> Vec<(Takes, &'a [u8])> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(word) = words.get(i) {
        i += 1;
        let bytes = word.as_encoded_bytes();
        let (arg, attached) = if let Some(long) = bytes.strip_prefix(b"--") {
            let equals = long.iter().position(|b| *b == b'=');
            let name = &long[..equals.unwrap_or(long.len())];
            let arg = std::str::from_utf8(name)
                .ok()
                .and_then(|name| find_arg(cmd, &Name::Long(name.to_string())));
            (arg, equals.map(|at| &long[at + 1..]))
        } else if let Some(cluster) = bytes.strip_prefix(b"-").filter(|c| !c.is_empty()) {
            short_option(cluster, cmd)
        } else {
            let sub = word.to_str().and_then(|word| {
                let own = top.then(|| Subcommand::from_word(word)).flatten();
                own.map(|sub| {
                    let mut cmd = sub.command();
                    cmd.build();
                    cmd
                })
                .or_else(|| cmd.find_subcommand(word).cloned())
            });
            if let Some(sub) = sub {
                out.extend(values(&words[i..], &sub, false));
                return out;
            }
            out.push((Takes::Other, bytes));
            continue;
        };
        let Some(arg) = arg else {
            out.extend(attached.map(|value| (Takes::Other, value)));
            continue;
        };
        let takes = takes(arg);
        out.extend(attached.map(|value| (takes, value)));
        let after = usize::from(attached.is_some());
        let (most, open) = match arity_of(arg) {
            Arity::Flag | Arity::EqualsOnly => (0, false),
            Arity::Exact(n) => (n.saturating_sub(after), false),
            Arity::Open if after == 1 => (0, false),
            Arity::Open => (usize::MAX, true),
        };
        let following = words[i..]
            .iter()
            .take(most)
            .map(|word| word.as_encoded_bytes())
            .take_while(|value| !open || !value.starts_with(b"-"));
        let before = out.len();
        out.extend(following.map(|value| (takes, value)));
        i += out.len() - before;
    }
    out
}

/// The option of `cluster`, a word such as `-Nq` or `-Ifile` without its
/// dash, that takes a value, and the value attached to it. The options before
/// it in the word take none.
fn short_option<'a, 'c>(
    cluster: &'a [u8],
    cmd: &'c clap::Command,
) -> (Option<&'c clap::Arg>, Option<&'a [u8]>) {
    for (at, letter) in cluster.iter().enumerate() {
        let Some(arg) = find_arg(cmd, &Name::Short(char::from(*letter))) else {
            return (None, Some(&cluster[at..]));
        };
        if arity_of(arg) != Arity::Flag {
            let rest = &cluster[at + 1..];
            let value = rest.strip_prefix(b"=").unwrap_or(rest);
            return (Some(arg), (!rest.is_empty()).then_some(value));
        }
    }
    (None, None)
}

/// clap's error `err` with three dots where it repeats a value.
///
/// Kept: the name of an option, a value of an option that takes a file (its
/// name is what the message is about, and [`refusal`] has read it), and a
/// value of digits and the marks between them, such as a number, a time or an
/// address, because a range is hard to read without the number outside it.
#[must_use]
pub fn without_value(err: clap::Error) -> clap::Error {
    let context = match err.kind() {
        ErrorKind::UnknownArgument => ContextKind::InvalidArg,
        ErrorKind::InvalidSubcommand => ContextKind::InvalidSubcommand,
        _ => ContextKind::InvalidValue,
    };
    let Some(ContextValue::String(value)) = err.get(context) else {
        return err;
    };
    let is_shown = match context {
        ContextKind::InvalidArg => value.starts_with('-'),
        ContextKind::InvalidValue => matches!(
            err.get(ContextKind::InvalidArg),
            Some(ContextValue::String(option)) if names_a_file(option)
        ),
        _ => false,
    };
    let is_number = value
        .bytes()
        .all(|b| b.is_ascii_digit() || b" .:,/-+%[]".contains(&b));
    if is_shown || is_number {
        return err;
    }
    // clap puts `error: ` in front again.
    let said = err.render().to_string();
    let said = said.strip_prefix("error: ").unwrap_or(&said);
    clap::Error::raw(err.kind(), hide(said, value))
}

/// `text` with [`HIDDEN`] in the place of `value`: in quotes, as clap and the
/// parsers of the options write it, and as a word of its own.
fn hide(text: &str, value: &str) -> String {
    let text = text
        .replace(&format!("{value:?}"), &format!("{HIDDEN:?}"))
        .replace(&format!("'{value}'"), &format!("'{HIDDEN}'"))
        .replace(&format!("`{value}`"), &format!("`{HIDDEN}`"));
    let is_of_word = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_');
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (at, _) in text.match_indices(value) {
        let end = at + value.len();
        let alone = !text[..at].ends_with(is_of_word) && !text[end..].starts_with(is_of_word);
        if alone {
            out.push_str(&text[from..at]);
            out.push_str(HIDDEN);
            from = end;
        }
    }
    out.push_str(&text[from..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// The words of a command line, the program name first.
    fn argv(words: &[&str]) -> Vec<OsString> {
        std::iter::once("sipnab")
            .chain(words.iter().copied())
            .map(OsString::from)
            .collect()
    }

    /// Ordinary command lines pass, with a command or a filter of more than
    /// one line, which are no names of files.
    #[test]
    fn ordinary_arguments_pass() {
        for words in [
            &["-N", "-I", "calls.pcap", "--tls-key", "/etc/keys/rsa.pem"][..],
            &["-N", "--alert-exec", "logger one\nlogger two"],
            &["-N", "-d", "eth0", "udp port 5060\nor tcp port 5061"],
            &["-N", "--mcp-token", "a\nb"],
            &["fleet", "inventory", "--hosts", "hosts.toml"],
            &["-N", "--", "a\nb"],
        ] {
            assert_eq!(refusal(&argv(words)), None, "{words:?}");
        }
    }

    /// More than one line where the name of a file belongs: attached or not,
    /// by a short option, in a cluster, and for a subcommand.
    #[test]
    fn a_file_name_of_two_lines_is_refused() {
        for words in [
            &["--tls-key", "a\nb"][..],
            &["--tls-key=a\nb"],
            &["-I", "a\nb"],
            &["-NI", "a\nb"],
            &["-Ia\nb"],
            &["fleet", "inventory", "--hosts", "a\nb"],
        ] {
            assert_eq!(refusal(&argv(words)), Some(NOT_A_FILE_NAME), "{words:?}");
        }
    }

    /// clap's error for `words`.
    fn error(words: &[&str]) -> Result<String, TestError> {
        use clap::Parser as _;
        let e = super::super::Cli::try_parse_from(argv(words))
            .err()
            .ok_or("it parsed")?;
        let kind = e.kind();
        let e = without_value(e);
        assert_eq!((e.kind(), e.exit_code()), (kind, 2), "{words:?}");
        Ok(e.to_string())
    }

    /// The message still names the option and the rule: a wrong word is not
    /// repeated, wherever the message has it, and a number is.
    #[test]
    fn a_wrong_value_is_not_repeated() -> Result<(), TestError> {
        for (words, says) in [
            (&["--count-by", "wrongword"][..], "' for '--count-by"),
            (&["--buffer", "wrongword"], "' for '--buffer"),
            (&["--hep-auth-mode", "wrongword"], "' for '--hep-auth-mode"),
        ] {
            let said = error(words)?;
            assert!(said.starts_with("error: "), "{said}");
            assert_eq!(said.matches("error: ").count(), 1, "{said}");
            assert!(said.contains(&format!("'{HIDDEN}{says}")), "{says}: {said}");
            assert!(!said.contains("wrongword"), "{said}");
        }
        let said = error(&["--buffer", "0"])?;
        assert!(said.contains("invalid value '0' for '--buffer"), "{said}");
        let said = error(&["--no-such-option", "x"])?;
        assert!(said.contains("'--no-such-option'"), "{said}");
        Ok(())
    }

    /// A value goes in every form a message has it, and a longer word that
    /// holds it stays.
    #[test]
    fn only_the_value_itself_is_hidden() {
        assert_eq!(
            hide("'cnt' for '--cnt-by <X>': \"cnt\", cnt: `cnt`", "cnt"),
            format!("'{HIDDEN}' for '--cnt-by <X>': \"{HIDDEN}\", {HIDDEN}: `{HIDDEN}`"),
            "every form of the value, and not the option that holds the word"
        );
        assert_eq!(
            hide("got \"a\\\"b\" here", "a\"b"),
            format!("got \"{HIDDEN}\" here"),
            "a value written with escapes"
        );
    }
}
