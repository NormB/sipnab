// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Where a word on sipnab's command line belongs: to a subcommand, to an
//! option, or to the capture (BPF) filter.
//!
//! The capture command line ends in a trailing positional, the BPF filter
//! ([`super::Cli::bpf_filter`], `trailing_var_arg`): from its first word on,
//! clap hands every word to it, options included. Two mistakes reached a
//! live capture through it:
//!
//! - a subcommand typed after a global option. `sipnab -F g729 status` was
//!   dispatched only when `g729` was the first argument, so the words became
//!   the filter `g729 status` and the run went on to open the device `any`;
//! - an option typed after the filter. `sipnab -F -N udp -I call.pcap` read
//!   `-I call.pcap` as filter text, so a file run became a live capture.
//!
//! [`route`] finds the subcommand word among the leading options with ONE
//! rule for every subcommand: the options before it are read with the
//! capture command line's own arity, and they are handed to the subcommand
//! when it takes each of them, else the run is refused with the command to
//! type. [`misplaced_filter_word`] refuses a filter whose words hold an
//! option or start with a subcommand, before any capture opens.

use std::ffi::OsString;

/// A command of its own, dispatched before the capture command line is
/// parsed: it shares none of a capture run's flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subcommand {
    /// `sipnab g729`: the G.729 codebook tables.
    G729,
    /// `sipnab fleet`: the inventory of many instances, and a fleet center.
    Fleet,
    /// `sipnab cert`: a certificate for the HTTPS listeners.
    Cert,
    /// `sipnab completions`: a shell completion script.
    Completions,
}

impl Subcommand {
    /// Every subcommand, in the order the help names them.
    pub const ALL: [Self; 4] = [Self::G729, Self::Fleet, Self::Cert, Self::Completions];

    /// The word an operator types for it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::G729 => "g729",
            Self::Fleet => "fleet",
            Self::Cert => "cert",
            Self::Completions => "completions",
        }
    }

    /// The subcommand `word` names, or `None` for any other word.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == word)
    }

    /// The subcommand's own command line, as its parser reads it.
    #[must_use]
    pub fn command(self) -> clap::Command {
        use clap::CommandFactory as _;
        match self {
            Self::G729 => super::g729_args::G729Cli::command(),
            Self::Fleet => super::fleet_args::FleetCli::command(),
            Self::Cert => super::cert_args::CertCli::command(),
            Self::Completions => super::completions_args::CompletionsCli::command(),
        }
    }
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// The capture command line: parse it with [`super::Cli`].
    Capture,
    /// A subcommand, with the arguments its own parser reads after its
    /// name: the leading options first, then the words after the name.
    Subcommand {
        /// Which subcommand.
        which: Subcommand,
        /// Its arguments, without the program name.
        args: Vec<OsString>,
    },
    /// A subcommand with an option before it that the subcommand does not
    /// take: the refusal, naming the command to type.
    Refuse(String),
}

/// Where `argv` (the program name first) goes, read against the capture
/// command line of this build.
#[must_use]
pub fn route(argv: &[OsString]) -> Route {
    use clap::CommandFactory as _;
    route_with(argv, super::Cli::command, Subcommand::command)
}

/// [`route`], with the capture command line and each subcommand's command
/// line given, so a test can drive both. `main` is built only when a
/// subcommand word follows an option.
#[must_use]
pub fn route_with(
    argv: &[OsString],
    main: impl FnOnce() -> clap::Command,
    sub: impl Fn(Subcommand) -> clap::Command,
) -> Route {
    if let Some(which) = argv
        .get(1)
        .and_then(|a| a.to_str())
        .and_then(Subcommand::from_word)
    {
        return Route::Subcommand {
            which,
            args: argv.iter().skip(2).cloned().collect(),
        };
    }
    // No subcommand word anywhere: the capture command line, without
    // building clap's description of it here.
    let any_word = argv
        .iter()
        .skip(2)
        .any(|a| a.to_str().and_then(Subcommand::from_word).is_some());
    if !any_word {
        return Route::Capture;
    }
    let mut main = main();
    main.build();
    let Some((at, options)) = leading_options(argv, &main) else {
        return Route::Capture;
    };
    let Some(which) = argv[at].to_str().and_then(Subcommand::from_word) else {
        return Route::Capture;
    };
    // `--help` and `--version` before the word are the capture command
    // line's own, as they always were.
    if options
        .iter()
        .flat_map(|o| &o.names)
        .any(|(name, _)| is_help_or_version(&main, name))
    {
        return Route::Capture;
    }
    let mut sub_cmd = sub(which);
    sub_cmd.build();
    let refused = options.iter().find_map(|o| {
        o.names
            .iter()
            .find(|(name, arity)| find_arg(&sub_cmd, name).map(arity_of) != Some(*arity))
            .map(|(name, _)| name)
    });
    let rest = &argv[at + 1..];
    match refused {
        None => Route::Subcommand {
            which,
            args: options
                .iter()
                .flat_map(|o| argv[o.tokens.clone()].iter().cloned())
                .chain(rest.iter().cloned())
                .collect(),
        },
        Some(name) => {
            let kept = options
                .iter()
                .filter(|o| {
                    o.names
                        .iter()
                        .all(|(n, a)| find_arg(&sub_cmd, n).map(arity_of) == Some(*a))
                })
                .flat_map(|o| argv[o.tokens.clone()].iter());
            let suggestion = suggest(which, kept.chain(rest.iter()));
            Route::Refuse(format!(
                "`{sub}` is a subcommand, and `{name}` before it is not one of its options: \
                 run `{suggestion}` (options for {sub} go after it)",
                sub = which.name(),
            ))
        }
    }
}

/// An option name as typed, without its dashes' meaning lost: `-x` or
/// `--long`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Name {
    /// `-x`.
    Short(char),
    /// `--long`.
    Long(String),
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Short(c) => write!(f, "-{c}"),
            Self::Long(l) => write!(f, "--{l}"),
        }
    }
}

/// How many words an option reads after its name, as clap reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arity {
    /// No value.
    Flag,
    /// Exactly this many values.
    Exact(usize),
    /// A value only when attached with `=`; otherwise none.
    EqualsOnly,
    /// A number of values clap decides from the words that follow (an
    /// optional value, or one or more): the scan cannot follow it.
    Open,
}

/// One option on the command line: the words it spans and the option
/// names in it (several for a cluster such as `-Nq`).
#[derive(Debug)]
struct LeadingOption {
    /// The indexes in `argv` of its words.
    tokens: std::ops::Range<usize>,
    /// Each option name in it, with its arity on the capture command line.
    names: Vec<(Name, Arity)>,
}

/// The arity of `arg`, read from the built command.
pub(super) fn arity_of(arg: &clap::Arg) -> Arity {
    if !arg.get_action().takes_values() {
        return Arity::Flag;
    }
    let Some(range) = arg.get_num_args() else {
        return Arity::Open;
    };
    let (min, max) = (range.min_values(), range.max_values());
    if min == max && min > 0 {
        Arity::Exact(min)
    } else if min == 0 && max == 1 && arg.is_require_equals_set() {
        Arity::EqualsOnly
    } else {
        Arity::Open
    }
}

/// The argument of `cmd` that `name` names, aliases included.
pub(super) fn find_arg<'c>(cmd: &'c clap::Command, name: &Name) -> Option<&'c clap::Arg> {
    cmd.get_arguments().find(|a| match name {
        Name::Short(c) => {
            a.get_short() == Some(*c)
                || a.get_all_short_aliases()
                    .is_some_and(|aliases| aliases.contains(c))
        }
        Name::Long(l) => {
            a.get_long() == Some(l.as_str())
                || a.get_all_aliases()
                    .is_some_and(|aliases| aliases.contains(&l.as_str()))
        }
    })
}

/// Whether `name` is `cmd`'s help or version option.
fn is_help_or_version(cmd: &clap::Command, name: &Name) -> bool {
    find_arg(cmd, name).is_some_and(|a| {
        matches!(
            a.get_action(),
            clap::ArgAction::Help
                | clap::ArgAction::HelpShort
                | clap::ArgAction::HelpLong
                | clap::ArgAction::Version
        )
    })
}

/// The options before the first word that is not an option or an option's
/// value, read with `main`'s arity, and that word's index. `None` when the
/// scan cannot tell what clap will make of a word: `--`, an unknown option,
/// an option whose number of values depends on what follows, a word that is
/// not UTF-8, or no such word at all.
fn leading_options(argv: &[OsString], main: &clap::Command) -> Option<(usize, Vec<LeadingOption>)> {
    let mut options = Vec::new();
    let mut i = 1;
    while i < argv.len() {
        let word = argv[i].to_str()?;
        let start = i;
        if word == "--" {
            return None;
        }
        let names = if let Some(long) = word.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, _)) => (name, true),
                None => (long, false),
            };
            let name = Name::Long(name.to_string());
            let arity = arity_of(find_arg(main, &name)?);
            i += 1 + match (arity, attached) {
                (Arity::Flag | Arity::EqualsOnly, _) => 0,
                (Arity::Exact(n), true) => n - 1,
                (Arity::Exact(n), false) => n,
                (Arity::Open, true) => 0,
                (Arity::Open, false) => return None,
            };
            vec![(name, arity)]
        } else if let Some(cluster) = word.strip_prefix('-').filter(|c| !c.is_empty()) {
            let mut names = Vec::new();
            let mut extra = 0;
            for (at, c) in cluster.char_indices() {
                let name = Name::Short(c);
                let arity = arity_of(find_arg(main, &name)?);
                names.push((name, arity));
                let attached = &cluster[at + c.len_utf8()..];
                match arity {
                    Arity::Flag => continue,
                    Arity::Exact(n) => {
                        extra = if attached.is_empty() { n } else { n - 1 };
                        break;
                    }
                    Arity::EqualsOnly if attached.starts_with('=') => break,
                    Arity::EqualsOnly => continue,
                    Arity::Open => return None,
                }
            }
            i += 1 + extra;
            names
        } else {
            return Some((i, options));
        };
        options.push(LeadingOption {
            tokens: start..i.min(argv.len()),
            names,
        });
    }
    None
}

/// `sipnab <which> <words>`, with a word that holds a space or a quote put
/// in single quotes, or `sipnab <which> --help` when there are no words.
fn suggest<'a>(which: Subcommand, words: impl Iterator<Item = &'a OsString>) -> String {
    let words: Vec<String> = words.map(|w| quoted(&w.to_string_lossy())).collect();
    if words.is_empty() {
        format!("sipnab {} --help", which.name())
    } else {
        format!("sipnab {} {}", which.name(), words.join(" "))
    }
}

/// `word`, in single quotes when a shell would split or read it.
fn quoted(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%".contains(c))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// The refusal for a capture filter that holds a word sipnab will not hand
/// to libpcap, or `None` for a filter that goes through.
///
/// Refused: a first word that names a subcommand (`g729 status`), and any
/// word that looks like an option, `-` or `--` followed by a letter
/// (`udp -I call.pcap`). A word with a `-` inside it (`portrange 5060-5080`),
/// a lone `-` and a negative number are filter text. A quoted filter is one
/// word, read from its start, so quoting is the way to pass filter text that
/// would otherwise read as an option.
#[must_use]
pub fn misplaced_filter_word(filter: &[String]) -> Option<String> {
    if let Some(which) = filter.first().and_then(|w| Subcommand::from_word(w)) {
        let rest: Vec<OsString> = filter[1..].iter().map(OsString::from).collect();
        return Some(format!(
            "`{sub}` is a subcommand: run `{suggestion}` (options for {sub} go after it)",
            sub = which.name(),
            suggestion = suggest(which, rest.iter()),
        ));
    }
    let at = filter.iter().position(|w| looks_like_option(w))?;
    // The option's name alone, as `given::without_value` leaves it in clap's
    // own errors.
    let word = &filter[at];
    let word = word.split_once('=').map_or(word.as_str(), |(name, _)| name);
    Some(if at == 0 {
        format!(
            "`{word}` is in the capture filter: put options before the filter, or quote the \
             filter if `{word}` is part of it"
        )
    } else {
        format!(
            "`{word}` comes after the capture filter, and sipnab reads every word from the \
             filter on as filter text: put options before the filter, or quote the filter if \
             `{word}` is part of it"
        )
    })
}

/// Whether `word` reads as an option: `-` or `--`, then an ASCII letter.
fn looks_like_option(word: &str) -> bool {
    let rest = word.strip_prefix("--").or_else(|| word.strip_prefix('-'));
    rest.and_then(|r| r.chars().next())
        .is_some_and(|c| c.is_ascii_alphabetic())
}

/// The text of clap's tip "to pass '--x' as a value, use '-- --x'".
const TRAILING_VALUE_TIP: &str = "as a value, use '";

/// clap's error for `err`, without clap's tip "to pass '--x' as a value,
/// use '-- --x'": on this command line the words after `--` are the capture
/// filter, and [`misplaced_filter_word`] refuses an option there. Every
/// other part of the error, the "a similar argument exists" tip included,
/// is kept.
#[must_use]
pub fn without_trailing_value_tip(mut err: clap::Error) -> clap::Error {
    use clap::error::{ContextKind, ContextValue};
    let Some(ContextValue::StyledStrs(tips)) = err.get(ContextKind::Suggested) else {
        return err;
    };
    let kept: Vec<_> = tips
        .iter()
        .filter(|t| !t.to_string().contains(TRAILING_VALUE_TIP))
        .cloned()
        .collect();
    if kept.len() == tips.len() {
        return err;
    }
    if kept.is_empty() {
        err.remove(ContextKind::Suggested);
    } else {
        err.insert(ContextKind::Suggested, ContextValue::StyledStrs(kept));
    }
    err
}

#[cfg(test)]
mod tests;
