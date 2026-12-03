// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Finds every statement of how many MCP tools sipnab has, in any text.
//!
//! `docs/mcp-deploy.md` said "all ten bundles, 76 tools" from 0.5.2xx on, and
//! stayed that way while four more tools were registered. The gate of the time
//! read four named files for three phrasings ("N MCP tools", "N Model Context
//! Protocol tools", "N tools ("), so a fifth file, or a sixth phrasing, was
//! never read. This module finds a count by its shape instead of by its file
//! or its exact words, so the gate in `docs_drift_test` can read every tracked
//! text file.
//!
//! Three kinds of count are found:
//!
//! - a total: a number, then at most three words, then `tools`
//!   ("80 tools", "80 MCP tools", "all ten bundles, 76 tools"). A number below
//!   [`TOTAL_FLOOR`] is a subset ("the two tools", "7 of the 11 registered
//!   tools"), never the whole surface, and is not a claim;
//! - the read-only part: "67 only read", "67 are read-only",
//!   "Sixty-seven of the 80 tools are `readOnlyHint: true`". Most tools only
//!   read, so the same floor applies: "All three only read" is about three
//!   rtpengine commands;
//! - the write part: "the 13 that write", "Thirteen write a file",
//!   "the thirteen that are not", "These thirteen are not".
//!
//! A number may be digits or English words up to ninety-nine, may be in bold,
//! and the words after it may wrap onto the next line.
//!
//! Consumers include it with `#[path = "support/tool_counts.rs"] mod
//! tool_counts;`. It lives under `tests/` so cargo does not build it as its
//! own test binary.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::bytes::{Regex, RegexBuilder};

/// The smallest number read as a total or a read-only count. The surface has
/// held more than this since 0.4; a smaller number counts a subset.
pub const TOTAL_FLOOR: usize = 20;

/// What a stated count claims to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The whole tool surface: "80 tools", "80 MCP tools".
    Total,
    /// The tools marked `readOnlyHint: true`: "67 only read".
    ReadOnly,
    /// The tools marked `readOnlyHint: false`: "the 13 that write".
    Write,
}

/// One stated count found in a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// What the count counts.
    pub kind: Kind,
    /// The number stated.
    pub value: usize,
    /// The 1-based line the number is on.
    pub line: usize,
    /// The byte offset of the number in the text.
    pub offset: usize,
    /// The matched words, from the number on, for the failure message.
    pub text: String,
}

/// The counts the registry holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Surface {
    /// Every registered tool.
    pub total: usize,
    /// Tools marked `readOnlyHint: true`.
    pub read_only: usize,
    /// Tools marked `readOnlyHint: false`.
    pub write: usize,
}

const UNITS: [&str; 9] = [
    "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
];
const TEENS: [&str; 10] = [
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
];
const TENS: [&str; 8] = [
    "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
];

/// The value of a count written as digits or as English words up to 99.
#[must_use]
pub fn number_value(word: &str) -> Option<usize> {
    if !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()) {
        return word.parse().ok();
    }
    let word = word.to_ascii_lowercase();
    let index = |list: &[&str], w: &str| list.iter().position(|x| *x == w);
    match word.split_once('-') {
        Some((tens, unit)) => {
            let t = index(&TENS, tens)?;
            let u = index(&UNITS, unit)?;
            Some((t + 2) * 10 + u + 1)
        }
        None => index(&UNITS, &word)
            .map(|u| u + 1)
            .or_else(|| index(&TEENS, &word).map(|t| t + 10))
            .or_else(|| index(&TENS, &word).map(|t| (t + 2) * 10)),
    }
}

/// The regular-expression alternation for one number, digits or words.
fn number_pattern() -> String {
    let tens = TENS.join("|");
    let units = UNITS.join("|");
    let teens = TEENS.join("|");
    format!(r"\d+|(?:{tens})(?:-(?:{units}))?|{teens}|{units}")
}

/// The three finders, each with the number in group `n` (or `m`).
///
/// Byte patterns with Unicode off: every word they match is ASCII, and the
/// gate runs them over about 18 MB of tracked text in a debug build. With
/// Unicode classes and Unicode case folding the same scan took 91 s.
///
/// A pattern that fails to compile reports the same error on every call.
fn finders() -> Result<&'static [(Kind, Regex)], regex::Error> {
    static FINDERS: OnceLock<Result<Vec<(Kind, Regex)>, regex::Error>> = OnceLock::new();
    FINDERS
        .get_or_init(|| {
            let num = number_pattern();
            // Not after a word character or a dot, so the 130 of `0.5.130` and
            // the 5 of `mp3` are not numbers; bold markers may wrap the number.
            let pre = r"(?:^|[^\w.])\*{0,2}";
            let post = r"\*{0,2}";
            let build = |kind, body: String| {
                RegexBuilder::new(&body)
                    .unicode(false)
                    .case_insensitive(true)
                    .build()
                    .map(|re| (kind, re))
            };
            Ok(vec![
                build(
                    Kind::Total,
                    format!(r"{pre}(?P<n>{num}){post}(?:\s+[a-z-]+){{0,3}}\s+tools\b"),
                )?,
                build(
                    Kind::ReadOnly,
                    format!(
                        r"{pre}(?P<n>{num}){post}\s+(?:of\s+the\s+\S+\s+tools\s+)?(?:only\s+read\b|are\s+read-only\b|are\s+`readOnlyHint:\s+true`)"
                    ),
                )?,
                build(
                    Kind::Write,
                    format!(
                        r"(?:{pre}(?P<n>{num}){post}\s+(?:that\s+write\b|write\s+a\s+file\b|that\s+are\s+not\b)|\bthese\s+(?P<m>{num})\s+are\s+not\b)"
                    ),
                )?,
            ])
        })
        .as_ref()
        .map(Vec::as_slice)
        .map_err(Clone::clone)
}

/// Every count of the tool surface stated in `text`, in the order of their
/// numbers.
///
/// # Errors
///
/// When a finder's pattern does not compile.
pub fn claims(text: &str) -> Result<Vec<Claim>, regex::Error> {
    let mut found = Vec::new();
    for (kind, re) in finders()? {
        for caps in re.captures_iter(text.as_bytes()) {
            let Some(n) = caps.name("n").or_else(|| caps.name("m")) else {
                continue;
            };
            // The number is ASCII, so its bounds are character bounds.
            let Some(value) = number_value(&text[n.start()..n.end()]) else {
                continue;
            };
            if *kind != Kind::Write && value < TOTAL_FLOOR {
                continue;
            }
            let end = caps.get(0).map_or(n.end(), |m| m.end());
            found.push(Claim {
                kind: *kind,
                value,
                line: text[..n.start()].matches('\n').count() + 1,
                offset: n.start(),
                text: text[n.start()..end].to_string(),
            });
        }
    }
    found.sort_by_key(|c| c.offset);
    Ok(found)
}

/// The claims in `text` that disagree with `surface` and are not inside an
/// occurrence of one of the `excused` phrases.
///
/// # Errors
///
/// When a finder's pattern does not compile.
pub fn wrong_claims(
    text: &str,
    surface: Surface,
    excused: &[&str],
) -> Result<Vec<Claim>, regex::Error> {
    let covered: Vec<(usize, usize)> = excused
        .iter()
        .flat_map(|p| text.match_indices(p).map(|(s, m)| (s, s + m.len())))
        .collect();
    Ok(claims(text)?
        .into_iter()
        .filter(|c| {
            let want = match c.kind {
                Kind::Total => surface.total,
                Kind::ReadOnly => surface.read_only,
                Kind::Write => surface.write,
            };
            c.value != want && !covered.iter().any(|(s, e)| (*s..*e).contains(&c.offset))
        })
        .collect())
}

/// One row of a "Tools listed" table whose number disagrees with the bundles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrongRow {
    /// The 1-based line of the row.
    pub line: usize,
    /// The selection, as the first cell writes it.
    pub selection: String,
    /// The number the row states; 0 when the cell holds no number.
    pub stated: usize,
    /// The number the bundles give, or `None` for a selection naming
    /// something that is neither a bundle nor a tool.
    pub expected: Option<usize>,
}

/// The header of a table of `--mcp-tools` selections and what each lists.
pub const LISTED_HEADER: &str = "| `--mcp-tools` | Tools listed |";

/// How many tools a `--mcp-tools` selection loads: `not given` and `full`
/// load every bundle, a bundle name its tools, a tool name itself.
#[must_use]
pub fn selection_size(selection: &str, bundles: &[(&str, &[&str])]) -> Option<usize> {
    let every = || bundles.iter().flat_map(|(_, tools)| tools.iter().copied());
    if selection.trim() == "not given" {
        return Some(every().collect::<BTreeSet<_>>().len());
    }
    let names = selection.replace('`', "");
    let mut loaded = BTreeSet::new();
    for name in names.split(',').map(str::trim) {
        if name == "full" {
            loaded.extend(every());
        } else if let Some((_, tools)) = bundles.iter().find(|(b, _)| *b == name) {
            loaded.extend(tools.iter().copied());
        } else if every().any(|t| t == name) {
            loaded.insert(name);
        } else {
            return None;
        }
    }
    Some(loaded.len())
}

/// The rows of every [`LISTED_HEADER`] table in `text` whose number is not
/// what `bundles` loads, and how many such tables there were. A table ends at
/// the first line that does not start with `|`.
#[must_use]
pub fn wrong_listed_rows(text: &str, bundles: &[(&str, &[&str])]) -> (usize, Vec<WrongRow>) {
    let lines: Vec<&str> = text.lines().collect();
    let mut tables = 0;
    let mut wrong = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() != LISTED_HEADER {
            i += 1;
            continue;
        }
        tables += 1;
        i += 1;
        while i < lines.len() && lines[i].trim_start().starts_with('|') {
            let cells: Vec<&str> = lines[i].split('|').map(str::trim).collect();
            let is_rule = cells
                .iter()
                .all(|c| c.chars().all(|ch| ch == '-' || ch == ':'));
            if !is_rule && cells.len() >= 3 {
                let selection = cells[1];
                let stated = number_value(cells[2]);
                let expected = selection_size(selection, bundles);
                if stated.is_none() || stated != expected {
                    wrong.push(WrongRow {
                        line: i + 1,
                        selection: selection.to_string(),
                        stated: stated.unwrap_or(0),
                        expected,
                    });
                }
            }
            i += 1;
        }
    }
    (tables, wrong)
}
