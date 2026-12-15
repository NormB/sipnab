// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The notice that capturing calls is regulated, and the page it links.
//!
//! - The home page carries the notice between the hero and the system map,
//!   as a `role="note"` element with a heading that names it. It says what
//!   the reader has to know (consent, notice, authorization, crimes, who is
//!   responsible) and links `docs/recording-law.md`.
//! - The three pages that introduce call audio (the vCon export, SRTP
//!   decryption and the WAV export) link the page from that section.
//! - `docs/recording-law.md` states its review date, lists what it does not
//!   cover, and says what sipnab does about it. Every row of a law table
//!   names its source by an `https://` link, and the page does not tell a
//!   reader that anything is legal or safe.

use std::path::Path;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// The page of laws, its source in `docs/`.
const PAGE: &str = "docs/recording-law.md";
/// The home page's link to that page.
const HOME_LINK: &str = "get_url(path='@/docs/recording-law.md')";
/// The notice's opening tag on the home page.
const NOTICE: &str =
    "<aside class=\"legal-note\" role=\"note\" aria-labelledby=\"legal-note-title\">";
/// The heading that names the notice.
const NOTICE_TITLE: &str = "<h2 class=\"legal-note-title\" id=\"legal-note-title\">";
/// What the notice has to say, each as a word or phrase of its text.
const NOTICE_TERMS: [&str; 9] = [
    "regulated",
    "consent of one party or of every party",
    "notice",
    "authorization",
    "crimes",
    "Whoever runs sipnab is responsible",
    "lawful",
    "before they start",
    "not legal advice",
];
/// The pages that introduce call audio, and the heading each links from.
const INTRODUCTIONS: [(&str, &str); 3] = [
    ("docs/vcon.md", "## Before you start"),
    ("docs/tls-capture.md", "## Media as well as signaling"),
    (
        "docs/cli-reference.md",
        "### One call's audio as a WAV file",
    ),
];
/// The headings the page must carry.
const PAGE_HEADINGS: [&str; 4] = [
    "## What this page is, and what it is not",
    "## Questions to answer before you capture",
    "## Not covered here",
    "## What sipnab does about it, and what it does not",
];
/// The pages the last section sends a reader to: redaction, retention,
/// access control and the sandbox.
const SIPNAB_LINKS: [&str; 7] = [
    "](cli-reference.md#output)",
    "](config-reference.md#audio-retention-budget)",
    "](vcon.md#stop-writing-call-content-partway-through-a-run)",
    "](auth.md#use-a-token)",
    "](mtls.md)",
    "](least-privilege.md)",
    "](confine.md)",
];
/// Words that would turn a statement of what a text requires into advice.
const ADVICE: [&str; 6] = [
    "is legal to",
    "it is legal",
    "is safe",
    "safe to",
    "you may record",
    "you can record",
];

fn read(rel: &str) -> Result<String, TestError> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()).into())
}

/// `html` without its tags.
fn strip_tags(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// What is wrong with the home page's notice.
fn home_findings(home: &str) -> Vec<String> {
    let Some(start) = home.find(NOTICE) else {
        return vec!["the home page has no role=\"note\" notice".to_owned()];
    };
    let body = &home[start..];
    let raw = &body[..body.find("</aside>").unwrap_or(body.len())];
    let text = strip_tags(raw);
    let mut found = Vec::new();
    let hero_end = home
        .find("<section class=\"hero\">")
        .and_then(|hero| home[hero..].find("</section>").map(|end| hero + end));
    let map = home.find("<section class=\"sysmap-section\"");
    if !matches!((hero_end, map), (Some(hero), Some(map)) if hero < start && start < map) {
        found.push("the notice is not between the hero and the system map".to_owned());
    }
    if !raw.contains(NOTICE_TITLE) {
        found.push("the notice has no heading with the id its aria-labelledby names".to_owned());
    }
    if !raw.contains(HOME_LINK) {
        found.push(format!("the notice does not link {HOME_LINK}"));
    }
    if raw.contains("<script") {
        found.push("the notice carries a script".to_owned());
    }
    for term in NOTICE_TERMS {
        if !text.contains(term) {
            found.push(format!("the notice does not say {term:?}"));
        }
    }
    found
}

/// The text under `heading`, up to the next heading of its level or higher.
fn section<'a>(text: &'a str, heading: &str) -> Option<&'a str> {
    let level = heading.chars().take_while(|c| *c == '#').count();
    let at = text.match_indices(heading).map(|(at, _)| at).find(|at| {
        (*at == 0 || text[..*at].ends_with('\n')) && text[at + heading.len()..].starts_with('\n')
    })?;
    let body = &text[at + heading.len()..];
    let end = body
        .match_indices("\n#")
        .map(|(at, _)| at)
        .find(|at| {
            let hashes = body[at + 1..].chars().take_while(|c| *c == '#').count();
            hashes <= level && body[at + 1 + hashes..].starts_with(' ')
        })
        .unwrap_or(body.len());
    Some(&body[..end])
}

/// The cells of a Markdown table row, trimmed.
fn cells(line: &str) -> Vec<&str> {
    line.trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .split('|')
        .map(str::trim)
        .collect()
}

/// What is wrong with the page of laws.
fn page_findings(page: &str) -> Vec<String> {
    let mut found = Vec::new();
    let reviewed = page
        .lines()
        .find_map(|l| l.strip_prefix("Last reviewed: "))
        .map(|rest| rest.trim_end_matches('.'));
    match reviewed {
        None => found.push("the page has no `Last reviewed: ` line".to_owned()),
        Some(date) => {
            let parts: Vec<&str> = date.split(' ').collect();
            let dated = parts.len() == 3
                && parts[1]
                    .strip_suffix(',')
                    .and_then(|d| d.parse::<u8>().ok())
                    .is_some_and(|d| (1..=31).contains(&d))
                && parts[2].parse::<u16>().is_ok_and(|y| y >= 2026);
            if !dated {
                found.push(format!("the review date {date:?} is not month, day, year"));
            }
        }
    }
    for heading in PAGE_HEADINGS {
        if section(page, heading).is_none() {
            found.push(format!("the page has no section {heading:?}"));
        }
    }
    let lower = page.to_lowercase();
    for word in ADVICE {
        if lower.contains(word) {
            found.push(format!("the page says {word:?}"));
        }
    }
    if !page.contains("It is not legal advice.") {
        found.push("the page does not say it is not legal advice".to_owned());
    }
    // A law table is one whose header ends in a Source column.
    let mut in_law_table = false;
    let mut rows = 0;
    for line in page.lines() {
        if !line.trim_start().starts_with('|') {
            in_law_table = false;
            continue;
        }
        let row = cells(line);
        if row.last() == Some(&"Source") {
            in_law_table = true;
            continue;
        }
        if !in_law_table || row.iter().all(|c| c.chars().all(|ch| ch == '-')) {
            continue;
        }
        rows += 1;
        let law = row.first().copied().unwrap_or_default();
        if row.len() != 3 {
            found.push(format!("the row {law:?} does not have three cells"));
            continue;
        }
        if !row[2].contains("](https://") {
            found.push(format!("the row {law:?} names no https source"));
        }
        if row[1].is_empty() || law.is_empty() {
            found.push(format!("the row {law:?} has an empty cell"));
        }
    }
    if rows == 0 {
        found.push("the page has no law table".to_owned());
    }
    if page.contains("](http://") {
        found.push("the page links a source over http".to_owned());
    }
    match section(page, "## What sipnab does about it, and what it does not") {
        None => {}
        Some(body) => {
            if !body.contains("no consent mechanism") {
                found.push("the page does not say sipnab has no consent mechanism".to_owned());
            }
            for link in SIPNAB_LINKS {
                if !body.contains(link) {
                    found.push(format!("the sipnab section does not link {link}"));
                }
            }
        }
    }
    found
}

/// The pages of [`INTRODUCTIONS`] whose section does not link the page.
fn introduction_findings(read_page: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut found = Vec::new();
    for (path, heading) in INTRODUCTIONS {
        let Some(text) = read_page(path) else {
            found.push(format!("{path} cannot be read"));
            continue;
        };
        match section(&text, heading) {
            None => found.push(format!("{path} has no section {heading:?}")),
            Some(body) if !body.contains("](recording-law.md)") => {
                found.push(format!(
                    "{path}, {heading:?}, does not link recording-law.md"
                ));
            }
            Some(_) => {}
        }
    }
    found
}

#[test]
fn the_home_page_carries_the_notice_and_links_the_page() -> Result<(), TestError> {
    let found = home_findings(&read("website/templates/index.html")?);
    assert!(found.is_empty(), "the home page's notice: {found:#?}");
    Ok(())
}

#[test]
fn the_pages_that_introduce_call_audio_link_the_page() {
    let found = introduction_findings(&|path| read(path).ok());
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn the_page_names_a_source_for_every_law_and_gives_no_advice() -> Result<(), TestError> {
    let found = page_findings(&read(PAGE)?);
    assert!(found.is_empty(), "{PAGE}: {found:#?}");
    Ok(())
}

// ---- The checks themselves, on made-up pages ----

const HOME: &str = concat!(
    "<section class=\"hero\">\n<h1>t</h1>\n</section>\n",
    "<aside class=\"legal-note\" role=\"note\" aria-labelledby=\"legal-note-title\">\n",
    "<h2 class=\"legal-note-title\" id=\"legal-note-title\">Check the law</h2>\n",
    "<p>Capturing calls is regulated. It needs the consent of one party or of every party, ",
    "a notice, or a legal authorization, and some uses are crimes. ",
    "Whoever runs sipnab is responsible for determining that their capture is lawful ",
    "before they start. <a href=\"{{ get_url(path='@/docs/recording-law.md') }}\">Laws</a>. ",
    "It is not legal advice.</p>\n</aside>\n",
    "<section class=\"sysmap-section\">\n</section>\n"
);

const LAWS: &str = "\
# Laws

It is not legal advice.

Last reviewed: December 14, 2026.

## What this page is, and what it is not

Pointers.

## Questions to answer before you capture

- Whose calls?

## Somewhere

| Law and section | What the text requires | Source |
|---|---|---|
| Act 1, s 2 | No person may intercept. | [example.gov](https://example.gov/act1) |

## Not covered here

- Elsewhere.

## What sipnab does about it, and what it does not

It has no consent mechanism.
[a](cli-reference.md#output) [b](config-reference.md#audio-retention-budget)
[c](vcon.md#stop-writing-call-content-partway-through-a-run) [d](auth.md#use-a-token)
[e](mtls.md) [f](least-privilege.md) [g](confine.md)
";

#[test]
fn a_complete_notice_and_page_have_no_findings() {
    assert_eq!(
        home_findings(HOME),
        Vec::<String>::new(),
        "the well-formed home page fixture has findings"
    );
    assert_eq!(
        page_findings(LAWS),
        Vec::<String>::new(),
        "the well-formed page of laws fixture has findings"
    );
}

#[test]
fn a_home_page_without_the_notice_is_found() {
    let home = HOME.replace("role=\"note\"", "role=\"region\"");
    assert_eq!(
        home_findings(&home),
        ["the home page has no role=\"note\" notice"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_notice_below_the_system_map_is_found() {
    let (top, rest) = HOME.split_once("<aside").unwrap_or_default();
    let (aside, map) = rest
        .split_once("<section class=\"sysmap-section\">")
        .unwrap_or_default();
    let home = format!("{top}<section class=\"sysmap-section\">{map}<aside{aside}");
    assert_eq!(
        home_findings(&home),
        ["the notice is not between the hero and the system map"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_notice_that_does_not_link_the_page_is_found() {
    let home = HOME.replace("@/docs/recording-law.md", "@/docs/install.md");
    assert_eq!(
        home_findings(&home),
        [format!("the notice does not link {HOME_LINK}")],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_notice_that_drops_who_is_responsible_is_found() {
    let home = HOME.replace(
        "Whoever runs sipnab is responsible",
        "Somebody is responsible",
    );
    assert_eq!(
        home_findings(&home),
        ["the notice does not say \"Whoever runs sipnab is responsible\""],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_notice_whose_heading_lost_its_id_is_found() {
    let home = HOME.replace(" id=\"legal-note-title\">Check", ">Check");
    assert_eq!(
        home_findings(&home),
        ["the notice has no heading with the id its aria-labelledby names"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_law_row_without_a_source_link_is_found() {
    let page = LAWS.replace("[example.gov](https://example.gov/act1)", "example.gov");
    assert_eq!(
        page_findings(&page),
        ["the row \"Act 1, s 2\" names no https source"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_page_without_a_review_date_is_found() {
    let page = LAWS.replace("Last reviewed: December 14, 2026.", "Reviewed lately.");
    assert_eq!(
        page_findings(&page),
        ["the page has no `Last reviewed: ` line"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_page_that_gives_advice_is_found() {
    let page = LAWS.replace("No person may intercept.", "It is legal to record here.");
    assert_eq!(
        page_findings(&page),
        [
            "the page says \"is legal to\"",
            "the page says \"it is legal\""
        ],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_page_without_its_not_covered_list_is_found() {
    let page = LAWS.replace("## Not covered here", "## More");
    assert_eq!(
        page_findings(&page),
        ["the page has no section \"## Not covered here\""],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_sipnab_section_that_drops_the_sandbox_page_is_found() {
    let page = LAWS.replace(" [g](confine.md)", "");
    assert_eq!(
        page_findings(&page),
        ["the sipnab section does not link ](confine.md)"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn an_introduction_that_links_from_another_section_is_found() {
    let pages = |path: &str| {
        let heading = INTRODUCTIONS
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, h)| *h)?;
        Some(if path == "docs/vcon.md" {
            format!("# T\n\n{heading}\n\nText.\n\n## Later\n\n[l](recording-law.md)\n")
        } else {
            format!("# T\n\n{heading}\n\n[l](recording-law.md)\n")
        })
    };
    assert_eq!(
        introduction_findings(&pages),
        ["docs/vcon.md, \"## Before you start\", does not link recording-law.md"],
        "the fixture carries one fault, and it is the one finding"
    );
}
