// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The notice that capturing calls is regulated, and the page it links.
//!
//! - The home page carries the notice first in its content, above the hero,
//!   as a `role="note"` element with a heading that names it and a label
//!   that is text. It says what the reader has to know (consent, notice,
//!   authorization, crimes, who is responsible) and links
//!   `docs/recording-law.md`. `e2e/tests/recording-law.spec.js` holds it to
//!   the first screen in a browser.
//! - Every page of the site carries one line of it, from the base template,
//!   and the navigation bar links the page of laws.
//! - The README carries it under its description, as a GitHub alert.
//! - Every docs page that tells a reader to keep, write, decrypt or forward
//!   call audio or call content opens with the same callout: [`CALLOUT_PAGES`]
//!   lists them, and a page whose commands name one of [`CONTENT_FLAGS`]
//!   has to be on that list.
//! - The sections that introduce call audio (the vCon export, SRTP
//!   decryption and the WAV export among them) link the page.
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
/// The label that marks the notice as a warning in words, not by color.
const NOTICE_LABEL: &str = "<p class=\"legal-note-label\">";
/// What the notice has to say, each as a word or phrase of its text.
const NOTICE_TERMS: [&str; 11] = [
    "Important",
    "Check the law before you capture calls",
    "regulated",
    "consent of one party or of every party",
    "notice",
    "authorization",
    "crimes",
    "You are responsible for determining",
    "lawful",
    "before you start",
    "It is not legal advice.",
];
/// The pages that introduce call audio, and the heading each links from.
const INTRODUCTIONS: [(&str, &str); 10] = [
    ("docs/vcon.md", "## Before you start"),
    ("docs/tls-capture.md", "## Media as well as signaling"),
    ("docs/cli-examples.md", "### One call's audio as a WAV file"),
    ("docs/cli-examples.md", "### Export call audio as WAV"),
    (
        "docs/cli-examples.md",
        "### One stream of a call as a WAV file",
    ),
    ("docs/cli-reference.md", "## RTP"),
    ("docs/cli-reference.md", "## TLS / decryption"),
    ("docs/cli-reference.md", "## vCon forwarder"),
    ("docs/cli-reference.md", "## vCon fetcher"),
    ("docs/cli-reference.md", "## vCon audio fetch"),
];

/// The site's base template, which every page extends.
const BASE: &str = "website/templates/base.html";
/// The one line every page carries: its opening tag in the base template.
const STRIP: &str = "<aside class=\"law-strip\" role=\"note\" aria-label=\"Recording law notice\">";
/// What the strip says, as its text without tags.
const STRIP_TEXT: &str = "Important: Capturing or recording calls is regulated. You are \
     responsible for determining that yours is lawful: Recording law by jurisdiction.";
/// The navigation bar's link to the page of laws. Its address and its active
/// state come from the page itself, which [`NAV_PAGE`] looks up.
const NAV_LINK: &str = "<a href=\"{{ law.permalink }}\" {% if current_path is defined and \
     current_path == law.path %}class=\"active\" aria-current=\"page\"{% endif %}>Recording law</a>";
/// The lookup the navigation link reads.
const NAV_PAGE: &str = "{% set law = get_page(path=\"docs/recording-law.md\") %}";

/// The callout, as a docs page in `docs/` carries it directly under its
/// title. `scripts/build-site-pages.py` holds the same text as `LAW_CALLOUT`
/// and puts the site's shortcode in its place.
const CALLOUT: &str = "\
> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.
";
/// The site's one template of the callout.
const SHORTCODE: &str = "website/templates/shortcodes/recording_law_callout.html";
/// The call a generated site page carries where its source has [`CALLOUT`].
const SHORTCODE_CALL: &str = "{{ recording_law_callout() }}";
/// What the callout says on the site, as the shortcode's text without tags.
const CALLOUT_TEXT: &str = "Important: Check the law before you capture calls. The law \
     regulates capturing or recording calls. You are responsible for determining that yours is \
     lawful before you start: Recording law by jurisdiction. It is not legal advice.";

/// Every page in `docs/` that tells a reader to keep, write, decrypt or
/// forward call audio or call content, and the two a first run starts from.
const CALLOUT_PAGES: [&str; 46] = [
    // Where a reader starts, and the terminal UI, which keeps the audio of
    // the calls it shows, plays it and saves it.
    "install.md",
    "tasks.md",
    "tui-walkthrough.md",
    "keybindings.md",
    "run-as-a-service.md",
    // The references that hold every such flag and key.
    "cli-examples.md",
    "cli-reference.md",
    "config-reference.md",
    "output-formats.md",
    "examples.md",
    "recipes-calls.md",
    "recipes-audio.md",
    "recipes-capture.md",
    "recipes-tls.md",
    "recipes-collect.md",
    "recipes-security.md",
    "recipes-share.md",
    "recipes-agents.md",
    "troubleshooting.md",
    "troubleshoot-sipnab.md",
    // Audio: the WAV export, retention and the decoder.
    "call-quality.md",
    "g729.md",
    "mcp-tools-media.md",
    "api-routes-calls.md",
    "api-routes-counts.md",
    "api-routes-server.md",
    "rest-api.md",
    "web-console.md",
    // Decryption.
    "tls-capture.md",
    "uprobe-walkthrough.md",
    "mcp-tools-tls.md",
    // vCon export, recording and delivery to a store.
    "vcon.md",
    "vcon-read.md",
    "vcon-rules.md",
    "vcon-sign-encrypt.md",
    "vcon-deliver.md",
    "vcon-analyze.md",
    "vcon-sipnab.md",
    "vcon-store.md",
    "vcon-server-store.md",
    "vcon-server.md",
    "vcon-harness.md",
    "mcp-tools-vcon.md",
    // A capture written to a file, call audio included.
    "asterisk-sipnab.md",
    "freeswitch-sipnab.md",
    "confine.md",
];
/// What a command or a setting carries when its run keeps, writes, decrypts
/// or forwards call audio or call content: the flags and keys the run-time
/// notice answers to (`src/app/recording_law.rs`). Each is matched in fenced
/// code, at a word boundary.
const CONTENT_FLAGS: [&str; 16] = [
    "--export-audio",
    "--retain-audio",
    "--keylog",
    "--keylog-fd",
    "--dtls-keylog",
    "--srtp-keys",
    "--uprobe-tls",
    "--tls-key",
    "--mcp-allow-tls-capture",
    "--vcon-forward",
    "--vcon-fetch",
    "--vcon-audio-fetch",
    "audio = \"inline\"",
    "audio = \"url\"",
    "live_audio = true",
    "-O",
];
/// Pages whose fenced code names one of [`CONTENT_FLAGS`] and that turn
/// nothing on, each with why.
const NO_CALLOUT: [(&str, &str); 6] = [
    (
        "fleet-center.md",
        "its `--tls-key` is the listener key of `sipnab fleet`, another command's flag",
    ),
    (
        "fleet-calls.md",
        "its `--tls-key` is the listener key of `sipnab fleet`, another command's flag",
    ),
    (
        "fleet-history.md",
        "its `--tls-key` is the listener key of `sipnab fleet`, another command's flag",
    ),
    (
        "fleet-store.md",
        "its `--tls-key` is the listener key of `sipnab fleet`, another command's flag",
    ),
    (
        "mtls.md",
        "its `--tls-key` is the listener key of `sipnab fleet`, another command's flag",
    ),
    (
        "least-privilege.md",
        "it quotes the refusal `--vcon-fetch` prints when it cannot write as the user it drops to",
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
    "](vcon-deliver.md#stop-writing-call-content-partway-through-a-run)",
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
    // First in the page content: above the hero, and so above everything
    // the hero is above.
    if !home
        .find("<section class=\"hero\">")
        .is_some_and(|hero| start < hero)
    {
        found.push("the notice is not above the hero".to_owned());
    }
    if !raw.contains(NOTICE_LABEL) {
        found.push("the notice has no label that says it is a warning in words".to_owned());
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
    if raw.contains("<button") {
        found.push("the notice carries a button, and it is not to be dismissed".to_owned());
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

/// `text` with every run of whitespace as one space, trimmed.
fn one_spaced(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `html` without its Tera comments (`{# ... #}`, `{#- ... -#}`).
fn without_tera_comments(html: &str) -> String {
    let mut out = String::new();
    let mut rest = html;
    while let Some(open) = rest.find("{#") {
        out.push_str(&rest[..open]);
        rest = rest[open..]
            .find("#}")
            .map_or("", |end| &rest[open + end + 2..]);
    }
    out.push_str(rest);
    out
}

/// What is wrong with the base template's strip and its link in the
/// navigation bar.
fn base_findings(base: &str) -> Vec<String> {
    let base = without_tera_comments(base);
    let mut found = Vec::new();
    match base.matches(STRIP).count() {
        1 => {}
        0 => return vec!["the base template has no recording-law strip".to_owned()],
        n => found.push(format!("the base template carries the strip {n} times")),
    }
    let start = base.find(STRIP).unwrap_or_default();
    let before = &base[..start];
    // Outside every block: a page that fills a block cannot leave it out.
    if before.matches("{% block ").count() != before.matches("{% endblock").count() {
        found.push("the strip is inside a block a page can replace".to_owned());
    }
    let main = before.rfind("<main id=\"main\">");
    let nav_end = before.find("{% endblock nav %}");
    let content = base.find("{% block content %}");
    if !matches!((nav_end, main, content), (Some(nav), Some(main), Some(content))
        if nav < main && start < content && one_spaced(&before[main..]) == "<main id=\"main\">")
    {
        found.push(
            "the strip is not the first thing in <main>, under the navigation bar".to_owned(),
        );
    }
    let body = &base[start..];
    let raw = &body[..body.find("</aside>").unwrap_or(body.len())];
    if one_spaced(&strip_tags(raw)) != STRIP_TEXT {
        found.push(format!(
            "the strip says {:?}, not {STRIP_TEXT:?}",
            one_spaced(&strip_tags(raw))
        ));
    }
    if !raw.contains(&format!(
        "<a href=\"{{{{ {HOME_LINK} }}}}\">Recording law by jurisdiction</a>"
    )) {
        found.push(format!("the strip does not link {HOME_LINK}"));
    }
    if raw.contains("<script") || raw.contains("<button") {
        found.push("the strip carries a script or a button".to_owned());
    }
    // The link in the bar itself: among the bar's own links, after the Docs
    // menu's last entry, and so not an entry of that menu.
    let nav = nav_end.map_or("", |end| &base[..end]);
    let bar = nav
        .split_once("id=\"nav-links\">")
        .and_then(|(_, links)| links.split_once("class=\"nav-drop-all\""))
        .map_or("", |(_, bar)| bar);
    if !bar.contains(NAV_LINK) || !bar.contains(NAV_PAGE) {
        found.push(
            "the navigation bar has no \"Recording law\" link beside the Docs menu".to_owned(),
        );
    }
    found
}

/// The templates that do not take their page from the base template.
///
/// `templates` is every file directly in `website/templates/`, by name, with
/// its text. `base.html` is the base and `macros.html` holds macros alone.
fn templates_outside_the_base(templates: &[(String, String)]) -> Vec<String> {
    templates
        .iter()
        .filter(|(name, _)| name != "base.html" && name != "macros.html")
        .filter(|(_, text)| {
            !text.starts_with("{% extends \"base.html\" %}") || text.contains("<main")
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// What is wrong with the README's notice.
fn readme_findings(readme: &str) -> Vec<String> {
    let want = CALLOUT.replace("](recording-law.md)", "](docs/recording-law.md)");
    let Some(at) = readme.find(&want) else {
        return vec!["the README does not carry the callout, word for word".to_owned()];
    };
    let mut found = Vec::new();
    let before = &readme[..at];
    if !before.ends_with("\n\n") || !readme[at + want.len()..].starts_with('\n') {
        found.push("the README's callout is not a block of its own".to_owned());
    }
    // Under the title and the description, above the picture and every
    // section: the first screen on GitHub and on crates.io.
    if before.contains("\n## ") || before.contains("![sipnab interactive TUI") {
        found.push("the README's callout is below its first screen".to_owned());
    }
    if !before.contains("**Read a SIP call and see why it failed.**") {
        found.push("the README's callout is above its description".to_owned());
    }
    found
}

/// Whether `page`, a docs page's text, opens with the callout directly under
/// its title.
fn opens_with_the_callout(page: &str) -> bool {
    page.split_once('\n').is_some_and(|(title, rest)| {
        title.starts_with("# ") && {
            let body = rest.trim_start_matches('\n');
            body.starts_with(CALLOUT) && body[CALLOUT.len()..].starts_with('\n')
        }
    })
}

/// The text inside `page`'s fenced code blocks, a fence at any indent.
fn fenced_code(page: &str) -> String {
    let mut out = String::new();
    let mut fence: Option<&str> = None;
    for line in page.lines() {
        let trimmed = line.trim_start();
        match fence {
            None if trimmed.starts_with("```") => fence = Some("```"),
            None if trimmed.starts_with("~~~") => fence = Some("~~~"),
            Some(mark) if trimmed.starts_with(mark) => fence = None,
            Some(_) => {
                out.push_str(line);
                out.push('\n');
            }
            None => {}
        }
    }
    out
}

/// The first of [`CONTENT_FLAGS`] that `page`'s fenced code names as a whole
/// word: `--tls-key` and not `--api-tls-key`, `--keylog` and not
/// `--keylog-watch`.
fn content_flag(page: &str) -> Option<&'static str> {
    let code = fenced_code(page);
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    CONTENT_FLAGS.into_iter().find(|flag| {
        code.match_indices(flag).any(|(at, _)| {
            !code[..at].chars().next_back().is_some_and(part)
                && !code[at + flag.len()..].chars().next().is_some_and(part)
        })
    })
}

/// What is wrong with the callout across `pages`, every page of `docs/` by
/// file name with its text.
fn callout_findings(pages: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for want in CALLOUT_PAGES {
        match pages.iter().find(|(name, _)| name == want) {
            None => found.push(format!("docs/{want} is listed and does not exist")),
            Some((_, text)) if !opens_with_the_callout(text) => found.push(format!(
                "docs/{want} does not open with the callout, word for word, under its title"
            )),
            Some(_) => {}
        }
    }
    for (name, text) in pages {
        let listed = CALLOUT_PAGES.contains(&name.as_str());
        let excused = NO_CALLOUT.iter().any(|(page, _)| page == name);
        if !listed && text.contains("**Check the law before you capture calls.**") {
            found.push(format!("docs/{name} carries the callout and is not listed"));
        }
        match content_flag(text) {
            Some(flag) if !listed && !excused => found.push(format!(
                "docs/{name} shows `{flag}` in a command or a setting and has no callout"
            )),
            None if excused => found.push(format!(
                "docs/{name} is excused from the callout and names none of the flags"
            )),
            _ => {}
        }
    }
    found
}

/// Every Markdown page directly in `docs/`, by file name with its text.
fn docs_pages() -> Result<Vec<(String, String)>, TestError> {
    files_in("docs", "md")
}

/// Every file with `extension` directly in `dir`, by file name with its text.
fn files_in(dir: &str, extension: &str) -> Result<Vec<(String, String)>, TestError> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(dir))? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some(extension) {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("a file name that is not UTF-8")?
                .to_owned();
            out.push((name, std::fs::read_to_string(&path)?));
        }
    }
    out.sort();
    Ok(out)
}

#[test]
fn every_page_takes_the_strip_from_the_base_template() -> Result<(), TestError> {
    let found = base_findings(&read(BASE)?);
    assert!(found.is_empty(), "{BASE}: {found:#?}");
    let outside = templates_outside_the_base(&files_in("website/templates", "html")?);
    assert!(
        outside.is_empty(),
        "these templates do not extend base.html, or bring a <main> of their own, so \
         their pages would not carry the strip: {outside:?}"
    );
    Ok(())
}

#[test]
fn the_readme_carries_the_notice_under_its_description() -> Result<(), TestError> {
    let found = readme_findings(&read("README.md")?);
    assert!(found.is_empty(), "README.md: {found:#?}");
    Ok(())
}

#[test]
fn every_page_that_turns_on_call_audio_opens_with_the_callout() -> Result<(), TestError> {
    let found = callout_findings(&docs_pages()?);
    assert!(found.is_empty(), "{found:#?}");
    Ok(())
}

/// One template says the callout on the site, the generator puts a call to it
/// where the source page carries the alert, and the two say the same words.
#[test]
fn the_site_draws_the_callout_from_one_shortcode() -> Result<(), TestError> {
    let shortcode = without_tera_comments(&read(SHORTCODE)?);
    assert_eq!(
        one_spaced(&strip_tags(&shortcode)),
        CALLOUT_TEXT,
        "{SHORTCODE} does not say what the callout says"
    );
    // The same words as the alert in docs/, once its Markdown marks are gone.
    let alert: String = CALLOUT
        .lines()
        .skip(1)
        .map(|l| l.trim_start_matches("> ").to_owned() + " ")
        .collect();
    let alert = alert.replace("**", "").replace(
        "[Recording law by jurisdiction](recording-law.md)",
        "Recording law by jurisdiction",
    );
    assert_eq!(
        format!("Important: {}", alert.trim()),
        CALLOUT_TEXT,
        "the alert in docs/ and the site's shortcode say different things"
    );
    assert!(
        shortcode.contains(&format!("<a href=\"{{{{ {HOME_LINK} }}}}\">")),
        "{SHORTCODE} does not link {HOME_LINK}"
    );
    assert!(
        shortcode.contains("role=\"note\"") && !shortcode.contains("<script"),
        "{SHORTCODE} is a role=\"note\" element without a script"
    );
    let generator = read("scripts/build-site-pages.py")?;
    assert!(
        generator.contains(&format!("LAW_CALLOUT = \"\"\"\\\n{CALLOUT}\"\"\"")),
        "scripts/build-site-pages.py does not hold the callout as LAW_CALLOUT, word for word"
    );
    // The generated pages: the call where the source has the alert, and
    // nowhere else.
    let mut called: Vec<String> = Vec::new();
    for (name, text) in files_in("website/content/docs", "md")? {
        if text.contains(SHORTCODE_CALL) {
            // The generator's banner names the page it was made from.
            let source = text
                .split_once("Generated by scripts/build-site-pages.py from docs/")
                .and_then(|(_, rest)| rest.split_once(' '))
                .map(|(source, _)| source.to_owned())
                .ok_or_else(|| format!("website/content/docs/{name} names no source"))?;
            assert!(
                !text.contains("[!IMPORTANT]"),
                "website/content/docs/{name} carries the alert as well as the shortcode"
            );
            called.push(source);
        }
    }
    called.sort();
    let mut want: Vec<String> = CALLOUT_PAGES.iter().map(|p| (*p).to_owned()).collect();
    want.sort();
    assert_eq!(
        called, want,
        "the site pages that call the shortcode are not the listed pages"
    );
    Ok(())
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
    "<aside class=\"legal-note\" role=\"note\" aria-labelledby=\"legal-note-title\">\n",
    "<p class=\"legal-note-label\">Important</p>\n",
    "<h2 class=\"legal-note-title\" id=\"legal-note-title\">",
    "Check the law before you capture calls</h2>\n",
    "<p>Capturing calls is regulated. It needs the consent of one party or of every party, ",
    "a notice, or a legal authorization, and some uses are crimes. ",
    "You are responsible for determining that your capture is lawful ",
    "before you start. <a href=\"{{ get_url(path='@/docs/recording-law.md') }}\">Laws</a>. ",
    "It is not legal advice.</p>\n</aside>\n",
    "<section class=\"hero\">\n<h1>t</h1>\n</section>\n",
    "<section class=\"sysmap-section\">\n</section>\n"
);

/// A base template with the strip and the navigation link in place.
const BASE_PAGE: &str = concat!(
    "{% block nav %}\n<nav>\n<div class=\"nav-links\" id=\"nav-links\">\n",
    "<div class=\"nav-drop\" id=\"nav-drop\">\n",
    "<a class=\"nav-drop-all\" href=\"x\">All docs &rarr;</a>\n</div>\n",
    "{% set law = get_page(path=\"docs/recording-law.md\") %}\n",
    "<a href=\"{{ law.permalink }}\" {% if current_path is defined and ",
    "current_path == law.path %}class=\"active\" aria-current=\"page\"{% endif %}>",
    "Recording law</a>\n",
    "</div>\n</nav>\n{% endblock nav %}\n",
    "<main id=\"main\">\n",
    "<aside class=\"law-strip\" role=\"note\" aria-label=\"Recording law notice\">\n",
    "<p><strong>Important:</strong> Capturing or recording calls is regulated. You are ",
    "responsible for determining that yours is lawful: ",
    "<a href=\"{{ get_url(path='@/docs/recording-law.md') }}\">Recording law by jurisdiction</a>.",
    "</p>\n</aside>\n",
    "{% block content %}{% endblock content %}\n</main>\n"
);

/// A docs page that opens with the callout and shows a flag that keeps audio.
fn page_with_callout() -> String {
    format!("# T\n\n{CALLOUT}\nText.\n\n```sh\nsipnab -N --retain-audio\n```\n")
}

/// `docs/` as the listed pages alone, each opening with the callout.
fn listed_pages() -> Vec<(String, String)> {
    CALLOUT_PAGES
        .iter()
        .map(|name| ((*name).to_owned(), page_with_callout()))
        .collect()
}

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
[c](vcon-deliver.md#stop-writing-call-content-partway-through-a-run) [d](auth.md#use-a-token)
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
    assert_eq!(
        base_findings(BASE_PAGE),
        Vec::<String>::new(),
        "the well-formed base template fixture has findings"
    );
    assert_eq!(
        callout_findings(&listed_pages()),
        Vec::<String>::new(),
        "the well-formed docs fixture has findings"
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
fn a_notice_below_the_hero_is_found() {
    let (aside, rest) = HOME
        .split_once("<section class=\"hero\">")
        .unwrap_or_default();
    let (hero, map) = rest
        .split_once("<section class=\"sysmap-section\">")
        .unwrap_or_default();
    let home =
        format!("<section class=\"hero\">{hero}{aside}<section class=\"sysmap-section\">{map}");
    assert_eq!(
        home_findings(&home),
        ["the notice is not above the hero"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_notice_whose_warning_is_color_alone_is_found() {
    let home = HOME.replace("<p class=\"legal-note-label\">Important</p>\n", "");
    assert_eq!(
        home_findings(&home),
        [
            "the notice has no label that says it is a warning in words",
            "the notice does not say \"Important\""
        ],
        "the fixture carries one fault, and both checks of it report"
    );
}

#[test]
fn a_notice_that_can_be_dismissed_is_found() {
    let home = HOME.replace("</aside>", "<button>Dismiss</button></aside>");
    assert_eq!(
        home_findings(&home),
        ["the notice carries a button, and it is not to be dismissed"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_strip_inside_a_block_is_found() {
    let base = BASE_PAGE
        .replace(
            "<main id=\"main\">\n",
            "<main id=\"main\">\n{% block strip %}",
        )
        .replace(
            "</aside>\n{% block content %}",
            "</aside>{% endblock strip %}\n{% block content %}",
        );
    assert_eq!(
        base_findings(&base),
        [
            "the strip is inside a block a page can replace",
            "the strip is not the first thing in <main>, under the navigation bar"
        ],
        "the fixture carries one fault, and both checks of it report"
    );
}

#[test]
fn a_base_template_without_the_strip_is_found() {
    let base = BASE_PAGE.replace("class=\"law-strip\"", "class=\"strip\"");
    assert_eq!(
        base_findings(&base),
        ["the base template has no recording-law strip"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_strip_that_says_something_else_is_found() {
    let base = BASE_PAGE.replace("You are responsible for determining", "Make sure");
    let found = base_findings(&base);
    assert!(
        matches!(found.as_slice(), [one] if one.starts_with("the strip says ")),
        "the fixture carries one fault, and it is the one finding: {found:#?}"
    );
}

#[test]
fn a_navigation_bar_whose_only_link_is_in_the_docs_menu_is_found() {
    let all = "<a class=\"nav-drop-all\"";
    let (head, tail) = BASE_PAGE.split_once(all).unwrap_or_default();
    let (menu_end, tail) = tail.split_once("{% set law").unwrap_or_default();
    let (link, rest) = tail.split_once("</div>").unwrap_or_default();
    let base = format!("{head}{{% set law{link}{all}{menu_end}</div>{rest}");
    assert_eq!(
        base_findings(&base),
        ["the navigation bar has no \"Recording law\" link beside the Docs menu"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_template_that_does_not_extend_the_base_is_found() {
    let templates = [
        ("base.html".to_owned(), "<main>".to_owned()),
        (
            "macros.html".to_owned(),
            "{% macro m() %}{% endmacro %}".to_owned(),
        ),
        (
            "page.html".to_owned(),
            "{% extends \"base.html\" %}\n".to_owned(),
        ),
        ("bare.html".to_owned(), "<html></html>".to_owned()),
        (
            "own-main.html".to_owned(),
            "{% extends \"base.html\" %}\n<main>".to_owned(),
        ),
    ];
    assert_eq!(
        templates_outside_the_base(&templates),
        ["bare.html", "own-main.html"],
        "the two templates whose pages would not carry the strip, and no other"
    );
}

#[test]
fn a_readme_whose_callout_is_reworded_or_moved_is_found() {
    let callout = CALLOUT.replace("](recording-law.md)", "](docs/recording-law.md)");
    let readme = format!(
        "# sipnab\n\n**Read a SIP call and see why it failed.** More.\n\n{callout}\n- a\n\n\
         ![sipnab interactive TUI](x.webp)\n\n## Install\n"
    );
    assert_eq!(
        readme_findings(&readme),
        Vec::<String>::new(),
        "the well-formed README fixture has findings"
    );
    assert_eq!(
        readme_findings(&readme.replace("You are responsible", "Somebody is responsible")),
        ["the README does not carry the callout, word for word"],
        "the fixture carries one fault, and it is the one finding"
    );
    let moved = format!(
        "# sipnab\n\n**Read a SIP call and see why it failed.** More.\n\n## Install\n\n{callout}\n"
    );
    assert_eq!(
        readme_findings(&moved),
        ["the README's callout is below its first screen"],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_listed_page_whose_callout_is_reworded_or_moved_is_found() {
    for broken in [
        page_with_callout().replace("You are responsible", "Somebody is responsible"),
        page_with_callout().replace(
            &format!("{CALLOUT}\nText.\n"),
            &format!("Text.\n\n{CALLOUT}"),
        ),
    ] {
        let mut pages = listed_pages();
        pages[0].1 = broken;
        let found = callout_findings(&pages);
        assert!(
            found.contains(&format!(
                "docs/{} does not open with the callout, word for word, under its title",
                CALLOUT_PAGES[0]
            )),
            "{found:#?}"
        );
    }
}

#[test]
fn an_unlisted_page_that_turns_on_call_audio_is_found() {
    for (code, flag) in [
        ("sipnab -N -I a.pcap --export-audio x", "--export-audio"),
        ("sudo sipnab -d eth0 -O calls.pcap", "-O"),
        ("sipnab -N -I a.pcap --keylog keys.log", "--keylog"),
        ("audio = \"inline\"", "audio = \"inline\""),
    ] {
        let mut pages = listed_pages();
        pages.push((
            "new-howto.md".to_owned(),
            format!("# New\n\nText.\n\n   ```sh\n   {code}\n   ```\n"),
        ));
        assert_eq!(
            callout_findings(&pages),
            [format!(
                "docs/new-howto.md shows `{flag}` in a command or a setting and has no callout"
            )],
            "the fixture carries one fault, and it is the one finding"
        );
    }
}

#[test]
fn a_flag_that_only_contains_a_content_flag_asks_for_no_callout() {
    let mut pages = listed_pages();
    pages.push((
        "listener.md".to_owned(),
        "# L\n\n```sh\nsipnab --api-tls-key k.pem --keylog-watch -Ofoo --no-retain-audio\n```\n\
         \nProse names `--retain-audio`.\n"
            .to_owned(),
    ));
    assert_eq!(
        callout_findings(&pages),
        Vec::<String>::new(),
        "a flag that only contains one of the listed flags, or a flag named in prose, \
         was read as the listed flag"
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
        "You are responsible for determining",
        "Somebody is responsible for determining",
    );
    assert_eq!(
        home_findings(&home),
        ["the notice does not say \"You are responsible for determining\""],
        "the fixture carries one fault, and it is the one finding"
    );
}

#[test]
fn a_notice_whose_heading_lost_its_id_is_found() {
    let home = HOME.replace(" id=\"legal-note-title\">", ">");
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
    // Each page holds every section it is listed for, with the link in it.
    // docs/vcon.md alone carries the link one section too late.
    let pages = |path: &str| {
        let mut page = String::from("# T\n");
        for (_, heading) in INTRODUCTIONS.iter().filter(|(p, _)| *p == path) {
            page.push_str(&format!("\n{heading}\n\n"));
            if path == "docs/vcon.md" {
                page.push_str("Text.\n\n## Later\n\n");
            }
            page.push_str("[l](recording-law.md)\n");
        }
        (page.len() > 4).then_some(page)
    };
    assert_eq!(
        introduction_findings(&pages),
        ["docs/vcon.md, \"## Before you start\", does not link recording-law.md"],
        "the fixture carries one fault, and it is the one finding"
    );
}
