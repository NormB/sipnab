// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The post-quantum key-exchange claims of the home page, the README and
//! `docs/post-quantum-tls.md` are held to the code.
//!
//! - The home page's hero carries a one-line post-quantum statement that
//!   says "by default" and links the post-quantum TLS and CNSA 2.0 pages.
//! - Its post-quantum section names X25519MLKEM768, `--tls-profile cnsa2`
//!   and ML-KEM-1024, links both pages, and its text stands word for word
//!   in the README (backticks aside), which links both pages too.
//! - Each row of the page's table "What each connection uses" names a source
//!   file whose code outside its test modules builds its TLS configuration on
//!   the one provider: it calls `tls_files::provider()`,
//!   `tls_files::server_config(` or `tls_files::server_config_with_clients(`.
//!   A row cannot claim the hybrid group for a file that does not.
//! - Every source file outside `src/tls_files.rs` whose code outside its
//!   test modules makes such a call is named by a row, so a new TLS endpoint
//!   cannot be left off the page.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// The page that lists each connection, its source in `docs/`.
const PAGE: &str = "docs/post-quantum-tls.md";
/// The home page's link to that page.
const HOME_LINK: &str = "get_url(path='@/docs/post-quantum-tls.md')";
/// The home page's link to the CNSA 2.0 page.
const CNSA_LINK: &str = "get_url(path='@/docs/tls-cnsa2.md')";
/// The hero's one-line post-quantum statement.
const HERO_LINE: &str = "<p class=\"hero-pq\">";
/// The post-quantum section near the top of the home page, and its text.
const SECTION: &str = "<section class=\"pq-callout\" id=\"post-quantum\">";
const SECTION_TEXT: &str = "<p class=\"pq-text\">";
/// The Security card's "Post-quantum TLS" row.
const SECURITY_ROW: &str =
    "<li><a class=\"cap-name\" href=\"{{ get_url(path='@/docs/post-quantum-tls.md') }}\">";
/// The section of the page that holds the table.
const TABLE_HEADING: &str = "What each connection uses";
/// The calls that put a TLS configuration on the one provider.
/// `tls_files::provider_for(` is that provider for a given profile: the
/// HTTPS client takes it with the run's profile, `hybrid` by default.
const PROVIDER_CALLS: [&str; 4] = [
    "tls_files::provider()",
    "tls_files::provider_for(",
    "tls_files::server_config(",
    "tls_files::server_config_with_clients(",
];
/// What a row's last cell says for a connection built on the provider.
const PROVIDER_MARK: &str = "`tls_files::provider()`";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn read(rel: &str) -> Result<String, TestError> {
    let path = root().join(rel);
    std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()).into())
}

/// `text` with every run of whitespace made one space, trimmed.
fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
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

/// From the first `open` in `home`: the markup up to `close` and that
/// markup's text, tags removed; None when `open` is missing.
fn element<'a>(home: &'a str, open: &str, close: &str) -> Option<(usize, &'a str, String)> {
    let start = home.find(open)?;
    let body = &home[start + open.len()..];
    let raw = &body[..body.find(close).unwrap_or(body.len())];
    Some((start, raw, strip_tags(raw)))
}

/// What is wrong with the home page's hero line, its post-quantum section,
/// and the section's copy in the README.
fn home_findings(home: &str, readme: &str) -> Vec<String> {
    let mut found = Vec::new();
    match element(home, HERO_LINE, "</p>") {
        None => found.push("the hero has no post-quantum line".to_owned()),
        Some((at, raw, text)) => {
            let in_hero = home
                .find("<section class=\"hero\">")
                .is_some_and(|hero| hero < at && !home[hero..at].contains("</section>"));
            if !in_hero {
                found.push("the hero's post-quantum line is not inside the hero".to_owned());
            }
            for link in [HOME_LINK, CNSA_LINK] {
                if !raw.contains(link) {
                    found.push(format!("the hero's post-quantum line does not link {link}"));
                }
            }
            for term in ["X25519MLKEM768", "by default"] {
                if !text.contains(term) {
                    found.push(format!("the hero's post-quantum line does not say {term}"));
                }
            }
            if text.contains("offered first") {
                found.push("the hero's post-quantum line says offered first".to_owned());
            }
        }
    }
    // Listeners take the client's order, so "offered first" holds only for the
    // connections sipnab makes; the short surfaces must not claim it.
    if let Some((_, _, text)) = element(home, SECURITY_ROW, "</li>")
        && text.contains("offered first")
    {
        found.push("the Security row Post-quantum TLS says offered first".to_owned());
    }
    match element(home, SECTION, "</section>") {
        None => found.push("the home page has no post-quantum section".to_owned()),
        Some((_, raw, _)) => {
            let text = element(raw, SECTION_TEXT, "</p>")
                .map(|(_, _, t)| t)
                .unwrap_or_default();
            for term in ["X25519MLKEM768", "ML-KEM-1024", "--tls-profile cnsa2"] {
                if !text.contains(term) {
                    found.push(format!("the post-quantum section does not say {term}"));
                }
            }
            for link in [HOME_LINK, CNSA_LINK] {
                if !raw.contains(link) {
                    found.push(format!("the post-quantum section does not link {link}"));
                }
            }
            if text.trim().is_empty()
                || !squeeze(&readme.replace('`', "")).contains(&squeeze(&text))
            {
                found.push(
                    "README.md does not carry the home page's post-quantum section text word for word"
                        .to_owned(),
                );
            }
        }
    }
    for page in ["docs/post-quantum-tls.md", "docs/tls-cnsa2.md"] {
        if !readme.contains(&format!("]({page}")) {
            found.push(format!("README.md does not link {page}"));
        }
    }
    found
}

/// The text under the `## {heading}` line, up to the next `## ` heading.
fn section<'a>(text: &'a str, heading: &str) -> &'a str {
    let start_line = format!("## {heading}\n");
    let Some(at) = text.find(&start_line) else {
        return "";
    };
    let body = &text[at + start_line.len()..];
    match body.find("\n## ") {
        Some(end) => &body[..end],
        None => body,
    }
}

/// One row of the table.
#[derive(Debug)]
struct Row {
    connection: String,
    file: String,
    key_exchange: String,
}

/// The cells of a Markdown table row, trimmed.
fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .split('|')
        .map(|c| c.trim().to_owned())
        .collect()
}

/// The rows of the first table in `text`, without its header and its
/// separator line. A row's file is the first code span of its third cell.
fn rows(text: &str) -> Result<Vec<Row>, String> {
    let lines: Vec<&str> = text
        .lines()
        .skip_while(|l| !l.trim_start().starts_with('|'))
        .take_while(|l| l.trim_start().starts_with('|'))
        .collect();
    let mut out = Vec::new();
    for line in lines.iter().skip(2) {
        let c = cells(line);
        let [connection, _side, built_in, key_exchange] = c.as_slice() else {
            return Err(format!("a row without four cells: {line}"));
        };
        let file = built_in
            .split('`')
            .nth(1)
            .ok_or_else(|| format!("a row that names no file in code: {line}"))?;
        out.push(Row {
            connection: connection.clone(),
            file: file.to_owned(),
            key_exchange: key_exchange.clone(),
        });
    }
    Ok(out)
}

/// A Rust source file without its inline test modules: each `#[cfg(test)]`
/// at the start of a line followed by a `mod <name> {` line, through the `}`
/// that rustfmt puts at the start of a line to close it. An item marked
/// `#[cfg(test)]` inside other code is kept.
fn outside_tests(source: &str) -> String {
    let opens_module = |next: &str| {
        let next = next
            .strip_prefix("pub(crate) ")
            .or_else(|| next.strip_prefix("pub "))
            .unwrap_or(next);
        next.starts_with("mod ") && next.trim_end().ends_with('{')
    };
    let mut kept = String::new();
    let mut lines = source.lines().peekable();
    while let Some(line) = lines.next() {
        if line == "#[cfg(test)]" && lines.peek().is_some_and(|next| opens_module(next)) {
            for skipped in lines.by_ref() {
                if skipped == "}" {
                    break;
                }
            }
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    kept
}

/// Whether the release code of `source` builds a TLS configuration on the
/// provider.
fn uses_the_provider(source: &str) -> bool {
    let code = outside_tests(source);
    PROVIDER_CALLS.iter().any(|call| code.contains(call))
}

/// What is wrong with the page's table, given each file the rows name
/// (`file`, None for a file that does not exist) and the source files whose
/// release code uses the provider (`users`).
fn table_findings(
    page: &str,
    file: &dyn Fn(&str) -> Option<String>,
    users: &BTreeSet<String>,
) -> Vec<String> {
    let table = section(page, TABLE_HEADING);
    if table.is_empty() {
        return vec![format!("the page has no section \"## {TABLE_HEADING}\"")];
    }
    let rows = match rows(table) {
        Ok(rows) if !rows.is_empty() => rows,
        Ok(_) => return vec!["the table has no rows".to_owned()],
        Err(e) => return vec![e],
    };
    let mut found = Vec::new();
    let mut named = BTreeSet::new();
    for row in &rows {
        if !row.key_exchange.contains(PROVIDER_MARK) {
            found.push(format!(
                "{}: the row does not say {PROVIDER_MARK}",
                row.connection
            ));
            continue;
        }
        let Some(text) = file(&row.file) else {
            found.push(format!("{}: {} does not exist", row.connection, row.file));
            continue;
        };
        named.insert(row.file.clone());
        if !uses_the_provider(&text) {
            found.push(format!(
                "{}: {} builds no TLS configuration on tls_files::provider() outside its tests",
                row.connection, row.file
            ));
        }
    }
    for user in users.difference(&named) {
        found.push(format!("{user} uses the provider and no row names it"));
    }
    found
}

/// Every `.rs` file under `dir`.
fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), TestError> {
    for entry in std::fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            rust_files(&path, found)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
    Ok(())
}

/// The files under `src/`, as paths from the repository root, whose release
/// code uses the provider: every one but `src/tls_files.rs`, which defines
/// it, and files that are tests as a whole.
fn provider_users() -> Result<BTreeSet<String>, TestError> {
    let root = root();
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files)?;
    let mut users = BTreeSet::new();
    for path in files {
        let rel = path
            .strip_prefix(&root)?
            .to_string_lossy()
            .replace('\\', "/");
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if rel == "src/tls_files.rs" || name == "tests.rs" || name.ends_with("_tests.rs") {
            continue;
        }
        if uses_the_provider(&std::fs::read_to_string(&path)?) {
            users.insert(rel);
        }
    }
    Ok(users)
}

#[test]
fn the_home_page_leads_with_post_quantum_tls_and_the_readme_carries_it() -> Result<(), TestError> {
    let home = read("website/templates/index.html")? + &read("website/templates/tour.html")?;
    let found = home_findings(&home, &read("README.md")?);
    assert!(
        found.is_empty(),
        "the home page and the README disagree: {found:#?}"
    );
    Ok(())
}

#[test]
fn the_page_names_every_tls_endpoint_and_each_uses_the_provider() -> Result<(), TestError> {
    let users = provider_users()?;
    assert!(
        users.contains("src/app/https_client.rs") && users.contains("src/tls_listener.rs"),
        "the walk found the HTTPS client and the listener: {users:?}"
    );
    let file = |path: &str| std::fs::read_to_string(root().join(path)).ok();
    let found = table_findings(&read(PAGE)?, &file, &users);
    assert!(
        found.is_empty(),
        "the page's table and the code disagree: {found:#?}"
    );
    Ok(())
}

// ---- The checks themselves, on made-up pages ----

const HOME: &str = concat!(
    "<section class=\"hero\">\n<p class=\"hero-tagline\">t</p>\n",
    "<p class=\"hero-pq\">TLS: <a href=\"{{ get_url(path='@/docs/post-quantum-tls.md') }}\">X25519MLKEM768</a> on by default; ",
    "an opt-in <a href=\"{{ get_url(path='@/docs/tls-cnsa2.md') }}\">CNSA 2.0 profile</a>.</p>\n</section>\n",
    "<section class=\"pq-callout\" id=\"post-quantum\">\n",
    "<p class=\"pq-text\">Offers <code>X25519MLKEM768</code> first,\n      then a classical group. ",
    "<code>--tls-profile cnsa2</code> uses ML-KEM-1024 alone.</p>\n",
    "<p><a href=\"{{ get_url(path='@/docs/post-quantum-tls.md') }}\">a</a> <a href=\"{{ get_url(path='@/docs/tls-cnsa2.md') }}\">b</a></p>\n</section>\n",
    "<li><a class=\"cap-name\" href=\"{{ get_url(path='@/docs/post-quantum-tls.md') }}\">Post-quantum TLS</a> ",
    "<span class=\"cap-text\"><code>X25519MLKEM768</code> on by default.</span></li>\n"
);

#[test]
fn offered_first_in_the_hero_line_or_the_security_row_is_named() {
    let home = HOME
        .replacen("on by default;", "offered first by default;", 1)
        .replacen(
            "</code> on by default.",
            "</code> offered first by default.",
            1,
        );
    assert_eq!(
        home_findings(&home, README),
        [
            "the hero's post-quantum line says offered first",
            "the Security row Post-quantum TLS says offered first",
        ],
        "listeners do not offer, so neither short surface may say offered first"
    );
}

const README: &str = "- **Post-quantum TLS.** Offers X25519MLKEM768 first, then a\n  classical group. `--tls-profile cnsa2` uses ML-KEM-1024 alone.\n  [More](docs/post-quantum-tls.md), [CNSA](docs/tls-cnsa2.md)\n";

#[test]
fn a_home_page_and_readme_that_agree_pass() {
    assert_eq!(
        home_findings(HOME, README),
        Vec::<String>::new(),
        "the same words without the tags or backticks, wrapped differently"
    );
}

#[test]
fn a_readme_without_the_text_or_the_links_is_named() {
    assert_eq!(
        home_findings(HOME, "Offers X25519MLKEM768 first.\n"),
        [
            "README.md does not carry the home page's post-quantum section text word for word",
            "README.md does not link docs/post-quantum-tls.md",
            "README.md does not link docs/tls-cnsa2.md",
        ],
        "all missing"
    );
}

#[test]
fn a_home_page_without_the_hero_line_or_the_section_is_named() {
    assert_eq!(
        home_findings("<section class=\"hero\"></section>", README),
        [
            "the hero has no post-quantum line",
            "the home page has no post-quantum section",
        ],
        "neither is there"
    );
}

#[test]
fn a_hero_line_outside_the_hero_is_named() {
    let home = HOME.replacen("</section>", "", 1).replacen(
        "<p class=\"hero-tagline\">t</p>",
        "<p class=\"hero-tagline\">t</p>\n</section>",
        1,
    );
    assert_eq!(
        home_findings(&home, README),
        ["the hero's post-quantum line is not inside the hero"],
        "the line moved below the hero"
    );
}

#[test]
fn a_hero_line_without_a_link_or_a_term_is_named() {
    let home = HOME
        .replacen("{{ get_url(path='@/docs/tls-cnsa2.md') }}", "x", 1)
        .replacen(" by default;", ";", 1);
    assert_eq!(
        home_findings(&home, README),
        [
            "the hero's post-quantum line does not link get_url(path='@/docs/tls-cnsa2.md')",
            "the hero's post-quantum line does not say by default",
        ],
        "the CNSA link and the scope are gone"
    );
}

#[test]
fn a_section_without_the_group_the_profile_or_a_link_is_named() {
    let home = HOME
        .replace("<code>X25519MLKEM768</code>", "a hybrid group")
        .replace(
            "<code>--tls-profile cnsa2</code> uses ML-KEM-1024",
            "it uses a level",
        )
        .replace(
            "<a href=\"{{ get_url(path='@/docs/post-quantum-tls.md') }}\">a</a>",
            "a",
        );
    let readme = "Offers a hybrid group first, then a classical group. it uses a level alone. [x](docs/post-quantum-tls.md) [y](docs/tls-cnsa2.md)";
    assert_eq!(
        home_findings(&home, readme),
        [
            "the post-quantum section does not say X25519MLKEM768",
            "the post-quantum section does not say ML-KEM-1024",
            "the post-quantum section does not say --tls-profile cnsa2",
            "the post-quantum section does not link get_url(path='@/docs/post-quantum-tls.md')",
        ],
        "the terms and one link are gone"
    );
}

#[test]
fn tags_are_stripped_and_text_kept() {
    assert_eq!(
        strip_tags("a <code>b</code> <a href=\"x\">c</a>"),
        "a b c",
        "text only"
    );
}

/// A page with one table of the given rows.
fn page(rows: &[&str]) -> String {
    let mut text = String::from(
        "# P\n\n## What each connection uses\n\n| Connection | Side | Built in | Key exchange |\n|---|---|---|---|\n",
    );
    for row in rows {
        text.push_str(row);
        text.push('\n');
    }
    text.push_str("\n## After\n");
    text
}

const SERVER: &str =
    "fn s() { crate::tls_files::server_config(\n    a, b) }\n#[cfg(test)]\nmod tests {\n}\n";
const CLIENT: &str = "fn c() { builder_with_provider(crate::tls_files::provider()) }\n";
const TEST_ONLY: &str =
    "fn f() {}\n#[cfg(test)]\nmod tests {\n    fn g() { crate::tls_files::provider(); }\n}\n";

fn files(path: &str) -> Option<String> {
    match path {
        "src/s.rs" => Some(SERVER.to_owned()),
        "src/c.rs" => Some(CLIENT.to_owned()),
        "src/t.rs" => Some(TEST_ONLY.to_owned()),
        _ => None,
    }
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn a_table_that_matches_the_code_passes() {
    let text = page(&[
        "| Listener | server | `src/s.rs` | `tls_files::provider()`: takes the client's first group it has |",
        "| Client | client | `src/c.rs` (`client_config`) | `tls_files::provider()`: offers X25519MLKEM768 first |",
    ]);
    assert_eq!(
        table_findings(&text, &files, &set(&["src/s.rs", "src/c.rs"])),
        Vec::<String>::new(),
        "each row true, every user named"
    );
}

#[test]
fn a_row_that_claims_the_provider_for_a_file_without_it_is_named() {
    let text = page(&["| Webhook | client | `src/t.rs` | `tls_files::provider()` |"]);
    assert_eq!(
        table_findings(&text, &files, &set(&[])),
        [
            "Webhook: src/t.rs builds no TLS configuration on tls_files::provider() outside its tests"
        ],
        "a call only in a test module does not count"
    );
}

#[test]
fn a_user_no_row_names_is_named() {
    let text = page(&["| Listener | server | `src/s.rs` | `tls_files::provider()` |"]);
    assert_eq!(
        table_findings(&text, &files, &set(&["src/s.rs", "src/c.rs"])),
        ["src/c.rs uses the provider and no row names it"],
        "src/c.rs is left off the page"
    );
}

#[test]
fn a_row_naming_a_missing_file_is_named() {
    let text = page(&["| Gone | client | `src/gone.rs` | `tls_files::provider()` |"]);
    assert_eq!(
        table_findings(&text, &files, &set(&[])),
        ["Gone: src/gone.rs does not exist"],
        "the file is not there"
    );
}

#[test]
fn a_row_without_the_mark_is_named() {
    let text = page(&["| Other | client | `src/c.rs` | classical only |"]);
    assert_eq!(
        table_findings(&text, &files, &set(&[])),
        ["Other: the row does not say `tls_files::provider()`"],
        "a row must say how it gets its key exchange"
    );
}

#[test]
fn a_page_without_the_table_or_with_a_short_row_is_named() {
    assert_eq!(
        table_findings("## Other\n", &files, &set(&[])),
        ["the page has no section \"## What each connection uses\""],
        "no section"
    );
    let text = page(&["| Short | `src/c.rs` |"]);
    assert_eq!(
        table_findings(&text, &files, &set(&[])),
        ["a row without four cells: | Short | `src/c.rs` |"],
        "a row with two cells"
    );
    let empty = page(&[]);
    assert_eq!(
        table_findings(&empty, &files, &set(&[])),
        ["the table has no rows"],
        "a header alone"
    );
}

#[test]
fn only_code_outside_the_test_modules_counts() {
    assert!(
        uses_the_provider(SERVER),
        "a server_config call in release code"
    );
    assert!(
        uses_the_provider(CLIENT),
        "a provider call with no test module"
    );
    assert!(!uses_the_provider(TEST_ONLY), "a call only in the tests");
    let after = "#[cfg(test)]\npub(crate) mod tests {\n    fn t() {}\n}\n\nfn b() { crate::tls_files::server_config_with_clients(x) }\n";
    assert!(uses_the_provider(after), "code after a test module counts");
    let item =
        "fn a() {\n    #[cfg(test)]\n    let x = 1;\n}\nfn b() { crate::tls_files::provider(); }\n";
    assert!(
        uses_the_provider(item),
        "an item marked cfg(test) inside a function hides nothing after it"
    );
    assert!(
        !uses_the_provider(
            "/// read by `crate::tls_files::server_config`, the reader\nfn f() {}\n"
        ),
        "a doc comment naming the function without a call does not count"
    );
}
