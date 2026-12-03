// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Static link-integrity / journey guards for BOTH documentation trees:
//!
//! - `website/content/docs/*.md` — Zola content. Internal links use the
//!   `@/docs/NAME.md` form (bare, inside `[text](...)`, or inside
//!   `{{ get_url(path='@/docs/NAME.md') }}` in templates), optionally with a
//!   `#anchor` suffix.
//! - `docs/*.md` (+ `docs/internals/`) — wiki source. Plain relative links
//!   (`NAME.md`, `./NAME.md`, `internals/x.md`, `NAME.md#anchor`).
//!
//! Regression context: a docs restructure renamed/merged/split pages
//! (`mcp-overview.md` + `mcp-setup.md` + `mcp-tools.md` -> `mcp.md`), and a
//! real bug shipped where a link's visible text ("Learn the TUI") no longer
//! matched the destination page's title ("Keybindings"). These tests make
//! every class of that breakage unshippable:
//!
//! 1. every intra-docs link resolves to an existing file (both trees),
//! 2. every `#anchor` resolves to a heading the renderer would emit,
//! 3. link text on the index/getting-started pages must share vocabulary
//!    with the destination page's title,
//! 4. template `@/docs` links (incl. any `}}#anchor`) resolve,
//! 5. nothing references the merged-away mcp-*.md pages.
//!
//! Anchor model (verified against the actually-rendered site in
//! `website/public/docs/api/index.html`): a link anchor is accepted if ANY
//! renderer that serves these files would emit it, i.e. the candidate set is
//! the union of
//!
//! - GitHub-style slugs (wiki tree renders on GitHub): lowercase, backticks
//!   stripped, punctuation removed EXCEPT `-` and `_`, spaces -> `-`;
//! - the stricter spec slug (same, but `_` also stripped);
//! - Zola-style slugs: a trailing `{...}` block is a pulldown-cmark heading
//!   attribute and is stripped from the text first (this is why
//!   `### GET /v1/dialogs/{call_id}` renders as id="get-v1-dialogs-1"),
//!   then every non-alphanumeric run becomes a single `-`;
//!
//! with `-1`, `-2`, ... de-duplication suffixes applied per style, in
//! document order, exactly as GitHub and Zola both do. Headings inside
//! fenced code blocks (shell comments like `# or all features:`) are NOT
//! headings and are excluded, as is `+++` frontmatter.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

type TestError = Box<dyn std::error::Error>;

#[path = "support/markdown.rs"]
mod markdown;

/// Repository root, taken from `CARGO_MANIFEST_DIR`.
fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Read a repo-relative file to a `String`, panicking with the full path
/// on failure.
fn read(rel: impl AsRef<Path>) -> Result<String, TestError> {
    let p = repo().join(rel.as_ref());
    Ok(std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?)
}

// ---------------------------------------------------------------------------
// Markdown pre-processing
// ---------------------------------------------------------------------------

/// Rendered prose of a markdown file: frontmatter, code fences, inline code
/// spans and HTML comments removed.
///
/// Delegates to the shared CommonMark lexer. The scanner this replaces toggled
/// one `bool` on any line starting with ` ``` `, which is wrong in a way that
/// silently disarms every check built on it: a `~~~` block *containing* a
/// ` ``` ` line switched fence mode ON with nothing to switch it back, so the
/// entire remainder of the file was blanked. Both link tests then examined zero
/// links while still counting the file as scanned — a whole page of links going
/// dark with the suite greener than before.
fn prose(rel: impl AsRef<Path>) -> Result<String, TestError> {
    Ok(markdown::prose(&read(rel)?))
}

// ---------------------------------------------------------------------------
// Slugify / anchor candidates
// ---------------------------------------------------------------------------

/// GitHub-style slug: lowercase, backticks stripped, keep [a-z0-9-_ ],
/// spaces -> hyphens. `### \`find_problems\`` -> `find_problems`.
fn slug_github(heading: &str) -> String {
    heading
        .to_lowercase()
        .chars()
        .filter(|c| *c != '`')
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

/// The task-spec slug: like GitHub's but underscores are stripped too.
fn slug_spec(heading: &str) -> String {
    slug_github(heading).chars().filter(|c| *c != '_').collect()
}

/// Zola slug: trailing `{...}` heading-attribute block stripped, then every
/// non-alphanumeric run collapses to a single `-`, trimmed.
fn slug_zola(heading: &str) -> String {
    let text = strip_attribute_block(heading);
    let mut out = String::new();
    let mut pending_dash = false;
    for c in text.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(c);
        } else {
            pending_dash = true;
        }
    }
    out
}

/// `heading` without a trailing `{...}` attribute block (no braces inside it)
/// and the whitespace around that block: what the regex
/// `\s*\{[^{}]*\}\s*$` removes, written without a regex so that it cannot fail.
fn strip_attribute_block(heading: &str) -> &str {
    if let Some(body) = heading.trim_end().strip_suffix('}')
        && let Some(open) = body.rfind('{')
        && !body[open + 1..].contains('}')
    {
        return heading[..open].trim_end();
    }
    heading
}

/// ATX heading texts of a markdown file, in order (fences/frontmatter
/// excluded, closing `#`s trimmed).
fn headings(rel: impl AsRef<Path>) -> Result<Vec<String>, TestError> {
    let re = regex::Regex::new(r"(?m)^#{1,6}[ \t]+(.+?)[ \t#]*$")?;
    Ok(re
        .captures_iter(&prose(rel)?)
        .map(|c| c[1].to_string())
        .collect())
}

/// All anchors any of our renderers would emit for a file, including the
/// `-N` suffixes both GitHub and Zola append to duplicate slugs.
fn anchor_candidates(rel: impl AsRef<Path>) -> Result<BTreeSet<String>, TestError> {
    let hs = headings(rel)?;
    let mut out = BTreeSet::new();
    for slugger in [slug_github, slug_spec, slug_zola] {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for h in &hs {
            let slug = slugger(h);
            let n = seen.entry(slug.clone()).or_insert(0);
            out.insert(if *n == 0 {
                slug.clone()
            } else {
                format!("{slug}-{n}")
            });
            *n += 1;
        }
    }
    Ok(out)
}

/// No page may contain two headings that slugify to the same anchor.
///
/// A duplicate does not fail to render — both GitHub and Zola quietly append
/// `-1`, `-2` in DOCUMENT ORDER — which is worse than a dangling link. The
/// anchor resolves, so nothing complains, and it points at whichever heading
/// happens to be second today. Insert a heading above and every saved bookmark
/// silently lands somewhere else.
///
/// Found on the REST API page: `### GET /v1/dialogs/{call_id}` collided with
/// `### GET /v1/dialogs`, because Zola treats a TRAILING `{...}` as a
/// heading-attribute block and strips it before slugifying. Two unrelated
/// endpoints shared `get-v1-dialogs`, the second became `get-v1-dialogs-1`,
/// and docs/output-formats.md linked straight at it.
///
/// Checked under every slug rule this file models, because a collision under
/// ANY renderer is a broken bookmark for the readers using it.
#[test]
fn no_page_mints_a_positional_anchor() -> Result<(), TestError> {
    let mut clashes = Vec::new();
    let mut pages = 0usize;

    for rel in md_files_recursive("docs")?
        .into_iter()
        .chain(md_files_recursive("website/content/docs")?)
    {
        let hs = headings(&rel)?;
        if hs.is_empty() {
            continue;
        }
        pages += 1;
        for (name, slugger) in [
            ("github", slug_github as fn(&str) -> String),
            ("spec", slug_spec),
            ("zola", slug_zola),
        ] {
            let mut seen: BTreeMap<String, String> = BTreeMap::new();
            for h in &hs {
                let slug = slugger(h);
                if slug.is_empty() {
                    continue;
                }
                if let Some(first) = seen.get(&slug) {
                    clashes.push(format!(
                        "{}: under {name} slugs, \"{h}\" collides with \"{first}\" \
                         (both -> #{slug}), so the second gets a document-order \
                         -N suffix",
                        rel.display()
                    ));
                } else {
                    seen.insert(slug, h.clone());
                }
            }
        }
    }

    // A walk that found no headings would report perfect uniqueness.
    assert!(
        pages >= 10,
        "only {pages} pages had headings — the walk or the heading regex broke, \
         so this gate checked almost nothing"
    );

    assert!(
        clashes.is_empty(),
        "headings that slugify to the same anchor:\n  {}\n\n\
         Rename one so each is unique. Avoid ending a heading with `{{param}}`: \
         Zola strips a trailing brace block as a heading attribute, which is how \
         two endpoints came to share one anchor. `:param` slugifies normally on \
         every renderer.",
        clashes.join("\n  ")
    );
    Ok(())
}

/// Record a problem if `anchor` matches no anchor any renderer would emit
/// for `target_rel`.
///
/// # Arguments
/// * `target_rel` - Repo-relative markdown file the link points at.
/// * `anchor` - The `#anchor` fragment, without the `#`.
/// * `from` / `raw` - Linking file and raw link text, for the message.
/// * `problems` - Accumulator the failure message is pushed onto.
fn check_anchor(
    target_rel: &Path,
    anchor: &str,
    from: &str,
    raw: &str,
    problems: &mut Vec<String>,
) -> Result<(), TestError> {
    if !anchor_candidates(target_rel)?.contains(anchor) {
        problems.push(format!(
            "{from}: link `{raw}` -> DANGLING ANCHOR `#{anchor}` (no heading in {} slugifies to it)",
            target_rel.display()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tree walking
// ---------------------------------------------------------------------------

/// All `.md` files under `rel`, recursively, as repo-relative paths.
fn md_files_recursive(rel: &str) -> Result<Vec<PathBuf>, TestError> {
    let mut out = Vec::new();
    let mut stack = vec![repo().join(rel)];
    while let Some(dir) = stack.pop() {
        for entry in
            std::fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        {
            let p = entry?.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("md") {
                out.push(p.strip_prefix(repo())?.to_path_buf());
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The wiki-source pages whose links a reader actually walks: the top-level
/// docs plus internals/. design/ and research/ are internal planning
/// material, not part of the published wiki journey (but links pointing INTO
/// them from scanned pages are still resolved).
/// Whether one Markdown link target is a journey this gate counts.
///
/// Extracted so the number `EXPECTED_WIKI_LINKS` ratchets can be read as a
/// claim about something, rather than as whatever an inline filter happened to
/// admit that day. Two tests owed for that ratchet drive it directly.
///
/// Counted: a link to a `.md` page, and a bare `#anchor` into the linking page
/// itself. Not counted: an absolute URL, a `mailto:`, and any target that is
/// not Markdown — an image or an asset is not a journey a reader takes through
/// the documentation, and the wiki renders it without following it.
fn is_counted_wiki_link(raw: &str) -> bool {
    if raw.starts_with("http://") || raw.starts_with("https://") || raw.starts_with("mailto:") {
        return false;
    }
    let path_part = raw.split_once('#').map_or(raw, |(p, _)| p);
    path_part.is_empty() || path_part.ends_with(".md")
}

/// **First of two tests owed** for the wiki-link ratchet 0.5.159 moved.
///
/// A ratchet is a number, and a number means nothing without the rule that
/// produced it. This drives that rule in both directions, so a change to the
/// filter that quietly widened or narrowed what is counted fails here instead
/// of turning up as an unexplained jump in the expected total.
/// The link targets in `text`, in order: see
/// `a_link_whose_text_is_a_bracketed_code_span_is_found`. Link text is any
/// run of characters other than `]` and backticks, or whole code spans, so a
/// `]` inside a span does not end the text.
fn link_targets(text: &str) -> Result<Vec<String>, TestError> {
    let link_re = regex::Regex::new(r"\[(?:[^\]`]|`[^`]*`)*\]\(([^)\s]+)\)")?;
    Ok(link_re
        .captures_iter(text)
        .map(|c| c[1].to_string())
        .collect())
}

/// The link targets in `text`, in order. One rule for every gate in this
/// file that reads links.
///
/// The link text may hold a code span with brackets in it, as
/// `` [`[filters]`](config-reference.md#filters) `` does: the first version of
/// this pattern stopped at the `]` inside the span, so such a link was neither
/// counted nor checked.
#[test]
fn a_link_whose_text_is_a_bracketed_code_span_is_found() -> Result<(), TestError> {
    assert_eq!(
        link_targets("see [`[filters]`](config-reference.md#filters) and [x](a.md)")?,
        vec![
            "config-reference.md#filters".to_string(),
            "a.md".to_string()
        ]
    );
    assert_eq!(
        link_targets("[plain](#anchor), `not [a](link.md)` stays a match")?,
        vec!["#anchor".to_string(), "link.md".to_string()],
        "a code span outside link text is not this function's business"
    );
    assert!(link_targets("[no target] (x.md)")?.is_empty());
    Ok(())
}

#[test]
fn the_wiki_link_extractor_counts_only_markdown_journeys() -> Result<(), TestError> {
    for counted in [
        "mcp-tools.md",
        "./design/backlog.md",
        "../internals/threading.md",
        "rest-api.md#why-the-call-ended",
        "#a-same-page-anchor",
    ] {
        assert!(
            is_counted_wiki_link(counted),
            "{counted:?} is a documentation journey and must be counted"
        );
    }
    for skipped in [
        "https://www.rfc-editor.org/rfc/rfc3326.html",
        "http://127.0.0.1:8080/v1/dialogs",
        "mailto:security@example.com",
        "images/ladder.png",
        "../static/install.sh",
        "sipnab.1",
    ] {
        assert!(
            !is_counted_wiki_link(skipped),
            "{skipped:?} is not a Markdown journey and must not be counted"
        );
    }
    Ok(())
}

/// **Second of two.** The walk the ratchet counts over found a real tree.
///
/// `EXPECTED_WIKI_LINKS` is asserted with `==`, and the failure message says
/// FEWER means the regex stopped matching. It would say the same thing if the
/// file walk returned nothing, and that is the failure this rules out: a count
/// of zero over zero files is not a passing gate, it is a gate that has
/// stopped running.
#[test]
fn the_wiki_link_scan_reads_a_plausible_tree() -> Result<(), TestError> {
    let files = wiki_source_files()?;
    assert!(
        files.len() >= 30,
        "the wiki source walk found only {} page(s); this tree has far more,          so the walk is broken and every count taken over it is meaningless",
        files.len()
    );
    for expected in ["docs/mcp-tools.md", "docs/rest-api.md", "docs/install.md"] {
        assert!(
            files
                .iter()
                .any(|p| p.to_string_lossy().replace('\\', "/") == expected),
            "the walk did not reach {expected}, which is one of the pages the \
              ratchet's own attribution names"
        );
    }
    Ok(())
}

fn wiki_source_files() -> Result<Vec<PathBuf>, TestError> {
    let mut out = Vec::new();
    for p in md_files_recursive("docs")? {
        let mut comps = p.components();
        comps.next(); // "docs"
        let next = comps
            .next()
            .ok_or_else(|| format!("{} has no component under docs/", p.display()))?
            .as_os_str()
            .to_string_lossy()
            .into_owned();
        if next.ends_with(".md") || next == "internals" {
            out.push(p);
        }
    }
    Ok(out)
}

/// All markdown files under `website/content/docs`, recursively.
fn website_docs_files() -> Result<Vec<PathBuf>, TestError> {
    md_files_recursive("website/content/docs")
}

// ---------------------------------------------------------------------------
// 1. WEBSITE: every @/docs link (file + anchor) resolves
// ---------------------------------------------------------------------------

/// Every `@/docs` link, same-page anchor, and anchor suffix in the website
/// docs resolves; plain relative `.md` links are flagged as dead-URL bugs.
#[test]
fn website_intra_docs_links_resolve() -> Result<(), TestError> {
    // Matches the bare form, the [text](@/docs/x.md#a) form, and the
    // get_url(path='@/docs/x.md') form (the path capture is identical).
    // `/` is in the class so subsection links (`@/docs/internals/x.md`) are
    // resolved too; the pattern previously skipped them entirely.
    let re = regex::Regex::new(r"@/docs/([A-Za-z0-9_./-]+?\.md)(#[A-Za-z0-9_.-]+)?")?;
    // A plain relative .md link inside Zola content silently renders as a
    // dead URL — internal links must use @/docs/. Catch those too.
    // `/` and `.` belong in the class. Without them `[Threading](internals/threading.md)`
    // and `[Up](../install.md)` matched nothing at all — so a plain relative
    // link into a subdirectory, which Zola renders as a literal dead URL, was
    // invisible to the check whose docstring says it flags exactly those.
    let rel_md = regex::Regex::new(r"\]\((\./)?([A-Za-z0-9_./-]+\.md)(#[A-Za-z0-9_.-]+)?\)")?;
    // Same-page anchors: [text](#anchor)
    let self_re = regex::Regex::new(r"\]\(#([A-Za-z0-9_.-]+)\)")?;

    let mut problems = Vec::new();
    let mut seen_docs = 0;
    let mut seen_anchors = 0;
    for file in website_docs_files()? {
        let from = file.display().to_string();
        let text = prose(&file)?;
        for cap in re.captures_iter(&text) {
            seen_docs += 1;
            let raw = cap[0].to_string();
            let target = repo().join("website/content/docs").join(&cap[1]);
            if !target.is_file() {
                problems.push(format!(
                    "{from}: link `{raw}` -> MISSING FILE website/content/docs/{}",
                    &cap[1]
                ));
                continue;
            }
            if let Some(anchor) = cap.get(2) {
                let target_rel = Path::new("website/content/docs").join(&cap[1]);
                check_anchor(
                    &target_rel,
                    &anchor.as_str()[1..],
                    &from,
                    &raw,
                    &mut problems,
                )?;
            }
        }
        for cap in rel_md.captures_iter(&text) {
            problems.push(format!(
                "{from}: plain relative link `{}` — Zola content must use the @/docs/ form or this renders as a dead URL",
                &cap[0]
            ));
        }
        for cap in self_re.captures_iter(&text) {
            seen_anchors += 1;
            check_anchor(
                &file,
                &cap[1],
                &from,
                &format!("(#{})", &cap[1]),
                &mut problems,
            )?;
        }
    }
    // Two counters, because two independent extractors ran into one. The
    // combined floor of 20 was cleared by the 22 self-anchors alone, so
    // breaking the @/docs regex entirely — 107 links down to zero — left the
    // gate green with a link to a nonexistent page in the tree.
    assert!(
        seen_docs >= 90,
        "@/docs extractor found only {seen_docs} links (107 at the time of \
         writing) — the regex stopped matching and broken links pass unseen"
    );
    assert!(
        seen_anchors >= 15,
        "self-anchor extractor found only {seen_anchors} links (22 at the time \
         of writing) — the regex stopped matching"
    );
    assert!(
        problems.is_empty(),
        "{} broken website docs link(s):\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. WIKI SOURCE: every relative link (file + anchor) resolves
// ---------------------------------------------------------------------------

/// Every relative .md link and anchor across the wiki-source pages resolves to a real file and heading.
#[test]
fn wiki_intra_docs_links_resolve() -> Result<(), TestError> {
    let mut problems = Vec::new();
    let mut seen = 0;
    for file in wiki_source_files()? {
        let from = file.display().to_string();
        let dir = file.parent().ok_or("file has no parent")?;
        for raw in link_targets(&prose(&file)?)? {
            // One rule, stated once: `is_counted_wiki_link` decides what this
            // ratchet's number is a count OF, and is driven directly by
            // `the_wiki_link_extractor_counts_only_markdown_journeys`.
            if !is_counted_wiki_link(&raw) {
                continue;
            }
            let (path_part, anchor) = match raw.split_once('#') {
                Some((p, a)) => (p, Some(a.to_string())),
                None => (raw.as_str(), None),
            };
            seen += 1;
            let target_rel = if path_part.is_empty() {
                file.clone() // same-page anchor
            } else {
                // Resolve ./ and ../ relative to the linking file's dir.
                let mut resolved = dir.to_path_buf();
                for comp in Path::new(path_part).components() {
                    use std::path::Component::*;
                    match comp {
                        CurDir => {}
                        ParentDir => {
                            if !resolved.pop() {
                                break;
                            }
                        }
                        Normal(c) => resolved.push(c),
                        _ => {}
                    }
                }
                resolved
            };
            if !repo().join(&target_rel).is_file() {
                problems.push(format!(
                    "{from}: link `{raw}` -> MISSING FILE {}",
                    target_rel.display()
                ));
                continue;
            }
            if let Some(a) = anchor {
                check_anchor(&target_rel, &a, &from, &raw, &mut problems)?;
            }
        }
    }
    // Pinned, not floored. This read `>= 40` while the extractor found 179, so
    // the regex could have stopped matching three quarters of the wiki links and
    // still reported itself healthy. A DROP is the only failure that matters
    // here; growth costs one deliberate bump, the same contract
    // `linked_code_targets_exist` uses.
    //
    // Lowered 180 -> 179 when the duplicated intro in `docs/rest-api.md` came
    // out. A merge of two REST API pages had left both intros in place, so the
    // page pointed at `mcp.md` twice in eight lines; deleting the second copy
    // deleted a real link. Before changing this number, diff the link TARGETS
    // against the previous revision and confirm which one disappeared — a drop
    // that nobody can name is the regex breaking, which is exactly what this
    // pin is here to catch, and editing the number is how it gets missed.
    // Raised 246 -> 248 when `docs/cli-reference.md` gained two links into its
    // new "What `--hep-send` sends" section: one from the `--hep-send` table
    // row, one from that section back to `#security`. Both are same-page
    // anchors and both resolve.
    // Raised 248 -> 249 when the RTCP XR section of `docs/filter-dsl.md`
    // gained a cross-link to `mos-and-codecs.md`, where the rule it depends on
    // — a far end's reported figures never move sipnab's own — is written out.
    // Raised 251 -> 252 when the `lint_dialog` section of `docs/mcp.md` gained
    // a link to `sip-lint-rules.md`: the tool reference names the rule
    // catalog rather than restating the rules beside it.
    // Raised 252 -> 254 when `.sipnablint` was documented on both sides of that
    // pair — the MCP page's suppression section links to the rule catalog for
    // the pattern syntax, and the catalog links back to the MCP page for the
    // response fields that report what a suppression silenced.
    // Raised 254 -> 261 by `tuning-capture.md`, which cross-links the CLI and
    // config references, benchmarks and troubleshooting, and is linked from the
    // docs index in turn.
    // Raised 261 -> 268 by concurrent capture-docs work, diffed per file rather
    // than assumed: `troubleshooting.md` +4, `internals/invariants.md` +2,
    // `benchmarks.md` +1. The `any`-versus-named section added to
    // `tuning-capture.md` contributed none — it cites source paths inline
    // rather than linking out.
    // Raised 268 -> 271 by the encapsulation-aware auto-BPF work: the new
    // "A live capture that sees nothing" section in `troubleshooting.md` links
    // to `tuning-capture.md` (buffer sizing before --capture-tunnels) and back
    // into its own symptom index twice.
    // Raised 271 -> 274 by `encapsulations.md`, diffed per file rather than
    // assumed: the new page links out twice (`troubleshooting.md` for what each
    // undecodable reason means, `cli-reference.md` for `--capture-tunnels`), and
    // the docs index gains one entry pointing at it.
    //
    // NB the expected count appears TWICE below — in the assertion and in the
    // message. They had already drifted apart once (message said 271 while the
    // assertion compared 273), which makes the failure text lie about what it
    // wants. Change both or neither.
    // Raised 274 -> 279 by the MCP walkthrough's "three shapes" rework, counted
    // rather than assumed: the at-a-glance bullet list became a table so each
    // shape links to the section documenting it (+3), and the "always on"
    // section's stale prose pointer ("use 2C or 4", naming headings that had
    // been renamed away) became two real links to the SSH-tunnel and
    // outside-your-network sections (+2). The wiki mirror is ONE copy, not two,
    // so unlike the docs_drift table gate this is +5 and not +10.
    // Raised 279 -> 280 by the federated-tracing section's link back to
    // "Collect captures from several SIP servers in one place", the
    // centralized alternative it compares against. One link, one page.
    // Raised 280 -> 281 by the security model's pointer to the new
    // "Untrusted capture text" section in docs/mcp.md (#139).
    // Raised 281 -> 282 by the security model's pointer to the new
    // "What the write verbs do" section in docs/mcp.md (#146).
    // Raised 282 -> 284 by the stale-documentation sweep: docs/examples.md's
    // MCP tool list now points at docs/mcp.md as the authoritative table
    // instead of restating a count that had drifted from 25 to 31, and
    // internals/build-ci-release.md's new `plugins` row links the design note
    // that priced the feature. One link each, two pages.
    //
    // Taken from a clean run after merging two branches that each bumped this
    // independently — neither side's total described the merged tree.
    // Raised 284 -> 297 by the Installation-page UX rewrite: docs/install.md
    // gained a ten-row "I want to" goal index, which the project's own
    // task-first rule requires of every how-to page, plus an Uninstall section
    // and two pointers from the installer straight to "Check it worked". Every
    // one of those is an intra-page link the extractor counts.
    // Raised 297 -> 310 by the MCP walkthrough's B2BUA-correlation and
    // scripted-client work, taken from this gate's own count: four new rows in
    // the page's "I want to" index, cross-links between the new
    // read-what-matched, correlation-identifier and drive-it-from-a-script
    // sections, and pointers from those back to the HEP, tunnel and
    // client-cookbook sections they compare against. The wiki mirror is ONE
    // copy, so this counts each authored link once.
    // Raised 310 -> 312 by the RFC 7315 charging-vector strategies, taken from
    // this gate's own failing count rather than added up: the walkthrough's
    // correlation-identifier note and mcp.md's strategy table each gained a
    // pointer to docs/design/icid-correlation.md, which is where the argument
    // and its open questions live instead of being restated on either page.
    // Lowered 314 -> 313 on 2026-08-10 by removing the tool-comparison section
    // from the benchmarks pages, which carried one authored link.
    //
    // The expectation is interpolated rather than typed twice: this assertion
    // read `seen, 314` under a message that said "expected 312", because a
    // previous bump moved the number and not the sentence describing it. A
    // gate whose failure message contradicts its own condition sends the next
    // reader looking for a discrepancy that is not there.
    // Raised 313 -> 345 by linking all 32 rows of the MCP tool reference to
    // their own sections: the sections existed and the index did not point at
    // them, so no tool was addressable from the table a reader starts at.
    // Lowered 345 -> 344 by folding `stats` into `capture_status`: its row in
    // the tool reference was one of the 32 links added above, and the section
    // it pointed at is gone with the tool.
    // Raised 344 -> 345 by the doc-link pass: one more tracked repo path in a
    // wiki-published page became a link instead of text a reader must retype.
    // Raised 345 -> 347 by the scoped-token rewrite in docs/auth.md: the
    // scrape-job recipe now points at the MCP page's tool table and at the
    // REST reference, because the credential it hands out is only safe if the
    // reader can see what that scope actually reaches. Attributed with this
    // gate's OWN rule — relative targets that are same-page anchors or end in
    // `.md` — after a first pass counted every relative link and reported a
    // net zero, which would have sent me looking for a regression that did not
    // exist. auth.md is the only changed file, +2, nothing lost elsewhere.
    // Raised 347 -> 383 by the MCP tool-reference rewrite. Attributed with this
    // gate's OWN rule — relative targets that are same-page anchors or end in
    // `.md` — against HEAD before the number moved: docs/mcp.md is the only
    // changed wiki source and carries all 36, and the site mirror under
    // website/content/ is not a wiki source, so this counts each authored link
    // once rather than twice.
    //
    // All 36 are same-page anchors, and they exist because the rewrite answers
    // each parameter where a reader meets it instead of restating the
    // vocabulary on every tool that shares it.
    // `#list_dialogs` takes 9 of them: it owns the diagnostic-alias list, the
    // `DialogSummary` shape and the page-object contract, so find_problems,
    // tail_dialogs, get_dialog, search_by_time and rtp_stats point at it rather
    // than repeating any of the three. `#get_message` takes 4 as the fenced
    // counterpart to get_dialog's unfenced `messages[]`, and `#list_captures`
    // 3 because export_capture, export_audio and open_capture all write names
    // into a directory it is the only tool that reads back.
    // 384: `docs/benchmarks.md` +1. The reach argument added there points at
    // `--hep-rate-limit` in `cli-reference.md#network-listeners` rather than
    // restating the default packets-per-second ceiling a third time.
    // 385: `docs/cli-reference.md` +1. The `--split-keep` table row points at
    // the deletion warning in the same page's capture section rather than
    // restating in a table cell which files the flag will and will not remove.
    // 385: `docs/mcp.md` +1. The tool table's new `media_diagnostics` row
    // links into the section documenting it, exactly as every other row does.
    // 406 -> 412: the plugins and authentication pages 0.5.107 published.
    // 412 -> 426: the TLS capture chooser, which links every method it lists.
    // 426 -> 431: prometheus-metrics.md, split out of rest-api.md, plus the
    // cross-links the two pages now need to point at each other.
    // 431 -> 433: the STUN/TURN sections in troubleshooting.md and
    // encapsulations.md, each linking on to the metrics page.
    // Raised 433 -> 441 by the MCP split: mcp.md shed its tool reference and
    // protocol contract into two new pages, and the four-page set cross-links
    // where one page used to link internally.
    // 473 -> 479 by the two rtpengine pages: docs/rtpengine.md links three
    // sibling docs from its "See also" and two from the body, and
    // docs/internals/rtpengine-control-plane.md links the operator page.
    // Attributed per file before the number moved.
    // 479 -> 478, DOWN by one, which this gate treats as suspicious and is
    // right to. Attributed by measurement before the number moved: exactly one
    // file lost a link, `docs/mcp-tools.md` at 120 -> 119, and it is the
    // same-page anchor `[what changed in 0.5.98](#what-changed-in-0-5-98)`
    // that pointed into a release-history section removed from that reference.
    // The changelog lives in CHANGELOG.md; a tool reference describes what the
    // tools do now. No other page moved, and the extractor still matches --
    // the drop is a deletion, not a narrowing.
    // 478 -> 480: two links to rtpengine.md, one from docs/rest-api.md and one
    // from docs/mcp-tools.md, where each `dialog_assertion` section says what a
    // `media-relay` assertion IS rather than re-explaining relay attribution
    // twice. Two pages, one link each; the site mirrors are generated and this
    // gate reads docs/.
    // 480 -> 482: two links in `docs/mcp-tools.md` for the `export_vcon`
    // section -- its row in the tool index, so the tool is addressable from
    // the table a reader starts at, and a pointer from the feature-gate note
    // to `server_capabilities`, which is what answers "does this binary carry
    // the exporter". Attributed by measurement before the number moved with
    // this gate's OWN rule (relative targets that are same-page anchors or end
    // in `.md`): that page went 93 -> 95 and no other page under docs/ moved.
    // The site mirrors are generated and this extractor reads docs/.
    // 482 -> 498 by the vCon pages. Attributed per file against `main` with
    // this gate's own rules -- `docs/*.md` and `docs/internals/` only, code
    // blocks stripped, same-page anchors counted: `docs/vcon.md` +7 (the new
    // operator page), `docs/internals/vcon.md` +6 (the maintainer page),
    // `docs/mcp-tools.md` +2 for the `export_vcon` section, and +1 each to
    // `docs/README.md` and `docs/internals/README.md` registering the two new
    // pages. `docs/design/vcon.md` contributes nothing: it is outside this
    // walk. A standalone reproduction of the count lands one above the gate's,
    // because `prose()` strips more than fenced blocks; the gate's own number
    // is the one pinned here.
    // 498 -> 501 by three links, all pointing a reader at something runnable
    // rather than restating it: `docs/output-formats.md` +1 to the vCon page
    // from its new `--export-vcon` section, `docs/examples.md` +1 to the same
    // page from recipe "Export one call to a conversation archive as a vCon", and `docs/examples.md` +1 to `rtpengine.md` from
    // the §6b relay config, which previously told a reader to set up a mirror
    // and never said what reads it. Attributed per file; every other page in
    // this walk held its count.
    // 503 -> 552 by the PA batch. Twelve tools documented in
    // docs/mcp-tools.md, each contributing an index-table row that links to its
    // own section plus the cross-references inside it (the metric tables point
    // at the DSL and MOS pages, the evidence tools at show_evidence). The rest
    // are the RFC section citations scripts/rfc-links.py linked in
    // docs/sip-lint-rules.md for the nine new lint rules.
    // 502 -> 503 by the `timeline` row in the docs/mcp-tools.md index table.
    // One tool, one link: the index entry points at that tool's own section,
    // which is what makes the table an index rather than a list of names.
    // 501 -> 502 by the docs index entry for `vcon-harness.md`. One link, and
    // one is the whole delta: the page's own body links only pages already
    // counted here, so it adds a link TO itself and none that were missing.
    // 552 -> 593: attributed by differential measurement. Removing
    // docs/real-world-captures.md drops the count to 556, so the new page of
    // worked examples contributes 37 of the 41; the other 4 come from links
    // added across the batch's doc edits, including the ones
    // `scripts/link-repo-paths.py --apply` created when it made bare repo
    // paths clickable.
    //
    // 593 -> 595: attributed per file against HEAD before the number moved.
    // Exactly two links, both from the DOC batch. docs/rest-api.md gained
    // `[vCon](vcon.md)` where DOC1 corrected the claim that a vCon carries no
    // media -- the two pages had contradicted each other and the API page held
    // the unsafe version, so it now points at the one that was right.
    // docs/cli-reference.md gained `[Authentication](auth.md)` where DOC8
    // recorded that an exec hook inherits sipnab's whole environment,
    // credentials included, and auth.md is the page that recommends putting
    // them there.
    //
    // 595 -> 603: exactly eight, attributed per file against HEAD. The MCP
    // tool index gained one bold link per group, pointing at that group's
    // section. They are links rather than `####` headings because a heading
    // repeating the section title mints a second anchor that slugifies the
    // same way, and GitHub then suffixes one of them by document order --
    // `no_page_mints_a_positional_anchor` caught exactly that.
    //
    // 603 -> 605: exactly two, both in `docs/mcp-tools.md` -- the index rows
    // for `reconcile_orphans` and `explain_attribution`, each linking to its
    // own section by the same anchor convention as every other row.
    //
    // 605 -> 609: exactly four, all in `docs/mcp-tools.md` -- the index rows
    // for `decode_ng` and `query_relay`, plus the two cross-links their
    // sections make to `decode_evidence` and `explain_attribution`.
    //
    // 609 -> 615: exactly six, all in `docs/mcp-tools.md` -- the index row for
    // `await_condition` plus the five cross-links its section makes, three to
    // `list_dialogs` (the filter vocabulary, the row shape, and the paging
    // surface it declines to be) and one each to `tail_dialogs` and
    // `validate_filter`.
    // 615 -> 623: eight, from the `await_condition` index row and section
    // cross-links plus the elicitation and RFC 9728 documentation the PB6
    // and PB7 work added.
    // 623 -> 626: three in docs/mcp-tools.md for RV5 and RV6 -- the
    // `validate_vcon` index row, `export_vcon`'s filter parameter pointing at
    // `list_dialogs` for the DSL vocabulary rather than restating it, and
    // `validate_vcon`'s feature refusal pointing at `server_capabilities`.
    // 626 -> 657 by growing the cookbook from 28 recipes to 59. Attributed per
    // file with this gate's own rules -- `docs/` only, code blocks stripped,
    // same-page anchors counted: `docs/examples.md` +31 and every other page in
    // the walk held its count, measured on the diff before this number moved.
    // All 31 are rows in the page's "What do you want to do?" table, one per new
    // recipe, which is what makes a recipe reachable rather than merely present.
    // The new recipes cross-reference each other by number in prose rather than
    // by link, and their one outbound citation is an RFC URL this extractor does
    // not walk, so the index rows are the whole delta. The generated site mirror
    // gains the same 31 and is deliberately NOT in this figure -- the extractor
    // reads `docs/` only.
    // 657 -> 663 by the six `tfps_*` rows in the docs/mcp-tools.md index,
    // each linking its own section the way every other row does. Six
    // rows, six same-page links, one page; the site mirror is generated and
    // this gate reads docs/.
    // 663 -> 664 by the `siprec_metadata` row in the same index, linking its
    // own section as every other row does. One row, one same-page link.
    // 664 -> 667 by the MCP Inspector section in docs/mcp.md, attributed per
    // file against the working tree before the number moved: that section is
    // the only place either of the three targets is newly named, and it links
    // each once -- `rest-api.md` for the Scalar rendering it is the MCP
    // counterpart of, `mcp-deploy.md` for the HTTP transport a reader must
    // start before pointing Inspector at a URL, and `mcp-tools.md` for what a
    // dumped schema does NOT tell them. Its other links are absolute
    // `github.com` URLs and one `sipnab.com` autolink, which this extractor
    // does not walk, and the generated site mirror is not in this figure.
    // 667 -> 693 by the 2026-09-06 documentation sweep. Attributed per file by
    // re-implementing this extractor's rules -- docs/ only, code fences and
    // code spans stripped, `.md` targets and same-page anchors counted -- and
    // measuring each page against HEAD before the number moved:
    // docs/mcp-tools.md +15 (index rows and cross-references for the tools
    // whose documented response shapes turned out to be wrong, chiefly
    // `timeline` and `top_talkers`); docs/mcp-deploy.md +3; docs/library.md +2
    // (the `export_vcon` example and the three missing crate-root re-exports);
    // docs/prometheus-metrics.md +2; docs/rest-api.md +2; and one each in
    // docs/benchmarks.md, docs/cli-reference.md and docs/sip-lint-rules.md.
    // The re-implementation totals 27 against this gate's 26, so it agrees to
    // within one link and the constant records THIS gate's count rather than
    // the approximation's. Generated site mirrors are not in the figure: the
    // extractor reads docs/.
    // 693 -> 694 by the `runtime_stats` row in the docs/mcp-tools.md index,
    // linking its own section as every other row does. One row, one same-page
    // link, one page; the site mirror is generated and this gate reads docs/.
    // 694 -> 699 by the `termination` and `extension_headers` sections of
    // 0.5.159. Attributed per file against origin/main before the number
    // moved: docs/mcp-tools.md +4 (the field reference links RFC 3326,
    // get_dialog_report, decode_evidence and the threat-model section rather
    // than restating any of them) and docs/rest-api.md +1 (the field
    // reference, so the REST page does not carry a second copy of it). No
    // other page the extractor reads moved at all, which is what rules out a
    // link accidentally created somewhere else in the same commit.
    // 699 -> 701 by the `stack` section under `describe_endpoint`, which links
    // top_talkers for the one-row-at-100%-share finding it exists to answer,
    // and find_correlated for the identifier_match discipline it follows,
    // rather than restating either. Attributed per file against HEAD:
    // docs/mcp-tools.md 199 -> 201, and no other page the extractor reads
    // moved at all.
    // 701 -> 702 by the `contact_rewrite` section, which links
    // diagnose_registration for the half of the answer that lives there rather
    // than restating it. Attributed per file against HEAD: docs/mcp-tools.md
    // 201 -> 202, and no other page the extractor reads moved.
    // 702 -> 703 by the `ami_cleartext` section, which links security_findings
    // to say what it is NOT -- that tool reads the alert engine and needs
    // arming, and this needs neither -- rather than re-arguing the difference.
    // Attributed per file against HEAD: docs/mcp-tools.md 202 -> 203.
    // 703 -> 704 by the `contact_rewrite` section on `diagnose_registration`,
    // which links describe_endpoint for the corroborated half rather than
    // restating it. Attributed per file: docs/mcp-tools.md 203 -> 204.
    // 704 -> 708 by the `find_in_captures` section (MCPX3), which links
    // list_captures for the half that narrows by time, open_capture for the
    // destructive alternative it exists to avoid, and the filter DSL for the
    // vocabulary it shares, rather than restating any of them -- plus its row
    // in the tool index. Attributed per file against HEAD: docs/mcp-tools.md
    // 203 -> 208, and no other page the extractor reads moved.
    // 708 -> 711 by the "Dead air and clipping" section in
    // docs/troubleshooting.md (CMP4). Three links, all of them the section
    // saying where the answer is NOT: a call that never carried audio is a
    // different fault from one that went quiet mid-call, so it points at the
    // NAT and one-way-audio sections rather than re-arguing either, and its
    // symptom-index row points back at itself.
    // 711 -> 714 by the "Encrypted SIP that does not decrypt" section in
    // docs/troubleshooting.md (TK5): two links into the cookbook, for the FIFO
    // recipe and for the keylog mode to fall back to when a kernel cannot run
    // eCapture's pcap mode, plus the symptom table's row into the new section.
    // Attributed by REVERTING each staged page to HEAD and re-running this
    // gate rather than by a second regex: with docs/examples.md reverted the
    // count is still 714, so it contributes none of the three, and the site
    // mirrors are outside the extractor's walk.
    // 714 -> 719 by ST6's `relay_stats` and `relay_compare` sections in
    // docs/mcp-tools.md: two index-table rows linking their own sections, and
    // three cross-links between the relay tools (`relay_stats` to `query_relay`
    // and `relay_compare`; `relay_compare` to `query_relay`) rather than
    // restating the shared opt-in. Five links, one page; the site mirror is
    // generated and outside the extractor's walk.
    // 719 -> 720 by ST8's `S` row in docs/keybindings.md, which links the new
    // "Relay statistics" section rather than restating it. One link, one page.
    // 720 -> 725 by ST-D1's four cookbook recipes in docs/examples.md: four rows
    // in the "What do you want to do?" table linking recipes "Ask a relay whether it is dropping packets" to "Read a relay's loss beside the loss you measured", plus the
    // "Read a relay's loss beside the loss you measured" recipe's cross-link to recipe "Measure whether the loss is yours or the network's". Five links, one page; the mirror is outside
    // the extractor's walk.
    // 725 -> 726 by ST-D2's "Relay statistics" section in docs/rtpengine.md,
    // which links the cookbook's relay-statistics recipes rather than restating
    // them. One link, one page; the mirror is outside the extractor's walk.
    // 726 -> 725 by the backlog becoming local: docs/internals/README.md's
    // "P0-P5 tiers in [backlog.md](...)" sentence now names the tiers without
    // linking a page that no longer holds them. One link, in one file, removed
    // by that edit and nothing else -- a DROP is otherwise the alarm this
    // number exists for.
    // 725 -> 759: the bare-section-sign rewrite. A reference like "§5a" became
    // a link to that section BY TITLE, e.g. `[the "AF_XDP -- declined" section
    // of deferred-and-declined.md](...)`. Measured over docs/: that change
    // added 71 relative .md links and removed 36 (net +35 by a plain regex);
    // this extractor, which counts links between wiki pages only, reads +34.
    // 759 -> 763: the index link to client-examples.md and that page's three
    // links to the harness, library and cookbook. Measured by this gate.
    // 763 -> 772: seven for CT6b/CT6c, pointing every surface that reports the
    // running libpcap at the per-artifact backend table (docs/install.md +3,
    // docs/mcp-tools.md, docs/rest-api.md, docs/tuning-capture.md and
    // docs/mcp-deploy.md +1 each), and two for the RFC 7951 export
    // (docs/rest-api.md and docs/mcp-tools.md each link output-formats.md).
    // Merged from two branches that each counted against 763.
    // 763 -> 766: Invariant "Operator notes are output, never input" in docs/internals/invariants.md (operator notes
    // are output, never input) links section 2 of deferred-and-declined.md and
    // Invariants "Key material is toxic waste" and "One wire shape per concept" rather than restating them. One page, three links;
    // measured by this gate.
    // 766 -> 767: the `--notes` row in docs/cli-reference.md links the notes
    // file format in output-formats.md rather than restating it. Measured by
    // this gate.
    // 767 -> 770: the TUI's operator notes. The two `C` rows in
    // docs/keybindings.md (call flow, raw message) link its new Operator notes
    // section, and the `--notes` row in docs/cli-reference.md links the
    // call-flow keys. Measured by this gate.
    // 770 -> 775: the documented absences and the recipe. docs/mcp.md links the
    // keybindings, the CLI reference and Invariant "Operator notes are output, never input" (three), docs/rest-api.md
    // links section 2 of deferred-and-declined.md (one), and recipe "Send a carrier the capture with your notes on the frames" in
    // docs/examples.md links the TUI's operator-notes keys (one). Measured by
    // this gate.
    // 772 + 12 = 784: the operator-notes branch counted its twelve against
    // 763 and merged after CT6b/CT6c and the RFC 7951 export.
    // 763 -> 771 by the HEP sender roster's pages: docs/keybindings.md +2
    // (the Capture health and HEP senders anchors), docs/mcp-tools.md +2 (the
    // `hep_senders` index row and the pointer from `capture_health`),
    // docs/troubleshooting.md +2 (the symptom row and recipe "Find who feeds the collector and who it refuses"),
    // docs/prometheus-metrics.md +1 (to `GET /v1/hep/senders`) and
    // docs/rest-api.md +1 (to the metrics page). Counted per file against
    // HEAD with this gate's rule; no other page moved.
    // 784 + 8 = 792: the HEP sender roster branch counted its eight against
    // 763 and merged after the three above.
    // 792 -> 793 by docs/internals/testing.md +1: its fixtures row links
    // tests/PROVENANCE.md, the manifest the committed-capture gate reads.
    // Measured by this gate: 792 at HEAD, 793 with that row, and no other
    // docs/ page is in the change.
    // 792 -> 794 by archive input: docs/cli-reference.md +1 (the `-I` row to
    // the new "Archives read like directories" section), docs/troubleshooting.md
    // +2 (the symptom row, and the pointer from the new section to the CLI
    // reference), docs/mcp-tools.md -1 (the rewritten `open_capture`
    // paragraph no longer links `list_captures`). Counted per file against
    // HEAD with this gate's rule; no other page moved.
    // 794 -> 795 by ESP with NULL encryption: docs/troubleshooting.md +1 (the
    // new `ESP not NULL-encrypted` row points at the encapsulations page's
    // "Tunnels above the link layer" section, which states the rule). Counted
    // per file against HEAD with this gate's rule; no other page moved.
    // Merge of the fixtures branch with main: 792 +1 (fixtures) +3 (archive
    // input and ESP) = 796. Each side's attribution is above.
    // 795 -> 816 by the readability pass that added the glossary and the
    // command-line triage tutorial. Attributed per file against HEAD:
    // docs/first-cli-triage.md +7 and docs/glossary.md +3 (both new),
    // docs/tui-walkthrough.md +7 (a glossary link at the first use of each
    // term, and the tutorial), docs/README.md +2 (the two new pages) and
    // docs/install.md +2 (the MCP deployment page the install section had
    // misnamed, and a same-page link to the download section). Every other
    // changed page held its count.
    // 816 -> 815 by the docs index listing each page once. Attributed per
    // file against HEAD: docs/README.md -5 (filter-dsl.md, mcp.md,
    // mcp-deploy.md, mcp-tools.md and architecture.md each appeared twice),
    // docs/encapsulations.md +3 (the new summary table's links to its own
    // sections and to troubleshooting, and the cooked-capture note) and
    // docs/cli-reference.md +1 (the BPF filter note now links to the
    // encapsulations page that carries the detail).
    // 815 -> 836 by the task-first pass over the cookbook, troubleshooting,
    // output and CLI pages. Attributed per file against HEAD:
    // docs/output-formats.md +10 (the "Which output do I want?" table's nine
    // section links and the REST API), docs/troubleshooting.md +6 (the vCon
    // symptom row, the cookbook recipes the how-tos now point at, and the
    // link-type list), docs/examples.md +3 (goal-table rows for recipes "Export one call to a conversation archive as a vCon",
    // 60 and 65, which had none) and docs/cli-reference.md +2 (the "More:"
    // links that replaced two long cells).
    // Merge of docs-readability with main: 795 +41 (docs pass, above) +1
    // (fixtures) = 837.
    // 794 -> 796 by password-protected archives: docs/cli-reference.md +2
    // (the archive section's pointer to the new Archives section, and the
    // Archives section's pointer back). Counted per file against HEAD; no
    // other page moved.
    // 796 -> 798 by the TUI archive password popup: docs/keybindings.md +1
    // (the popup section's pointer to the CLI reference's Archives section)
    // and docs/cli-reference.md +1 (the prompt paragraph's pointer to the
    // popup). Counted per file against HEAD; no other page moved.
    // Merge of archive-passwords with main: 837 +4 (above) = 841.
    // 841 -> 843 by archive passwords on REST and MCP: docs/rest-api.md +1
    // and docs/mcp-tools.md +1, each pointing at the CLI reference's
    // Archives section. Counted per file against HEAD; no other page moved.
    // 837 -> 930 by the site-wave2 prose pass, which replaced bare references
    // ("recipe "Find why a call sounds bad in one direction only"", "7e and 7f", "the 2C tunnel", "Section 4") with links
    // that name their target: about 40 in docs/examples.md, 21 in
    // docs/mcp-deploy.md, 20 in docs/mcp-estate.md, 25 in
    // docs/tuning-capture.md (mostly relabeled, some new) and 8 in
    // docs/real-world-captures.md, plus the six "Start here" links in
    // docs/cli-reference.md. A diff of docs/ counts about 98 link targets
    // added net, the extractor 93; the gap is links inside fences, which the
    // extractor does not count.
    // Merge of site-wave2 with main: 837 +6 (archive passwords) +93 (the
    // prose pass) = 936.
    // 936 -> 939 by the HEP fake IP protocol docs (issue #301): one link each
    // in docs/cli-reference.md (the `--hep-listen` row), docs/troubleshooting.md
    // and docs/internals/subsystem-guide.md, all to the CLI reference's "How
    // --hep-listen reads the transport" section. Counted per file against
    // HEAD; no other page moved.
    // 939 -> 940: docs/cli-reference.md's `--hep-parse` row now points at the
    // same section, since that flag reads HEP by the same rule. Counted per
    // file against HEAD; no other page moved.
    // 940 -> 943: the `--reg-flood-transaction-timeout` row in
    // docs/cli-reference.md, the `reg_flood_transaction_timeout_ms` row in
    // docs/config-reference.md and the reg-flood tuning paragraph in
    // docs/examples.md each link troubleshooting.md#registration-flood-timers.
    // 940 -> 941: docs/internals/build-ci-release.md's release-asset count
    // points at its new "Symbol files" section. Counted per file against
    // HEAD; no other page moved.
    // 941 -> 945: links to the troubleshooting page's new "Send us a crash
    // report" section, measured by swapping each file back to HEAD: +1 in
    // docs/troubleshooting.md (its symptom table), +2 in docs/install.md (the
    // symbol-file row and the release profile), +1 in
    // docs/internals/build-ci-release.md.
    // Merge of DBGSYM-1 with NM1+REG1: 940 +3 (REG1) +5 (DBGSYM-1) = 948.
    // 948 -> 952: docs/client-examples.md's new "Reference-page programs"
    // section links the three pages whose examples the programs are (REST
    // API, Prometheus metrics, MCP deployment) and the capture-tuning page
    // whose `c` blocks are citations rather than examples. Attributed by
    // measurement: with that file swapped back to HEAD the extractor finds
    // 948.
    // 952 -> 959: the capability examples (EX5). docs/client-examples.md +3,
    // linking cookbook recipes "Compare the same call at two nodes", "Run sipnab as a HEP relay" and "Read TLS *and* who the peer was"; docs/examples.md +4, pointing
    // recipes "Compare the same call at two nodes", "Run sipnab as a HEP relay", "Read TLS *and* who the peer was" and "Check a vCon against the schema before a store rejects it" at their runnable example. Attributed by
    // measurement: with either file swapped back to HEAD the extractor finds
    // 956 and 955 respectively.
    // 959 -> 985: the operator tasks (EX6). docs/examples.md +12, pointing
    // recipes "Triage a pcap fast", "Find every failed call, grouped by response code", "Diagnose a one-way audio complaint", "Detect SIP scanners and auto-block via fail2ban", "Find why a call sounds bad in one direction only", "Analyze a capture into one machine-readable verdict", "Measure whether the loss is yours or the network's", "Find the device flooding REGISTER", "Find calls that answered and were never acknowledged", "Export one customer's calls as a smaller capture", "Collect a directory of rotated captures into one analysis" and "Open the same evidence in Wireshark" at their
    // program; docs/client-examples.md +14, the operator-tasks table's twelve
    // recipe links, the cookbook link above it and recipe "Block a scanner with a rule sipnab wrote, after reading the evidence". Attributed by
    // measurement: with either file swapped back to HEAD the extractor finds
    // 973 and 971 respectively.
    // 985 -> 993: the AI tasks (EX7). docs/mcp.md +5, its "Where to go next"
    // row linking the four AI-task sections and the section above them;
    // docs/client-examples.md +3, pointing at triage.py's section, cookbook
    // recipe "Set up the MCP server for a hosted agent" and the filter DSL rather than restating them. Attributed by
    // measurement: with either file swapped back to HEAD the extractor finds
    // 988 and 990 respectively.
    // 993 -> 998: READ-2 links five references that were plain text:
    // docs/vcon.md "the honesty section below" (1) and docs/tls-capture.md's
    // row numbers and "method 3"/"method 4" (4). Attributed by measurement:
    // with either file swapped back to HEAD the extractor finds 997 and 994.
    // 998 -> 999: the cookbook output goldens (EX8). docs/internals/testing.md
    // +1, the gate-roster row for cookbook_recipes_test linking the cookbook
    // it guards. Attributed by measurement: with testing.md swapped back to
    // HEAD the extractor finds 998.
    // 999 -> 1016: the four voice-stack guides (vcon-server.md, vcon-sipnab.md,
    // tfps.md, tfps-sipnab.md) +13 and their docs/README.md index entries +4.
    // Attributed by measurement: with the four pages set aside the extractor
    // finds 1003. 1016 -> 1018: the note on each sipnab guide that links to the
    // other one, about combining their ExecStart drop-ins.
    // 1018 -> 1028: the rtpengine guides. rtpengine-relay.md links
    // rtpengine-sipnab.md twice and its own last section once;
    // rtpengine-sipnab.md links rtpengine-relay.md and rtpengine.md five
    // times; docs/README.md lists both pages.
    // 1028 -> 1036: the Homer guides. homer.md links homer-sipnab.md and its own
    // last section; homer-sipnab.md links homer.md three times and
    // vcon-sipnab.md once; docs/README.md lists both pages.
    // 1036 -> 1045: the Prometheus guides. prometheus.md links
    // prometheus-sipnab.md and its own last section; prometheus-sipnab.md links
    // prometheus.md three times, prometheus-metrics.md and rtpengine-sipnab.md;
    // docs/README.md lists both pages.
    // 1045 -> 1134: the SIP server guides, and the Kamailio and packaged
    // OpenSIPS routes through every add-on guide. Attributed per file against
    // main (046a822b): the four new pages opensips.md +10, kamailio.md +10,
    // opensips-sipnab.md +4, kamailio-sipnab.md +4, each linking its pair, the
    // other proxy's guide, its own one-machine section and the add-on guides
    // that build on it. The add-on guides gained a "Before you start" section,
    // a "With Kamailio" section and a "Tested on" list naming which route ran
    // where, which link the base guides' install steps and the one-machine
    // section instead of restating them: rtpengine-relay.md +10, homer.md +11,
    // prometheus.md +11, vcon-server.md +12 (its Kamailio gap section also
    // links vcon-sipnab.md's), vcon-sipnab.md +7, homer-sipnab.md +2,
    // prometheus-sipnab.md +2, rtpengine-sipnab.md +1, tfps.md +1.
    // docs/README.md +4 lists the four new pages.
    // 1134 -> 1138: the four base guides' Tested on sections each name the
    // "When something does not work" section whose faults were reproduced:
    // opensips.md, kamailio.md, opensips-sipnab.md and kamailio-sipnab.md +1
    // each, attributed per file against HEAD (6fb93c6b).
    // 1138 -> 1154: the add-on guides' rewritten Tested on sections name the
    // sections each run covered (the own-machine, With Kamailio and
    // troubleshooting sections) rather than describing them, and TFPS's pages
    // link each other's install and JSON steps: homer.md +2, prometheus.md +3,
    // rtpengine-relay.md +2, tfps-sipnab.md +3, tfps.md +2, vcon-server.md +3,
    // vcon-sipnab.md +1, attributed per file against HEAD (e9835a61).
    // 1154 -> 1160 by actions and the journal: cli-reference.md links the TFPS
    // guide for the privileges a revert needs; rest-api.md links the journal
    // flags and [action_limits]; config-reference.md links [actions] and
    // [journal] from the sections that depend on them; mcp-tools.md's index
    // row for actions_revert. Attributed per file against 9e839a8a.
    // 1160 -> 1161: output-formats.md's pcap section links examples.md for
    // the decrypted export (PCAPX-DEC). Attributed by measurement: with HEAD's
    // output-formats.md the extractor finds 1160.
    // 1161 -> 1179: docs/threat-model.md adds 17 (ten in-page anchors, seven
    // links to other docs pages) and docs/README.md's index entry for it
    // adds one.
    // 1179 -> 1182 by built-in API HTTPS (`--api-tls-cert`), attributed per
    // file by swapping in HEAD's copy of each changed page: docs/auth.md,
    // docs/cli-reference.md and docs/rest-api.md each measured one fewer
    // with HEAD's text, every other changed page held its count. The three
    // new links all point at rest-api.md's "API TLS" section -- from the
    // auth page's plain-HTTP warning, from the `--api-tls-cert` row, and
    // from the bind-address advice -- rather than restating it.
    // 1182 -> 1185, measured after rebasing onto the API HTTPS change: the
    // MCP bundle docs link the [mcp] config section and
    // the bundle table from the CLI and config references.
    // 1185 -> 1187: the output-file privilege-drop fix links the new
    // troubleshooting section from its symptom table, and the `-O` row in the
    // CLI reference links the note on the drop user under the split section.
    // 1187 -> 1194 by the relay-host media tools, attributed by swapping in
    // HEAD's docs/mcp-tools.md (1187 with it): rtp_stats's relay paragraph
    // links reconcile_orphans, media_diagnostics, explain_attribution and
    // export_audio, and each of those three links back to rtp_stats.
    // 1187 -> 1192: docs/install.md's Upgrade section, measured against HEAD
    // (with HEAD's install.md the count is 1187). The goal-table row to it,
    // and four links from it to the sections each route repeats: the tarball
    // download, the package-manager section twice, and live capture without
    // root.
    // 1187 -> 1210: docs/assurance-case.md adds 21 (nine same-page anchors,
    // twelve into the threat model, fault model and auth pages), and
    // docs/threat-model.md and docs/README.md each gain one link to it.
    // Combined PR: 1194 on main -> 1222 measured = +5 (install.md Upgrade section) +23 (assurance-case.md 21, threat-model.md 1, docs/README.md 1).
    // 1194 -> 1198: the REST API Host allowlist links its new section
    // ("Which Host names the API answers") from auth.md, the
    // --api-allowed-host row and the [api] config section, and the
    // --mcp-allowed-host row links the network-listeners table.
    // 1222 -> 1226 with the API Host allowlist: the four new relative links in
    // its docs (rest-api.md, cli-reference.md, auth.md, threat-model.md).
    // 1194 -> 1199: five, from reproducible builds. install.md's "Rebuild a
    // release and compare it" links build-ci-release.md#reproducible-builds;
    // build-ci-release.md links its own new section from the workflow table,
    // the toolchain section and "Symbol files", and links
    // install.md#rebuild-a-release-and-compare-it. Attributed by measurement:
    // with HEAD's install.md the count is 1198, with HEAD's
    // build-ci-release.md 1195.
    // 1222 -> 1227 with reproducible builds: the five new relative links in
    // build-ci-release.md and install.md (measured: +5, as on the older base).
    // 1226 -> 1231 with reproducible builds (+5, as measured on each base).
    // 1231 -> 1263 with the rtpproxy guides, attributed per file against HEAD:
    // docs/rtpproxy-relay.md +23, docs/rtpproxy-sipnab.md +5, docs/README.md
    // +2 for their index entries, docs/opensips.md +1 and docs/kamailio.md +1
    // for their rows in the "other voice-stack guides" lists.
    // 1263 -> 1275: the fail2ban guides. fail2ban.md links tfps.md,
    // fail2ban-sipnab.md, opensips.md twice and its own troubleshooting
    // section (+5); fail2ban-sipnab.md links fail2ban.md four times and
    // examples.md once (+5); docs/README.md lists both pages (+2).
    // 1275 -> 1280 with the proxy guides' audio calls: opensips.md and
    // kamailio.md each link their sipnab page and rtpengine-relay.md (+2 each),
    // and opensips-sipnab.md's "Tested on" links its own Kamailio section (+1).
    // 1280 -> 1279: fail2ban-sipnab.md no longer links fail2ban.md's install
    // step, from the paragraph about the shipped jail's broken iptables action,
    // which the jail fix removed. Measured on the older base: 1275 -> 1274.
    // 1279 -> 1281: the rtpengine guide audit. docs/rtpengine.md links
    // rtpengine-relay.md twice more: the unit name beside the restart, and the
    // rtpengine 26.3 reconnect note under the Homer destination (+2).
    // 1281 -> 1296: listener TLS. Net added links per file, measured from the
    // diff: config-reference.md +3, mcp-deploy.md +5, cli-reference.md +2,
    // rest-api.md +2, auth.md +1, examples.md +1, prometheus-metrics.md +1.
    // 1296 -> 1297: docs/mcp-tools.md links rtp_stats' wideband fields to
    // mos-and-codecs.md#where-the-wideband-score-appears.
    // 1297 -> 1312: the vCon forwarder (VCON-FWD). Measured per file from
    // the diff: vcon-sipnab.md +5, vcon-store.md +4 (new), vcon.md +3,
    // cli-reference.md +2, README.md (the docs index) +1.
    // 1312 -> 1313: docs/internals/README.md links contrib/README.md, the
    // one site page source outside docs/ (SITE-CONTRIB).
    // 1313 -> 1314: the same sentence links CONTRIBUTING.md, now a site page
    // source too.
    // 1314 -> 1319: the forwarder's settings and store kinds. Net added links
    // per file, measured from the diff: vcon.md +3, config-reference.md +1,
    // cli-reference.md +1 (+2, -1).
    // 1319 -> 1326: the `find_in_captures` job model in docs/mcp-tools.md.
    // Net added links measured from the diff: +8, -1 (the index row that
    // gained a column was rewritten), all to the find_in_captures,
    // find_in_captures_status and cancel_find_in_captures sections.
    // 1326 -> 1327: docs/config-reference.md's Format section links the exit
    // status table in cli-reference.md.
    // 1327 -> 1328: docs/internals/build-ci-release.md's commit-msg paragraph
    // links CONTRIBUTING.md#git-hooks.
    // 1328 -> 1329: docs/internals/build-ci-release.md's version-marker
    // section links its own Hooks section for the generated homepage test
    // count.
    // 1329 -> 1330: docs/internals/vcon.md links section 7.1 of
    // docs/design/vcon.md for where core-03's Dialog Object text went.
    // 1330 -> 1336: MCP over HTTP beside the TUI. docs/mcp.md 4 (its new
    // section's anchor, #see-it-work, and mcp-deploy.md twice), mcp-deploy.md
    // 1 and cli-reference.md 1, each to the new section or from it.
    // 1336 -> 1342: the vCon fetcher's sections link each other. Attributed
    // by counting added `](page.md#anchor)` links per file:
    // docs/cli-reference.md 2, docs/config-reference.md 1, docs/vcon.md 2,
    // docs/vcon-store.md 1.
    // 1342 -> 1345: REST `filter` accepts aliases. docs/rest-api.md 2 (the
    // `filter` row to filter-dsl.md and its #named-aliases section) and
    // docs/filter-dsl.md 1 (Named aliases to rest-api.md#get-v1dialogs).
    // 1345 -> 1347: the public vCon datasets. docs/internals/testing.md 1
    // (to tests/fixtures/vcon-datasets/README.md) and docs/internals/vcon.md 1
    // (to testing.md#the-public-vcon-datasets).
    // 1347 -> 1348: docs/examples.md 1, the Grafana recipe's metrics pitfall
    // linking prometheus-metrics.md.
    // 1348 -> 1346: a bullet in docs/vcon.md and a row in
    // docs/cli-reference.md, each linking vcon-store.md, were removed.
    // 1346 -> 1380: docs/mcp-tools.md 7, the "Which tool finds calls" table
    // linking the section of each of its seven tools.
    // +14: the byte budget and uniform paging in docs/mcp-tools.md.
    // +2: the output-schemas paragraph linking
    // mcp-protocol.md#tool-response-schemas and the server_capabilities
    // section linking #response-bounding.
    // +7: `export_vcon` paging and `vcon_spool_status`: docs/mcp-tools.md 4,
    // docs/mcp-protocol.md 1, docs/vcon.md 1 and docs/vcon-store.md 1.
    // +4: the spool status's REST and CLI doors: docs/mcp-tools.md 2,
    // docs/vcon.md 1 and docs/vcon-store.md 1.
    // 1380 -> 1392: docs/keybindings.md 11 (ten Call List rows linking the
    // view sections they open, and the TFPS observe section linking tfps.md)
    // and docs/rest-api.md 1 (the `filter` parameter row linking
    // filter-dsl.md). Measured on the merged tree.
    // 1392 -> 1396: the Tested on sections that leave a section out link it,
    // docs/tfps-sipnab.md section 3 and docs/vcon-sipnab.md's forwarder
    // section (+2), section 3 links back to #tested-on (+1), and
    // docs/library.md links client-examples.md for tls_plaintext_records (+1).
    // 1396 -> 1426: the Asterisk and FreeSWITCH guides. docs/asterisk.md 5,
    // docs/asterisk-sipnab.md 11, docs/freeswitch.md 4,
    // docs/freeswitch-sipnab.md 6, docs/README.md 4 (one index entry per
    // page).
    // 1346 -> 1524: the MCP tool reference split into an index and one page
    // per tool bundle. Attributed per file against HEAD: docs/mcp-tools.md
    // 234 -> 170 (-64), and the new bundle pages +242 -- signaling 72,
    // core 46, captures 40, security 24, relay 12, server 11, media 10,
    // tfps 10, vcon 9, tls 8. Every other changed page held its count:
    // their links were retargeted, not added. Net +178. Where it comes
    // from: the index's eight group links went (-8); the index gained the
    // bundle table (+10), two links per row of the alphabetical lookup
    // (+144) and two same-page links in its bundle sections (+2); each
    // bundle page opens with three links back to the index (+30). The old
    // index's 72 tool rows moved to the bundle pages' own tool tables (0), and
    // a tool section that links a tool now on another page still counts once.
    // 1524 -> 1534: docs/README.md +10, one entry per bundle page under the
    // MCP tool reference entry, so every page is reachable from the index.
    // 1534 -> 1535: docs/internals/build-ci-release.md +1, the release
    // section's note on the Since column links docs/cli-reference.md.
    // Attributed per file against HEAD: with HEAD's build-ci-release.md the
    // count is 1534, and docs/cli-reference.md, the other changed page, held
    // its count.
    // 1535 -> 1542: the error-message reference. docs/errors.md +4 (Exit
    // codes in the CLI reference, the REST API page, the MCP protocol page,
    // the capture tuning page), and one link to it from each of
    // docs/README.md, docs/troubleshooting.md and docs/cli-reference.md (+3).
    // Attributed per file against HEAD: no link was removed.
    // 1426 -> 1624: the merge of docs/doc-improvements with the 0.5.213
    // batch. Attributed per file against the batch's tree (cde39109):
    // docs/mcp-tools.md 263 -> 181 (-82), and the bundle pages +262 --
    // signaling 74, core 56, captures 40, security 24, vcon 15, relay 12,
    // server 12, media 11, tfps 10, tls 8; docs/README.md +11 (ten bundle
    // pages and the error-message reference); docs/errors.md +4;
    // docs/cli-reference.md, docs/troubleshooting.md and
    // docs/internals/build-ci-release.md +1 each. Net +198.
    // 1426 -> 1438: `analyze_vcon` and reading a vCon with `-I`, from
    // feat/vcon-input, measured on the tree merged with the 0.5.213 batch.
    // docs/mcp-tools.md 5 (its index row, its REST twin, the vcon.md section,
    // `validate_vcon` and the #error-data link naming its refusal reasons),
    // docs/rest-api.md 2 (the MCP twin and the section that writes the
    // vcon.store-shaped container), docs/vcon.md 2 (the MCP tool and the REST
    // route), docs/cli-reference.md 1 (the `-I` row) and docs/examples.md 2
    // (recipe "Analyze a call from a stored vCon"'s index row and its vcon.md link).
    // 1438 -> 1443: the whole-call audio budget: one link each to Audio
    // retention budget from docs/cli-reference.md, docs/mcp-tools.md,
    // docs/vcon-sipnab.md, docs/vcon.md and docs/config-reference.md.
    // 1443 -> 1446: the --since/--until time window: one link each from
    // docs/cli-reference.md, docs/filter-dsl.md and docs/examples.md.
    // 1446 -> 1646: merging docs/doc-improvements into land/2026-10-12c.
    // Attributed per file against HEAD: docs/mcp-tools.md 269 -> 183 (-86),
    // and the bundle pages +268 -- signaling 74, core 56, captures 40,
    // security 24, vcon 20, media 12, relay 12, server 12, tfps 10, tls 8;
    // docs/README.md +11 (ten bundle pages and the error-message reference);
    // docs/errors.md +4; docs/cli-reference.md, docs/troubleshooting.md and
    // docs/internals/build-ci-release.md +1 each. Net +200.
    // 1646 -> 1647: docs/rest-api.md links vcon.md#when-a-container-is-missing-on-purpose
    // from the vCon route's note on --content-deny-header.
    // 1647 -> 1652: docs/filter-dsl.md +2 (the field list's link to Any header
    // by name, and that section's link to Parser constraints) and docs/vcon.md
    // +3 (two links to When the call had not ended, one to Analyze a stored
    // vCon from Read what came back).
    // 1652 -> 1658: no doc change. The link pattern stopped at a `]` inside
    // a code span in the link text, so `` [`[actions]`](#actions) `` and five
    // more like it were neither counted nor checked; `link_targets` reads them
    // now (see a_link_whose_text_is_a_bracketed_code_span_is_found).
    // 1658 -> 1666: named filters. docs/cli-reference.md +2 (the --filter row
    // and the summary list), docs/filter-dsl.md +2 (the Named filters section's
    // two [filters] links), and +1 each in docs/config-reference.md,
    // docs/keybindings.md, docs/mcp-tools-core.md and docs/rest-api.md.
    // 1666 -> 1667: docs/filter-dsl.md's `side` row links [pbx] addresses.
    // 1667 -> 1673: export rules. docs/vcon.md +2 (Write calls by rule links
    // Named filters and the spool contract), docs/config-reference.md +2 (the
    // [[vcon.rule]] section links Write calls by rule and Named filters), and
    // +1 each in docs/rest-api.md and docs/mcp-tools-vcon.md (the `rule`
    // parameter links Write calls by rule).
    // 1673 -> 1676: leg grouping. docs/vcon.md +2 (the `grouping` row links
    // Calls through a PBX or a B2BUA, and that section links [sip]) and
    // docs/config-reference.md +1 (its `grouping` row links the same section).
    // 1676 -> 1678: enrichment. docs/config-reference.md +1 (the
    // [[vcon.enrich]] section links Enrich a call before it is written) and
    // docs/errors.md +1 (the inert --redact entry links Write calls by rule).
    // 1678 -> 1683: live audio. docs/vcon.md +3 (the `live_audio` row links
    // Hear a call while it is in progress, which links the REST API reference
    // and Enrich a call before it is written), docs/config-reference.md +1
    // and docs/rest-api.md +1 (each links Hear a call while it is in progress).
    // 1683 -> 1706: docs/errors.md +21 (the new [[vcon.rule]],
    // [[vcon.enrich]], live-audio and `grouping` entries link the vcon.md
    // sections they explain) and docs/config-reference.md +2 (the [vcon]
    // section's `rule` and `enrich` rows link their key tables).
    // 1706 -> 1709 with the `live` rule key, attributed per file: docs/vcon.md
    // +2 (its rule-table row links the "Follow a call while it is in
    // progress" section, which links "What it does with each container") and
    // docs/config-reference.md +1 (its `live` row links the same section).
    // 1709 -> 1711 for #484, attributed per file: docs/keybindings.md +2
    // (the call flow's `y` row links "Copying text", and that section links
    // the `[display]` table for `mouse_capture`).
    // 1711 -> 1715 for encrypted vCons, attributed per file: docs/vcon.md +3
    // (the opening paragraph, the rule table's `encrypt_to` row and the
    // refusals table link "Encrypt what a rule writes") and docs/config-reference.md +1 (the
    // `encrypt_to` row links the same section).
    // 1715 -> 1719 for the homepage link audit, attributed per file:
    // docs/encapsulations.md +1 (the WebSocket section links `--ws-portrange`)
    // and docs/output-formats.md +3 (three new rows of "Which output do I
    // want?").
    // 1719 -> 1722 for --vcon-fetch-decrypt-key, attributed per file:
    // docs/cli-reference.md +1 (the flag's row links "Fetch an encrypted
    // vCon") and docs/vcon.md +2 (the fetcher's answer table links that
    // section, which links "Encrypt what a rule writes").
    // 1722 -> 1724 for `compress` on [[vcon.rule]], attributed per file:
    // docs/config-reference.md +1 (the `compress` row links "Encrypt what a
    // rule writes") and docs/vcon.md +1 (the rule table's `compress` row
    // links the same section).
    // 1724 -> 1726 for --vcon-fetch-signer-ca, attributed per file:
    // docs/cli-reference.md +1 (the flag's row links "Check who signed it")
    // and docs/vcon.md +1 (the encryption section's key list links it).
    // 1726 -> 1729 for `sealed_updates`, attributed per file: docs/vcon.md +2
    // (the rule table's `sealed_updates` row and the forwarder note link
    // "When an encrypted call changes") and docs/config-reference.md +1 (the
    // `sealed_updates` row links the same section). Then 1729 -> 1730:
    // docs/errors.md +1, the `sealed_updates` refusal's entry links it too.
    // 1730 -> 1731: docs/vcon.md +1, the limits section's B2BUA bullet links
    // "Calls through a PBX or a B2BUA".
    // 1731 -> 1732: docs/vcon.md +1, the encryption section's `live = true`
    // bullet links "When an encrypted call changes".
    // 1732 -> 1735 for the F7 filter summary on status line 3, attributed per
    // file: docs/keybindings.md +2 (the summary paragraph links the
    // `filter_detail` key and the `view_filter_detail` key) and
    // docs/tui-walkthrough.md +1 (it links `view_filter_detail`).
    // 1735 -> 1736 for WTF transcriptions, attributed per file: docs/vcon.md
    // +1 (the WTF paragraph links "Hear a call while it is in progress").
    // 1736 -> 1737 for lawful basis pass-through, attributed per file:
    // docs/vcon.md +1 (the opening links "Enrich a call before it is
    // written").
    // 1737 -> 1738 for SCITT lifecycle statements, attributed per file:
    // docs/cli-reference.md +1 (the `--vcon-forward-scitt-url` row links
    // "Register lifecycle statements with a transparency service").
    // 1738 -> 1739 for the vCon wire-message attachments, attributed per
    // file: docs/config-reference.md +1 (the `sip_messages` row links "The
    // INVITE and the final response").
    // 1739 -> 1740 for vCon key events, attributed per file:
    // docs/config-reference.md +1 (the `dtmf_events` row links "What the
    // Dialog Object says about the call").
    // 1740 -> 1741 for the vCon tags attachment, attributed per file:
    // docs/vcon.md +1 (the "Tags" section links named filters).
    // 1741 -> 1744 for the vCon CC header keys, attributed per file:
    // docs/config-reference.md +1 (the `campaign_header` row links
    // "Contact-center labels") and docs/errors.md +2 (the two new
    // `[[vcon.rule]]` refusals link "Write calls by rule").
    // 1744 -> 1749 for `audio_format`, attributed per file: docs/errors.md +2
    // (the two new entries link "Audio as Ogg Opus" and the rule section),
    // docs/config-reference.md +1 (the `audio_format` row links "Audio as Ogg
    // Opus"), docs/vcon.md +2 (the rule table's `audio_format` row and the
    // inline-budget bullet link the same section).
    // 1749 -> 1754 for the vCon readers' signed, encrypted and gzip forms,
    // attributed per file: docs/vcon.md +3 (the new section links "Encrypt
    // what a rule writes" and "Check who signed it", and "Decrypt one" links
    // the new section), docs/cli-reference.md +1 (the `--vcon-key` row),
    // docs/config-reference.md +1 (the `[vcon_input]` section), and
    // 1754 -> 1756: docs/mcp-tools-vcon.md +1 (`analyze_vcon` links the
    // section) and docs/rest-api.md +1 (`POST /v1/vcon/validate` links it).
    // 1756 -> 1757: docs/cli-reference.md +1, the
    // `--vcon-forward-content-type` row links "What it does with each
    // container".
    // 1757 -> 1760 for `sign_only`: docs/config-reference.md +1 (its row
    // links "Sign without encrypting") and docs/vcon.md +2 (the rule key
    // table links that section, and the section links "A signed, encrypted
    // or compressed container").
    // 1760 -> 1761: docs/cli-reference.md +1, the `--vcon-resign` row links
    // "Re-sign for a long-term archive".
    // 1761 -> 1762: docs/config-reference.md +1, the `sign_cert_url` row
    // links "Name the chain by URL".
    // 1762 -> 1763: docs/keybindings.md +1, the F6 / Ctrl+R row links
    // "Follow each RTP stream in the call flow" in docs/tui-walkthrough.md.
    // 1763 -> 1766: docs/mcp-tools-captures.md +3, `list_captures` links
    // `open_capture` and the vCon reader's forms in docs/vcon.md, and
    // `find_in_captures` links `list_captures`.
    // 1766 -> 1779: `fetch_vcon` and `GET /v1/vcon/fetch/:uuid`, +13 links
    // across docs/cli-reference.md, docs/config-reference.md, docs/vcon.md,
    // docs/mcp-tools.md, docs/mcp-tools-vcon.md and docs/rest-api.md, which
    // link the tool, the route and "Fetch a stored vCon" to each other.
    // 1779 -> 1781: the capabilities sections of docs/mcp-tools-server.md
    // and docs/rest-api.md link the fetch tool and route they report on.
    // 1781 -> 1783: docs/vcon.md links "A signed container" from the
    // fetcher's answer table and from the inline-fetch section.
    // 1783 -> 1786: docs/vcon.md +2, the SIPREC section links the `tel`
    // rule and "The message trace"; docs/examples.md +1, the SIPREC recipe
    // links "A SIPREC recording session".
    // 1786 -> 1788: docs/cli-reference.md +1, the "vCon audio fetch"
    // section links "Fetch the audio a vCon names"; docs/vcon.md +1,
    // the "Audio by URL" list links the same section.
    // 1788 -> 1793: docs/vcon.md +2, the `live_rtp` and
    // `live_rtp_allow_remote` rows link "Send a call's audio as RTP";
    // docs/config-reference.md +1, the `live_rtp` row links it; docs/errors.md
    // +2, the two `live_rtp` entries link it.
    // 1793 -> 1800: `[vcon] uuid_domain`. docs/vcon.md +4 (two links to "The
    // uuid under a domain", one to "What this does not do", one to
    // errors.md), and docs/config-reference.md, docs/errors.md and
    // docs/internals/vcon.md +1 each, linking "The uuid under a domain".
    // 1800 -> 1807 for `vcon_directory_report` and the `--report` vCon
    // section: docs/mcp-tools-vcon.md +2 (its table row links the section,
    // and the section links "Read many containers at once"),
    // docs/mcp-tools.md +2 (the tool's index row links the section and the
    // bundle page), docs/vcon.md +1 (the section links the tool),
    // docs/output-formats.md +1 and docs/cli-reference.md +1 (each links
    // "Read many containers at once").
    // 1807 -> 1809: docs/filter-dsl.md +2, bare filter values. "Basic field
    // matching" links "Values", and the "When a value needs quotes" table
    // links "Named filters".
    // 1809 -> 1815: docs/g729.md's links, and the G.729 links added to
    // docs/README.md, docs/vcon.md, docs/rest-api.md and docs/cli-reference.md.
    // 1815 -> 1949: the documentation rewrite that replaced the engineering
    // notes with how-tos. Attributed per file against 16f7b0ea: the new
    // internals pages carry most of it (operator-guide-notes +15, mcp +14,
    // code-map +10, postmortems +10, internals/README.md +8, profiling +4,
    // vcon +3, rtpengine-control-plane +3), with smaller moves on
    // sip-lint-rules.md +6, the docs/design notes pages, and the MCP tool
    // pages; benchmarks.md and architecture.md lost 3 each. Two in-page links
    // whose targets were renamed (tuning-capture.md "Which ring you get" and
    // the rest-api /tree link) became plain text.
    // 1949 -> 1953: G.729.1. docs/g729.md +2 (the intro links "G.729.1
    // streams", which links "Lost, late and repeated packets"),
    // docs/vcon.md +1 and docs/rest-api.md +1 (`decoded_as` links "G.729.1
    // streams").
    // 1953 -> 1954: docs/filter-dsl.md, the RTCP XR section's link to
    // "What sipnab computes the score from" in docs/mos-and-codecs.md.
    // 1954 -> 1957: capture_identity on every MCP answer about the capture.
    // docs/config-reference.md links mcp-estate.md for the list of answers,
    // and the get_dialog and security_findings return tables each link
    // capture_status.
    // 1957 -> 1962: capture_identity on every REST answer about the capture.
    // docs/cli-reference.md +2 and docs/examples.md +2 (each links
    // mcp-estate.md and rest-api.md for the answers that carry it), and
    // docs/config-reference.md +1 (rest-api.md for the REST list).
    // 1962 -> 1964: capture_identity on timeline, describe_endpoint and
    // runtime_stats. docs/mcp-tools-signaling.md +1 (the timeline return
    // table links capture_status) and docs/mcp-tools-server.md +1 (the
    // runtime_stats reading notes link capture_status).
    // 1964 -> 1977: documentation defects fixed against measured behavior.
    // Attributed per file against HEAD: docs/rest-api.md +11 (the Status
    // codes table gained rows for 409, 413, 422 and 429 and causes for 403
    // and 503, twelve links to the routes and sections that answer them;
    // merging the two `filter` rows of GET /v1/dialogs removed one),
    // docs/cli-reference.md +1 (the new `sipnab g729` section links
    // g729.md) and docs/config-reference.md +1 (the unknown-key note links
    // the `[[vcon.rule]]` section).
    // 1977 -> 1979 with the HEP sender's outage section: the
    // `--hep-send-transport` row in cli-reference.md links it (+1), and
    // rest-api.md's `hep_export` paragraph links it (+1).
    // 1979 -> 1980: config-reference.md's `[hep] send_queue_mib` row links
    // the same section (+1).
    // 1980 -> 1982: --kill-scanner-detect-only. docs/troubleshooting.md +1
    // and docs/fail2ban-sipnab.md +1, each linking the new examples.md
    // section "Detect scanners without answering them".
    // 1982 -> 1983: quoted output shown in full. docs/rest-api.md +1: the
    // export example no longer prints a trimmed container and links the
    // full one in vcon.md instead.
    // 1983 -> 1984: docs/internals/testing.md +1, linking the fault model's
    // "A parser that panics" from the contained-panic tests.
    // 1984 -> 1985: docs/cli-reference.md +1, the `## Queries` section
    // linking the diagnostic aliases it narrows by.
    // 1985 -> 1986: docs/internals/operator-guide-notes.md +1, "Scripted WAV
    // export" linking the `--export-audio` how-to.
    // 1986 -> 1987: docs/mcp-tools-security.md +1, the
    // `evaluate_expectations` note linking the `--expect` how-to "Fail a
    // build on what a capture shows" in cli-reference.md.
    // 1987 -> 1988: docs/cli-reference.md +1, the `--relay-holdings` row
    // linking its how-to "Ask the relay which calls it holds".
    // 1988 -> 1989: docs/mcp-tools-relay.md +1, the `relay_stats` note
    // linking the `query_relay` failure classes.
    // 1989 -> 1990: docs/internals/build-ci-release.md +1, from its new
    // section on the release signature and provenance files. Measurement:
    // with origin/main's build-ci-release.md swapped back in, the extractor
    // reads 1989.
    // 1990 -> 1991: docs/errors.md +1, the `## Exit codes` list linking the
    // exit-code table of cli-reference.md. Attributed per changed page
    // against HEAD: cli-reference.md and mcp-tools-security.md held theirs.
    // 1991 -> 1998 (#617, OpenSIPS topology hiding): cli-reference.md +1,
    // errors.md +1, mcp-estate.md +1, mcp-tools-signaling.md +2 and
    // rest-api.md +1, each a link to opensips-sipnab.md's "Calls through
    // topology hiding"; opensips-sipnab.md +1, its "Tested on" pointing at
    // that section. Counted per page against origin/main 8a7b78ab5.
    // 1998 -> 2004 (#617, the OpenSIPS mapping event): cli-reference.md,
    // config-reference.md, mcp-tools-core.md, prometheus-metrics.md,
    // rest-api.md and troubleshooting.md +1 each, each a link to
    // opensips-sipnab.md's "Have OpenSIPS send the mapping". Counted per page
    // against origin/main 23eb5a0bc.
    // 2004 -> 2020 (#617, the mapping how-to): opensips-sipnab.md +12 (the
    // comparison table's three method links, the how-to's step and
    // troubleshooting cross-references, and the intro's pointer to the
    // how-to), troubleshooting.md +2 (the symptom row's two links),
    // cli-reference.md +1 (the `--hep-listen` row) and config-reference.md +1
    // (the `th_callid_secret_file` row). Counted per page against origin/main
    // e019a2d55: every other changed page held its count.
    // 2020 -> 2027 (REST and authentication how-to steps): docs/README.md +2,
    // the How-to entry for the REST API and API TLS; docs/rest-api.md +3, the
    // failure table linking the Host, auth and limits sections; and
    // docs/tfps-sipnab.md +2, linking its own "Tested on" and "Check that
    // TFPS answers in JSON". Counted per page against origin/main ffd06bfb1;
    // every other page held its count.
    // 2027 -> 2039 (vCon how-to steps): docs/vcon.md +5, docs/vcon-sipnab.md
    // +4, docs/examples.md +1, docs/rest-api.md +1 and docs/vcon-store.md +1,
    // each a link to a new vCon task section or to the page that explains
    // what the step relies on. Counted per page against origin/main
    // ffd06bfb1; every other page held its count.
    // 2039 -> 2055 (MCP how-to steps): docs/examples.md +11, the new recipe 68
    // and its index row linking each tool it runs; docs/mcp-deploy.md +2 and
    // docs/mcp.md +3, linking the bundle, audit, prompt and resource
    // references. Counted per page against origin/main ffd06bfb1; every other
    // page held its count.
    // 2055 -> 2062 (Prometheus and Homer how-to steps):
    // docs/prometheus-sipnab.md +5: the remote-scrape section links Metrics
    // TLS and Scrape sipnab, and its Tested on links Start Prometheus and
    // Grafana, Place a call and the remote-scrape section; docs/homer-sipnab.md +2,
    // linking Start Homer and its own Tested on. Counted per page against
    // origin/main ffd06bfb1; every other page held its count.
    // 2062 -> 2079 (event hooks, plugins and library how-to steps):
    // docs/integrations.md +11, a new page in docs/ that was hand-written for
    // the site alone; docs/plugins.md +2, docs/README.md +1, docs/examples.md
    // +1, docs/fail2ban-sipnab.md +1 and docs/library.md +1. Counted per page
    // against origin/main ffd06bfb1; every other page held its count.
    // 2079 -> 2097 (the fleet inventory, #635): docs/fleet.md +4, its how-to;
    // README.md, auth.md +1 each and cli-reference.md, errors.md,
    // mcp-estate.md, mcp-tools-server.md, mcp-tools.md and rest-api.md +2
    // each, links to fleet.md and its sections or, in mcp-tools.md, to the
    // new tool's section. Counted per page against origin/main.
    // 2097 -> 2113 (the topology-hiding mapping listing and its how-to,
    // #636): README.md +1 (the how-to), cli-reference.md +1 (the
    // `--th-mappings` row's how-to), mcp-tools-core.md +2 (to `th_mappings`
    // and `find_correlated`), mcp-tools-signaling.md +4 (the `th_mappings`
    // row, links to `find_correlated` and `capture_status`, and the how-to),
    // mcp-tools.md +2 (the `th_mappings` index row), prometheus-metrics.md +1
    // (to `GET /v1/th-mappings`), rest-api.md +5 (to `GET /v1/th-mappings`
    // and the how-to, the how-to's two links to opensips-sipnab.md and one to
    // `th_mappings`).
    // 2113 -> 2166 (#634, the media how-tos: docs/relay-statistics.md and
    // docs/call-quality.md, and the stale-statement fixes): relay-statistics.md
    // +8 and call-quality.md +7 (new pages); cli-reference.md +22 (a How-to
    // link on each relay row, `--relay-stats`, `--relay-stats-call`,
    // `--relay-stats-list`, `--relay-stats-interval`, `--relay-compare`,
    // `--relay-holdings`, `--rtpengine-control`, `--rtpproxy-control`,
    // `--api-allow-relay-query` and `--mcp-allow-relay-query`, and on the rows
    // of `--max-lost-sequences`, `--quality-interval`, `--quality-threshold`,
    // `--on-quality-exec` and the eight quality-band flags); examples.md +4
    // (two relay recipes, the thresholds recipe and the audio recipe's G.729
    // row); README.md +2 (the two How-to entries); rtpengine.md +2; and
    // troubleshooting.md +2 (to the call-quality page and its troubleshooting
    // list); keybindings.md, mcp-tools-relay.md, mos-and-codecs.md,
    // rest-api.md, rtpengine-sipnab.md and tui-walkthrough.md +1 each.
    // Counted per page against origin/main 9124a6f08: every other changed page
    // held its count.
    // 2166 -> 2168 (#632) by docs/mcp-estate.md's HEP collection steps: +1
    // to homer.md for the OpenSIPS tracer lines, +1 to the cookbook's memory
    // budget recipe from the sizing step. Counted against origin/main
    // 9124a6f08.
    // 2168 -> 2234 (#638) by the operations pages, counted per file against
    // origin/main 9124a6f08: docs/run-as-a-service.md +22 (new),
    // docs/troubleshooting.md +20 (the operations sections), docs/install.md
    // +10, docs/auth.md +3, docs/examples.md +2, docs/mcp-deploy.md +2,
    // docs/prometheus-metrics.md +2, docs/rest-api.md +2, docs/README.md +1,
    // docs/config-reference.md +1 and docs/mcp-estate.md +1.
    // 2234 -> 2235 (#639, the TUI refusal of a `[[vcon.rule]]`): docs/errors.md +1,
    // the new entry's link to the config search order in
    // config-reference.md. Every other page held its count.
    // 2235 -> 2237 (#642, the persistence gate covers every content writer):
    // docs/README.md +1, the how-to index entry for "Stop writing call
    // content partway through a run"; docs/vcon.md +1, that how-to's link to
    // what the gate covers in rest-api.md. The how-to's renamed anchor
    // changed two existing links and no count. Every other page held its
    // count.
    // 2237 -> 2247 (feat/surface-relay-polled, the polled relay reading and
    // its how-to): cli-reference.md +1 (the `--relay-stats-interval` row's
    // how-to), mcp-tools-relay.md +2 (the `relay_stats_polled` row and the
    // how-to), mcp-tools.md +2 (its index row), relay-statistics.md +3 (the
    // how-to's links to Before you start, the route and the tool), rest-api.md
    // +1 (the how-to) and rtpengine.md +1 (to the route). Counted per page
    // against origin/main 706e0e087; the train's other pages held their
    // counts.
    // 2247 -> 2326 (#640, the capture how-tos, one change): docs/hep.md +19,
    // docs/least-privilege.md +11, docs/archives.md +5 (the three new pages:
    // their tables of contents, step and troubleshooting cross-references, and
    // the reference sections they point at); docs/examples.md +15 (the HEP
    // server blocks, pitfalls and restart lines link hep.md or
    // freeswitch-sipnab.md; the root recipe links least-privilege.md; two
    // goal-table rows and the new live-capture and replay recipes' links);
    // cli-reference.md +10 (the `-L`, `-H`, `--sandbox`, `--seccomp`,
    // `--setup-caps`, `--chroot`, `--srtp-keys`, `--strip-secrets` and
    // `--pcap-export-mode` rows and the Archives section link the task pages);
    // README.md +3 (the three index entries); troubleshooting.md +3 (the
    // export line and the two archive lines); tuning-capture.md +3; install.md
    // +2; mcp-estate.md +2; homer-sipnab.md +1; tls-capture.md +1; and the
    // pages that already discussed HEP now link hep.md: rest-api.md +2 (the
    // export counts and the sender roster), mcp-deploy.md +1 (the listener
    // guard) and vcon.md +1 (the HEP-fed live run). Counted per page against
    // origin/main 9124a6f08, and again on the train's tree, where
    // least-privilege.md has one more: its link to troubleshooting.md's
    // output-file section, from the correction that `-O` is created after the
    // drop.
    // 2326 -> 2380 (#641, the analysis how-tos): capture-queries.md +11,
    // follow-a-call.md +6 and expectations.md +5, their own links;
    // cli-reference.md +5; mcp-tools-captures.md +5 (to the find-in-files
    // section of capture-queries.md); examples.md +4; tui-walkthrough.md +4
    // (+5, -1); README.md +3; mcp-estate.md +3; filter-dsl.md +2; plugins.md
    // +2; asterisk-sipnab.md, freeswitch-sipnab.md, mcp-deploy.md and
    // mcp-tools-security.md +1 each. Same-page anchors counted. Counted per
    // page against origin/main 9124a6f08.
    // 2380 -> 2381 (#626): internals/build-ci-release.md +1, the `test` and
    // `test-results` entry of "What actually gates a merge" linking its new
    // section "The suite in shards". Counted against origin/main 9124a6f08.
    // 2381 -> 2382 (CSV-FORMULA-INJECTION): tui-walkthrough.md +1, the CSV
    // save note linking keybindings.md for the guarded characters. Counted
    // against origin/main ac4928010.
    // 2382 -> 2390 (SG2 relay sessions): cli-reference.md +3 (the
    // --relay-sessions row's two and its section's how-to link),
    // keybindings.md +1, mcp-tools-relay.md +1 net (one row link rewritten,
    // one added), relay-statistics.md +1, rest-api.md +1, README.md +1.
    // 2390 -> 2391 (TUI-LOST-TERMINAL-SPIN): troubleshooting.md +1, the
    // symptom-table row for a terminal interface that outlives its
    // terminal. Counted against origin/main 0695a5fbb.
    // 2391 -> 2392 (STDIN-READ-IGNORES-STOP): troubleshooting.md +1, the
    // symptom-table row for a run that ignores SIGTERM while it waits for
    // input. Counted against origin/main 653e42f21.
    // 2392 -> 2406 (#664, engine selection): relay-engines.md +8 (new: seven
    // links to other pages and one to its own section), cli-reference.md +3
    // (the how-to links of the three new flag rows), config-reference.md +1,
    // README.md +1 and relay-statistics.md +1. Counted against origin/main.
    // 2406 -> 2409 (#664 follow-up, engines from ng control traffic):
    // relay-engines.md +2 (the intro's link to the new section, and the
    // HEP setup's link to rtpengine-sipnab.md), cli-reference.md +1 (the
    // how-to link of the --rtpengine-ng-engine row). Counted per file
    // against origin/main 88679170e.
    // 2409 -> 2414 (#664 follow-ups, every listed engine): relay-engines.md
    // +4 (#ask-about-a-call once, #ask-about-a-call-sipnab-has-seen-nothing-for
    // twice, #opensips-and-kamailio once) and rtpengine-sipnab.md +1 (its
    // link to the new startup section). Counted per file against origin/main
    // 86a902663.
    // 2414 -> 2418 (FLEET-P0.1 and P0.2): fleet.md +4, from 4 to 8: the
    // intro's links to its two new sections, the troubleshooting entry's link
    // to the refused-sender section, and the rotation section's link to
    // rest-api.md#get-v1inventory. The removed "mixed HEP HMAC version" entry
    // lost its link to config-reference.md and the new section gained one.
    // Counted per file against origin/main fd7d466e6.
    // 2418 -> 2427 (fleet center P1): fleet.md +4 (the intro's link to "Run a
    // fleet center", and the section's links to the CLI reference, to
    // GET /v1/inventory and to the errors page's new section), cli-reference.md
    // +2 (the `sipnab fleet serve` paragraph and the --token-scope row),
    // errors.md +1, auth.md +1 and rest-api.md +1 (each to "Run a fleet
    // center"). Counted per file against origin/main f8705d984.
    // 2427 -> 2461 (TOP3-MTLS, client certificates): mtls.md +19 (20 links,
    // one an absolute GitHub URL the filter skips), cli-reference.md +6 net
    // (the four flag rows, the fleet serve bullet and the examples, less the
    // two rows rewritten in place), config-reference.md +2, errors.md +2,
    // auth.md, fleet.md, mcp-deploy.md, rest-api.md and README.md +1 each.
    // Counted per file against origin/main b5cb8b61c.
    // 2461 -> 2465 (fleet member): fleet.md, errors.md, cli-reference.md and
    // config-reference.md +1 each, every one to "Make an instance a fleet
    // member". Counted per file against origin/main b5cb8b61c.
    // 2465 -> 2471 (SDP-ORIGIN-REUSE): follow-a-call.md +2 (to "Make the match
    // exact" and "When an SDP origin counts"), mcp-tools-signaling.md +2 (the
    // sdp_origin row and the get_call_tree example's link to find_correlated),
    // cli-reference.md +1 and mcp-estate.md +1 (each to "When an SDP origin
    // counts"). Counted per file against origin/main 0c789238c.
    // 2471 -> 2481 (LATEST-MESSAGE-AT): output-formats.md +4 (the how-to's
    // links to the API check, the tail route, tail_dialogs and its own "When
    // the two differ"), mcp-tools-signaling.md +2, mcp-tools-core.md,
    // rest-api.md, tuning-capture.md and internals/testing.md +1 each, to
    // "Which dialog time to read". Counted per file against origin/main
    // c736934f3.
    // 2481 -> 2482 (PIPEFAIL-GREP-Q-SWEEP): testing.md's new gate roster row
    // links CONTRIBUTING.md's new shell section (+1); no other wiki page changed.
    // 2482 -> 2487 (RELAY-ENGINE-FOLLOWUPS-2): relay-engines.md links its two
    // new sections from the startup section (+2), rtpengine.md links the
    // budget section (+1), and internals/testing.md links both (+2). Counted
    // against origin/main 5dc6e5f5b.
    // 2487 -> 2489 (OPS2, root-only input files): least-privilege.md +2, the
    // step-table row and the troubleshooting row, both to "Read capture files
    // only root can read". Counted per file against origin/main d73a692ea.
    // 2489 -> 2494 (RELAY-S0): the new section "Choose how many held calls
    // one ask covers" in relay-statistics.md is linked from that page's
    // holdings list (+1), and from cli-reference.md's --relay-holdings-max
    // row, relay-engines.md's sessions section, mcp-tools-relay.md's
    // max_calls text and rest-api.md's sessions route (+1 each). Counted per
    // file against origin/main 82472045e.
    // 2494 -> 2498 (RELEASE-FAST C): internals/build-ci-release.md links its
    // new "Advertising a release" section twice and uprobe-capture.md's
    // ledger once, and internals/uprobe-capture.md links that section (+4).
    // 2498 -> 2500 (RELEASE-FAST D): build-ci-release.md's eBPF bullet and
    // its Homebrew tap paragraph link the new "After the release" section
    // (#after-the-release).
    // 2500 -> 2501 (3c, tail cursor and earliest_message_at): output-formats.md
    // links its new section "Follow changes with a tail cursor" from its
    // steps (+1) and rest-api.md's tail route links it (+1);
    // mcp-tools-signaling.md's tail_dialogs text links it in place of the
    // list_dialogs and "Which dialog time to read" links it dropped (-1).
    // 2501 -> 2502 (TEST-CHILD-ORPHAN): internals/testing.md +1, the support
    // table's link to "Children end with their test".
    // 2502 -> 2504 (RELEASE-FAST E): build-ci-release.md's pointer to "The
    // release train" (#the-release-train) and that section's prerequisite
    // link to #after-the-release.
    // 2504 -> 2512 (web console): rest-api.md +6, the "Web console" section's
    // links to its own page's key, authentication, TLS and Host sections and
    // to mtls.md; cli-reference.md +1 and config-reference.md +1, the
    // `--api-console` row and the `[api] console` row linking that section.
    // 2512 -> 2513 (TUI-HELP-FLOW-S): keybindings.md +1, the Call flow
    // table's new `S` row links to #relay-statistics.
    // 2513 -> 2516 (TUI-CLEAR-CONFIRM): keybindings.md +3, the `Ctrl+L`, `i`
    // and `I` rows link to #clear-confirmation.
    // 2516 -> 2517 (RELEASE-TRAIN-TAG-RACE): build-ci-release.md's release
    // train steps link the new "Before the tag" section (#before-the-tag).
    // 2517 -> 2521 (fleet center store encrypted at rest): fleet.md +2, the
    // center prerequisite's link to "Encrypt the center's store" and that
    // section's link to "Step 1: start the center"; cli-reference.md +1 and
    // errors.md +1, each a link to "Encrypt the center's store".
    // 2521 -> 2522: fleet.md +1, the prerequisite's link to "Upgrade a center
    // that stored in clear".
    // 2522 -> 2525 (CONSOLE-FLAG-WITHOUT-API): rest-api.md +2, "What the
    // console needs" and the troubleshooting table link to
    // #the-console-without-the-api; errors.md +1, the refusal's entry links
    // to the same section.
    // 2525 -> 2527 (OPS batch 4): errors.md +1, the permission-refusal
    // entry's link to troubleshooting.md's "Live capture says Permission
    // denied"; install.md +1, to "Install with your package manager" from
    // the paragraph on hosts without libpcap.so.0.8.
    // 2527 -> 2531 (fleet call records): fleet.md +2, the center's
    // introduction linking "Push call records to the center" and that
    // section's prerequisite linking "Make an instance a fleet member";
    // config-reference.md +1 and errors.md +1, each a link to "Push call
    // records to the center".
    // 2531 -> 2552 (DOCS-HOWTO-GAP, first batch: the "Before you start",
    // "Check that it worked" and "When something does not work" sections):
    // install.md +8 (one of them to troubleshooting.md's "Live capture says
    // Permission denied"), first-cli-triage.md +6, tui-walkthrough.md +6,
    // expectations.md +1; follow-a-call.md +1 -1 (its link to "Make the match
    // exact" was reworded, not added).
    // 2552 -> 2557 (OPS batch 5): install.md +2 (the local-build list's
    // link to "Capture live traffic in the container", and that section's
    // link to troubleshooting.md's "Live capture says Permission
    // denied"); troubleshooting.md +1 and errors.md +2, each a
    // link to install.md's "Capture live traffic in the container".
    // 2557 -> 2564 (DOCS-HOWTO-GAP, second batch): uprobe-walkthrough.md +4
    // (its "Before you start", "Check that it worked" and the new
    // troubleshooting row link four of its own sections), plugins.md +1,
    // g729.md +1, least-privilege.md +1 (to install.md).
    // 2564 -> 2577 (DOCS-HOWTO-GAP, third batch): tuning-capture.md +6 (its
    // "Before you start" links install.md and one of its sections, and its
    // troubleshooting table four of its sections), theme-guide.md +6 (two
    // links to config-reference.md and four to its own sections),
    // tls-capture.md +1 (to install.md).
    // 2577 -> 2587 (DOCS-HOWTO-GAP, fourth batch): rest-api.md +2 and
    // mcp-deploy.md +1, each "Before you start" linking sections of its page;
    // auth.md +7 (its "Before you start" links one of its sections and its
    // troubleshooting table six).
    // 2587 -> 2593 (HEP-LISTEN-CONFIG-KEYS): hep.md +4 (config-reference.md,
    // its own "Have your SIP server send HEP" and "Require a shared secret",
    // run-as-a-service.md) and config-reference.md +2 (its [hep] section and
    // hep.md's new section).
    // 2593 -> 2594 (failed fleet append, merged after the HEP keys):
    // errors.md +1, the sealed layer's refusal list links to fleet.md's
    // "Encrypt the center's store".
    // 2594 -> 2595 (TLS-CAPTURE-NO-KEYLOG-SILENT): errors.md +1, the entry of
    // the no-TLS-key message links tls-capture.md.
    // 2595 -> 2608 (DOCS-HOWTO-GAP, fifth batch): mcp.md +5 (its "Before you
    // start" two, its check one, its troubleshooting table two), mcp-estate.md
    // +4 (its check one, its troubleshooting table three), integrations.md +4
    // (three entries in its contents list and one in "Before you start").
    // 2608 -> 2609 (PRIVILEGE-TEST-LEAVES-SUDO-CHILD-WHEN-CUT-SHORT, merged
    // after the entries above): testing.md's helper table row for
    // root_run.rs links its own section "Children end with their test" (+1).
    // 2609 -> 2620 (fleet history store): +11, each to or inside fleet.md's
    // "Keep call history at the center": install.md +6 (the build table's
    // musl and -noaudio rows), fleet.md +3, cli-reference.md +1, errors.md +1.
    // 2620 -> 2637 (DOCS-HOWTO-GAP, sixth batch, +17): vcon.md +9 (three in
    // "Before you start", three links to that section, three in its table of
    // export failures), vcon-harness.md +3 and vcon-server.md +2 (their
    // prerequisites), vcon-store.md +1 and vcon-sipnab.md +1 (their
    // prerequisites), tls-capture.md +1 (the row for holes in TCP streams).
    // 2637 -> 2642 (DOCS-HOWTO-GAP, seventh batch, +5): one link in the
    // prerequisites of each of rtpengine.md, rtpengine-relay.md,
    // rtpproxy-relay.md, rtpengine-sipnab.md and rtpproxy-sipnab.md.
    // 2642 -> 2648 (fleet heartbeat history): +6. fleet.md +5 (one from
    // "Keep call history at the center" to the new "Keep heartbeat history
    // at the center", and four inside the new section: two to "Keep call
    // history at the center", two to "Run a fleet center"), cli-reference.md
    // +1 (the new section).
    // 2648 -> 2649 (one history file for each filing): +1 in fleet.md, from
    // "Keep heartbeat history at the center" to the new section "The files
    // of the history store".
    // 2649 -> 2650 (MACOS-JOBS-NOT-ACQUIRED-TURN-RUNS-RED, +1):
    // build-ci-release.md's workflow row links "A job no runner took".
    // 2650 -> 2655 (DOCS-HOWTO-GAP, eighth batch, +5): the prerequisites of
    // opensips-sipnab.md +2, kamailio-sipnab.md +1, asterisk-sipnab.md +1 and
    // freeswitch-sipnab.md +1.
    // 2655 -> 2657 (install steps run again, +2): opensips.md links its source
    // build from "Install the 4.0 packages" and from its troubleshooting entry
    // for a machine the packages are not built for.
    // 2657 -> 2659 (NOAUDIO-PACKAGES-LACK-VCON, +2): install.md's .deb and
    // .rpm sections link the vCon page where they say the -noaudio package
    // carries the export.
    // 2659 -> 2662 (DOCS-HOWTO-GAP, ninth batch, +3): the prerequisites of
    // homer.md, prometheus.md and tfps-sipnab.md, one link each.
    // 2662 -> 2668 (DOCS-HOWTO-GAP, last batch, +6): the prerequisites and
    // the check of homer-sipnab.md, prometheus-sipnab.md and
    // fail2ban-sipnab.md, two links each.
    // 2668 -> 2673 (MCP-SEARCH-REGEX, +5): mcp-tools-core.md links its own
    // "Regular expressions" heading and the how-to in mcp.md (+2); the how-to
    // links the `search_messages` reference, "See it work" and
    // filter-dsl.md (+3).
    // 2673 -> 2678 (fleet history compression, +5): four links in
    // docs/fleet.md to and from "Upgrade a center to compressed history
    // files" (two to the section, one to "Keep call history at the center",
    // one to the error reference) and the error reference's link to the
    // section.
    // 2678 -> 2679 (fleet history reads the selected rows, +1): the link
    // from "Keep heartbeat history at the center" in docs/fleet.md to "The
    // files of the history store", which now holds the read times.
    // 2679 -> 2687 (COMMANDS-KEEP-ROOT, +8): docs/fleet.md 2 and the CLI
    // reference 1, to "Run the center as a service"; docs/vcon-store.md 1,
    // the error reference 1 and threading.md 1, to "Commands that do not
    // capture"; docs/least-privilege.md 1, to g729.md; threading.md 1, to
    // its own "Commands that end before the launch".
    // 2687 -> 2688 (CHANGELOG merge gate): build-ci-release.md's list of
    // the pre-commit hook's gates links "After a merge of main".
    // 2688 -> 2689 (key rotation keeps the old store key, +1): the link from
    // step 4 of "Encrypt the center's store" in docs/fleet.md to "Keep call
    // history at the center", which holds the entry for a key that is not
    // loaded.
    // 2689 -> 2697 (`sipnab fleet verify`, +8): docs/fleet.md 3 (two to its
    // own "Verify the history store", one to the "Fleet verify" section of
    // errors.md); docs/errors.md 3 (two to that how-to, one to its own "Fleet
    // center"); docs/cli-reference.md 1 and docs/least-privilege.md 1, both
    // to the how-to.
    // 2697 -> 2698 (CAPTURE-RESOLVE-AS-ROOT): docs/errors.md's entry for the
    // TMPDIR refusal links to "Read capture files only root can read" in
    // least-privilege.md.
    // 2698 -> 2700 (CAPTURE-RESOLVE-AS-ROOT, --chroot): docs/errors.md's entry
    // for the --chroot refusal links "Confine it to a directory", and
    // least-privilege.md's archive bullet links the same section.
    // 2700 -> 2706 (a center answers 503 while it starts, +6): docs/fleet.md
    // 4 (three to its new "What the center answers while it starts", one
    // from it to "The files of the history store"); docs/errors.md 2 (one
    // to its own "A `503` while the center starts", one to that section of
    // fleet.md).
    // 2706 -> 2707 (HTTPS-BODY-SHORT-READ-ACCEPTED): docs/errors.md's entry
    // for a --vcon-fetch answer cut short links the list of its forms.
    // 2707 -> 2709 (G729-INSTALL-DOWNLOADS-AS-ROOT): docs/cli-reference.md's
    // `--user` of `sipnab g729 install` and docs/errors.md's entry for a failed
    // download link "Install as root" in g729.md; least-privilege.md's link to
    // g729.md became a link to that section (no change).
    // 2709 -> 2716 (TUI-FILTER-EXPRESSION, #841, +7): docs/tui-walkthrough.md
    // 6 (its "Filter with an expression" links filter-dsl.md, the `[filters]`
    // and `[filter]` sections of config-reference.md, and its own "Before you
    // start", "Open a capture" and, from "Search and filter", the new
    // section); docs/keybindings.md 1 (the Expression bullet links that
    // section; its filter-dsl.md link moved from the tip to the bullet, no
    // change).
    // 2716 -> 2720 (TUI-FILTER-FOLLOWUPS, +4): docs/tui-walkthrough.md 3
    // ("Look up the fields and operators" links filter-dsl.md twice, "Run the
    // same filter from a shell" links the "Copying text" section of
    // keybindings.md); docs/keybindings.md 1 (the call list's `Y` row links
    // "Run the same filter from a shell").
    // 2720 -> 2722 (TUI-FILTER-FOLLOWUPS, F2 save, +2): docs/keybindings.md 1
    // (the filter popup's `F2` row links "Save the dialog's filter under a
    // name"); docs/errors.md 1 (the `[filters] already defines` entry links
    // that section).
    // 2722 -> 2755 (named filters over REST and MCP, +33): docs/rest-api.md
    // 8 (the `named` row, the two route sections and two how-tos; its sample
    // capture link is not intra-docs); docs/mcp-tools-signaling.md 14 (the
    // `list_named_filters` section and row, `validate_filter`'s position
    // paragraph; its sample capture link is not intra-docs);
    // docs/mcp-tools-core.md 4, docs/filter-dsl.md 3, docs/mcp-tools.md 2,
    // docs/mcp-tools-security.md 1 and docs/mcp-tools-vcon.md 1 (the `named`
    // rows and the index row).
    // 2755 -> 2756 (F2-SAVE-UNWRITABLE, +1): docs/keybindings.md 1 (the
    // filter dialog's F2/F3 paragraph links "Save the dialog's filter under
    // a name").
    // 2756 -> 2758 (WC2a stability page, +2): docs/README.md 1 (its index
    // line for docs/stability.md) and docs/stability.md 1 (the changelog).
    // 2758 -> 2760 (contributed TUI keys, +2): docs/tui-walkthrough.md 2,
    // "Set how the TUI starts" (config-reference.md and errors.md).
    // 2760 -> 2763 (sngrep mode, #884, +3): docs/keybindings.md 1 (its sngrep
    // mode section links the how-to) and docs/tui-walkthrough.md 2, "Use
    // sngrep's keys and colors" (config-reference.md and keybindings.md).
    // 2763 -> 2764 (relay rates, +1): docs/cli-reference.md's
    // `--relay-sessions` row links "Read the rate media arrives at".
    // 2764 -> 2765 (MEM-2, +1): docs/tls-capture.md 1, the bounds paragraph
    // links the error reference.
    // 2765 -> 2764 (FILE-2 a, -1): docs/run-as-a-service.md "Rotate the audit
    // and provenance files" no longer links "Write a unit of your own"; its
    // verify example is now a stdio run, not a run of that unit.
    // 2764 -> 2765 (security.txt, +1): docs/install.md's "I want to" table
    // links its new "Report a security problem" section.
    // 2765 -> 2769 (FILE-2 b, +4): docs/cli-reference.md's `--min-free-disk`
    // row and exit-code `4` row link "Stop a capture before the disk fills",
    // and that how-to links "Write a unit of your own" and "Change the
    // packaged unit with a drop-in".
    // 2769 -> 2770 (FILE-2 c, +1): docs/troubleshooting.md "Send us a crash
    // report" links "How many crash reports sipnab keeps".
    // 2770 -> 2776 (IP fragments, #926, +6): docs/troubleshooting.md 2 (the
    // "Find your symptom" row and the section's link to encapsulations.md),
    // docs/encapsulations.md 1, docs/errors.md 1, docs/prometheus-metrics.md 1
    // and docs/rest-api.md 1 (each links "Requests missing, replies present").
    // 2776 -> 2780 (STDOUT-EBADF-SILENT-SUCCESS, +4): docs/cli-reference.md's
    // exit-code `6` row and docs/errors.md's first-failure entry link "Notice
    // when sipnab cannot write standard output"; docs/output-formats.md 2 (the
    // NDJSON how-to's troubleshoot item links that how-to, and that how-to's
    // troubleshoot item links back).
    // 2780 -> 2782 (TFPS pin to 68628398, +2): docs/tfps.md "Tested on" links
    // its own "Install TFPS" step, which now builds a later commit, and that
    // step links "Tell it which sources to trust" for the installer's `10/8`.
    // 2782 -> 2783 (#969, +1): docs/examples.md's "N of M stream(s)" row links
    // "Export a WAV from the TUI".
    // 2783 -> 2787 (CSV-CONFIGURED-COLUMNS, +4): docs/config-reference.md's
    // `csv_columns` row links "Save the call list's columns as CSV"; that
    // how-to in docs/tui-walkthrough.md links "File Locations", "Save what you
    // found" and docs/errors.md.
    // 2787 -> 2788 (EXIT-POPUP-NAVIGATION, +1): docs/g729.md's G.729 offer
    // links "Confirmation dialogs" in docs/keybindings.md.
    // 2788 -> 2792 (HTTP-EARLY-ANSWER, #976, +4): docs/rest-api.md's "A refusal
    // sent before sipnab reads the body ends the connection" links mcp.md,
    // fleet.md, prometheus.md and its own "Getting started".
    // 2792 -> 2797 (AUDIO-EXPORT-ONE-STREAM, +5): docs/examples.md,
    // docs/mcp-tools-media.md, docs/errors.md, docs/rest-api.md and
    // docs/cli-reference.md each link "Listen to one stream of a call" in
    // docs/call-quality.md.
    // 2797 -> 2798 (post-quantum key exchange, +1): docs/vcon.md's
    // "Post-quantum key exchange to the store" links SECURITY.md.
    const EXPECTED_WIKI_LINKS: usize = 2798;
    // Raised 459 -> 460 when SRC1 stage 1 shipped: docs/cli-reference.md's
    // `--hep-listen` row now points at cookbook recipe "Take signaling from HEP and media off the wire, in one process" in docs/examples.md
    // rather than restating how to pair `-L` with `-d`. Attributed per file
    // against HEAD before the number moved — docs/examples.md gained recipe "Take signaling from HEP and media off the wire, in one process"
    // itself, whose links are all external (GitHub handles and a repo path),
    // so it held its count, and the site mirrors are not walked by this
    // extractor at all.
    // Raised 441 -> 459 by doubling the cookbook from fourteen recipes to
    // twenty-eight. Attributed per file, measured rather than assumed:
    // docs/examples.md +17 and docs/tuning-capture.md +1. The site mirrors
    // gained the same links again (+17 and +1) and are deliberately NOT in
    // this figure -- the extractor walks docs/ only, which is why the delta is
    // 18 and not 36.
    //
    // Of the 17: fourteen are rows in the page's own "What do you want to do?"
    // table, one per new recipe, which is what makes a recipe reachable rather
    // than merely present. The other three are cross-references the new
    // recipes make instead of restating -- two to the capture-tuning page (the
    // drop-counter recipe, and `--cores` meaning something different on a live
    // device) and one to the plugins page. tuning-capture.md's single link
    // points at output-formats.md, where the same counters appear again on the
    // API's capture-quality object.
    // 385: `docs/mos-and-codecs.md` +1. The new "Declaring an impairment factor
    // sipnab does not have" section points at "AMR-WB — published, and
    // mode-dependent" further down the same page rather than restating why a
    // wideband `Ie` cannot go in `[media.codec_ie]`. Attributed per file against
    // HEAD before this number moved: it is the only counted link any staged .md
    // gained, and every other page held its count exactly.
    // 460 -> 464: the documentation sweep after the 0.5.118 throughput
    // regression, attributed per file against HEAD. docs/README.md +3 -- MCP
    // had no entry in the How-to list at all, so the new one links the guide,
    // the deployment tutorial and the tool reference rather than restating
    // any of them. docs/architecture.md +1, pointing at design/mcp-write-back
    // .md from the sentence that says no MCP tool mutates the analysis, so the
    // reason lives in one place. Every other changed page held its count.
    // 464 -> 467: splitting docs/mcp-deploy.md into docs/mcp-estate.md.
    // Attributed per file against HEAD. docs/README.md +1 for the new How-to
    // entry. docs/mcp-deploy.md's six same-page anchors into the moved
    // sections became cross-page links to mcp-estate.md, and the extracted
    // text's own links back into what stayed behind became cross-page links
    // the other way -- those are counted links where a same-page `#anchor` is
    // not, which is where the remaining +2 comes from.
    // 467 -> 471 by MCPX5's `get_capture_report` section in docs/mcp-tools.md:
    // it links analysis.rs, get_dialog_report, render_ladder and
    // capture_status rather than restating what each already says. Four links,
    // one page -- the site mirror is generated and this gate reads docs/.
    // 471 -> 472 by MCPX2's `aggregate_dialogs` section, which links
    // positioning.md for the one-dimension cap rather than re-arguing it.
    // 472 -> 473 by the response-class section in docs/filter-dsl.md, which
    // links sip-response-codes.md to say what response_class is NOT: that page
    // classifies by what a code means for a CALL, and this field is the
    // numeric IANA registry. Naming the difference beats re-arguing it.

    assert_eq!(
        seen, EXPECTED_WIKI_LINKS,
        "extractor found {seen} wiki links, expected {EXPECTED_WIKI_LINKS}. \
         More is fine — bump this. FEWER means the regex stopped matching and \
         the anchor checks above it silently narrowed."
    );
    assert!(
        problems.is_empty(),
        "{} broken wiki docs link(s):\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}

/// The root community-health files cross-reference each other by relative
/// path, and nothing above covers them: `wiki_source_files()` walks `docs/`
/// and `website_docs_files()` walks the Zola content, so a rename of
/// `SECURITY.md` would break `SUPPORT.md` and `MAINTAINERS.md` in silence.
///
/// These are the files a first-time reader lands on from the GitHub sidebar,
/// which makes a dead link here more expensive than one buried in the
/// reference, not less.
#[test]
fn root_community_file_links_resolve() -> Result<(), TestError> {
    /// Root community links the extractor is expected to find.
    ///
    /// 46 across the root community files listed below. Raise it only after
    /// attributing the delta per file: the count exists so a link that stops
    /// being extracted -- a heading renamed, a list reformatted -- shows up as
    /// a shortfall rather than as fewer links quietly going unchecked.
    ///
    /// 46 -> 49: three, all in README.md, attributed against HEAD. The repo
    /// landing page took 139 views in 14 days -- the top path by six times,
    /// with sipnab.com as its own top referrer -- and opened with seven badges,
    /// then prose, then build-from-source, before a "Quick start" whose first
    /// command assumed the binary was already installed. It now leads with what
    /// the tool does, a picture of it doing that, and one install line, which
    /// added `website/static/demos/hero-static.webp` (the first image the page
    /// has ever carried, on a visual analysis tool), `docs/install.md` and
    /// `docs/examples.md`. The moved funding badges are a wash: removed from
    /// the header, re-added under "Support the project".
    // 49 -> 52: README.md links the glossary, the command-line triage
    // tutorial and the keybindings page from its first-run and TUI sections.
    // 52 -> 52: SECURITY.md gains a link to docs/threat-model.md, and
    // MAINTAINERS.md loses one to CONTRIBUTING.md's CLA section, which pointed
    // at a caveat to drop once `license/cla` was required (it now is).
    // 52 -> 53: SECURITY.md's secrets section links MAINTAINERS.md. Measured:
    // with HEAD's SECURITY.md the count is 52.
    // 53 -> 72: all nineteen in README.md (29 -> 48 by this extractor,
    // measured against HEAD's README; the other five files are unchanged).
    // The refreshed README ends each first-run task with the page that goes
    // further (triage and TUI tutorials, live-capture privileges, tuning,
    // the OpenSIPS/Kamailio/Homer HEP guides, REST, Prometheus, MCP and MCP
    // deployment), adds a security section (auth, API TLS, threat model), and
    // links the CLA and Dependencies sections of CONTRIBUTING.md.
    // 72 -> 73: CONTRIBUTING.md's "Updating vendored files" links
    // THIRD-PARTY-NOTICES.md, where each vendored file's version is recorded.
    // Measured against HEAD: with HEAD's CONTRIBUTING.md the count is 72.
    // 72 -> 84, attributed per file against HEAD: CONTRIBUTING.md +10 (the
    // links in its new Code review section), MAINTAINERS.md +1 (Code review in CONTRIBUTING.md) and
    // SECURITY.md +1 (the 2FA rule in MAINTAINERS.md).
    // Combined PR: 72 on main -> 85 measured = +1 (upgrade docs: CONTRIBUTING.md -> THIRD-PARTY-NOTICES.md) +12 (code review and 2FA: 10 CONTRIBUTING, 1 MAINTAINERS, 1 SECURITY).
    // 72 -> 98: ROADMAP.md joins ROOT_FILES (24 relative .md links, all in
    // ROADMAP.md), and README.md's Contributing section and MAINTAINERS.md's
    // "What that means for you" each gain one link to it (72 -> 74 measured
    // before ROADMAP.md was listed, 98 after).
    // 98 -> 99: ROADMAP.md's badge paragraph links MAINTAINERS.md.
    // 85 -> 112 with ROADMAP.md: 24 relative .md links in it, one more to
    // MAINTAINERS.md from its badge paragraph, and one each from README.md and
    // MAINTAINERS.md to it (+27, the same delta measured on the older base).
    // 112 -> 114: README.md's TLS bullet links MCP TLS and Metrics TLS beside
    // API TLS (+2 net, measured from the diff).
    // 114 -> 115: README.md's Security bullet links docs/tfps-sipnab.md for
    // `--allow-action` (the only relative link the README sync adds).
    // 115 -> 116: README.md's vCon bullet links docs/vcon-store.md.
    // 116 -> 135: README.md's "Add it to your voice stack" section links
    // the 19 guides the home page's voice-stack tiles link (4 + 3 + 4 + 4 + 2 + 2).
    // 135 -> 136: CONTRIBUTING.md's commit-msg hook paragraph links its own
    // "Never publish a machine, an account, or a network" section.
    // 136 -> 140: README.md's voice-stack section links docs/asterisk.md,
    // docs/asterisk-sipnab.md, docs/freeswitch.md and
    // docs/freeswitch-sipnab.md.
    // 140 -> 141: README.md's tunnels bullet links docs/encapsulations.md.
    // 141 -> 142: README.md's `g729` feature row links docs/g729.md.
    // 142 -> 143: SECURITY.md's "Verifying a release" links
    // docs/install.md's download-verification section.
    // 143 -> 145 (#617): README.md's OpenSIPS topology-hiding bullet links
    // docs/opensips-sipnab.md's section and its mapping how-to. Counted
    // against origin/main e019a2d55.
    // 145 -> 146 (ci/gate-speed): CONTRIBUTING.md's link from the pre-commit
    // paragraph to its new "Pass stamps: what the hooks skip" section (+1).
    // Counted per file against origin/main b5cb8b61c.
    // 146 -> 147: CONTRIBUTING.md's Dependabot bullet links its new "Keeping
    // fuzz/Cargo.lock aligned with Cargo.lock" section (+1). Counted against
    // origin/main db378a415.
    // 147 -> 148 (web console): README.md's paragraph on `--api-console`
    // links docs/rest-api.md#web-console.
    // 148 -> 149 (rsa 0.10): the count the test gave after that change added a
    // docs/vcon.md link to SECURITY.md and an osv-scanner.toml link to
    // CONTRIBUTING.md's line on accepted advisories.
    // 149 -> 150 (fleet history store): README.md's `fleet-store` feature row
    // links docs/fleet.md#keep-call-history-at-the-center.
    // 150 -> 151 (changelog outline format): CONTRIBUTING.md's changelog
    // item links docs/internals/build-ci-release.md#the-format-of-an-entry.
    // 151 -> 152 (TUI-SPINS-IN-CROSSTERM-READ-AFTER-TERMINAL-LOSS): the count
    // the test gave after CONTRIBUTING.md's "Updating code adapted from other projects" was added.
    // 152 -> 172 (governance): GOVERNANCE.md joins ROOT_FILES with 15
    // relative .md links; README.md, MAINTAINERS.md and SUPPORT.md each link
    // it (+3); CONTRIBUTING.md links it and its own "Pull request process"
    // section from "Your first change" (+2).
    // 172 -> 175 (DCO): README.md and MAINTAINERS.md each link
    // CONTRIBUTING.md#signing-off-commits, and that section links
    // MAINTAINERS.md#the-contributor-agreement (+3).
    // 175 -> 173 (CLA retired): README.md's and MAINTAINERS.md's links to
    // CONTRIBUTING.md#contributor-license-agreement are gone (-2); the
    // section's own links now point at CLA.md, #signing-off-commits and
    // MAINTAINERS.md, as before in number.
    // 173 -> 174 (WC2a stability page): README.md's docs table links
    // docs/stability.md.
    // 174 -> 175 (WCA-SCORECARD-BRANCH-PROTECTION): SECURITY.md's secrets
    // table links docs/internals/build-ci-release.md#scorecard-token.
    // 175 -> 176 (security.txt): SECURITY.md links
    // docs/install.md#report-a-security-problem.
    // 176 -> 177 (no address in a trailer): CONTRIBUTING.md's "Signing off
    // commits" links #never-publish-a-machine-an-account-or-a-network.
    // 177 -> 182 (AI policy): AI_POLICY.md joins ROOT_FILES with 4 relative
    // .md links (MAINTAINERS.md and three CONTRIBUTING.md sections), and
    // README.md links it (+1).
    // 182 -> 183 (the hooks leave CI's gates to CI): CONTRIBUTING.md's "What
    // the hooks leave to CI" links #before-you-push.
    // 183 -> 184 (post-quantum key exchange): SECURITY.md's legacy-crypto
    // section links #post-quantum-key-exchange (+1).
    const EXPECTED_COMMUNITY_LINKS: usize = 184;
    const ROOT_FILES: &[&str] = &[
        "README.md",
        "SUPPORT.md",
        "MAINTAINERS.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "ROADMAP.md",
        "GOVERNANCE.md",
        "AI_POLICY.md",
    ];
    let mut problems = Vec::new();
    let mut seen = 0;
    for name in ROOT_FILES {
        assert!(
            repo().join(name).is_file(),
            "{name} is listed here but missing from the repo root — GitHub \
             renders these in the sidebar, so losing one is user-visible."
        );
        for raw in link_targets(&prose(name)?)? {
            if raw.starts_with("http://")
                || raw.starts_with("https://")
                || raw.starts_with("mailto:")
            {
                continue;
            }
            let (path_part, anchor) = match raw.split_once('#') {
                Some((p, a)) => (p, Some(a.to_string())),
                None => (raw.as_str(), None),
            };
            if !path_part.is_empty() && !path_part.ends_with(".md") {
                continue;
            }
            seen += 1;
            let target = if path_part.is_empty() {
                PathBuf::from(name)
            } else {
                PathBuf::from(path_part)
            };
            if !repo().join(&target).is_file() {
                problems.push(format!(
                    "{name}: link `{raw}` -> MISSING FILE {}",
                    target.display()
                ));
                continue;
            }
            if let Some(a) = anchor {
                check_anchor(&target, &a, name, &raw, &mut problems)?;
            }
        }
    }
    // Pinned for the same reason as the wiki pin above: a floor cannot tell a
    // healthy repo from an extractor that stopped matching.
    assert_eq!(
        seen, EXPECTED_COMMUNITY_LINKS,
        "extractor found {seen} root community links, expected \
         {EXPECTED_COMMUNITY_LINKS}. More is \
         fine — bump this. FEWER means the regex stopped matching and this \
         gate narrowed silently."
    );
    assert!(
        problems.is_empty(),
        "{} broken root community link(s):\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}

/// The `_index.md` task cards' hrefs (`/docs/NAME/`, optionally with an
/// `#anchor`) must point at existing content pages, and the anchor must
/// resolve (the cards bypass @/docs resolution, so Zola will not catch a
/// rename for us).
///
/// The extractor used to require a closing quote immediately after the
/// trailing slash, so the one card carrying an anchor never matched, and the
/// coverage floor of `seen >= 5` sat below the eight cards — a card pointing
/// at `/docs/this-page-does-not-exist/#anchor` matched nothing, was counted
/// as nothing, and shipped green. So the expected count is no longer a
/// number to keep in sync: every entry in the `tasks = [...]` array must
/// yield exactly one parsed href, and an href shape this gate cannot read
/// fails here instead of disappearing. The anchors need checking for the
/// same reason the pages do — `/docs/cookbook/` is generated from
/// `docs/examples.md`, whose headings the docs pipeline is free to retitle.
#[test]
fn index_task_cards_point_at_existing_pages() -> Result<(), TestError> {
    let text = read("website/content/docs/_index.md")?;
    // The frontmatter's `tasks = [...]` array: one inline table per line.
    let tasks = {
        let start = text.find("tasks = [").ok_or(
            "website/content/docs/_index.md has no `tasks = [` array — the task cards \
             moved or were renamed, and this gate is reading nothing",
        )?;
        let rest = &text[start..];
        let end = rest
            .find("\n]")
            .ok_or("unterminated `tasks = [` array in website/content/docs/_index.md")?;
        &rest[..end]
    };
    let cards = tasks
        .lines()
        .filter(|l| l.trim_start().starts_with('{'))
        .count();
    let re = regex::Regex::new(r#"href = "/docs/([A-Za-z0-9_-]+)/(#[A-Za-z0-9_.-]+)?""#)?;
    let mut problems = Vec::new();
    let mut seen = 0;
    for cap in re.captures_iter(tasks) {
        seen += 1;
        let page_rel = PathBuf::from("website/content/docs").join(format!("{}.md", &cap[1]));
        if !repo().join(&page_rel).is_file() {
            problems.push(format!(
                "task card href /docs/{}/ -> no website/content/docs/{}.md",
                &cap[1], &cap[1]
            ));
            continue;
        }
        if let Some(a) = cap.get(2) {
            check_anchor(
                &page_rel,
                a.as_str().trim_start_matches('#'),
                "_index.md task card",
                &cap[0],
                &mut problems,
            )?;
        }
    }
    assert!(
        cards > 0,
        "no task cards parsed out of the `tasks = [...]` array in \
         website/content/docs/_index.md — the card format changed, so this gate is \
         checking nothing; teach it the new shape"
    );
    assert_eq!(
        seen, cards,
        "{cards} task card(s) in website/content/docs/_index.md but {seen} href(s) \
         parsed — a card's href is not in the `/docs/NAME/` or `/docs/NAME/#anchor` \
         form this gate reads, so it would ship unchecked. Fix the href, or widen the \
         regex here to cover the new form"
    );
    assert!(
        problems.is_empty(),
        "{} broken task-card link(s):\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}

/// The `_index.md` audience paths resolve, and name the audiences the page
/// itself claims to serve.
///
/// The task cards above are one axis over the docs ("what do I need to do");
/// `[[extra.audiences]]` is the other ("who am I"). Both are literal
/// `/docs/NAME/` strings in TOML frontmatter, so both bypass Zola's `@/docs`
/// resolution and neither can be caught by the site build — a renamed page
/// leaves the route pointing at a 404 that renders perfectly.
///
/// Three things are checked, and the middle one is the reason this is a test
/// rather than a glance:
///
///   1. every `href` resolves to a `website/content/docs/NAME.md`, and an
///      `#anchor` on it slugifies from a real heading in that page;
///   2. the number of hrefs this gate PARSED equals the number of step
///      entries written, asserted as an equality rather than a floor. A floor
///      passes when the href shape changes and the regex quietly matches
///      nothing, which is exactly how the task-card gate above shipped a card
///      pointing at a page that did not exist;
///   3. the roles equal the ones the "Who it is for" section of the same file
///      names. Two places describe the audience, prose is the one people edit,
///      and a route block addressing a reader the page no longer claims is
///      worse than no route block — it is confidently wrong.
#[test]
fn index_audience_paths_point_at_existing_pages() -> Result<(), TestError> {
    let text = read("website/content/docs/_index.md")?;
    let mut parts = text.split("+++");
    parts.next();
    let front = parts
        .next()
        .ok_or("website/content/docs/_index.md has no `+++` frontmatter")?;
    let body = parts
        .next()
        .ok_or("website/content/docs/_index.md has no body after the frontmatter")?;

    // One chunk per `[[extra.audiences]]` array-of-tables entry.
    let chunks: Vec<&str> = front.split("[[extra.audiences]]").skip(1).collect();
    assert!(
        !chunks.is_empty(),
        "website/content/docs/_index.md has no `[[extra.audiences]]` entries — the \
         audience block moved or was renamed, and this gate is reading nothing. \
         section.html still renders `section.extra.audiences`, so the page would \
         simply lose the block with no other complaint"
    );

    let field = regex::Regex::new(r#"(?m)^(role|goal) = "([^"]+)""#)?;
    let href = regex::Regex::new(r#"href = "/docs/([A-Za-z0-9_-]+)/(#[A-Za-z0-9_.-]+)?""#)?;

    let mut problems = Vec::new();
    let mut roles: Vec<String> = Vec::new();
    let mut entries = 0usize;
    let mut seen = 0usize;

    for chunk in &chunks {
        let mut role = None;
        let mut goal = None;
        for cap in field.captures_iter(chunk) {
            match &cap[1] {
                "role" => role = Some(cap[2].to_string()),
                _ => goal = Some(cap[2].to_string()),
            }
        }
        let role = role.ok_or("an `[[extra.audiences]]` entry has no `role = \"…\"` line")?;
        assert!(
            goal.is_some_and(|g| !g.trim().is_empty()),
            "audience `{role}` has no `goal` — the role alone does not tell a \
             reader whether this route is theirs"
        );

        let start = chunk
            .find("steps = [")
            .ok_or_else(|| format!("audience `{role}` has no `steps = [` array"))?;
        let rest = &chunk[start..];
        let end = rest
            .find("\n]")
            .ok_or_else(|| format!("audience `{role}` has an unterminated `steps = [` array"))?;
        let steps = &rest[..end];

        let here = steps
            .lines()
            .filter(|l| l.trim_start().starts_with('{'))
            .count();
        assert!(
            here >= 2,
            "audience `{role}` lists {here} step(s). A one-stop route is a link, \
             not a path — either give it the pages that come next, or fold it \
             into the task cards above"
        );
        entries += here;

        for cap in href.captures_iter(steps) {
            seen += 1;
            let page_rel = PathBuf::from("website/content/docs").join(format!("{}.md", &cap[1]));
            if !repo().join(&page_rel).is_file() {
                problems.push(format!(
                    "audience `{role}`: href /docs/{}/ -> no website/content/docs/{}.md",
                    &cap[1], &cap[1]
                ));
                continue;
            }
            if let Some(a) = cap.get(2) {
                check_anchor(
                    &page_rel,
                    a.as_str().trim_start_matches('#'),
                    &format!("_index.md audience `{role}`"),
                    &cap[0],
                    &mut problems,
                )?;
            }
        }
        roles.push(role);
    }

    assert_eq!(
        seen, entries,
        "{entries} audience step(s) in website/content/docs/_index.md but {seen} \
         href(s) parsed — a step's href is not in the `/docs/NAME/` or \
         `/docs/NAME/#anchor` form this gate reads, so it would ship unchecked. \
         Fix the href, or widen the regex here to cover the new form"
    );

    // The prose the block has to agree with: the bolded lead-in of each bullet
    // under "Who it is for".
    let section = body
        .split("## Who it is for")
        .nth(1)
        .ok_or("website/content/docs/_index.md has no `## Who it is for` section")?
        .split("\n## ")
        .next()
        .ok_or("the `Who it is for` section terminates")?;
    let bold = regex::Regex::new(r"(?m)^- \*\*([^*]+)\*\*")?;
    let prose: BTreeSet<String> = bold
        .captures_iter(section)
        .map(|c| c[1].trim().to_string())
        .collect();
    assert!(
        !prose.is_empty(),
        "no bolded audience found under `## Who it is for` — the bullet shape \
         changed and this half of the gate is comparing against an empty set"
    );
    let declared: BTreeSet<String> = roles.iter().cloned().collect();
    assert_eq!(
        declared, prose,
        "the `[[extra.audiences]]` roles and the `Who it is for` bullets name \
         different audiences. Both are read by someone deciding whether this \
         page is for them, so they have to be the same list"
    );

    assert!(
        problems.is_empty(),
        "{} broken audience-path link(s):\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 3b. Index links must land where the task they promise is answered
// ---------------------------------------------------------------------------

/// Words that never decide where a link belongs: articles, prepositions and
/// pronouns.
const LINK_STOPWORDS: &[&str] = &[
    "a", "an", "the", "and", "or", "of", "to", "in", "into", "for", "with", "from", "on", "off",
    "at", "by", "your", "you", "own", "it", "its", "is", "are", "that", "this", "what", "why",
    "how", "when", "where", "as", "all", "my", "me", "be", "do", "does", "not", "no", "non",
    "over", "under", "out", "up",
];

/// Adverbs, which sharpen a promise without naming it. Nobody routes by
/// "actually", so it must not decide whether a landing page is the right one.
const LINK_ADVERBS: &[&str] = &[
    "actually", "really", "just", "still", "also", "exactly", "simply", "properly", "quickly",
    "easily", "even", "only",
];

/// Imperative verbs a task card or an audience step may open with.
///
/// Widen this list when a card opens with a verb it does not yet hold. The
/// list exists so a title cannot dodge the landing rules by turning into a
/// noun phrase: a noun phrase names a topic, and a topic belongs in the
/// reference index further down this page, not in an intent-titled card.
const TASK_VERBS: &[&str] = &[
    "add", "analyze", "ban", "build", "capture", "chase", "check", "collect", "compare", "decode",
    "decrypt", "detect", "diagnose", "drive", "emit", "export", "find", "follow", "forward", "get",
    "graph", "inspect", "install", "let", "lint", "make", "measure", "narrow", "open", "pick",
    "pipe", "read", "run", "scrape", "set", "size", "stop", "turn", "use", "verify", "watch",
    "wire", "write",
];

/// Particles belonging to the leading verb rather than to the subject:
/// "Turn ON the detectors", "Set UP a HEP capture server".
const VERB_PARTICLES: &[&str] = &["up", "on", "off", "out", "in", "it"];

/// The lowercased alphanumeric runs of `s`.
fn link_words(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// A crude suffix stemmer, applied to both sides of every comparison so the
/// two always agree: `packets`/`packet`, `dropping`/`drops`,
/// `headlessly`/`headless`.
fn link_stem(w: &str) -> String {
    let mut s = w.to_string();
    for suf in ["ies", "es", "s", "ing", "ed", "ly"] {
        if s.ends_with(suf) && s.len() - suf.len() >= 4 {
            s.truncate(s.len() - suf.len());
            break;
        }
    }
    let b = s.as_bytes();
    if b.len() >= 4 && b[b.len() - 1] == b[b.len() - 2] && !b"aeiou".contains(&b[b.len() - 1]) {
        s.truncate(s.len() - 1);
    }
    s
}

/// Whether `text` talks about `term`.
///
/// A short term (`sip`, `hep`, `mos`) has to match a whole stemmed word,
/// because a substring rule makes `ban` match `banner`. A longer one matches
/// on a five-character prefix, which is what lets `detectors` find
/// `detection` and `dropping` find `drops` with no synonym table to curate.
fn text_covers(text: &str, term: &str) -> bool {
    let k = link_stem(term);
    let stems: BTreeSet<String> = link_words(text).iter().map(|w| link_stem(w)).collect();
    if k.len() < 5 {
        return stems.contains(&k);
    }
    stems
        .iter()
        .any(|t| t.len() >= 5 && (t.starts_with(&k[..5]) || k.starts_with(&t[..5])))
}

/// The leading imperative verb of a link title, when it opens with one.
fn leading_task_verb(title: &str) -> Option<String> {
    let words = link_words(title);
    let first = words.first()?;
    TASK_VERBS.contains(&first.as_str()).then(|| first.clone())
}

/// What a link title promises, with the leading verb, that verb's particle,
/// stopwords and adverbs removed.
///
/// "Set up a HEP capture server" -> `hep`, `capture`, `server`. The verb says
/// the link is a task; the rest says which task, and the rest is what has to
/// be findable where the link lands.
fn subject_terms(title: &str) -> Vec<String> {
    let mut words = link_words(title);
    if leading_task_verb(title).is_some() {
        words.remove(0);
        while words.first().is_some_and(|w| {
            VERB_PARTICLES.contains(&w.as_str()) || LINK_STOPWORDS.contains(&w.as_str())
        }) {
            words.remove(0);
        }
    }
    words
        .into_iter()
        .filter(|w| !LINK_STOPWORDS.contains(&w.as_str()) && !LINK_ADVERBS.contains(&w.as_str()))
        .collect()
}

/// One heading of a content page, with the body underneath it.
struct DocSection {
    /// How many `#` the heading carries.
    level: usize,
    /// The heading text, as written.
    heading: String,
    /// The heading and everything under it, down to the next heading of the
    /// same or a higher level.
    body: String,
}

/// The lead paragraph and the sections of a `website/content/docs` page.
///
/// HTML comments go first. Several of these pages carry a generated-file
/// banner naming the source path, and counting its words as page content let
/// a page "mention" `file` and `source` while saying nothing a reader sees.
/// Headings inside fenced blocks are shell comments rather than headings, so
/// the walk tracks fences the same way `prose` does.
///
/// # Arguments
/// * `rel` - Repo-relative path of the page.
///
/// # Returns
/// The text before the first heading, and every section in document order.
fn page_lead_and_sections(rel: &Path) -> Result<(String, Vec<DocSection>), TestError> {
    let raw = read(rel)?;
    let comment = regex::Regex::new(r"(?s)<!--.*?-->")?;
    let stripped = comment.replace_all(&raw, "").into_owned();
    let body = stripped
        .splitn(3, "+++")
        .nth(2)
        .unwrap_or(&stripped)
        .to_string();

    let head_re = regex::Regex::new(r"^(#{1,6})[ \t]+(.+?)[ \t#]*$")?;
    let lines: Vec<&str> = body.lines().collect();
    let mut fenced = false;
    let mut heads: Vec<(usize, usize, String)> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with("```") || t.starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        if let Some(c) = head_re.captures(line) {
            heads.push((i, c[1].len(), c[2].to_string()));
        }
    }

    let lead_end = heads.first().map_or(lines.len(), |h| h.0);
    let lead = lines[..lead_end].join("\n");
    let sections = heads
        .iter()
        .enumerate()
        .map(|(n, (i, level, heading))| {
            let end = heads[n + 1..]
                .iter()
                .find(|(_, other, _)| other <= level)
                .map_or(lines.len(), |(j, _, _)| *j);
            DocSection {
                level: *level,
                heading: heading.clone(),
                body: lines[*i..end].join("\n"),
            }
        })
        .collect();
    Ok((lead, sections))
}

/// A `key = "value"` line from a page's TOML front matter, or an empty string.
fn front_matter_field(rel: &Path, key: &str) -> Result<String, TestError> {
    let text = read(rel)?;
    let front = text.split("+++").nth(1).unwrap_or_default().to_string();
    Ok(regex::Regex::new(&format!(r#"(?m)^{key} = "(.*)""#))?
        .captures(&front)
        .map_or_else(String::new, |c| c[1].to_string()))
}

/// One `{ title = …, href = "/docs/NAME/" }` entry of the docs index.
struct IndexLink {
    /// Where the entry is written, for the failure message.
    origin: String,
    /// The text a reader clicks.
    title: String,
    /// The `NAME` of `/docs/NAME/`.
    page: String,
    /// The `#anchor` the href carries, without the `#`.
    anchor: Option<String>,
}

/// The body of the TOML array opening at `opener`.
fn array_body<'a>(haystack: &'a str, opener: &str) -> Option<&'a str> {
    let start = haystack.find(opener)?;
    let rest = &haystack[start..];
    let end = rest.find("\n]")?;
    Some(&rest[..end])
}

/// Every task card and audience step of the docs index.
///
/// Parsed one entry line at a time, and every line starting with `{` has to
/// yield both a title and an href. An entry this gate cannot read panics here
/// rather than silently dropping out of the count, which is how the task-card
/// gate above once shipped a card pointing at a page that did not exist.
fn index_links() -> Result<Vec<IndexLink>, TestError> {
    let text = read("website/content/docs/_index.md")?;
    let front = text
        .split("+++")
        .nth(1)
        .ok_or("website/content/docs/_index.md has no `+++` front matter")?
        .to_string();

    let mut blocks: Vec<(String, String)> = vec![(
        "task card".to_string(),
        array_body(&front, "tasks = [")
            .ok_or(
                "website/content/docs/_index.md has no `tasks = [` array — the task cards \
                 moved or were renamed, and this gate is reading nothing",
            )?
            .to_string(),
    )];
    let role_re = regex::Regex::new(r#"(?m)^role = "([^"]+)""#)?;
    for chunk in front.split("[[extra.audiences]]").skip(1) {
        let role = role_re
            .captures(chunk)
            .map_or_else(|| "unnamed".to_string(), |c| c[1].to_string());
        let steps = array_body(chunk, "steps = [")
            .ok_or_else(|| format!("audience `{role}` has no `steps = [` array"))?;
        blocks.push((format!("audience `{role}` step"), steps.to_string()));
    }

    let title_re = regex::Regex::new(r#"title = "([^"]+)""#)?;
    let href_re = regex::Regex::new(r#"href = "/docs/([A-Za-z0-9_-]+)/(#[A-Za-z0-9_.-]+)?""#)?;
    let mut out = Vec::new();
    for (origin, array) in &blocks {
        for line in array.lines().filter(|l| l.trim_start().starts_with('{')) {
            let title = title_re
                .captures(line)
                .ok_or_else(|| format!("{origin} has no `title = \"…\"`: {line}"))?[1]
                .to_string();
            let href = href_re.captures(line).ok_or_else(|| {
                format!(
                    "{origin} `{title}` has no href in the `/docs/NAME/` or \
                     `/docs/NAME/#anchor` form this gate reads, so it would ship \
                     unchecked. Fix the href, or widen the regex here: {line}"
                )
            })?;
            out.push(IndexLink {
                origin: origin.clone(),
                title,
                page: href[1].to_string(),
                anchor: href.get(2).map(|m| m.as_str()[1..].to_string()),
            });
        }
    }
    Ok(out)
}

/// Every index link has to land where the task it names is answered.
///
/// The gates above resolve these links: the page exists, the anchor exists.
/// Both stay green for a link whose TEXT promises one thing and whose target
/// delivers another, and that is the defect this catches. "Run it headless"
/// pointed at `/docs/cli/`, which is titled "CLI Reference" and described as
/// "Complete flag reference for sipnab, organized by functional group" — the
/// page's own lead sends a task-shaped reader to the cookbook instead. "Ban a
/// source with fail2ban" pointed at `/docs/integrations/`, whose first half is
/// HEP: the fail2ban section is the fourth of eight, so the reader arrives and
/// scrolls. Neither link was broken. Both were wrong.
///
/// Three rules, and the middle one is the load-bearing one:
///
///   1. **Intent-titled.** Every card and step opens with an imperative verb
///      from `TASK_VERBS` and leaves at least one subject word behind. These
///      two blocks are entry points for a reader who arrives with a problem,
///      and a title made of stopwords cannot be checked by rule 2 at all.
///   2. **The landing names the task.** At least one subject word of the title
///      appears where the link lands — the target section for an anchored
///      link, and the page's title, description, lead and first section
///      heading for a bare one. That is everything a reader sees on arrival
///      without scrolling. "Headless" appears nowhere in any of them on the
///      CLI page.
///   3. **Not buried.** A bare link fails when some `##` section OTHER than
///      the first names the subject at least as well as the page's own
///      whole-page promise does. That is what "the promise lives in one
///      section" looks like from outside, and the fix is to anchor at it. A
///      subject word already in the page TITLE is dropped from this
///      comparison: it is the page's theme rather than any one section's, and
///      counting it made every "Output" heading on the output-formats page
///      look like a better landing than the page itself.
///
/// The rules do not compose into a demand for an anchor everywhere.
/// `/docs/install/`, `/docs/tui/`, `/docs/filter-dsl/`, `/docs/tuning-capture/`
/// and `/docs/tls-capture/` all pass bare, because on each the whole page is
/// the answer. Nor is an anchor a way out: rule 2 reads the section the anchor
/// selects, so anchoring at a section that never mentions the promise fails
/// exactly as the bare link did.
///
/// The matcher is deliberately crude — stem-prefix word overlap, no synonyms.
/// It cannot see that "Read signaling that is encrypted" and "Capture SIP over
/// TLS" are the same subject, so it can only ever judge the words an author
/// actually chose. That is the blind spot: a link retitled into a page's
/// vocabulary while still promising the wrong thing passes. Rule 1 keeps the
/// cheapest version of that dodge (dropping the verb) out.
#[test]
fn index_links_land_where_the_task_they_promise_is_answered() -> Result<(), TestError> {
    let links = index_links()?;
    assert!(
        links.len() >= 10,
        "only {} index link(s) parsed out of website/content/docs/_index.md — the card \
         or step format changed and this gate is checking almost nothing",
        links.len()
    );

    let mut problems = Vec::new();
    for link in &links {
        let rel = PathBuf::from("website/content/docs").join(format!("{}.md", link.page));
        if !repo().join(&rel).is_file() {
            // A missing page is the resolution gates' finding, not this one's.
            continue;
        }
        let at = format!("{} \"{}\"", link.origin, link.title);

        if leading_task_verb(&link.title).is_none() {
            problems.push(format!(
                "{at}: does not open with an imperative verb. These blocks are \
                 intent-titled entry points — a noun phrase names a topic, and topics \
                 belong in the reference index below. Retitle it, or add the verb to \
                 TASK_VERBS in this test if it is genuinely one"
            ));
        }
        let terms = subject_terms(&link.title);
        if terms.is_empty() {
            problems.push(format!(
                "{at}: nothing but stopwords after the verb, so there is no promise to \
                 check. Say what the reader gets"
            ));
            continue;
        }
        let listed = terms.join(", ");

        let (lead, sections) = page_lead_and_sections(&rel)?;
        let page_title = front_matter_field(&rel, "title")?;
        let page_desc = front_matter_field(&rel, "description")?;

        let Some(anchor) = link.anchor.as_deref() else {
            let first_h2 = sections.iter().find(|s| s.level == 2);
            let top = format!(
                "{page_title}\n{page_desc}\n{lead}\n{}",
                first_h2.map_or("", |s| s.heading.as_str())
            );

            if !terms.iter().any(|t| text_covers(&top, t)) {
                problems.push(format!(
                    "{at} -> /docs/{}/ : the title, description, lead and first section \
                     heading of that page mention none of [{listed}]. A reader who \
                     clicked that text arrives at a page that never claims to answer \
                     it. Point the link somewhere that does, or say what this page \
                     actually gives them",
                    link.page
                ));
            }

            // Rule 3. A word already in the page title is the page's theme, not
            // any one section's, so it cannot show that the subject is buried.
            let owned: Vec<String> = terms
                .iter()
                .filter(|t| !text_covers(&page_title, t))
                .cloned()
                .collect();
            if owned.is_empty() {
                continue;
            }
            let top_score = owned.iter().filter(|t| text_covers(&top, t)).count();
            let mut best = 0usize;
            let mut named: Vec<String> = Vec::new();
            for section in sections.iter().filter(|s| s.level == 2).skip(1) {
                let score = owned
                    .iter()
                    .filter(|t| text_covers(&section.heading, t))
                    .count();
                if score > best {
                    best = score;
                    named.clear();
                }
                if score == best && score >= 1 {
                    named.push(format!("#{}", slug_zola(&section.heading)));
                }
            }
            if best >= 1 && best >= top_score {
                named.truncate(4);
                problems.push(format!(
                    "{at} -> /docs/{}/ : that page answers [{listed}] in a section rather \
                     than as a whole — {} names it at least as well as the page's own \
                     title and description do, and it is not the first section, so the \
                     reader lands above it and has to hunt. Anchor the link at the right \
                     one: {}",
                    link.page,
                    if named.len() == 1 {
                        "one of its sections"
                    } else {
                        "sections of it"
                    },
                    named.join(" or ")
                ));
            }
            continue;
        };

        let Some(section) = sections.iter().find(|s| slug_zola(&s.heading) == anchor) else {
            problems.push(format!(
                "{at} -> /docs/{}/#{anchor} : no heading in {} slugifies to that anchor \
                 under Zola's rule, so the link lands at the top of the page and this \
                 gate cannot read what it promised to show",
                link.page,
                rel.display()
            ));
            continue;
        };
        if !terms.iter().any(|t| text_covers(&section.body, t)) {
            problems.push(format!(
                "{at} -> /docs/{}/#{anchor} : lands on \"{}\", which says nothing about \
                 [{listed}]. An anchor is a promise about where the answer is, so it has \
                 to point at the section that holds it",
                link.page, section.heading
            ));
            continue;
        }
        // ... and it has to point at the BEST one. Reaching a section that
        // merely mentions a subject word somewhere in its body is a low bar:
        // `#hep-protocol` on the integrations page clears it for "Ban a source
        // with fail2ban", because a sentence about a HEP source allowlist
        // contains "source". No heading may name the task better than the
        // heading the anchor selects.
        let landed = terms
            .iter()
            .filter(|t| text_covers(&section.heading, t))
            .count();
        let better: Vec<String> = sections
            .iter()
            .filter(|s| slug_zola(&s.heading) != anchor)
            .filter(|s| terms.iter().filter(|t| text_covers(&s.heading, t)).count() > landed)
            .map(|s| format!("#{}", slug_zola(&s.heading)))
            .collect();
        if !better.is_empty() {
            problems.push(format!(
                "{at} -> /docs/{}/#{anchor} : \"{}\" is not the section that answers \
                 [{listed}] — {} name(s) it better. An anchor is a claim about where the \
                 answer is, so it has to be the right section, not merely one that \
                 mentions a word from the title",
                link.page,
                section.heading,
                better
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" or ")
            ));
        }
    }

    assert!(
        problems.is_empty(),
        "{} index link(s) do not deliver what their text promises:\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}

/// The subject extractor and the word matcher behave as the gate above assumes.
///
/// Both fail open. A stopword list that swallows the subject leaves every link
/// with nothing to check, and a matcher that says yes to everything passes
/// every link — neither shows up anywhere as a failure, so the suite would get
/// greener as the gate stopped working. These cases pin the behavior the
/// rules are written against, including the two the design turns on: a
/// three-letter term must match a word rather than a substring, and a longer
/// one must survive an English suffix on either side.
#[test]
fn link_subject_and_word_matching_behave() -> Result<(), TestError> {
    assert_eq!(subject_terms("Run it headless"), ["headless"]);
    assert_eq!(
        subject_terms("Set up a HEP capture server"),
        ["hep", "capture", "server"]
    );
    assert_eq!(subject_terms("Turn on the detectors"), ["detectors"]);
    assert_eq!(
        subject_terms("Read what a MOS score is worth"),
        ["mos", "score", "worth"]
    );
    assert!(leading_task_verb("Ban a source with fail2ban").is_some());
    assert!(
        leading_task_verb("CLI reference").is_none(),
        "a noun phrase is not an intent title"
    );

    assert!(text_covers("1. Are you dropping packets?", "packets"));
    assert!(text_covers("analyze a pcap headlessly", "headless"));
    assert!(text_covers("scanner detection heuristics", "detectors"));
    assert!(
        !text_covers("a banner across the top", "ban"),
        "a short term matches a word, never a substring"
    );
    assert!(!text_covers(
        "Complete flag reference for sipnab",
        "headless"
    ));
    assert!(!text_covers("Output Formats", "tooling"));
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Templates: @/docs links resolve, including any `}}#anchor` suffix
// ---------------------------------------------------------------------------

/// Every get_url `@/docs` link in every template resolves, including `}}#anchor` suffixes.
#[test]
fn template_docs_links_and_anchors_resolve() -> Result<(), TestError> {
    // site_journey_test covers bare existence in base/index; this covers ALL
    // templates and validates anchors appended after the get_url call
    // (`{{ get_url(path='@/docs/x.md') }}#anchor`).
    // `/` belongs in the class. Without it the ten `@/docs/internals/…` calls —
    // the entire internals nav block in base.html — matched nothing, a 28%
    // blind spot in a test whose comment says it covers ALL templates. A
    // get_url to a nonexistent page there would have shipped a broken nav link.
    let re = regex::Regex::new(
        r"get_url\(path='@/docs/([A-Za-z0-9_./-]+?\.md)'\)\s*\}\}(#[A-Za-z0-9_.-]+)?",
    )?;
    let mut problems = Vec::new();
    let mut seen = 0;
    for entry in std::fs::read_dir(repo().join("website/templates"))? {
        let p = entry?.path();
        if p.extension().and_then(|e| e.to_str()) != Some("html") {
            continue;
        }
        let from = format!(
            "website/templates/{}",
            p.file_name().ok_or("p has no file name")?.to_string_lossy()
        );
        let text = std::fs::read_to_string(&p)?;
        for cap in re.captures_iter(&text) {
            seen += 1;
            let raw = cap[0].to_string();
            let target = repo().join("website/content/docs").join(&cap[1]);
            if !target.is_file() {
                problems.push(format!(
                    "{from}: `{raw}` -> MISSING FILE website/content/docs/{}",
                    &cap[1]
                ));
                continue;
            }
            if let Some(anchor) = cap.get(2) {
                // Zola's rule alone. check_anchor unions the GitHub, task-spec
                // and Zola slugs, which is right for docs/ — read on GitHub,
                // published to the wiki AND generated onto the site — but these
                // targets live under website/content/docs and are rendered by
                // Zola and nothing else. The union accepted GitHub spellings
                // Zola never emits: `#step-0--install-…` (two hyphens) passed
                // here while the identical anchor in a content file failed
                // generated_site_anchors_resolve_under_zola.
                let target_rel = Path::new("website/content/docs").join(&cap[1]);
                let zola_ok = {
                    let mut seen_slugs: BTreeMap<String, usize> = BTreeMap::new();
                    let mut ok = false;
                    for h in headings(&target_rel)? {
                        let slug = slug_zola(&h);
                        let n = seen_slugs.entry(slug.clone()).or_insert(0);
                        let candidate = if *n == 0 {
                            slug.clone()
                        } else {
                            format!("{slug}-{n}")
                        };
                        *n += 1;
                        if candidate == anchor.as_str()[1..] {
                            ok = true;
                        }
                    }
                    ok
                };
                if !zola_ok {
                    problems.push(format!(
                        "{from}: `{raw}` -> #{} does not exist in {} under Zola's slug \
                         rule — the site is the only thing that renders it",
                        &anchor.as_str()[1..],
                        target_rel.display()
                    ));
                    continue;
                }
                check_anchor(
                    &target_rel,
                    &anchor.as_str()[1..],
                    &from,
                    &raw,
                    &mut problems,
                )?;
            }
        }
    }
    assert!(
        seen >= 32,
        "only {seen} template @/docs links found (36 at the time of writing) — \
         the extractor stopped matching. A floor of 15 against a true 26 could \
         not see that ten subdirectory links matched nothing at all."
    );
    assert!(
        problems.is_empty(),
        "{} broken template docs link(s):\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. No references to the merged-away MCP pages
// ---------------------------------------------------------------------------

/// `mcp-overview.md` and `mcp-setup.md` were merged into `mcp.md` in the docs
/// restructure; nothing in either tree may still point at them (or a reader
/// lands on a 404 / dead wiki page).
///
/// # Why `mcp-tools.md` is no longer on this list
///
/// It was, and it has been deliberately taken off. The merge (#145) removed
/// three pages for ONE stated reason: each restated the `--mcp` requires `-N`
/// / stdout-is-the-wire boilerplate, and consolidating gave that invariant a
/// single owner. That was about duplication, not about page count.
///
/// By 0.5.111 `mcp.md` had reached 3435 lines, 2639 of them tool reference,
/// and the boilerplate had already partly returned: `mcp.md` stated the
/// invariant twice and `mcp-walkthrough.md` a third time — two pages, three
/// mentions, before anything was split. Splitting the reference back out to
/// `mcp-tools.md` left the total at three and reduced the introduction to one,
/// with `mcp-protocol.md` owning the normative statement. The measurement is
/// in the commit that made the change.
///
/// So the condition #145 protected is not violated by a page of that name
/// existing, and the guard would now block the fix rather than the defect.
/// `mcp-overview.md` and `mcp-setup.md` stay listed: nothing brought them
/// back, and a stale link to either is still a 404.
#[test]
fn no_references_to_merged_away_mcp_pages() -> Result<(), TestError> {
    const GONE: &[&str] = &["mcp-overview.md", "mcp-setup.md"];
    let mut offenders = Vec::new();
    // The published surface, not every markdown file on disk. Two changes
    // from the old `md_files_recursive("docs")`:
    //   - gains root markdown: README.md links into docs/ and shipped two
    //     dead mcp-*.md links precisely because the scan stopped at docs/;
    //   - drops docs/design/: planning material that
    //     is never published, and that must be free to name a merged-away
    //     page while describing the merge.
    let mut files = wiki_source_files()?;
    files.extend(md_files_recursive("website/content/docs")?);
    for name in [
        "README.md",
        "CONTRIBUTING.md",
        "docs/architecture.md",
        "SECURITY.md",
    ] {
        files.push(PathBuf::from(name));
    }
    for file in files {
        let text = read(&file)?;
        for (i, line) in text.lines().enumerate() {
            for gone in GONE {
                if line.contains(gone) {
                    offenders.push(format!("{}:{}: references {gone}", file.display(), i + 1));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "references to pages merged into mcp.md:\n  {}",
        offenders.join("\n  ")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Unit checks for the slugify model itself (so a future edit to it that
// diverges from GitHub/Zola behavior fails loudly, not silently).
// ---------------------------------------------------------------------------

/// The three slug styles reproduce anchors verified against real GitHub/Zola output.
#[test]
fn slugify_matches_known_rendered_anchors() -> Result<(), TestError> {
    // Backticked code heading -> backticks stripped, underscore kept.
    assert_eq!(slug_github("`find_problems`"), "find_problems");
    assert_eq!(slug_spec("`find_problems`"), "findproblems");
    // Numbered cookbook heading.
    assert_eq!(
        slug_github("3. Find every failed call, grouped by response code"),
        "3-find-every-failed-call-grouped-by-response-code"
    );
    // Zola: trailing {attr} block stripped (verified against the rendered
    // site: `### GET /v1/dialogs/{call_id}` -> id="get-v1-dialogs" + dedup).
    assert_eq!(slug_zola("GET /v1/dialogs/{call_id}"), "get-v1-dialogs");
    assert_eq!(
        slug_zola("GET /v1/dialogs/{call_id}/report"),
        "get-v1-dialogs-call-id-report"
    );
    assert_eq!(slug_zola("GET /v1/dialogs"), "get-v1-dialogs");
    // The rule above is why brace params used to collide: under Zola,
    // `GET /v1/dialogs/{call_id}` rendered as #get-v1-dialogs -- the same
    // anchor as plain `GET /v1/dialogs` -- so the second got a document-order
    // -1 suffix that moved whenever an endpoint was inserted above it.
    //
    // api.md now writes path params as `:call_id`, so each endpoint owns a
    // distinct anchor that survives reordering. Collisions are caught
    // repo-wide by no_page_mints_a_positional_anchor; this pins the three
    // endpoints an operator is most likely to bookmark, and the absence of
    // the specific suffix that used to appear.
    let anchors = anchor_candidates(Path::new("website/content/docs/api.md"))?;
    for expected in [
        "get-v1-dialogs",
        "get-v1-dialogs-call-id",
        "get-v1-dialogs-call-id-report",
    ] {
        assert!(
            anchors.contains(expected),
            "api.md no longer anchors {expected}: {anchors:?}"
        );
    }
    assert!(
        !anchors.contains("get-v1-dialogs-1"),
        "api.md is minting a positional dedup anchor again: {anchors:?}"
    );
    Ok(())
}

/// Every operator doc must be reachable from the docs index.
///
/// `architecture.md` (169 lines) and `backers.md` were both in `docs/` and
/// linked from nowhere in `docs/README.md`. Neither was broken and neither was
/// stale — a reader starting at the index simply had no path to them. Nothing
/// in the repo could notice, because an unreferenced file is indistinguishable
/// from a file nobody needs.
///
/// The index is the only entry point the wiki and a GitHub browse share, so
/// "reachable from somewhere in the repo" is not the bar; reachable from here
/// is.
#[test]
fn every_docs_page_is_linked_from_the_index() -> Result<(), TestError> {
    /// Pages the docs walk is expected to reach.
    // Raised 47 -> 49 by the vCon pair, the same shape as the rtpengine pair
    // above: `vcon.md` for the operator and `internals/vcon.md` for the
    // maintainer, both registered in their indexes. `docs/design/vcon.md` is
    // the third page this branch adds and does NOT move this number --
    // `wiki_source_files()` walks `docs/*.md` and `docs/internals/` only, so a
    // design note has never been in this walk. Attributed per file before the
    // number moved.
    // Raised 49 -> 50 by `docs/vcon-harness.md`, the capture-stack page. ONE
    // and not two: this walk covers `docs/*.md` and `docs/internals/` only, so
    // the generated `website/content/docs/vcon-harness.md` is outside it --
    // the inverse of the markdown-file counter, which sees both. Attributed
    // with `git diff --diff-filter=A HEAD -- 'docs/*.md'` before the number
    // moved.
    // 50 -> 51: docs/real-world-captures.md, one new page.
    // 51 -> 52: docs/internals/relay-control-decoding.md, the page RP1's two
    // numeric ceilings needed so a caller meeting one has something to read.
    // Attributed with `git status --short docs/` before the number moved: one
    // added file, no others.
    // 52 -> 53: docs/client-examples.md, linked from the documentation index.
    // 53 -> 55: docs/glossary.md and docs/first-cli-triage.md.
    // 55 -> 59: the four voice-stack guides, vcon-server.md, vcon-sipnab.md,
    // tfps.md and tfps-sipnab.md.
    // 59 -> 61: docs/rtpengine-relay.md and docs/rtpengine-sipnab.md.
    // 61 -> 63: docs/homer.md and docs/homer-sipnab.md.
    // 63 -> 65: docs/prometheus.md and docs/prometheus-sipnab.md.
    // 65 -> 69: docs/opensips.md, docs/opensips-sipnab.md, docs/kamailio.md
    // and docs/kamailio-sipnab.md.
    // 69 -> 70: docs/threat-model.md.
    // 70 -> 71: docs/assurance-case.md.
    // 71 -> 73: docs/rtpproxy-relay.md and docs/rtpproxy-sipnab.md.
    // 73 -> 75: docs/fail2ban.md and docs/fail2ban-sipnab.md.
    // 75 -> 76: docs/vcon-store.md.
    // 76 -> 80: docs/asterisk.md, docs/asterisk-sipnab.md, docs/freeswitch.md
    // and docs/freeswitch-sipnab.md.
    // 76 -> 86: the ten MCP tool bundle pages, docs/mcp-tools-{core,
    // signaling,captures,security,media,relay,tfps,server,vcon,tls}.md.
    // 86 -> 87: docs/errors.md, the error-message reference.
    // 80 -> 91: the merge of docs/doc-improvements with the 0.5.213 batch.
    // The ten docs/mcp-tools-<bundle>.md pages and docs/errors.md.
    // 91 -> 92: docs/g729.md.
    // 92 -> 93: docs/internals/postmortems.md, the record the post-mortem
    // notes moved to, reached through docs/internals/README.md.
    // 93 -> 99: six internals pages from the notes rewrite, each reached
    // through docs/internals/README.md: code-map.md, encapsulation-decoding.md,
    // lint-rules.md, mcp.md, metrics-and-output-notes.md and
    // operator-guide-notes.md.
    // 99 -> 100: docs/integrations.md, reached through the How-to list in
    // docs/README.md.
    // 100 -> 101 (#635): docs/fleet.md, reached from docs/README.md.
    // 101 -> 103 (#634): docs/relay-statistics.md, "Ask a media relay about
    // itself", and docs/call-quality.md, "Measure call quality", each reached
    // from docs/README.md's How-to list.
    // 103 -> 104 (#638): docs/run-as-a-service.md, linked from
    // docs/README.md.
    // 104 -> 107 (#640): docs/hep.md, docs/archives.md and docs/least-privilege.md,
    // the capture how-tos, each reached from docs/README.md.
    // 107 -> 110 (#641): docs/capture-queries.md, docs/follow-a-call.md and
    // docs/expectations.md.
    // 110 -> 111 (#664): docs/relay-engines.md, reached from docs/README.md.
    // 111 -> 112 (TOP3-MTLS): docs/mtls.md, reached from docs/README.md.
    // 112 -> 113 (WC2a): docs/stability.md, reached from docs/README.md.
    const EXPECTED_DOCS_PAGES: usize = 113;
    // Links are extracted from PROSE, not from the file's bytes. A raw
    // `contains("](backers.md")` counted a link that had been wrapped in an
    // HTML comment: the substring was still there, the page was reachable from
    // nowhere on GitHub or the wiki, and this test said it was linked.
    let index = markdown::linkable_prose(&read("docs/README.md")?);
    let link_re = regex::Regex::new(r"\]\(\s*\.?/?([^)#\s]+\.md)")?;
    let linked: BTreeSet<String> = link_re
        .captures_iter(&index)
        .map(|c| c[1].trim_start_matches("./").to_string())
        .collect();
    assert!(
        linked.len() >= 10,
        "extracted only {} links from docs/README.md — the extraction stopped \
         matching and every page below would report as unlinked",
        linked.len()
    );

    // Recursive: `read_dir` stopped at the top level, so nothing checked
    // whether a page under docs/internals/ was reachable at all.
    let mut unlinked = Vec::new();
    let mut checked = 0usize;
    let mut stack = vec![PathBuf::from("docs")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                // Planning material outside the published journey, matching the
                // scope `scanned_markdown` already documents.
                if !matches!(name.as_str(), "design" | "research") {
                    stack.push(p);
                }
                continue;
            }
            if !name.ends_with(".md") || name == "README.md" {
                continue;
            }
            checked += 1;
            let rel = p.strip_prefix("docs")?.to_string_lossy().into_owned();
            // A page is reachable if the index links it directly, or if it
            // sits under a subdirectory whose own index the index links —
            // docs/internals/ is reached through docs/internals/README.md.
            let via_section = rel.contains('/')
                && linked.iter().any(|l| {
                    l.starts_with(&format!("{}/", rel.split('/').next().unwrap_or_default()))
                });
            if !linked.contains(&rel) && !linked.contains(&name) && !via_section {
                unlinked.push(rel);
            }
        }
    }
    // Pinned, not floored. This read `>= 10` while the walk saw 19, which the
    // gate audit reported; the fix widened the walk to recurse into
    // subdirectories, taking the true count to 28 — and left the floor at 10,
    // so the guard ended up nearly three times looser than when it was flagged.
    // The walk could have dropped from 31 pages to 11 and still reported the
    // docs tree as fully checked.
    //
    // An exact pin makes a DROP the failure, which is the only direction that
    // matters here, and matches how `linked_code_targets_exist` pins its link
    // count. Adding a docs page fails this once, deliberately: bump the number.
    // Raised 34 -> 35 by `tuning-capture.md`, 37 -> 38 by
    // `internals/uprobe-capture.md`, 39 -> 40 by `plugins.md` — the published
    // WASM plugins page 0.5.107 added, and 41 -> 42 by
    // `prometheus-metrics.md`, split out of the REST API page. Raised 42 -> 44
    // by the MCP split: `mcp-walkthrough.md` became `mcp-deploy.md` (no
    // change), and `mcp.md` shed its tool reference and protocol contract into
    // `mcp-tools.md` and `mcp-protocol.md`. Raised 44 -> 45 by the second MCP
    // split: `mcp-deploy.md` shed its four estate scenarios into
    // `mcp-estate.md`, taking the page from 2386 lines to 1840. Raised 45 -> 47
    // by the rtpengine pair: `rtpengine.md` for the operator and
    // `internals/rtpengine-control-plane.md` for the maintainer, both
    // registered in their indexes. Attributed per file before the number moved.
    assert_eq!(
        checked, EXPECTED_DOCS_PAGES,
        "docs-page walk saw {checked} pages, expected {EXPECTED_DOCS_PAGES}. \
         More is fine — bump \
         this. FEWER means the walk stopped reading part of docs/ and every \
         reachability assertion above it silently narrowed."
    );
    unlinked.sort();
    assert!(
        unlinked.is_empty(),
        "these docs/ pages are not linked from docs/README.md, so a reader \
         starting at the index cannot reach them: {unlinked:?}"
    );
    Ok(())
}

/// Anchors on the generated site pages must resolve under **Zola's** slug
/// rule alone — not under the union of every renderer we support.
///
/// `anchor_candidates` deliberately unions `slug_github`, `slug_spec` and
/// `slug_zola`, because a page in `docs/` is read on GitHub, published to the
/// wiki, and generated onto the site, and an anchor valid for any of those is
/// a real anchor somewhere. For `website/content/docs/**` that union is too
/// generous: Zola is the only thing that will ever render those files, so an
/// anchor that is merely valid on GitHub is a dead link on the site.
///
/// That gap shipped a broken deploy. `docs/mcp-deploy.md` writes its
/// same-page anchors in GitHub's spelling (`#step-0--install-...`, two hyphens
/// because GitHub drops the em dash and keeps its spaces); Zola collapses the
/// run to one hyphen. When the page joined the generated set, the whole test
/// suite stayed green and `zola build` failed with 14 broken internal anchor
/// links — the site's own check catching what ours had excused.
/// `scripts/build-site-pages.py` now translates anchors on the way out; this
/// asserts the translation actually happened.
#[test]
fn generated_site_anchors_resolve_under_zola() -> Result<(), TestError> {
    let re = regex::Regex::new(r"\]\(\s*(?:@/docs/([^)#\s]+\.md))?(#[^)\s]+)\s*\)")?;
    let dir = repo().join("website/content/docs");

    /// Every anchor Zola emits for a file, including the `-N` it appends to a
    /// duplicate slug.
    fn zola_anchors(rel: &Path) -> Result<BTreeSet<String>, TestError> {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut out = BTreeSet::new();
        for h in headings(rel)? {
            let slug = slug_zola(&h);
            let n = seen.entry(slug.clone()).or_insert(0);
            out.insert(if *n == 0 {
                slug.clone()
            } else {
                format!("{slug}-{n}")
            });
            *n += 1;
        }
        Ok(out)
    }

    let mut problems = Vec::new();
    let mut seen = 0;
    let mut files = Vec::new();
    for entry in walk_md(&dir)? {
        files.push(entry);
    }
    assert!(
        !files.is_empty(),
        "no markdown found under website/content/docs — this gate is reading nothing"
    );

    for path in &files {
        let rel = path.strip_prefix(repo())?.to_path_buf();
        let text = read(&rel)?;
        for cap in re.captures_iter(&text) {
            let anchor = cap[2].trim_start_matches('#');
            // Zola resolves a bare `#a` against the page it appears on.
            let target = match cap.get(1) {
                Some(m) => dir.join(m.as_str()),
                None => path.clone(),
            };
            let target_rel = match target.strip_prefix(repo()) {
                Ok(r) => r.to_path_buf(),
                Err(_) => continue,
            };
            if !target.exists() {
                continue; // page existence is covered by its own gate
            }
            seen += 1;
            if !zola_anchors(&target_rel)?.contains(anchor) {
                problems.push(format!(
                    "{}: #{anchor} does not exist in {} under Zola's slug rule \
                     (it may be the GitHub spelling — regenerate with \
                     scripts/build-site-pages.py)",
                    rel.display(),
                    target_rel.display()
                ));
            }
        }
    }

    assert!(
        seen >= 40,
        "only {seen} anchored links examined on the generated site — the \
         extractor stopped matching and this gate is reporting a safety it is \
         not providing"
    );
    assert!(
        problems.is_empty(),
        "site anchors that Zola will not resolve ({} of {seen}):\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}

/// Every `.md` under `dir`, recursively.
fn walk_md(dir: &Path) -> Result<Vec<std::path::PathBuf>, TestError> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d)?.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("md") {
                out.push(p);
            }
        }
    }
    Ok(out)
}
