// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Drift guards for the developer documentation under `docs/internals/`.
//!
//! These pages cite code by path and symbol. Unguarded, they rot silently
//! into the next refactor: a moved file or a renamed function leaves prose
//! that reads authoritatively and is wrong. The project already gates the
//! user-facing docs this way (`docs_drift_test`, `link_integrity_test`);
//! this is the same contract for the developer tree.
//!
//! Conventions enforced here:
//!
//! 1. cited repo paths exist,
//! 2. symbols named in link text — `()`-suffixed — resolve to a definition,
//! 3. every page is registered for wiki publication,
//! 4. every mermaid fence is a `sequenceDiagram`,
//! 5. no markdown-link syntax inside a mermaid fence (`build-wiki.py`
//!    rewrites links with no fence awareness),
//! 6. every mermaid fence is preceded by prose, so the page reads where
//!    mermaid does not render,
//! 7. every page is published to the website, and the committed site mirror
//!    under `website/content/docs/internals/` is byte-identical to what
//!    `scripts/build-site-internals.py` produces today,
//! 8. every mirrored page carrying a diagram declares `has_diagrams`, and the
//!    page template loads the mermaid bundle on exactly that flag.

#[path = "../src/test_scratch.rs"]
mod test_scratch;

use std::path::{Path, PathBuf};

type TestError = Box<dyn std::error::Error>;

#[path = "support/markdown.rs"]
mod markdown;

use markdown::repo;

fn read(rel: impl AsRef<Path>) -> Result<String, TestError> {
    let p = repo().join(rel.as_ref());
    Ok(std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?)
}

/// Every `.md` under `docs/internals/`, recursively, as repo-relative paths.
///
/// This walk feeds eight gates — code links resolve, named symbols exist, the
/// page is registered for the wiki and for the site, and the mermaid
/// conventions hold. It used to read only the top level, which made the
/// directory depth a proxy for "is a developer page": the first
/// `docs/internals/rtp/pipeline.md` would have been published nowhere, with
/// unresolvable code links and arbitrary mermaid, while
/// `every_internals_page_is_registered_for_the_wiki` reported that every page
/// was registered. Demonstrated: such a page with three separate hard
/// failures passed 59 tests.
fn internals_pages() -> Result<Vec<PathBuf>, TestError> {
    let dir = repo().join("docs/internals");
    let mut out = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d)
            .map_err(|e| format!("read_dir {}: {e}", d.display()))?
            .flatten()
        {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("md") {
                out.push(p.strip_prefix(repo())?.to_path_buf());
            }
        }
    }
    assert!(
        !out.is_empty(),
        "no markdown found under docs/internals/ — the walk is reading nothing \
         and every gate built on it passes vacuously"
    );
    out.sort();
    Ok(out)
}

/// Every markdown link on a page as `(link_text, target)`.
fn links(text: &str) -> Result<Vec<(String, String)>, TestError> {
    let re = regex::Regex::new(r"\[([^\]]*)\]\(([^)\s]+)\)")?;
    Ok(re
        .captures_iter(text)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect())
}

/// Links that point into the code rather than at another document. Anchored
/// on the repository's actual top-level trees so an ordinary
/// `../fault-model.md` doc link and an external URL are both excluded.
///
/// The tree list is derived from `git ls-files`, not typed out here. The typed
/// version listed thirteen names and disk had nineteen: `bench`, `packaging`,
/// `docker` and `website` were missing, so a link into any of them was not
/// classified as a code link at all and its existence was never checked. A
/// citation to `../../bench/scaling-DELETED.sh` passed every suite and shipped
/// to the live site. `generators_agree_on_the_code_tree_set` keeps the three
/// generators' copies of the same list from drifting away from it again.
fn code_links(text: &str) -> Result<Vec<(String, String)>, TestError> {
    Ok(links(text)?
        .into_iter()
        .filter(|(_, target)| {
            if target.ends_with(".md") || target.starts_with('#') {
                return false;
            }
            // An absolute link into THIS repo is a code link written the wrong
            // way, and must be reported. An absolute link anywhere else (an
            // RFC, a crate doc) is an ordinary external reference — not ours.
            if target.starts_with("http") {
                return target.contains("github.com/NormB/sipnab");
            }
            markdown::is_code_tree_path(target)
        })
        .collect())
}

/// The shared code-tree list still describes this repository.
///
/// `.config/code-trees.txt` is the one list; nothing derives it from `git
/// ls-files` at read time any more, because four consumers need it and two of
/// them are Python scripts that would each have re-derived it differently.
/// Deriving it once, here, and failing on a mismatch is what keeps a new
/// top-level directory from silently changing what every documentation gate
/// believes a code link is.
///
/// `docs/` is excluded on both sides: a link into it is a document link.
#[test]
fn code_tree_list_matches_the_repository() -> Result<(), TestError> {
    let listed = markdown::code_trees();
    let tracked = markdown::tracked_top_level_dirs()?;
    let missing: Vec<&String> = tracked.iter().filter(|d| !listed.contains(*d)).collect();
    let stale: Vec<&String> = listed.iter().filter(|d| !tracked.contains(*d)).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "{} disagrees with the repository's tracked top-level directories: \
         missing {missing:?}, stale {stale:?}. Every documentation gate and \
         both link fixers read that file, so a directory absent from it is a \
         tree whose links nothing rewrites and nothing checks.",
        markdown::CODE_TREES_FILE
    );
    Ok(())
}

/// Every consumer of the code-tree list behaves as the list says.
///
/// The list was spelled out six times — once in `tests/support/markdown.rs`,
/// once as a Rust array in `doc_link_hygiene_test`, once per generator as a
/// regex alternation, and once as a `ROOTS` tuple in
/// `scripts/link-repo-paths.py` — and the copies drifted:
/// `build-wiki.py` knew `bench`, `build-site-pages.py` knew `packaging`,
/// `build-site-internals.py` knew neither, none knew `docker` or `website`,
/// and the fixer knew none of the four. A tree missing from a generator's
/// alternation is a link that silently publishes as a relative path into a
/// wiki or a site that has no such file; a tree missing from the fixer is a
/// link the gate demands and the fixer cannot write.
///
/// This asserts the BEHAVIOR, not the spelling. An earlier version read the
/// alternation back out of each script's source, which is a proxy: it says
/// what the file contains, not what the compiled pattern matches. Each
/// generator's live `CODE_LINK_RE` is probed against every tree in the list,
/// in both the `tree/path` and bare-`tree` forms the generators must rewrite,
/// and against a name that is not a tree at all.
#[test]
fn generators_agree_on_the_code_tree_set() -> Result<(), TestError> {
    let probe = registries(
        "{'trees': sorted(lm.code_trees()), \
          'fixer': sorted(l.WIKI_TREES), \
          'fixer_roots': sorted(l.ROOTS), \
          'generators': {n: { \
              'accepts': sorted(t for t in lm.code_trees() \
                  if g.CODE_LINK_RE.search('](%s/x.rs)' % t) \
                  and g.CODE_LINK_RE.search('](../../%s)' % t)), \
              'rejects_unknown': not g.CODE_LINK_RE.search('](notatree/x.rs)'), \
              'rejects_docs': not g.CODE_LINK_RE.search('](../design/notes.md)')} \
            for n, g in (('build-wiki.py', w), \
                         ('build-site-internals.py', i), \
                         ('build-site-pages.py', p))}}",
    )?;

    let strings = |v: &serde_json::Value| -> Result<Vec<String>, TestError> {
        v.as_array()
            .ok_or("json array")?
            .iter()
            .map(|s| Ok(s.as_str().ok_or("json string")?.to_string()))
            .collect()
    };
    let expected: Vec<String> = markdown::code_trees().iter().cloned().collect();

    // The Rust gates parse the file with `include_str!`, the scripts read it
    // at run time. Two parsers, one grammar: prove they agree before trusting
    // anything below, or a comment-stripping difference makes every other
    // assertion here compare a set with itself.
    assert_eq!(
        strings(&probe["trees"])?,
        expected,
        "{} parses differently in Python and in Rust",
        markdown::CODE_TREES_FILE
    );

    let mut wrong = Vec::new();
    for (name, g) in probe["generators"]
        .as_object()
        .ok_or("generator probe map")?
        .iter()
    {
        let accepts = strings(&g["accepts"])?;
        if accepts != expected {
            let missing: Vec<&String> = expected.iter().filter(|t| !accepts.contains(t)).collect();
            wrong.push(format!(
                "{name}: CODE_LINK_RE does not rewrite links into {missing:?}"
            ));
        }
        if g["rejects_unknown"] != serde_json::Value::Bool(true) {
            wrong.push(format!(
                "{name}: CODE_LINK_RE rewrites `](notatree/x.rs)`, so a bare \
                 filename in prose is being taken for a repo path"
            ));
        }
        if g["rejects_docs"] != serde_json::Value::Bool(true) {
            wrong.push(format!(
                "{name}: CODE_LINK_RE rewrites a link into docs/, which is a \
                 document link and must map to a wiki or site page instead"
            ));
        }
    }

    // The fixer's two lists are different questions and both matter. WIKI_TREES
    // is the shared list, and decides what it may link under docs/internals/ —
    // it must equal the list exactly, or it writes a link the wiki cannot
    // rewrite (too wide) or refuses one the gate demands (too narrow). ROOTS is
    // what a code span may be anchored on, which includes `docs` precisely
    // because `docs/install.md` IS a tracked file the gate wants linked.
    if strings(&probe["fixer"])? != expected {
        wrong.push(format!(
            "scripts/link-repo-paths.py: WIKI_TREES is {:?}, the list is {expected:?}",
            strings(&probe["fixer"])?
        ));
    }
    let roots = strings(&probe["fixer_roots"])?;
    for t in expected.iter().chain(std::iter::once(&"docs".to_string())) {
        if !roots.contains(t) {
            wrong.push(format!(
                "scripts/link-repo-paths.py: ROOTS omits `{t}`, so a code span \
                 naming a file there is one the gate demands and the fixer \
                 cannot write"
            ));
        }
    }

    assert!(
        wrong.is_empty(),
        "consumers of {} disagree with it:\n  {}",
        markdown::CODE_TREES_FILE,
        wrong.join("\n  ")
    );
    Ok(())
}

/// Nobody has pasted the tree list back into a script.
///
/// The behavior probe above catches a re-hardcoded copy only once it has
/// already drifted. This catches the paste itself, in the exact shape the
/// three generators shipped for months: `a|b|c` spelled out in a regex
/// literal. Adjacent tree names joined by `|` appear nowhere else in this
/// repository, so the pattern is specific to the mistake.
#[test]
fn no_script_respells_the_code_tree_alternation() -> Result<(), TestError> {
    // Both spellings a Python regex literal uses: bare, and with the leading
    // dot escaped (`\.githooks`).
    // A set, not a Vec: for a tree with no dot the two spellings are the same
    // string, and the duplicate reported one paste four times.
    let variants: std::collections::BTreeSet<String> = markdown::code_trees()
        .iter()
        .flat_map(|t| [t.clone(), t.replace('.', "\\.")])
        .collect();
    let mut offenders = std::collections::BTreeSet::new();
    let mut scanned = 0usize;
    let mut stack = vec![repo().join("scripts"), repo().join("tests")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir)?.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str());
            if ext != Some("py") && ext != Some("rs") {
                continue;
            }
            scanned += 1;
            let src = std::fs::read_to_string(&p)?;
            // Anchored on each `|` rather than testing every ordered pair of
            // names against the whole file: the pair sweep is 676 substring
            // searches per source and took 37 seconds across the tree.
            // `|` is one byte, so the split is always on a char boundary.
            for (idx, _) in src.match_indices('|') {
                let (before, after) = (&src[..idx], &src[idx + 1..]);
                let a = variants.iter().find(|v| before.ends_with(v.as_str()));
                let b = variants.iter().find(|v| after.starts_with(v.as_str()));
                if let (Some(a), Some(b)) = (a, b) {
                    offenders.insert(format!(
                        "{}: spells `{a}|{b}` — build the pattern from {} instead",
                        p.strip_prefix(repo())?.display(),
                        markdown::CODE_TREES_FILE
                    ));
                }
            }
        }
    }
    assert!(
        scanned > 20,
        "scanned only {scanned} sources — the walk broke, so this gate is \
         checking nothing"
    );
    assert!(
        offenders.is_empty(),
        "the code-tree alternation is spelled out again ({}):\n  {}",
        offenders.len(),
        offenders.iter().cloned().collect::<Vec<_>>().join("\n  ")
    );
    Ok(())
}

/// No generator rewrites a link that a reader sees as code.
///
/// A bare `CODE_LINK_RE.sub()` has no idea what a code span is, so a page that
/// *documents* link syntax gets its example rewritten. `testing.md` carries the
/// literal `` `](../bench/)` `` in a code span; the moment `bench` joined the
/// tree list, all three generators turned that example into
/// `](…/blob/main/docs/bench)` — prose mangled, and a dead URL besides, since
/// `docs/bench` does not exist.
///
/// Two things are checked, because either alone is a proxy. That the
/// substitution goes through `sub_outside_code` — a direct `.sub()` is the
/// bypass — and that `sub_outside_code` actually distinguishes the cases,
/// including a `~~~` fence containing a ``` ``` ``` line, which is what every
/// single-`bool` fence scanner in this repository got wrong.
#[test]
fn generators_do_not_rewrite_links_inside_code() -> Result<(), TestError> {
    let mut bypassing = Vec::new();
    for script in [
        "scripts/build-wiki.py",
        "scripts/build-site-pages.py",
        "scripts/build-site-internals.py",
    ] {
        let src = read(script)?;
        if src.contains("CODE_LINK_RE.sub(") {
            bypassing.push(script);
        }
        assert!(
            src.contains("sub_outside_code(CODE_LINK_RE"),
            "{script} does not route its link rewrite through sub_outside_code"
        );
    }
    assert!(
        bypassing.is_empty(),
        "these generators call CODE_LINK_RE.sub() directly, which rewrites \
         inside code spans and fences: {bypassing:?}"
    );

    // The helper itself, on the cases that distinguish a real fence lexer from
    // a boolean toggle. Each probe is (document, must the link be rewritten?).
    let probes: [(&str, bool); 5] = [
        ("prose [x](../bench/x.sh) here", true),
        ("a `](../bench/x.sh)` span", false),
        ("```\n](../bench/x.sh)\n```\n", false),
        ("~~~\n```\n](../bench/x.sh)\n~~~\n", false),
        ("```txt\n](../bench/x.sh)\n```\n[y](../bench/x.sh)\n", true),
    ];
    for (doc, must_change) in probes {
        let out = std::process::Command::new("python3")
            .arg("-c")
            .arg(
                "import sys, re\n\
                 sys.path.insert(0, 'scripts')\n\
                 from lib_markdown import sub_outside_code\n\
                 rx = re.compile(r'\\]\\(\\.\\./bench/x\\.sh\\)')\n\
                 print(sub_outside_code(rx, ']( REWRITTEN )', sys.stdin.read()), end='')",
            )
            .current_dir(repo())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                use std::io::Write;
                c.stdin
                    .as_mut()
                    .ok_or_else(|| std::io::Error::other("stdin"))?
                    .write_all(doc.as_bytes())
                    .and_then(|()| c.wait_with_output())
            })?;
        assert!(out.status.success(), "probe failed: {doc:?}");
        let got = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            got != doc,
            must_change,
            "sub_outside_code on {doc:?} gave {got:?}; expected it to \
             {} the link",
            if must_change { "rewrite" } else { "leave" }
        );
    }
    Ok(())
}

/// The `()`-suffixed symbol inside a link's text, if any: `` `foo()` ``,
/// `` `Type::method()` ``. The final identifier is what must resolve.
fn symbol_in(link_text: &str) -> Result<Option<String>, TestError> {
    let re = regex::Regex::new(r"(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\(\)")?;
    Ok(re.captures(link_text).map(|c| c[1].to_string()))
}

/// Resolve a page-relative link target to a repo-relative path.
fn resolve(page: &Path, target: &str) -> Result<PathBuf, TestError> {
    let dir = page.parent().ok_or("page has a parent")?;
    let mut out = dir.to_path_buf();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    Ok(out)
}

#[test]
fn linked_code_targets_exist() -> Result<(), TestError> {
    let mut missing = Vec::new();
    let mut seen = 0;
    for page in internals_pages()? {
        for (text, target) in code_links(&read(&page)?)? {
            if target.starts_with("http") {
                continue; // reported by linked_code_uses_relative_paths
            }
            seen += 1;
            if !repo().join(resolve(&page, &target)?).exists() {
                missing.push(format!(
                    "{}: [{text}]({target}) points at nothing",
                    page.display()
                ));
            }
        }
    }
    // A floor at about 90% of the count when set, not a pin: an extractor that
    // stops matching falls below it, and documentation edits above it need no
    // change here.
    const MIN_CODE_LINKS: usize = 830;
    assert!(
        seen >= MIN_CODE_LINKS,
        "code-link extraction found {seen} links, under the floor of \
         {MIN_CODE_LINKS}: the extractor stopped matching, and every assertion \
         below it narrowed."
    );
    assert!(
        missing.is_empty(),
        "developer docs link to code that has moved or been deleted:\n  {}",
        missing.join("\n  ")
    );
    Ok(())
}

/// Every `.rs` file at or under a resolved link target.
///
/// A link may name a file (`../../src/parallel.rs`) or a subsystem directory
/// (`../../src/capture`); a symbol claim against either has to be checked
/// where the link actually sends the reader.
fn rust_files_under(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        return if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            vec![path.to_path_buf()]
        } else {
            Vec::new()
        };
    }
    let mut out = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
    out
}

#[test]
fn linked_symbols_resolve_to_a_definition() -> Result<(), TestError> {
    /// A floor at about 90% of the count when set, for the same reason as
    /// `MIN_CODE_LINKS`.
    const MIN_SYMBOL_CLAIMS: usize = 78;
    // A definition boundary, not a substring. `source.contains("fn run_offline_paral")`
    // was satisfied by `fn run_offline_parallel`, so a doc could name a function
    // that has never existed and resolve against a real one whose name merely
    // starts the same way — and `src/parallel.rs` really does carry the
    // `run_offline_parallel` / `run_offline_parallel_file` pair, so renaming the
    // shorter one would have left the docs green.
    let def = |sym: &str| regex::Regex::new(&format!(r"\bfn\s+{}\s*[(<]", regex::escape(sym)));
    let mut missing = Vec::new();
    let mut seen = 0;
    for page in internals_pages()? {
        for (text, target) in code_links(&read(&page)?)? {
            let Some(sym) = symbol_in(&text)? else {
                continue; // a plain file/subsystem link carries no symbol claim
            };
            seen += 1;
            // Resolved against the file the link points at, not the whole
            // concatenated workspace. `classify_packet()` cited against
            // `src/auth.rs` used to pass while that file contained no such
            // function: the link target was never consulted, so the doc could
            // send a reader to a file that does not mention the symbol it
            // promised, and only a symbol absent from every file in the
            // workspace was reported.
            let resolved = repo().join(resolve(&page, &target)?);
            let files = rust_files_under(&resolved);
            if files.is_empty() {
                missing.push(format!(
                    "{}: [{text}]({target}) — the target holds no Rust source, so \
                     the `{sym}()` claim resolves against nothing",
                    page.display()
                ));
                continue;
            }
            let re = def(&sym)?;
            let found = files
                .iter()
                .any(|f| re.is_match(&std::fs::read_to_string(f).unwrap_or_default()));
            if !found {
                missing.push(format!(
                    "{}: [{text}]({target}) — no `fn {sym}` defined in {}",
                    page.display(),
                    target
                ));
            }
        }
    }
    assert!(
        seen >= MIN_SYMBOL_CLAIMS,
        "symbol extraction found {seen} claims, under the floor of \
         {MIN_SYMBOL_CLAIMS}: the `()`-suffix pattern stopped matching and \
         unresolvable symbols pass unseen."
    );
    assert!(
        missing.is_empty(),
        "developer docs name functions that no longer exist:\n  {}",
        missing.join("\n  ")
    );
    Ok(())
}

#[test]
fn linked_code_uses_relative_paths() -> Result<(), TestError> {
    // An absolute blob URL pins a branch and goes stale silently; the relative
    // form is what build-wiki.py rewrites into a blob URL for the wiki.
    let mut offenders = Vec::new();
    for page in internals_pages()? {
        for (text, target) in code_links(&read(&page)?)? {
            if target.starts_with("http") {
                offenders.push(format!(
                    "{}: [{text}]({target}) — use a relative path",
                    page.display()
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "code links must be repo-relative:\n  {}",
        offenders.join("\n  ")
    );
    Ok(())
}

/// Run a snippet of Python against the generators and parse its JSON.
///
/// Bound names: `w` build-wiki, `i` build-site-internals, `p` build-site-pages,
/// `l` link-repo-paths (the fixer), `lm` lib_markdown (the shared library).
///
/// They are imported, not read as text. Every gate below used to grep the
/// generator source, which made "the string appears twice in the file" the
/// proxy for "the page is registered" — and a commented-out entry
/// (`# "internals/threading.md",`), the single most likely way a nav entry
/// disappears, satisfies the count while registering nothing. Importing also
/// means a probe sees the pattern the script actually compiled, not the
/// characters its source happens to contain.
fn registries(expr: &str) -> Result<serde_json::Value, TestError> {
    let script = format!(
        "import importlib.util as u, json\n\
         def load(p, n):\n\
         \x20   s = u.spec_from_file_location(n, p); m = u.module_from_spec(s); \
         s.loader.exec_module(m); return m\n\
         w = load('scripts/build-wiki.py', 'w')\n\
         i = load('scripts/build-site-internals.py', 'i')\n\
         p = load('scripts/build-site-pages.py', 'p')\n\
         l = load('scripts/link-repo-paths.py', 'l')\n\
         lm = load('scripts/lib_markdown.py', 'lm')\n\
         print(json.dumps({expr}))"
    );
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(&script)
        .current_dir(repo())
        .output()?;
    assert!(
        out.status.success(),
        "could not import the generator registries: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn every_internals_page_is_registered_for_the_wiki() -> Result<(), TestError> {
    // PAGES maps a docs-relative key to a wiki page name; GROUPS places that
    // key in the sidebar. A page in PAGES but not GROUPS publishes and is
    // reachable from nowhere — the exact failure this test's message names,
    // and one the old textual count could not see, because commenting the
    // GROUPS entry out left the string in the file.
    let reg = registries(
        "{'pages': list(w.PAGES), 'groups': [s for _t, srcs in w.GROUPS for s in srcs]}",
    )?;
    let listed = |key: &str, which: &str| -> Result<bool, TestError> {
        Ok(reg[which]
            .as_array()
            .ok_or("registry list")?
            .iter()
            .any(|v| v.as_str() == Some(key)))
    };
    assert!(
        reg["pages"].as_array().map_or(0, Vec::len) >= 10,
        "read {} PAGES entries — the registry import is broken and this gate \
         is checking nothing",
        reg["pages"].as_array().map_or(0, Vec::len)
    );

    let mut unregistered = Vec::new();
    for page in internals_pages()? {
        // Keyed on the path under docs/, not the basename. A basename key
        // makes docs/internals/rtp/threading.md match the top-level
        // threading.md's registration, so a nested page reports as registered
        // while publishing nowhere — demonstrated.
        let key = page.strip_prefix("docs/")?.to_string_lossy().into_owned();
        // Checked independently, because the two failures differ: absent from
        // PAGES means it never publishes; absent from GROUPS means it
        // publishes and nothing links to it.
        if !listed(&key, "pages")? {
            unregistered.push(format!(
                "{key} — not in build-wiki.py PAGES (never publishes)"
            ));
        } else if !listed(&key, "groups")? {
            unregistered.push(format!(
                "{key} — in PAGES but not in any GROUPS entry (publishes, and \
                 the sidebar links to it from nowhere)"
            ));
        }
    }
    assert!(
        unregistered.is_empty(),
        "docs/internals pages are not registered for the wiki:\n  {}",
        unregistered.join("\n  ")
    );
    Ok(())
}

/// Fenced mermaid blocks as `(line_index_of_opening_fence, body)`.
///
/// Delegates to the shared CommonMark lexer. The version that matched
/// ` ```mermaid ` textually made the backtick the proxy for "is a diagram": a
/// `~~~mermaid` fence — valid CommonMark, rendered by GitHub and by the site —
/// was invisible to all five mermaid conventions *at once*, so one fence could
/// open with `graph TD`, use `;` separators, carry a markdown link in a node
/// label and sit under no prose, and every suite stayed green while
/// `build-site-internals.py` shipped it to the site as raw diagram source with
/// the in-fence link rewritten.
fn mermaid_fences(text: &str) -> Vec<(usize, String)> {
    markdown::fences(text)
        .into_iter()
        .filter(|f| f.lang == "mermaid")
        .map(|f| (f.line - 1, f.body))
        .collect()
}

#[test]
fn every_mermaid_block_is_a_sequence_diagram() -> Result<(), TestError> {
    let mut offenders = Vec::new();
    for page in internals_pages()? {
        for (line, body) in mermaid_fences(&read(&page)?) {
            let first = body.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            if first.trim() != "sequenceDiagram" && !first.trim().starts_with("sequenceDiagram") {
                offenders.push(format!(
                    "{}:{}: mermaid block opens with {first:?}, not sequenceDiagram",
                    page.display(),
                    line + 1
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "developer docs use sequenceDiagram only:\n  {}",
        offenders.join("\n  ")
    );
    Ok(())
}

#[test]
fn no_markdown_links_inside_mermaid_blocks() -> Result<(), TestError> {
    // scripts/build-wiki.py applies LINK_RE.sub() to the whole page body with
    // no fence awareness, so a link inside a diagram label gets rewritten into
    // a wiki link and corrupts the diagram source.
    let link = regex::Regex::new(r"\]\([^)\s]+\.md")?;
    let mut offenders = Vec::new();
    for page in internals_pages()? {
        for (line, body) in mermaid_fences(&read(&page)?) {
            if link.is_match(&body) {
                offenders.push(format!(
                    "{}:{}: markdown link inside a mermaid block",
                    page.display(),
                    line + 1
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "build-wiki.py rewrites links without fence awareness:\n  {}",
        offenders.join("\n  ")
    );
    Ok(())
}

#[test]
fn every_mermaid_block_is_introduced_by_prose() -> Result<(), TestError> {
    // A diagram must never carry meaning the prose does not, so the page still
    // reads in a plain-text viewer, a diff, or a renderer without mermaid.
    let mut offenders = Vec::new();
    for page in internals_pages()? {
        let text = read(&page)?;
        let lines: Vec<&str> = text.lines().collect();
        for (line, _) in mermaid_fences(&text) {
            let prev = lines[..line]
                .iter()
                .rev()
                .find(|l| !l.trim().is_empty())
                .copied()
                .unwrap_or("");
            let t = prev.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with("```") || t.starts_with('|') {
                offenders.push(format!(
                    "{}:{}: mermaid block is preceded by {t:?}, not a prose sentence",
                    page.display(),
                    line + 1
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "every diagram needs a one-sentence prose summary above it:\n  {}",
        offenders.join("\n  ")
    );
    Ok(())
}

/// build-wiki.py must rewrite code links to blob URLs. A relative code link
/// that reaches the flat wiki resolves to nothing — the wiki has no repo tree.
///
/// This used to assert only that the string `CODE_LINK_RE` appeared in the
/// script, which is true whether or not the rewriting works — and it did pass
/// while `](../bench/)` published to the wiki dead, because `bench` was not in
/// the regex's list of top-level trees. Inspecting a generator's source is not
/// a test of its output.
#[test]
fn build_wiki_leaves_no_relative_links_in_the_output() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let out =
        test_scratch::ScratchDir::new("sipnab-wiki-").map_err(|e| format!("scratch dir: {e}"))?;

    let run = std::process::Command::new("python3")
        .arg(repo.join("scripts/build-wiki.py"))
        .arg(&out)
        .current_dir(repo)
        .output()?;
    assert!(
        run.status.success(),
        "build-wiki.py failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    let link = regex::Regex::new(r"\]\(([^)]+)\)")?;
    let mut leaked: Vec<String> = Vec::new();

    for entry in std::fs::read_dir(&out)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let page = path
            .file_name()
            .ok_or("path has no file name")?
            .to_string_lossy()
            .to_string();
        let raw = std::fs::read_to_string(&path)?;
        // Scan prose, not bytes. A page that documents link syntax carries the
        // literal `](../bench/)` inside a code span — quoted, never rendered as
        // a link, and correctly left alone by the generator. Reading raw bytes
        // reported that example as a link that had escaped rewriting.
        let body = markdown::linkable_prose(&raw);
        for cap in link.captures_iter(&body) {
            let target = cap[1].trim();
            // Valid on a flat wiki: an absolute URL, a pure anchor, or a wiki
            // page name. Anything else carrying a path separator is a repo-
            // relative link that resolves to nothing once published.
            let ok = target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
                || !target.contains('/');
            if !ok {
                leaked.push(format!("{page}: ]({target})"));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&out);

    assert!(
        leaked.is_empty(),
        "relative links reached the generated wiki, where they resolve to \
         nothing — add the tree to CODE_LINK_RE in build-wiki.py, or write the \
         link as an absolute URL:\n  {}",
        leaked.join("\n  ")
    );
    Ok(())
}

/// The developer docs carry a designed diagram set; losing them silently
/// would strip the pages of half their meaning.
#[test]
fn developer_docs_carry_their_diagram_set() -> Result<(), TestError> {
    /// Fewest sequence diagrams docs/internals may carry.
    const MIN_SEQUENCE_DIAGRAMS: usize = 17;
    let total: usize = internals_pages()?
        .iter()
        .map(|p| -> Result<usize, TestError> { Ok(mermaid_fences(&read(p)?).len()) })
        .sum::<Result<usize, TestError>>()?;
    assert!(
        total >= MIN_SEQUENCE_DIAGRAMS,
        "expected at least {MIN_SEQUENCE_DIAGRAMS} sequence diagrams across \
         docs/internals, found {total}"
    );
    Ok(())
}

/// Mermaid syntax hazards that render as a *silently broken* diagram.
///
/// Both of these shipped, and both survived every existing gate: the fences
/// were well-formed markdown, started with `sequenceDiagram`, and carried no
/// markdown links, so nothing here looked wrong until the diagrams were put
/// in front of a real mermaid parser.
///
/// 1. `;` is a statement separator in mermaid. A semicolon in note or message
///    text ends the statement there, and the remainder is parsed as a new
///    statement — which fails, taking the whole diagram with it.
/// 2. An actor id that spells a mermaid keyword (`Loop`, `End`, `Alt`, …)
///    tokenizes as that keyword when it appears as a message target, so
///    `Term-->>Loop: ...` is a parse error even though `Loop->>Term: ...`
///    parses.
#[test]
fn mermaid_fences_avoid_syntax_hazards() -> Result<(), TestError> {
    // Keywords the sequence-diagram lexer claims, lowercased.
    const KEYWORDS: &[&str] = &[
        "loop",
        "alt",
        "else",
        "opt",
        "par",
        "and",
        "end",
        "rect",
        "note",
        "over",
        "activate",
        "deactivate",
        "critical",
        "option",
        "break",
        "box",
        "autonumber",
        "participant",
        "actor",
        "create",
        "destroy",
        "link",
        "links",
        "title",
    ];

    let mut problems = Vec::new();
    for page in internals_pages()? {
        let text = read(&page)?;
        for (line_idx, body) in mermaid_fences(&text) {
            let at = format!("{}:{}", page.display(), line_idx + 1);
            for (n, line) in body.lines().enumerate() {
                if line.contains(';') {
                    problems.push(format!(
                        "{at} (+{n}): `;` is a mermaid statement separator and \
                         truncates the text — use an em dash:\n      {}",
                        line.trim()
                    ));
                }
            }
            for line in body.lines() {
                let t = line.trim();
                let Some(rest) = t
                    .strip_prefix("participant ")
                    .or_else(|| t.strip_prefix("actor "))
                else {
                    continue;
                };
                // `participant Loop as TUI event loop` — the id is the first
                // word; everything after `as` is the display label and may
                // say anything.
                let id = rest.split_whitespace().next().unwrap_or("");
                if KEYWORDS.contains(&id.to_ascii_lowercase().as_str()) {
                    problems.push(format!(
                        "{at}: actor id `{id}` collides with the mermaid \
                         keyword `{}` — it parses as that keyword when used \
                         as a message target",
                        id.to_ascii_lowercase()
                    ));
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "mermaid fences with syntax hazards (these render as a broken diagram, \
         on the site and on the wiki):\n  {}",
        problems.join("\n  ")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Site mirror: website/content/docs/internals/ is generated, not written
// ---------------------------------------------------------------------------

/// `docs/internals/<name>.md` -> the site file it generates.
fn site_mirror_name(page: &Path) -> Result<String, TestError> {
    // The path under docs/internals/, not the basename: two READMEs at
    // different depths both mapped to `_index.md`, so a nested page was
    // reported as published by matching the top-level page's mirror.
    let rel = page
        .strip_prefix("docs/internals/")?
        .to_string_lossy()
        .into_owned();
    Ok(match rel.strip_suffix("README.md") {
        Some(dir) => format!("{dir}_index.md"),
        None => rel,
    })
}

/// Every developer page reaches the website, and no orphan mirror survives a
/// renamed source. The wiki gate above is the same contract for the wiki;
/// without this one a new page publishes to the wiki and silently never
/// appears on sipnab.com.
#[test]
fn every_internals_page_is_published_to_the_site() -> Result<(), TestError> {
    let dir = repo().join("website/content/docs/internals");
    let expected: Vec<String> = internals_pages()?
        .iter()
        .map(|p| site_mirror_name(p))
        .collect::<Result<_, _>>()?;

    let mut missing = Vec::new();
    for name in &expected {
        if !dir.join(name).is_file() {
            missing.push(name.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "docs/internals pages with no site mirror (run \
         `python3 scripts/build-site-internals.py`):\n  {}",
        missing.join("\n  ")
    );

    let mut orphans: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".md") && !expected.contains(n))
        .collect();
    orphans.sort();
    assert!(
        orphans.is_empty(),
        "site pages under website/content/docs/internals with no source in \
         docs/internals (a renamed source left these behind):\n  {}",
        orphans.join("\n  ")
    );
    Ok(())
}

/// The committed mirror equals what the generator produces today.
///
/// The mirror is committed so the Zola build needs nothing but Zola, which
/// means it is exactly the kind of generated-but-checked-in artifact that
/// goes stale the first time someone edits the source and forgets the
/// script. Regenerate into a temp dir and compare byte-for-byte.
#[test]
fn site_internals_mirror_is_current() -> Result<(), TestError> {
    let tmp = test_scratch::ScratchDir::new("sipnab-site-internals-")
        .map_err(|e| format!("scratch dir: {e}"))?;

    let out = std::process::Command::new("python3")
        .arg(repo().join("scripts/build-site-internals.py"))
        .arg(&tmp)
        .current_dir(repo())
        .output()?;
    assert!(
        out.status.success(),
        "build-site-internals.py failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let committed = repo().join("website/content/docs/internals");
    let mut stale = Vec::new();
    for page in internals_pages()? {
        let name = site_mirror_name(&page)?;
        let fresh = std::fs::read_to_string(tmp.join(&name))?;
        let have = std::fs::read_to_string(committed.join(&name)).unwrap_or_default();
        if fresh != have {
            stale.push(name);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        stale.is_empty(),
        "website/content/docs/internals is stale — regenerate with \
         `python3 scripts/build-site-internals.py` and commit:\n  {}",
        stale.join("\n  ")
    );
    Ok(())
}

/// A mirrored page with a diagram declares `has_diagrams`, and `page.html`
/// loads the mermaid bundle on exactly that flag.
///
/// Two ways this breaks silently: a page gains a diagram and never loads
/// mermaid (the reader sees raw `sequenceDiagram` source), or the template
/// stops gating on the flag and every doc page pays 3.4 MB.
#[test]
fn pages_with_diagrams_load_the_mermaid_bundle() -> Result<(), TestError> {
    let committed = repo().join("website/content/docs/internals");
    let mut wrong = Vec::new();
    let mut with_diagrams = 0;
    for page in internals_pages()? {
        let name = site_mirror_name(&page)?;
        let mirrored = std::fs::read_to_string(committed.join(&name)).unwrap_or_default();
        let source_has = !mermaid_fences(&read(&page)?).is_empty();
        let declares = mirrored.contains("has_diagrams = true");
        let rendered = mirrored.contains("<pre class=\"mermaid\">");
        if source_has {
            with_diagrams += 1;
        }
        if source_has != declares || source_has != rendered {
            wrong.push(format!(
                "{name}: source diagrams={source_has}, has_diagrams={declares}, \
                 rendered <pre class=\"mermaid\">={rendered}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "site mirror diagram flags disagree with the source pages:\n  {}",
        wrong.join("\n  ")
    );
    assert!(
        with_diagrams >= 6,
        "expected at least 6 developer pages to carry diagrams, found {with_diagrams}"
    );

    // Tera never renders `{# … #}`, so the template is read with comments
    // blanked. Reading raw bytes could not tell a live `{% if %}` guard from
    // the same words parked in a comment — and page.html opens with a comment
    // that explains the flag by name, so deleting the guard and keeping the
    // explanation left this green while every doc page unconditionally pulled
    // a 3.4 MB bundle.
    let tpl = markdown::blank_tera_comments(&read("website/templates/page.html")?);
    let guard = "{% if page.extra.has_diagrams %}";
    let open = tpl
        .find(guard)
        .ok_or_else(|| format!("page.html must gate the mermaid bundle on {guard}"))?;
    let close = tpl[open..]
        .find("{% endif %}")
        .map(|n| open + n)
        .ok_or_else(|| format!("page.html has {guard} with no {{% endif %}}"))?;

    for asset in ["js/mermaid.min.js", "js/diagram-viewer.js"] {
        assert!(
            repo().join("website/static").join(asset).is_file(),
            "website/static/{asset} is missing but page.html references it"
        );
        // Inside the guard, and nowhere outside it. "Appears somewhere in the
        // file" is satisfied by a bundle loaded unconditionally, which is the
        // second failure mode this test's doc comment names and the one the
        // substring check could not distinguish from the first.
        let inside = tpl[open..close].contains(asset);
        let outside = tpl[..open].contains(asset) || tpl[close..].contains(asset);
        assert!(
            inside,
            "page.html does not load {asset} inside {guard} — the diagrams \
             would render as raw mermaid source"
        );
        assert!(
            !outside,
            "page.html loads {asset} outside {guard}, so every page pays for \
             the mermaid bundle whether or not it has a diagram"
        );
    }
    Ok(())
}

/// Every mirrored developer page is reachable from both docs navs.
///
/// The gap that started this: the developer docs shipped and the dropdown
/// never learned about them, so the only way to the pages was a direct URL.
///
/// The dropdown now carries ONE developer link, to the internals index, and
/// the docs sidebar lists the whole section through `macros::nav_section`,
/// which iterates the section's pages rather than a hand-kept list. So a
/// mirrored page is reachable when the index is linked from the dropdown, both
/// sidebars render the section, and the page is in the section at all.
#[test]
fn every_site_internals_page_is_reachable_from_the_docs_navs() -> Result<(), TestError> {
    // Comments blanked first: a link written inside a Tera comment never
    // reaches rendered HTML, and a gate reading it would pass on prose.
    let base = markdown::blank_tera_comments(&read("website/templates/base.html")?);
    let index = "@/docs/internals/_index.md";
    let linked = base.lines().any(|l| {
        l.contains(index) && l.contains("<a ") && l.contains("href=") && l.contains("get_url")
    });
    assert!(
        linked,
        "the Docs dropdown in base.html has no anchor to {index}, so the \
         developer docs are reachable only by a URL a reader does not have"
    );
    for template in [
        "website/templates/page.html",
        "website/templates/section.html",
    ] {
        let src = markdown::blank_tera_comments(&read(template)?);
        assert!(
            src.contains("macros::nav_section(")
                && src.contains("section_path=\"docs/internals/_index.md\""),
            "{template} does not render the internals section in its sidebar"
        );
    }
    let macros = markdown::blank_tera_comments(&read("website/templates/macros.html")?);
    let at = macros
        .find("macro nav_section(")
        .ok_or("macros.html has no nav_section macro")?;
    assert!(
        macros[at..].contains("for p in sec.pages"),
        "nav_section no longer lists every page of its section"
    );

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("website/content/docs/internals");
    let mut missing = Vec::new();
    for page in internals_pages()? {
        let name = site_mirror_name(&page)?;
        if !dir.join(&name).is_file() {
            missing.push(name);
        }
    }
    assert!(
        missing.is_empty(),
        "developer pages missing from website/content/docs/internals, so no \
         nav can reach them:\n  {}",
        missing.join("\n  ")
    );
    Ok(())
}

/// Every OPERATOR page the generator writes is in the docs nav list.
///
/// The sibling test above covers `docs/internals/` only, and the gap it leaves
/// is the same one it was written to close. Registering
/// `docs/sip-lint-rules.md` in `build-site-pages.py` produced a published page
/// that no anchor pointed at: `site_pages_mirror_is_current` was green, the
/// file existed, Zola rendered it, and the only route to it was a URL nobody
/// had. A page shipped where no reader can reach it is the defect this
/// repository keeps finding in its own code — a capability built, tested,
/// documented and not connected.
///
/// Both docs navs render `[[extra.docs_nav]]` from website/config.toml: the
/// sidebar every entry, the dropdown the entries marked `menu` plus "All
/// docs". `both_docs_navs_render_the_one_list` in site_journey_test.rs holds
/// the templates to that list, so this holds the list to the generator.
///
/// Ground truth is `PAGES` in the generator, read out of the script rather
/// than restated, so a page added there has to appear in the list or fail
/// here.
#[test]
fn every_site_operator_page_is_in_the_docs_nav_list() -> Result<(), TestError> {
    let script = read("scripts/build-site-pages.py")?;
    // The site filename is the SECOND string of each PAGES tuple, on the line
    // after the `"docs/….md",` source path. Keyed off the source path so a
    // description mentioning a filename cannot be mistaken for an entry.
    let re = regex::Regex::new(r#""docs/[a-z0-9-]+\.md",\s*\n\s*"([a-z0-9-]+\.md)","#)?;
    let pages: Vec<String> = re
        .captures_iter(&script)
        .map(|c| c[1].to_string())
        .collect();
    assert!(
        pages.len() >= 18,
        "found only {} entries in build-site-pages.py PAGES — the tuple shape \
         changed and this gate is no longer reading the registry",
        pages.len()
    );

    let cfg: toml::Value = toml::from_str(&read("website/config.toml")?)?;
    let listed: std::collections::BTreeSet<String> = cfg["extra"]
        .get("docs_nav")
        .and_then(|g| g.as_array())
        .ok_or("website/config.toml has no [[extra.docs_nav]]")?
        .iter()
        .flat_map(|g| g["pages"].as_array().cloned().unwrap_or_default())
        .filter_map(|e| e["path"].as_str().map(str::to_string))
        .collect();
    assert!(
        listed.len() >= 18,
        "[[extra.docs_nav]] yielded only {} entries — the list shape changed \
         and this gate is no longer reading it",
        listed.len()
    );
    let missing: Vec<String> = pages
        .iter()
        .filter(|p| !listed.contains(&format!("docs/{p}")))
        .cloned()
        .collect();
    assert!(
        missing.is_empty(),
        "these generated operator pages are in no docs nav, so a reader gets \
         to them only by a URL they do not have. Add each to \
         [[extra.docs_nav]] in website/config.toml:\n  {}",
        missing.join("\n  ")
    );
    Ok(())
}

/// The workflow-inventory heading counts the workflows. Keep it honest.
///
/// `build-ci-release.md` opens its inventory with "The N workflows" and then
/// tables them. The count is spelled out in the heading, so adding a workflow
/// silently makes the heading wrong — and a table missing a row reads as
/// "these are all of them" rather than as an omission. Nothing checked either
/// half until `scorecard.yml` became the ninth.
#[test]
fn workflow_inventory_heading_counts_the_workflows() -> Result<(), TestError> {
    const WORDS: [&str; 22] = [
        "zero",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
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
        "twenty",
        "twenty-one",
    ];
    let dir = repo().join(".github/workflows");
    let mut names: Vec<String> = std::fs::read_dir(&dir)?
        .flatten()
        .filter(|e| {
            e.path()
                .extension()
                .is_some_and(|x| x == "yml" || x == "yaml")
        })
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    let n = names.len();
    let word = WORDS
        .get(n)
        .ok_or_else(|| format!("{n} workflows — extend WORDS"))?;

    let doc = read("docs/internals/build-ci-release.md")?;
    let heading = format!("## The {word} workflows");
    assert!(
        doc.contains(&heading),
        "docs/internals/build-ci-release.md should say \"{heading}\" — \
         there are {n} workflow files: {names:?}"
    );
    // Every workflow must appear in the TABLE under that heading — which is
    // what the sentence above used to claim and the code did not do. Searching
    // the whole page let a deleted table row pass because the workflow's name
    // still appeared in a mermaid diagram 150 lines below: the heading read
    // "The nine workflows", there really were nine files, and `docker.yml` was
    // described nowhere. `ci.yml`, `release.yml` and `quality.yml` had the same
    // slack.
    let start = doc.find(&heading).ok_or("heading located above")?;
    let body = &doc[start + heading.len()..];
    let end = body.find("\n## ").unwrap_or(body.len());
    let table: String = body[..end]
        .lines()
        .filter(|l| l.trim_start().starts_with('|'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        table.lines().count() >= n,
        "the inventory table under \"{heading}\" has {} rows for {n} workflows \
         — the table slice is not reading what this gate believes it is",
        table.lines().count()
    );
    let missing: Vec<&String> = names
        .iter()
        .filter(|f| !table.contains(f.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "workflows counted by the heading but absent from the table under it: \
         {missing:?}"
    );
    Ok(())
}

/// The release-artifact counts must come from the build matrix.
///
/// `build-ci-release.md` described a tag as publishing "eight artifacts" and the
/// `noaudio` builds as a `.deb`-only variant. A release publishes twenty-three
/// assets, fourteen of them installable, and the `noaudio` builds ship an `.rpm`
/// too. Neither number had drifted: `noaudio` landed 2026-07-07 and gained `.rpm`
/// 2026-07-09, while the `.deb`-only sentence was written 2026-07-25 and the
/// artifact count 2026-07-29. Both were wrong on the day they were typed, by
/// counting matrix rows and calling the result artifacts.
///
/// Eight is the matrix. It stopped equaling the tarball count the moment a build
/// existed that produces packages and no tarball, and nothing connected the two
/// facts, so the prose was free to be confidently wrong. Derive them instead:
///
///   builds   — every `- target:` in the matrix
///   tarballs — those the `Package (tar.gz + checksum)` step does not skip
///   deb/rpm  — those whose target matches the packaging steps' `if`
///
/// Both packaging steps gate on the target alone, NOT on the variant, which is
/// precisely why the `noaudio` jobs ship both package formats. Reading their
/// conditions rather than assuming keeps this gate honest if that ever changes.
#[test]
fn release_artifact_counts_match_the_build_matrix() -> Result<(), TestError> {
    // The doc spells these out, so the gate reads its words and compares
    // numbers. The first version did the reverse — formatted each derived count
    // into a word and string-matched it — which meant a count landing outside
    // the word list panicked about the list instead of naming the stale
    // sentence. Adding one build was enough: it takes the asset total to 25.
    // Parsing this direction, an unlisted word is the doc's problem to state
    // differently, and every failure names the number that is wrong.
    const WORDS: [&str; 21] = [
        "zero",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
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
        "twenty",
    ];
    // "twenty-three" and friends, so the doc can keep house style past twenty.
    let parse_word = |w: &str| -> Option<usize> {
        if let Some(n) = WORDS.iter().position(|x| *x == w) {
            return Some(n);
        }
        let (tens, units) = w.split_once('-')?;
        let tens = match tens {
            "twenty" => 20,
            "thirty" => 30,
            "forty" => 40,
            _ => return None,
        };
        let units = WORDS.iter().position(|x| *x == units).filter(|u| *u < 10)?;
        Some(tens + units)
    };

    let yaml = read(".github/workflows/release.yml")?;

    // The matrix block: `include:` up to the blank line before `steps:`.
    let block = yaml
        .split_once("      matrix:\n        include:\n")
        .ok_or("release.yml has no build matrix")?
        .1;
    let block = &block[..block.find("\n\n").unwrap_or(block.len())];

    // One entry per `- target:`. Splitting on the marker drops the text before
    // the first one, which is empty by construction here.
    let entries: Vec<&str> = block.split("- target: ").skip(1).collect();
    assert!(
        entries.len() >= 4,
        "parsed only {} matrix entries — the matrix layout changed and this gate \
         is no longer reading it:\n{block}",
        entries.len()
    );

    let target_of = |e: &str| e.lines().next().unwrap_or("").trim().to_string();
    let is_noaudio = |e: &&str| e.contains("variant: noaudio");

    // Tarballs come from every build the packaging step does not skip.
    let pkg = yaml
        .split_once("      - name: Package (tar.gz + checksum)\n")
        .ok_or("release.yml no longer has the tar.gz packaging step")?
        .1;
    let pkg_if = pkg.lines().next().unwrap_or("").trim();
    assert_eq!(
        pkg_if, "if: matrix.variant != 'noaudio'",
        "the tar.gz step's condition changed to `{pkg_if}` — this gate assumes \
         it skips exactly the noaudio builds"
    );

    // Packages come from the gnu targets, both variants: the condition names
    // targets and never mentions `variant`.
    let deb_if = yaml
        .split_once("      - name: Build .deb (gnu Linux targets)\n")
        .ok_or("release.yml no longer builds .deb")?
        .1
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let rpm_if = yaml
        .split_once("      - name: Build .rpm (gnu Linux targets)\n")
        .ok_or("release.yml no longer builds .rpm")?
        .1
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    assert_eq!(
        deb_if, rpm_if,
        "the .deb and .rpm steps no longer share a condition, so the doc cannot \
         state one count for both"
    );
    assert!(
        !deb_if.contains("variant"),
        "the packaging condition now mentions `variant` (`{deb_if}`) — the \
         noaudio builds may no longer ship packages, and the doc's claim that \
         they ship a .deb and an .rpm needs rewriting, not just recounting"
    );
    let pkg_targets: Vec<&str> = deb_if
        .split("matrix.target == ")
        .skip(1)
        .filter_map(|s| s.split('\'').nth(1))
        .collect();
    assert!(
        !pkg_targets.is_empty(),
        "could not read any target out of the packaging condition `{deb_if}`"
    );

    let builds = entries.len();
    let tarballs = entries.iter().filter(|e| !is_noaudio(e)).count();
    let packages = entries
        .iter()
        .filter(|e| pkg_targets.contains(&target_of(e).as_str()))
        .count();
    // One symbol file per build (`.debug` or `.dSYM.zip`) from the split step,
    // which runs for every matrix entry: read its condition rather than assume
    // it, so a split narrowed to some builds changes the count here.
    let split = yaml
        .split_once("      - name: Split the debug symbols from the shipped binary\n")
        .ok_or("release.yml no longer splits the debug symbols")?
        .1;
    let split_if = split.lines().next().unwrap_or("").trim();
    assert!(
        !split_if.starts_with("if:"),
        "the symbol split now has a condition (`{split_if}`), so it no longer \
         publishes one symbol file per build and this count must be re-derived"
    );
    let symbol_files = builds;

    // Every tarball carries a sibling .sha256; then SHA256SUMS.txt, its
    // .sigstore.json signature, 2 SBOMs, the .intoto.jsonl provenance file,
    // and the symbol files.
    let installable = tarballs + packages * 2;
    let assets = tarballs * 2 + packages * 2 + 1 + 1 + 2 + 1 + symbol_files;

    // Normalize: the prose is hard-wrapped, so every claim spans line breaks.
    // Lowercased too — these counts appear mid-sentence and at sentence starts,
    // and a gate that fails on a capital letter teaches people to reword rather
    // than recount.
    let doc = read("docs/internals/build-ci-release.md")?;
    let flat = doc
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();

    // (what it counts, pattern whose captures are number words, expected)
    let w = r"([a-z]+(?:-[a-z]+)?)";
    let claims: &[(&str, String, Vec<usize>)] = &[
        (
            "builds in the matrix",
            format!(r"a matrix of {w} builds"),
            vec![builds],
        ),
        (
            "the artifact breakdown",
            format!(r"{w} installable artifacts \({w} `\.tar\.gz`, {w} `\.deb`, {w} `\.rpm`\)"),
            vec![installable, tarballs, packages, packages],
        ),
        (
            "the asset total",
            format!(r"{w} release assets in all"),
            vec![assets],
        ),
        (
            "the builds-vs-tarballs contrast",
            format!(r"{w} builds, {w} tarballs"),
            vec![builds, tarballs],
        ),
    ];

    for (what, pattern, expected) in claims {
        let re = regex::Regex::new(pattern)?;
        let caps = re.captures(&flat).ok_or_else(|| {
            format!(
                "docs/internals/build-ci-release.md no longer states {what} in the \
                 form this gate reads (/{pattern}/). The matrix has {builds} builds \
                 producing {tarballs} tarballs and {packages} of each package format \
                 — {installable} installable, {assets} assets. Restate it or update \
                 the pattern; do not delete the claim."
            )
        })?;
        let found: Vec<usize> = (1..=expected.len())
            .map(|i| {
                let word = caps.get(i).map(|m| m.as_str()).unwrap_or("");
                parse_word(word).ok_or_else(|| {
                    format!(
                        "docs/internals/build-ci-release.md writes \"{word}\" in \
                         {what}, which is not a number word this gate can read. \
                         Expected {expected:?} for that sentence."
                    )
                })
            })
            .collect::<Result<_, _>>()?;
        assert_eq!(
            &found, expected,
            "docs/internals/build-ci-release.md states {found:?} for {what}, but \
             release.yml's matrix produces {expected:?} — {builds} builds, \
             {tarballs} tarballs, {packages} of each package format, \
             {installable} installable, {assets} assets"
        );
    }
    Ok(())
}

/// Site pages generated from `docs/` must match what the generator produces.
///
/// Every page under `scripts/build-site-pages.py` was maintained by hand on
/// both sides and drifted badly. The cookbook: 740 lines on the site against
/// 122 in `docs/`, sharing 2 of their 36 commands. The REST API page: 893
/// against 430, each side holding sections the other did not have. The wiki
/// renders from `docs/`, so wiki readers got whichever copy was thinner, shown
/// as though it were the whole page. Nothing was broken, nothing was stale,
/// and nothing could have noticed.
///
/// Regenerate into a temp dir and compare byte-for-byte, then check that no
/// page has fallen out of the registry — see the comment on `orphaned` for
/// why the count of generated pages cannot answer that question.
#[test]
fn site_pages_mirror_is_current() -> Result<(), TestError> {
    let tmp = test_scratch::ScratchDir::new("sipnab-site-pages-")
        .map_err(|e| format!("scratch dir: {e}"))?;
    std::fs::create_dir_all(&tmp)?;

    // argv[2], not just argv[1]. The generator defaults its llms.txt and
    // llms-full.txt output to the REAL website/static/, so passing only the
    // pages directory rewrote two committed files on every `cargo test` --
    // including the ones `llms_aggregates_are_current` exists to police, which
    // therefore compared the generator against output this test had just
    // written and could never fail. It passed in CI on 2026-09-17 over an
    // llms-full.txt whose eBPF ledger was missing a row.
    let out = std::process::Command::new("python3")
        .arg(repo().join("scripts/build-site-pages.py"))
        .arg(tmp.join("pages"))
        .arg(tmp.join("static"))
        .current_dir(repo())
        .output()?;
    assert!(
        out.status.success(),
        "build-site-pages.py failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut produced = Vec::new();
    let mut stale = Vec::new();
    for entry in std::fs::read_dir(tmp.join("pages"))?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        produced.push(name.clone());
        let fresh = std::fs::read_to_string(entry.path())?;
        let have = read(format!("website/content/docs/{name}"))?;
        if fresh != have {
            stale.push(name);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);

    // A count of the pages produced cannot see the registry shrink: drop a page
    // from PAGES and the generator simply stops writing it, so the count drops
    // with it and any floor below the real number still passes. The mirror,
    // meanwhile, stays on disk — still stamped "do not edit", no longer
    // regenerated, quietly back to being the hand-maintained copy this merge
    // existed to end. The banner the generator stamped is the witness that does
    // not move, and needs no number kept in sync with PAGES.
    const BANNER_MARK: &str = "Generated by scripts/build-site-pages.py";
    let mut orphaned = Vec::new();
    for entry in std::fs::read_dir(repo().join("website/content/docs"))?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".md") || produced.contains(&name) {
            continue;
        }
        if read(format!("website/content/docs/{name}"))?.contains(BANNER_MARK) {
            orphaned.push(name);
        }
    }

    assert!(
        !produced.is_empty(),
        "build-site-pages.py generated no pages at all — PAGES is empty, or the \
         script stopped writing to the output directory it was given"
    );
    assert!(
        orphaned.is_empty(),
        "these site pages carry the build-site-pages.py banner but the generator no \
         longer writes them — they were dropped from PAGES in \
         scripts/build-site-pages.py and are hand-maintained copies again. \
         Re-register the page in PAGES, or delete the file if the page is gone:\n  {}",
        orphaned.join("\n  ")
    );
    assert!(
        stale.is_empty(),
        "these site pages are stale — regenerate with \
         `python3 scripts/build-site-pages.py` and commit:\n  {}",
        stale.join("\n  ")
    );
    Ok(())
}

/// The contributor documents outside `docs/` that the site publishes, as
/// (repo source, page under `website/content/docs/`).
///
/// `CONTRIBUTING.md` and `contrib/README.md` are read on GitHub, where a
/// contributor finds them at the repo root and in `contrib/`, and on
/// sipnab.com, where the docs navigation lists them. One source each;
/// `scripts/build-site-pages.py` generates the site copy.
///
/// Publishing `CONTRIBUTING.md` required its private-identity examples to be
/// invented rather than taken from the lab, because `private_identity_test`
/// bans lab names from every page under `website/`; see `FICTIONAL_HOST` there.
const CONTRIBUTOR_SITE_PAGES: &[(&str, &str)] = &[
    ("CONTRIBUTING.md", "contributing.md"),
    ("contrib/README.md", "contrib.md"),
];

/// The contributor documents listed in [`CONTRIBUTOR_SITE_PAGES`] are site
/// pages, generated from their sources, with every link resolvable on the site.
///
/// This test checks that each page exists and carries the banner naming its
/// source. The byte-for-byte comparison against the source is
/// `site_pages_mirror_is_current`, which is the one rule for every page the
/// generator writes: a page carrying the banner that the generator no longer
/// produces fails there as orphaned, and one that differs from a fresh run
/// fails there as stale. This test supplies the part that gate cannot: that
/// these pages are in the registry at all.
///
/// The link check exists because these sources sit outside `docs/`, so their
/// relative links (`MAINTAINERS.md`, `deny.toml`, `observability/README.md`)
/// are relative to a different directory than every other generated page, and
/// some point at files that are neither `.md` pages nor code trees. A link
/// that survives as a relative path renders on the site as a URL under
/// `/docs/` that does not exist. Every link outside code must therefore be an
/// absolute URL, a Zola `@/` link, or a same-page anchor.
#[test]
fn contributor_docs_are_generated_site_pages() -> Result<(), Box<dyn std::error::Error>> {
    let link = regex::Regex::new(r"\]\(\s*([^)\s]+)")?;
    // The prefix the generators give a link to a repo file with no site page,
    // read from the script that defines it (`REPO`, then `BLOB` built from it)
    // rather than restated here.
    let generator = read("scripts/build-site-internals.py")?;
    let repo_name = regex::Regex::new(r#"(?m)^REPO = "([^"]+)""#)?
        .captures(&generator)
        .map(|c| c[1].to_string());
    assert!(
        repo_name.is_some(),
        "scripts/build-site-internals.py no longer defines `REPO = \"...\"`, \
         so the blob URL prefix cannot be derived"
    );
    let repo_blob = format!(
        "https://github.com/{}/blob/main/",
        repo_name.unwrap_or_default()
    );
    let mut blob_links = 0;
    let mut problems = Vec::new();
    for (src, site) in CONTRIBUTOR_SITE_PAGES {
        let rel = format!("website/content/docs/{site}");
        let Ok(text) = std::fs::read_to_string(repo().join(&rel)) else {
            problems.push(format!(
                "{rel} does not exist — register {src} in PAGES in \
                 scripts/build-site-pages.py and run the script"
            ));
            continue;
        };
        let banner = format!("Generated by scripts/build-site-pages.py from {src} ");
        if !text.contains(&banner) {
            problems.push(format!(
                "{rel} does not carry the banner `{banner}` — it is not the \
                 generated copy of {src}"
            ));
        }
        let prose = markdown::blank_inline_code(&markdown::blank_fences(&text));
        let mut seen = 0;
        for cap in link.captures_iter(&prose) {
            seen += 1;
            let target = &cap[1];
            let resolvable = ["https://", "http://", "mailto:", "@/", "#"]
                .iter()
                .any(|p| target.starts_with(p));
            if !resolvable {
                problems.push(format!(
                    "{rel}: link target `{target}` is relative — on the site it \
                     resolves under /docs/ to a page that does not exist"
                ));
            }
            // A blob URL is absolute and still wrong when it was built from
            // the wrong base directory: `MAINTAINERS.md` resolved against
            // `docs/` becomes `blob/main/docs/MAINTAINERS.md`, a GitHub 404.
            if let Some(path) = target.strip_prefix(repo_blob.as_str()) {
                blob_links += 1;
                let path = path.split('#').next().unwrap_or(path);
                // A `..` segment resolves on the local filesystem, so the
                // existence check below would pass it, but it is not a path
                // GitHub serves.
                if path.split('/').any(|seg| seg == ".." || seg == ".") {
                    problems.push(format!(
                        "{rel}: link target `{target}` carries a relative \
                         segment — the generator did not normalize it"
                    ));
                } else if !repo().join(path).exists() {
                    problems.push(format!(
                        "{rel}: link target `{target}` names {path}, which is \
                         not in the repo"
                    ));
                }
            }
        }
        if seen == 0 {
            problems.push(format!(
                "{rel}: the link scan found no links at all — {src} has links, \
                 so the extractor stopped matching"
            ));
        }
    }
    assert!(
        blob_links > 0,
        "no link in the contributor pages starts with {repo_blob} — every \
         source listed links a repo file with no site page, so the prefix no longer \
         matches what the generator writes and the existence check ran on nothing"
    );
    assert!(
        problems.is_empty(),
        "contributor site pages:\n  {}",
        problems.join("\n  ")
    );
    Ok(())
}

/// `DOCS_TO_SITE` must map every docs page that has a site page, and nothing
/// else.
///
/// The map decides link rewriting: a docs page absent from it has its links
/// rewritten to a GitHub blob URL. So an omission sends readers past a site
/// page that exists — silently, because a blob URL resolves fine. That already
/// happened once with `tui-walkthrough.md`.
///
/// Both directions are checked, because only one of them was:
///   - every VALUE names a file that exists under `website/content/docs/`,
///     or the rewrite points at a page Zola will 404 on;
///   - every page either generator writes appears as a value, or links to it
///     become blob URLs while a site page sits there unused.
///
/// The map is read from the generator itself rather than restated here.
#[test]
fn docs_to_site_map_is_complete() -> Result<(), TestError> {
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import importlib.util as u, json, sys\n\
             def load(p, n):\n\
             \x20   s = u.spec_from_file_location(n, p); m = u.module_from_spec(s); s.loader.exec_module(m); return m\n\
             i = load('scripts/build-site-internals.py', 'i')\n\
             p = load('scripts/build-site-pages.py', 'p')\n\
             print(json.dumps({\n\
             \x20 'map': i.DOCS_TO_SITE,\n\
             \x20 'pages': [t[1] for t in p.PAGES],\n\
             \x20 'internals': [t[1] for t in i.PAGES],\n\
             }))",
        )
        .current_dir(repo())
        .output()
        ?;
    assert!(
        out.status.success(),
        "could not read the generator registries: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8_lossy(&out.stdout);

    // Minimal extraction — the values are flat string lists and a flat map.
    let grab = |key: &str| -> Result<Vec<String>, TestError> {
        let at = json.find(&format!("\"{key}\":")).ok_or("key present")?;
        let rest = &json[at..];
        let open = rest.find(['[', '{']).ok_or("open")?;
        let close = rest[open..].find([']', '}']).ok_or("close")?;
        Ok(rest[open..open + close]
            .split(',')
            .filter_map(|t| t.rsplit(':').next())
            .filter_map(|t| t.trim().trim_matches('"').to_string().into())
            .filter(|t: &String| t.ends_with(".md"))
            .collect())
    };

    let mapped = grab("map")?;
    let generated: Vec<String> = grab("pages")?
        .into_iter()
        .chain(grab("internals")?)
        .collect();
    assert!(
        mapped.len() >= 10 && !generated.is_empty(),
        "read {} mapped and {} generated pages — the registry extraction stopped \
         matching and this gate is checking nothing",
        mapped.len(),
        generated.len()
    );

    let mut problems = Vec::new();
    for site in &mapped {
        if !repo().join("website/content/docs").join(site).is_file() {
            problems.push(format!(
                "DOCS_TO_SITE points at website/content/docs/{site}, which does not exist — \
                 links to it rewrite to a page Zola will 404 on"
            ));
        }
    }
    for site in &generated {
        // Only pages the generator writes into website/content/docs/ itself;
        // build-site-internals writes into a subdirectory with its own link
        // form, so a name that resolves to no file there is not this map's job.
        if !mapped.iter().any(|m| m == site)
            && repo().join("website/content/docs").join(site).is_file()
        {
            problems.push(format!(
                "a generator writes website/content/docs/{site} but DOCS_TO_SITE does not \
                 list it — links to that docs page become blob URLs, sending readers to \
                 GitHub past the site page that exists"
            ));
        }
    }
    // The direction the generator lists could not supply. Every entry above is
    // derived from what a generator WRITES, so the one site page no generator
    // writes — `benchmarks.md`, hand-maintained on both sides on purpose — had
    // its map entry guarded by nothing at all. Deleting it would send readers
    // to GitHub past a site page that exists: the identical `tui-walkthrough.md`
    // regression the comment above this map memorializes.
    //
    // Disk answers it. A `docs/X.md` that has a same-named site page is a page
    // with two copies, and a link to it must reach the site copy.
    let docs_dir = repo().join("docs");
    let site_dir = repo().join("website/content/docs");
    let mut paired = 0;
    for entry in std::fs::read_dir(&docs_dir)? {
        let p = entry?.path();
        if p.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let name = p
            .file_name()
            .ok_or("file name")?
            .to_string_lossy()
            .into_owned();
        if !site_dir.join(&name).is_file() {
            continue;
        }
        paired += 1;
        if !json.contains(&format!("\"{name}\"")) {
            problems.push(format!(
                "docs/{name} and website/content/docs/{name} both exist, but \
                 DOCS_TO_SITE has no entry for it — links to that docs page \
                 become blob URLs, sending readers to GitHub past the site \
                 page that exists"
            ));
        }
    }
    assert!(
        paired >= 5,
        "found only {paired} docs pages with a same-named site page — the \
         pairing walk is reading nothing and this direction passes vacuously"
    );

    // And the reverse, with the exemption derived rather than listed. A site
    // page needs no map entry only if nothing under docs/ could produce it:
    // `_index.md` is Zola's section landing page, and `api-clients.md`,
    // `build.md` and `integrations.md` are written for the site alone. Naming
    // them in a hand-kept allowlist would be one more list to drift; asking
    // disk whether a source exists cannot drift.
    let mut exempt = Vec::new();
    for entry in std::fs::read_dir(&site_dir)? {
        let p = entry?.path();
        if p.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let name = p
            .file_name()
            .ok_or("file name")?
            .to_string_lossy()
            .into_owned();
        if mapped.contains(&name) || name == "_index.md" {
            continue;
        }
        if docs_dir.join(&name).is_file() {
            problems.push(format!(
                "website/content/docs/{name} is not a DOCS_TO_SITE value even \
                 though docs/{name} exists"
            ));
        } else {
            exempt.push(name);
        }
    }
    assert!(
        exempt.len() <= 5,
        "{} site pages claim to have no docs/ source ({exempt:?}) — that many \
         means the pairing rule has stopped matching, not that the site grew",
        exempt.len()
    );

    assert!(
        problems.is_empty(),
        "DOCS_TO_SITE disagrees with what is on disk:\n  {}",
        problems.join("\n  ")
    );
    Ok(())
}

/// A line citation still points at the code its sentence names.
///
/// The two sibling gates check weaker things and both pass while a citation is
/// wrong. `linked_code_targets_exist` proves the FILE exists;
/// `cited_line_numbers_link_to_the_line` proves the link carries an `#L`
/// fragment so the click lands somewhere specific. Neither reads the line. So
/// `maintainability-perf-spec.md` could cite `src/main.rs:1996` in a file 172
/// lines long, and `icid-correlation.md` could send a reader to
/// `find_correlated_scored` at :935 when it sat at :981 — a precise, confident
/// link to unrelated code, which is worse than no link at all. The reader has
/// no reason to doubt it.
///
/// # Why this shells out instead of reimplementing the rule
///
/// `scripts/check-line-drift.py` is the single implementation, and it is also
/// the fixer (`--apply`). Writing the check again in Rust would create two
/// statements of one rule that agree today, which is exactly the divergence
/// found between `repo_paths_in_docs_are_clickable` and
/// `scripts/link-repo-paths.py`: the fixer there would have produced 33 links
/// the gate never asked for, because each had its own idea of the rule. A gate
/// and its fixer must derive from one rule; the cheapest way to guarantee that
/// is for there to be only one.
#[test]
fn line_citations_point_at_the_code_they_name() -> Result<(), TestError> {
    let out = std::process::Command::new("python3")
        .arg("scripts/check-line-drift.py")
        .current_dir(repo())
        .output()?;
    let report = String::from_utf8_lossy(&out.stdout);

    // Anti-vacuity. The checker only examines citations whose prose names a
    // symbol DEFINED in the cited file, and that filter is deliberately narrow
    // — an earlier version matched any nearby word and reported `src`, `cli`
    // and `to_vec` as drifted symbols. Narrow can become empty, and an empty
    // checker exits 0 forever, so the count is pinned rather than trusted.
    let checked: usize = report
        .lines()
        .find_map(|l| {
            l.strip_prefix("checked ")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .ok_or("the checker must report how many citations it checked")?;
    // Exact, not a floor — the same rule `linked_code_targets_exist` learned
    // above, and for the same reason. A floor of 40 sat so far under the truth
    // that it could not see the checker go blind: it read 59 while 296
    // citations existed. The other 237 were not all uncheckable — 138 were
    // dropped because the LABEL is a basename (`dialog_store.rs:595`) or a
    // path relative to `src/` (`tui/mod.rs:145`), neither of which resolves
    // from the repo root. Nothing else covered them: `linked_code_targets_exist`
    // skips any `http` target and these are absolute `blob/` URLs. Resolving a
    // citation through its LINK instead (`source_for` in
    // scripts/check-line-drift.py) took this 59 -> 140 and immediately found 63
    // drifted citations across eleven design pages — `export_capture` cited at
    // server.rs:2136 while it lives at 5018 — all repaired in the same change.
    //
    // Two attribution bugs had to be fixed before any of that could be trusted,
    // and both were found by re-reading what the fixer had written rather than
    // by the gate going red. Ranking candidate symbols by raw distance let the
    // NEXT citation's subject win and rewrote correct citations; the subject
    // always precedes its citation, so `before` now wins outright. And reading
    // only the first segment of `Type::member` pointed the fix at the type —
    // `HepSender::send` would have moved from a wrong 1741 to a wrong 1860
    // instead of 2035. Bump when the corpus grows; never lower it to make a
    // build pass.
    //
    // 140 -> 141 on 2026-08-14, attributed per file before moving: the whole
    // increase is ONE citation in docs/design/backlog.md, from the new `TK`
    // section (TLS key acquisition without the daemon's cooperation) and its
    // `CFG1` neighbor. No other file's count changed, and the checker resolves
    // the new citation cleanly — measured by running scripts/check-line-drift.py
    // with and without that edit stashed: 141 against 140.
    // Raised 141 -> 190 by docs/design/simultaneous-capture-sources.md, the
    // SRC1 design, which is the only file that grew. Attributed by counting:
    // 190 - 49 = 141 exactly, and every one of the 49 is in that document.
    // It cites the capture sources, the SDP correlation path and the transmit
    // guard heavily on purpose — the design's central claim is that the
    // correlation SRC1 calls the hard part is already implemented, and a claim
    // like that is only checkable if it names the code making it true.
    // Raised 190 -> 192 by TWO independent citations landing in the same
    // release, one per branch, each of which measured +1 on its own:
    //
    //   * docs/design/live-fanout.md §6 cites `shard_for` at src/parallel.rs:72
    //     while recording that the OFFLINE engine shards on the address pair and
    //     therefore never had the SIP/media split CT11 was written to fix.
    //   * docs/design/simultaneous-capture-sources.md §8.1 cites
    //     `resolve_from_sdp`, added because the SRC1 measurement produced a
    //     caveat about matching BOTH ends of a stream's socket pair, and the
    //     claim "sipnab already does this" is only checkable if it names the
    //     function that does.
    //
    // Both branches wrote 191 and both were right in isolation. Merged, 191 is
    // wrong -- and two identical bumps are exactly the kind that reconcile
    // without a conflict and leave a gate certifying a count nobody holds. This
    // one is re-MEASURED on the merged tree (scripts/check-line-drift.py), not
    // added up from the two claims.
    //
    // The number is bound rather than written twice. It used to appear as a
    // pinned count in the assert and a stale 141 in the message under it, so the
    // gate's own explanation named a count that had not been true for two
    // moves -- the reader most in need of it is the one who just made it wrong.
    //
    // 192 -> 193 on 2026-08-26, attributed by measurement before the number
    // moved: 192 with the edit stashed and 193 with it, and the edit is ONE
    // sentence in docs/design/simultaneous-capture-sources.md. That sentence
    // cited src/pipeline.rs:2165 -- unrelated code, ~200 lines from the truth
    // and stale long before the move that exposed it -- and named no symbol the
    // checker could resolve, so it was SKIPPED rather than reported. The
    // nearest identifier before it was `media`, out of `(ip, port, call_id,
    // media)`, which pipeline.rs does not define. Naming `process_packet` and
    // citing its definition is what makes the claim checkable from here on: the
    // corpus grew by one because a citation stopped being invisible, not
    // because a page did.
    // 198 -> 199: the PB batch. One added citation names a symbol this checker
    // resolves; the rest of the batch's new links point at files or line
    // numbers rather than at a resolvable symbol, which this gate deliberately
    // does not count.
    // 197 -> 198: closing SRC1, SRC2 and REL1 in the backlog. Attributed by
    // differential measurement, not by counting links: with HEAD's backlog.md
    // in place the checker examines 197 and with the new one 198, and removing
    // each candidate citation in turn identifies the single one that moved it.
    // Three line citations were added -- `src/app/bootstrap.rs:539`,
    // `src/sip/diagnosis.rs:443` and `src/output/call_report.rs:209` -- and
    // exactly ONE counts. Line 443 is `pub agreed: usize`, a field this checker
    // resolves; the other two name local bindings inside function bodies
    // (`let composite = ...` and `if let Some(s) = ...`), which it deliberately
    // does not resolve. So the delta is +1, not +3, and a +3 here would have
    // meant the symbol extraction had WIDENED rather than that the corpus grew.
    // 193 -> 197: the conditional-content-persistence design. Attributed by
    // measurement rather than by counting links: with that file moved aside
    // this gate passes at 193 and with it present it examines 197, so the
    // document accounts for the whole delta. It carries six line citations,
    // four of which name a symbol this checker can resolve -- the other two
    // cite a line without naming anything at it, which is exactly the shape
    // the comment above says gets SKIPPED rather than reported.
    // 199 -> 200: the 0.5.131 batch. Attributed by differential measurement,
    // and the first measurement was WRONG in an instructive way. The obvious
    // suspect was the new backlog entries, which add line citations of their
    // own -- but swapping HEAD's backlog.md in and out leaves the count at 200
    // both ways, and restoring ALL 22 changed docs to HEAD still yields 200.
    // No doc change moved it.
    //
    // The delta is a SOURCE change. This gate counts citations that name a
    // symbol it can resolve, so adding a symbol makes a citation that already
    // existed start counting. The batch adds 237 symbols across src/, many
    // named by citations HEAD's docs already carried. The corpus of resolvable
    // citations grew without a single new link being written, which is a shape
    // worth remembering: "attribute the new citations" can have the answer
    // "there are none, and the count is still right".
    // 200 -> 201: one citation, added by `scripts/link-repo-paths.py --apply`
    // rather than by hand. The VAL5 backlog entry named `src/expect.rs:334` as
    // a bare code span, which `repo_paths_in_docs_are_clickable` correctly
    // refuses; the fixer turned it into a link, and a link naming a symbol is
    // what this gate counts. So one gate's fix is another gate's new corpus
    // entry, and running the two fixers in either order leaves this number to
    // be moved by hand afterwards.
    // 201 -> 203: two citations written by hand into the DOC section, both
    // naming a symbol this checker resolves — `src/output/api.rs:1118`
    // (`decode_dialog_audio`, the call that contradicts the "no media" promise
    // on the REST page) and `src/privilege.rs:44` (`is_root`, the precondition
    // that makes `--user` a no-op). Unlike the 199 -> 200 move, these really
    // are new citations: the DOC entries cite the source lines that contradict
    // the documentation, which is the whole point of the entries.
    //
    // 203 -> 204 -> 203: REG1 added `src/sip/dialog.rs:72` when it was filed,
    // and closing it removed the citation again — the entry no longer needs to
    // point at `DialogState::Registered` because the premise it rested on was
    // wrong. `Expired` existed all along; nothing could reach it. Attributed
    // against HEAD both times.
    // 203 -> 204: FLT1 cites both halves of the filter-vocabulary split it
    // reports -- `src/app/bootstrap.rs:2157`, where `--filter` expands an
    // alias, and `src/app/batch.rs:5434`, where `--export-vcon-when` parses
    // raw. TWO citations were added and the count moves by ONE, which is this
    // checker working as documented: it counts a citation only where it can
    // resolve the line to a symbol, and one of the two lands on a line inside
    // a function body rather than at one it extracts. Attributed against
    // HEAD: the staged diff adds exactly these two `#L` anchors and removes
    // none.
    // 204 -> 210: docs/design/positioning.md, which had carried two line
    // citations this checker could not resolve -- `batch.rs:2273` beside a
    // flag name and `hep.rs:59` beside a chunk table -- and so had drifted
    // unseen (the first now sits at :3281, the second at :61). Re-anchoring
    // it wrote every citation beside the symbol it is about, which is what
    // makes a citation checkable: `CHUNK_PROTO_TYPE` (hep.rs:61),
    // `HepSender::send_rtcp` (:2459), `send_rtcp_puts_protocol_type_5_on_the_
    // wire` (:2551), `StreamStore::process_rtcp` (stream_store.rs:810),
    // `rtcp_unknown_ssrc_is_noop` (:3431) and `MosDelay::resolve`
    // (quality.rs:540). Six new resolvable citations, none removed; measured
    // per page against HEAD: positioning.md 0 -> 6, and the sibling
    // threat-mitigation-hooks.md, re-anchored in the same change, 2 -> 2.
    // 210 -> 172: the backlog became a local, gitignored document. Its 38
    // symbol-bearing line citations left the tracked tree with it -- and the
    // checker had to stop reading it too: it globbed docs/**/*.md ON DISK, so a
    // machine holding the local file counted 212 and passed while CI counted
    // 172 and failed (main, 2026-09-17). check-line-drift.py now reads only
    // what `git ls-files` returns, so this number is the same everywhere.
    // 172 -> 148 on 2026-11-08, attributed by running the new script over
    // HEAD's pages and then over the changed ones. The script accounts for 1:
    // `resolve_symbol` no longer substitutes the type for an unreadable member,
    // so `BatchRunner::new` is not checked against `struct BatchRunner` (172 ->
    // 171 on HEAD's pages). The pages account for 23, every one classified: 18
    // citations now pin a commit, and a pinned link is not read against
    // today's file; 5 were re-pointed to a range, which `CITE` does not read.
    // None of the 23 lost its check: each carries a phrase or a pin, which
    // `two_part_reference_test` now requires of every line citation.
    // 148 -> 149 on 2026-12-01: docs/design/formal-sip-dialog.md, a new page.
    // Attributed by measurement: with the page untracked the checker examines
    // 148 over 315 pages, with it staged 149 over 316; of its ten phrased line
    // citations one names a symbol this checker resolves.
    let expected = 149;
    assert_eq!(
        checked, expected,
        "the drift checker examined {checked} citations, not the {expected} \
         this tree holds. FEWER means its resolution or symbol-extraction \
         narrowed and the gate is proving less than it claims — fix that rather \
         than moving this number. MORE means the corpus grew: attribute the new \
         citations, then raise it.\n{report}"
    );

    assert!(
        out.status.success(),
        "a documented line citation no longer points at the code it names.\n{report}\n\
         Run `python3 scripts/check-line-drift.py --apply` to re-point the ones \
         with a single unambiguous definition; the rest name a symbol that has \
         moved, been deleted, or has two definitions, and need a person."
    );
    Ok(())
}

/// One page of citations, written where `--apply` may rewrite it.
///
/// A fixture, never a repo page: `--apply` EDITS what it is given, and a test
/// that hands it `docs/` would repair the tree as a side effect of running --
/// leaving the gate green because the test fixed it, which is the shape of a
/// gate proving nothing. The cited source resolves against the repository, so
/// the fixture still names real code at a real line.
fn citation_fixture(
    dir: &std::path::Path,
    name: &str,
    body: &str,
) -> Result<std::path::PathBuf, TestError> {
    let page = dir.join(name);
    std::fs::write(&page, body)?;
    Ok(page)
}

/// Run the checker over named pages and return (exit ok, stdout).
fn drift_check(pages: &[&std::path::Path], apply: bool) -> Result<(bool, String), TestError> {
    let mut cmd = std::process::Command::new("python3");
    cmd.arg("scripts/check-line-drift.py").current_dir(repo());
    if apply {
        cmd.arg("--apply");
    }
    for p in pages {
        cmd.arg(p);
    }
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
    ))
}

/// What `--apply` writes, the gate accepts.
///
/// The gate half of this script is exercised on every commit; the FIXER half
/// was exercised by nobody. That is the arrangement this repo has already been
/// bitten by -- `repo_paths_in_docs_are_clickable` against
/// `scripts/link-repo-paths.py`, where the fixer produced 33 links the gate
/// never asked for -- and "one implementation" is an argument that they cannot
/// diverge, not evidence that the fixer works at all. A fixer whose output the
/// gate rejects is unfixable by design, and the only way to know is to run the
/// repair and then re-run the check over the same page.
///
/// Break the `_repoint` rewrite of either the label or the `#L` fragment and
/// the second check below fails: the two must move together or the link and
/// the text it labels disagree.
#[test]
fn what_the_fixer_writes_the_gate_accepts() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let page = citation_fixture(
        dir.path(),
        "drifted.md",
        "`process_packet` ([`src/pipeline.rs:1`](https://github.com/NormB/sipnab/blob/main/src/pipeline.rs#L1)) applies one packet.\n",
    )?;

    let (ok, report) = drift_check(&[&page], false)?;
    assert!(
        !ok,
        "a citation 2000 lines from its symbol must be reported, not passed:\n{report}"
    );
    assert!(
        report.contains("process_packet"),
        "the report must name the symbol whose citation drifted:\n{report}"
    );

    let (_, applied) = drift_check(&[&page], true)?;
    assert!(
        applied.contains("re-pointed 1 citation(s)"),
        "the fixer must repair a citation with one unambiguous definition:\n{applied}"
    );

    let repaired = std::fs::read_to_string(&page)?;
    let (ok, report) = drift_check(&[&page], false)?;
    assert!(
        ok,
        "the gate rejected what its own fixer wrote:\n{report}\n{repaired}"
    );
    assert!(
        !repaired.contains("src/pipeline.rs:1`") && !repaired.contains("#L1)"),
        "the label and the link fragment must BOTH move, or they disagree \
         about the same citation:\n{repaired}"
    );
    Ok(())
}

/// A citation past the end of its file is reported as that, not as drift.
///
/// The out-of-range branch answers a different question from the drift one --
/// "this file is not that long" rather than "the symbol is elsewhere" -- and it
/// is the branch that catches a citation into a file that SHRANK, which is what
/// `maintainability-perf-spec.md` did when it cited `src/main.rs:1996` in a
/// file of 172 lines. Nothing exercised it: every citation in the tree happens
/// to be in range, so the branch could have been deleted and the suite would
/// not have noticed.
#[test]
fn a_citation_past_the_end_of_the_file_says_so() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let page = citation_fixture(
        dir.path(),
        "beyond-eof.md",
        "`process_packet` ([`src/pipeline.rs:999999`](https://github.com/NormB/sipnab/blob/main/src/pipeline.rs#L999999)) applies one packet.\n",
    )?;

    let (ok, report) = drift_check(&[&page], false)?;
    assert!(!ok, "a citation past EOF must fail the gate:\n{report}");
    assert!(
        report.contains("but that file has") && report.contains("lines"),
        "the report must say the file is not that long, rather than reporting \
         it as ordinary drift -- they send the reader to different places:\n{report}"
    );
    Ok(())
}

// ---- The per-page source footer ----

/// Every `.md` under `website/content/`, recursively, as paths relative to
/// that directory, with `_index.md` section pages left out (they render
/// through `section.html`, which carries no source footer).
fn site_content_pages() -> Result<Vec<String>, TestError> {
    let root = repo().join("website/content");
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).map_err(|e| format!("read_dir {}: {e}", d.display()))? {
            let p = entry?.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "md")
                && p.file_name().is_some_and(|n| n != "_index.md")
            {
                let rel = p.strip_prefix(&root)?.to_string_lossy().replace('\\', "/");
                out.push(rel);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The `[extra] source` value of a content page's `+++` front matter, if any.
fn extra_source(text: &str) -> Result<Option<String>, TestError> {
    let body = text
        .strip_prefix("+++")
        .ok_or("the page does not open with +++ front matter")?;
    let (head, _) = body
        .split_once("\n+++")
        .ok_or("the front matter is not closed by +++")?;
    let doc: toml::Table = toml::from_str(head)?;
    let Some(extra) = doc.get("extra") else {
        return Ok(None);
    };
    match extra.get("source") {
        None => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(s.clone())),
        Some(other) => Err(format!("extra.source is not a string: {other}").into()),
    }
}

/// The source path a generated mirror's banner names, if the page has one.
///
/// Both generators open the body with
/// `<!-- Generated by scripts/build-site-….py from <source> — do not edit.`
fn banner_source(text: &str) -> Option<String> {
    let at = text.find("<!-- Generated by scripts/build-site-")?;
    let rest = &text[at..];
    let from = rest.find(" from ")? + " from ".len();
    let end = rest[from..].find(' ')?;
    Some(rest[from..from + end].to_string())
}

/// Every generated docs page names its source file in `[extra] source`, and
/// every hand-written page names none.
///
/// The footer's "Edit this page" link and its "Last changed" line both read
/// that value. A generated page without it would link readers to the mirror
/// under `website/content/`, which says "do not edit" in its first line, and
/// its history would describe the last regeneration rather than the last
/// change to the text. A hand-written page that carried one would point at a
/// file that is not the page.
#[test]
fn every_generated_site_page_names_its_source_file() -> Result<(), TestError> {
    let mut wrong = Vec::new();
    let (mut generated, mut hand_written) = (0, 0);
    for rel in site_content_pages()? {
        let text = read(format!("website/content/{rel}"))?;
        let declared = extra_source(&text).map_err(|e| format!("website/content/{rel}: {e}"))?;
        match (banner_source(&text), declared) {
            (Some(banner), Some(source)) => {
                generated += 1;
                if banner != source {
                    wrong.push(format!(
                        "{rel}: banner names {banner}, extra.source is {source}"
                    ));
                } else if !repo().join(&source).is_file() {
                    wrong.push(format!("{rel}: extra.source {source} does not exist"));
                }
            }
            (Some(banner), None) => {
                generated += 1;
                wrong.push(format!(
                    "{rel}: generated from {banner} but declares no extra.source"
                ));
            }
            (None, Some(source)) => {
                hand_written += 1;
                wrong.push(format!(
                    "{rel}: hand-written, yet declares extra.source = {source}"
                ));
            }
            (None, None) => hand_written += 1,
        }
    }
    assert!(
        wrong.is_empty(),
        "site pages whose source footer would point at the wrong file:\n  {}",
        wrong.join("\n  ")
    );
    // Floors against a walk that reaches nothing: both generators together
    // write well over 60 pages, and at least five docs pages are hand-written
    // (benchmarks, build, plugins, integrations, tls-capture).
    assert!(generated >= 60, "only {generated} generated pages found");
    assert!(
        hand_written >= 5,
        "only {hand_written} hand-written pages found"
    );
    Ok(())
}

/// `page.html` renders a footer that links to the page's source file on
/// GitHub and, when the deploy wrote `data/doc-history.toml`, the release the
/// last change to that file first shipped in.
///
/// The source is `extra.source` for a generated page and the page's own file
/// under `website/content/` otherwise. One `src` feeds both the link and the
/// history lookup, so the two cannot describe different files.
#[test]
fn page_footer_links_to_the_page_source() -> Result<(), TestError> {
    let tpl = markdown::blank_tera_comments(&read("website/templates/page.html")?);
    let open = tpl
        .find("<footer class=\"doc-source\"")
        .ok_or("page.html has no <footer class=\"doc-source\">")?;
    let close = tpl[open..]
        .find("</footer>")
        .map(|n| open + n)
        .ok_or("the doc-source footer is not closed")?;
    let footer = &tpl[open..close];

    let source = "{% set src = page.extra.source %}";
    let fallback = "{% set src = \"website/content/\" ~ page.relative_path %}";
    let decl = tpl[..open]
        .rfind("{% if page.extra.source %}")
        .ok_or("page.html does not choose the source from page.extra.source")?;
    let chosen = &tpl[decl..open];
    assert!(
        chosen.contains(source) && chosen.contains(fallback),
        "page.html must set src from page.extra.source, falling back to the \
         page's own file; found:\n{chosen}"
    );
    let href = "href=\"{{ config.extra.github_url }}/blob/main/{{ src }}\"";
    assert!(
        footer.contains(href),
        "the doc-source footer does not link to {href}:\n{footer}"
    );
    assert!(
        footer.contains(">Edit this page on GitHub</a>"),
        "the doc-source footer has no \"Edit this page on GitHub\" link:\n{footer}"
    );
    let load = "load_data(path=\"data/doc-history.toml\", required=false)";
    assert!(
        tpl.contains(load),
        "page.html does not read the deploy's history file with `{load}`"
    );
    assert!(
        footer.contains("{% if hist and src in hist.pages %}"),
        "the history line must render only when the file has an entry for src:\n{footer}"
    );
    for word in ["verified", "tested"] {
        assert!(
            !footer.to_lowercase().contains(word),
            "the doc-source footer claims the page was {word}:\n{footer}"
        );
    }
    Ok(())
}

// ── harness/README.md names targets its Makefile has (FROM-#634 item 3) ─────

/// The targets a makefile defines: each name at the start of a line that a
/// colon follows. Variable assignments (`NAME := value`), special targets
/// (`.PHONY:`) and targets named by a variable (`$(ENV_FILE):`) are not
/// names a reader types after `make`.
fn makefile_targets(makefile: &str) -> Result<std::collections::BTreeSet<String>, TestError> {
    let rule = regex::Regex::new(r"(?m)^([a-z][a-z0-9-]*):(?:[^=]|$)")?;
    Ok(rule
        .captures_iter(makefile)
        .map(|c| c[1].to_string())
        .collect())
}

/// The `make <target>` commands a page tells its reader to run, each with
/// its line number: a line of a fenced block that starts with `make `, and
/// `make <target>` in backticks in prose. Prose that starts a line with the
/// word "make" is not a command. A line that says the target is upstream's
/// names another project's makefile and is left out.
fn make_commands_named(page: &str) -> Result<Vec<(usize, String)>, TestError> {
    let in_fence = regex::Regex::new(r"^make ([a-z][a-z0-9-]*)")?;
    let inline = regex::Regex::new(r"`make ([a-z][a-z0-9-]*)`")?;
    let mut named = Vec::new();
    let mut fenced = false;
    for (index, line) in page.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            if let Some(c) = in_fence.captures(line) {
                named.push((index + 1, c[1].to_string()));
            }
        } else if !line.contains("upstream") {
            for c in inline.captures_iter(line) {
                named.push((index + 1, c[1].to_string()));
            }
        }
    }
    Ok(named)
}

/// The `make` commands of `page` that name no target of `makefile`.
fn make_commands_without_a_target(
    page: &str,
    makefile: &str,
) -> Result<Vec<(usize, String)>, TestError> {
    let targets = makefile_targets(makefile)?;
    Ok(make_commands_named(page)?
        .into_iter()
        .filter(|(_, target)| !targets.contains(target))
        .collect())
}

/// Every `make <target>` the harness README tells a reader to run is a
/// target of harness/Makefile. The page named `make call`, which no makefile
/// of the harness ever had.
#[test]
fn the_harness_readme_names_only_make_targets_that_exist() -> Result<(), TestError> {
    let page = read("harness/README.md")?;
    let makefile = read("harness/Makefile")?;
    let named = make_commands_named(&page)?;
    assert!(
        named.len() >= 20,
        "harness/README.md names {} make commands; the page or this reader changed",
        named.len()
    );
    let missing = make_commands_without_a_target(&page, &makefile)?;
    assert!(
        missing.is_empty(),
        "harness/README.md tells the reader to run make targets that \
         harness/Makefile does not have (line, target): {missing:?}"
    );
    Ok(())
}

/// A command for a target the makefile lacks is reported with its line, in
/// a fenced block and in backticks alike.
#[test]
fn a_make_command_with_no_target_is_reported_with_its_line() -> Result<(), TestError> {
    let makefile = "up: build ## Start\n\tdocker compose up\n";
    let page = "Start it:\n\n```sh\nmake up\nmake call\n```\n\nThen `make laptop`.\n";
    assert_eq!(
        make_commands_without_a_target(page, makefile)?,
        vec![(5, "call".to_string()), (8, "laptop".to_string())],
        "the two commands with no target, by line"
    );
    Ok(())
}

/// What is not a command is not read as one: prose that starts with "make",
/// another project's target, and a trailing comment after a command.
#[test]
fn prose_and_upstream_targets_are_not_make_commands() -> Result<(), TestError> {
    let page = "make sure the stack is up.\n\
                The upstream `make all` builds every module.\n\
                Run `make up` first.\n\n\
                ```sh\nmake ps        # check everything is healthy\n  make indented\n```\n";
    assert_eq!(
        make_commands_named(page)?,
        vec![(3, "up".to_string()), (6, "ps".to_string())],
        "one command in backticks and one in the fenced block"
    );
    Ok(())
}

/// A makefile's targets are its plain names: not its variables, its special
/// targets or the targets a variable names.
#[test]
fn makefile_targets_are_the_names_a_reader_can_type() -> Result<(), TestError> {
    let makefile = "ENV_FILE := .env\nurl:=x\n.PHONY: up down\n$(ENV_FILE):\n\tcp a b\n\
                    up: $(ENV_FILE) ## Start\nlogs-sipnab:\nhelp:\n";
    let targets: Vec<String> = makefile_targets(makefile)?.into_iter().collect();
    assert_eq!(
        targets,
        ["help", "logs-sipnab", "up"],
        "plain targets only, sorted"
    );
    Ok(())
}

// ── the commands the rtpengine control client sends (FROM-#634 item 4) ──────

/// The verbs `ReadOnlyCommand::verb` in src/rtpengine/control.rs can put on
/// the wire, read from `source`, in the order the function lists them.
fn control_verbs(source: &str) -> Result<Vec<String>, TestError> {
    let start = source
        .find("pub fn verb(&self)")
        .ok_or("src/rtpengine/control.rs has no `pub fn verb(&self)`")?;
    let body = &source[start..];
    let end = body.find("\n    }\n").ok_or("`verb` has no end")?;
    let arm = regex::Regex::new(r#"=> "([a-z]+)""#)?;
    Ok(arm
        .captures_iter(&body[..end])
        .map(|c| c[1].to_string())
        .collect())
}

/// The verbs of `verbs` that `passage` does not name in backticks.
fn verbs_not_named(passage: &str, verbs: &[String]) -> Vec<String> {
    verbs
        .iter()
        .filter(|verb| !passage.contains(&format!("`{verb}`")))
        .cloned()
        .collect()
}

/// The paragraph of `page` that holds `anchor`: the lines around it up to
/// the nearest blank lines.
fn paragraph_with<'a>(page: &'a str, anchor: &str) -> Option<&'a str> {
    page.split("\n\n").find(|p| p.contains(anchor))
}

/// The two internals passages that say which commands the control client
/// sends name every one of them. Both named `list` and `query` only after
/// the client gained `statistics`.
#[test]
fn the_internals_pages_name_every_command_the_control_client_sends() -> Result<(), TestError> {
    let verbs = control_verbs(&read("src/rtpengine/control.rs")?)?;
    assert!(
        verbs.len() >= 3,
        "`ReadOnlyCommand::verb` lists {verbs:?}; it had three verbs when this was written"
    );
    for (path, anchor) in [
        (
            "docs/internals/operator-guide-notes.md",
            "so sipnab can send only",
        ),
        (
            "docs/internals/rtpengine-control-plane.md",
            "| [`src/rtpengine/control.rs`](../../src/rtpengine/control.rs) |",
        ),
    ] {
        let page = read(path)?;
        let passage = paragraph_with(&page, anchor)
            .ok_or_else(|| format!("{path} no longer has the passage with `{anchor}`"))?;
        // A table is one paragraph: of a table, only the row counts.
        let stated = if anchor.starts_with('|') {
            passage
                .lines()
                .find(|l| l.starts_with(anchor))
                .ok_or_else(|| format!("{path}: no table row starts with `{anchor}`"))?
        } else {
            passage
        };
        let missing = verbs_not_named(stated, &verbs);
        assert!(
            missing.is_empty(),
            "{path}: the passage with `{anchor}` does not name {missing:?}, which \
             `ReadOnlyCommand::verb` sends: {stated}"
        );
    }
    Ok(())
}

/// A passage that leaves a verb out is reported, and a verb written without
/// backticks is not counted as named: the word "query" is also plain prose.
#[test]
fn a_passage_that_leaves_a_verb_out_is_reported() -> Result<(), TestError> {
    let verbs = ["list", "query", "statistics"].map(String::from);
    assert_eq!(
        verbs_not_named("sipnab can send only `list` and `query`.", &verbs),
        ["statistics"],
        "the verb the pages left out"
    );
    assert_eq!(
        verbs_not_named("it can list, query and ask for statistics", &verbs),
        ["list", "query", "statistics"],
        "words without backticks name no verb"
    );
    assert!(
        verbs_not_named("`list`, `statistics` and `query`", &verbs).is_empty(),
        "all three named"
    );
    Ok(())
}

/// The verbs are read from the `verb` function alone, with or without a
/// payload on the variant, and a source without it is an error.
#[test]
fn control_verbs_are_read_from_the_verb_function() -> Result<(), TestError> {
    let source = "impl C {\n    pub fn other(&self) -> &str {\n        match self { Self::A => \"zzz\" }\n    }\n\
                  \n    pub fn verb(&self) -> &'static str {\n        match self {\n            \
                  Self::List { .. } => \"list\",\n            Self::Statistics => \"statistics\",\n        }\n    }\n\
                  \n    pub fn later(&self) -> &str {\n        match self { Self::A => \"after\" }\n    }\n}\n";
    assert_eq!(
        control_verbs(source)?,
        ["list", "statistics"],
        "the arms of `verb` only"
    );
    assert!(
        control_verbs("pub fn name(&self) {}").is_err(),
        "a source without `verb` is an error"
    );
    Ok(())
}
