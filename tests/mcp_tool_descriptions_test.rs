// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Tool descriptions must not instruct the model what to believe (D22).
//!
//! An MCP tool description is read by an LLM before it reads any data, so it
//! is the one piece of text in the exchange the model treats as authoritative.
//! A description that says "verify this" or "act on the result" tells the model
//! to trust content it has not yet seen — and that content is captured SIP,
//! which is attacker-controlled. A `From:` header is a string a stranger chose.
//!
//! So descriptions state what a tool RETURNS and stop. The rule is written in
//! `src/mcp/server.rs` under "Tool descriptions and prompt-injection defense
//! (D22)", where it cited `scripts/check-tool-descriptions.sh` — a script that
//! was never written. A cited gate that does not exist is worse than an
//! unenforced convention, because it reads as enforced: the rule survived only
//! as long as everyone who added a tool happened to follow it.
//!
//! Implemented as a Rust test rather than the shell script the plan named. This
//! repository has already been bitten once by a shell gate duplicating a Rust
//! one and the two drifting apart (the version-marker check, removed 2026-07-27
//! after it rejected a correct release commit). One implementation, run by
//! `cargo test` like every other gate here.

#[path = "support/tracked.rs"]
mod tracked;

#[path = "support/mcp_reference.rs"]
mod mcp_reference;

/// The error a test returns: any error, boxed, so `?` works on I/O,
/// parse and JSON errors alike.
type TestError = Box<dyn std::error::Error>;

/// Imperative verbs that tell the model how to treat returned content.
///
/// Deliberately matched as whole words. "verify" must fail, but a description
/// mentioning a "verification code" field should not — the rule is about
/// instructions to the model, not about vocabulary.
const FORBIDDEN: &[&str] = &["trust", "act on", "verify", "ensure"];

/// Extract `description = "..."` string literals from the `#[tool]` attributes.
///
/// The attribute form is `#[tool(name = "...", description = "...")]` with the
/// description usually spanning several lines as a Rust string continuation.
fn tool_descriptions(src: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(idx) = rest.find("name = \"") {
        let after = &rest[idx + 8..];
        let Some(end) = after.find('"') else { break };
        let name = after[..end].to_string();

        // The description follows the name inside the same attribute; stop at
        // the closing `)]` so a later tool's text cannot bleed into this one.
        let tail = &after[end..];
        let bound = tail.find(")]").unwrap_or(tail.len());
        let attr = &tail[..bound];
        if let Some(d) = attr.find("description = \"") {
            let body = &attr[d + 15..];
            // Walk to the closing quote, honoring escapes and the `\` line
            // continuations these multi-line descriptions use.
            let mut text = String::new();
            let mut chars = body.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(n) = chars.next()
                            && n != '\n'
                        {
                            text.push(n);
                        }
                    }
                    '"' => break,
                    _ => text.push(c),
                }
            }
            out.push((name, text));
        }
        rest = &rest[idx + 8..];
    }
    out
}

/// Every `.rs` file under `src/mcp/`, concatenated.
///
/// NOT `server.rs` alone. Tool groups moved into `src/mcp/tools/*.rs` when the
/// `rmcp` router became composable, and this gate went on reading one file --
/// so the D22 anti-prompt-injection rule stopped applying to every tool added
/// after the split, which is now most of them. Its own `tools.len() >= 20` pin
/// could not catch that, because `server.rs` still holds more than twenty on
/// its own: the floor was satisfied by the tools it could still see while the
/// new ones went unchecked.
fn mcp_registry_source() -> String {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    walk(&repo.join("src/mcp"), &mut files);
    files.sort();
    assert!(
        files.len() >= 2,
        "only {} file(s) under src/mcp; the walk is not reaching the module and \
         this gate would judge a fraction of the registry while reporting on all \
         of it",
        files.len()
    );
    files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The type a `#[tool]` attribute gives for its input schema, and the type of
/// the method's `Parameters<..>` argument, for each tool in `src`: `(name,
/// attribute's, argument's)`, `None` where there is none.
fn tool_input_types(src: &str) -> Vec<(String, Option<String>, Option<String>)> {
    let squeezed = |t: &str| t.split_whitespace().collect::<String>();
    let between = |text: &str, open: &str, close: &str| {
        let (_, rest) = text.split_once(open)?;
        Some(squeezed(rest.split_once(close)?.0))
    };
    src.split("\n    #[tool(\n")
        .skip(1)
        .filter_map(|tool| {
            let (attribute, item) = tool.split_once("\n    )]\n")?;
            let signature = item.split_once("{\n").map_or(item, |(s, _)| s);
            Some((
                between(attribute, "name = \"", "\"")?,
                between(attribute, "schema_for_input::<", ">()"),
                between(signature, ": Parameters<", ">,"),
            ))
        })
        .collect()
}

/// Every tool that takes parameters names their type in `input_schema`, and it
/// is the type the method takes.
///
/// Left out, the macro calls `rmcp`'s own schema function, which gives the same
/// schema and compiles its whole body again for that type
/// (`src/mcp/schema.rs`). Named wrongly, the tool advertises arguments it does
/// not accept.
#[test]
fn every_tool_names_the_type_of_its_own_parameters_as_its_input_schema() {
    let tools = tool_input_types(&mcp_registry_source());
    assert!(
        tools.iter().filter(|(_, _, taken)| taken.is_some()).count() >= 60,
        "the attribute or signature shape changed and this gate reads too few \
         tools: {tools:?}"
    );
    let wrong: Vec<_> = tools
        .iter()
        .filter(|(_, named, taken)| named != taken)
        .collect();
    assert!(
        wrong.is_empty(),
        "(tool, input_schema type, Parameters type) that differ; write \
         `input_schema = schema_for_input::<T>()` with the argument's T: {wrong:?}"
    );
}

/// The reader above finds a missing and a wrong type, and a tool with neither.
#[test]
fn the_input_type_reader_tells_the_three_cases_apart() {
    let tool = |attribute: &str, arguments: &str| {
        format!(
            "\n    #[tool(\n        name = \"t\",\n{attribute}    )]\n    \
             pub async fn t(\n        &self,\n{arguments}    ) -> R {{\n"
        )
    };
    let named = "        input_schema = schema_for_input::<A>(),\n";
    let taken = "        Parameters(p): Parameters<B>,\n";
    let read = |a: &str, b: &str| tool_input_types(&tool(a, b));
    let row = |a: Option<&str>, b: Option<&str>| {
        vec![("t".to_string(), a.map(String::from), b.map(String::from))]
    };
    assert_eq!(
        read(named, taken),
        row(Some("A"), Some("B")),
        "a wrong type"
    );
    assert_eq!(read("", taken), row(None, Some("B")), "a missing type");
    assert_eq!(read("", ""), row(None, None), "no parameters");
}

/// No `#[tool]` description tells the model to trust, verify, ensure or act on
/// what it gets back.
#[test]
fn tool_descriptions_do_not_instruct_the_model_to_trust_content() -> Result<(), TestError> {
    let src = mcp_registry_source();
    let tools = tool_descriptions(&src);

    // Pinned. The extractor is a hand-rolled scan over attribute text, and the
    // way it fails is by matching nothing and passing vacuously — which is
    // exactly the failure this whole file exists to prevent.
    assert!(
        tools.len() >= 20,
        "found only {} tool descriptions in src/mcp/server.rs — the attribute \
         shape changed and this gate is no longer reading the registry",
        tools.len()
    );

    let mut violations = Vec::new();
    for (name, desc) in &tools {
        let lower = desc.to_lowercase();
        for word in FORBIDDEN {
            // Whole-word match so "verification" does not trip "verify".
            let hit = lower.match_indices(word).any(|(i, _)| {
                let before = lower[..i].chars().next_back();
                let after = lower[i + word.len()..].chars().next();
                let boundary = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric() && c != '_');
                boundary(before) && boundary(after)
            });
            if hit {
                violations.push(format!("{name}: contains {word:?} — {desc}"));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "MCP tool descriptions must state what the tool RETURNS, never tell the \
         model how to treat the content (D22). An LLM reads these before it \
         reads any data, and the data is captured SIP — attacker-controlled \
         text. Violations:\n  {}",
        violations.join("\n  ")
    );
    Ok(())
}

/// A tool whose output could be mistaken for a recording must say it is not.
///
/// The export writes one re-synthesized Ethernet/IP/UDP frame per held SIP
/// message, because the dialog store keeps parsed messages and not the original
/// bytes. So the file holds no RTP, carries reconstructed link and IP headers,
/// and on a measured corpus export was missing 97.5% of the packets that had
/// been on the wire.
///
/// None of that was a secret: the function's own doc comment says it plainly and
/// calls the result "honest about the rest". The problem was WHERE it was said.
/// An MCP client reads the tool description and nothing else, so a caveat living
/// in a code comment reaches the one reader who does not need it and misses the
/// one who does. The output is a pcap, and a pcap is evidence — it gets attached
/// to carrier tickets and regulator filings by people who never saw either text.
///
/// This gate keeps the disclosure at the layer the consumer actually reads.
#[test]
fn an_export_that_synthesizes_frames_says_so_where_the_model_reads() -> Result<(), TestError> {
    let src = mcp_registry_source();

    let export = tool_descriptions(&src)
        .into_iter()
        .find(|(name, _)| {
            name.contains("export") && name.contains("capture") || name == "export_signaling"
        })
        .ok_or("an export tool is registered")?;

    let lower = export.1.to_lowercase();
    let discloses = ["synthes", "reconstruct", "rebuilt", "re-synthes"]
        .iter()
        .any(|w| lower.contains(w));
    assert!(
        discloses,
        "the '{}' tool description must say the frames are re-synthesized rather \
         than captured. Without it the model is told it is preserving packets and \
         hands on a reconstruction that reads as a recording. Description was: {}",
        export.0, export.1
    );

    let names_the_gap = lower.contains("rtp") || lower.contains("signaling");
    assert!(
        names_the_gap,
        "the '{}' description must name what the file does NOT contain — it holds \
         no RTP, only signaling. 'Re-synthesized' alone still reads as complete. \
         Description was: {}",
        export.0, export.1
    );
    Ok(())
}

/// A script this tree CITES must exist.
///
/// `src/mcp/server.rs` pointed for years at a `scripts/` checker that was
/// never written, so the rule read as enforced while nothing checked it. The test written to catch that scanned only the first
/// 40 lines of one file — and once the citation was removed, the loop body
/// never ran and the test asserted nothing. A gate that had quietly become a
/// no-op while still reporting green is the thing this suite exists to catch.
///
/// Generalized rather than deleted, because the rule is real: a named check
/// that is absent reads as enforced and is not. It now scans every tracked
/// Rust file, whole, and carries an anti-vacuity floor so a citation shape
/// that stops matching fails here instead of passing on nothing.
#[test]
fn every_cited_script_exists() -> Result<(), TestError> {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listing = tracked::ls_files(repo, &["--", "*.rs"])?.join("\n");

    // Anchored and extension-bearing, both learned by getting it wrong:
    // an unanchored `scripts/...` clipped the `harness/` off a real path and
    // reported it missing, and an extensionless match caught the banner
    // prefix `"Generated by scripts/build-site"` mid-word.
    let cite = regex::Regex::new(r"(?:[A-Za-z0-9_.-]+/)*scripts/[A-Za-z0-9_.-]+\.(?:sh|py|rs)")?;
    let mut checked = 0usize;
    let mut missing: Vec<String> = Vec::new();

    for f in listing.split_whitespace() {
        // This file's own module doc names the script that was never written
        // -- that naming IS the incident record, and it is why this gate
        // exists. A gate cannot be its own violation.
        if f == "tests/mcp_tool_descriptions_test.rs" {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(repo.join(f)) else {
            continue;
        };
        for m in cite.find_iter(&text) {
            let path = m.as_str().trim_end_matches(['.', ',', ')', '`']);
            checked += 1;
            if !repo.join(path).exists() {
                missing.push(format!("{f}: {path}"));
            }
        }
    }

    assert!(
        checked >= 5,
        "only {checked} script citations found across the tree — the citation \
         shape stopped matching, so this gate is checking nothing. That is \
         exactly how its predecessor died."
    );
    assert!(
        missing.is_empty(),
        "these cite a script that does not exist. Either write it or cite the \
         gate that really runs: {missing:?}"
    );
    Ok(())
}

/// Every tool the server registers has BOTH a call example and a response
/// example in the MCP tool reference, on the page for its bundle.
///
/// A response example alone is half a specification. `capture_health` showed
/// what comes back and never showed a call — and it takes a REQUIRED
/// `sample_seconds`, so a reader could not discover the one thing they had to
/// supply. `list_captures` and `render_ladder` had the same shape: the reader
/// learns what the answer looks like and has to guess the question.
///
/// The tool list comes from the SOURCE, not from the documentation, so adding
/// a `#[tool]` without documenting it fails here rather than going unnoticed —
/// which is the direction the drift actually runs.
#[test]
fn every_mcp_tool_documents_a_call_and_a_response() -> Result<(), TestError> {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp/server.rs"),
    )?;
    // The reference is an index plus one page per bundle. A section ends at
    // the next `### ` heading or at the end of ITS page, so each page is
    // searched on its own rather than as one joined string.
    let pages = mcp_reference::read_pages(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))?;

    const FENCE: &str = "```";
    let tools = tool_descriptions(&src);
    assert!(
        tools.len() >= 25,
        "only {} tools were extracted from the source, so this gate is checking \
         almost nothing — the `#[tool]` attribute shape changed",
        tools.len()
    );

    let mut problems = Vec::new();
    for (name, _) in &tools {
        let heading = format!("### `{name}`");
        let Some((doc, start)) = pages
            .iter()
            .find_map(|(_, doc)| doc.find(&heading).map(|start| (doc, start)))
        else {
            problems.push(format!(
                "{name}: no `{heading}` section in the MCP tool reference pages"
            ));
            continue;
        };
        let after = &doc[start + heading.len()..];
        let section = match after.find("\n### ") {
            Some(end) => &after[..end],
            None => after,
        };

        // A CALL is shown as `tool_name { ... }`, or the section states the
        // tool takes none — which is a complete specification for a nullary
        // tool, not an omission.
        let shows_call = section.contains(&format!("{name} {{"))
            || section.contains(&format!("\"name\": \"{name}\""))
            || section.to_lowercase().contains("no parameters");
        // A RESPONSE is any fenced json/jsonc/text block in the section.
        let shows_response = ["json", "jsonc", "text"]
            .iter()
            .any(|k| section.contains(&format!("{FENCE}{k}")));

        if !shows_call {
            problems.push(format!(
                "{name}: documents a response but never shows how to CALL it. \
                 A reader cannot discover a required parameter from an answer"
            ));
        }
        if !shows_response {
            problems.push(format!("{name}: shows a call but no response shape"));
        }
    }

    problems.sort();
    assert!(
        problems.is_empty(),
        "every MCP tool needs a complete example — a call AND a response:\n  {}",
        problems.join("\n  ")
    );
    Ok(())
}
