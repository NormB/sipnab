// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The snapshots under `tests/contract/` are what the binary has.
//!
//! `scripts/contract-diff.py` compares two releases' snapshots of a surface
//! and says which changes break a program written against the older one
//! (docs/stability.md). A snapshot is only worth comparing when it is the
//! binary's own surface, so each one is written here from the source the
//! binary uses, never by hand, and this test fails when the committed file
//! differs from what the source gives:
//!
//! - `tests/contract/cli.json`: every flag clap accepts (hidden ones and aliases
//!   included, since a script may use them), with its short name, its value,
//!   its listed values, its default, its environment variable, whether it is
//!   required and whether it may be repeated; the positional arguments by
//!   place; and the exit codes of `docs/cli-reference.md`'s `## Exit codes`
//!   table, each with the lead of its meaning.
//! - `tests/contract/config.json`: every key a config file may set
//!   ([`sipnab::config::Config::known_key_paths`]), with the type and the
//!   default its row of `docs/config-reference.md` gives (a test of
//!   `src/settings.rs` holds that every key has a row), and every old name of
//!   a renamed key ([`sipnab::config::KEY_ALIASES`]) with the key it is read as.
//! - `tests/contract/mcp.json`: every MCP tool a stock server registers
//!   ([`sipnab::mcp::SipnabMcp::registered_tools`]), with its argument schema
//!   (descriptions, titles and examples left out: they are not compared) and
//!   its four hints, each as the MCP specification reads a hint left unset.
//! - `tests/contract/metrics.json`: every Prometheus metric family the
//!   exposition formatter (`src/output/prometheus.rs`) writes, with its type
//!   and its labels from the table of `docs/prometheus-metrics.md`. A family a
//!   default scrape carries must have the type and no label beyond the ones
//!   that row gives, so the table cannot drift from what a scrape says.
//!
//! # Regenerating
//!
//! `SIPNAB_CONTRACT_APPLY=1 cargo test --features full --test contract_snapshot_test`
//! rewrites the snapshots; nothing else writes them.

// The flag set is feature-dependent, and the contract describes the
// full-featured binary.
#![cfg(feature = "full")]

use clap::CommandFactory as _;
use serde_json::{Map, Value, json};

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

type TestError = Box<dyn std::error::Error>;

/// The environment variable that turns the comparison into a rewrite.
const APPLY_ENV: &str = "SIPNAB_CONTRACT_APPLY";

/// The command that regenerates the snapshots, quoted in every failure.
const FIXER: &str =
    "SIPNAB_CONTRACT_APPLY=1 cargo test --features full --test contract_snapshot_test";

/// Compare `tests/contract/<name>` with `want`; with [`APPLY_ENV`] set, write it.
fn check_snapshot(name: &str, want: &Value) -> Result<(), TestError> {
    let path = repo().join("tests").join("contract").join(name);
    let text = format!("{}\n", serde_json::to_string_pretty(want)?);
    let have = std::fs::read_to_string(&path).unwrap_or_default();
    if have == text {
        return Ok(());
    }
    if std::env::var_os(APPLY_ENV).is_some() {
        std::fs::create_dir_all(repo().join("tests").join("contract"))?;
        std::fs::write(&path, text)?;
        eprintln!("tests/contract/{name}: rewritten");
        return Ok(());
    }
    Err(
        format!("tests/contract/{name} is not what the source gives. Regenerate it: {FIXER}")
            .into(),
    )
}

/// What one argument takes, in the shape `--kind cli` reads.
fn arg_entry(arg: &clap::Arg) -> Value {
    let takes_value = arg.get_action().takes_values();
    let value = takes_value.then(|| {
        let names: Vec<String> = arg
            .get_value_names()
            .map(|n| n.iter().map(|v| format!("<{v}>")).collect())
            .unwrap_or_else(|| vec![format!("<{}>", arg.get_id().as_str().to_uppercase())]);
        let joined = names.join(" ");
        // `[<X>]`: the value may be left out.
        if arg.get_num_args().is_some_and(|r| r.min_values() == 0) {
            format!("[{joined}]")
        } else {
            joined
        }
    });
    let possible: Vec<Value> = arg
        .get_possible_values()
        .iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| Value::from(v.get_name()))
        .collect();
    let defaults: Vec<String> = arg
        .get_default_values()
        .iter()
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    let repeated = matches!(
        arg.get_action(),
        clap::ArgAction::Append | clap::ArgAction::Count
    ) || arg.get_num_args().is_some_and(|r| r.max_values() > 1);
    json!({
        "default": (takes_value && !defaults.is_empty()).then(|| defaults.join(",")),
        "env": arg.get_env().map(|e| e.to_string_lossy().into_owned()),
        "repeated": repeated,
        "required": arg.is_required_set(),
        "short": arg.get_short().map(|c| format!("-{c}")),
        "value": value,
        "values": (takes_value && !possible.is_empty()).then_some(possible),
    })
}

/// The exit codes of `docs/cli-reference.md`'s `## Exit codes` table, each
/// with the lead of its meaning: the text before its first ` — `, `: ` or
/// `. `, which names what the code means; the rest explains it.
fn exit_codes() -> Result<Map<String, Value>, TestError> {
    let text = std::fs::read_to_string(repo().join("docs/cli-reference.md"))?;
    let start = text
        .find("\n## Exit codes\n")
        .ok_or("docs/cli-reference.md has no `## Exit codes` section")?;
    let mut out = Map::new();
    for line in text[start..].lines().skip(2) {
        if line.starts_with("## ") {
            break;
        }
        let Some((code, meaning)) = line
            .strip_prefix("| `")
            .and_then(|rest| rest.split_once("` | "))
        else {
            continue;
        };
        if code.is_empty() || !code.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let meaning = meaning.trim_end_matches('|').trim();
        let lead = [" — ", ": ", ". "]
            .iter()
            .filter_map(|sep| meaning.find(sep))
            .min()
            .map_or(meaning, |at| &meaning[..at]);
        out.insert(code.to_string(), Value::from(lead));
    }
    Ok(out)
}

/// The command line as `tests/contract/cli.json` holds it.
fn cli_snapshot() -> Result<Value, TestError> {
    let mut cmd = sipnab::cli::Cli::command();
    cmd.build();
    let mut flags = Map::new();
    let mut arguments = Vec::new();
    for arg in cmd.get_arguments() {
        if arg.is_positional() {
            arguments.push(arg_entry(arg));
            continue;
        }
        let entry = arg_entry(arg);
        let mut names: Vec<String> = arg
            .get_long()
            .map(|l| format!("--{l}"))
            .into_iter()
            .collect();
        names.extend(
            arg.get_all_aliases()
                .unwrap_or_default()
                .iter()
                .map(|a| format!("--{a}")),
        );
        if names.is_empty() {
            // A flag with a short name only.
            names.extend(arg.get_short().map(|c| format!("-{c}")));
        }
        for name in names {
            if flags.insert(name.clone(), entry.clone()).is_some() {
                return Err(format!("two flags are named {name}").into());
            }
        }
    }
    let codes = exit_codes()?;
    if codes.len() < 4 {
        return Err(format!(
            "read {} exit code(s) from docs/cli-reference.md; the table moved",
            codes.len()
        )
        .into());
    }
    let mut commands = Map::new();
    commands.insert(
        "sipnab".into(),
        json!({ "arguments": arguments, "flags": Value::Object(flags.into_iter().collect()) }),
    );
    Ok(json!({ "commands": commands, "exit_codes": codes }))
}

#[test]
fn the_cli_snapshot_is_the_binarys_command_line() -> Result<(), TestError> {
    check_snapshot("cli.json", &cli_snapshot()?)
}

#[test]
fn the_cli_snapshot_names_the_flags_a_script_uses() -> Result<(), TestError> {
    let snap = cli_snapshot()?;
    let flags = &snap["commands"]["sipnab"]["flags"];
    // `-I` reads a capture file; `--json` and `--dump-config` are the forms
    // the docs' scripts run.
    assert_eq!(
        flags["--input"]["short"], "-I",
        "the -I flag is --input: {}",
        flags["--input"]
    );
    assert!(flags["--json"].is_object(), "--json is in the snapshot");
    assert!(
        flags["--dump-config"]["value"].is_null(),
        "--dump-config takes no value"
    );
    assert_eq!(snap["exit_codes"]["0"], "Success", "exit 0 is Success");
    assert_eq!(
        snap["exit_codes"]["2"], "Invalid usage",
        "exit 2 is Invalid usage"
    );
    Ok(())
}

/// The type and the default of each key's row in `docs/config-reference.md`,
/// keyed `section.key`: the rows of a table under a `[section]` heading (or
/// `[[section]]`), up to the next heading of that level or higher.
fn reference_rows() -> Result<Map<String, Value>, TestError> {
    let text = std::fs::read_to_string(repo().join("docs/config-reference.md"))?;
    let mut rows = Map::new();
    let mut section: Option<(usize, String)> = None;
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let level = line.chars().take_while(|&c| c == '#').count();
        if level > 0 && line[level..].starts_with(' ') {
            let title = line[level..].trim().trim_matches('`');
            if let Some(name) = title.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
                let name = name.trim_start_matches('[').trim_end_matches(']');
                section = Some((level, name.to_string()));
            } else if section.as_ref().is_some_and(|(at, _)| level <= *at) {
                section = None;
            }
            continue;
        }
        let Some((_, name)) = &section else {
            continue;
        };
        let cells: Vec<&str> = line.split(" | ").map(str::trim).collect();
        let Some(key) = cells
            .first()
            .and_then(|c| c.strip_prefix("| `"))
            .and_then(|c| c.strip_suffix('`'))
        else {
            continue;
        };
        if cells.len() < 3 {
            continue;
        }
        let ty = match cells[1].to_lowercase().as_str() {
            "bool" => "boolean".to_string(),
            "path" => "string".to_string(),
            "list of strings" => "array of strings".to_string(),
            other => other.to_string(),
        };
        let default = match cells[2] {
            "" | "--" | "-" | "—" => Value::Null,
            d => Value::from(d),
        };
        rows.entry(format!("{name}.{key}"))
            .or_insert_with(|| json!({ "default": default, "type": ty }));
    }
    Ok(rows)
}

/// The configuration file as `tests/contract/config.json` holds it.
fn config_snapshot() -> Result<Value, TestError> {
    let rows = reference_rows()?;
    let mut keys = Map::new();
    for path in sipnab::config::Config::known_key_paths() {
        let entry = if path.contains('.') {
            rows.get(&path)
                .cloned()
                .ok_or_else(|| format!("{path}: no row in docs/config-reference.md"))?
        } else {
            // A section of the operator's own names.
            json!({ "default": null, "type": "table" })
        };
        keys.insert(path, entry);
    }
    let aliases: Map<String, Value> = sipnab::config::KEY_ALIASES
        .iter()
        .map(|a| (a.old.to_string(), Value::from(a.new)))
        .collect();
    Ok(json!({ "aliases": aliases, "keys": keys }))
}

#[test]
fn the_config_snapshot_is_the_binarys_config_file() -> Result<(), TestError> {
    check_snapshot("config.json", &config_snapshot()?)
}

#[test]
fn the_config_snapshot_reads_each_type_from_the_reference() -> Result<(), TestError> {
    let snap = config_snapshot()?;
    let keys = &snap["keys"];
    assert_eq!(
        keys["capture.snaplen"]["type"], "integer",
        "snaplen: {}",
        keys["capture.snaplen"]
    );
    assert_eq!(
        keys["capture.snaplen"]["default"], "`65535`",
        "snaplen's default: {}",
        keys["capture.snaplen"]
    );
    assert_eq!(
        keys["capture.promisc"]["type"], "boolean",
        "promisc: {}",
        keys["capture.promisc"]
    );
    assert_eq!(
        keys["filters"]["type"], "table",
        "[filters] is a table of the operator's names"
    );
    Ok(())
}

/// `schema` with every `description`, `title` and `examples` keyword left
/// out. A member of `properties` keeps its name, whatever it is.
fn without_prose(schema: &Value, in_properties: bool) -> Value {
    match schema {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| {
                    in_properties || !matches!(k.as_str(), "description" | "title" | "examples")
                })
                .map(|(k, v)| {
                    let names = !in_properties
                        && matches!(k.as_str(), "properties" | "$defs" | "definitions");
                    (k.clone(), without_prose(v, names))
                })
                .collect(),
        ),
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| without_prose(v, false)).collect())
        }
        other => other.clone(),
    }
}

/// The MCP tools as `tests/contract/mcp.json` holds them.
fn mcp_snapshot() -> Result<Value, TestError> {
    use parking_lot::RwLock;
    use std::sync::Arc;
    let server = sipnab::mcp::SipnabMcp::new(
        Arc::new(RwLock::new(sipnab::sip::dialog_store::DialogStore::new(
            64, false,
        ))),
        Arc::new(RwLock::new(sipnab::rtp::stream_store::StreamStore::new(64))),
    );
    let mut tools = Map::new();
    for tool in server.registered_tools() {
        let a = tool.annotations.as_ref();
        // A hint left unset is read as the MCP specification says.
        let hints = json!({
            "destructive": a.and_then(|a| a.destructive_hint).unwrap_or(true),
            "idempotent": a.and_then(|a| a.idempotent_hint).unwrap_or(false),
            "open_world": a.and_then(|a| a.open_world_hint).unwrap_or(true),
            "read_only": a.and_then(|a| a.read_only_hint).unwrap_or(false),
        });
        let arguments = without_prose(&Value::Object((*tool.input_schema).clone()), false);
        tools.insert(
            tool.name.to_string(),
            json!({ "arguments": arguments, "hints": hints }),
        );
    }
    if tools.len() < 20 {
        return Err(format!(
            "only {} MCP tool(s) registered; the server was built without them",
            tools.len()
        )
        .into());
    }
    Ok(json!({ "tools": tools }))
}

#[test]
fn the_mcp_snapshot_is_the_servers_tools() -> Result<(), TestError> {
    check_snapshot("mcp.json", &mcp_snapshot()?)
}

#[test]
fn the_mcp_snapshot_keeps_argument_names_and_drops_prose() -> Result<(), TestError> {
    let prose = json!({
        "description": "d",
        "properties": {"description": {"type": "string", "description": "d"}, "title": {"type": "integer"}},
        "required": ["description"],
    });
    assert_eq!(
        without_prose(&prose, false),
        json!({
            "properties": {"description": {"type": "string"}, "title": {"type": "integer"}},
            "required": ["description"],
        }),
        "an argument named description or title stays; the prose goes"
    );
    Ok(())
}

#[path = "support/source_scan.rs"]
mod source_scan;

/// The `sipnab_` metric family names the production part of
/// `src/output/prometheus.rs` writes, deduplicated and sorted.
fn emitted_families() -> Result<Vec<String>, TestError> {
    let text = std::fs::read_to_string(repo().join("src/output/prometheus.rs"))?;
    let prod = source_scan::production_source(&text);
    let mut out = std::collections::BTreeSet::new();
    let mut rest = prod;
    while let Some(at) = rest.find("sipnab_") {
        let tail = &rest[at..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(tail.len());
        if end > "sipnab_".len() {
            out.insert(tail[..end].to_string());
        }
        rest = &tail[end..];
    }
    Ok(out.into_iter().collect())
}

/// Each row of the metric table of `docs/prometheus-metrics.md`:
/// name -> (type, labels).
fn metric_rows() -> Result<std::collections::BTreeMap<String, (String, Vec<String>)>, TestError> {
    let text = std::fs::read_to_string(repo().join("docs/prometheus-metrics.md"))?;
    let mut rows = std::collections::BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("| `sipnab_") else {
            continue;
        };
        let Some((spec, after)) = rest.split_once("` | ") else {
            continue;
        };
        let ty = after.split(" | ").next().unwrap_or("").trim().to_string();
        let (name, labels) = match spec.split_once('{') {
            Some((name, labels)) => (
                name,
                labels
                    .trim_end_matches('}')
                    .split(',')
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect(),
            ),
            None => (spec, Vec::new()),
        };
        rows.insert(format!("sipnab_{name}"), (ty, labels));
    }
    Ok(rows)
}

/// The type and the label names of each family a default scrape writes.
fn default_scrape()
-> std::collections::BTreeMap<String, (String, std::collections::BTreeSet<String>)> {
    use sipnab::output::prometheus::{PrometheusMetrics, format_metrics};
    let text = format_metrics(&PrometheusMetrics::default());
    let mut out: std::collections::BTreeMap<String, (String, std::collections::BTreeSet<String>)> =
        std::collections::BTreeMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            if let Some((name, ty)) = rest.split_once(' ') {
                out.entry(name.to_string()).or_default().0 = ty.to_string();
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((series, labels)) = line.split_once('{') else {
            continue;
        };
        // A histogram's series carry its family's name plus a suffix, and
        // `le` belongs to the histogram, not to the family's labels.
        let family = ["_bucket", "_count", "_sum"]
            .iter()
            .find_map(|s| series.strip_suffix(s).filter(|f| out.contains_key(*f)))
            .unwrap_or(series);
        let names = labels
            .split(',')
            .filter_map(|pair| pair.split_once('=').map(|(k, _)| k.trim().to_string()))
            .filter(|k| k != "le");
        out.entry(family.to_string()).or_default().1.extend(names);
    }
    out
}

/// The metric families as `tests/contract/metrics.json` holds them.
fn metrics_snapshot() -> Result<Value, TestError> {
    let rows = metric_rows()?;
    let scrape = default_scrape();
    let mut metrics = Map::new();
    for name in emitted_families()? {
        let (ty, labels) = rows
            .get(&name)
            .ok_or_else(|| format!("{name}: no row in the table of docs/prometheus-metrics.md"))?;
        if let Some((scraped_ty, scraped_labels)) = scrape.get(&name) {
            if !scraped_ty.is_empty() && scraped_ty != ty {
                return Err(format!(
                    "{name}: a scrape says {scraped_ty}, docs/prometheus-metrics.md says {ty}"
                )
                .into());
            }
            let undocumented: Vec<&String> = scraped_labels
                .iter()
                .filter(|l| !labels.contains(l))
                .collect();
            if !undocumented.is_empty() {
                return Err(format!(
                    "{name}: a scrape carries label(s) {undocumented:?} its row does not name"
                )
                .into());
            }
        }
        metrics.insert(name, json!({ "labels": labels, "type": ty }));
    }
    if metrics.len() < 20 {
        return Err(format!(
            "read {} metric families; the formatter moved",
            metrics.len()
        )
        .into());
    }
    Ok(json!({ "metrics": metrics }))
}

#[test]
fn the_metrics_snapshot_is_the_scrapes_families() -> Result<(), TestError> {
    check_snapshot("metrics.json", &metrics_snapshot()?)
}
