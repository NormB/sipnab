// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab-common` holds what more than one sipnab program uses, and no
//! capture code. A program built on it, such as a fleet center, must not link
//! libpcap, load an eBPF program or draw a terminal because of a dependency
//! someone added here, so this walks everything the crate can pull in.

use std::collections::{BTreeMap, BTreeSet};

type TestError = Box<dyn std::error::Error>;

#[path = "support/repo.rs"]
mod repo;
use repo::repo;

/// Packages that capture packets, load kernel programs or draw a terminal,
/// and the sipnab library itself.
const REFUSED: [&str; 8] = [
    "sipnab",
    "sipnab-bpf-types",
    "pcap",
    "pcap-file",
    "aya",
    "ratatui",
    "crossterm",
    "libloading",
];

/// Each package name in a `Cargo.lock` with the names it depends on, the
/// versions of one name merged.
fn graph(lock: &str) -> Result<BTreeMap<String, BTreeSet<String>>, TestError> {
    let table: toml::Table = lock.parse()?;
    let packages = table
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or("the lockfile lists no [[package]]")?;
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in packages {
        let name = package
            .get("name")
            .and_then(toml::Value::as_str)
            .ok_or("a [[package]] has no name")?;
        let deps = package
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            // `name`, `name version` or `name version (source)`.
            .filter_map(|d| d.split(' ').next())
            .map(str::to_string);
        out.entry(name.to_string()).or_default().extend(deps);
    }
    Ok(out)
}

/// Every package reachable from `root`, without `root` itself.
fn reachable(graph: &BTreeMap<String, BTreeSet<String>>, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut next = vec![root.to_string()];
    while let Some(name) = next.pop() {
        for dep in graph.get(&name).into_iter().flatten() {
            if seen.insert(dep.clone()) {
                next.push(dep.clone());
            }
        }
    }
    seen
}

#[test]
fn the_common_crate_reaches_no_capture_code() -> Result<(), TestError> {
    let graph = graph(&std::fs::read_to_string(repo().join("Cargo.lock"))?)?;
    let reached = reachable(&graph, "sipnab-common");
    assert!(
        reached.contains("aws-lc-rs"),
        "the walk found none of the crate's own dependencies: {reached:?}"
    );
    let refused: Vec<&str> = REFUSED
        .into_iter()
        .filter(|name| reached.contains(*name))
        .collect();
    assert!(
        refused.is_empty(),
        "sipnab-common depends on {refused:?}; code that needs them belongs in sipnab"
    );
    Ok(())
}

/// The walk follows a dependency of a dependency, whichever form the
/// lockfile writes it in, and finds the refused packages from sipnab.
#[test]
fn the_walk_finds_an_indirect_dependency() -> Result<(), TestError> {
    let lock = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\"b 2.0.0\"]\n\n\
                [[package]]\nname = \"b\"\nversion = \"2.0.0\"\ndependencies = [\"pcap\"]\n\n\
                [[package]]\nname = \"pcap\"\nversion = \"3.0.0\"\n";
    assert!(
        reachable(&graph(lock)?, "a").contains("pcap"),
        "a reaches pcap through b"
    );
    let real = graph(&std::fs::read_to_string(repo().join("Cargo.lock"))?)?;
    assert!(
        reachable(&real, "sipnab").contains("pcap"),
        "sipnab itself captures"
    );
    Ok(())
}
