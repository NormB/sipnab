// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Every example of sipnab's own HTTP surfaces uses HTTPS.
//!
//! sipnab's REST API, MCP server, metrics endpoint, web console and fleet
//! center do not start on plain HTTP. An example that says `http://` for one
//! of them is a command that does not work, so this gate reads every page,
//! client, script, container file and unit for one. A plain HTTP server that
//! is not sipnab stands in [`NOT_SIPNAB`] with what it is, and an entry that
//! matches nothing fails, so the list cannot outlive its reason.

#[path = "support/tracked.rs"]
mod tracked;

use std::collections::BTreeSet;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// What the gate reads.
const PATHS: &[&str] = &[
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "Dockerfile",
    "docs",
    "website/content",
    "website/templates",
    "man",
    "contrib",
    "packaging",
    "clients",
    "harness",
    "demos",
    "scripts",
    "bench",
];

/// Paths under [`PATHS`] that show no example: records of the past, and tests
/// that serve their own stub.
const NOT_EXAMPLES: &[&str] = &[
    "docs/design/",
    "docs/research/",
    "docs/internals/postmortems.md",
    "website/content/internals/",
    "website/content/notes/",
    "scripts/tests/",
    "clients/python/tests/",
];

/// Plain HTTP that is not sipnab's: a file (`*` for any), the start of the URL
/// after `http://`, and what answers there.
const NOT_SIPNAB: &[(&str, &str, &str)] = &[
    (
        "*",
        "127.0.0.1:8000",
        "vcon-server or a conserver on this machine",
    ),
    ("docs/vcon-sipnab.md", "192.0.2.10:8000", "a conserver"),
    (
        "docs/homer.md",
        "192.0.2.10:8080",
        "Homer's web interface, as its image serves it",
    ),
    ("docs/vcon-server.md", "192.0.2.20:8000", "vcon-server"),
    (
        "clients/python/vcon_forward.py",
        "vcon.example:8000",
        "a conserver",
    ),
    (
        "docs/rest-api.md",
        "evil.example:8080",
        "the attacker's page in the DNS rebinding text",
    ),
    (
        "docs/vcon-harness.md",
        "$CONSERVER",
        "the harness's conserver",
    ),
    (
        "docs/vcon-deliver.md",
        "127.0.0.1:18000",
        "a conserver in a recorded run",
    ),
    (
        "docs/vcon-deliver.md",
        "127.0.0.1:8765",
        "a conserver in a recorded run",
    ),
    (
        "docs/cli-reference.md",
        "127.0.0.1:3000",
        "a vcon-mcp server",
    ),
    ("*", "localhost:9090", "Prometheus"),
    ("*", "127.0.0.1:9090", "Prometheus"),
    ("*", "localhost:3000", "Grafana"),
    ("*", "192.0.2.10:3000", "Grafana"),
    ("docs/mcp.md", "127.0.0.1:6274", "the MCP Inspector"),
    (
        "docs/mtls.md",
        "127.0.0.1:18732",
        "a socat bridge that adds a certificate",
    ),
    (
        "bench/live-capture.sh",
        "$API_ADDR",
        "sipnab with --api-plain-http, in the run's own network namespace",
    ),
    (
        "bench/field-report.sh",
        "127.0.0.1:${PORT}",
        "sipnab with --mcp-plain-http, asked by the script that started it",
    ),
    (
        "scripts/memcheck-workloads.sh",
        "127.0.0.1:19961",
        "sipnab with --api-plain-http: valgrind reads the API, not the TLS library",
    ),
];

/// Whether `rest`, what follows `http://`, names a host of an example: this
/// machine, a documentation address or name, or a shell variable. Real hosts
/// on the internet are not this gate's.
fn is_example_host(rest: &str) -> bool {
    let host = rest
        .split(['/', '"', '\'', '`', ' ', ')', '>'])
        .next()
        .unwrap_or_default();
    let name = host.split(':').next().unwrap_or_default();
    host.starts_with(['$', '<', '{', '['])
        || [
            "127.",
            "0.0.0.0",
            "10.",
            "192.0.2.",
            "198.51.100.",
            "203.0.113.",
        ]
        .iter()
        .any(|p| host.starts_with(p))
        || name == "localhost"
        || name.ends_with(".example.net")
        || name.ends_with(".example.com")
        || name.ends_with(".example")
}

/// A `curl` of sipnab's own routes with no scheme, which curl reads as
/// `http://`.
fn is_bare_curl(line: &str) -> bool {
    const ROUTES: [&str; 5] = ["/v1/", "/metrics", "/mcp", "/console/", "/v1\""];
    // 8888 and 8889 are the metrics of OpenSIPS and Kamailio.
    line.contains("curl")
        && line
            .split([' ', '"', '\'', '`'])
            .filter(|w| w.starts_with("127.0.0.1:") || w.starts_with("localhost:"))
            .any(|w| {
                ROUTES.iter().any(|r| w.contains(r))
                    && !w.contains("/api/v1/")
                    && !w.contains(":8888")
                    && !w.contains(":8889")
                    && !w.contains(":4318")
            })
}

#[test]
fn examples_of_sipnabs_own_surfaces_use_https() -> Result<(), TestError> {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut used = BTreeSet::new();
    let mut found = Vec::new();
    for path in tracked::ls_files(root, PATHS)? {
        // The mirror of docs/ is generated; a page of its own is read.
        let mirrored = path.starts_with("website/content/docs/")
            && !path.ends_with("/api-clients.md")
            && !path.ends_with("/_index.md");
        if mirrored || NOT_EXAMPLES.iter().any(|p| path.starts_with(p)) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(std::path::Path::new(root).join(&path)) else {
            continue; // Not text.
        };
        for (n, line) in text.lines().enumerate() {
            for (at, _) in line.match_indices("http://") {
                let rest = &line[at + "http://".len()..];
                if !is_example_host(rest) {
                    continue;
                }
                match NOT_SIPNAB.iter().position(|(file, start, _)| {
                    (*file == "*" || *file == path) && rest.starts_with(start)
                }) {
                    Some(entry) => {
                        used.insert(entry);
                    }
                    None => found.push(format!("{path}:{}: {}", n + 1, line.trim())),
                }
            }
            if is_bare_curl(line) {
                found.push(format!("{path}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(
        found.is_empty(),
        "sipnab serves HTTPS, and these examples ask it over plain HTTP. Use https:// and trust \
         the certificate (docs/auth.md, \"Make a certificate\"), or name the other server in \
         NOT_SIPNAB:\n{}",
        found.join("\n")
    );
    let unused: Vec<_> = (0..NOT_SIPNAB.len())
        .filter(|i| !used.contains(i))
        .map(|i| NOT_SIPNAB[i])
        .collect();
    assert!(
        unused.is_empty(),
        "nothing matches these entries: {unused:?}"
    );
    Ok(())
}

/// The gate sees what it is for, and leaves the rest alone.
#[test]
fn the_gate_tells_an_example_from_another_host() {
    for rest in [
        "127.0.0.1:8080/v1/dialogs",
        "localhost:8080",
        "[::1]:8080/",
        "capture.example.net:8731/mcp",
        "$api/v1/stats",
        "<HOST_IP>:8731/mcp",
    ] {
        assert!(is_example_host(rest), "{rest}");
    }
    for rest in [
        "www.w3.org/2000/svg",
        "deb.debian.org/debian",
        "sipnab.com/",
    ] {
        assert!(!is_example_host(rest), "{rest}");
    }
    assert!(
        is_bare_curl("curl -s 127.0.0.1:9090/metrics | head"),
        "curl takes an address without a scheme as http://"
    );
    assert!(
        !is_bare_curl("curl -s https://127.0.0.1:9090/metrics | head"),
        "the scheme is there"
    );
    assert!(
        !is_bare_curl("curl -s localhost:9090/api/v1/targets"),
        "Prometheus, not sipnab"
    );
}
