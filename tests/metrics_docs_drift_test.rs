// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Every metric the exposition emits must be documented, and no documented
//! metric may name a series the exposition never emits.
//!
//! Task #63 started as a documentation entry: `docs/rest-api.md` correctly
//! described five declared-but-unwired metrics. Docs written by hand against
//! a formatter that changes elsewhere drift in both directions — a new metric
//! nobody documents, and a documented metric that was renamed or removed —
//! and only one of those is visible to a reader. This gate reads the
//! formatter and the page and compares them.

type TestError = Box<dyn std::error::Error>;

#[path = "support/release_logic.rs"]
mod release_logic;
#[path = "support/source_scan.rs"]
mod source_scan;

/// The exposition formatter, the single place metric names are written.
const SOURCE: &str = include_str!("../src/output/prometheus.rs");

/// The operator-facing page that tables those names.
// The metric table moved out of `rest-api.md` and into its own page: a scrape
// target's reader needs none of the endpoint schemas, and the table sat 86% of
// the way down a 1,195-line page. This gate follows the CONTENT, not the old
// filename — pointing it at the page that no longer holds the table would have
// left it passing while documenting nothing.
const PAGE: &str = include_str!("../docs/prometheus-metrics.md");

/// Metric family names appearing in `text`, in first-seen order.
///
/// Bare scanning rather than a parser: names are written as string literals
/// (`"sipnab_dialogs_total"`, `"sipnab_rtp_streams_active {}"`), and the
/// suffixed forms a histogram emits are built with `format!`, so they never
/// appear as literals here.
///
/// # Arguments
/// * `text` — the source or page text to scan.
///
/// # Returns
/// Deduplicated `sipnab_`-prefixed family names.
fn families(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(hit) = text[i..].find("sipnab_") {
        let start = i + hit;
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        i = end;
        let name = &text[start..end];
        // `sipnab_` alone, or an identifier that merely starts with it (the
        // crate is called sipnab, so `sipnab_mcp` style words show up in
        // prose), are not metric families: a family always carries a `_`
        // beyond the prefix.
        if name.len() <= "sipnab_".len() {
            continue;
        }
        if !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// The formatter's own emitted names, excluding its `#[cfg(test)]` module
/// (whose fixtures name `_bucket` / `_count` suffixes the page documents as
/// suffixes rather than as families).
///
/// Cut at the test MODULE, via the shared rule. This used to split the raw
/// text on `#[cfg(test)]`, which ends the scan at the first line that merely
/// SPELLS the attribute — a comment, a doc comment, or a test-only `use`. The
/// direction of that failure is the dangerous one: a shorter production text
/// emits fewer families, so `every_emitted_metric_is_documented` reports every
/// remaining name as documented and passes on a page it never compared against
/// the metrics below the cut.
///
/// # Returns
/// Family names the exposition can emit.
fn emitted_families() -> Vec<String> {
    families(source_scan::production_source(SOURCE))
}

/// Every family the formatter emits appears in the REST API page.
#[test]
fn every_emitted_metric_is_documented() -> Result<(), TestError> {
    let missing: Vec<String> = emitted_families()
        .into_iter()
        .filter(|name| !PAGE.contains(name.as_str()))
        .collect();

    assert!(
        missing.is_empty(),
        "src/output/prometheus.rs emits metrics that docs/prometheus-metrics.md never \
         mentions: {missing:?} — a scrape carries a series no operator has \
         been told about"
    );
    Ok(())
}

/// Every family the page documents is one the formatter can emit.
///
/// The direction that caught task #63's own regression risk: the page is
/// where an operator picks the series to alert on, so a name that survives a
/// rename in the docs alone sends them to a series that will never exist.
#[test]
fn every_documented_metric_is_emitted() -> Result<(), TestError> {
    let emitted = emitted_families();
    let phantom: Vec<String> = families(PAGE)
        .into_iter()
        .filter(|name| {
            // Histogram suffixes are documented as part of their family.
            let base = name
                .trim_end_matches("_bucket")
                .trim_end_matches("_count")
                .trim_end_matches("_sum");
            !emitted.iter().any(|e| e == name || e == base)
        })
        .collect();

    assert!(
        phantom.is_empty(),
        "docs/prometheus-metrics.md documents metrics the exposition never emits: \
         {phantom:?} — an alert rule written from the page would go no-data \
         forever"
    );
    Ok(())
}

/// The five metrics task #63 wired are named on the page, so the fix cannot
/// be reverted in silence.
#[test]
fn the_wired_metrics_stay_documented() -> Result<(), TestError> {
    for name in [
        "sipnab_capture_packets_total",
        "sipnab_reassembly_timeouts_total",
        "sipnab_responses_total",
        "sipnab_diagnosis_total",
        "sipnab_security_alerts_total",
    ] {
        assert!(
            PAGE.contains(name),
            "{name} must stay documented in docs/prometheus-metrics.md"
        );
        assert!(
            emitted_families().iter().any(|e| e == name),
            "{name} must stay in the exposition"
        );
    }
    Ok(())
}

/// Prose that counts the metrics says the number the exposition emits.
///
/// The concrete regression, on 0.5.156: one backlog line read "sipnab exports
/// 42 Prometheus metrics". Nothing held it, so it was copied into a changelog
/// entry, two operator pages, a tool description, a module doc and a test
/// comment — six surfaces asserting a figure that was never measured. The
/// formatter emits 32 families. A number is the most dangerous thing to
/// repeat, because it looks measured even when it was invented.
///
/// Every surface that states the count is read here, and the count comes from
/// the same scan `every_emitted_metric_is_documented` compares against — so
/// adding a metric moves the gate rather than silently invalidating prose.
#[test]
fn prose_metric_counts_match_the_exposition() -> Result<(), TestError> {
    let emitted = emitted_families().len();
    assert!(
        emitted >= 20,
        "only {emitted} families found — the scan stopped matching, so this \
         gate is comparing prose against nothing"
    );

    let claim = regex::Regex::new(r"(\d+) Prometheus metrics")?;
    // The changelog's `[Unreleased]` section only. A released entry says what
    // was true when it shipped, and holding it to today's exposition made the
    // HEP sender roster, which added metrics, rewrite 0.5.156's accurate "32".
    // A cut commit renames `[Unreleased]` to the version, so there is none to
    // read: nothing unreleased states a count.
    let unreleased =
        release_logic::unreleased_section(include_str!("../CHANGELOG.md")).unwrap_or_default();
    let surfaces: [(&str, &str); 6] = [
        ("CHANGELOG.md [Unreleased]", &unreleased),
        (
            "docs/api-routes-server.md",
            include_str!("../docs/api-routes-server.md"),
        ),
        // `runtime_stats` states the count; it is in the `server` bundle.
        (
            "docs/mcp-tools-server.md",
            include_str!("../docs/mcp-tools-server.md"),
        ),
        (
            "docs/design/backlog.md",
            include_str!("../docs/design/backlog.md"),
        ),
        (
            "src/output/runtime.rs",
            include_str!("../src/output/runtime.rs"),
        ),
        ("src/mcp/server.rs", include_str!("../src/mcp/server.rs")),
    ];

    let mut checked = 0usize;
    for (path, text) in surfaces {
        for cap in claim.captures_iter(text) {
            checked += 1;
            let claimed: usize = cap[1].parse().unwrap_or(0);
            assert_eq!(
                claimed, emitted,
                "{path} says {claimed} Prometheus metrics; the exposition \
                 emits {emitted}. Move the prose in the same commit as the \
                 metric."
            );
        }
    }
    assert!(
        checked >= 4,
        "only {checked} count(s) found across the surfaces that state one — \
         either the sentence was reworded everywhere (drop this gate) or the \
         pattern stopped matching and it is now checking nothing"
    );
    Ok(())
}
