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

use markdown::repo;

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
    let rel = rel.as_ref();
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
    out.extend(kept_ids(rel)?);
    Ok(out)
}

/// The ids a page keeps for sections that moved to another page:
/// `<a id="old-anchor"></a>` before the link to the new place. Both GitHub
/// and Zola render them, so an old link still arrives.
fn kept_ids(rel: impl AsRef<Path>) -> Result<Vec<String>, TestError> {
    let re = regex::Regex::new(r#"<a id="([^"]+)"></a>"#)?;
    Ok(re
        .captures_iter(&prose(rel)?)
        .map(|c| c[1].to_string())
        .collect())
}

/// The anchors of the sections that left `docs/vcon.md` when it became six
/// pages. Both spellings are here where GitHub's and Zola's differ.
const VCON_MOVED: [&str; 90] = [
    "a-container-listing-an-extension-sipnab-does-not-support-is-not-read",
    "a-container-the-schema-refuses-is-still-read",
    "a-directory-of-them",
    "a-signed-container",
    "a-signed-encrypted-or-compressed-container",
    "a-siprec-recording-session",
    "a-transfer-the-capture-shows-accepted",
    "analyze-a-stored-vcon",
    "analyze-it",
    "audio-as-ogg-opus",
    "build-the-container",
    "calls-through-a-pbx-or-a-b2bua",
    "check-the-build-carries-the-feature",
    "check-who-signed-it",
    "choose-the-store-kind",
    "contact-center-labels",
    "deliver-the-spool-to-a-store",
    "deliver-to-two-stores",
    "encrypt-what-a-rule-writes",
    "enrich-a-call-before-it-is-written",
    "fetch-a-stored-vcon",
    "fetch-an-encrypted-vcon",
    "fetch-from-an-agent-or-a-rest-client",
    "fetch-one",
    "fetch-the-audio-a-vcon-names",
    "find-and-resend-refused-containers",
    "follow-a-call-while-it-is-in-progress",
    "hand-calls-to-a-store-from-an-agent",
    "have-a-container",
    "hear-a-call-while-it-is-in-progress",
    "how-sipnab-types-the-dialog-object",
    "keep-the-settings-in-sipnab-toml",
    "keep-the-settings-in-sipnabtoml",
    "key-exchange-with-the-store",
    "name-the-chain-by-url",
    "one-thing-sipnab-does-supply-narrowly-tel",
    "re-sign-for-a-long-term-archive",
    "read-many-containers-at-once",
    "read-the-caveat-of-a-run-that-lost-something",
    "read-what-a-container-says-the-capture-missed",
    "read-what-came-back",
    "read-what-came-out",
    "register-lifecycle-statements-with-a-transparency-service",
    "run-it",
    "send-a-call-s-audio-as-rtp",
    "send-a-calls-audio-as-rtp",
    "sessions-one-per-sip-dialog",
    "sign-without-encrypting",
    "someone-handed-you-a-sipnab-vcon--what-may-you-conclude",
    "someone-handed-you-a-sipnab-vcon-what-may-you-conclude",
    "stop-writing-call-content-partway-through-a-run",
    "tags",
    "text-a-party-sent",
    "the-headers-of-a-signed-or-encrypted-0-5-0-container",
    "the-headers-of-a-signed-or-encrypted-050-container",
    "the-invite-and-the-final-response",
    "the-message-trace",
    "the-message-trace-carries-the-headers-and-strips-the-credentials",
    "the-network-s-stir-verdict",
    "the-networks-stir-verdict",
    "the-signaling-object-in-dialog",
    "the-sip-signaling-attachments",
    "the-spool-contract-for-a-bridge-that-consumes-it",
    "the-store-kinds",
    "the-tags-that-tell-forked-legs-apart",
    "the-uuid-a-signature-names",
    "the-uuid-under-a-domain",
    "trust-a-store-s-certificate",
    "trust-a-stores-certificate",
    "use-a-post-quantum-signature",
    "walk-through-one-end-to-end",
    "what-a-vcon-is-and-what-sipnab-is-to-it",
    "what-each-party-did",
    "what-it-does-with-each-answer",
    "what-it-does-with-each-container",
    "what-it-guarantees-and-what-it-does-not",
    "what-sipnab-reads-and-what-cannot-come-back",
    "what-sipnab-refuses-to-put-in-a-container",
    "what-the-dialog-object-says-about-the-call",
    "when-a-call-changes-after-sipnab-wrote-it",
    "when-a-container-is-missing-on-purpose",
    "when-an-encrypted-call-changes",
    "when-the-call-had-not-ended",
    "when-the-store-already-holds-the-uuid",
    "when-two-calls-use-one-call-id",
    "where-the-caveat-is",
    "which-key-to-choose",
    "which-signature-algorithms-count",
    "write-calls-by-rule",
    "write-the-previous-syntax-for-a-store-that-needs-it",
];

/// The anchors of the recipes that left `docs/examples.md` for the
/// `docs/recipes-*.md` pages.
const RECIPES_MOVED: [&str; 121] = [
    "analyze-a-call-from-a-stored-vcon",
    "analyze-a-capture-into-one-machine-readable-verdict",
    "analyze-a-pcap-without-installing-anything",
    "ask-a-relay-what-it-is-still-holding",
    "ask-a-relay-whether-it-is-dropping-packets",
    "ask-an-agent-s-follow-up-questions-over-mcp",
    "ask-an-agents-follow-up-questions-over-mcp",
    "ask-the-capture-how-many-calls-failed",
    "ask-why-the-mos-is-what-it-is",
    "block-a-scanner-with-a-rule-sipnab-wrote-after-reading-the-evidence",
    "carry-the-feed-over-tcp-and-tls",
    "check-a-capture-against-the-rfcs",
    "check-a-vcon-against-the-schema-before-a-store-rejects-it",
    "check-what-a-stir-shaken-identity-header-actually-claims",
    "check-what-a-stirshaken-identity-header-actually-claims",
    "check-whether-comfort-noise-explains-a-one-way-finding",
    "check-whether-the-file-holds-the-whole-call",
    "collect-a-directory-of-rotated-captures-into-one-analysis",
    "collect-messages-by-call-host-or-method",
    "compare-a-relay-s-per-call-count-with-your-capture",
    "compare-a-relays-per-call-count-with-your-capture",
    "compare-the-same-call-at-two-nodes",
    "configure-sipnab-from-a-file-instead-of-a-long-command-line",
    "configure-the-sip-server-to-mirror",
    "decrypt-a-capture-you-already-recorded",
    "decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server--key-log-file-sslkeylogfile",
    "decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server-key-log-file-sslkeylogfile",
    "decrypt-srtp-from-a-dtls-keylog",
    "decrypt-tls-with-the-server-s-private-key",
    "decrypt-tls-with-the-servers-private-key",
    "decrypt-traffic-from-a-daemon-you-cannot-restart",
    "decrypt-without-writing-the-keys-to-disk",
    "detect--log",
    "detect-fraud-placed-outside-business-hours",
    "detect-log",
    "detect-scanners-without-answering-them",
    "detect-sip-scanners-and-auto-block-via-fail2ban",
    "detect-toll-fraud-and-wangiri-call-back-bait",
    "detect-weak-digest-authentication-on-a-registrar",
    "detect-your-own-fault-patterns-with-a-plugin",
    "diagnose-a-codec-mismatch",
    "diagnose-a-one-way-audio-complaint",
    "drive-sipnab-from-an-agent-on-another-machine",
    "drive-sipnab-from-an-agent-on-the-same-machine",
    "export-a-vcon-per-failed-call-in-one-round-trip",
    "export-a-wav-from-the-command-line",
    "export-a-wav-from-the-tui",
    "export-a-wav-over-rest",
    "export-encrypted-packets-for-wireshark",
    "export-every-failed-call-as-a-redacted-vcon-in-one-pass",
    "export-one-call-to-a-conversation-archive-as-a-vcon",
    "export-one-customer-s-calls-as-a-smaller-capture",
    "export-one-customers-calls-as-a-smaller-capture",
    "export-one-stream-of-a-call",
    "export-rtp-audio-as-wav",
    "filter-for-the-five-things-you-look-for-most",
    "find-calls-that-answered-and-were-never-acknowledged",
    "find-every-failed-call-grouped-by-response-code",
    "find-out-where-a-stream-s-endpoint-came-from",
    "find-out-where-a-streams-endpoint-came-from",
    "find-out-why-dtmf-does-not-reach-the-ivr",
    "find-the-device-flooding-register",
    "find-the-transferred-calls",
    "find-who-feeds-the-collector-and-who-it-refuses",
    "find-why-a-call-sounds-bad-in-one-direction-only",
    "follow-a-load-generator-s-traffic-by-transaction-not-by-call",
    "follow-a-load-generators-traffic-by-transaction-not-by-call",
    "generate-a-call-report-text--markdown--json",
    "generate-a-call-report-text-markdown-json",
    "graph-call-rate-response-codes-and-pdd-over-time",
    "inspect-what-nat-did-to-a-call",
    "install-shell-completions",
    "keep-a-long-running-capture-inside-a-memory-budget",
    "let-an-ai-agent-ask-sipnab-about-your-calls",
    "live-audio-playback-tui",
    "live-capture-narrow-to-a-single-user",
    "live-decryption-ua-produces-keys-sipnab-follows",
    "measure-the-gap-between-consecutive-messages",
    "measure-whether-the-loss-is-yours-or-the-network-s",
    "measure-whether-the-loss-is-yours-or-the-networks",
    "narrow-a-capture-to-when-the-problem-happened",
    "one-file-taken-off-the-host-that-decrypts-itself",
    "open-the-same-evidence-in-wireshark",
    "query-the-metrics-with-promql",
    "read-a-capture-whose-sip-is-not-on-port-5060",
    "read-a-relay-s-loss-beside-the-loss-you-measured",
    "read-a-relays-loss-beside-the-loss-you-measured",
    "read-a-very-large-capture-faster",
    "read-sip-carried-inside-a-gtp-u-or-vxlan-tunnel",
    "read-sip-over-websocket-from-a-webrtc-gateway",
    "read-sip-that-arrives-in-tcp-segments-or-ip-fragments",
    "read-tls-and-who-the-peer-was",
    "read-tls-from-an-agent-with-no-keys-and-no-restart",
    "read-tls-with-no-keys-at-all",
    "record-in-a-script",
    "record-which-invocation-produced-a-report",
    "replay-a-capture-at-its-original-pace",
    "run-a-capture-that-stops-on-its-own",
    "run-a-live-capture-without-giving-sipnab-root",
    "run-sipnab-as-a-hep-relay",
    "run-sipnab-as-a-service",
    "run-sipnab-so-prometheus-can-scrape-it",
    "run-your-own-script-when-an-alert-fires",
    "save-stream-quality-numbers-from-the-tui",
    "search-a-capture-for-a-header-or-a-body-string",
    "see-who-is-on-a-recorded-call",
    "send-a-carrier-the-capture-with-your-notes-on-the-frames",
    "set-the-quality-thresholds-to-your-own-network",
    "set-up-the-listener",
    "set-up-the-mcp-server-for-a-hosted-agent",
    "start-a-live-capture",
    "take-signaling-from-hep-and-media-off-the-wire-in-one-process",
    "test-the-json-rpc-handshake-from-a-shell",
    "triage-a-pcap-fast",
    "use-the-bundled-stack",
    "verify-packets-are-arriving",
    "verify-the-exact-bytes-behind-a-finding",
    "verify-the-scrape",
    "what-the-behavioral-rules-actually-test",
    "wire-hep-from-your-sip-stack-to-a-central-sipnab",
    "wire-to-fail2ban",
];

/// The anchors of the examples and commands that left `docs/cli-reference.md`
/// for `docs/cli-examples.md` and `docs/cli-commands.md`.
const CLI_MOVED: [&str; 30] = [
    "ask-the-relay-whether-media-reaches-it",
    "ask-the-relay-which-calls-it-holds",
    "bound-split-and-multi-interface-captures",
    "call-volume-over-time",
    "carrier-metrics-by-one-dimension",
    "certificates-sipnab-cert",
    "check-a-vcon-file-against-the-schema",
    "common-recipes",
    "compare-two-captures",
    "debug-a-failed-call",
    "dialogs-by-one-dimension",
    "every-leg-of-one-call",
    "everything-one-endpoint-did",
    "export-call-audio-as-wav",
    "export-for-wireshark-analysis",
    "fail-a-build-on-what-a-capture-shows",
    "find-the-files-that-hold-a-call",
    "fleet-inventory-sipnab-fleet",
    "g-729-tables-sipnab-g729",
    "g729-tables-sipnab-g729",
    "measure-post-dial-delay-across-calls",
    "monitor-live-sip-quality",
    "one-call-s-audio-as-a-wav-file",
    "one-calls-audio-as-a-wav-file",
    "one-stream-of-a-call-as-a-wav-file",
    "pipe-through-jq-for-custom-analysis",
    "security-monitoring",
    "the-busiest-talkers",
    "the-other-legs-of-one-call",
    "two-calls-side-by-side",
];

/// The anchors of the routes and the console sections that left
/// `docs/rest-api.md` for the `docs/api-routes-*.md` pages and
/// `docs/web-console.md`.
const API_MOVED: [&str; 131] = [
    "amr-and-amr-wb-which-mode-the-sender-used",
    "amr-wb-gets-a-second-mos-on-its-own-scale",
    "caveats-tls-is-decryption-working",
    "caveatstls--is-decryption-working",
    "check-a-filter-expression-before-using-it",
    "check-that-it-works",
    "count-the-opensips-topology-hiding-mappings",
    "count-the-topology-hiding-legs-by-status",
    "find-sip-that---portrange-excluded",
    "find-sip-that-portrange-excluded",
    "find-why-a-call-through-topology-hiding-did-not-join",
    "get-health",
    "get-metrics",
    "get-v1-aggregate",
    "get-v1-calls-call-id-audio",
    "get-v1-calls-live",
    "get-v1-calls-live-events",
    "get-v1-capabilities",
    "get-v1-captures-compare",
    "get-v1-dialogs",
    "get-v1-dialogs-call-id",
    "get-v1-dialogs-call-id-audio",
    "get-v1-dialogs-call-id-correlated",
    "get-v1-dialogs-call-id-lint",
    "get-v1-dialogs-call-id-report",
    "get-v1-dialogs-call-id-tree",
    "get-v1-dialogs-call-id-vcon",
    "get-v1-dialogs-compare",
    "get-v1-dialogs-rates",
    "get-v1-dialogs-tail",
    "get-v1-endpoints",
    "get-v1-filters",
    "get-v1-filters-validate",
    "get-v1-fleet-drill",
    "get-v1-hep-senders",
    "get-v1-inventory",
    "get-v1-persistence",
    "get-v1-relay-compare-call-id",
    "get-v1-relay-holdings",
    "get-v1-relay-holdings-call-id",
    "get-v1-relay-sessions",
    "get-v1-relay-stats",
    "get-v1-relay-stats-call-call-id",
    "get-v1-relay-stats-names",
    "get-v1-relay-stats-polled",
    "get-v1-report",
    "get-v1-runtime",
    "get-v1-security-findings",
    "get-v1-stats",
    "get-v1-streams",
    "get-v1-streams-id",
    "get-v1-talkers",
    "get-v1-tfps-banned",
    "get-v1-tfps-dropped",
    "get-v1-tfps-labels",
    "get-v1-tfps-status",
    "get-v1-th-mappings",
    "get-v1-timeline",
    "get-v1-vcon-fetch-uuid",
    "get-v1-vcon-spool",
    "get-v1aggregate",
    "get-v1callscall_idaudio",
    "get-v1callslive",
    "get-v1callsliveevents",
    "get-v1capabilities",
    "get-v1capturescompare",
    "get-v1dialogs",
    "get-v1dialogscall_id",
    "get-v1dialogscall_idaudio",
    "get-v1dialogscall_idcorrelated",
    "get-v1dialogscall_idlint",
    "get-v1dialogscall_idreport",
    "get-v1dialogscall_idtree",
    "get-v1dialogscall_idvcon",
    "get-v1dialogscompare",
    "get-v1dialogsrates",
    "get-v1dialogstail",
    "get-v1endpoints",
    "get-v1filters",
    "get-v1filtersvalidate",
    "get-v1fleetdrill",
    "get-v1hepsenders",
    "get-v1inventory",
    "get-v1persistence",
    "get-v1relaycomparecall_id",
    "get-v1relayholdings",
    "get-v1relayholdingscall_id",
    "get-v1relaysessions",
    "get-v1relaystats",
    "get-v1relaystatscallcall_id",
    "get-v1relaystatsnames",
    "get-v1relaystatspolled",
    "get-v1report",
    "get-v1runtime",
    "get-v1securityfindings",
    "get-v1stats",
    "get-v1streams",
    "get-v1streamsid",
    "get-v1talkers",
    "get-v1tfpsbanned",
    "get-v1tfpsdropped",
    "get-v1tfpslabels",
    "get-v1tfpsstatus",
    "get-v1th-mappings",
    "get-v1timeline",
    "get-v1vconfetchuuid",
    "get-v1vconspool",
    "how-sipnab-protects-the-console",
    "open-the-console",
    "post-v1-actions-revert",
    "post-v1-persistence",
    "post-v1-tfps-ban",
    "post-v1-tfps-unban",
    "post-v1-vcon-analyze",
    "post-v1-vcon-validate",
    "post-v1actionsrevert",
    "post-v1persistence",
    "post-v1tfpsban",
    "post-v1tfpsunban",
    "post-v1vconanalyze",
    "post-v1vconvalidate",
    "select-dialogs-with-a-named-filter",
    "the-console-without-the-api",
    "what-the-console-does-not-do-yet",
    "what-the-console-does-with-the-token",
    "what-the-console-needs",
    "what-the-mos-is-worth",
    "what-you-must-not-conclude-from-this-container",
    "when-the-console-does-not-work",
    "which-capture-these-counts-came-from",
    "who-named-the-dialog",
];

/// The anchors of the fleet center's sections that left `docs/fleet.md` for
/// the `docs/fleet-*.md` pages.
const FLEET_MOVED: [&str; 47] = [
    "answer-from-capture-files-too",
    "ask-a-member-the-center-cannot-reach",
    "before-you-start-a-center",
    "before-you-start-a-drill-down",
    "before-you-start-following-a-call",
    "before-you-start-sending-rollups",
    "drill-into-a-call-the-center-does-not-hold",
    "encrypt-the-center-s-store",
    "encrypt-the-centers-store",
    "follow-a-call-to-its-other-legs-on-other-members",
    "keep-call-history-at-the-center",
    "keep-heartbeat-history-at-the-center",
    "make-an-instance-a-fleet-member",
    "push-call-records-to-the-center",
    "renew-a-member-s-token",
    "renew-a-members-token",
    "revoke-a-member",
    "roll-a-center-back-to-an-earlier-release",
    "run-the-center-as-a-service",
    "scope-a-reader-to-some-members",
    "send-rollups-and-watch-the-fleet-s-traffic",
    "send-rollups-and-watch-the-fleets-traffic",
    "step-1-start-the-center",
    "step-2-mint-a-token-for-each-member-and-for-each-reader",
    "step-3-send-a-heartbeat-by-hand",
    "steps-to-drill-into-a-call",
    "steps-to-follow-a-call",
    "steps-to-send-rollups",
    "the-files-of-the-history-store",
    "troubleshoot-a-drill-down",
    "troubleshoot-following-a-call",
    "troubleshoot-rollups",
    "troubleshoot-the-center",
    "upgrade-a-center-that-stored-in-clear",
    "upgrade-a-center-to-compressed-history-files",
    "verify-a-drill-down",
    "verify-the-center",
    "verify-the-history-store",
    "verify-the-legs",
    "verify-the-rollups-arrive",
    "watch-the-center",
    "what-a-drill-down-covers-and-what-it-does-not",
    "what-a-member-shows-about-its-reporting",
    "what-following-a-call-covers-and-what-it-does-not",
    "what-rollups-cover-and-what-they-do-not",
    "what-the-center-answers-while-it-starts",
    "what-waits-during-a-filing",
];

/// The anchors of the sections about sipnab itself that left
/// `docs/troubleshooting.md` for `docs/troubleshoot-sipnab.md`.
const TROUBLE_MOVED: [&str; 29] = [
    "--export-vcon-says-the-call-id-is-not-there",
    "a-client-the-listener-turns-away",
    "a-fifo-keylog-and-capture-appears-to-hang",
    "a-hep-collector-that-receives-nothing",
    "a-key-file-sipnab-cannot-read",
    "a-live-capture-that-sees-nothing",
    "a-long-run-that-fills-the-disk-or-the-memory",
    "a-run-that-ignores-sigterm-while-it-waits-for-input",
    "a-service-that-does-not-start",
    "a-setting-that-has-no-effect",
    "a-terminal-interface-that-outlives-its-terminal",
    "a-tls-handshake-that-fails",
    "a-vcon-export-that-fails",
    "an-archive-of-captures",
    "an-output-file-sipnab-cannot-create",
    "ecapture-refuses-to-start-in--m-pcap-mode",
    "ecapture-refuses-to-start-in-m-pcap-mode",
    "encrypted-sip-that-does-not-decrypt",
    "export-vcon-says-the-call-id-is-not-there",
    "keys-arrived-and-there-are-still-no-calls",
    "keys-loaded-at-first-then-stopped",
    "live-capture-says-permission-denied",
    "no-tls-decryption-active-line-at-all",
    "requests-missing-replies-present",
    "send-us-a-crash-report",
    "sipnab-refuses---export-vcon",
    "sipnab-refuses-export-vcon",
    "the-container-came-out-with-no-audio-in-it",
    "what-the-report-records-and-how-we-read-it",
];

/// Links to a section that moved stand in other people's pages and in old
/// releases' messages. An anchor never reaches the server, so no redirect
/// helps: each stays on the old page, on the link to its new place.
#[test]
fn an_old_anchor_leads_to_the_section_that_moved() -> Result<(), TestError> {
    let link = regex::Regex::new(
        r#"((?:<a id="[^"]+"></a>)+)\[(?:[^\[\]]|\[[^\]]*\])*\]\((?:@/docs/)?([a-z0-9-]+\.md)#([^)]+)\)"#,
    )?;
    let id = regex::Regex::new(r#"<a id="([^"]+)"></a>"#)?;
    for (dir, name, moved) in [
        ("docs", "vcon.md", &VCON_MOVED[..]),
        ("website/content/docs", "vcon.md", &VCON_MOVED[..]),
        ("docs", "examples.md", &RECIPES_MOVED[..]),
        ("website/content/docs", "cookbook.md", &RECIPES_MOVED[..]),
        ("docs", "cli-reference.md", &CLI_MOVED[..]),
        ("website/content/docs", "cli.md", &CLI_MOVED[..]),
        ("docs", "rest-api.md", &API_MOVED[..]),
        ("website/content/docs", "api.md", &API_MOVED[..]),
        ("docs", "fleet.md", &FLEET_MOVED[..]),
        ("website/content/docs", "fleet.md", &FLEET_MOVED[..]),
        ("docs", "troubleshooting.md", &TROUBLE_MOVED[..]),
        (
            "website/content/docs",
            "troubleshooting.md",
            &TROUBLE_MOVED[..],
        ),
    ] {
        let page = read(format!("{dir}/{name}"))?;
        let mut kept = BTreeSet::new();
        for row in link.captures_iter(&page) {
            let target = Path::new(dir).join(&row[2]);
            assert!(
                anchor_candidates(&target)?.contains(&row[3]),
                "{dir}/{name} sends a reader to {}#{}, which is not there",
                target.display(),
                &row[3]
            );
            kept.extend(id.captures_iter(&row[1]).map(|c| c[1].to_string()));
        }
        for old in moved {
            assert!(kept.contains(*old), "{dir}/{name} lost the anchor #{old}");
        }
    }
    Ok(())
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
/// Extracted so the floor `MIN_WIKI_LINKS` can be read as a claim about
/// something, rather than as whatever an inline filter admits. Two tests drive
/// it directly.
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

/// **First of two tests** for the wiki-link floor.
///
/// A floor means nothing without the rule that produced the count. This drives
/// that rule in both directions, so a change to the filter that widened or
/// narrowed what is counted fails here.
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

/// **Second of two.** The walk the floor counts over found a real tree.
///
/// `MIN_WIKI_LINKS` fails when the regex stops matching. It fails the same way
/// when the file walk returns nothing, and this test names that case: a walk
/// over zero files is a gate that has stopped running.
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
            "the walk did not reach {expected}, one of the pages the wiki docs \
              must include"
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
            // floor's number is a count OF, and is driven directly by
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
    // A floor at about 90% of the count when set, not a pin: an extractor that
    // stops matching falls below it, and documentation edits above it need no
    // change here.
    const MIN_WIKI_LINKS: usize = 2510;
    assert!(
        seen >= MIN_WIKI_LINKS,
        "extractor found {seen} wiki links, under the floor of {MIN_WIKI_LINKS}: \
         the regex stopped matching and the anchor checks above it narrowed."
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
    /// A floor at about 90% of the count when set, for the same reason as
    /// `MIN_WIKI_LINKS`.
    const MIN_COMMUNITY_LINKS: usize = 160;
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
    assert!(
        seen >= MIN_COMMUNITY_LINKS,
        "extractor found {seen} root community links, under the floor of \
         {MIN_COMMUNITY_LINKS}: the regex stopped matching and this gate narrowed."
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

/// The `_index.md` audience paths resolve.
///
/// The task cards above are one axis over the docs ("what do I need to do");
/// `[[extra.audiences]]` is the other ("who am I"). Both are literal
/// `/docs/NAME/` strings in TOML frontmatter, so both bypass Zola's `@/docs`
/// resolution and neither can be caught by the site build — a renamed page
/// leaves the route pointing at a 404 that renders perfectly.
///
/// Two things are checked, and the second one is the reason this is a test
/// rather than a glance:
///
///   1. every `href` resolves to a `website/content/docs/NAME.md`, and an
///      `#anchor` on it slugifies from a real heading in that page;
///   2. the number of hrefs this gate PARSED equals the number of step
///      entries written, asserted as an equality rather than a floor. A floor
///      passes when the href shape changes and the regex quietly matches
///      nothing, which is exactly how the task-card gate above shipped a card
///      pointing at a page that did not exist.
#[test]
fn index_audience_paths_point_at_existing_pages() -> Result<(), TestError> {
    let text = read("website/content/docs/_index.md")?;
    let mut parts = text.split("+++");
    parts.next();
    let front = parts
        .next()
        .ok_or("website/content/docs/_index.md has no `+++` frontmatter")?;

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
    }

    assert_eq!(
        seen, entries,
        "{entries} audience step(s) in website/content/docs/_index.md but {seen} \
         href(s) parsed — a step's href is not in the `/docs/NAME/` or \
         `/docs/NAME/#anchor` form this gate reads, so it would ship unchecked. \
         Fix the href, or widen the regex here to cover the new form"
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
    // The page writes path params as `:call_id`, so each endpoint owns a
    // distinct anchor that survives reordering. Collisions are caught
    // repo-wide by no_page_mints_a_positional_anchor; this pins the three
    // endpoints an operator is most likely to bookmark, and the absence of
    // the specific suffix that used to appear.
    let anchors = anchor_candidates(Path::new("website/content/docs/api-routes-calls.md"))?;
    for expected in [
        "get-v1-dialogs",
        "get-v1-dialogs-call-id",
        "get-v1-dialogs-call-id-report",
    ] {
        assert!(
            anchors.contains(expected),
            "api-routes-calls.md no longer anchors {expected}: {anchors:?}"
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
    /// A floor at about 90% of the count when set, for the same reason as
    /// `MIN_WIKI_LINKS`.
    const MIN_DOCS_PAGES: usize = 100;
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
    assert!(
        checked >= MIN_DOCS_PAGES,
        "docs-page walk saw {checked} pages, under the floor of {MIN_DOCS_PAGES}: \
         the walk stopped reading part of docs/ and every reachability \
         assertion above it narrowed."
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
        out.extend(kept_ids(rel)?);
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
