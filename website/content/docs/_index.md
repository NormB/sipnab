+++
title = "Documentation"
# The one page in this tree whose description is hand-written rather than
# generated: `_index.md` is not in `scripts/build-site-pages.py`'s PAGES
# list, so nothing else supplies one. Without it, `page.html` and
# `section.html` fall back to `config.description` and this page ships the
# site-wide blurb as its own `<meta name="description">` and `og:description`
# -- a duplicate a search engine collapses rather than a summary of what is
# on it. `every_docs_page_carries_its_own_meta_description` in
# tests/site_journey_test.rs fails if it is removed.
description = "Choose what you want to do, or open a subject in the index of all pages."
sort_by = "weight"
template = "section.html"
page_template = "page.html"

[extra]
# The index of all pages by subject, from `[[extra.docs_nav]]` in
# website/config.toml, in place of the flat list that other sections get.
index_by_group = true

# Task cards rendered by section.html above the reference index: intent-titled
# entry points for people who arrive with a problem, not a topic.
#
# An href carries an anchor unless the whole target page answers the card.
# `index_links_land_where_the_task_they_promise_is_answered` holds this block
# and the audience steps below to that rule, because resolving is a different
# question from delivering: a card that drops the reader above the section they
# asked for looks correct to every gate that only follows the link.
tasks = [
  { title = "Get started with a sample capture", what = "From the download to the reason why a call failed", href = "/docs/get-started/" },
  { title = "Analyze a pcap file", what = "Which calls are in it, and which ones failed", href = "/docs/recipes-calls/#triage-a-pcap-fast" },
  { title = "Capture live SIP traffic", what = "Watch the calls on a network interface", href = "/docs/recipes-capture/#live-capture-narrow-to-a-single-user" },
  { title = "Diagnose one-way audio", what = "One side hears nothing: find out why", href = "/docs/troubleshooting/#one-way-audio" },
  { title = "Find failed calls", what = "Each failed call, with its response code", href = "/docs/troubleshooting/#failed-calls" },
  { title = "Set up a HEP capture server", what = "Your SIP servers send copies of their messages to one sipnab", href = "/docs/recipes-collect/#wire-hep-from-your-sip-stack-to-a-central-sipnab" },
  { title = "Decrypt TLS / SRTP", what = "Read encrypted calls, with the keys of the session", href = "/docs/recipes-tls/#decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server-key-log-file-sslkeylogfile" },
  { title = "Detect scanners & fraud", what = "Find who attacks your SIP server, and block it", href = "/docs/recipes-security/#detect-sip-scanners-and-auto-block-via-fail2ban" },
  { title = "Drive sipnab from an AI agent", what = "Let an agent ask about a capture, over MCP", href = "/docs/mcp/" },
]

# Audience paths rendered by section.html underneath the task cards. The cards
# above are the TASK axis -- "what do I need to do right now". This is the
# AUDIENCE axis over the SAME pages: a reader who knows which job they hold,
# but not which of thirty-odd reference pages is theirs, gets an ordered route
# through the ones that are.
#
# Nothing here is a new page, deliberately. Every href points at a page that
# already exists, so the grouping costs one array and no registrations.
# `index_audience_paths_point_at_existing_pages` resolves each href.

[[extra.audiences]]
role = "VoIP engineers"
goal = "Work a ticket: a call that will not set up, audio only one way, a codec or NAT problem."
steps = [
  { title = "Get started with a sample capture", href = "/docs/get-started/" },
  { title = "Open a capture in the TUI", href = "/docs/tui/" },
  { title = "Follow the recipe for your symptom", href = "/docs/cookbook/" },
  { title = "Chase one-way audio to its cause", href = "/docs/troubleshooting/#one-way-audio" },
  { title = "Read what a MOS score is worth", href = "/docs/mos-and-codecs/" },
]

[[extra.audiences]]
role = "SRE and on-call teams"
goal = "Get an answer out of a capture at 3 AM, or let a script check one."
steps = [
  { title = "Get started with a sample capture", href = "/docs/get-started/" },
  { title = "Run it headless", href = "/docs/cli/#mode" },
  { title = "Narrow the capture with the filter DSL", href = "/docs/filter-dsl/" },
  { title = "Pipe the output into your tooling", href = "/docs/output-formats/" },
  { title = "Scrape the metrics endpoint", href = "/docs/metrics/" },
  { title = "Stop a busy capture dropping packets", href = "/docs/tuning-capture/" },
  { title = "Let an agent read the capture for you", href = "/docs/mcp/" },
]

[[extra.audiences]]
role = "Security teams"
goal = "Audit SIP-facing infrastructure for scanners, registration floods, toll fraud, and leaked credentials."
steps = [
  { title = "Get started with a sample capture", href = "/docs/get-started/" },
  { title = "Turn on the detectors", href = "/docs/cli/#security" },
  { title = "Read signaling that is encrypted", href = "/docs/tls-capture/" },
  { title = "Lint a capture for conformance", href = "/docs/sip-lint-rules/#fail-a-ci-job-on-a-non-conformant-capture" },
  { title = "Ban a source with fail2ban", href = "/docs/integrations/#block-scanners-with-fail2ban" },
  { title = "Write a detection of your own", href = "/docs/plugins/" },
]
+++

## What is sipnab?

<a id="what-it-does"></a><a id="who-it-is-for"></a>

sipnab reads phone calls that go over an IP network. It takes them from a live network
interface or from a capture file, and shows for each call what happened: who called, what
the server answered, and how the audio was.

Two protocols carry such a call. **SIP** sets the call up and ends it. **RTP** carries the
sound. sipnab puts the packets of both together, call by call.

It is one program without a database. You can use it as a full-screen view in the
terminal, as a command that prints text or JSON, as a REST API, and as a server for an AI
agent. [Features](/features/) lists what it can do. The [Glossary](/docs/glossary/) explains the
words.

## Quick start

These use a small sample file with five calls:

```bash
# Run all of these, in order.
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap
sipnab -I sip-problem-call.pcap
```

This opens the full-screen view with the list of the calls. Press `Enter` on a call to see its
messages, and `q` to leave. The same list as text:

```bash
sipnab -N -q -I sip-problem-call.pcap --report --no-cli-print
```

Only the calls that went wrong, as one JSON object for each message:

```bash
sipnab -N -q -I sip-problem-call.pcap --problems --json
```

<a id="where-to-go-next"></a>

[Getting started](/docs/get-started/) explains the output, from the installation on.

## What is in your build

Not every build of sipnab can do everything. `sipnab --version` lists what yours can do.

| Build | Included |
|---|---|
| Official Linux (glibc) and macOS releases | Everything: TUI, TLS/SRTP decryption, HEP, REST API, MCP (stdio + HTTP), Prometheus metrics, audio playback |
| Static musl binaries | The same, **minus** audio playback (`audio`), vCon export and forwarding (`vcon`), Ogg Opus recordings (`opus`), WASM plugins (`plugins`) and the fleet history store (`fleet-store`). WAV export stays. For vCon, use the glibc tarball or a `-noaudio` package |
| The `-noaudio` `.deb` / `.rpm` | The same, **minus** audio playback (`audio`), Ogg Opus recordings (`opus`), WASM plugins (`plugins`) and the fleet history store (`fleet-store`). WAV export and vCon export stay; vCon recordings are WAV |
| `cargo build` from source with no flags | TUI, audio, and metrics only — **no** TLS decryption, HEP, REST API, or MCP. Use `--features full` for everything |
| Any build, plus `--features plugins` | WASM plugin host (`--plugin`). Off by default so a stock binary carries no interpreter — see [WASM plugins](/docs/plugins/) |
| A build with `--features bpf`, on a BTF kernel | eBPF TLS capture, which reads plaintext with no key and no certificate — see the [uprobe walkthrough](/docs/uprobe-walkthrough/) |
