#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""Mirror hand-written operator docs from `docs/` into the Zola site.

`docs/` is the single source of truth. The cookbook used to exist twice, by
hand: a 740-line site page and a 122-line `docs/examples.md`, sharing two of
their 36 commands. The wiki renders from `docs/`, so wiki readers were getting
roughly a third of the recipes — not as a stated subset, but as a page that
looked complete.

The transform is the same shape as `build-site-internals.py` and deliberately
imports that script's `DOCS_TO_SITE` map rather than restating it. Two copies
of one mapping is how the cookbook drifted in the first place, and this repo
has already deleted one duplicated rule for the same reason (see the removed
step 5c in `.githooks/pre-commit`).

Every page here had the same defect: two hand-maintained copies that drifted.
Add a page by registering it in PAGES — never by copying this file.

Run from the repo root:  python3 scripts/build-site-pages.py [PAGES_DIR [STATIC_DIR]]
Default PAGES_DIR is `website/content/docs`, default STATIC_DIR
`website/static`. `--help` prints the usage.
"""

from __future__ import annotations

import argparse
import importlib.util
import posixpath
import re
import sys
import tomllib
from pathlib import Path

# The generators are also loaded by tests via importlib, which does not put
# their directory on sys.path -- so add it explicitly rather than relying on
# being run as a script.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lib_markdown import code_link_re, sub_outside_code  # noqa: E402

# (docs source, site filename, expected H1, title, weight, description)
PAGES: list[tuple[str, str, str, str, int, str]] = [
    (
        "docs/library.md", "library.md", "Using sipnab as a library",
        "Use sipnab as a Rust library", 70,
        "Use the Rust parser and analysis types from an external application.",
    ),
    (
        "docs/client-examples.md", "examples.md", "Runnable client examples",
        "Run the example Python clients", 71,
        "Run Python clients for correlation, MCP queries and vCon inspection, with local regression tests.",
    ),
    (
        "docs/examples.md",
        # URL deliberately unchanged. `/docs/cookbook/` is linked from 51
        # places that were just repaired, and from the wiki; renaming it to
        # match the title would break every one of them to fix a word.
        "cookbook.md",
        "Recipes for common tasks",
        "Recipes for common tasks",
        2,
        "Find the recipe for your question about calls: failed calls, audio, "
        "live capture, encrypted traffic, HEP, fraud, reports and AI agents.",
    ),
    (
        "docs/recipes-calls.md",
        "recipes-calls.md",
        "Recipes for calls that went wrong",
        "Recipes for calls that went wrong",
        104,
        "Find failed calls and their reasons, filter a capture, search it "
        "for a string, read the gaps between messages, and compare one call "
        "at two nodes.",
    ),
    (
        "docs/recipes-audio.md",
        "recipes-audio.md",
        "Recipes for audio and quality",
        "Recipes for audio and quality",
        105,
        "Diagnose one-way audio, loss, jitter, codec mismatches, NAT and "
        "DTMF, set your own quality thresholds, and export or play the "
        "audio of a call.",
    ),
    (
        "docs/recipes-capture.md",
        "recipes-capture.md",
        "Recipes for live and large captures",
        "Recipes for live and large captures",
        106,
        "Start a live capture, run it without root or as a service, limit "
        "its memory and disk use, and read large, rotated or tunneled "
        "captures.",
    ),
    (
        "docs/recipes-tls.md",
        "recipes-tls.md",
        "Recipes for encrypted traffic",
        "Recipes for encrypted traffic",
        107,
        "Decrypt SIP over TLS and SRTP with a key log file or a private "
        "key, or read it on the SIP host without any key.",
    ),
    (
        "docs/recipes-collect.md",
        "recipes-collect.md",
        "Recipes for HEP, relays and metrics",
        "Recipes for HEP, relays and metrics",
        108,
        "Collect HEP from SIP servers, forward it, ask a media relay about "
        "loss and open sessions, and graph call rates with Prometheus.",
    ),
    (
        "docs/recipes-security.md",
        "recipes-security.md",
        "Recipes for abuse and fraud",
        "Recipes for abuse and fraud",
        109,
        "Detect SIP scanners, REGISTER floods, toll fraud and weak "
        "passwords, check STIR/SHAKEN tokens, and block a source with "
        "fail2ban.",
    ),
    (
        "docs/recipes-share.md",
        "recipes-share.md",
        "Recipes for sharing evidence",
        "Recipes for sharing evidence",
        110,
        "Write call reports, check a capture against the RFCs, cut out one "
        "customer's calls, open them in Wireshark, and export calls as "
        "vCons.",
    ),
    (
        "docs/recipes-agents.md",
        "recipes-agents.md",
        "Recipes for AI agents",
        "Recipes for AI agents",
        111,
        "Connect an AI agent to sipnab over MCP, on this machine or "
        "another, and get counts, MOS facts and vCons from it.",
    ),
    (
        "docs/prometheus-metrics.md",
        "metrics.md",
        "Prometheus metrics",
        "Scrape Prometheus metrics",
        # Any weight no other page uses: weight only has to be UNIQUE
        # (`docs_page_weights_are_unique_and_descriptions_present`). Sidebar
        # order comes from the explicit path lists in the nav_group macros,
        # where this sits between the REST API and
        # Integrations -- next to HEP, because both are how sipnab plugs into a
        # monitoring estate, while staying separate pages because one carries
        # SIP and the other carries numbers.
        36,
        "Every metric family sipnab emits, what each one means, which are "
        "counters and which are gauges, and the scrape config. Split out of "
        "the REST API page, which a scrape target's reader never needs.",
    ),
    (
        "docs/rest-api.md",
        "api.md",
        "REST API",
        # Title and weight are the site's originals: they set the sidebar
        # label and its position, so changing them here silently reorders the
        # docs nav. The description is deliberately not the original — the
        # page now covers far more than "REST API endpoints" and that string is
        # what search results and cards show.
        #
        # No longer "REST API & Metrics". Prometheus got its own page, so a
        # label and description promising metrics here sent a reader looking
        # for them to the wrong page, and competed with the Prometheus Metrics
        # entry directly below in the same nav group. The `/metrics` endpoint
        # is still documented here because the `api` feature is what serves it;
        # what the metric NAMES mean lives on the metrics page.
        "Query the REST API",
        11,
        "Read calls, audio quality and counts from a script: start the "
        "API, send a first request, and find the route that answers "
        "your question.",
    ),
    (
        "docs/api-routes-calls.md",
        "api-routes-calls.md",
        "API routes for calls and streams",
        "Look up the API routes for calls",
        114,
        "Every REST API route that returns calls, audio streams or "
        "audio: what it takes, what it answers, and a command to try.",
    ),
    (
        "docs/api-routes-counts.md",
        "api-routes-counts.md",
        "API routes for counts and findings",
        "Look up the API routes for counts",
        115,
        "Every REST API route that returns totals, rates, rankings or "
        "findings: what it takes, what it answers, and a command to "
        "try.",
    ),
    (
        "docs/api-routes-server.md",
        "api-routes-server.md",
        "API routes for the server, vCons and other systems",
        "Look up the API routes for the server",
        116,
        "Every REST API route about sipnab itself, stored vCons, the "
        "media relay and blocked addresses, with a command to try.",
    ),
    (
        "docs/web-console.md",
        "web-console.md",
        "Open the web console",
        "Open the web console",
        117,
        "See the calls that sipnab holds in a browser: start the "
        "console, open it, and what to do when it does not work.",
    ),
    (
        "docs/mcp.md",
        "mcp.md",
        # Source H1 is "MCP server"; the site's title (and sidebar label and
        # weight) are the originals — changing them here silently relabels and
        # reorders the docs nav.
        "MCP server",
        "Connect an AI agent (MCP)",
        14,
        "Drive sipnab from an AI agent over the Model Context Protocol: what "
        "it is, a first working example, and where to go for deployment, the "
        "tool reference, and the protocol contract.",
    ),
    # The remaining ten operator pages, merged and registered together. Each
    # was two hand-maintained copies holding content the other did not, which
    # is worse than a stale page: the wiki renders from docs/, so a reader got
    # the thinner side presented as the whole thing. filter-dsl was the sharpest
    # case — fourteen operational recipes existed only on the site.
    #
    # Every title and weight below is the value the site page already carried.
    # They set the sidebar label and its order, so changing one here silently
    # relabels or reorders the docs nav.
    (
        "docs/install.md",
        "install.md",
        "Installing sipnab",
        "Install sipnab",
        1,
        "Install sipnab from a pre-built binary, a package, Homebrew or cargo, "
        "then check the download is genuine.",
    ),
    (
        "docs/rtpengine.md",
        "rtpengine.md",
        "Attribute media on an rtpengine relay",
        "Name calls on an rtpengine relay",
        32,
        "Media captured on a standalone rtpengine relay comes back orphaned "
        "because a relay carries no SIP. Read rtpengine's own control plane "
        "to name the calls, with no change to an existing Homer pipeline.",
    ),
    (
        "docs/troubleshooting.md",
        "troubleshooting.md",
        "Troubleshooting",
        "Troubleshoot a call",
        3,
        "Start from what the caller reports, find the matching section, and run "
        "the commands it gives, in order.",
    ),
    (
        "docs/troubleshoot-sipnab.md",
        "troubleshoot-sipnab.md",
        "Fix a problem with sipnab",
        "Fix a problem with sipnab",
        124,
        "When sipnab itself is the problem: it shows no calls, does not start, "
        "refuses a client or a file, or stops. Find what you see, and what to do.",
    ),
    (
        "docs/call-quality.md",
        "call-quality.md",
        "Measure call quality",
        "Measure call quality",
        69,
        "Read each stream's MOS, R-factor, jitter and loss, see when in the "
        "call they changed, read what the far end reported over RTCP, and set "
        "the thresholds and alerts that act on them.",
    ),
    (
        "docs/tui-walkthrough.md",
        "tui.md",
        "Walk through the terminal UI",
        "Walk through the terminal UI",
        4,
        "Your first analysis in the interactive TUI, step by step: open a "
        "capture, read the ladder, measure a delay, and inspect RTP.",
    ),
    (
        "docs/keybindings.md",
        "keybindings.md",
        "Keybindings",
        "Look up a key binding",
        5,
        "Complete TUI keyboard shortcut reference for all views.",
    ),
    (
        "docs/theme-guide.md",
        "theme.md",
        "Theme customization guide",
        "Change the terminal UI colors",
        6,
        "Customize sipnab's TUI colors with 11 semantic color slots and "
        "preset themes.",
    ),
    (
        "docs/cli-reference.md",
        "cli.md",
        "CLI reference",
        "Look up a command-line flag",
        7,
        "Look up what an option does, what value it takes and what it does "
        "without one.",
    ),
    (
        "docs/cli-examples.md",
        "cli-examples.md",
        "Command-line examples",
        "Copy a command-line example",
        112,
        "Commands to copy for common jobs, and each option that answers a "
        "question about a capture, with the output it prints.",
    ),
    (
        "docs/cli-commands.md",
        "cli-commands.md",
        "Commands: fleet, cert and g729",
        "Look up the fleet, cert and g729 commands",
        113,
        "What sipnab fleet, sipnab cert and sipnab g729 do, the options each "
        "one takes, and what its exit code means.",
    ),
    (
        "docs/errors.md",
        "errors.md",
        "Error messages",
        "Look up an error message",
        # 82 was the next free weight on the SITE side.
        82,
        "The messages sipnab prints when it refuses a run, stops, or warns at "
        "startup, with what each means and what to do.",
    ),
    (
        "docs/capture-queries.md",
        "capture-queries.md",
        "Answer questions about a capture",
        "Answer questions about a capture",
        # 93: a free site weight, clear of the 83-92 the other doc pages
        # added in the same week may take.
        93,
        "Count calls by code, user or codec, read carrier metrics, rank "
        "talkers, chart calls over time, compare calls and captures, and "
        "find the file that holds a call.",
    ),
    (
        "docs/follow-a-call.md",
        "follow-a-call.md",
        "Follow one call across its legs",
        "Follow one call across its legs",
        # 94: a free site weight, clear of the 83-92 the other doc pages
        # added in the same week may take.
        94,
        "List the other legs of a call through a B2BUA, SBC or PBX, read how "
        "sipnab tied each one, and make the tie an exact match.",
    ),
    (
        "docs/expectations.md",
        "expectations.md",
        "Fail a build on what a capture shows",
        "Fail a build on what a capture shows",
        # 95: a free site weight, clear of the 83-92 the other doc pages
        # added in the same week may take.
        95,
        "Write an expectation suite for a capture and fail a CI step when "
        "the calls, the answer rate, the conformance or the audio miss it.",
    ),
    (
        "docs/filter-dsl.md",
        "filter-dsl.md",
        # Source H1 is "Filter DSL reference"; the sidebar label is the
        # shorter site original.
        "Filter DSL reference",
        "Filter calls and streams",
        8,
        "Declarative filter language for matching SIP dialogs and RTP "
        "streams.",
    ),
    (
        "docs/sip-header-fields.md",
        "sip-header-fields.md",
        "SIP header fields",
        "Look up a SIP header field",
        22,
        "Every SIP header field in the IANA registry, its compact form, and the "
        "RFC that defines it.",
    ),
    (
        "docs/sip-methods.md",
        "sip-methods.md",
        "SIP request methods",
        "Look up a SIP method",
        21,
        "Every SIP method in the IANA registry, the RFC section defining it, and "
        "which dialog state machine sipnab runs it through.",
    ),
    (
        "docs/sip-parameters.md",
        "sip-parameters.md",
        "SIP parameters",
        "Look up a SIP parameter",
        23,
        "Every SIP URI parameter, header-field parameter and option tag in the "
        "IANA registry, with the RFC that defines it.",
    ),
    (
        "docs/mos-and-codecs.md",
        "mos-and-codecs.md",
        "MOS and codecs",
        "Understand MOS and codecs",
        24,
        "Where the quality score comes from, which codecs have a published "
        "impairment factor behind it, and which report a placeholder.",
    ),
    (
        "docs/sip-response-codes.md",
        "sip-response-codes.md",
        "SIP response codes",
        "Look up a SIP response code",
        20,
        "Every SIP response code in the IANA registry, the RFC section that "
        "defines it, and whether it means the call failed.",
    ),
    (
        "docs/output-formats.md",
        "output-formats.md",
        "Output formats",
        "Choose an output format",
        9,
        "Machine-readable output: NDJSON, summary reports, dialog/stream "
        "JSON, and pcap/pcapng.",
    ),
    (
        "docs/stability.md",
        "stability.md",
        "Check what a release keeps compatible",
        "Check what a release keeps compatible",
        # A weight no other page uses (see the tuning-capture entry).
        96,
        "Which changes to the REST API and the JSON report schemas break a "
        "program, and how to compare two releases with "
        "scripts/contract-diff.py.",
    ),
    (
        "docs/config-reference.md",
        "config.md",
        "Config reference",
        "Configure sipnab",
        10,
        "TOML configuration file format and all configurable sections.",
    ),
    (
        "docs/uprobe-walkthrough.md",
        "uprobe-walkthrough.md",
        "Reading SIP over TLS without keys — step by step",
        "Read TLS without keys (eBPF)",
        28,
        "What uprobe and eBPF capture is and is NOT, its security "
        "implications, whether your kernel supports it at all, and how to "
        "run both backends step by step.",
    ),
    (
        "docs/mcp-deploy.md",
        "mcp-deploy.md",
        "Connect an AI agent to sipnab",
        "Deploy the MCP server",
        15,
        "Step-by-step MCP deployment scenarios: same-box stdio, remote "
        "production servers over SSH or HTTP, HEP capture hosts, TLS "
        "endpoints, fleets, and headless automation.",
    ),
    (
        "docs/mcp-estate.md",
        "mcp-estate.md",
        "Run MCP across an estate, not one box",
        "Use MCP across many servers",
        16,
        "Several SIP servers feeding one capture host, reaching sipnab from "
        "outside the network, one agent holding many capture hosts, and "
        "following one call across an SBC, a proxy and a PBX.",
    ),
    (
        "docs/fleet.md",
        "fleet.md",
        "Manage many sipnab instances",
        "Manage many sipnab instances",
        # 66: the first weight free on the SITE side, which
        # `docs_page_weights_are_unique_and_descriptions_present` reads.
        66,
        "See which version and which settings each of your sipnab "
        "instances runs, and which ones are down, with one command.",
    ),
    (
        "docs/fleet-center.md",
        "fleet-center.md",
        "Run a fleet center",
        "Run a fleet center",
        118,
        "Let many sipnab instances report to one center: try it on one "
        "machine, set it up for real, run it as a service, and watch "
        "it.",
    ),
    (
        "docs/fleet-members.md",
        "fleet-members.md",
        "Manage the members of a fleet",
        "Manage the members of a fleet",
        119,
        "Renew or revoke the token of a fleet member, limit what a "
        "reader sees, and check that a member's reports arrive.",
    ),
    (
        "docs/fleet-calls.md",
        "fleet-calls.md",
        "Find a call across a fleet",
        "Find a call across a fleet",
        120,
        "Send failed calls to a fleet center, find the other half of a "
        "call on another member, and ask the members for any call.",
    ),
    (
        "docs/fleet-traffic.md",
        "fleet-traffic.md",
        "Watch the traffic of a fleet",
        "Watch the traffic of a fleet",
        121,
        "Answer rate, setup time and audio quality of all your sipnab "
        "instances in one table, and an alert when one gets worse.",
    ),
    (
        "docs/fleet-history.md",
        "fleet-history.md",
        "Keep the history of a fleet",
        "Keep the history of a fleet",
        122,
        "What a fleet center keeps, for how long, how to ask for last "
        "week's calls and heartbeats, and what is on its disk.",
    ),
    (
        "docs/fleet-store.md",
        "fleet-store.md",
        "Encrypt, check and upgrade a fleet center",
        "Encrypt, check and upgrade a fleet center",
        123,
        "Back up and replace the key of a fleet center, check its files "
        "after a restore, upgrade it, and go back.",
    ),
    (
        "docs/mcp-tools.md",
        "mcp-tools.md",
        "MCP tool reference",
        "Look up an MCP tool",
        17,
        "The MCP tool bundles, every tool by name with the page that "
        "documents it, and the rules every tool follows.",
    ),
    # One page per built-in MCP tool bundle (src/mcp_profile.rs BUNDLES).
    # `mcp_tool_bundle_pages_test` holds each page to the tools its bundle
    # holds. 72-81 were the next free weights on the SITE side.
    (
        "docs/mcp-tools-core.md",
        "mcp-tools-core.md",
        "MCP tool reference: core bundle",
        "Look up a tool in the MCP core bundle",
        72,
        "The MCP tools in the core bundle. The smallest set that answers "
        "what happened on one call, and whether the fault was in signaling "
        "or media, from listing the calls to the bytes that prove it.",
    ),
    (
        "docs/mcp-tools-signaling.md",
        "mcp-tools-signaling.md",
        "MCP tool reference: signaling bundle",
        "Look up a tool in the MCP signaling bundle",
        73,
        "The MCP tools in the signaling bundle. Follow-up questions about "
        "SIP signaling: single messages, call flows, SDP negotiation, "
        "related call legs, RFC conformance, time windows, and reproducing "
        "a call.",
    ),
    (
        "docs/mcp-tools-captures.md",
        "mcp-tools-captures.md",
        "MCP tool reference: captures bundle",
        "Look up a tool in the MCP captures bundle",
        74,
        "The MCP tools in the captures bundle. Capture files in the file "
        "root: listing, searching, comparing, opening and exporting them, "
        "and the evidence that ties a finding to captured bytes.",
    ),
    (
        "docs/mcp-tools-security.md",
        "mcp-tools-security.md",
        "MCP tool reference: security bundle",
        "Look up a tool in the MCP security bundle",
        75,
        "The MCP tools in the security bundle. Who sent what: scanner and "
        "fraud findings, the busiest sources, one endpoint's activity, "
        "registration problems, pass/fail expectations, and fail2ban rules.",
    ),
    (
        "docs/mcp-tools-media.md",
        "mcp-tools-media.md",
        "MCP tool reference: media bundle",
        "Look up a tool in the MCP media bundle",
        76,
        "The MCP tools in the media bundle. Where a call's media endpoints "
        "came from, why a stream has no dialog, the facts under a quality "
        "score, and audio export.",
    ),
    (
        "docs/mcp-tools-relay.md",
        "mcp-tools-relay.md",
        "MCP tool reference: relay bundle",
        "Look up a tool in the MCP relay bundle",
        77,
        "The MCP tools in the relay bundle. Questions put to the configured "
        "media relay, and decoding the relay control messages sipnab "
        "captured.",
    ),
    (
        "docs/mcp-tools-tfps.md",
        "mcp-tools-tfps.md",
        "MCP tool reference: tfps bundle",
        "Look up a tool in the MCP tfps bundle",
        78,
        "The MCP tools in the tfps bundle. The toll-fraud prevention peer "
        "(TFPS): what it blocks and logs, and the operator's ban, unban and "
        "revert actions.",
    ),
    (
        "docs/mcp-tools-server.md",
        "mcp-tools-server.md",
        "MCP tool reference: server bundle",
        "Look up a tool in the MCP server bundle",
        79,
        "The MCP tools in the server bundle. The sipnab process and its "
        "capture path: capture health, HEP senders, resource use, build "
        "capabilities, and shutdown.",
    ),
    (
        "docs/mcp-tools-vcon.md",
        "mcp-tools-vcon.md",
        "MCP tool reference: vcon bundle",
        "Look up a tool in the MCP vcon bundle",
        80,
        "The MCP tools in the vcon bundle. vCon conversation containers, "
        "exported and validated, the vCon export spool's counts, and the "
        "SIPREC recording metadata a call carried.",
    ),
    (
        "docs/mcp-tools-tls.md",
        "mcp-tools-tls.md",
        "MCP tool reference: tls bundle",
        "Look up a tool in the MCP tls bundle",
        81,
        "The MCP tools in the tls bundle. Reading SIP inside TLS without "
        "keys through kernel uprobes, and which TLS libraries this host "
        "runs.",
    ),
    (
        "docs/mcp-protocol.md",
        "mcp-protocol.md",
        "MCP protocol",
        "Check the MCP protocol contract",
        18,
        "The MCP wire contract: security model, what the write verbs may do, "
        "untrusted capture text, the stdio invariant, and error semantics.",
    ),
    # Registered 2026-12-11 (SITE-MIRROR-SYNC-NOT-GATED). The site copy was
    # kept by hand beside docs/benchmarks.md, and the two copies differed in
    # their measured figures with no gate comparing them. Weight 19 is the
    # weight the hand-kept page had.
    (
        "docs/benchmarks.md",
        "benchmarks.md",
        "Benchmarks",
        "Check how fast sipnab is",
        19,
        "Measure sipnab's throughput and memory on your own capture, and compare "
        "with reference results: multi-core scaling and full SIP and RTP "
        "reconstruction at carrier scale.",
    ),
    # Registered when the conformance linter reached MCP. The page was in
    # build-wiki.py's PAGES and not this one, so `docs/mcp.md`'s link to it
    # rewrote to a GitHub blob URL: a site reader following the rule catalog
    # from the tool reference left the site. Weight 23 puts it after the other
    # reference pages (18-22) rather than reordering any of them.
    (
        "docs/sip-lint-rules.md",
        "sip-lint-rules.md",
        "SIP conformance rules",
        "Look up a SIP conformance rule",
        25,
        "Every rule the SIP conformance linter runs, the RFC section behind "
        "it, the severity and basis it reports under, and how to suppress it "
        "in CI.",
    ),
    # Registered with the page itself, for the reason the sip-lint-rules entry
    # above records: `docs/troubleshooting.md` sends a reader here three times
    # for the drop diagnosis, and troubleshooting IS mirrored. Registered in
    # build-wiki.py alone, all three of those rewrote to a GitHub blob URL, so
    # the site's own high-loss workflow ended by leaving the site.
    (
        "docs/tuning-capture.md",
        "tuning-capture.md",
        "Tuning capture on a busy server",
        "Stop a capture dropping packets",
        # A weight no other page uses:
        # `docs_page_weights_are_unique_and_descriptions_present` requires
        # every weight to be unique. Ordering in the sidebar comes from the
        # explicit path lists in the nav_group macros, not from this number.
        26,
        "Size the kernel capture ring, read the kernel and interface drop "
        "counters, tell the two apart, decide between the any device "
        "and a named interface, and drop whole dialogs by method at ingest.",
    ),
    # The least-privilege how-to (2026-11-03). Weight 85: it took 68 on its
    # branch while docs/relay-statistics.md took 68 on main; they met in the
    # 2026-11-04 merge train, where 83-85 were the next free weights.
    (
        "docs/least-privilege.md",
        "least-privilege.md",
        "Capture with the least privilege",
        "Capture with the least privilege",
        85,
        "Grant capture rights without root, let sipnab drop root and confine "
        "itself to a directory, and bound its files with Landlock and its "
        "system calls with seccomp.",
    ),
    # The HEP how-to (2026-11-03): both directions, the shared secret, TCP and
    # TLS, and a collector outage. Weight 83: it took 66 on its branch while
    # docs/fleet.md took 66 on main; see the least-privilege entry.
    (
        "docs/hep.md",
        "hep.md",
        "Collect and forward HEP",
        "Collect and forward HEP",
        83,
        "Receive HEP from OpenSIPS or Kamailio, require a shared secret, carry "
        "it over TCP or TLS, forward what sipnab captures to Homer, and read "
        "what a collector outage cost.",
    ),
    # The archives how-to (2026-11-03). Weight 84: it took 67 on its branch
    # while docs/run-as-a-service.md took 67 on main; see the least-privilege
    # entry.
    (
        "docs/archives.md",
        "archives.md",
        "Read captures from tar, ZIP and 7z archives",
        "Read captures from archives",
        84,
        "Read a compressed tar of captures or a password-protected ZIP or 7z "
        "where it is, give sipnab the password from a file, a password manager, a "
        "systemd credential or the terminal, and read what it skipped.",
    ),
    # Registered with the page itself, for the reason the two entries above
    # record. `docs/vcon.md` is the operator page for the vCon exporter and it
    # links `docs/internals/vcon.md`, `docs/library.md` and the three surface
    # reference pages; unregistered here it would exist only on the wiki, and
    # every generated page pointing at it would rewrite to a GitHub blob URL.
    # The harness page links `docs/vcon.md` and the three surface reference
    # pages, so it is registered here for the reason that entry records:
    # unregistered, every generated page pointing at it would rewrite to a
    # GitHub blob URL instead of a site link.
    (
        "docs/vcon-harness.md",
        "vcon-harness.md",
        "The vCon capture stack",
        "Build a vCon capture stack",
        # A weight free on the SITE side, which is where
        # `docs_page_weights_are_unique_and_descriptions_present` reads.
        38,
        "Build a two-point vCon capture stack (OpenSIPS, rtpengine, sipnab "
        "and a conserver), then operate it, verify a stored call carries its "
        "media, and recognize the failures that look like success.",
    ),
    (
        "docs/vcon.md",
        "vcon.md",
        "Export one observed call as a vCon",
        "Export a call as a vCon",
        # 37, the next free weight -- checked against the SITE pages
        # (`website/content/docs/*.md`), which is where the uniqueness gate
        # reads from. 29 was picked first by counting the `docs/` sources, and
        # `tls-capture.md` already held it on the site side.
        # `docs_page_weights_are_unique_and_descriptions_present` requires
        # uniqueness; sidebar order comes from the nav_group path lists, not
        # from this number.
        37,
        "Write one call as a vCon, a JSON file with who took part, when, and "
        "the audio, and check the file before another system reads it.",
    ),
    (
        "docs/vcon-read.md",
        "vcon-read.md",
        "Read a vCon that sipnab wrote",
        "Read a vCon that sipnab wrote",
        99,
        "What each part of a sipnab vCon means, shown on one example, what "
        "you may conclude from a container, and what sipnab never writes "
        "into one.",
    ),
    (
        "docs/vcon-rules.md",
        "vcon-rules.md",
        "Write vCons by rule",
        "Write vCons by rule",
        100,
        "Write a vCon for every call that matches a filter: the rule and "
        "its keys, Ogg Opus audio, calls through a PBX, transcripts, and "
        "calls in progress.",
    ),
    (
        "docs/vcon-sign-encrypt.md",
        "vcon-sign-encrypt.md",
        "Sign and encrypt vCons",
        "Sign and encrypt vCons",
        101,
        "Sign the vCons a rule writes, or encrypt them: which keys to "
        "choose, which signature algorithms count, and how to sign again "
        "for an archive.",
    ),
    (
        "docs/vcon-deliver.md",
        "vcon-deliver.md",
        "Deliver and fetch vCons",
        "Deliver and fetch vCons",
        102,
        "The rules of the vCon spool, sending it to one or two stores, "
        "registering lifecycle statements, and fetching containers and "
        "their audio back.",
    ),
    (
        "docs/vcon-analyze.md",
        "vcon-analyze.md",
        "Analyze stored vCons",
        "Analyze stored vCons",
        103,
        "Open a stored vCon as you open a capture: one container, a "
        "directory of them, and signed, encrypted or compressed ones.",
    ),
    (
        "docs/g729.md",
        "g729.md",
        "G.729 decoding",
        "Decode G.729 audio",
        # 65, the first weight free on the site side, which
        # `docs_page_weights_are_unique_and_descriptions_present` reads.
        65,
        "Install the G.729 codebook tables sipnab does not ship, on a host "
        "with internet access or without it, check the installed tables, and "
        "what a G.729 stream looks like in an export when they are missing.",
    ),
    (
        "docs/encapsulations.md",
        "encapsulations.md",
        "Encapsulations",
        "Read SIP inside tunnels",
        # 25: the next free weight. `docs_page_weights_are_unique_and_
        # descriptions_present` requires uniqueness; sidebar order comes from
        # the nav_group path lists, not from this number.
        27,
        "Which link types, EtherTypes and tunnels sipnab can read a SIP dialog "
        "out of, which it cannot, and what it reports when a frame does not "
        "decode.",
    ),
    (
        "docs/real-world-captures.md",
        "real-world-captures.md",
        "Examples from real traffic",
        "Learn from real captures",
        # 39, the next free weight on the SITE side, which is where
        # `docs_page_weights_are_unique_and_descriptions_present` reads.
        # Sidebar order comes from the nav_group path lists, not from this
        # number.
        39,
        "Twelve findings read out of live carrier and PBX traffic, with the "
        "command, the output and what an operator does next: the retransmit "
        "storms, false-positive detections and misleading aggregates that a "
        "curated fixture cannot show.",
    ),
    (
        "docs/get-started.md",
        "get-started.md",
        "Getting started",
        "Getting started",
        91,
        "From the download to the reason why a call failed, with a small "
        "sample capture and what each command prints.",
    ),
    (
        "docs/tasks.md",
        "tasks.md",
        "What do you want to do?",
        "What do you want to do?",
        92,
        "Ten common jobs, each with its first command, what it prints, and "
        "the page that has the rest.",
    ),
    (
        "docs/first-cli-triage.md",
        "first-cli-triage.md",
        "Triage a capture from the command line",
        "Triage a capture from the command line",
        # 34: weight only has to be unique, and 34 was free. Where the page
        # appears in the docs navs is set by `[[extra.docs_nav]]` in
        # website/config.toml, which lists it under "Start here".
        34,
        "A first analysis without the TUI: list the calls in a capture, find "
        "the ones that went wrong, explain one, and hand the answer to another "
        "tool as JSON.",
    ),
    (
        "docs/glossary.md",
        "glossary.md",
        "Glossary",
        "Glossary",
        35,
        "The VoIP and sipnab terms the other pages use, each defined in one "
        "short entry by what it means in sipnab's output.",
    ),
    (
        # Hand-maintained on the site until now, and it drifted: the docs
        # source moved its setup steps ahead of the token format, and the site
        # copy kept the old order. Generated from here on, like every other
        # operator page.
        "docs/auth.md",
        "auth.md",
        "Bearer-token authentication",
        "Authenticate API and MCP clients",
        31,
        "Bearer-token authentication for the REST API and MCP server: token "
        "format, audience binding, configuring a signing key, minting tokens, "
        "expiry and key rotation.",
    ),
    # The mutual-TLS how-to (2026-11-07): client certificates for the REST
    # API and MCP over HTTP. Weight 87: the first weight free on the SITE side.
    (
        "docs/mtls.md",
        "mtls.md",
        "Require client certificates",
        "Require client certificates",
        87,
        "Make a CA and client certificates, make the REST API and MCP over "
        "HTTP refuse a client without one, and read why sipnab refused a "
        "handshake.",
    ),
    # The post-quantum key exchange (2026-12-04): every TLS endpoint, the
    # classical fallback, CNSA 2.0, and how to check the agreed group.
    # Weight 88: the first weight free after mtls.md's.
    (
        "docs/post-quantum-tls.md",
        "post-quantum-tls.md",
        "Post-quantum TLS",
        "Post-quantum TLS",
        88,
        "Which key exchange each TLS connection of sipnab uses: its clients "
        "offer the hybrid X25519MLKEM768 first, its listeners agree on it with "
        "a client that lists it first, and a peer without it gets a classical "
        "group. What that protects, CNSA 2.0, and how to check the group a "
        "connection agreed.",
    ),
    # The CNSA 2.0 TLS profile how-to (2026-12-04): --tls-profile cnsa2.
    # Weight 89: post-quantum-tls.md took 88 on its own branch.
    (
        "docs/tls-cnsa2.md",
        "tls-cnsa2.md",
        "Use the CNSA 2.0 TLS profile",
        "Use the CNSA 2.0 TLS profile",
        89,
        "Limit every TLS listener and client to TLS 1.3, AES-256-GCM, "
        "ML-KEM-1024 and ML-DSA-87, make the ML-DSA-87 certificates with "
        "OpenSSL 3.5 or wolfCLU, and check the handshake on the wire.",
    ),
    # Registered with the page itself, for the reason the tuning-capture entry
    # records: install.md, examples.md and mcp-deploy.md link it, and an
    # unregistered page would exist only on the wiki. Weight 67: this page
    # took 66 on its branch while docs/fleet.md took 66 on its own; the two
    # met in the 2026-11-04 merge train and 67 was the next free weight.
    (
        "docs/run-as-a-service.md",
        "run-as-a-service.md",
        "Run sipnab as a service",
        "Run sipnab as a service",
        67,
        "Start and change the packaged systemd unit, write one of your own, "
        "read the log, signals and crash reports, rotate the audit files, and "
        "read a service that does not start.",
    ),
    # The four "add it to your voice stack" guides (2026-09-25). 40-43 were
    # the next free weights on the SITE side; sidebar order comes from the
    # nav group in website/config.toml.
    (
        "docs/vcon-server.md",
        "vcon-server.md",
        "Add a vCon server to an OpenSIPS voice stack",
        "Add a vCon server to an OpenSIPS voice stack",
        40,
        "Install vcon-server with Valkey and PostgreSQL, and have OpenSIPS, from "
        "its packages or built from source, record every call into it over SIPREC "
        "through rtpengine. Kamailio cannot: no released Kamailio has a SIPREC module. No sipnab "
        "involved.",
    ),
    (
        "docs/vcon-sipnab.md",
        "vcon-sipnab.md",
        "Send sipnab's vCons to a vCon server",
        "Send sipnab's vCons to a vCon server",
        41,
        "Have sipnab write a vCon for every finished call and forward each one to "
        "vcon-server, on the same machine or another, kept apart from recorded "
        "calls. With Kamailio, this is how the vCon server gets vCons.",
    ),
    (
        "docs/vcon-store.md",
        "vcon-store.md",
        "Send sipnab's vCons to vcon.store",
        "Send sipnab's vCons to vcon.store",
        58,
        "Forward sipnab's vCons to the hosted vcon.store with "
        "sipnab --vcon-forward: the choice of whether to --redact them first, "
        "the measurements of what the store accepts, "
        "and what the store's signature and consent fields do and do not mean.",
    ),
    (
        "docs/confine.md",
        "confine.md",
        "Turn on the file sandbox and the system-call filter",
        "Turn on the file sandbox and the system-call filter",
        # A weight no other page uses: 98 was the next free one.
        98,
        "Turn on Landlock (--sandbox) and the seccomp filter (--seccomp enforce) "
        "in the packaged systemd unit and the container image: what each "
        "blocks, how to see a denial, and how to turn them off.",
    ),
    (
        "docs/vcon-server-store.md",
        "vcon-server-store.md",
        "Store sipnab's vCons in vcon-server",
        "Store sipnab's vCons in vcon-server",
        # A weight no other page uses: 97 was the next free one.
        97,
        "Forward sipnab's vCons to vcon-server (vcon-server.com) with "
        "sipnab --vcon-forward over HTTPS with a private CA and a bearer write "
        "key, and read each one back with sipnab --vcon-fetch.",
    ),
    (
        "docs/tfps.md",
        "tfps.md",
        "Add TFPS to your voice stack",
        "Add TFPS to your voice stack",
        42,
        "Install TFPS, which blocks attacking SIP sources in the kernel with XDP, "
        "tell it whom to trust, watch it block a scanner, and operate it. No "
        "sipnab involved.",
    ),
    (
        "docs/tfps-sipnab.md",
        "tfps-sipnab.md",
        "Let sipnab see and control TFPS",
        "Let sipnab see and control TFPS",
        43,
        "Have sipnab report what TFPS blocks and ban or unban on request, over "
        "REST and MCP, with TFPS on the same machine or reached over SSH.",
    ),
    (
        "docs/rtpengine-relay.md",
        "rtpengine-relay.md",
        "Add rtpengine to your voice stack",
        "Add rtpengine to your voice stack",
        44,
        "Build rtpengine, have OpenSIPS or Kamailio anchor every call's media on "
        "the relay, prove it with a test call, and operate it. No sipnab "
        "involved.",
    ),
    (
        "docs/rtpengine-sipnab.md",
        "rtpengine-sipnab.md",
        "Let sipnab name rtpengine's media",
        "Let sipnab name rtpengine's media",
        45,
        "Have sipnab name the media on an rtpengine relay, from the relay's "
        "mirrored control plane or by asking it, with the relay on the same "
        "machine as the SIP proxy or its own.",
    ),
    # The rtpproxy guides (2026-09-30), beside rtpengine's: 54 and 55 were the
    # next free weights.
    (
        "docs/rtpproxy-relay.md",
        "rtpproxy-relay.md",
        "Add rtpproxy to your voice stack",
        "Add rtpproxy to your voice stack",
        54,
        "Install rtpproxy from the project's own packages, have OpenSIPS or "
        "Kamailio anchor every call's media on it, prove it with a test call, "
        "and operate it. No sipnab involved.",
    ),
    (
        "docs/rtpproxy-sipnab.md",
        "rtpproxy-sipnab.md",
        "Let sipnab name rtpproxy's media",
        "Let sipnab name rtpproxy's media",
        55,
        "Have sipnab name the media on an rtpproxy relay from the relay's "
        "control traffic, with the relay on the same machine as the SIP proxy "
        "or its own.",
    ),
    (
        "docs/relay-statistics.md",
        "relay-statistics.md",
        "Ask a media relay about itself",
        "Ask a media relay about itself",
        68,
        "Ask rtpengine for its own counters, the calls it holds and its count "
        "for one call beside sipnab's, from the command line, REST, MCP or the "
        "terminal UI.",
    ),
    # The engine-selection how-to (2026-11-05, #664). Weight 86, the next free
    # one after least-privilege's 85.
    (
        "docs/relay-engines.md",
        "relay-engines.md",
        "Ask each call's rtpengine engine",
        "Ask each call's rtpengine engine",
        86,
        "With several rtpengine engines behind one proxy, map each engine's "
        "SDP media address and port range to its control address, ask each "
        "call's own engine, and find a session left on the old engine.",
    ),
    (
        "docs/homer.md",
        "homer.md",
        "Add Homer to your voice stack",
        "Add Homer to your voice stack",
        46,
        "Run heplify-server, homer-app and PostgreSQL, have OpenSIPS or Kamailio "
        "send every call to Homer over HEP, and find the call. No sipnab "
        "involved.",
    ),
    (
        "docs/homer-sipnab.md",
        "homer-sipnab.md",
        "Connect sipnab to Homer",
        "Connect sipnab to Homer",
        47,
        "Have sipnab receive the SIP proxy's HEP beside Homer, and have sipnab "
        "on another machine forward what it captures to Homer.",
    ),
    (
        "docs/prometheus.md",
        "prometheus.md",
        "Add Prometheus and Grafana to your voice stack",
        "Add Prometheus and Grafana to your voice stack",
        48,
        "Run Prometheus and Grafana, have OpenSIPS or Kamailio publish its "
        "statistics, and watch a test call in the numbers. No sipnab involved.",
    ),
    (
        "docs/prometheus-sipnab.md",
        "prometheus-sipnab.md",
        "Add sipnab's metrics to Prometheus",
        "Add sipnab's metrics to Prometheus",
        49,
        "Run sipnab as a service with its metrics beside Prometheus, scrape it, "
        "and import the dashboard that ships with sipnab.",
    ),
    # The SIP server guides (2026-09-27): OpenSIPS and Kamailio as the proxy the
    # add-on guides build on, each on its own or both on one machine. 50-53 were
    # the next free weights.
    (
        "docs/opensips.md",
        "opensips.md",
        "Use OpenSIPS as your voice stack's SIP server",
        "Use OpenSIPS as your voice stack's SIP server",
        50,
        "Install OpenSIPS 4.0 from its packages or build it from source, set it up "
        "as a proxy that stays in each call's path, place a test call, and operate "
        "it. No sipnab involved.",
    ),
    (
        "docs/opensips-sipnab.md",
        "opensips-sipnab.md",
        "Run sipnab beside OpenSIPS",
        "Run sipnab beside OpenSIPS",
        51,
        "Install sipnab on the OpenSIPS machine and watch a call through the proxy "
        "as one call, from both its legs, with or without Kamailio beside it.",
    ),
    (
        "docs/kamailio.md",
        "kamailio.md",
        "Use Kamailio as your voice stack's SIP server",
        "Use Kamailio as your voice stack's SIP server",
        52,
        "Install Kamailio 6.1 from the Kamailio project's packages, set it up as a "
        "proxy that stays in each call's path, place a test call, operate it, and "
        "run it beside OpenSIPS. No sipnab involved.",
    ),
    (
        "docs/kamailio-sipnab.md",
        "kamailio-sipnab.md",
        "Run sipnab beside Kamailio",
        "Run sipnab beside Kamailio",
        53,
        "Install sipnab on the Kamailio machine and watch a call through the proxy "
        "as one call, from both its legs, with or without OpenSIPS beside it.",
    ),
    # The Asterisk guides (2026-10-09). 61-62 were the next free
    # weights; the contributor documents took 59-60.
    (
        "docs/asterisk.md",
        "asterisk.md",
        "Use Asterisk as your voice stack's PBX",
        "Use Asterisk as your voice stack's PBX",
        61,
        "Build Asterisk 22 from source, connect a caller to a callee through it as "
        "a back-to-back user agent, place a test call with audio both ways, and "
        "operate it. No sipnab involved.",
    ),
    (
        "docs/asterisk-sipnab.md",
        "asterisk-sipnab.md",
        "Run sipnab beside Asterisk",
        "Run sipnab beside Asterisk",
        62,
        "Install sipnab on the Asterisk machine and watch a call through it as its "
        "two legs: the report, the terminal interface, a call report, MCP, the "
        "REST API, and Asterisk's own HEP.",
    ),
    # The FreeSWITCH guides (GUIDE-FS, 2026-10-09). 63-64 were the next free
    # weights once the Asterisk guides took 61-62.
    (
        "docs/freeswitch.md",
        "freeswitch.md",
        "Use FreeSWITCH in your voice stack",
        "Use FreeSWITCH in your voice stack",
        63,
        "Build FreeSWITCH 1.11.3 from source on Debian 13 or Ubuntu 24.04, bridge "
        "a test call to a callee, place it with audio, operate it, and uninstall "
        "it. No sipnab involved.",
    ),
    (
        "docs/freeswitch-sipnab.md",
        "freeswitch-sipnab.md",
        "Run sipnab beside FreeSWITCH",
        "Run sipnab beside FreeSWITCH",
        64,
        "Install sipnab on the FreeSWITCH machine, watch a call's two legs and "
        "four audio streams, tie the legs together in the TUI, REST and MCP, and "
        "receive FreeSWITCH's own HEP.",
    ),
    # The fail2ban guides (GUIDE-F2B, 2026-10-01). 56-57 were the next free
    # weights; the rtpproxy guides took 54-55.
    (
        "docs/fail2ban.md",
        "fail2ban.md",
        "Ban SIP scanners with fail2ban",
        "Ban SIP scanners with fail2ban",
        56,
        "Have OpenSIPS log scanners and wrong passwords, and fail2ban ban them "
        "with nftables, while a phone keeps registering and calling. No sipnab "
        "involved.",
    ),
    (
        "docs/fail2ban-sipnab.md",
        "fail2ban-sipnab.md",
        "Feed fail2ban from sipnab",
        "Feed fail2ban from sipnab",
        57,
        "Run sipnab's scanner and registration-flood detectors as a service and "
        "have fail2ban ban what they find, with the filter and jail that ship "
        "with sipnab.",
    ),
    # Two pages that were hand-kept copies until the copies drifted: the site's
    # plugins page went on requiring `sipnab_dealloc` after docs/plugins.md
    # dropped it, and the site's TLS chooser kept older `bpf` build
    # requirements. Generated, there is one text to keep right. Titles,
    # weights and descriptions are the ones the hand-kept pages carried.
    (
        "docs/plugins.md",
        "plugins.md",
        "WASM plugins",
        "Add a detection with a WASM plugin",
        33,
        "Add your own detection to sipnab's diagnosis without forking it: what "
        "a sandboxed WebAssembly plugin can and cannot do, what trusting one "
        "costs you, and a worked example from crate to finding.",
    ),
    # Hand-written for the site alone until 0.5.232, so docs/ and the wiki
    # had no page for the event hooks and alert channels. docs/ is now the
    # source; the site URL, /docs/integrations/, stays, because the homepage
    # links its HEP section.
    (
        "docs/integrations.md",
        "integrations.md",
        "Run commands and send alerts on sipnab's events",
        "Connect sipnab to Homer, fail2ban, syslog and your own scripts",
        13,
        "Run your own command when a call changes state or its audio quality "
        "drops, send security alerts to syslog, JSON or a command, and feed "
        "fail2ban, each with the output it produced.",
    ),
    (
        "docs/tls-capture.md",
        "tls-capture.md",
        "Capture SIP over TLS",
        "Capture SIP over TLS",
        29,
        "Pick the right method for reading SIP over TLS: a key log from the "
        "endpoint, plaintext read out of the process with no keys at all, eBPF "
        "with peer addresses, or eCapture — chosen by what access you have, "
        "plus what does not work and why.",
    ),
    # The two contributor documents that live outside docs/ (SITE-CONTRIB).
    # Their sources sit at the repo root and in contrib/, where GitHub shows
    # them to a contributor, so their relative links resolve from those
    # directories (see `render`), not from docs/. 59 and 60 were free once
    # docs/vcon-store.md took 58.
    (
        "CONTRIBUTING.md",
        "contributing.md",
        "Contributing to sipnab",
        "Contribute to sipnab",
        60,
        "Build from source, run the tests and git hooks, sign off your commits, "
        "and take a change through review to merge.",
    ),
    (
        "contrib/README.md",
        "contrib.md",
        "contrib",
        "Use the optional integrations in contrib",
        59,
        "The starter config, MCP tracing script, observability stack, Grafana "
        "dashboard, alert rules and fail2ban files that ship in the repo but "
        "not in the packages.",
    ),
    # The laws that govern capturing and recording a call (2026-12-14), which
    # the home page's notice links. Weight 90: free on the SITE side.
    (
        "docs/recording-law.md",
        "recording-law.md",
        "Laws on capturing and recording calls",
        "Laws on capturing and recording calls",
        90,
        "The laws that govern capturing or recording a telephone call, by "
        "jurisdiction: the section, what its text requires, and the official "
        "source. Not legal advice. Whoever runs sipnab determines that their "
        "capture is lawful.",
    ),
]

BANNER = (
    "<!-- Generated by scripts/build-site-pages.py from {src} — do not edit. "
    "Edit the source page and re-run the script; site_pages_mirror_is_current "
    "fails if this file is stale. -->\n\n"
)


def _internals():
    """Load `build-site-internals.py` for the shared doc->site page mapping.

    The filename has hyphens, so it is not importable as a module name; this is
    the supported way to load it by path. Importing is side-effect free — the
    script guards `main()` behind `__name__`.
    """
    path = Path(__file__).resolve().parent / "build-site-internals.py"
    spec = importlib.util.spec_from_file_location("_sipnab_site_internals", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_INT = _internals()
DOCS_TO_SITE: dict[str, str] = _INT.DOCS_TO_SITE
BLOB: str = _INT.BLOB

LINK_RE = re.compile(r"\]\(\s*(?:\./)?([^)\s]+?\.md)(#[^)\s]*)?\s*\)")

# Same-page anchors: `](#some-heading)`, which LINK_RE does not match because
# there is no `.md` to key on. These need the same GitHub -> Zola translation
# as a cross-page anchor, and they were the larger half of the breakage.
SELF_ANCHOR_RE = re.compile(r"\]\(\s*(#[^)\s]+)\s*\)")

# `{docs-relative name: {github_slug: zola_slug}}`, built once from the real
# heading text of every docs page, so a heading rename cannot leave this stale.
ANCHORS: dict[str, dict[str, str]] = {}


def _load_anchors(root: Path) -> None:
    """Index every `docs/` page's headings under both slug algorithms.

    A page whose source sits outside `docs/` (CONTRIBUTING.md) is indexed too,
    under the same `docs/`-relative key `docs_rel` gives it, so its same-page
    anchors translate like every other page's.
    """
    docs = root / "docs"
    for path in docs.rglob("*.md"):
        rel = path.relative_to(docs).as_posix()
        ANCHORS[rel] = _INT.anchor_map(path.read_text(encoding="utf-8"))
    for src, *_ in PAGES:
        rel = docs_rel(src)
        if rel not in ANCHORS:
            ANCHORS[rel] = _INT.anchor_map((root / src).read_text(encoding="utf-8"))


def _xlate(target: str, anchor: str) -> str:
    """Translate `#github-slug` to `#zola-slug` for the page it points into."""
    if not anchor:
        return anchor
    return "#" + ANCHORS.get(target, {}).get(anchor[1:], anchor[1:])

# Links into the code tree; a relative `packaging/deb/build-deb.sh` would
# otherwise survive verbatim onto a site page and resolve to nothing. Built
# from `.config/code-trees.txt`, the one list every generator, the fixer and
# the Rust gates share -- the alternation used to be pasted here.
CODE_LINK_RE = code_link_re()


def repo_path(src_dir: str, target: str) -> str:
    """The repo-relative path a relative link in a page under `src_dir` names.

    A link is relative to the directory of the page it sits in. Every page
    used to come from `docs/`, so `docs/` was assumed; CONTRIBUTING.md (at the
    root) and contrib/README.md break that assumption, and resolved against
    `docs/` their `MAINTAINERS.md` and `observability/README.md` became blob
    URLs for files that do not exist.
    """
    path = posixpath.normpath(posixpath.join(src_dir, target))
    if path == ".." or path.startswith("../"):
        raise SystemExit(f"link {target!r} in {src_dir or '.'}/ points outside the repo")
    return path


def docs_rel(path: str) -> str:
    """`path` relative to `docs/`, the form `DOCS_TO_SITE` and ANCHORS key on."""
    return posixpath.relpath(path, "docs")


def rewrite_link(src_dir: str, m: re.Match) -> str:
    target, anchor = m.group(1), (m.group(2) or "")
    if target.startswith(("http://", "https://")):
        return m.group(0)
    path = repo_path(src_dir, target)
    site = DOCS_TO_SITE.get(docs_rel(path))
    if site:
        # Only a site page needs the Zola spelling. A blob URL is read on
        # GitHub, where the anchor is already correct.
        return f"](@/docs/{site}{_xlate(docs_rel(path), anchor)})"
    return f"]({BLOB}/{path}{anchor})"


def rewrite_code_link(src_dir: str, m: re.Match) -> str:
    return f"]({BLOB}/{repo_path(src_dir, m.group(1))})"


# Any other relative link: a repo file that is neither a `.md` page nor under
# a code tree, such as `deny.toml`, `Cargo.lock` or `.github/CODEOWNERS`.
# LINK_RE and CODE_LINK_RE leave these as they are, and on the site a relative
# target resolves under /docs/ to nothing. The target must not start with a
# URL scheme, `@/` (already rewritten), `/` (site-absolute) or `#`.
OTHER_LINK_RE = re.compile(
    r"\]\(\s*(?![a-zA-Z][a-zA-Z0-9+.-]*:|@/|/|#)([^)\s#]+)(#[^)\s]*)?\s*\)"
)


def rewrite_other_link(src_dir: str, m: re.Match) -> str:
    return f"]({BLOB}/{repo_path(src_dir, m.group(1))}{m.group(2) or ''})"


ROOT = Path(__file__).resolve().parent.parent

# A relative image link. The site's CSP is `img-src 'self' data:`, so an image
# must be served from the site itself: OTHER_LINK_RE would send it to a GitHub
# blob URL, which is an HTML page on another origin and is blocked. Matched
# before OTHER_LINK_RE and CODE_LINK_RE, and rewritten to a site-absolute path
# those two leave alone.
IMAGE_RE = re.compile(
    r"(!\[[^\]]*\])\(\s*(?![a-zA-Z][a-zA-Z0-9+.-]*:|@/|/|#)"
    r"([^)\s#]+\.(?:png|jpe?g|gif|svg|webp|avif))\s*\)",
    re.IGNORECASE,
)

# Where a docs image outside `website/static/` is published, keyed by its repo
# path so two images with one file name cannot collide.
IMAGES_DIR = "doc-images"
STATIC_PREFIX = "website/static/"

# Repo paths of the images the pages rendered so far link to, for
# `copy_images` to publish under `IMAGES_DIR`.
IMAGES: set[str] = set()


def rewrite_image(src_dir: str, m: re.Match) -> str:
    path = repo_path(src_dir, m.group(2))
    if path.startswith(STATIC_PREFIX):
        # Zola already serves `website/static/` at the site root.
        return f"{m.group(1)}(/{path[len(STATIC_PREFIX):]})"
    IMAGES.add(path)
    return f"{m.group(1)}(/{IMAGES_DIR}/{path})"


def copy_images(root: Path, static_dir: Path) -> None:
    """Copy every image in `IMAGES` to the path `rewrite_image` linked it at."""
    for path in sorted(IMAGES):
        dest = static_dir / IMAGES_DIR / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes((root / path).read_bytes())


# The callout a docs page carries, directly under its title, when it tells a
# reader to keep, write, decrypt or forward call audio or call content. In
# docs/ it is this GitHub alert, word for word, so GitHub, the wiki and
# llms-full.txt show it. On the site it is one shortcode,
# website/templates/shortcodes/recording_law_callout.html, so every page draws
# the same words from one template. tests/recording_law_notice_test.rs lists
# the pages that must carry it and holds this text, the shortcode's and the
# pages' together.
LAW_CALLOUT = """\
> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.
"""
LAW_CALLOUT_SHORTCODE = "{{ recording_law_callout() }}\n"
# What marks a callout, whatever became of the rest of its words: its heading
# in bold. The run-time notice, which docs/cli-reference.md quotes, opens with
# the same words and is not one.
LAW_CALLOUT_MARK = "**Check the law before you capture calls.**"


def split_law_callout(src: str, body: str) -> tuple[bool, str]:
    """Take the callout off the top of `body`: (whether it was there, the rest).

    A page either opens with `LAW_CALLOUT` exactly or does not carry its
    heading at all. Anything else is a callout somebody reworded or moved, and
    a reworded warning is how the pages would come to say different things, so
    the generator stops and names the page.
    """
    rest = body.lstrip("\n")
    if rest.startswith(LAW_CALLOUT):
        rest = rest[len(LAW_CALLOUT):]
        if LAW_CALLOUT_MARK in rest:
            raise SystemExit(f"{src} carries the recording-law callout twice")
        return True, rest.lstrip("\n")
    if LAW_CALLOUT_MARK in body:
        raise SystemExit(
            f"{src} carries a recording-law callout that is not LAW_CALLOUT, word "
            "for word, directly under the title (scripts/build-site-pages.py)"
        )
    return False, body


# A row of an option table whose first cell is an option with a long name.
OPTION_ROW_RE = re.compile(r"^\| (?:`-\w`, )?(`--[a-z0-9][a-z0-9-]*`) \|.* \| ")
# Where a sentence ends: not inside a code span, brackets or an abbreviation.
SENTENCE_END_RE = re.compile(r"(?<!e\.g)(?<!i\.e)(?<!vs)\. (?=[A-Z`*\[]|sipnab )")
FOLD_OVER_WORDS = 50


def first_sentences(text: str) -> int:
    """Where the opening of a description ends: one sentence, or as many as
    make eight words. 0 when no such place leaves whole Markdown behind it."""
    for end in SENTENCE_END_RE.finditer(text):
        head = text[: end.start() + 1]
        whole = head.count("`") % 2 == 0 and head.count("**") % 2 == 0 \
            and head.count("[") == head.count("]") and head.count("(") == head.count(")")
        if whole and len(head.split()) >= 8:
            return end.start() + 1
    return 0


def fold_option_rows(body: str) -> str:
    """Show the first sentence of a long option row, and the rest on demand.

    A row of 200 words hides the next option from a reader who scans the
    table. The text stays in the page, so the search of a browser and
    `js/page-finder.js` find it. The source keeps the row as one cell.
    """
    lines = body.split("\n")
    for i, line in enumerate(lines):
        row = OPTION_ROW_RE.match(line)
        if row is None or not line.endswith(" |"):
            continue
        about = line[row.end():-2]
        cut = first_sentences(about)
        if len(about.split()) <= FOLD_OVER_WORDS or not cut:
            continue
        # In backticks, because Zola draws `--` in HTML text as one dash.
        name = row.group(1)
        lines[i] = (
            f"{line[: row.end()]}{about[:cut]} <details><summary>More about "
            f"{name}</summary>{about[cut:].strip()}</details> |"
        )
    return "\n".join(lines)


def render(src: str, text: str, want_h1: str, title: str, weight: int,
           description: str) -> str:
    h1, body = _INT.strip_leading_h1(text)
    if h1 != want_h1:
        raise SystemExit(f"{src} H1 is {h1!r}, expected {want_h1!r}")
    # The callout comes off before anything reads the body, so its link is not
    # rewritten and the lead check below reads the page's own first paragraph.
    has_callout, body = split_law_callout(src, body)
    # Links resolve from the source page's own directory: `docs/` for most
    # pages, the repo root for CONTRIBUTING.md, `contrib/` for its README.
    src_dir = posixpath.dirname(src)
    body = LINK_RE.sub(lambda m: rewrite_link(src_dir, m), body)
    # Same-page anchors resolve against this page's own headings.
    rel = docs_rel(src)
    body = SELF_ANCHOR_RE.sub(
        lambda m: f"]({_xlate(rel, m.group(1))})", body
    )
    body = sub_outside_code(IMAGE_RE, lambda m: rewrite_image(src_dir, m), body)
    body = sub_outside_code(CODE_LINK_RE, lambda m: rewrite_code_link(src_dir, m), body)
    body = sub_outside_code(OTHER_LINK_RE, lambda m: rewrite_other_link(src_dir, m), body)

    if src == "docs/cli-reference.md":
        body = fold_option_rows(body)

    # Mermaid, converted with the SAME function the internals generator uses.
    #
    # This page tree had no mermaid handling at all, so a diagram in a
    # user-facing doc shipped to the site as literal fence text — the feature
    # silently did not exist here while working fine one directory over.
    # Reusing `_INT.convert_mermaid` rather than copying it keeps one
    # definition of what a diagram is; the internals generator's own comment
    # explains why the fence is found by the CommonMark lexer instead of by
    # string comparison.
    body, has_diagrams = _INT.convert_mermaid(body)

    # One front-matter writer for both generators, so the mermaid gate and
    # the lead_in_body mark (see `_INT.lead_repeats`) cannot differ between
    # an operator page and a developer page.
    head = _INT.frontmatter(
        title, weight, description, has_diagrams, _INT.lead_repeats(description, body)
    )
    if has_callout:
        body = LAW_CALLOUT_SHORTCODE + "\n" + body
    return head + BANNER.format(src=src) + body


#: Pages of the site's docs section that are written by hand, so not in `PAGES`.
SITE_ONLY = ("api-clients.md", "build.md")


def write_llms_txt(root: Path, static_dir: Path) -> None:
    """Emit `llms.txt` (a routing index) and `llms-full.txt` (the whole text).

    Both are built from `PAGES`, the same tuple list that drives the site, so
    a page cannot appear on the website and be missing here: the description
    beside each entry is the one the docs nav already shows, not a second copy
    to keep in step.

    # Why plain text at a fixed path

    An agent asked about sipnab has to find the documentation before it can
    read it, and rendered HTML is the worst form to hand it — nav chrome, the
    mermaid bundle, and the reader's theme all arrive with the prose. The
    source is markdown to begin with, so serving it back is free.

    `llms.txt` is the routing file: one line per page, with the description, so
    a fetch of ~50 lines decides which page answers the question.
    `llms-full.txt` is every page concatenated, for the case where the whole
    corpus is wanted in one request.

    # What this does NOT do

    It does not make the site reachable. sipnab.com is fronted by Cloudflare,
    whose managed AI-crawler rules return 403 to `GPTBot`, `ClaudeBot`,
    `CCBot`, `Bytespider`, `Amazonbot`, `Applebot-Extended`, `Google-Extended`
    and `meta-externalagent` — measured 2026-08-19: those two get 403, an
    ordinary browser UA gets 200 on the same URL. The same rule applies to
    these files. Whether an agent may read them is a Cloudflare policy
    decision and is not settled here; this only ensures that anything allowed
    through finds the text rather than the chrome.

    Note also that the managed `robots.txt` block publishes
    `Content-Signal: ai-train=no, use=reference` while the 403 blocks
    reference use too — the enforcement is stricter than the signal. That is
    worth reconciling in the dashboard, not in this script.
    """
    lines = [
        "# sipnab",
        "",
        "> SIP and RTP capture, analysis and diagnosis. One binary (static musl "
        "builds available) that reads live traffic, a pcap, or a HEP feed, and "
        "reports call flow, RTP "
        "quality, NAT and security findings.",
        "",
        "This file indexes the documentation as plain text. `llms-full.txt` "
        "beside it carries every page concatenated.",
        "",
        "## Docs",
        "",
    ]
    # PAGES order is the docs-nav order, so the index reads the way the site
    # reads rather than alphabetically.
    for src, site_name, _want_h1, title, _weight, description in PAGES:
        url = f"https://sipnab.com/docs/{Path(site_name).stem}/"
        lines.append(f"- [{title}]({url}): {description}")

    # The pages under website/content/docs/ that no generator writes.
    hand_kept = [f"website/content/docs/{name}" for name in SITE_ONLY]
    for src in hand_kept:
        front = tomllib.loads((root / src).read_text(encoding="utf-8").split("+++")[1])
        url = f"https://sipnab.com/docs/{Path(src).stem}/"
        lines.append(f"- [{front['title']}]({url}): {front['description']}")

    # The internals set comes from the OTHER generator. Indexing only PAGES
    # would ship an index that silently omits 21 published pages -- the
    # architecture, threading and domain-primer material an agent asked "why
    # is it built this way" most needs. `_INT` is already imported above for
    # DOCS_TO_SITE, so this costs nothing and cannot drift from what that
    # generator publishes.
    lines += ["", "## Internals", ""]
    for src_name, site_name, _weight, title, description in _INT.PAGES:
        url = f"https://sipnab.com/docs/internals/{Path(site_name).stem}/"
        lines.append(f"- [{title}]({url}): {description}")
    (static_dir / "llms.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    full = [
        "# sipnab documentation",
        "",
        "Every published page, concatenated, in docs-nav order. Generated from "
        "the same source the website is built from; see llms.txt for an index.",
        "",
    ]
    sources = [src for src, *_ in PAGES] + hand_kept
    sources += [f"docs/internals/{n}" for n, *_ in _INT.PAGES]
    for src in sources:
        body = (root / src).read_text(encoding="utf-8")
        full += [f"<!-- source: {src} -->", "", body.rstrip(), "", "---", ""]
    (static_dir / "llms-full.txt").write_text("\n".join(full) + "\n", encoding="utf-8")
    print(f"  llms.txt / llms-full.txt <- {len(sources)} pages")


def check_descriptions() -> None:
    """Refuse to generate a description that would be no description.

    The description in a page's front matter is the ONE string that becomes
    `<meta name="description">`, the `og:description` a social unfurl renders,
    the lead paragraph under the H1, the card text on the docs landing index,
    and the line beside the page in `llms.txt`. `page.html` falls back to
    `config.description` when it is absent, so none of those surfaces looks
    broken when it goes missing -- every page just quietly claims to be the
    whole site.

    The three failures below are the ones that survive a "has a description"
    check while being worthless to the reader they are written for:

    * EMPTY -- indistinguishable from the fallback.
    * THE TITLE RESTATED -- "Cookbook." says nothing the `<title>` did not.
    * DUPLICATED -- a description repeated across URLs is worse than none: a
      search engine collapses the duplicates and writes its own snippet, so
      the two pages compete instead of ranking.

    The duplicate check spans BOTH generators. `build-site-internals.py`
    writes into the same content tree and its entries sit in the same
    `llms.txt`, so checking this file's PAGES alone would miss a collision
    across the boundary -- which is the only kind nobody would spot by eye.

    Raises `SystemExit` naming every offender, in the same style as the H1
    mismatch in `render()`, so the generator stops before writing a page that
    a Rust gate would then have to reject.
    """
    seen: dict[str, str] = {}
    bad: list[str] = []
    entries = [(site, title, desc) for _s, site, _h1, title, _w, desc in PAGES]
    entries += [
        (f"internals/{site}", title, desc)
        for _s, site, _w, title, desc in _INT.PAGES
    ]
    for site, title, desc in entries:
        norm = " ".join(desc.split()).rstrip(".").lower()
        if not norm:
            bad.append(f"{site}: description is empty")
            continue
        if norm == " ".join(title.split()).rstrip(".").lower():
            bad.append(f"{site}: description is the title restated ({desc!r})")
        if norm in seen:
            bad.append(f"{site}: description duplicates {seen[norm]} ({desc!r})")
        else:
            seen[norm] = site
    if bad:
        raise SystemExit(
            "refusing to generate: description problems in PAGES\n  "
            + "\n  ".join(bad)
        )


def written_pairs() -> set[tuple[str, str]]:
    """Every (source, site page) pair the two site generators write.

    The source is a repository path (`docs/library.md`, `CONTRIBUTING.md`);
    the site page is relative to `website/content/docs/`, the form
    `DOCS_TO_SITE` values take.
    """
    written = {(src, site) for src, site, *_ in PAGES}
    written |= {
        (f"docs/internals/{src}", f"internals/{site}") for src, site, *_ in _INT.PAGES
    }
    return written


def copies_no_generator_writes(
    docs_to_site: dict[str, str], written: set[tuple[str, str]]
) -> list[str]:
    """The `DOCS_TO_SITE` entries whose site page no generator writes.

    Such a site page is a second copy of a docs page kept by hand, and two
    copies kept by hand drift: on main 5f17bbc1f a measured paragraph reached
    docs/benchmarks.md and not its site copy, and no gate compared the two
    (SITE-MIRROR-SYNC-NOT-GATED). One rule for the gate and the fixer: this
    generator writes every site copy of a docs page, and refuses to run while
    an entry names one it does not write. `site_pages_mirror_is_current` runs
    this generator, so the same refusal fails that gate.

    `docs_to_site` keys are relative to `docs/` (`../CONTRIBUTING.md` names a
    repository-root page). Returns `docs/X -> website/content/docs/Y` lines,
    sorted.
    """
    missing = []
    for key, site in docs_to_site.items():
        source = posixpath.normpath(posixpath.join("docs", key))
        if (source, site) not in written:
            missing.append(f"{source} -> website/content/docs/{site}")
    return sorted(missing)


def check_every_copy_is_generated() -> None:
    """Refuse to run while a site copy of a docs page is kept by hand."""
    missing = copies_no_generator_writes(DOCS_TO_SITE, written_pairs())
    if missing:
        raise SystemExit(
            "refusing to generate: DOCS_TO_SITE names site pages that no generator "
            "writes, so each is a second copy kept by hand:\n  "
            + "\n  ".join(missing)
            + "\nRegister each source in PAGES (or in build-site-internals.py PAGES)."
        )


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """The two optional paths. argparse, not a fixed slot of the argument list: on 2026-11-25
    `build-site-pages.py --help` wrote 88 pages into a directory named
    `--help`. Tested by scripts/tests/test_generator_args.py."""
    p = argparse.ArgumentParser(
        prog="build-site-pages.py",
        description="Mirror the operator docs from docs/ into the Zola site.",
    )
    p.add_argument(
        "pages_dir", nargs="?", type=Path, metavar="PAGES_DIR",
        help="where the pages go (default website/content/docs)",
    )
    # STATIC_DIR redirects the llms files the same way PAGES_DIR redirects
    # the pages. Without it a caller that passes a temp dir still overwrites
    # the committed `llms-full.txt`, so a freshness gate could not diff the
    # two without mutating the tree it is checking.
    p.add_argument(
        "static_dir", nargs="?", type=Path, metavar="STATIC_DIR",
        help="where llms.txt, llms-full.txt and the images go "
        "(default website/static)",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = Path(__file__).resolve().parent.parent
    out_dir = args.pages_dir or root / "website" / "content" / "docs"
    static_dir = args.static_dir or root / "website" / "static"
    check_every_copy_is_generated()
    static_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    check_descriptions()
    _load_anchors(root)
    for src, site_name, want_h1, title, weight, description in PAGES:
        rendered = render(
            src, (root / src).read_text(encoding="utf-8"), want_h1, title,
            weight, description,
        )
        (out_dir / site_name).write_text(rendered, encoding="utf-8")
        print(f"  {src:22s} -> {site_name}")
    # Written into static/ so Zola copies them to the site root verbatim,
    # where the llms.txt convention expects them.
    write_llms_txt(root, static_dir)
    copy_images(root, static_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
