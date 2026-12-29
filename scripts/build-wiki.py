#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""Generate the GitHub Wiki tree from the in-repo `docs/` source of truth.

`docs/` is the single source of truth; the wiki is a generated mirror. This
script transforms the Markdown so it renders correctly as a GitHub wiki:

  * Maps each source file to a wiki page name (hyphenated -> spaced title).
  * Strips the leading H1 (the wiki renders the page title itself).
  * Rewrites inter-doc `*.md` links to wiki page links; unknown `.md` links
    fall back to the repo blob URL.
  * Emits Home / _Sidebar / _Footer navigation pages.

Run from the repo root:  python3 scripts/build-wiki.py [OUTPUT_DIR]
Default OUTPUT_DIR is `build/wiki`.
"""

from __future__ import annotations

import argparse
import posixpath
import re
import sys
from pathlib import Path

# The generators are also loaded by tests via importlib, which does not put
# their directory on sys.path -- so add it explicitly rather than relying on
# being run as a script.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lib_markdown import code_link_re, sub_outside_code  # noqa: E402

REPO = "NormB/sipnab"
SITE = "https://sipnab.com"
BLOB = f"https://github.com/{REPO}/blob/main"

# Source doc (path relative to docs/) -> wiki page name. Hyphens render as
# spaces in the wiki title; the URL keeps the hyphens.
PAGES: dict[str, str] = {
    "install.md": "Installation",
    "get-started.md": "Getting-Started",
    "tasks.md": "What-Do-You-Want-To-Do",
    "glossary.md": "Glossary",
    "first-cli-triage.md": "First-CLI-Triage",
    "examples.md": "Cookbook",
    "recipes-calls.md": "Recipes-Calls",
    "recipes-audio.md": "Recipes-Audio",
    "recipes-capture.md": "Recipes-Capture",
    "recipes-tls.md": "Recipes-Encrypted-Traffic",
    "recipes-collect.md": "Recipes-HEP-And-Relays",
    "recipes-security.md": "Recipes-Security",
    "recipes-share.md": "Recipes-Sharing",
    "recipes-agents.md": "Recipes-AI-Agents",
    "client-examples.md": "Runnable-Examples",
    "real-world-captures.md": "Real-World-Captures",
    "troubleshooting.md": "Troubleshooting",
    "troubleshoot-sipnab.md": "Fix-A-Problem-With-Sipnab",
    "call-quality.md": "Measure-Call-Quality",
    "tuning-capture.md": "Tuning-Capture",
    "run-as-a-service.md": "Run-as-a-Service",
    "least-privilege.md": "Capture-With-Least-Privilege",
    "confine.md": "Turn-On-The-Sandbox-And-Syscall-Filter",
    "recording-law.md": "Laws-On-Capturing-And-Recording-Calls",
    "hep.md": "Collect-and-Forward-HEP",
    "archives.md": "Read-Captures-From-Archives",
    "encapsulations.md": "Encapsulations",
    "rtpengine.md": "Rtpengine-Relays",
    "vcon.md": "vCon-Export",
    "vcon-read.md": "vCon-Read",
    "vcon-rules.md": "vCon-Rules",
    "vcon-sign-encrypt.md": "vCon-Sign-And-Encrypt",
    "vcon-deliver.md": "vCon-Deliver-And-Fetch",
    "vcon-analyze.md": "vCon-Analyze",
    "vcon-harness.md": "vCon-Capture-Stack",
    "g729.md": "G729-Decoding",
    "vcon-server.md": "Add-a-vCon-Server",
    "vcon-sipnab.md": "Send-vCons-to-a-vCon-Server",
    "vcon-store.md": "Send-vCons-to-vcon-store",
    "vcon-server-store.md": "Store-vCons-in-vcon-server",
    "tfps.md": "Add-TFPS",
    "tfps-sipnab.md": "Control-TFPS-from-sipnab",
    "rtpengine-relay.md": "Add-rtpengine",
    "rtpengine-sipnab.md": "Name-rtpengine-Media-with-sipnab",
    "relay-statistics.md": "Ask-a-Media-Relay-About-Itself",
    "relay-engines.md": "Ask-Each-Calls-rtpengine-Engine",
    "rtpproxy-relay.md": "Add-rtpproxy",
    "rtpproxy-sipnab.md": "Name-rtpproxy-Media-with-sipnab",
    "homer.md": "Add-Homer",
    "homer-sipnab.md": "Connect-sipnab-to-Homer",
    "prometheus.md": "Add-Prometheus-and-Grafana",
    "prometheus-sipnab.md": "Add-sipnab-Metrics-to-Prometheus",
    "opensips.md": "Use-OpenSIPS-as-the-SIP-Server",
    "opensips-sipnab.md": "Run-sipnab-beside-OpenSIPS",
    "kamailio.md": "Use-Kamailio-as-the-SIP-Server",
    "kamailio-sipnab.md": "Run-sipnab-beside-Kamailio",
    "asterisk.md": "Use-Asterisk-as-the-PBX",
    "asterisk-sipnab.md": "Run-sipnab-beside-Asterisk",
    "freeswitch.md": "Use-FreeSWITCH-in-the-Voice-Stack",
    "freeswitch-sipnab.md": "Run-sipnab-beside-FreeSWITCH",
    "fail2ban.md": "Ban-SIP-Scanners-with-fail2ban",
    "fail2ban-sipnab.md": "Feed-fail2ban-from-sipnab",
    "tui-walkthrough.md": "TUI-Walkthrough",
    "backers.md": "Backers",
    "keybindings.md": "Keybindings",
    "theme-guide.md": "Theme-Guide",
    "cli-reference.md": "CLI-Reference",
    "cli-examples.md": "CLI-Examples",
    "cli-commands.md": "CLI-Commands",
    "errors.md": "Error-Messages",
    "capture-queries.md": "Capture-Queries",
    "follow-a-call.md": "Follow-A-Call",
    "expectations.md": "Expectations",
    "filter-dsl.md": "Filter-DSL",
    "output-formats.md": "Output-Formats",
    "stability.md": "Stability",
    "sip-response-codes.md": "SIP-Response-Codes",
    "sip-methods.md": "SIP-Methods",
    "sip-header-fields.md": "SIP-Header-Fields",
    "sip-parameters.md": "SIP-Parameters",
    "sip-lint-rules.md": "SIP-Lint-Rules",
    "mos-and-codecs.md": "MOS-and-Codecs",
    "config-reference.md": "Configuration",
    "rest-api.md": "REST-API",
    "api-routes-calls.md": "API-Routes-For-Calls",
    "api-routes-counts.md": "API-Routes-For-Counts",
    "api-routes-server.md": "API-Routes-For-The-Server",
    "web-console.md": "Web-Console",
    "prometheus-metrics.md": "Prometheus-Metrics",
    "mcp.md": "MCP",
    "uprobe-walkthrough.md": "Uprobe-Walkthrough",
    "mcp-deploy.md": "MCP-Deployment",
    "mcp-estate.md": "MCP-Across-an-Estate",
    "fleet.md": "Manage-Many-Instances",
    "fleet-center.md": "Run-A-Fleet-Center",
    "fleet-members.md": "Manage-Fleet-Members",
    "fleet-calls.md": "Find-A-Call-Across-A-Fleet",
    "fleet-traffic.md": "Watch-Fleet-Traffic",
    "fleet-history.md": "Keep-Fleet-History",
    "fleet-store.md": "Encrypt-And-Upgrade-A-Fleet-Center",
    "mcp-tools.md": "MCP-Tools",
    "mcp-tools-core.md": "MCP-Tools-Core",
    "mcp-tools-signaling.md": "MCP-Tools-Signaling",
    "mcp-tools-captures.md": "MCP-Tools-Captures",
    "mcp-tools-security.md": "MCP-Tools-Security",
    "mcp-tools-media.md": "MCP-Tools-Media",
    "mcp-tools-relay.md": "MCP-Tools-Relay",
    "mcp-tools-tfps.md": "MCP-Tools-TFPS",
    "mcp-tools-server.md": "MCP-Tools-Server",
    "mcp-tools-vcon.md": "MCP-Tools-vCon",
    "mcp-tools-tls.md": "MCP-Tools-TLS",
    "mcp-protocol.md": "MCP-Protocol",
    "auth.md": "Authentication",
    "mtls.md": "Require-Client-Certificates",
    "post-quantum-tls.md": "Post-Quantum-TLS",
    "tls-cnsa2.md": "Use-the-CNSA-2.0-TLS-Profile",
    "library.md": "Library-API",
    "tls-capture.md": "Capture-SIP-over-TLS",
    "plugins.md": "WASM-Plugins",
    "integrations.md": "Run-Commands-and-Send-Alerts",
    "benchmarks.md": "Benchmarks",
    "fault-model.md": "Fault-Model",
    "threat-model.md": "Threat-Model",
    "assurance-case.md": "Assurance-Case",
    "architecture.md": "Architecture",
    "internals/README.md": "Internals-Index",
    "internals/subsystem-guide.md": "Internals-Subsystem-Guide",
    "internals/invariants.md": "Internals-Invariants",
    "internals/testing.md": "Internals-Testing",
    "internals/walkthroughs.md": "Internals-Walkthroughs",
    "internals/build-ci-release.md": "Internals-Build-CI-Release",
    "internals/domain-primer.md": "Internals-Domain-Primer",
    "internals/threading.md": "Internals-Threading",
    "internals/profiling.md": "Internals-Profiling",
    "internals/tui-testing.md": "Internals-TUI-Testing",
    "internals/zero-copy-payloads.md": "Internals-Zero-Copy-Payloads",
    "internals/uprobe-capture.md": "Internals-Uprobe-Capture",
    "internals/rtpengine-control-plane.md": "Internals-Rtpengine-Control-Plane",
    "internals/relay-control-decoding.md": "Internals-Relay-Control-Decoding",
    "internals/vcon.md": "Internals-vCon-Exporter",
    "internals/operator-guide-notes.md": "Internals-Operator-Guide-Notes",
    "internals/postmortems.md": "Internals-Postmortems",
    "internals/code-map.md": "Internals-Code-Map",
    "internals/lint-rules.md": "Internals-Lint-Rules",
    "internals/encapsulation-decoding.md": "Internals-Encapsulation-Decoding",
    "internals/mcp.md": "Internals-MCP-Design-Notes",
    "internals/metrics-and-output-notes.md": "Internals-Metrics-And-Output-Notes",
}

# Sidebar grouping: (section title, [source paths]), ordered by user journey —
# install first, internals last. Order within a group is the reading order.
GROUPS: list[tuple[str, list[str]]] = [
    ("Getting started", ["get-started.md", "tasks.md", "install.md", "first-cli-triage.md", "glossary.md", "examples.md",
                         "recipes-calls.md", "recipes-audio.md", "recipes-capture.md", "recipes-tls.md",
                         "recipes-collect.md", "recipes-security.md", "recipes-share.md", "recipes-agents.md",
                         "client-examples.md", "real-world-captures.md", "troubleshooting.md", "troubleshoot-sipnab.md", "call-quality.md",
                         "run-as-a-service.md",
                         "tuning-capture.md", "encapsulations.md", "least-privilege.md", "confine.md", "hep.md", "archives.md",
                         "rtpengine.md", "relay-statistics.md", "relay-engines.md",
                         "recording-law.md",
                         "backers.md"]),
    ("Using the TUI", ["tui-walkthrough.md", "keybindings.md", "theme-guide.md"]),
    ("CLI & automation", ["cli-reference.md", "cli-examples.md", "cli-commands.md", "errors.md", "capture-queries.md", "expectations.md", "filter-dsl.md", "follow-a-call.md", "output-formats.md",
                          "stability.md",
                          "sip-response-codes.md",
                          "sip-methods.md",
                          "sip-header-fields.md",
                          "sip-parameters.md",
                          "sip-lint-rules.md",
                          "mos-and-codecs.md"]),
    ("Configuration", ["config-reference.md"]),
    ("Integrations (API & MCP)", ["rest-api.md", "api-routes-calls.md", "api-routes-counts.md",
                                  "api-routes-server.md", "web-console.md", "prometheus-metrics.md", "auth.md", "mtls.md",
                                  "post-quantum-tls.md", "tls-cnsa2.md", "mcp.md",
                                  "mcp-deploy.md", "mcp-estate.md", "fleet.md",
                                  "fleet-center.md", "fleet-members.md", "fleet-calls.md",
                                  "fleet-traffic.md", "fleet-history.md", "fleet-store.md",
                                  "mcp-tools.md",
                                  "mcp-tools-core.md", "mcp-tools-signaling.md", "mcp-tools-captures.md",
                                  "mcp-tools-security.md", "mcp-tools-media.md", "mcp-tools-relay.md",
                                  "mcp-tools-tfps.md", "mcp-tools-server.md", "mcp-tools-vcon.md",
                                  "mcp-tools-tls.md",
                                  "mcp-protocol.md",
                                  "uprobe-walkthrough.md", "tls-capture.md", "plugins.md",
                                  "integrations.md",
                                  "vcon.md", "vcon-read.md", "vcon-rules.md",
                                  "vcon-sign-encrypt.md", "vcon-deliver.md",
                                  "vcon-analyze.md", "vcon-harness.md", "g729.md"]),
    ("Your SIP server", ["opensips.md", "opensips-sipnab.md",
                         "kamailio.md", "kamailio-sipnab.md",
                         "asterisk.md", "asterisk-sipnab.md",
                         "freeswitch.md", "freeswitch-sipnab.md"]),
    ("Add to your voice stack", ["vcon-server.md", "vcon-sipnab.md", "vcon-store.md", "vcon-server-store.md", "tfps.md", "tfps-sipnab.md",
                                 "fail2ban.md", "fail2ban-sipnab.md",
                                 "rtpengine-relay.md", "rtpengine-sipnab.md",
                                 "rtpproxy-relay.md", "rtpproxy-sipnab.md",
                                 "homer.md", "homer-sipnab.md",
                                 "prometheus.md", "prometheus-sipnab.md"]),
    ("Development & internals", ["internals/README.md",
                                 "internals/subsystem-guide.md",
                                 "internals/invariants.md",
                                 "internals/testing.md",
                                 "internals/walkthroughs.md",
                                 "internals/build-ci-release.md",
                                 "internals/profiling.md",
                                 "internals/domain-primer.md", "library.md",
                                 "benchmarks.md", "fault-model.md",
                                 "threat-model.md",
                                 "assurance-case.md",
                                 "architecture.md",
                                 "internals/threading.md", "internals/tui-testing.md",
                                 "internals/zero-copy-payloads.md",
                                 "internals/uprobe-capture.md",
                                 "internals/rtpengine-control-plane.md",
                                 "internals/relay-control-decoding.md",
                                 "internals/vcon.md",
                                 "internals/operator-guide-notes.md",
                                 "internals/postmortems.md",
                                 "internals/code-map.md",
                                 "internals/lint-rules.md",
                                 "internals/encapsulation-decoding.md",
                                 "internals/mcp.md",
                                 "internals/metrics-and-output-notes.md"]),
]

LINK_RE = re.compile(r"\]\(\s*([^)\s]+?\.md)(#[^)\s]*)?\s*\)")

# Links into the code tree, built from `.config/code-trees.txt` -- the one
# list the site generators, the fixer scripts/link-repo-paths.py and the Rust
# documentation gates all read. It used to be an alternation spelled out here,
# and pasted into the two site generators and the fixer; the copies drifted,
# and the fixer's copy is what made `link-repo-paths.py --apply` write 33
# links no gate had asked for. See lib_markdown.code_link_re for what the
# pattern must still match, and why the trailing path stays optional.
CODE_LINK_RE = code_link_re()


def wiki_bullet(page: str) -> str:
    """A `- [[…]]` sidebar/index bullet with a spaced display label."""
    label = page.replace("-", " ")
    return f"- [[{page}]]" if label == page else f"- [[{label}|{page}]]"


def resolve_target(src_rel: str, target: str) -> tuple[str | None, str]:
    """Resolve a link written in `src_rel` to a repo path.

    Returns `(docs_relative, repo_path)`. `docs_relative` is set only when the
    target lands inside `docs/`, which is what PAGES is keyed on; anything that
    climbs out of the tree gets `None` and belongs on a blob URL.

    Resolution is relative to the SOURCE FILE's directory. It used to key on
    `Path(target).stem` alone, which discards the directory entirely — so every
    `README.md` in the repo collapsed onto whichever page `internals/README.md`
    maps to. A `../bench/README.md` link silently published as a link to the
    internals index: not a broken link that anyone would notice, a working link
    to the wrong page.
    """
    src_dir = posixpath.dirname(src_rel)
    repo_path = posixpath.normpath(posixpath.join("docs", src_dir, target))
    if repo_path.startswith("docs/"):
        return repo_path[len("docs/"):], repo_path
    return None, repo_path


def rewrite_link(src_rel: str):
    """Build the LINK_RE substitution for one source document."""
    def sub(m: re.Match) -> str:
        target, anchor = m.group(1), (m.group(2) or "")
        if target.startswith(("http://", "https://")):
            return m.group(0)
        docs_rel, repo_path = resolve_target(src_rel, target)
        if docs_rel is not None and docs_rel in PAGES:
            return f"]({PAGES[docs_rel]}{anchor})"
        return f"]({BLOB}/{repo_path}{anchor})"
    return sub


def rewrite_code_link(src_rel: str):
    """Build the CODE_LINK_RE substitution for one source document."""
    def sub(m: re.Match) -> str:
        _, repo_path = resolve_target(src_rel, m.group(1))
        return f"]({BLOB}/{repo_path})"
    return sub


def strip_leading_h1(text: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == "":
            continue
        if line.startswith("# "):
            rest = lines[i + 1:]
            while rest and rest[0].strip() == "":
                rest = rest[1:]
            return "\n".join(rest) + "\n"
        break
    return text


def transform(src_text: str, src_rel: str) -> str:
    body = strip_leading_h1(src_text)
    body = LINK_RE.sub(rewrite_link(src_rel), body)
    return sub_outside_code(CODE_LINK_RE, rewrite_code_link(src_rel), body)


def build_home() -> str:
    out = [
        "# sipnab",
        "",
        "**SIP & RTP capture, analysis, and security for VoIP** — one Rust "
        "binary covering an interactive TUI, CLI batch mode, NDJSON, a REST "
        "API, and an MCP server.",
        "",
        f"This wiki mirrors the in-repo [`docs/`]({BLOB}/docs) directory and is "
        "regenerated automatically on every change to `main`. For the polished "
        f"documentation site see **[{SITE}]({SITE})**.",
        "",
        "## Quick start",
        "",
        # Was a `curl -LO .../releases/latest/download/
        # sipnab-x86_64-unknown-linux-musl`. Every release asset is versioned,
        # so that URL had always 404'd on the wiki's own front page. The
        # installer one-liner is version-independent, so it cannot rot the same
        # way; `published_download_urls_name_versioned_assets` keeps a bare
        # artifact URL from coming back. Kept as a source comment rather than an
        # emitted one: the Quick Start is the first thing a visitor reads and
        # should not carry archaeology, least of all a URL that does not work.
        "```bash",
        "# Install: detects OS/CPU/glibc, verifies the sha256, installs to",
        "# /usr/local/bin (see Installation for .deb, .rpm and manual options)",
        "curl -fsSL https://sipnab.com/install.sh | sh",
        "",
        "sudo sipnab --setup-caps      # one-time: live capture without sudo (Linux)",
        "",
        "sipnab                        # live TUI on the default interface",
        "sipnab -I capture.pcap        # open a pcap in the TUI",
        "sipnab -N -I capture.pcap --problems   # headless: only problem calls",
        "```",
        "",
        "## Start here",
        "",
        "New to sipnab? Read in this order:",
        "",
        "1. [[Installation]] — packages, capture permissions, feature flags",
        "2. [[Cookbook]] — copy-paste recipes for triage, filtering, "
        "recording, security",
        "3. [[Keybindings]] — driving the TUI: call list, call flow, "
        "RTP streams, search",
        "4. [[Filter DSL|Filter-DSL]] — narrowing to the calls you care about",
        "5. [[CLI Reference|CLI-Reference]] and "
        "[[Output Formats|Output-Formats]] — headless use and NDJSON pipelines",
        "6. [[Troubleshooting]] — symptom → command when a call misbehaves",
        "7. [[REST API|REST-API]] and [[MCP]] — programmatic access and "
        "AI-agent integration",
        "",
        "## All pages",
        "",
    ]
    for title, srcs in GROUPS:
        out.append(f"### {title}")
        out.append("")
        for src in srcs:
            out.append(wiki_bullet(PAGES[src]))
        out.append("")
    return "\n".join(out)


def build_sidebar() -> str:
    out = [f"### [sipnab]({SITE})", "", "[[Home]]", ""]
    for title, srcs in GROUPS:
        out.append(f"**{title}**")
        out.append("")
        for src in srcs:
            out.append(wiki_bullet(PAGES[src]))
        out.append("")
    return "\n".join(out)


def build_footer() -> str:
    return (
        f"[Website]({SITE}) · "
        f"[Repository](https://github.com/{REPO}) · "
        f"[Issues](https://github.com/{REPO}/issues) · "
        "Generated from `docs/` — edit there, not here.\n"
    )


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """The optional output path. argparse, not a fixed slot of the argument list: a `--help` read
    as a path writes the wiki into a directory named `--help`. Tested by
    scripts/tests/test_generator_args.py."""
    p = argparse.ArgumentParser(
        prog="build-wiki.py",
        description="Build the GitHub wiki pages from docs/.",
    )
    p.add_argument(
        "output_dir", nargs="?", type=Path, metavar="OUTPUT_DIR",
        help="where the pages go (default build/wiki)",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = Path(__file__).resolve().parent.parent
    docs = root / "docs"
    out_dir = args.output_dir or root / "build" / "wiki"
    out_dir.mkdir(parents=True, exist_ok=True)

    missing = [s for s in PAGES if not (docs / s).is_file()]
    if missing:
        print(f"ERROR: missing source docs: {missing}", file=sys.stderr)
        return 1

    # And the other direction. PAGES -> disk catches a registered page that was
    # deleted; disk -> PAGES catches the far quieter case, a page that exists
    # and is published nowhere. This script had only the first check, so a new
    # docs/ page simply never appeared on the wiki and nothing said so —
    # build-site-internals.py errored on the same page while this exited 0.
    #
    # Scoped to the trees the wiki serves: docs/ top level and docs/internals/.
    # docs/design|research are planning records, deliberately
    # unpublished, and are excluded here rather than registered.
    published = {p.relative_to(docs).as_posix() for p in docs.glob("*.md")} | {
        p.relative_to(docs).as_posix() for p in (docs / "internals").rglob("*.md")
    }
    # docs/README.md is the one deliberate exemption: build_home() below
    # generates the wiki's front page, so publishing the index as a second page
    # would duplicate it. Named here with its reason rather than silently
    # skipped, so the exemption is visible to whoever reads this next.
    WIKI_EXEMPT = {"README.md"}
    unregistered = sorted(published - set(PAGES) - WIKI_EXEMPT)
    if unregistered:
        for name in unregistered:
            print(
                f"ERROR: docs/{name} exists but is in no PAGES entry — it would "
                f"publish nowhere. Register it, or move it under "
                f"docs/design|research if it is not for readers.",
                file=sys.stderr,
            )
        return 1

    for src, page in PAGES.items():
        text = (docs / src).read_text(encoding="utf-8")
        (out_dir / f"{page}.md").write_text(transform(text, src), encoding="utf-8")
        print(f"  {src:40s} -> {page}.md")

    (out_dir / "Home.md").write_text(build_home(), encoding="utf-8")
    (out_dir / "_Sidebar.md").write_text(build_sidebar(), encoding="utf-8")
    (out_dir / "_Footer.md").write_text(build_footer(), encoding="utf-8")
    print(f"Wrote {len(PAGES) + 3} pages to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
