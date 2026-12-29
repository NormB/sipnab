# sipnab

**sipnab** reads phone calls that go over an IP network, live or from a capture file. It
shows what happened in each call: the signaling (SIP) and the audio (RTP). You can
use it in a full-screen view (the TUI), as a command, over a REST API, and from an AI agent
(over MCP).

This is the list of all pages. The four groups answer four different questions:

| If you are | you want | start at |
|---|---|---|
| new to sipnab | a guided first run | [Tutorials](#tutorials) |
| trying to get something done | steps for your goal | [How-to guides](#how-to-guides) |
| looking something up | exact, complete facts | [Reference](#reference) |
| trying to understand it | why it works this way | [Explanation](#explanation) |

## Tutorials

Follow these in order on your first day. They assume nothing and show what you
should see at each step.

- **[Getting started](get-started.md)**: from the download to the reason why a call
  failed, with a small sample capture. Begin here.
- **[What do you want to do?](tasks.md)**: ten common jobs, each with its first
  command and the page that has the rest.
- **[Install sipnab](install.md)**: the one-line installer, prebuilt
  binaries, packages, or a source build. Reading a capture file needs no
  privileges. Live capture needs root or `CAP_NET_RAW`, which
  `sudo sipnab --setup-caps` grants once.
- **[Triage a capture from the command line](first-cli-triage.md)**: download
  a sample call, list its calls, find the failed ones, explain one, and pipe
  the answer into `jq`.
- **[Your first analysis in the TUI](tui-walkthrough.md)**: open the same
  capture interactively, read the call-flow ladder, measure a delay, and
  inspect the audio quality.

The [Glossary](glossary.md) defines PDD, MOS, B2BUA and the other terms these
pages use.

## How-to guides

Each answers one "how do I" question and assumes you already know what you want.

**Run sipnab in production**

- **[Run sipnab as a service](run-as-a-service.md)**: the packaged systemd
  unit and one of your own, drop-ins, the log, signals, crash reports, audit
  file rotation, and a service that does not start.
- **[Require client certificates](mtls.md)**: make a CA and client
  certificates, make the REST API and MCP over HTTP refuse any client without
  one, and read why sipnab refused a handshake.
- **[Post-quantum TLS](post-quantum-tls.md)**: the hybrid key exchange
  X25519MLKEM768 that sipnab's TLS clients offer first by default and its listeners
  agree on with a client that lists it first, the classical fallback, CNSA
  2.0, and how to check the group a connection agreed.
- **[Use the CNSA 2.0 TLS profile](tls-cnsa2.md)**: limit every TLS listener
  and client to TLS 1.3, AES-256-GCM, ML-KEM-1024 and ML-DSA-87, make the
  ML-DSA-87 certificates with a private CA, and decide when not to.

**Find out what went wrong**

- **[Troubleshooting](troubleshooting.md)**: symptom to command. Failed calls,
  one-way audio, high loss, NAT issues: what to run and what to look for.
- **[Fix a problem with sipnab](troubleshoot-sipnab.md)**: sipnab shows no calls,
  does not start, refuses a client or a file, or stops with a message.
- **[Recipes for common tasks](examples.md)**: find the recipe for your
  question, or copy a one-line command. The recipes are on eight pages:
  - [Recipes for calls that went wrong](recipes-calls.md)
  - [Recipes for audio and quality](recipes-audio.md)
  - [Recipes for live and large captures](recipes-capture.md)
  - [Recipes for encrypted traffic](recipes-tls.md)
  - [Recipes for HEP, relays and metrics](recipes-collect.md)
  - [Recipes for abuse and fraud](recipes-security.md)
  - [Recipes for sharing evidence](recipes-share.md)
  - [Recipes for AI agents](recipes-agents.md)
- **[Worked examples from real captures](real-world-captures.md)**: twelve
  findings read out of live carrier and PBX traffic, each with the command,
  the output and what to do next.
- **[Measure call quality](call-quality.md)**: each stream's MOS, R-factor,
  jitter and loss, when in the call they changed, what the far end reported
  over RTCP, and the thresholds and alerts that act on them.
- **[Answer questions about a capture](capture-queries.md)**: which failure
  dominated, which route got worse, who sent the most, when it started, what
  one phone did, how two calls or two captures differ, and which file holds a
  call.
- **[Follow one call across its legs](follow-a-call.md)**: the other legs
  of a call through a B2BUA, SBC or PBX, how sipnab tied each one, and what to
  change on Asterisk, FreeSWITCH, Kamailio or OpenSIPS so the tie is exact.
- **[Fail a build on what a capture shows](expectations.md)**: an
  expectation suite that fails a CI step when the calls, the answer rate, the
  conformance or the audio of a test capture miss it.
- **[Narrow to the calls that matter](filter-dsl.md)**: the filter language
  (`method == 'INVITE' and rtp.mos < 3.5`) and the diagnostic aliases
  (`--filter codec-asym`), with its complete grammar and field list.

**Capture what you need**

- **[Laws on capturing and recording calls](recording-law.md)**: the law that
  governs capturing or recording a call in each jurisdiction covered, what its
  text requires, and the official source. Read it before you capture audio.
- **[Tune capture on a busy server](tuning-capture.md)**: tell whether you
  are dropping packets, and what to change when you are.
- **[Read SIP inside a tunnel or tag](encapsulations.md)**: whether sipnab
  can read SIP wrapped in MPLS, PPPoE, GTP-U or VXLAN, and what it says when it
  cannot.
- **[Capture with the least privilege](least-privilege.md)**: capture rights
  without root, the privilege drop and a chroot, and the Landlock and seccomp
  confinement, with what this kernel supports.
- **[Turn on the file sandbox and the system-call filter](confine.md)**:
  Landlock and the seccomp filter in the packaged unit and the container, what
  each blocks, how to see a denial and how to turn them off.
- **[Collect and forward HEP](hep.md)**: receive HEP from OpenSIPS or
  Kamailio, require a shared secret, carry it over TCP or TLS, and forward what
  sipnab captures to Homer.
- **[Read captures from tar, ZIP and 7z archives](archives.md)**: a `.tgz` of a
  ring buffer or a password-protected ZIP or 7z, read where it is, with the
  password from a file, a password manager, a systemd credential or the
  terminal.
- **[Capture SIP over TLS](tls-capture.md)**: pick a method by the access
  you have, whether a key log, the process itself, or eBPF.
- **[Read SIP over TLS without keys](uprobe-walkthrough.md)**: the uprobe and
  eBPF backends step by step, what they cost in security, and whether your
  kernel supports them.
- **[Attribute media on an rtpengine relay](rtpengine.md)**: name the calls
  behind streams captured on a relay that carries no SIP.

**Ask sipnab from a program or an AI agent**

- **[Connect an AI agent to sipnab](mcp-deploy.md)**: every deployment, from
  an agent on the same machine to a remote server running sipnab as a service.
- **[Run MCP across an estate](mcp-estate.md)**: several SIP servers feeding
  one capture host, agents outside the network, and one call followed across
  an SBC, a proxy and a PBX.
- **[Query sipnab over the REST API](rest-api.md#getting-started)**: start
  the API with a key, check that it answers, and read what each refusal
  means. [API TLS](rest-api.md#api-tls) serves it over HTTPS, and
  [Call the REST API from code](https://sipnab.com/docs/api-clients/) has
  clients in Python, TypeScript, Rust and Go, and curl one-liners.
- **[Open the web console](web-console.md)**: look at the calls in a browser, on the
  address of the API.
- **[Check what a release keeps compatible](stability.md)**: which changes
  to the REST API and the JSON report schemas break a program, and how to
  compare two releases.
- **[Set up authentication](auth.md)**: signed bearer tokens for the API and
  MCP, with lifetimes, key rotation and revocation.

**Run many instances**

- **[Manage many sipnab instances](fleet.md)**: one table of every
  instance's build, binary and configuration digests, privilege and uptime,
  and which instances did not answer.
- **[Run a fleet center](fleet-center.md)**: many sipnab instances report to
  one, which says who went silent. From there:
  [find a call](fleet-calls.md), [manage the members](fleet-members.md),
  [keep the history](fleet-history.md), and
  [look after its disk](fleet-store.md).
- **[Watch the traffic of a fleet](fleet-traffic.md)**: answer rate, setup time
  and audio quality of all instances in one table, with alerts.

**Save calls as vCons**

- **[Export a call as a vCon](vcon.md)**: write one observed dialog as a
  conversation container, check it, and take names and numbers out of it.
- **[Read a vCon that sipnab wrote](vcon-read.md)**: what each part means, and
  what you may conclude from it.
- **[Write vCons by rule](vcon-rules.md)**: a vCon for every call that matches
  a filter.
- **[Sign and encrypt vCons](vcon-sign-encrypt.md)**: keys, signatures and the
  encrypted form.
- **[Stop writing call content partway through a run](vcon-deliver.md#stop-writing-call-content-partway-through-a-run)**:
  switch off the pcap, the vCon containers and the audio files a running
  capture writes, over the REST API, without stopping the capture.
- **[Deliver and fetch vCons](vcon-deliver.md)**: the spool, sending it to a
  store, and fetching containers back.
- **[Analyze stored vCons](vcon-analyze.md)**: open a stored vCon as you open a
  capture.
- **[Build a vCon capture stack](vcon-harness.md)**: OpenSIPS, rtpengine,
  sipnab and a conserver on one node or two, and the failures that look like
  success.

**Your SIP server, and sipnab beside it**

- **[Use OpenSIPS as your voice stack's SIP server](opensips.md)**: install
  OpenSIPS 4.0 from its packages or build it from source, as a proxy the
  guides below build on. No sipnab involved.
- **[Run sipnab beside OpenSIPS](opensips-sipnab.md)**: watch a call through
  OpenSIPS as one call, from both its legs.
- **[Find why a call through topology hiding did not join](api-routes-counts.md#find-why-a-call-through-topology-hiding-did-not-join)**:
  list the OpenSIPS `E_SIPNAB_TH_MAP` mappings sipnab holds, and see which
  leg of which call is missing.
- **[Use Kamailio as your voice stack's SIP server](kamailio.md)**: the same
  with Kamailio 6.1, alone or beside OpenSIPS. No sipnab involved.
- **[Run sipnab beside Kamailio](kamailio-sipnab.md)**: watch a call through
  Kamailio as one call, from both its legs.
- **[Use Asterisk as your voice stack's PBX](asterisk.md)**: build Asterisk 22
  from source, connect a caller to a callee through it, and operate it. No
  sipnab involved.
- **[Run sipnab beside Asterisk](asterisk-sipnab.md)**: watch a call through
  Asterisk as its two legs, in the terminal interface, over MCP and REST, and
  from Asterisk's own HEP.
- **[Use FreeSWITCH in your voice stack](freeswitch.md)**: build FreeSWITCH
  1.11.3 from source and bridge a test call through it. No sipnab involved.
- **[Run sipnab beside FreeSWITCH](freeswitch-sipnab.md)**: watch a call's two
  legs and its audio through FreeSWITCH, tie the legs together, and receive
  FreeSWITCH's HEP.

**Add to your voice stack**

- **[Add a vCon server to an OpenSIPS voice stack](vcon-server.md)**:
  vcon-server, Valkey and PostgreSQL, with OpenSIPS recording every call into
  it over SIPREC. Kamailio cannot record this way. No sipnab involved.
- **[Send sipnab's vCons to a vCon server](vcon-sipnab.md)**: a vCon for every
  finished call, forwarded to vcon-server on the same machine or another, and
  the way a Kamailio stack gets vCons.
- **[Send sipnab's vCons to vcon.store](vcon-store.md)**: the hosted store,
  through `sipnab --vcon-forward`, with what the store's signature and consent
  fields do and do not mean.
- **[Store sipnab's vCons in vcon-server](vcon-server-store.md)**: forward sipnab's
  vCons to a vcon-server over HTTPS with a private CA and a bearer write key,
  and read each one back.
- **[Add TFPS to your voice stack](tfps.md)**: block attacking SIP
  sources in the kernel before they reach your SIP server. No sipnab involved.
- **[Let sipnab see and control TFPS](tfps-sipnab.md)**: what TFPS blocks and
  why, and ban or unban on request, locally or over SSH.
- **[Ban SIP scanners with fail2ban](fail2ban.md)**: OpenSIPS logs scanners
  and wrong passwords, and fail2ban bans them with an nftables rule. No sipnab
  involved.
- **[Feed fail2ban from sipnab](fail2ban-sipnab.md)**: sipnab's scanner and
  registration-flood detections, banned by fail2ban.
- **[Add rtpengine to your voice stack](rtpengine-relay.md)**: anchor
  every call's media on an rtpengine relay, from OpenSIPS or Kamailio. No
  sipnab involved.
- **[Let sipnab name rtpengine's media](rtpengine-sipnab.md)**: tie the media
  on a relay to its call, from the relay's control plane or by asking it.
- **[Ask a media relay about itself](relay-statistics.md)**: rtpengine's own
  counters, the calls it holds, and its count for one call beside sipnab's,
  from the command line, REST, MCP or the TUI.
- **[See whether media reaches the relay](relay-statistics.md#see-whether-media-reaches-the-relay)**:
  for each call rtpengine holds, whether each party's media arrives, has
  stalled, or never arrived, from the relay's own counters.
- **[Ask each call's rtpengine engine](relay-engines.md)**: with several
  rtpengine engines behind one proxy, ask the engine each call's `offer`
  reached or its SDP names, and find a session left on the old engine after
  a call moved.
- **[Add rtpproxy to your voice stack](rtpproxy-relay.md)**: anchor every
  call's media on an rtpproxy relay instead, from OpenSIPS or Kamailio. No
  sipnab involved.
- **[Let sipnab name rtpproxy's media](rtpproxy-sipnab.md)**: tie the media
  on an rtpproxy relay to its call, from the relay's control traffic.
- **[Add Homer to your voice stack](homer.md)**: a searchable history
  of every call, sent by OpenSIPS or Kamailio over HEP. No sipnab involved.
- **[Connect sipnab to Homer](homer-sipnab.md)**: sipnab as a second HEP
  receiver beside Homer, or as a source that forwards to it.
- **[Add Prometheus and Grafana to your voice stack](prometheus.md)**:
  OpenSIPS's or Kamailio's statistics, stored and graphed. No sipnab involved.
- **[Add sipnab's metrics to Prometheus](prometheus-sipnab.md)**: sipnab's call
  and media series beside the proxy's, with sipnab's dashboard.

**Alerts, extensions and looks**

- **[Run commands and send alerts on sipnab's events](integrations.md)**: a
  script of yours on each call or quality event, security alerts to syslog,
  JSON or a command, and fail2ban.
- **[Write a WASM plugin](plugins.md)**: add your own detection to sipnab's
  diagnosis without forking it.
- **[Decode G.729 audio](g729.md)**: install the codebook tables sipnab does
  not ship, on a host with or without internet access.
- **[Recolor the TUI](theme-guide.md)**: colors and preset palettes.

## Reference

Complete and dry. Consult them rather than reading them through.

- [Glossary](glossary.md): the terms these pages use, one definition each.
- [CLI reference](cli-reference.md): what each option does, and what it does
  without a value.
- [Command-line examples](cli-examples.md): commands to copy, and what the
  options that answer a question print.
- [Commands: fleet, cert and g729](cli-commands.md): the three commands beside
  the options of a capture.
- [Config reference](config-reference.md): every `[section]` and key.
- [Error messages](errors.md): every message sipnab prints when it refuses a
  run or stops at startup, what it means, and what to do.
- [Keybindings](keybindings.md): every TUI key, per view.
- [Output formats](output-formats.md): JSON and NDJSON schemas, pcapng, jq.
- [MOS and codecs](mos-and-codecs.md): where the quality score comes from, and
  which codecs report a placeholder.
- [SIP header fields](sip-header-fields.md): every field in the IANA
  registry, with the nineteen compact forms.
- [SIP request methods](sip-methods.md): every method in the IANA registry and
  the dialog state machine it drives.
- [SIP response codes](sip-response-codes.md): every code in the IANA
  registry, the RFC section defining it, and whether it means the call failed.
- [SIP parameters](sip-parameters.md): every URI parameter, header-field
  parameter and option tag in the IANA registry, and which sipnab parses.
- [SIP conformance rules](sip-lint-rules.md): run the linter, fail CI on
  it, fix or suppress each finding, and every rule with the RFC section
  behind it.
- [REST API](rest-api.md): a list of all routes, status codes, authentication
  and `curl` recipes. Each route has a section on one of three pages:
  [calls and streams](api-routes-calls.md),
  [counts and findings](api-routes-counts.md), and
  [the server, vCons and other systems](api-routes-server.md).
- [Prometheus metrics](prometheus-metrics.md): every metric family, whether
  it is a counter or a gauge, and the scrape config.
- [MCP server](mcp.md): what an agent gets from sipnab, and a first working
  example.
- [MCP tool reference](mcp-tools.md): the tool bundles, and every tool by
  name with a link to its page, which gives its arguments and its response.
  One page per bundle documents each tool's arguments and response:
  - [core bundle](mcp-tools-core.md)
  - [signaling bundle](mcp-tools-signaling.md)
  - [captures bundle](mcp-tools-captures.md)
  - [security bundle](mcp-tools-security.md)
  - [media bundle](mcp-tools-media.md)
  - [relay bundle](mcp-tools-relay.md)
  - [tfps bundle](mcp-tools-tfps.md)
  - [server bundle](mcp-tools-server.md)
  - [vcon bundle](mcp-tools-vcon.md)
  - [tls bundle](mcp-tools-tls.md)
- [MCP protocol](mcp-protocol.md): the wire contract, security model and error
  semantics.
- [Runnable client examples](client-examples.md): Python clients and their
  regression tests.
- [Library API](library.md): using sipnab as a Rust crate.

## Explanation

Read these when you want to know *why*, not *how*.

- [Architecture](architecture.md): how a packet becomes a call, a media
  stream and a finding, and where each answer surface reads them from.
- [Fault model](fault-model.md): what sipnab does when things go wrong, and
  what it deliberately does not do.
- [Threat model](threat-model.md): the security assessment, covering what an
  attacker wants, where they can reach sipnab, what stops them, and the known
  gaps.
- [Assurance case](assurance-case.md): the argument that sipnab applies
  secure design principles and that each of the CWE Top 25 weaknesses is
  countered, with the ones that are only partly countered named.
- [Benchmarks](benchmarks.md): measure throughput and memory on your own
  capture, and the reference results with how to reproduce them.

## Contributing

Start with the **[Developer index](internals/README.md)**: a reading order
through the domain model, the subsystem walk, the invariants, the test tiers,
the change checklists, and the build, CI and release machinery. The narrower
pages cover [threading](internals/threading.md),
[zero-copy payloads](internals/zero-copy-payloads.md) and
[TUI testing](internals/tui-testing.md).

Supporting the project financially? See [Backers & Sponsors](backers.md).
