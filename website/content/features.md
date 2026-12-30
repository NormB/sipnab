+++
title = "Features"
description = "What sipnab does, the flag or setting that turns each feature on, and the page that documents it."
template = "overview.html"
+++

sipnab captures and analyzes SIP signaling and RTP media. It is one binary: no database and no server to run. This page lists:

- what it does,
- the flag or key that turns each feature on,
- and the documentation page that covers it.

Terms used on this page:

- **SDP** (Session Description Protocol) is the body of an INVITE or its answer. It names each side's media address and codecs.
- **RTP** (Real-time Transport Protocol) carries the audio. **RTCP** is its control protocol. It carries the endpoints' own quality reports.
- **HEP** is the encapsulation a SIP proxy uses to copy each SIP message it handles to a remote collector.
- **MOS** (mean opinion score) is an estimate of how the audio sounded. sipnab derives it from loss, jitter, delay and the codec with the ITU-T G.107 E-model.
- **MCP** (Model Context Protocol) is the protocol an AI agent uses to call tools.
- **B2BUA** (back-to-back user agent) is a SIP element that ends a call on one side and starts a new call on the other. So each side (a leg) carries its own Call-ID.

## Capture inputs

- **Live capture from a network interface.** `-d <iface>`.
  - On Linux, with no `-d`, sipnab captures on the `any` pseudo-device.
  - That covers every interface including loopback.
  - [Look up a command-line flag](/docs/cli/#capture)
- **Several named interfaces at once**, one capture handle per interface. `-d eth0,eth1 --multi-device`. [Look up a command-line flag](/docs/cli/#capture)
- **Capture files, directories and globs.** `-I <file|dir|glob>`, repeatable, with `--recursive` and `--input-name <glob>`.
  - sipnab orders a set of files by each file's first packet timestamp, not by file name.
  - So sipnab reads a call that spans two files of a rotated capture as one call.
  - gzip-compressed captures open without unpacking.
  - [Look up a command-line flag](/docs/cli/#capture)
- **Archives read like directories.** `-I` accepts these files:
  - `.tar`, `.tgz`, `.tar.gz` and `.zip` files,
  - and 7z files in builds with the `archive` feature (every release binary).
  - Nested layers unwrap up to four deep.
  - [Archives read like directories](/docs/cli/#archives-read-like-directories)
- **Password-protected archives.** ZIP (WinZip AES and legacy ZipCrypto) and 7z (AES-256).
  - Passwords come from one of these sources:
    - `--archive-password-file`,
    - `--archive-password-command`,
    - `--archive-password-stdin`,
    - a systemd credential,
    - an environment variable,
    - or a terminal prompt.
  - [Archives](/docs/cli/#archives)
- **Receive HEP from SIP proxies.** `-L <addr>` (`--hep-listen`).
  - It accepts HEP v1, v2 and v3 over UDP.
  - It accepts HEP v3 over TCP or TLS (`--hep-listen-transport`).
  - The proxy needs nothing installed.
  - [HEP, fail2ban and syslog integrations](/docs/integrations/)
- **HEP signaling plus local media.** `-L` combined with `-d`.
  - It takes SIP from the HEP feed and RTP from the interface.
  - It links streams to dialogs by the SDP media address.
  - [Look up a command-line flag](/docs/cli/#network-listeners)
- **HEP listener controls.**
  - Source allowlist (`--hep-allow`).
  - Shared-key authentication (`--hep-auth`, `--hep-auth-file`).
  - An HMAC mode that resists replay between two sipnab instances (`--hep-auth-mode hmac`).
  - Global and per-peer rate limits (`--hep-rate-limit`, `--hep-rate-limit-per-peer`).
  - [Look up a command-line flag](/docs/cli/#network-listeners)
- **HEP inside a capture file.** `-E` (`--hep-parse`) unwraps HEP packets found on the wire or in a file. It uses the addresses and time the HEP header carries. [Look up a command-line flag](/docs/cli/#network-listeners)
- **SIP inside tunnels and tags.** VLAN (802.1Q, 802.1ad, QinQ), MPLS, PPPoE, IP-in-IP, GRE, GTP-U, VXLAN, GENEVE and Teredo.
  - The generated live filter already looks inside VLAN, QinQ, PPPoE and MPLS.
  - `--capture-tunnels` adds the UDP tunnel ports.
  - A `NOT DECODED` line at the end of the run counts the frames sipnab cannot decode.
  - [Read SIP inside tunnels](/docs/encapsulations/)
- **SIP over WebSocket** ([RFC 7118](https://www.rfc-editor.org/rfc/rfc7118.html)). Ports set with `--ws-portrange`. [Look up a command-line flag](/docs/cli/#capture)
- **IP fragment and TCP segment reassembly**, on by default. `--no-reassembly` turns it off. [Look up a command-line flag](/docs/cli/#capture)
- **Write the capture to a file.**
  - `-O <file>` writes pcap. `--pcapng` writes pcapng.
  - The file holds every packet, also with `--filter` or `--problems`. A capture filter (BPF) narrows it. [Save only some of the packets](/docs/output-formats/#save-only-some-of-the-packets)
  - `--split filesize:N` rotates files. `--split-keep N` keeps only the newest N.
  - `-n`, `--duration` and `--autostop` end the run.
  - [Look up a command-line flag](/docs/cli-examples/#bound-split-and-multi-interface-captures)
- **Capture sizing.**
  - `-B` sets the kernel capture buffer.
  - `--capture-profile signaling` keeps every SIP header while dropping most of each RTP payload.
  - [Stop a capture dropping packets](/docs/tuning-capture/)

## Encrypted SIP and media

- **Decrypt SIP over TLS 1.2 and 1.3 with a key log.**
  - `--keylog <file>` reads an `SSLKEYLOGFILE` (NSS key log format).
  - The file may be a FIFO.
  - `--keylog-watch` keeps reading new entries during a live capture.
  - [Capture SIP over TLS](/docs/tls-capture/)
- **TLS 1.2 RSA key exchange.** `-k <key.pem>` decrypts handshakes that used RSA key exchange. This works when you hold the server's private key. [Capture SIP over TLS](/docs/tls-capture/)
- **Read TLS plaintext without keys (eBPF).**
  - `--uprobe-tls` uses kernel uprobes. A uprobe is a probe the kernel attaches to a function inside a running program.
  - It reads SIP plaintext inside OpenSSL and wolfSSL on the same host.
  - It needs no certificate, key or restart.
  - It needs root and Linux.
  - The eBPF backend also needs a kernel with BTF type information.
  - The eBPF backend is in the Linux gnu tarballs, `.deb` and `.rpm`. It is not in the static musl builds.
  - [Read TLS without keys (eBPF)](/docs/uprobe-walkthrough/)
- **SRTP media.**
  - `--srtp-keys <file>` takes SRTP master keys (AES-CM).
  - sipnab also uses SDES `a=crypto` keys found in the SDP.
  - `--dtls-keylog` extracts SRTP keys from DTLS-SRTP handshakes.
  - [Look up a command-line flag](/docs/cli/#tls-decryption)

## SIP analysis

<img src="/demos/hero-static.webp?v=2" width="1200" height="700" loading="lazy" decoding="async" alt="sipnab terminal UI showing the call-flow ladder of a complete call, from the INVITE to the BYE, with the decoded INVITE in the detail pane">

- **Dialog tracking and call-flow ladders.** sipnab tracks every SIP dialog through its state machine. It draws it as a ladder diagram of its transactions. [Walk through the terminal UI](/docs/tui/)
- **One call across a B2BUA.**
  - A B2BUA or session border controller can split the two legs of a call onto different Call-IDs. sipnab correlates the two legs.
  - It reports which strategy matched them.
  - When only timing tied them together, it says so.
  - The timing window is `--leg-correlation-window`.
  - [Look up a command-line flag](/docs/cli/#dialog)
- **Filter language.** `--filter "<expr>"` selects dialogs and their RTP streams.
  - It uses fields, comparison operators and boolean logic.
  - Examples: `state == 'Failed'` or `rtp.mos < 3.0`.
  - The same language works in the REST API and the MCP tools.
  - [Filter calls and streams](/docs/filter-dsl/)
- **Diagnostic shortcuts.** `--problems`, `--slow-setup`, `--short-calls`, `--one-way` and `--nat-issues` select the calls with that problem. You do not need to write a filter. [Look up a command-line flag](/docs/cli/#diagnostic-aliases)
- **Text matching.**
  - `-e <regex>` matches the raw message. It then shows the rest of that dialog.
  - `--from`, `--to`, `--contact` and `--ua` match single header fields.
  - [Look up a command-line flag](/docs/cli/#matching)
- **Call-setup timing diagnosis.** It reports three conditions:
  - Post-dial delay over `--pdd-threshold`. Post-dial delay is the time from the INVITE to the first 180 Ringing or 183 Session Progress.
  - A 2xx with no ACK after `--ack-timeout`. The default is [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) Timer H.
  - An INVITE with no final response after `--no-final-response-timeout`. The default is RFC 3261 Timer C.
  - [Look up a command-line flag](/docs/cli/#diagnosis-thresholds)
- **Ranked problem list for a whole capture.**
  - `--analyze` prints every problem in the capture, worst first.
  - `--json-analyze` gives the same result as one JSON object.
  - [Look up a command-line flag](/docs/cli/#output)
- **RFC conformance linter.**
  - `--lint` checks every dialog against rules that each cite an RFC section.
  - `--lint-fail-on <severity>` makes sipnab exit with status 3 on a finding, for use in CI.
  - A `.sipnablint` file suppresses accepted findings.
  - [Look up a SIP conformance rule](/docs/sip-lint-rules/)
- **STUN and TURN activity.**
  - `--stun` reports each STUN and TURN transaction. It reports whether the server answered, and the address it returned.
  - `--json-stun` writes it as JSON.
  - [Look up a command-line flag](/docs/cli/#output)
- **STIR/SHAKEN Identity headers.**
  - `--stir-shaken` decodes the PASSporT token in the [RFC 8224](https://www.rfc-editor.org/rfc/rfc8224.html) Identity header.
  - It reports the attestation level, the originating and destination numbers and the origination ID.
  - It does not verify the signature.
  - [Look up a command-line flag](/docs/cli/#security)
- **DTMF digits.**
  - `-t` decodes [RFC 4733](https://www.rfc-editor.org/rfc/rfc4733.html) telephone-event packets.
  - sipnab masks the digit values unless you add `--dtmf-cleartext`.
  - [Look up a command-line flag](/docs/cli/#mode)
- **Names instead of addresses.** `--names <hosts-file>` maps IP addresses to host names in every view. [Look up a command-line flag](/docs/cli/#name-resolution)

## RTP and media quality

<img src="/demos/08-rtp-tui.webp?v=9" width="1200" height="700" loading="lazy" decoding="async" alt="sipnab terminal UI listing RTP streams with per-stream jitter, loss and MOS">

- **Per-stream jitter, packet loss and estimated MOS.**
  - MOS comes from the ITU-T G.107 E-model, with the G.107.1 wideband and G.107.2 fullband variants.
  - The page lists which codecs have a published impairment factor behind the score.
  - [Understand MOS and codecs](/docs/mos-and-codecs/)
- **Loss pattern.** Burst and gap analysis based on [RFC 3611](https://www.rfc-editor.org/rfc/rfc3611.html). It tells loss that arrives in bursts from loss spread evenly across the call. [Look up a key binding](/docs/keybindings/#stream-detail)
- **RTCP and RTCP XR.** sipnab reads the endpoints' RTCP reports. This includes the RFC 3611 extended-report VoIP metrics block. [Look up a key binding](/docs/keybindings/#rtp-streams)
- **Quality over the life of the call.** A MOS, an R-factor and a verdict per interval of `--quality-interval` seconds. [Look up a command-line flag](/docs/cli/#rtp)
- **Media problems pointed out.**
  - One-way audio.
  - RTP from an address no SDP advertised (a NAT-rewritten source).
  - Media that starts later than `--late-media-ms` after the 200 OK.
  - Legs whose durations differ.
  - [Troubleshoot a call](/docs/troubleshooting/)
- **Your own quality bands.** `--jitter-warn-ms`, `--jitter-bad-ms`, `--loss-warn-pct`, `--loss-bad-pct`, `--mos-warn` and `--mos-bad` set where the quality column turns yellow and red. [Look up a command-line flag](/docs/cli/#quality-color-bands)
- **Quality dashboard.** In the terminal UI, `D` opens a live view of MOS, jitter and loss. The worst streams come first. [Look up a key binding](/docs/keybindings/#quality-dashboard)
- **Listen to a stream or save it as WAV.** In the terminal UI:
  - `F2` saves a stream's audio as WAV.
  - `Shift+P` plays it (G.711 or Opus, in builds with the `audio` feature).
  - [Look up a key binding](/docs/keybindings/#rtp-streams)
- **Name the media on an rtpengine relay.**
  - `--rtpengine-control <addr>` asks rtpengine which calls it holds.
  - It uses rtpengine's read-only `list` and `query` commands to name calls.
  - `--relay-stats` adds the read-only `statistics` command.
  - So sipnab matches a stream on the relay to its call.
  - [Let sipnab name rtpengine's media](/docs/rtpengine-sipnab/)
- **Relay statistics beside measured ones.**
  - `--relay-stats` prints rtpengine's own counters, labeled `relay_reported`.
  - `--relay-compare <call-id>` puts the relay's packet count for a call beside the count sipnab measured.
  - [Look up a command-line flag](/docs/cli/#rtp)
- **Name the media on an rtpproxy relay.**
  - `--rtpproxy-control <addr:port>` reads rtpproxy's control traffic.
  - It pairs each relayed stream with its call.
  - sipnab sends rtpproxy nothing.
  - [Let sipnab name rtpproxy's media](/docs/rtpproxy-sipnab/)

## Security and attack detection

- **SIP scanner detection.** `--kill-scanner` does three things:
  - It detects scanners by known User-Agent signatures and by behavior (probe rate and extension enumeration).
  - It raises an alert.
  - It sends the scanner a response.
  - `--kill-ua` adds User-Agent patterns.
  - Flags such as `--scanner-window` and `--scanner-unanswered-probes` set the thresholds.
  - [Look up a command-line flag](/docs/cli/#security)
- **Toll-fraud heuristics.** `--fraud-detect` reports:
  - wangiri (short-call) patterns,
  - sequential number scanning,
  - call-volume spikes against a source's own baseline,
  - calls to the countries named in `--fraud-destination`,
  - and calls outside `--business-hours`.
  - [Look up a command-line flag](/docs/cli/#security)
- **Registration floods.** `--reg-flood` reports a source whose REGISTER requests with credentials keep drawing 401 or 407. The limit is `--reg-flood-threshold` per `--reg-flood-window`. [Look up a command-line flag](/docs/cli/#security)
- **Leaked digest credentials.** `--digest-leak` detects digest credential leaks in SIP messages. [Look up a command-line flag](/docs/cli/#security)
- **Alerts.**
  - `--alert syslog|json|exec`, `--syslog` and `--alert-exec <cmd>` deliver security alerts.
  - Alert rules take a threshold, window and cooldown.
  - [Look up a command-line flag](/docs/cli/#security)
- **Findings for another system to act on.** `--evidence-out <path|->` writes every security finding that names a source as JSON Lines. sipnab takes no action on them. [Look up a command-line flag](/docs/cli/#security)
- **Firewall rules, recommended and not applied.** `--recommend-block fail2ban|nftables|iptables|all` prints a rule for every accused source. Each rule comes with the evidence for and against it. [Look up a command-line flag](/docs/cli/#security)
- **fail2ban output.** `--fail2ban` writes detections as lines a fail2ban jail reads. The filter and jail ship with sipnab. [Feed fail2ban from sipnab](/docs/fail2ban-sipnab/)
- **TFPS, read and controlled.** TFPS is a toll-fraud prevention system. It blocks SIP sources in the kernel with XDP.
  - TFPS answers queries through sipnab's REST API and MCP tools (`--tfps-ctl`).
  - Bans through sipnab are off until `--allow-action` enables them.
  - sipnab records every ban in a journal.
  - `--journal-show` lists them. `--revert-actions` lifts them.
  - [Let sipnab see and control TFPS](/docs/tfps-sipnab/)
- **Redacted exports.**
  - `--redact` replaces identities, addresses and hostnames in an exported vCon with the references of vCon core-05, and lists each one's type in `redacted_strings`.
  - One value keeps one reference within its container, so the call still reads without the identities.
  - [Redact a container](/docs/vcon/#redact-a-container)
- **Remove TLS secrets from a pcapng.** `--strip-secrets <output>` writes a copy of the input with every Decryption Secrets Block removed. [Look up a command-line flag](/docs/cli/#pcapng-metadata)
- **Reduced privileges.**
  - Run as root, sipnab opens the capture device. It then drops to `nobody` or the `--user` you name.
  - Started as root, the commands that listen, connect or parse a file you name, such as `sipnab fleet serve`, `--vcon-forward` and `--strip-secrets`, open their files as root and then drop the same way, before they serve, connect or parse. [Capture with the least privilege](/docs/least-privilege/)
  - `--chroot` and `--sandbox best-effort|required` (Linux Landlock file-access limits) restrict it further, and so does `--seccomp enforce` with a system-call allowlist you derive on the host.
  - `--setup-caps` grants the binary the capture capabilities. Then it runs without `sudo`.
  - [Look up a command-line flag](/docs/cli/#privilege)
- **TLS that prefers post-quantum key exchange.**
  - Every TLS listener and client in sipnab uses one TLS library, rustls with the aws-lc-rs provider.
  - Under the default TLS profile, `hybrid`, its clients offer the hybrid post-quantum group X25519MLKEM768 first, and its listeners agree on it with a client that lists it first.
  - A peer without it gets a classical group.
  - [Post-quantum key exchange](https://github.com/NormB/sipnab/blob/main/SECURITY.md#post-quantum-key-exchange)
  - `--tls-profile approved` leaves out X25519 alone and ChaCha20-Poly1305, which no NIST standard approves. It becomes the default in a later release. [The coming default](/docs/post-quantum-tls/#the-coming-default)
  - `--tls-profile cnsa2` limits every TLS listener and client to TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024 and ML-DSA-87 (CNSA 2.0). [Use the CNSA 2.0 TLS profile](/docs/tls-cnsa2/)
- **Private keys checked at startup.**
  - sipnab refuses to start with a TLS listener's private key that every user can read, and names the file.
  - [Make a certificate](/docs/auth/#make-a-certificate)

## Outputs and exports

- **Headless mode for scripts.** `-N` runs without the terminal UI and writes to standard output. [Triage a capture from the command line](/docs/first-cli-triage/)
- **NDJSON** (newline-delimited JSON, one object per line).
  - `--json` writes one object per message.
  - `--json-dialogs` writes one object per dialog.
  - [Choose an output format](/docs/output-formats/)
- **Reports.**
  - `--report` prints a summary after the capture.
  - `--call-report <call-id>` prints a detailed report for one call.
  - `--markdown` formats either as Markdown.
  - [Choose an output format](/docs/output-formats/)
- **YANG-encoded diagnosis.**
  - `--yang-analyze` writes the `--analyze` result encoded per [RFC 7951](https://www.rfc-editor.org/rfc/rfc7951.html).
  - It validates against the `sipnab-diagnosis` YANG module.
  - [Choose an output format](/docs/output-formats/#yang-export-yang-analyze)
- **Save from the terminal UI in several formats.** PCAP, PCAP-NG, PCAP+RTP (with the audio), TXT, JSON, NDJSON, CSV, Mermaid/HTML, Markdown, WAV, SIPp XML and RTP JSON. Use the save dialog (`F2`). [Look up a key binding](/docs/keybindings/)
- **Save only the calls you choose.** `--save-calls` writes the packets of the calls that a filter chose, signaling and audio, and no other packet. [Export one customer's calls](/docs/recipes-share/#export-one-customer-s-calls-as-a-smaller-capture)
- **Mermaid sequence diagrams.** In a call's ladder, `E` copies the call as a Mermaid diagram. From 0.6.5 on, `--export-mermaid` draws it without the terminal UI. [Look up a key binding](/docs/keybindings/)
- **Group output.** `--group-by` groups messages by `call-id`, `from`, `to`, `method`, `src` or `dst`. [Look up a command-line flag](/docs/cli/#output)
- **vCon export.**
  - `--export-vcon <call-id>` writes one dialog as a vCon. A vCon is a JSON container for one conversation, defined by IETF drafts.
  - `--export-vcon-when "<filter>"` writes one for every matching dialog into `--export-vcon-dir`.
  - Available in builds with the `vcon` feature: the gnu and macOS builds carry it, the gnu `-noaudio` packages carry it from 0.5.253, the static musl builds do not.
  - [Export a call as a vCon](/docs/vcon/)
- **Frame pointers back to the bytes.**
  - Dialog JSON, reports, the REST API and MCP carry a pointer to the frame each fact came from.
  - `--show-frame <pointer>` prints that frame.
  - When the pointer carries a digest, it refuses a capture that changed since.
  - [Look up a command-line flag](/docs/cli/#pcapng-metadata)
- **Operator notes in the capture.**
  - `C` in the terminal UI attaches a note to a message.
  - `--notes <file> --write-annotated <out>` writes a pcapng copy with each note as a packet comment.
  - [Look up a command-line flag](/docs/cli/#operator-notes)
- **Run records.** Each one writes JSON Lines:
  - `--run-provenance-file` records the command line that produced a run.
  - `--tui-audit-file` records what the operator did in the terminal UI.
  - [Look up a command-line flag](/docs/cli/#security)

## Integrations

- **Send HEP v3 to a collector.** `-H <addr>` (`--hep-send`) forwards SIP and RTCP.
  - Transports: UDP, TCP or TLS (`--hep-send-transport`).
  - It sends a capture-agent id (`--hep-id`) and an authentication key (`--hep-auth`).
  - [HEP, fail2ban and syslog integrations](/docs/integrations/)
- **Prometheus metrics.** `--metrics <addr>` serves:
  - dialog and message counts,
  - MOS, jitter, loss and post-dial delay histograms,
  - and capture drop counters.
  - It serves HTTPS (`--metrics-tls-cert`). Basic authentication is optional on loopback (`--metrics-auth-file`).
  - [Scrape Prometheus metrics](/docs/metrics/)
- **Grafana dashboard.** An importable dashboard ships in the repository's `contrib` directory. [Add sipnab's metrics to Prometheus](/docs/prometheus-sipnab/)
- **Forward vCons to a vCon server.**
  - `--vcon-forward <spool-dir>` delivers each container to `--vcon-forward-url`. It sorts each one by the server's answer.
  - `--vcon-forward-kind vcon-store` sends each container unchanged to vcon.store.
  - `--vcon-fetch <uuid>` reads containers back.
  - [Send sipnab's vCons to a vCon server](/docs/vcon-sipnab/)
- **Run a command on events.**
  - `--on-dialog-exec <cmd>` runs on a dialog state change.
  - `--on-quality-exec <cmd>` runs when RTP quality drops below `--quality-threshold`.
  - `--exec-rate-limit` bounds both.
  - [Look up a command-line flag](/docs/cli/#event-execution)
- **Beside OpenSIPS and Kamailio.** Step-by-step guides install sipnab on the proxy machine. They follow one call through the proxy from both its legs. [Run sipnab beside OpenSIPS](/docs/opensips-sipnab/), [Run sipnab beside Kamailio](/docs/kamailio-sipnab/)
- **WASM plugins.**
  - `--plugin <path>` loads your own dialog detections as sandboxed WebAssembly modules.
  - The modules have no filesystem, network or clock access.
  - In builds with the `plugins` feature (the gnu and macOS builds, not the static musl builds or the gnu `-noaudio` packages).
  - [Add a detection with a WASM plugin](/docs/plugins/)
- **Rust library.** crates.io publishes the parser and analysis types as a library. Its API is not stable. [Use sipnab as a Rust library](/docs/library/)

## Interfaces

- **Interactive terminal UI.** `sipnab -I capture.pcap` or `sudo sipnab -d eth0`. It shows:
  - a dialog list,
  - a call ladder with the parsed message beside it,
  - and an RTP stream view (`Tab`).
  - [Walk through the terminal UI](/docs/tui/)
- **Measure the gap between two messages.** `m` marks a message. Moving to another shows the time between them. [Look up a key binding](/docs/keybindings/)
- **Search and filter in the UI.**
  - `/` searches Call-ID, method, From/To, addresses, state and the full message text.
  - `F7` opens the filter dialog.
  - [Look up a key binding](/docs/keybindings/)
- **Extended multi-leg flow.** `x` shows correlated B2BUA and session border controller legs in one ladder. [Look up a key binding](/docs/keybindings/)
- **Open another capture without restarting.** `O` opens the file dialog. [Look up a key binding](/docs/keybindings/)
- **Remappable keys and colors.** The `[keybindings]` and `[theme]` sections of the config file change the key bindings and the colors of the terminal UI. [Change the terminal UI colors](/docs/theme/)
- **REST API.** `--api <addr>` serves dialogs, streams and statistics over HTTP.
  - Authentication is by API key or signed bearer token.
  - It serves HTTPS, on loopback too. `sipnab cert create` makes a certificate for a first try.
  - sipnab generates its OpenAPI 3.1 document from the request handlers.
  - [Query the REST API](/docs/api/), [OpenAPI reference](/api-reference/)
- **MCP server for AI agents.**
  - `--mcp` serves its tools over stdio.
  - Or it serves them over HTTP with `--mcp-transport http`, including beside the open terminal UI.
  - The tools cover dialogs, call ladders, triage, RFC conformance, evidence pointers, leg correlation, RTP, security findings and vCon.
  - [Connect an AI agent (MCP)](/docs/mcp/), [Look up an MCP tool](/docs/mcp-tools/)
- **MCP tool bundles.** `--mcp-tools core,media` registers only the bundles or tools an agent needs. That shortens the tool list it reads. [Look up an MCP tool](/docs/mcp-tools/#choosing-which-tools-load)
- **MCP write actions stay off by default.**
  - Each of these needs its own flag:
    - opening another capture (`--mcp-allow-open-capture`),
    - saving findings (`--mcp-allow-save-findings`),
    - kernel TLS capture (`--mcp-allow-tls-capture`),
    - and stopping the server (`--mcp-allow-shutdown`).
  - File tools work only inside `--mcp-file-root`.
  - `--mcp-audit-file` records every tool call.
  - [Check the MCP protocol contract](/docs/mcp-protocol/)
- **One server per capture host, many hosts per agent.** `--node-name` labels every MCP and REST answer with the machine that saw it. [Use MCP across many servers](/docs/mcp-estate/)
- **Token authentication.**
  - `--mint-token` issues signed bearer tokens for the REST API and MCP.
  - Each token has an expiry and a scope: `full`, `metrics`, `read`, `actions`, `admin`, `audio`, `inventory`, `fleet-report`, `fleet-admin` or, from 0.5.303, `fleet-drill`.
  - [Authenticate API and MCP clients](/docs/auth/)
- **Client certificates.**
  - The REST API, MCP over HTTP and the fleet center can refuse any client without a certificate from your own CA, and still check its token.
  - [Require client certificates](/docs/mtls/)
- **Analyze a capture in the browser.**
  - The analyze page parses a pcap in the browser with WebAssembly.
  - The page uploads nothing and needs nothing installed.
  - [Analyze PCAP](/analyze/)

## Deployment and packaging

- **One-line install.** `curl -fsSL https://sipnab.com/install.sh | sh` installs the release binary and checks its sha256. [Install sipnab](/docs/install/)
- **Packages.**
  - `.deb` and `.rpm` for x86_64 and aarch64 (with `-noaudio` variants for headless servers).
  - Homebrew (`brew install NormB/tap/sipnab`).
  - `cargo install sipnab --features full`.
  - A container image (`ghcr.io/normb/sipnab`).
  - [Install sipnab](/docs/install/)
- **Static Linux binary.**
  - The musl tarballs for x86_64 and aarch64 run on any Linux distribution and glibc version.
  - They leave out audio playback, WASM plugins, vCon export and the eBPF uprobe backend.
  - [Install sipnab](/docs/install/)
- **macOS.** A tarball for Apple Silicon. An Intel Mac builds from source. [Install sipnab](/docs/install/)
- **Size ceiling enforced at release.** The release workflow fails if the stripped static musl binary is larger than its published size ceiling. The install page states that ceiling. [Install sipnab](/docs/install/)
- **Verifiable downloads.** Every release artifact:
  - is checksummed,
  - carries signed build provenance,
  - and ships with a CycloneDX SBOM (software bill of materials).
  - The Linux gnu binary can be rebuilt from its tag to the same bytes.
  - [Verify a download is genuine](/docs/install/#verify-a-download-is-genuine)
- **Multi-core file reading.** `--cores N` splits offline capture reading by host pair. [Check how fast sipnab is](/docs/benchmarks/)
- **TOML configuration.**
  - `-f <file>` loads a config file.
  - Command-line flags override it.
  - `-D` prints the effective configuration.
  - [Configure sipnab](/docs/config/)
- **Shell completions.** `--completions bash|zsh|fish|elvish|powershell`. [Look up a command-line flag](/docs/cli/#config)
