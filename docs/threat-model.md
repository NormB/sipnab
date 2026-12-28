# Threat model and security assessment

This page answers three questions about sipnab:

- what an attacker would want from it,
- where an attacker can reach it,
- what stops them.

It also lists what does *not* stop them.

- The last section, residual risks, matters as much as the rest.
- An assessment that lists only defenses tells an operator nothing about where
  to add their own.

[`SECURITY.md`](https://github.com/NormB/sipnab/blob/main/SECURITY.md) says how
to report a vulnerability. It also says which classes of bug count as one.

- This page is the analysis behind that list.
- The [assurance case](assurance-case.md) builds on it.
  - It argues that sipnab applies secure design principles.
  - It walks the CWE Top 25 weaknesses one by one.

## Terms used on this page

- **Asset**: something worth protecting, such as a TLS private key or the
  calls in a capture.
- **Trust boundary**: a place where data or commands cross into sipnab from
  something sipnab does not control. Every input an attacker can influence
  crosses one.
- **Threat**: a specific thing an attacker could try at a boundary.
- **Mitigation**: the code that makes a threat fail or limits its damage.
  - Every mitigation below names the file, and usually the function, that
    implements it.
  - So a reader can check the claim instead of trusting it.
- **Residual risk**: a threat that no mitigation fully covers today.
- **Loopback**: the `127.0.0.1` or `::1` address, reachable only from the same
  machine.
- **Bearer token**: a secret a client sends in an HTTP `Authorization: Bearer`
  header. Whoever holds the token has the access it grants.
- **HMAC**: a keyed checksum. Only a holder of the key can produce a value that
  verifies. So it proves who sent a message, and that nobody changed it.

## Scope and method

The assessment covers the `sipnab` binary built with the `full` feature set
on Linux. That is the build that has every listener and every hook.

- It walks each trust boundary.
- It names the likely threats there.
- It cites the code that answers each one.
- The authors read each cited function to confirm it does what this page says.
- The code may do less than a reader might assume. Then the gap appears under
  [residual risks](#residual-risks-and-known-gaps).

sipnab is mostly passive: it reads packets and reports on them. Two features
act on other systems:

- scanner-kill (sends SIP responses),
- the TFPS ban actions.

Both are off by default.

## Assets

| Asset | Why an attacker wants it |
|---|---|
| Captured SIP and RTP | Call metadata (who called whom, when), SIP digest credentials, and call audio. |
| Decryption secrets | TLS private keys (`--tls-key`), TLS key logs (`--keylog`), SRTP keys, and secrets embedded in pcapng files. Any of these decrypts traffic beyond what sipnab shows. |
| Credentials sipnab checks | REST API keys and signing keys, MCP tokens, metrics Basic-auth credentials, HEP shared secrets, archive passwords. |
| The capture host | sipnab often starts as root to open a network device. Code execution in sipnab before the privilege drop is code execution as root. |
| Integrity of findings | Security alerts, scanner-kill decisions and fail2ban lines drive action elsewhere. Forged findings can ban an innocent address. |
| Other networks | The scanner-kill path transmits. Misused, it could aim traffic at a victim. |
| Evidence files | A capture is often the only copy of an incident. Overwriting it destroys evidence. |

## Trust boundaries at a glance

| Boundary | Who is on the other side | Exposure by default |
|---|---|---|
| [Packet capture input](#packet-capture-input-live-interfaces) | Anyone who can send a packet the capture interface sees | Whenever sipnab captures live |
| [Capture and archive files](#capture-and-archive-files) | Whoever produced the file | Whenever `-I` reads a file |
| [HEP senders](#hep-senders) | Any host that can reach the HEP port | Off. `--hep-listen` turns it on |
| [REST API clients](#rest-api-and-metrics-clients) | Any host that can reach the API port | Off. `--api` turns it on |
| [MCP clients](#mcp-clients) | An AI agent and whoever controls its prompts | Off. `--mcp` turns it on |
| [Fleet center](#fleet-center-and-members) | Fleet members, and readers of the fleet, that can reach the center's port | Off. `sipnab fleet serve` turns it on |
| [Exec hooks](#commands-run-by-exec-hooks) | Contents of captured SIP, passed to an operator's command | Off. `--on-dialog-exec`, `--on-quality-exec` and `--alert-exec` turn it on |
| [WASM plugins](#wasm-plugins) | The author of a plugin file | Not in the default build. The `plugins` feature adds it |
| [TLS and SRTP key material](#tls-and-srtp-key-material) | Other local users, crash dumps, swap | Whenever a key option is present |
| [Configuration files and the command line](#configuration-files-and-the-command-line) | Anyone who can write a config file or read the process list | Always |

## Packet capture input (live interfaces)

Every packet on a monitored interface is attacker-controlled.

- A remote attacker needs no account and no connection.
- The attacker needs only the ability to send one SIP or RTP packet that
  crosses the wire sipnab watches.

| Threat | Mitigation | Where |
|---|---|---|
| A malformed packet crashes a parser or corrupts memory. | The parsers are Rust. The project fuzzes every parser that reads untrusted bytes, and a smoke tier runs in ordinary CI. [Fault model](fault-model.md) counts the `unsafe` blocks and names where they live. | [`fuzz/fuzz_targets/`](https://github.com/NormB/sipnab/tree/main/fuzz/fuzz_targets), [`tests/smoke_fuzz_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/smoke_fuzz_test.rs) |
| A captured header or body holds a terminal's escape sequences, or characters that reorder text, and changes what the operator sees. | Text on standard output, standard error, the log and in the reports shows U+FFFD in place of each. JSON escapes them. | [`src/text.rs::terminal_block`](https://github.com/NormB/sipnab/blob/main/src/text.rs), [`src/text.rs::terminal_line`](https://github.com/NormB/sipnab/blob/main/src/text.rs) |
| A `User-Agent`, another header or a name from the network holds text that looks like a sipnab event, so that fail2ban bans the address it names. | The filters accept only what sipnab writes before an event. Captured text cannot hold `[ALERT]` or `src=` on standard error, in those lines or in a report or another text answer on standard output, so an older filter finds no second address there either. Two outputs keep the text as it came. The SIP messages that a run prints on standard output can hold a whole event, and `--fail2ban` or `--no-cli-print` turns them off: a jail must not read standard output without one of them. JSON output can hold an event inside a line. The filters of 0.6.2 pass it over, and an older one does not. | [`src/security/alerting.rs::alert_failregex`](https://github.com/NormB/sipnab/blob/main/src/security/alerting.rs), [`src/text.rs::defuse_ban_marks`](https://github.com/NormB/sipnab/blob/main/src/text.rs) |
| A flood of unique Call-IDs or RTP SSRCs grows memory without limit. | The dialog and stream stores cap their size and evict. A regression test floods 50,000 identities into a 1,000-entry store. | [`tests/resource_bounds_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/resource_bounds_test.rs) |
| One packet, dialog or connection takes unlimited memory or time: nested frames, empty fragments, data behind a TCP hole, SRTP keys in SDP, answers to one call. | A fixed limit on each, counted in `sipnab_input_limit_drops_total`. [Fault model](fault-model.md#memory-bounds-class-3) lists them. | [`src/capture/input_limits.rs::InputLimit`](https://github.com/NormB/sipnab/blob/main/src/capture/input_limits.rs) |
| Oversized header lines, TCP streams or WebSocket frames exhaust memory. | Fixed caps on header-line length, on the reassembly buffer and on WebSocket message size. | [`src/sip/parser.rs::DEFAULT_MAX_HEADER_LINE_LEN`](https://github.com/NormB/sipnab/blob/main/src/sip/parser.rs), [`src/capture/reassembly.rs::DEFAULT_MAX_TCP_BUFFER`](https://github.com/NormB/sipnab/blob/main/src/capture/reassembly.rs), [`src/capture/websocket.rs::MAX_WS_MESSAGE_SIZE`](https://github.com/NormB/sipnab/blob/main/src/capture/websocket.rs) |
| A parser bug becomes root code execution. | Once the capture thread reports the device open, sipnab drops to an unprivileged user (`nobody` unless `--user` names another) and checks that the drop took. See residual risk "libpcap is C, and it runs briefly as root" for the window before the drop. It sets `PR_SET_NO_NEW_PRIVS` at startup so a later `exec` cannot regain privilege. | [`src/privilege.rs::drop_privileges`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs), [`src/privilege.rs::verify_dropped`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs), [`src/privilege.rs::block_privilege_escalation`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs) |
| A forged scanner packet turns scanner-kill into a reflector aimed at a victim. | Responses pass a global per-second cap (default 10, zero refused) and a fixed cap of three per destination per minute that no option raises. Only a live source can create the send sockets: a capture file or a uprobe source cannot. The sockets live in a separate worker process that starts with an emptied environment and clears its Linux capabilities. | [`src/cli.rs::DEFAULT_KILL_RATE_LIMIT`](https://github.com/NormB/sipnab/blob/main/src/cli.rs), [`src/process_isolation.rs::MAX_PER_DST_PER_MINUTE`](https://github.com/NormB/sipnab/blob/main/src/process_isolation.rs), [`src/security/transmit_guard.rs::for_source`](https://github.com/NormB/sipnab/blob/main/src/security/transmit_guard.rs), [`src/process_isolation/worker_process.rs::clear_capabilities`](https://github.com/NormB/sipnab/blob/main/src/process_isolation/worker_process.rs) |

## Capture and archive files

A capture file is as hostile as the network it came from. An archive adds
decompression, and file names chosen by its author.

| Threat | Mitigation | Where |
|---|---|---|
| A record header claims a huge length and triggers an out-of-bounds read. | The reader uses checked arithmetic and a bounds check on every record length. | [`src/capture/pcap_reader.rs`](https://github.com/NormB/sipnab/blob/main/src/capture/pcap_reader.rs) |
| A decompression bomb fills memory or disk. | Every byte that decompression produces, summed over every nested layer and with the members sipnab skips, counts against one ceiling (default 1 GiB, set with `--max-gunzip-bytes`). Nesting stops at four layers and member count at 10,000. | [`src/capture/pcap_reader.rs::DEFAULT_MAX_GUNZIP_BYTES`](https://github.com/NormB/sipnab/blob/main/src/capture/pcap_reader.rs), [`src/capture/archive/mod.rs::MAX_DEPTH`](https://github.com/NormB/sipnab/blob/main/src/capture/archive/mod.rs), [`src/capture/archive/mod.rs::MAX_ENTRIES`](https://github.com/NormB/sipnab/blob/main/src/capture/archive/mod.rs) |
| A member named `../../etc/cron.d/x` writes outside the extraction directory. | sipnab never uses a member's name as a path. It writes each member to a name it generates (`m00003.pcap`) inside a private temporary directory, creates the file exclusively with owner-only permissions, and never materializes links, device nodes or named pipes. | [`src/capture/archive/mod.rs::ExtractDir`](https://github.com/NormB/sipnab/blob/main/src/capture/archive/mod.rs) |
| An output option points at an input and destroys the evidence. | sipnab compares canonical paths, after resolving symlinks and `..`, and refuses before it opens anything for writing. | [`src/capture/output_guard.rs::canonical_target`](https://github.com/NormB/sipnab/blob/main/src/capture/output_guard.rs) |
| A pcapng file embeds TLS secrets that travel with a shared copy. | sipnab reads Decryption Secrets Blocks so it can decrypt, and `--strip-secrets` writes a copy with every one removed, for use before anyone shares a capture. | [`src/capture/pcapng_meta.rs`](https://github.com/NormB/sipnab/blob/main/src/capture/pcapng_meta.rs), [`src/cli.rs`](https://github.com/NormB/sipnab/blob/main/src/cli.rs) (`strip_secrets`) |
| An archive password leaks through the process list, a URL or a readable file. | `--archive-password` prints a warning naming the safer options on every use. sipnab refuses a password file you own that other users can read. The REST API refuses a password in a query string and limits wrong guesses to five per token and archive in 15 minutes. | [`src/capture/archive/password.rs::INLINE_WARNING`](https://github.com/NormB/sipnab/blob/main/src/capture/archive/password.rs), [`crates/sipnab-common/src/private_file.rs::permission_refusal`](https://github.com/NormB/sipnab/blob/main/crates/sipnab-common/src/private_file.rs), [`src/output/api.rs::refuse_password_in_url_mw`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/output/api.rs::ARCHIVE_WRONG_LIMIT`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs) |

## HEP senders

HEP (Homer Encapsulation Protocol) lets a SIP server such as OpenSIPS or
Kamailio mirror its traffic to sipnab over the network.

- A HEP packet carries the SIP message *and* the addresses it claims the
  message used.
- So a sender can assert any source address it likes.

| Threat | Mitigation | Where |
|---|---|---|
| Anyone on the network injects fake calls. | A listener on a non-loopback address refuses to start unless it has a shared secret or a source allowlist. It classifies loopback from the literal address only, without a DNS lookup, so a hostname is never accepted as loopback and needs the same secret or allowlist. The listener refuses a value that is not an address, with or without them. | [`src/capture/hep.rs::enforce_hep_bind_policy`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs) |
| An attacker recovers the shared secret byte by byte from response timing. | The shared secret check compares in constant time. | [`src/capture/hep.rs::plain_auth_check`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs), [`src/crypto.rs::constant_time_eq`](https://github.com/NormB/sipnab/blob/main/src/crypto.rs) |
| An attacker replays or edits a captured HEP packet. | The opt-in `--hep-auth-mode hmac` signs the whole datagram, rejects stale timestamps, and remembers the one-time number (nonce) in each accepted packet to refuse replays. It verifies the signature before touching the nonce cache, so a forged packet cannot poison it. | [`src/capture/hep.rs::verify_hmac_datagram`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs) |
| A sender forges a source address so sipnab kills a call or bans an innocent host. | Scanner-kill and fail2ban lines act on a HEP-reported address only with `--hep-allow-kill`, which defaults off. | [`src/security/scanner_kill.rs::kill_response_eligible`](https://github.com/NormB/sipnab/blob/main/src/security/scanner_kill.rs) |
| A HEP-over-TLS key file readable by every user lets anyone impersonate the listener. | sipnab refuses a world-readable key. | [`src/tls_files.rs::pem_private_key`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs) |
| A host opens TCP or TLS connections and says nothing, so no agent can connect. | One address can hold at most half of the 256 connections before it delivers a packet. When the listener is full, a connection that is 30 seconds old and has delivered no accepted packet gives way, first one from the address that holds the most of them. Without a shared secret, an address with more than half of a full listener also gives up a connection that delivered a packet, once it has been quiet for 30 seconds. Several hosts together can still fill the listener, so use `--hep-allow` as well. | [`src/capture/hep.rs::HEP_FIRST_PACKET_TIMEOUT`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs) |
| One sender floods the listener. | A global packet ceiling (`--hep-rate-limit`, default 50,000 packets per second) and an optional per-sender cap (`--hep-rate-limit-per-peer`, off by default). | [`src/capture/hep.rs::describe_hep_limiters`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs) |

## REST API and metrics clients

The REST API (`--api`) serves everything sipnab knows about the capture. The
metrics endpoint (`--metrics`) serves Prometheus counters.

| Threat | Mitigation | Where |
|---|---|---|
| The API listens on a public address with no credentials. | A non-loopback bind with no API key or signing key refuses to start. The metrics server applies the same rule to its Basic-auth credential. | [`src/output/api.rs::enforce_bind_auth_policy`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/output/prometheus_server.rs::start_metrics_server`](https://github.com/NormB/sipnab/blob/main/src/output/prometheus_server.rs) |
| A web page uses DNS rebinding to reach a loopback API with no key through a browser: it points its own name at `127.0.0.1`, then reads `/v1/dialogs` or sends `POST /v1/persistence` as a same-origin request (CWE-352). | Before any route, the rate limiter or authentication runs, the `Host` header must name `localhost`, `127.0.0.1`, `::1`, the bound address (any IP address on a wildcard bind) or an `--api-allowed-host` / `[api] allowed_hosts` entry. Anything else gets `403`, and a request with no `Host` gets `400`. `*` turns the check off. The MCP transport applies the same rule, and so does the standalone metrics endpoint, with `--metrics-allowed-host` for its additions, before its credential check. | [`src/host_allowlist.rs::HostAllowlist`](https://github.com/NormB/sipnab/blob/main/src/host_allowlist.rs), [`src/output/api.rs::with_host_allowlist`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/output/prometheus_server.rs::answer_metrics_request`](https://github.com/NormB/sipnab/blob/main/src/output/prometheus_server.rs) |
| An attacker forges or reuses a token. | Tokens carry an HMAC-SHA256 signature, an expiry, an audience (`api` or `mcp`) and an id that a revocation list can name. Verification compares signatures in constant time. A value that starts like a signed token and fails any check gets a refusal, never a second chance as a static key. [Authentication](auth.md) describes minting and rotation. | [`src/auth.rs::verify_signed`](https://github.com/NormB/sipnab/blob/main/src/auth.rs), [`src/auth.rs::verify_static`](https://github.com/NormB/sipnab/blob/main/src/auth.rs) |
| A token for one surface opens the other. | The audience check is unconditional, so an API token fails on MCP and the reverse. | [`src/auth.rs::verify_signed`](https://github.com/NormB/sipnab/blob/main/src/auth.rs) |
| An attacker guesses tokens at high speed. | The per-client rate limit runs *before* authentication, so a wrong guess costs the same budget as a right one. | [`src/output/api.rs::guard_scoped`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs) |
| A read-only credential triggers a ban on another system. | TFPS ban and unban need a token with the `actions` scope *and* a server-side setting that enables them. | [`src/output/api.rs::action_guard`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs) |
| A network observer reads bearer tokens or capture data in transit. | With `--api-tls-cert` and `--api-tls-key` the API serves HTTPS only (TLS 1.2 and 1.3), refuses a world-readable key or a key that does not match the certificate at startup, and refuses to start on only one of the two flags rather than serving plain HTTP. HTTP MCP (`--mcp-tls-cert` / `--mcp-tls-key`) and the metrics endpoint (`--metrics-tls-cert` / `--metrics-tls-key`) apply the same checks through the same reader. Every TLS listener and client sipnab has uses one rustls crypto provider, aws-lc-rs: under the default TLS profile, `hybrid`, its clients offer the hybrid post-quantum key exchange X25519MLKEM768 first, its listeners agree on it with a client that lists it first, and a peer without it gets a classical group ([SECURITY.md](../SECURITY.md#post-quantum-key-exchange)); `--tls-profile cnsa2` limits every endpoint to TLS 1.3 and ML-KEM-1024 ([Use the CNSA 2.0 TLS profile](tls-cnsa2.md)). The REST API and HTTP MCP can also require a client certificate from the operator's own CA (`--api-tls-client-ca`, `--mcp-tls-client-ca`; [Require client certificates](mtls.md)). | [`src/output/api.rs::api_tls_config`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/tls_files.rs::server_config`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs), [`src/cli.rs::tls_pair_problem`](https://github.com/NormB/sipnab/blob/main/src/cli.rs), [`src/tls_files.rs::provider`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs), [`src/tls_files.rs::client_verifier`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs) |
| A client that connects and never finishes a TLS handshake holds the listener. | On the API and HTTP MCP, each handshake runs in its own task with a 10-second timeout, at most 256 at once and 128 for one address; sipnab closes connections past that. Each handshake also counts as one of the connections in the next row. On the metrics endpoint each connection has its own thread, within the `--metrics-max-conn` limit, and 5 seconds in total for the handshake and the request. | [`src/tls_listener.rs::accept_tls`](https://github.com/NormB/sipnab/blob/main/src/tls_listener.rs), [`src/output/prometheus_server.rs::start_metrics_server`](https://github.com/NormB/sipnab/blob/main/src/output/prometheus_server.rs) |
| A client opens many connections, sends its headers slowly, or reads none of its answer. | The API, HTTP MCP and the fleet center give a request's headers 30 seconds, close a connection whose peer takes no byte for 30 seconds, and cap their open connections, below the process's limit of open files. One address, loopback excepted, holds at most half of them, so others still get an answer. At most 32 live-audio WebSockets are open at once. `sipnab_listener_connections_dropped_total` counts what they close. | [`src/http_serve.rs::HEADER_READ_TIMEOUT`](https://github.com/NormB/sipnab/blob/main/src/http_serve.rs), [`src/http_serve.rs::WRITE_STALL_TIMEOUT`](https://github.com/NormB/sipnab/blob/main/src/http_serve.rs), [`src/http_serve.rs::MAX_CONNECTIONS`](https://github.com/NormB/sipnab/blob/main/src/http_serve.rs), [`src/http_serve.rs::Places`](https://github.com/NormB/sipnab/blob/main/src/http_serve.rs), [`src/output/api.rs::MAX_AUDIO_SOCKETS`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs) |
| A small vCon in a request inflates to a large one and stops the server while it opens it. | A container of a request inflates to at most 8 MiB. sipnab opens it on a thread of its own, two at once. | [`src/capture/vcon_input.rs::MAX_REQUEST_CONTAINER_BYTES`](https://github.com/NormB/sipnab/blob/main/src/capture/vcon_input.rs), [`src/output/vcon_analysis.rs::MAX_OPEN_AT_ONCE`](https://github.com/NormB/sipnab/blob/main/src/output/vcon_analysis.rs) |
| A slow or huge request ties up the server. | Every route has a 30-second timeout and a 1 MiB body limit. | [`src/output/api.rs::build_router`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/output/api.rs::REQUEST_TIMEOUT`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/output/api.rs::MAX_REQUEST_BODY_BYTES`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs) |

## MCP clients

MCP (Model Context Protocol) lets an AI agent query sipnab. The agent is a
client like any other, with one extra risk:

- Text inside a capture can reach the agent's prompt.
- So a hostile SIP header can try to talk the agent into calling a tool.

The defenses therefore limit what *any* caller can do. They do not trust the
agent's judgment. [MCP deployment](mcp-deploy.md) covers running it safely.

| Threat | Mitigation | Where |
|---|---|---|
| The HTTP transport listens on a public address with no credentials. | A non-loopback bind without a token or signing key refuses to start. | [`src/mcp/transport.rs::serve_http`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs) |
| A web page uses DNS rebinding to reach a loopback MCP server through a browser. | Requests must carry a `Host` header on the allowlist (`localhost`, `127.0.0.1`, `::1` and the bound address, plus `--mcp-allowed-host` entries), checked before the bearer guard by the same rule the REST API uses. | [`src/host_allowlist.rs::HostAllowlist`](https://github.com/NormB/sipnab/blob/main/src/host_allowlist.rs), [`src/mcp/transport.rs::host_layer`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs) |
| An agent replaces the capture, installs TLS probes, stops the server or writes findings. | Each of these tools refuses unless the operator started sipnab with its own opt-in flag: `--mcp-allow-open-capture`, `--mcp-allow-tls-capture`, `--mcp-allow-shutdown` and `--mcp-allow-save-findings`. | [`src/mcp/server.rs::open_capture`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs) and the `allow_*` fields beside it |
| An agent writes or reads outside a chosen directory. | File tools accept a bare file name only, resolve symlinks, and refuse any result outside `--mcp-file-root`. With no root set, the file tools refuse. | [`src/mcp/server.rs::resolve_in_root`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs) |
| A local user swaps a link into `--mcp-file-root` after a file tool checks the path, so the open lands outside it. | Each file tool opens the checked, canonical path through no symbolic link in any component, and reads through that descriptor. The kernel enforces it in the open: on Linux `openat2` with `RESOLVE_NO_SYMLINKS`, on macOS `O_NOFOLLOW_ANY`. A write goes to the name in the root, never through a link at it. | [`src/no_links.rs::open`](https://github.com/NormB/sipnab/blob/main/src/no_links.rs) |
| An attacker guesses a short static `--mcp-token`. | After 10 failed bearer logins from one client address, sipnab locks the address out for 1 second, and each further failure doubles the lockout, up to 5 minutes. During a lockout, every request from the address gets `429` with `Retry-After`, before sipnab reads the credential. A good login clears the count. An IPv6 client counts as its `/64`. Each lockout logs a warning naming the address. | [`src/mcp/login_throttle.rs::LoginThrottle`](https://github.com/NormB/sipnab/blob/main/src/mcp/login_throttle.rs), [`src/mcp/transport.rs::auth_layer`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs) |
| A client writes a line break or a field into the MCP audit line or a saved finding. | The audit line percent-encodes the tool name and the request id, and the text of an error or a finding holds no line break. | [`src/mcp/server.rs::audit_token`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs), [`src/text.rs::terminal_line`](https://github.com/NormB/sipnab/blob/main/src/text.rs) |
| Captured text becomes a SIPp keyword in a `generate_repro` scenario, and acts on the host that runs it. | Each captured `[` is in the scenario as `\x5b`, which SIPp sends as text. | [`src/mcp/tools/expectations.rs::sipp_literal`](https://github.com/NormB/sipnab/blob/main/src/mcp/tools/expectations.rs) |
| One slow call stops every other answer. | Tools that read files or ask a relay run on their own threads. Following frame pointers has a limit of 10 seconds a call, and a rule suite one of 100 rules. On a live capture, answers that read the calls still wait for a rule suite. | [`src/mcp/server.rs::OFF_THREAD_TOOLS`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs), [`src/capture/resolve.rs::READ_DEADLINE`](https://github.com/NormB/sipnab/blob/main/src/capture/resolve.rs), [`src/mcp/tools/expectations.rs::MAX_RULES`](https://github.com/NormB/sipnab/blob/main/src/mcp/tools/expectations.rs) |
| Subscriptions keep the server busy on a live capture. | A subscription counts against the call limits. All subscribers of one resource share one read a second, with 16 subscriptions a connection and 256 a server. | [`src/mcp/subscribe.rs::MAX_SERVER_SUBSCRIPTIONS`](https://github.com/NormB/sipnab/blob/main/src/mcp/subscribe.rs), [`src/mcp/subscribe.rs::DEBOUNCE`](https://github.com/NormB/sipnab/blob/main/src/mcp/subscribe.rs) |
| One agent monopolizes the server. | A per-caller cap on tool calls per second (`--mcp-rate-limit-per-peer`, default 100) and a request body cap of 2 MiB, read in at most 30 seconds. | [`src/mcp/server.rs::with_rate_limit_per_peer`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs), [`src/mcp/transport.rs::MAX_BODY_BYTES`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs), [`src/mcp/transport.rs::BODY_READ_TIMEOUT`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs) |

## Fleet center and members

`sipnab fleet serve` runs a fleet center: other sipnab instances, its
members, send it their heartbeats and call records, and operators read the
fleet from it ([Run a fleet center](fleet.md#run-a-fleet-center)). It is a
command of its own, with its own listener.

| Threat | Mitigation | Where |
|---|---|---|
| A member's token and records cross the network in clear text. | The center refuses to start without `--tls-cert` and `--tls-key`, and exits 2. Its listener is the REST API's, so the key-file checks, the handshake limits and the key exchange of the REST API apply to it. | [`src/plain_http.rs::refusal`](https://github.com/NormB/sipnab/blob/main/src/plain_http.rs), [`src/output/api.rs::prepare_listener`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs) |
| Anyone who reaches the port reports to the center or reads the fleet. | Each of the center's four routes needs a bearer token signed with the key in `--signing-key-file`, which the command requires. `POST /v1/fleet/ingest` takes only a `fleet-report` token, and that token's id names the member. `--tls-client-ca` also requires a member certificate from the operator's own CA ([Require member certificates on a fleet center](mtls.md#require-member-certificates-on-a-fleet-center)). | [`src/app/fleet_center.rs::ingest`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_center.rs), [`src/output/api.rs::verify_bearer`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs) |
| A web page uses DNS rebinding to reach a loopback center through a browser. | The center applies the REST API's `Host` allowlist; `--allowed-host` adds the name members use. | [`src/output/api.rs::with_host_allowlist`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs) |
| One address, many addresses or one member token floods the center. | Before it reads a body the center holds at most 256 requests at once, charges each request to a limit per network (an IPv4 address or an IPv6 `/64`) that forgets the network heard from longest ago instead of refusing a new one, checks the token, charges the token's id to the same limit (100 requests per second unless `--rate-limit-per-peer` says otherwise), and checks the member's budget of 4 MiB and 2,000 records a second. It bounds the time a request's headers and an ingest body take to 30 seconds each. It refuses an ingest body over 4 MiB or 1,000 records, an inventory over 64 KiB and a call over 256 KiB. One member holds at most a quarter of the intake (64 MiB unless `--intake-high-water-mib` says otherwise), the center refuses an append past either with `503` rather than pushing other members' records out, the center removes no record it acknowledged for room, and `--history-max-gib` bounds the history store. | [`src/app/fleet_gate.rs`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_gate.rs), [`src/app/fleet_center.rs::MAX_INGEST_BYTES`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_center.rs), [`src/app/fleet_intake.rs::DEFAULT_INTAKE_BYTES`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_intake.rs) |
| The stored records leak from a disk or a backup. | The center refuses to start without `--store-key-file`, and seals every file it stores with AES-256-GCM under that key. It refuses a store file of its own user that other users can read or write. | [`src/app/fleet_center.rs::store_keys`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_center.rs), [`crates/sipnab-common/src/seal.rs::wrap`](https://github.com/NormB/sipnab/blob/main/crates/sipnab-common/src/seal.rs), [`crates/sipnab-common/src/private_file.rs::permission_refusal`](https://github.com/NormB/sipnab/blob/main/crates/sipnab-common/src/private_file.rs) |
| Another local user reads a member's token or spool key. | A member refuses a `--fleet-report-token-file` or a `[fleet] spool_key_file` that other users can read or write. | [`src/app/fleet_member.rs::read_token`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_member.rs), [`src/app/fleet_member.rs::read_spool_key`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_member.rs) |
| A member clock far ahead, or one forged future record, makes the member's later records duplicates. | The center decides a duplicate by member, stream and position only, never by the member's clock. It counts each member's duplicates in the members answer and logs them. | [`crates/sipnab-common/src/positions.rs::Positions`](https://github.com/NormB/sipnab/blob/main/crates/sipnab-common/src/positions.rs), [`src/app/fleet_center.rs::Duplicates`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_center.rs) |
| A defect in the center reaches files beyond its store, or a program it runs gains privileges. | Every `sipnab fleet` command sets no-new-privs. After the privilege drop, `fleet serve` installs a Landlock ruleset that reaches the directory of `--store` and the directory of `--revoked-file` only; `--sandbox required` refuses to start without it. | [`src/main.rs::run_fleet_command`](https://github.com/NormB/sipnab/blob/main/src/main.rs), [`src/app/fleet_center.rs::install_sandbox`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_center.rs) |
| A reader of one trust domain reads the members of another. | A reader token minted with `--token-members` patterns reaches the matching members only, on every reader route: each answer leaves the others out, and a question naming one gets `403`. | [`src/auth.rs::MemberScope`](https://github.com/NormB/sipnab/blob/main/src/auth.rs), [`src/app/fleet_history.rs::reads_member`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_history.rs) |
| Any MCP caller of scope `read` reads the fleet through the center file's token. | The MCP fleet tools ask the center only with `[fleet] mcp_tools = true` beside `[fleet] center_file`. | [`src/config.rs::mcp_center_file`](https://github.com/NormB/sipnab/blob/main/src/config.rs) |

## Commands run by exec hooks

`--on-dialog-exec`, `--on-quality-exec` and `--alert-exec` run an operator's
command when an event fires.

- The event data comes from captured SIP.
- So a caller can choose the From header that reaches the command.

| Threat | Mitigation | Where |
|---|---|---|
| A crafted SIP header injects shell syntax into the command. | sipnab passes event data in `SIPNAB_*` environment variables and never splices it into the command string. The legacy `%from` style placeholders become quoted `"${SIPNAB_FROM}"` references, not text substitution, so the shell neither splits the value into words nor expands `*` in it. | [`src/output/event_exec.rs::spawn_command`](https://github.com/NormB/sipnab/blob/main/src/output/event_exec.rs), [`src/security/exec_placeholders.rs::quote_placeholders`](https://github.com/NormB/sipnab/blob/main/src/security/exec_placeholders.rs), [`src/security/alerting.rs`](https://github.com/NormB/sipnab/blob/main/src/security/alerting.rs) |
| A hook reads a secret from sipnab's environment, such as `SIPNAB_API_KEY`. | Each hook starts with an empty environment plus `PATH`, `HOME`, `LANG`, `LC_*` and `TZ` from sipnab's, then the event's `SIPNAB_*` variables. `--exec-pass-env` or `[security] exec_pass_env` passes another variable by name. | [`src/security/hook_env.rs::HookEnv`](https://github.com/NormB/sipnab/blob/main/src/security/hook_env.rs), [`src/output/event_exec.rs::spawn_command`](https://github.com/NormB/sipnab/blob/main/src/output/event_exec.rs) |
| A captured value stops the hook, so an event goes unanswered. | Before the command starts, a byte that a variable cannot hold becomes U+FFFD, and sipnab shortens a value that is too long for one. | [`src/security/hook_env.rs::command`](https://github.com/NormB/sipnab/blob/main/src/security/hook_env.rs) |
| An MCP client reads what a hook prints as a message, or a hook reads the client's requests. | A hook has no standard input. With `--mcp` on standard input and output, what it prints goes to standard error. | [`src/security/hook_env.rs::with_stdout_as_wire`](https://github.com/NormB/sipnab/blob/main/src/security/hook_env.rs) |
| A burst of events forks thousands of processes. | A per-second rate limit and a cap on live child processes (default 100, `[limits] exec_queue_depth`). sipnab drops and counts events past either cap. | [`src/output/event_exec.rs::DEFAULT_QUEUE_DEPTH`](https://github.com/NormB/sipnab/blob/main/src/output/event_exec.rs), [`src/output/event_exec.rs::check_rate_limit`](https://github.com/NormB/sipnab/blob/main/src/output/event_exec.rs) |

## WASM plugins

A plugin is a WebAssembly module. It receives one dialog as JSON and returns
findings.

- The `plugins` feature adds it.
- The default build leaves it out.
- [WASM plugins](plugins.md) is the author's guide.

| Threat | Mitigation | Where |
|---|---|---|
| A plugin reads files, opens sockets or runs commands. | The host registers no imports at all, so a module that imports anything fails to load. The interpreter, `wasmi`, runs no JIT. | [`src/plugin/mod.rs::instantiate`](https://github.com/NormB/sipnab/blob/main/src/plugin/mod.rs) |
| A plugin loops forever or allocates the host's memory. | A fuel budget per dialog, a 16 MiB memory cap installed *before* the module's declared memory exists, a 4 MiB output cap and a 16 MiB file-size cap. A failing plugin fails that dialog only. | [`src/plugin/mod.rs::FUEL_PER_DIALOG`](https://github.com/NormB/sipnab/blob/main/src/plugin/mod.rs), [`src/plugin/mod.rs::MAX_MEMORY_PAGES`](https://github.com/NormB/sipnab/blob/main/src/plugin/mod.rs), [`src/plugin/mod.rs::MAX_OUTPUT_BYTES`](https://github.com/NormB/sipnab/blob/main/src/plugin/mod.rs), [`src/plugin/mod.rs::MAX_PLUGIN_BYTES`](https://github.com/NormB/sipnab/blob/main/src/plugin/mod.rs) |

## TLS and SRTP key material

sipnab decrypts traffic that other systems encrypted. So it holds keys that
decrypt far more than one capture. [Capture SIP over TLS](tls-capture.md)
covers the options.

| Threat | Mitigation | Where |
|---|---|---|
| A crash writes keys into a core file. | With any key option present, sipnab turns off core dumps for itself (`PR_SET_DUMPABLE`) and exits if that fails, unless `--allow-coredump` says otherwise. | [`src/privilege.rs::disable_core_dumps`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs), [`src/app/bootstrap.rs`](https://github.com/NormB/sipnab/blob/main/src/app/bootstrap.rs) |
| The kernel writes keys to swap. | sipnab locks its memory with `mlockall`. If the host's `RLIMIT_MEMLOCK` forbids that, it logs a warning and continues. | [`src/privilege.rs::lock_key_memory`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs) |
| Keys linger in freed memory. | Key-log entries, key-log read buffers and derived SRTP session keys wipe themselves on drop. | [`src/capture/tls.rs::zeroize_material`](https://github.com/NormB/sipnab/blob/main/src/capture/tls.rs), [`src/capture/keylog_source.rs`](https://github.com/NormB/sipnab/blob/main/src/capture/keylog_source.rs), [`src/rtp/srtp.rs::DerivedSessionKeys`](https://github.com/NormB/sipnab/blob/main/src/rtp/srtp.rs) |
| A private key reaches a log line. | The RSA key type prints as `RsaKey(<redacted>)`, and a parse error never echoes key bytes. | [`src/analysis_crypto/rsa_key.rs`](https://github.com/NormB/sipnab/blob/main/src/analysis_crypto/rsa_key.rs) |
| A libpcap defect reads another run's key log. | The opt-in Landlock sandbox (`--sandbox best-effort` or `required`) limits which paths the process can open after startup. | [`src/sandbox.rs::install`](https://github.com/NormB/sipnab/blob/main/src/sandbox.rs) |

## Configuration files and the command line

sipnab reads a TOML file. It uses the first it finds of these:

- `--config`,
- `$SIPNAB_CONFIG`,
- `$XDG_CONFIG_HOME/sipnab/sipnab.toml` (by default
  `~/.config/sipnab/sipnab.toml`),
- `~/.sipnabrc`,
- `/etc/sipnab/sipnab.toml`.

The file can name commands to run (`alert_exec`). So write access to it amounts
to running code as sipnab.

| Threat | Mitigation | Where |
|---|---|---|
| A typo in a key silently disables a setting, such as a rate limit. | sipnab warns about every unknown key, and validation refuses unsafe values such as a zero exec queue or a zero kill rate. | [`src/config.rs::unknown_keys`](https://github.com/NormB/sipnab/blob/main/src/config.rs), [`src/config.rs`](https://github.com/NormB/sipnab/blob/main/src/config.rs) (`validate`) |
| An environment variable in the config expands into more than the config named. | Only the `${NAME}` form expands, never recursively, and an unset variable is an error rather than an empty string. | [`src/config.rs::expand_env_vars`](https://github.com/NormB/sipnab/blob/main/src/config.rs) |
| A secret on the command line shows up in `ps` output. | The listener secrets have file or environment-variable forms, such as `--api-signing-key-file`, `--mcp-token-file`, `--hep-auth-file`, `--metrics-auth-file` and `SIPNAB_API_KEY`. | [`src/cli.rs`](https://github.com/NormB/sipnab/blob/main/src/cli.rs) |

## Hardening that spans every boundary

- **Privilege drop and chroot.** These apply during startup
  ([`src/privilege.rs::do_chroot`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs)).
  - `--user` sets the account sipnab drops to.
  - `--chroot` narrows the filesystem it can see.
  - [Architecture](architecture.md) explains the privilege-drop design.
- **Landlock path sandbox**, opt-in with `--sandbox`
  ([`src/sandbox.rs`](https://github.com/NormB/sipnab/blob/main/src/sandbox.rs)).
- **Seccomp system-call filter**, opt-in with `--seccomp`
  ([`src/seccomp.rs`](https://github.com/NormB/sipnab/blob/main/src/seccomp.rs),
  [syscall sandbox design](design/syscall-sandbox.md)).
  - The `log` mode records calls and blocks nothing.
  - The `enforce` mode needs an allowlist the operator supplies.
- **Dependency checks.**
  - `cargo deny` and `cargo audit` run in CI against
    [`deny.toml`](https://github.com/NormB/sipnab/blob/main/deny.toml).
  - Dependabot watches for updates
    ([`.github/dependabot.yml`](https://github.com/NormB/sipnab/blob/main/.github/dependabot.yml)).

## Residual risks and known gaps

Each item below is a threat the code does not fully answer today.

- Most are choices with a stated reason.
- Some are open work.
- An operator who needs protection against one of these has to supply it
  outside sipnab.

- **An operator can allow plain HTTP.**
  - The REST API, HTTP MCP and the metrics endpoint serve HTTPS only when
    given a certificate and key. These come from `--api-tls-cert`,
    `--mcp-tls-cert`, `--metrics-tls-cert` and their key flags, or the
    `tls_cert` / `tls_key` keys in `sipnab.toml`
    ([`src/cli.rs::tls_settings_problem`](https://github.com/NormB/sipnab/blob/main/src/cli.rs)).
    The HEP listener uses TLS only with `--hep-listen-transport tls`.
  - Without them, the REST API, HTTP MCP, the metrics endpoint and the fleet
    center do not start, on loopback too
    ([`src/plain_http.rs::refusal`](https://github.com/NormB/sipnab/blob/main/src/plain_http.rs)).
  - `--api-plain-http` and the same option of the other listeners allow it on
    loopback. While sipnab is down, any local program can then take the port
    and read the tokens clients send.
  - `--api-insecure-plain-http-on-network` and the same option of the other
    listeners allow it on any address, for a TLS proxy in front. sipnab logs a
    warning at each start with either option.
  - These then cross that network in clear text:
    - bearer tokens,
    - the metrics endpoint's Basic credential (encoding, not encryption),
    - capture data.
- **Loopback means no authentication.**
  - With no key configured, the REST API and HTTP MCP accept every request on
    a loopback bind
    ([`src/output/api.rs::authenticate`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)).
  - On a shared host, every local user can read the capture through them.
- **Authenticated clients see real data.**
  - `--redact` replaces identities with references in exported vCon containers
    only.
  - The REST API and MCP answer with the real addresses and identities.
    Neither calls the redactor
    ([`src/output/redact.rs`](https://github.com/NormB/sipnab/blob/main/src/output/redact.rs)).
    A run with `--redact` and one of them, or a report, a JSON output or a
    capture file, says so when it starts.
  - Redaction keeps a list of what is free of identity and replaces the rest
    ([What redaction keeps](vcon.md#what-redaction-keeps)). Times, durations,
    ports and numbers up to six digits stay, so somebody with another record of
    the call can match the two.
- **The MCP login lockout counts client addresses.**
  - Clients behind one NAT or reverse proxy share one address. A client
    guessing tokens there locks out the others for up to 5 minutes
    ([`src/mcp/login_throttle.rs::LoginThrottle`](https://github.com/NormB/sipnab/blob/main/src/mcp/login_throttle.rs)).
  - An attacker with many addresses gets 10 free guesses from each address
    sipnab tracks. Past `[limits] max_tracked_peers` addresses failing at
    once, every address sipnab does not track shares one count, so while
    sipnab locks that count out a new client gets `429` even with a good
    token.
    A short static `--mcp-token` still falls faster than a signed token's
    256-bit signature.
- **Plain HEP authentication is weak.**
  - In the default `plain` mode, each packet carries the shared secret in
    clear text.
    - So anyone on the path can read and reuse it.
    - Nothing stops replays.
  - The HMAC mode fixes both, but only another sipnab sends it.
  - The listener still starts in `plain` mode on a non-loopback address
    without TLS, because Kamailio's `siptrace` speaks only `plain`. It logs
    a warning that names the fixes
    ([`src/capture/hep.rs::plain_secret_warning`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs)).
  - A source allowlist alone trusts UDP source addresses. An attacker can
    forge those.
- **Exec hooks trust the script to quote.**
  - Passing data through variables only helps while the hook script quotes
    them. A script that runs `eval $SIPNAB_FROM` reintroduces the injection.
  - A variable named with `--exec-pass-env` reaches every hook command, so
    a credential passed for one hook is readable by all of them
    ([`src/security/hook_env.rs::HookEnv`](https://github.com/NormB/sipnab/blob/main/src/security/hook_env.rs)).
- **Secret files follow several permission rules, and the config file's owner is not checked.**
  - sipnab refuses these when any other user can read or write them:
    - vCon signing and decryption keys
      ([`src/output/vcon_jose.rs::read_private_key`](https://github.com/NormB/sipnab/blob/main/src/output/vcon_jose.rs)),
    - a fleet member's token file and spool key
      ([`src/app/fleet_member.rs::read_token`](https://github.com/NormB/sipnab/blob/main/src/app/fleet_member.rs)).
  - It refuses these when they belong to the user sipnab runs as and any
    other user can read or write them: the archive password file, the
    credential files of the vCon forwarder, fetch and enrich, the
    forwarder's SCITT signing key, the `token_file` of a `sipnab fleet` hosts
    entry, and the fleet center's signing key, store key and store
    ([`crates/sipnab-common/src/private_file.rs::permission_refusal`](https://github.com/NormB/sipnab/blob/main/crates/sipnab-common/src/private_file.rs)).
  - It refuses these when every user can write them, whoever owns them, or
    when they belong to the user sipnab reads them as and every user can read
    them. Group bits are never refused, since a run started as root reads the
    packaged `root:sipnab 0640` as its own file, and a file another user owns
    is otherwise read whatever its mode, as a Kubernetes secret mount
    (`root 0644`) is
    ([`src/privilege.rs::secret_file_refusal`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs)):
    - the private key of every TLS listener: REST API, HTTP MCP, metrics, HEP
      and the fleet center
      ([`src/tls_files.rs::pem_private_key`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs)),
    - `[sip] th_callid_secret_file`
      ([`src/sip/th_callid.rs::load_secret_file`](https://github.com/NormB/sipnab/blob/main/src/sip/th_callid.rs)),
    - the REST API and MCP signing-key files, `--mcp-token-file`,
      `--metrics-auth-file` and `--hep-auth-file`,
    - `--tls-key`, `--keylog` (also a file a producer puts in its place
      later), `--srtp-keys`, `--dtls-keylog` and `--redact-key-file`
      ([`src/secret_files.rs::read_private`](https://github.com/NormB/sipnab/blob/main/src/secret_files.rs)).
  - It refuses a client CA file (`--api-tls-client-ca`,
    `--mcp-tls-client-ca`) that every user can write
    ([`src/tls_files.rs::client_verifier`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs)).
  - sipnab does not judge a secret passed as a pipe or a device
    (`<(pass show key)`, `/dev/stdin`): its mode says nothing about who reads
    what passes through it.
  - Whoever can write the config file can set `alert_exec`. sipnab refuses a
    config file every user can write, and only warns about one its group can
    write: on a host with a group per user (created under `umask 002`) that group is the
    owner alone. It does not check the file's owner or the directory that
    holds it
    ([`src/config.rs::read_config_text`](https://github.com/NormB/sipnab/blob/main/src/config.rs)).
- **The sandbox and system-call filter are off by default.**
  - Landlock and seccomp both default to `off`
    ([`src/sandbox.rs::SandboxMode`](https://github.com/NormB/sipnab/blob/main/src/sandbox.rs),
    [`src/seccomp.rs::SeccompMode`](https://github.com/NormB/sipnab/blob/main/src/seccomp.rs)).
  - No enforcing seccomp allowlist ships in the binary.
  - [Turn on the file sandbox and the system-call filter](confine.md) turns
    both on for the packaged unit and the container.
  - Under the sandbox a run writes only where its settings name a path
    ([`src/app/run_paths.rs::written`](https://github.com/NormB/sipnab/blob/main/src/app/run_paths.rs)),
    and starts no other program: `--alert-exec` commands and `tfps_ctl` fail.
- **A non-root run gives up its capabilities one thread at a time.**
  - After `--setup-caps`, or with a unit's `AmbientCapabilities=`, a non-root
    sipnab starts with `CAP_NET_RAW` and `CAP_NET_ADMIN`. It has no user to
    drop, so it empties its capability sets instead
    ([`src/privilege.rs::shed_thread_capabilities`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs)).
  - Linux keeps capability sets per thread. Each capture thread empties its
    own once it holds its socket, and the main thread empties its own at the
    point a root run drops its user. Every later thread starts with empty sets.
  - The main thread holds them until then, a moment after the capture
    starts. It parses no packet before that point.
  - The bounding set stays as it is: dropping from it needs `CAP_SETPCAP`. With
    the permitted set empty and `PR_SET_NO_NEW_PRIVS` set, `execve` cannot
    regain a capability.
  - A uprobe capture keeps its sets: it runs only as root.
  - On macOS the drop also needs an explicit `--user`.
- **libpcap is C, and it runs briefly as root.**
  - It parses every live packet before sipnab's Rust code does. It does this
    inside the process that holds keys and tokens.
  - The capture thread starts reading as soon as it reports the device open.
    It does not wait for the privilege drop on the main thread
    ([`src/capture/live.rs::capture_live`](https://github.com/NormB/sipnab/blob/main/src/capture/live.rs),
    [`src/app/bootstrap.rs`](https://github.com/NormB/sipnab/blob/main/src/app/bootstrap.rs)).
  - So the first packets of a root-started run can reach libpcap before the
    drop.
  - The privilege drop and the opt-in sandbox limit the damage after that.
    Nothing removes the risk.
- **Off Linux and macOS, a file tool's write can still escape through a swapped link.**
  - The MCP file tools open a checked path through no link. Linux 5.6 and
    later, and macOS 11 and later, refuse a link inside the open itself.
  - Other systems, and older ones, check the path after the
    open. sipnab refuses a read that fails the check.
  - A new file is already created by then: a local user who swaps a
    directory for a link in that window can make sipnab create one file
    outside `--mcp-file-root`.
  - Keep the root writable by sipnab alone.
- **Plugins are not signed.**
  - sipnab loads any module the operator names.
  - A plugin can emit misleading findings, even though it cannot touch the
    host.
- **`*` turns the `Host` check off.**
  - `--api-allowed-host '*'`, `--mcp-allowed-host '*'` and
    `--metrics-allowed-host '*'` disable the DNS rebinding defense of their
    listener
    ([`src/host_allowlist.rs::HostAllowlist`](https://github.com/NormB/sipnab/blob/main/src/host_allowlist.rs)).
  - A web page can then reach a loopback listener with no credentials
    through a browser. sipnab logs a warning at startup when a listener
    runs with the check off.

## Keeping this page true

[`tests/openssf_badge_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/openssf_badge_test.rs) checks three things:

- this page names every trust boundary above,
- every path it cites exists,
- every `file::name` citation names something defined in that file.

A renamed function turns that test red. So the page cannot quietly point at
code that moved.
