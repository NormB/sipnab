# Assurance case

An **assurance case** is an argument, backed by evidence, that a system meets
its security requirements. This page is sipnab's.

It answers two questions that the [threat model](threat-model.md) does not:

- Were well-known secure design principles applied?
- Were the most common kinds of implementation mistake countered?

Where the answer is "only partly" or "no", this page says so.
An operator can add a defense only where they know one is missing.

## How the argument fits together

The case has three layers:

- **Claim.** sipnab resists the attackers the threat model names.
  - This holds at every trust boundary the threat model names.
  - The exception is where a residual risk says otherwise.
- **Arguments.** Four supports hold up that claim:
  - The [threat model](threat-model.md#assets) names what an attacker wants.
  - The [trust boundaries](threat-model.md#trust-boundaries-at-a-glance) name
    every place attacker-controlled data enters.
    They give the threats and mitigations at each.
  - [Secure design principles](#secure-design-principles) below shows each
    classic principle applied, or where it is not.
  - [Common implementation weaknesses](#common-implementation-weaknesses)
    below walks the 2025 CWE Top 25. It gives each entry a verdict.
- **Evidence.** Every argument cites the file, and usually the function,
  that implements it.
  - So a reader can check the claim instead of trusting it.
  - [Residual risks](threat-model.md#residual-risks-and-known-gaps) lists
    what the evidence does not cover.

## Terms used on this page

- **Secure design principles**: eight rules for building protection
  mechanisms.
  - Jerome Saltzer and Michael Schroeder published them in 1975, in
    "The Protection of Information in Computer Systems".
  - The OpenSSF Best Practices badge adds two more:
    - a limited attack surface,
    - input validation that uses allowlists.
- **Allowlist**: a list of what a check permits.
  - The check refuses anything absent from the list.
  - Its opposite, a denylist, refuses only what it names. It admits everything else.
- **CWE**: Common Weakness Enumeration, MITRE's catalog of software weakness
  types. Each type has a number, such as CWE-79 for cross-site scripting.
- **CWE Top 25**: MITRE's yearly ranking of the 25 weakness types behind the
  most severe published vulnerabilities.
  - This page uses the
    [2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html),
    published 2025-12-15.
- **`unsafe`**: a Rust keyword that marks code where the compiler cannot prove
  memory safety and the author must.
  - Code outside an `unsafe` block cannot write out of bounds, use freed memory or follow a null pointer.
- **Loopback**, **bearer token** and **HMAC**: see the
  [threat model's terms](threat-model.md#terms-used-on-this-page).

## Secure design principles

Each row:

- names a principle,
- says what it asks for,
- says where sipnab applies it.

The last cell is the verdict: **Applied**, or **Partially
applied** with the gap named.

| Principle | What it asks for | How sipnab applies it | Verdict |
|---|---|---|---|
| **Economy of mechanism** | Keep each protection small and simple enough to check. | One token verifier serves both the REST API and MCP ([`src/auth.rs::verify_for`](https://github.com/NormB/sipnab/blob/main/src/auth.rs)). One rate limiter serves REST, MCP and HEP ([`src/rate_limit.rs::FixedWindowLimiter`](https://github.com/NormB/sipnab/blob/main/src/rate_limit.rs)). One path resolver confines `-O`, the MCP file tools and the REST file root ([`src/capture/output_guard.rs::canonical_target`](https://github.com/NormB/sipnab/blob/main/src/capture/output_guard.rs)). A WASM plugin gets no host imports at all, so there is no host interface to review ([`src/plugin/mod.rs::instantiate`](https://github.com/NormB/sipnab/blob/main/src/plugin/mod.rs)). The bare-file-name check that runs before that resolver is one function too, which the MCP file tools and the REST file root both call ([`src/capture/output_guard.rs::confine_bare_name`](https://github.com/NormB/sipnab/blob/main/src/capture/output_guard.rs)). | Applied. |
| **Fail-safe defaults** | Deny by default; grant access only by explicit choice. | Every listener (REST, MCP over HTTP, HEP, metrics, the fleet center) is off until a flag or `sipnab fleet serve` turns it on. A listener on a non-loopback address refuses to start without a credential ([`src/output/api.rs::enforce_bind_auth_policy`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/capture/hep.rs::enforce_hep_bind_policy`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs)), and the REST API, MCP over HTTP, the metrics endpoint and the fleet center also refuse one without TLS, unless an option named for the risk allows plain HTTP ([`src/plain_http.rs::refusal`](https://github.com/NormB/sipnab/blob/main/src/plain_http.rs)). A REST route that calls the plain guard demands the broadest scope, so a new route admits only full tokens until someone narrows it ([`src/output/api.rs::guard`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). MCP file tools refuse when the operator has set no root ([`src/mcp/server.rs::resolve_in_root`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs)). Scanner-kill, TFPS actions and relay queries are off by default. | Partially applied: a loopback listener with no key configured accepts every local request ([residual risk "Loopback means no authentication"](threat-model.md#residual-risks-and-known-gaps)), and the Landlock sandbox and seccomp filter both default to `off` ([`src/sandbox.rs::SandboxMode`](https://github.com/NormB/sipnab/blob/main/src/sandbox.rs), [`src/seccomp.rs::SeccompMode`](https://github.com/NormB/sipnab/blob/main/src/seccomp.rs)). |
| **Complete mediation** | Check every access, every time, rather than trusting an earlier check. | Every REST handler except `/health` calls a guard that charges the rate limit and then verifies the token's signature, expiry, audience and scope on that request ([`src/output/api.rs::guard_scoped`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/output/api.rs::authenticate`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). HTTP MCP applies its check as a layer on the whole router, so no tool route can skip it ([`src/mcp/transport.rs::auth_layer`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs)). A HEP listener checks its source allowlist, rate limit and configured secret or signature on every datagram before using it ([`src/capture/hep.rs::verify_hmac_datagram`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs), [`src/capture/hep.rs::plain_auth_check`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs)). | Partially applied: REST calls the guard inside each handler rather than as one layer. A test sends a request without credentials to every route the OpenAPI document lists, so a handler that forgot the guard fails the suite ([`src/output/api.rs::every_rest_route_refuses_a_request_without_credentials`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). Loopback without a key skips the check entirely (residual risk "Loopback means no authentication"). |
| **Open design** | Security must not depend on the design being secret. | The source is public under MIT or Apache-2.0. Tokens use HMAC-SHA256 from the `aws-lc-rs` crate, called in one place ([`src/crypto.rs`](https://github.com/NormB/sipnab/blob/main/src/crypto.rs)), TLS comes from `rustls` with its aws-lc-rs crypto provider ([`src/tls_files.rs::provider`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs)), and [Authentication](auth.md) documents the token format. The secrets are the keys, never the method. [`SECURITY.md`](https://github.com/NormB/sipnab/blob/main/SECURITY.md) invites reports. | Applied |
| **Separation of privilege** | Require two independent conditions before a dangerous act. | A TFPS ban needs a token with the `actions` scope *and* a server-side setting that enables actions ([`src/output/api.rs::action_guard`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). Any transmit needs its opt-in flag *and* a live capture source; a capture file can never obtain the permit that creates a send socket ([`src/security/transmit_guard.rs::for_source`](https://github.com/NormB/sipnab/blob/main/src/security/transmit_guard.rs)). | Applied |
| **Least privilege** | Run each part with the smallest set of rights it needs. | A root start drops to an unprivileged user once the capture device is open, checks that the drop took, and sets `PR_SET_NO_NEW_PRIVS` ([`src/privilege.rs::drop_privileges`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs), [`src/privilege.rs::verify_dropped`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs), [`src/privilege.rs::block_privilege_escalation`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs)). `--chroot` narrows the filesystem ([`src/privilege.rs::do_chroot`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs)). The scanner-kill worker clears its capabilities ([`src/process_isolation/worker_process.rs::clear_capabilities`](https://github.com/NormB/sipnab/blob/main/src/process_isolation/worker_process.rs)). Tokens carry scopes such as `metrics`, `read` and `actions` ([`src/auth.rs::SCOPE_METRICS`](https://github.com/NormB/sipnab/blob/main/src/auth.rs)). | Partially applied: a non-root start after `--setup-caps` keeps `CAP_NET_RAW` and `CAP_NET_ADMIN` for its whole life (residual risk "Capabilities survive a non-root start"), libpcap reads the first packets before the drop (residual risk "libpcap is C, and it runs briefly as root"), and the sandbox and seccomp filter are opt-in. |
| **Least common mechanism** | Minimize what different users or parts share, since shared machinery is a path between them. | The scanner-kill sockets live in a separate worker process that starts with an emptied environment ([`src/process_isolation.rs::worker_environment`](https://github.com/NormB/sipnab/blob/main/src/process_isolation.rs)). API and MCP tokens carry different audiences, so one surface's token fails on the other ([`src/auth.rs::AUDIENCE_MCP`](https://github.com/NormB/sipnab/blob/main/src/auth.rs)). sipnab keeps rate limits per peer, so one noisy client cannot spend the budget of the others. | Partially applied: parsers, keys and tokens otherwise share one process, and a variable named with `--exec-pass-env` reaches every exec hook (residual risk "Exec hooks trust the script to quote"). |
| **Psychological acceptability** | Make the secure way the easy way, or people route around it. | A refusal names the flag that would allow the act, as the MCP file tools and `query_relay` do ([`src/mcp/tools/relay.rs::QueryRelayParams`](https://github.com/NormB/sipnab/blob/main/src/mcp/tools/relay.rs)). Every secret has a file or environment-variable form so it stays out of `ps` output, and `--archive-password` prints a warning naming the safer options ([`src/capture/archive/password.rs::INLINE_WARNING`](https://github.com/NormB/sipnab/blob/main/src/capture/archive/password.rs)). A local run needs no credentials. | Applied |
| **Limited attack surface** | Expose as little as possible to an attacker. | The default build leaves out the REST API, MCP, HEP, WASM plugins and archive input; the `full` feature adds them ([`Cargo.toml`](https://github.com/NormB/sipnab/blob/main/Cargo.toml), `[features]`). A route exists only in builds with its feature ([`src/output/api.rs::build_router`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). In a full build, each listener stays closed until its flag. | Applied |
| **Input validation with allowlists** | Check input against what the program allows, not against a list of known-bad values. | HTTP MCP accepts only `Host` values on an allowlist ([`src/mcp/transport.rs::serve_http`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs)). File tools accept one plain path component and nothing else ([`src/mcp/server.rs::resolve_in_root`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs)). REST bodies that change state reject unknown fields and anything but a JSON object ([`src/output/api.rs::PersistenceRequest`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/output/api.rs::set_persistence`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). Options with a fixed set of values parse into enumerations, so an unlisted value is an error. | Partially applied: unknown config keys produce a warning, not an error ([`src/config.rs::unknown_keys`](https://github.com/NormB/sipnab/blob/main/src/config.rs)), and the ban target check is a denylist of loopback, broadcast, multicast and unspecified addresses ([`src/security/actions/mod.rs::check_ban_address`](https://github.com/NormB/sipnab/blob/main/src/security/actions/mod.rs)). |

## Common implementation weaknesses

The table walks the [2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html)
in rank order. Each verdict is one of:

- **Countered**: a mechanism cited in the row prevents the weakness in
  sipnab's code.
- **Partially countered**: a mechanism exists, and the row names the case it
  does not cover.
- **Not countered**: nothing prevents it.
- **Not applicable**: sipnab has no code of the kind the weakness needs.

### Memory safety: the argument shared by seven rows

CWE-787, 416, 125, 120, 476, 121 and 122 are memory-safety weaknesses.
sipnab uses Rust. Safe Rust:

- checks every slice index,
- frees memory only when nothing refers to it,
- has no null references.

That leaves `unsafe` blocks and C libraries:

- **`unsafe` blocks** exist only for calls into the operating system and other
  foreign code.
  - [Fault model](fault-model.md) counts them.
    [`tests/unsafe_census_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/unsafe_census_test.rs) holds that count to the tree.
  - Every block must carry a `// SAFETY:` comment that states why it is sound.
    - [`Cargo.toml`](https://github.com/NormB/sipnab/blob/main/Cargo.toml) sets clippy's `undocumented_unsafe_blocks` lint.
    - Both the pre-push hook ([`.githooks/pre-push`](https://github.com/NormB/sipnab/blob/main/.githooks/pre-push)) and CI
      ([`.github/workflows/ci.yml`](https://github.com/NormB/sipnab/blob/main/.github/workflows/ci.yml)) run clippy with `-D warnings`.
    - So a block without one fails the build.
- **The project fuzzes every parser of untrusted bytes**
  ([`fuzz/fuzz_targets/`](https://github.com/NormB/sipnab/tree/main/fuzz/fuzz_targets)).
  A smoke tier runs in ordinary
  CI ([`tests/smoke_fuzz_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/smoke_fuzz_test.rs)).
- **C code remains**:
  - libpcap parses every live packet before sipnab does.
  - The allocator, mimalloc, is C.
  - The Rust argument covers neither
    ([residual risk "libpcap is C, and it runs briefly as root"](threat-model.md#residual-risks-and-known-gaps)).
    That is why the buffer rows below say "partially".

### The table

| Rank | CWE | What it is | Verdict | Argument and evidence |
|---|---|---|---|---|
| 1 | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | Cross-site scripting: untrusted text reaches a web page as markup. | Countered | No REST route answers with HTML: answers are JSON, plain text (`/health`, `/metrics`) or audio. The one HTML file it writes, the call-flow export, escapes the diagram text before embedding it and has a test that tries to inject a `<script>` tag ([`src/tui/call_flow/export.rs::escape_html`](https://github.com/NormB/sipnab/blob/main/src/tui/call_flow/export.rs)). The website is static and sends a Content Security Policy that allows scripts from its own origin only ([`website/static/_headers`](https://github.com/NormB/sipnab/blob/main/website/static/_headers)). |
| 2 | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | SQL injection. | Not applicable | sipnab has no database and no SQL library in [`Cargo.toml`](https://github.com/NormB/sipnab/blob/main/Cargo.toml). |
| 3 | [CWE-352](https://cwe.mitre.org/data/definitions/352.html) | Cross-site request forgery: a web page makes the victim's browser send a request the victim did not intend. | Countered | Credentials travel in an `Authorization` header, never a cookie, so a browser does not attach them to a forged request. HTTP MCP and the REST API both refuse a `Host` header outside their allowlists with `403`, which defeats DNS rebinding ([`src/mcp/transport.rs::serve_http`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs), [`src/output/api.rs::build_router`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). `--api-allowed-host` adds a name to the REST allowlist. |
| 4 | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) | Missing authorization: an action runs without checking that the caller may perform it. | Countered | Every REST handler except `/health` calls a guard ([`src/output/api.rs::guard_scoped`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)), and HTTP MCP checks as a layer over all routes ([`src/mcp/transport.rs::auth_layer`](https://github.com/NormB/sipnab/blob/main/src/mcp/transport.rs)). Risky MCP tools also need their own opt-in flag ([`src/mcp/server.rs::open_capture`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs)). A test sends a request without credentials to every route the OpenAPI document lists and expects `401` from all but `/health` ([`src/output/api.rs::every_rest_route_refuses_a_request_without_credentials`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). |
| 5 | [CWE-787](https://cwe.mitre.org/data/definitions/787.html) | Out-of-bounds write. | Partially countered | See [memory safety](#memory-safety-the-argument-shared-by-seven-rows): safe Rust bounds-checks every write, and `unsafe` must state its soundness. libpcap is C. |
| 6 | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | Path traversal: a name such as `../../etc/passwd` reaches a file outside the intended directory. | Partially countered | Archive extraction never uses a member's name as a path: it writes to names it generates inside a private directory ([`src/capture/archive/mod.rs::ExtractDir`](https://github.com/NormB/sipnab/blob/main/src/capture/archive/mod.rs)). MCP and REST file access take one plain name, resolve symbolic links and refuse a result outside the configured root ([`src/mcp/server.rs::resolve_in_root`](https://github.com/NormB/sipnab/blob/main/src/mcp/server.rs), [`src/output/api.rs::resolve_in_file_root`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). **Gap:** the check and the later open are separate steps, so a local user who can swap links inside the root in between could redirect a write ([residual risk "File-tool path check and file open are separate steps"](threat-model.md#residual-risks-and-known-gaps)). |
| 7 | [CWE-416](https://cwe.mitre.org/data/definitions/416.html) | Use after free. | Partially countered | See [memory safety](#memory-safety-the-argument-shared-by-seven-rows): the borrow checker rejects use after free in safe Rust. libpcap is C. |
| 8 | [CWE-125](https://cwe.mitre.org/data/definitions/125.html) | Out-of-bounds read. | Partially countered | See [memory safety](#memory-safety-the-argument-shared-by-seven-rows). The capture-file reader also checks each record length with checked arithmetic before slicing ([`src/capture/pcap_reader.rs`](https://github.com/NormB/sipnab/blob/main/src/capture/pcap_reader.rs)). libpcap is C. |
| 9 | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | OS command injection: untrusted text becomes part of a shell command. | Partially countered | Exec hooks run the operator's own command through `sh -c`, and captured data reaches it only as `SIPNAB_*` environment variables, never as text spliced into the command ([`src/output/event_exec.rs::spawn_command`](https://github.com/NormB/sipnab/blob/main/src/output/event_exec.rs), [`src/security/alerting.rs`](https://github.com/NormB/sipnab/blob/main/src/security/alerting.rs)). Other child programs get an argument list with no shell ([`src/security/tfps.rs::run_bounded`](https://github.com/NormB/sipnab/blob/main/src/security/tfps.rs), [`src/capture/archive/password.rs::split_command`](https://github.com/NormB/sipnab/blob/main/src/capture/archive/password.rs)). Legacy `%from` placeholders become a quoted `"${SIPNAB_FROM}"` reference that suits the quoting around the placeholder, so the value is one word with no splitting or `*` expansion ([`src/security/exec_placeholders.rs::quote_placeholders`](https://github.com/NormB/sipnab/blob/main/src/security/exec_placeholders.rs)). **Gap:** a hook that uses a variable unquoted, or runs `eval` on one, reintroduces the risk inside the operator's own script (residual risk "Exec hooks trust the script to quote"). |
| 10 | [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | Code injection: untrusted input becomes code the program runs. | Countered | sipnab evaluates no code from its inputs. sipnab parses a filter expression into a tree of comparisons that it evaluates itself, and refuses a malformed one ([`src/sip/dsl.rs::FilterExpr`](https://github.com/NormB/sipnab/blob/main/src/sip/dsl.rs)). The only loaded code is a WASM plugin the operator names, which runs in an interpreter with no host imports and fixed fuel and memory caps ([`src/plugin/mod.rs::instantiate`](https://github.com/NormB/sipnab/blob/main/src/plugin/mod.rs), [`src/plugin/mod.rs::FUEL_PER_DIALOG`](https://github.com/NormB/sipnab/blob/main/src/plugin/mod.rs)). |
| 11 | [CWE-120](https://cwe.mitre.org/data/definitions/120.html) | Classic buffer overflow: a copy with no size check. | Partially countered | See [memory safety](#memory-safety-the-argument-shared-by-seven-rows): a safe Rust copy between slices of different lengths panics instead of overflowing. libpcap is C. |
| 12 | [CWE-434](https://cwe.mitre.org/data/definitions/434.html) | Unrestricted upload of a dangerous file type. | Not applicable | Neither the REST API nor MCP accepts a file upload. The only POST bodies are small JSON documents capped at 1 MiB ([`src/output/api.rs::MAX_REQUEST_BODY_BYTES`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). MCP can open a capture already placed in `--mcp-file-root`, behind its own opt-in flag. |
| 13 | [CWE-476](https://cwe.mitre.org/data/definitions/476.html) | Null pointer dereference. | Partially countered | See [memory safety](#memory-safety-the-argument-shared-by-seven-rows): safe Rust has no null references, and a missing value is an `Option` the code must handle. The `unwrap_used` and `expect_used` lints flag the shortcuts that would turn a missing value into a crash ([`src/lib.rs`](https://github.com/NormB/sipnab/blob/main/src/lib.rs)). libpcap is C. |
| 14 | [CWE-121](https://cwe.mitre.org/data/definitions/121.html) | Stack-based buffer overflow. | Partially countered | See [memory safety](#memory-safety-the-argument-shared-by-seven-rows). libpcap is C. |
| 15 | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | Deserialization of untrusted data into objects that run code. | Countered | Untrusted JSON and TOML deserialize with `serde` into fixed, typed structures. sipnab uses no format that names its own types, so a document cannot choose what gets built. One reader reads every body that changes state: it builds only the fields the route declares, and refuses unknown and repeated keys and nested values ([`src/output/api_body.rs::read_closed_object`](https://github.com/NormB/sipnab/blob/main/src/output/api_body.rs)). sipnab caps the size of request bodies and reads them only after the credential check. |
| 16 | [CWE-122](https://cwe.mitre.org/data/definitions/122.html) | Heap-based buffer overflow. | Partially countered | See [memory safety](#memory-safety-the-argument-shared-by-seven-rows). libpcap and mimalloc are C. |
| 17 | [CWE-863](https://cwe.mitre.org/data/definitions/863.html) | Incorrect authorization: the check exists but grants too much. | Countered | Tokens carry an audience and a scope, and the verifier checks both on every request ([`src/auth.rs::verify_for`](https://github.com/NormB/sipnab/blob/main/src/auth.rs)). A `metrics` token reaches only the metrics route, and a route with no explicit scope demands the broadest ([`src/output/api.rs::guard`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). Actions need the `actions` scope plus a server setting ([`src/output/api.rs::action_guard`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). [`tests/api_token_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/api_token_test.rs) covers scope refusals, and [`tests/mcp_scope_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/mcp_scope_test.rs) the MCP side. |
| 18 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Improper input validation. | Partially countered | Parsers of untrusted bytes cap line, buffer and message sizes, and the project fuzzes them ([threat model, packet capture input](threat-model.md#packet-capture-input-live-interfaces)). **Gap:** see the allowlist principle above: unknown config keys warn instead of failing, and the ban target check is a denylist. |
| 19 | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) | Improper access control, the parent of the authorization and authentication rows. | Partially countered | The mechanisms in the CWE-862, CWE-863 and CWE-306 rows. sipnab refuses a TLS listener's private key that every user can read ([`src/tls_files.rs::pem_private_key`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs)). It also refuses some credential files, such as the archive password file and the vCon forwarder's credential, when they belong to the user sipnab runs as and other users can read or write them ([`crates/sipnab-common/src/private_file.rs::permission_refusal`](https://github.com/NormB/sipnab/blob/main/crates/sipnab-common/src/private_file.rs)). **Gap:** it reads the REST API and MCP signing-key files, `--tls-key`, the key logs and the config file without checking who else can read or write them ([residual risk "Some secret files, and the config file, get no permission check"](threat-model.md#residual-risks-and-known-gaps)). |
| 20 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Exposure of sensitive information to someone not entitled to it. | Partially countered | sipnab keeps keys out of core dumps and swap, and derived session keys wipe themselves on drop ([`src/privilege.rs::disable_core_dumps`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs), [`src/privilege.rs::lock_key_memory`](https://github.com/NormB/sipnab/blob/main/src/privilege.rs), [`src/rtp/srtp.rs::DerivedSessionKeys`](https://github.com/NormB/sipnab/blob/main/src/rtp/srtp.rs)). The REST API refuses an archive password in a URL ([`src/output/api.rs::refuse_password_in_url_mw`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). The REST API, MCP over HTTP, the metrics endpoint and the fleet center refuse plain HTTP on a non-loopback address, unless an option named for the risk allows it ([`src/plain_http.rs::refusal`](https://github.com/NormB/sipnab/blob/main/src/plain_http.rs)). **Gap:** on loopback those listeners serve plain HTTP unless they have a certificate, and authenticated clients see real identities because `--redact` covers vCon export only (residual risks "Plain HTTP works on loopback, and off loopback by one option" and "Authenticated clients see real data"). |
| 21 | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) | Missing authentication for a critical function. | Partially countered | A listener on a non-loopback address refuses to start without a credential ([`src/output/api.rs::enforce_bind_auth_policy`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs), [`src/capture/hep.rs::enforce_hep_bind_policy`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs)). **Gap:** on loopback with no key, the REST API and HTTP MCP accept every request, including the persistence switch (residual risk "Loopback means no authentication"). |
| 22 | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | Server-side request forgery: a caller makes the server connect to a destination the caller chose. | Partially countered | sipnab connects out to destinations the operator names: the HEP collector (`--hep-send`), the media relay (`--rtpengine-control`), the vCon store and transparency service (`[vcon_forward]`, `[vcon_fetch]`), and itu.int for `sipnab g729 install`. **Gap:** two opt-in readers connect to a URL written inside a vCon: `--vcon-audio-fetch` fetches each recording's `url`, and `--vcon-x5u-ca` fetches a signer's `x5u` chain. Both use `https://` only and trust only the CA certificates the operator gives, but with the host's CA bundle (`--vcon-x5u-ca system`, or `--vcon-audio-fetch` without `--vcon-audio-fetch-ca`) the container's author chooses which publicly trusted server sipnab contacts. Pass a CA file that covers only your own storage when the vCon comes from someone else. The relay query tool deliberately takes no address argument ([`src/mcp/tools/relay.rs::QueryRelayParams`](https://github.com/NormB/sipnab/blob/main/src/mcp/tools/relay.rs)), and a run reading a capture file cannot obtain a transmit permit at all ([`src/security/transmit_guard.rs::for_source`](https://github.com/NormB/sipnab/blob/main/src/security/transmit_guard.rs)). |
| 23 | [CWE-77](https://cwe.mitre.org/data/definitions/77.html) | Command injection in general, of which CWE-78 is the shell case. | Partially countered | The CWE-78 row applies unchanged, gap included. The config's `${NAME}` expansion runs once and never recursively ([`src/config.rs::expand_env_vars`](https://github.com/NormB/sipnab/blob/main/src/config.rs)). |
| 24 | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | Authorization bypass through a user-controlled key: changing an id in a request reaches data that belongs to another user. | Countered | sipnab has one tenant: every authorized caller may see every call, so a Call-ID in a URL reaches nothing the caller could not list anyway. The one owned resource is a ban. sipnab refuses to lift a ban it did not place (`NotOwned`), and a ban belongs to the caller that placed it: another caller may lift it only with a token holding the `admin` scope (`NotYours`, [`src/security/actions/service.rs::may_lift`](https://github.com/NormB/sipnab/blob/main/src/security/actions/service.rs)). |
| 25 | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) | Allocation of resources without limits or throttling. | Partially countered | Dialog and stream stores cap and evict ([`tests/resource_bounds_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/resource_bounds_test.rs)). Decompression has a total byte ceiling, a depth cap and a member cap ([`src/capture/pcap_reader.rs::DEFAULT_MAX_GUNZIP_BYTES`](https://github.com/NormB/sipnab/blob/main/src/capture/pcap_reader.rs), [`src/capture/archive/mod.rs::MAX_ENTRIES`](https://github.com/NormB/sipnab/blob/main/src/capture/archive/mod.rs)). REST limits requests per client before authentication, caps bodies and times out slow requests ([`src/output/api.rs::REQUEST_TIMEOUT`](https://github.com/NormB/sipnab/blob/main/src/output/api.rs)). Exec hooks cap live children ([`src/output/event_exec.rs::DEFAULT_QUEUE_DEPTH`](https://github.com/NormB/sipnab/blob/main/src/output/event_exec.rs)). **Gap:** failed HTTP MCP logins have no throttle (residual risk "Failed MCP logins face no throttle"), and the per-sender HEP limit is off by default. |

## Findings this review produced

Writing this page against the code turned up gaps the threat model did not
yet list. One stands as open work:

- **Two vCon readers connect to a URL the container names** (CWE-918 row).

Fixes have closed three more, each in the row that names it:

- A test now sweeps every REST route for authentication (CWE-862 row).
- The bare-file-name check is one function for MCP and REST (economy of
  mechanism row).
- A ban belongs to the caller that placed it, not to the sipnab instance
  (CWE-639 row).

## Keeping this page true

[`tests/openssf_badge_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/openssf_badge_test.rs) checks that:

- every principle above has its own row with a verdict,
- every entry of the 2025 CWE Top 25 has exactly one row with a verdict,
- every path and `file::name` citation names something that exists.

A new edition of the list is a deliberate change to
that test and this page together.
