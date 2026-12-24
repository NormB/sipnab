# Bearer-token authentication

Two servers authenticate clients with `Authorization: Bearer <token>`:

- the REST API (`--api`),
- the HTTP MCP server (`--mcp --mcp-transport http`, see [mcp.md](mcp.md)).

[cli-reference.md](cli-reference.md#network-listeners) lists every related flag.
sipnab supports two token kinds, checked with a constant-time comparison:

- **Static secrets** — `--api-key` / `--mcp-token` (or `--mcp-token-file`,
  `$SIPNAB_API_KEY` / `$SIPNAB_MCP_TOKEN` env).
  - A fixed shared secret with **no expiry**.
  - Simple, but nothing expires or revokes it short of a restart.
- **Signed self-describing tokens** — HMAC-signed tokens that carry their own
  expiry and id.
  - They enable **expiry, rotation, and revocation** without a server-side session store.
  - This page documents those.

> On a non-loopback bind, sipnab **requires** a token (static or signed) and a
> certificate ([Secure every listener](#secure-every-listener)).
> The server refuses to start otherwise.
>
> On loopback with no token configured, requests pass without a credential,
> as long as their `Host` header names this server.
> A web page that rebinds its own name to `127.0.0.1` is
> refused with `403`. See
> [Which `Host` names the API answers](rest-api.md#which-host-names-the-api-answers).

The steps below set up signed tokens from scratch. After the steps, this page covers:

- what a token contains,
- how its audience binds it to one server,
- [the credential and TLS of every listener](#secure-every-listener),
  including the metrics endpoint and the HEP listener, which use no bearer
  token.

## Before you start

- **A binary with the `api` feature** for the REST API, and `mcp-http` for the
  HTTP MCP server. `sipnab --version` lists the features, and the release
  binaries carry both.
- **`openssl`,** to generate a signing key, and **`curl`,** to send a request.
- **A place for the signing key that only the server reads.** The examples
  keep it in the shell variable `KEY`. A service reads it from a file with
  `--api-signing-key-file`.
- **On each other system that sends requests:** the token, in the
  `Authorization` header of its client. The signing key never leaves the
  server: a client that holds it can mint tokens of its own.
- **For a client on another machine:** a routable address and
  [TLS on the listener](#secure-every-listener), so that the token does not
  cross the network in the clear.

## Configure a signing key

Give the server one or more HMAC signing keys (use a long, random secret).
Each surface reads its own flag. So configure the one you are actually exposing.

The REST API takes `--api-signing-key`:

```bash
sipnab -N -I capture.pcap --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem \
  --api-signing-key "$(openssl rand -hex 32)"
```

The HTTP MCP server takes `--mcp-signing-key`. Running both of these mints two
unrelated keys. That is deliberate, since a token binds to one audience anyway:

```bash
sipnab -N -I capture.pcap --mcp --mcp-transport http --mcp-bind 127.0.0.1:8731 \
  --mcp-tls-cert tls/cert.pem --mcp-tls-key tls/key.pem \
  --mcp-signing-key "$(openssl rand -hex 32)"
```

You can also pass keys through:

- `--api-signing-key-file` / `--mcp-signing-key-file` (file contents, trimmed),
- the `$SIPNAB_API_SIGNING_KEY` / `$SIPNAB_MCP_SIGNING_KEY` environment variables.

`--api-signing-key` / `--mcp-signing-key` are **repeatable** (see *Rotation*).

## Mint (issue) a token

`--mint-token` signs a token with the **first** configured signing key.
It prints the token and exits. It does not start any capture or server.

An API token at the default one-hour TTL needs nothing but the signing key:

```bash
sipnab --mint-token --api-signing-key "$KEY"
```

An MCP token for a CI runner gets a 24-hour life and an explicit id that a
denylist can name later:

```bash
sipnab --mint-token --mcp-signing-key "$KEY" --mcp-token-ttl 86400 --token-id ci-runner-1
```

- `--api-token-ttl` / `--mcp-token-ttl` (default `3600`) set the lifetime.
- `--token-id` sets the token's `id` (defaults to a generated one). Give a
  readable name: it is what a revocation list and the audit file name. sipnab
  also gives every token its own random `jti`.

Distribute the printed token to clients.

### Scope: what a token may reach

`--token-scope` sets what a token may reach. It takes `full` (the default),
`metrics`, `read`, `actions`, `admin`, `audio`, `inventory`, `fleet-report`,
`fleet-admin` or `fleet-drill`:

| Scope | Surface | What it reaches |
|---|---|---|
| `full` | either | Every read route or tool on the token's audience. Not the actions, and not the live-audio routes. On a fleet center it reads the call records, `GET /v1/fleet/calls`, the legs joined across members, `GET /v1/fleet/correlated`, and, from 0.5.303, drill-downs into members, `GET /v1/fleet/dialogs`. |
| `metrics` | REST API | `GET /metrics`, and nothing else. Every `/v1/` route answers `401`. A fleet center's `GET /healthz` and `GET /readyz` take no token at all. |
| `read` | MCP | Only the tools `tools/list` marks read-only. Calling any other tool gets a JSON-RPC error refusal, not a `401`. |
| `actions` | either | Everything `full` reaches, plus the actions that change another system, such as a TFPS ban, where the server enables them with `--allow-action`. It lifts only the bans it placed. |
| `admin` | either | Everything `actions` reaches, and it also lifts a ban another caller placed, for example one placed by a token since lost. On a fleet center, from 0.5.303, it reads the audit record of drill-downs, `GET /v1/fleet/audit`. |
| `audio` | REST API | The live-audio routes under `/v1/calls/`, and nothing else. No other scope reaches them. |
| `inventory` | REST API | `GET /v1/inventory`, and a fleet center's `GET /v1/fleet/members`, `GET /v1/fleet/members/{id}/history`, `GET /v1/fleet/traffic` and `GET /v1/fleet/alerts`, and nothing else. It does not read a center's call records: `GET /v1/fleet/calls` answers it `401`. `full`, `actions` and `admin` reach what it reaches. For [`sipnab fleet inventory`](fleet.md). |
| `fleet-report` | fleet center | A fleet center's `POST /v1/fleet/ingest` and, from 0.5.303, its relayed asks, `GET /v1/fleet/asks` and `POST /v1/fleet/answers`, and nothing else; no other scope reaches them. Its `--token-id` is the member's name: a member takes and answers only its own asks. Audience `fleet`. For [a fleet center](fleet.md#run-a-fleet-center). |
| `fleet-admin` | fleet center | A fleet center's write routes, which no release serves yet, and nothing else; `admin` does not reach them. A center takes it only with `--tls-bind-token-to-cert`, from a client whose certificate names its id. Audience `fleet`. |
| `fleet-drill` | REST API | A fleet member's `GET /v1/fleet/drill`, and nothing else; no other scope reaches it, `full`, `actions` and `admin` included. Mint it with the member's own key and give it to the fleet center. From 0.5.303. For [a drill-down](fleet.md#drill-into-a-call-the-center-does-not-hold). |

Give each client the narrowest scope that does its job:

- A `full` REST token reads call content, including SIP messages that sipnab
  decrypted from TLS. A metrics scrape needs only `metrics`.
- On MCP, a `full` token can also stop the server, export files, and point
  the capture elsewhere. A diagnostic agent needs only `read`.

`metrics` and `audio` exist only on the REST API, and `read` only on MCP. A
mint that pairs one with the other surface's signing key fails and prints no
token:

```bash
sipnab --mint-token --token-scope metrics --mcp-signing-key "$KEY"
```

```text
--token-scope metrics applies to the REST API only; the MCP surface has no /metrics endpoint
```

It exits with status `2`.

Mint a scrape-only token for the REST API:

```bash
TOKEN="$(sipnab --mint-token --token-scope metrics --api-signing-key "$KEY")"
```

Then confirm the scope took effect. A `full` token and a `metrics` token look
alike until you decode the payload, the part between the two dots:

```bash
python3 - "$TOKEN" <<'PY'
import base64, sys
p = sys.argv[1].split(".")[1]
print(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)).decode())
PY
```

```json
{"id":"tok-1798014163114947","exp":1798017763,"aud":"api","scope":"metrics","iat":1798014163,"jti":"CfbEAxNQm3HEtXc8S0L_SQ"}
```

- `"scope":"metrics"` is the claim that narrows the token.
- A decoded payload with **no** `scope` field is a `full` credential. If you
  meant to mint a narrower one, mint it again.

The signature covers the claim.

- So a holder cannot widen a token by editing or stripping `scope`.
  The signature stops matching.
- Static `--api-key` / `--mcp-token` secrets carry no claims at all.
  They are therefore always `full`.
- Scoping needs a signed token.

## Use a token

```bash
curl --cacert tls/ca.pem -H "Authorization: Bearer $TOKEN" https://127.0.0.1:8080/v1/dialogs
```

That returns `200` when both of these hold:

- the token is valid, unexpired, non-revoked, and wide enough for the route,
- *and* the request asks for something that exists.

A failure is not automatically a `401`:

| Status | What happened |
|---|---|
| `403` | The `Host` header names a host that is not on the allowlist (`--api-allowed-host` / `--mcp-allowed-host`). sipnab checks it before the rate limiter and authentication, so the credential was never read. |
| `503` | The client is over its per-IP rate budget (`--api-rate-limit-per-peer`, 100 requests a second by default) or the in-flight cap (`--api-max-conn`, 100 by default). **The rate limiter runs before authentication**, so this answer arrives whether the credential is good, bad, or missing — see [rest-api.md](rest-api.md#bind-address--connection-limits). |
| `429` | HTTP MCP only: this client address presented more than 10 bad tokens, so sipnab locked it out. The lockout starts at 1 second and doubles with each further bad token, up to 5 minutes; `Retry-After` gives the seconds remaining. sipnab answers this before reading the credential, so a good token gets it too. A good token clears the count; a request with no credential does not add to it. While more addresses are failing than `[limits] max_tracked_peers` holds, every address sipnab does not track shares one count, so a client that sent no bad token can get it too. |
| `401` | Missing, non-Bearer, malformed, expired, revoked, wrong-audience, or wrong-key credential — **or a good credential scoped too narrowly for the route**. A `metrics` token verifies fine and still gets `401` on `/v1/dialogs`, because that route demands `full`. |
| `404` | The credential passed, but nothing matches: no dialog carries that Call-ID on `/v1/dialogs/{call_id}`, or no stream carries that SSRC on `/v1/streams/{id}`. |
| `400` | The credential passed, but the request does not parse: `/v1/streams/{id}` got an id that is not hexadecimal. |
| `408` | The handler exceeded the request timeout. |

Reading a `401` as "bad token" is safe. Reading a `503` that way is not.
A `503` says nothing about the credential, because nothing looked at it yet.

On the HTTP MCP surface a `401` also carries a `WWW-Authenticate: Bearer`
challenge:

- `error="invalid_token"` when the client presented a credential that failed,
- no error code at all when it presented none.

So the two read differently in a log. The REST API answers with the status alone. See
[the MCP security model](mcp-protocol.md#security-model).

On the REST API, `/health` needs no credential and skips the rate limiter
entirely. On the HTTP MCP server, `/health` takes the bearer token like every
other route, and answers `401` without it.

## Expiry

A token stops verifying (`401`) once `exp <= now`. It needs no server action.

- Mint short-lived tokens for CI/automation.
- Mint longer-lived ones sparingly.

## Rotation

Two independent mechanisms:

- **Token rotation:**
  - Mint a new token before the old one expires.
  - Switch clients over.
  - Let the old token lapse.
  - Multiple tokens are valid simultaneously.
- **Signing-key rotation:** pass `--api-signing-key`/`--mcp-signing-key` more
  than once.
  - The **first** key mints. **All** keys verify.
  - To roll a key:
    - add the new key alongside the old,
    - mint with the new key,
    - migrate clients,
    - then drop the old key on the next restart.

## Revocation

To kill a still-valid token before its `exp`:

- add its `id` to a denylist file,
- point the server at it.

Both steps matter. An id in a file no server reads revokes nothing:

- Add the token's `id` to the denylist file:

   ```bash
   echo "ci-runner-1" >> /etc/sipnab/revoked.txt
   ```

- Start the server with the denylist file:

   ```bash
   sipnab -N -I capture.pcap --api 127.0.0.1:8080 \
     --api-tls-cert /etc/sipnab/tls/cert.pem --api-tls-key /etc/sipnab/tls/key.pem \
     --api-signing-key "$KEY" --api-revoked-file /etc/sipnab/revoked.txt
   ```

The HTTP MCP server takes `--mcp-revoked-file` the same way. This run minted
an MCP token with `--token-id ci-runner-1`, started the server with an empty
denylist, and appended the id while the server ran:

```bash
sipnab -N -I capture.pcap --mcp --mcp-transport http --mcp-bind 127.0.0.1:8731 \
  --mcp-tls-cert /etc/sipnab/tls/cert.pem --mcp-tls-key /etc/sipnab/tls/key.pem \
  --mcp-signing-key-file /etc/sipnab/mcp-signing.key --mcp-revoked-file /etc/sipnab/revoked.txt
```

The same token got `200` from `/health` before the append and `401` after it,
with this challenge:

```text
www-authenticate: Bearer realm="sipnab", error="invalid_token", error_description="The access token is invalid or has expired"
```

The file holds one entry per line (blank lines and `#` comments ignored):

| Entry | Refuses |
|---|---|
| `ci-runner-1` | every token whose `id` is `ci-runner-1` |
| `jti:<jti>` | the one token that carries this `jti`, and no token minted again for its id |
| `ci-runner-1 not-before=2026-12-19T15:00:00Z` | the tokens of `ci-runner-1` minted before that [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) time, and those of earlier releases, which carry no mint time |

Every token this release mints carries its mint time (`iat`) and a
`jti` no other token carries. A `not-before` that is not an RFC 3339 time
refuses every token of its id, with a warning.

When sipnab cannot read the file, it keeps the list it last read, and logs
`cannot be read` once for each new error. Before it has read any list, sipnab
refuses every token. Removing the file or its permissions never takes a
revoked token back.

It is **re-read when its mtime changes**.

- So appending an id revokes that token within the next request.
- It needs no restart.
- (Signed tokens are otherwise valid until `exp`. So a denylist is the revocation mechanism for the
  stateless model.)

### Check the revocation file on an older release

**Purpose.** In releases 0.4.3 to 0.5.300, a revocation file that sipnab
cannot read revokes nothing: every token in it works until it expires, and
sipnab logs no line about it. A missing file does this, and so does a file
with one byte that is not UTF-8, such as an `é` in a comment saved as Latin-1.
It concerns `--api-revoked-file`, `--mcp-revoked-file` and a fleet center's
`--revoked-file`. From 0.5.301 on, sipnab reads such a file and keeps the
last list when a read fails. The advisory is
[GHSA-qr23-rwf2-p458](https://github.com/NormB/sipnab/security/advisories/GHSA-qr23-rwf2-p458).

**Before you start.** You need a shell on the host, and the name of the user
sipnab runs as, `sipnab` below.

**Steps:**

- Read the file as that user, as UTF-8:

   ```bash
   sudo -u sipnab iconv -f UTF-8 -t UTF-8 /etc/sipnab/revoked.txt > /dev/null && echo valid
   ```

   `valid` means that sipnab reads the list. `cannot open input file` means
   that the file is missing, or that this user cannot read it. `illegal input
   sequence at position 17` names the byte to correct.

- Correct the file. An older release reads it again when it changes, with no
  restart.

- Before you upgrade to 0.5.301 or later, create the file when it does not
  exist. Without it sipnab refuses every token:

   ```bash
   install -m 640 -g sipnab /dev/null /etc/sipnab/revoked.txt
   ```

**Verify** with a token of its own, which nobody uses:

```bash
# Run all of these, in order.
TOKEN="$(sipnab --mint-token --token-id revocation-test --api-token-ttl 600 --api-signing-key-file /etc/sipnab/api-signing.key)"
printf '\nrevocation-test\n' >> /etc/sipnab/revoked.txt
curl --cacert tls/ca.pem -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" https://127.0.0.1:8080/v1/dialogs
```

`401` means that the list is in force. `200` means that the server accepts
every token in it.

**When a revoked token was in use.** Start sipnab with a new signing key and
without the old one. Every token of the old key then gets `401`, whatever the
revocation file holds, so mint the tokens you still need again. With both keys
given, the old tokens keep working.

## Check that it worked

Start a server with a signing key, mint a token with the same key, and send
one request with the token and one without. Run the server in one shell:

```bash
# Run all of these, in order.
export KEY="$(openssl rand -hex 32)"
sipnab -N -I capture.pcap --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem --api-signing-key "$KEY"
```

In a second shell that holds the same `KEY`:

```bash
# Run all of these, in order.
TOKEN="$(sipnab --mint-token --api-signing-key "$KEY")"
echo "$TOKEN" | cut -c1-3
curl --cacert tls/ca.pem -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" https://127.0.0.1:8080/v1/dialogs
curl --cacert tls/ca.pem -s -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8080/v1/dialogs
curl --cacert tls/ca.pem -s -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8080/health
```

Expect four lines:

- `s2.`, the start of every signed token,
- `200`, the request with the token,
- `401`, the request without one,
- `200`, because `/health` on the REST API takes no credential.

The test suite runs this check on each build: it mints a token, starts a
server on a port the kernel picks and compares the three status codes. On
Ubuntu 24.04 (Linux 6.8, aarch64) it got `200`, `401` and `200`. The suite
sends its requests from Rust, not with `curl`.

## When something does not work

| Symptom | Cause | What to do |
|---|---|---|
| `--mint-token requires at least one --api-signing-key/--api-signing-key-file or --mcp-signing-key/--mcp-signing-key-file`, exit 2 | The command names no signing key. In a second shell, `KEY` is empty unless you exported it there | Give the key the server holds |
| `401` with a token you minted a moment ago | The token carries the signature of a key the server does not hold: the server started with another key, or with a fresh `$(openssl rand -hex 32)` | Mint with the key the server started with. The first key mints, and every key verifies: [Rotation](#rotation) |
| `401` on one route, `200` on another | The scope of the token does not cover the route | [Scope: what a token may reach](#scope-what-a-token-may-reach) |
| `401` after a time with no other change | The token passed its expiry. The default life is one hour | Mint a new token, with `--api-token-ttl` for a longer life: [Expiry](#expiry) |
| `401` for every token, and the log says `the revocation file '<path>' cannot be read` and `every token is refused until it can` | The file of `--api-revoked-file`, `--mcp-revoked-file` or `--revoked-file` is missing, or the user sipnab runs as cannot read it | Create it, empty when you revoke nothing, readable by that user. sipnab reads it at the next request |
| `200` for a token you revoked | A release from 0.4.3 to 0.5.300 cannot read the file, or the file holds a byte that is not UTF-8 | [Check the revocation file on an older release](#check-the-revocation-file-on-an-older-release) |
| `401` for one token, `200` for another from the same key | The id of the token is in the file of `--api-revoked-file` | Mint a token with another id: [Revocation](#revocation) |
| `401` for an API token on the MCP server, or the reverse | A token binds to one audience | [Audience binding](#audience-binding) |
| `403` or `503` | The server did not look at the token | The table in [Use a token](#use-a-token) |

## Secure every listener

The REST API, MCP over HTTP, the metrics endpoint and the fleet center serve
HTTPS. Without a certificate they do not start, and the message names the
commands that start them.

Plain HTTP is off by default, on this machine too: while the server is down,
any local program can take its port and answer in its place. A container
network or an SSH tunnel can also make another machine look like this one.

Two options allow plain HTTP, and sipnab logs a warning at each start:

| Option | Where it counts | For |
|---|---|---|
| `--api-plain-http`, `--mcp-plain-http`, `--metrics-plain-http`; `--plain-http` of `sipnab fleet serve` | a loopback address only | a TLS proxy on this machine |
| `--api-insecure-plain-http-on-network`, `--mcp-insecure-plain-http-on-network`, `--metrics-insecure-plain-http-on-network`; `--insecure-plain-http-on-network` of `sipnab fleet serve` | any address | a TLS proxy in another container |

In `sipnab.toml` they are `plain_http = true` and
`insecure_plain_http_on_network = true` in `[api]`, `[mcp]` and `[metrics]`.

What sipnab sends goes over HTTPS too: vCon delivery and fetches, reports to a
fleet center, and enrichment services. `--allow-http`, or `allow_http = true`
beside the URL in the config file, allows `http://` to this machine only.
sipnab looks the host up, refuses it unless every address it has is loopback,
and connects to the address it checked.

A sipnab run has four network listeners. Each takes its own credential and
its own certificate, and each refuses a routable bind that has no credential:

| Listener | Credential | TLS flags | Config keys | Routable bind with no credential |
|---|---|---|---|---|
| REST API (`--api`) | bearer token: `--api-key` or `--api-signing-key[-file]` | `--api-tls-cert`, `--api-tls-key` | `[api] tls_cert`, `tls_key` | refused, exit 2 |
| MCP over HTTP (`--mcp-transport http`) | bearer token: `--mcp-token[-file]` or `--mcp-signing-key[-file]` | `--mcp-tls-cert`, `--mcp-tls-key` | `[mcp] tls_cert`, `tls_key` | refused, exit 2 |
| Metrics (`--metrics`) | HTTP Basic: `--metrics-auth-file` holding `user:password` | `--metrics-tls-cert`, `--metrics-tls-key` | `[metrics] tls_cert`, `tls_key` | refused, exit 2 |
| HEP (`--hep-listen`) | source allowlist `--hep-allow`, or shared secret `--hep-auth-file` | `--hep-listen-transport tls`, `--hep-tls-cert`, `--hep-tls-key` | `[hep] tls_cert`, `tls_key` | refused, exit 2 |

The exact refusal messages are in [When the service does not
start](run-as-a-service.md#when-the-service-does-not-start).

The fleet center, `sipnab fleet serve`, is a listener in a command of its own
([Run a fleet center](fleet.md#run-a-fleet-center)). It always has a
credential, because it needs `--signing-key-file`, and it refuses to start
without `--tls-cert` and `--tls-key`, with exit status 2.

TLS encrypts the path, and the credential in the second column says who the
client is. The REST API, MCP over HTTP and the fleet center can also ask each
client for a certificate from your own CA (`--api-tls-client-ca`,
`--mcp-tls-client-ca`, `--tls-client-ca`), and then refuse a client without
one. The token is still required: see [Require client certificates](mtls.md).
The metrics and HEP listeners ask for none.

Over TLS, every one of these listeners, and every TLS client in sipnab, uses
the same key exchange. Under the default TLS profile, `hybrid`, sipnab's
clients offer the hybrid post-quantum group X25519MLKEM768 first, its
listeners agree on it with a client that lists it first, and a peer without
it gets a classical group. See
[Post-quantum key exchange](../SECURITY.md#post-quantum-key-exchange).
Under `--tls-profile cnsa2` it is ML-KEM-1024 alone
([Use the CNSA 2.0 TLS profile](tls-cnsa2.md)). `--tls-profile approved`
drops X25519 alone and becomes the default in a later release
([The coming default](post-quantum-tls.md#the-coming-default)).

### Make a certificate

For a first try or a private network, one command makes a certificate and its
key:

```bash
sipnab cert create --dir tls
```

```text
certificate  tls/cert.pem
private key  tls/key.pem (mode 0600; keep it on this machine)
for clients  tls/ca.pem
algorithm    ML-DSA-65 (post-quantum, FIPS 204), and ECDSA P-256 for clients without ML-DSA
names        localhost, 127.0.0.1, ::1
expires      2027-12-23 00:00 UTC

serve:  sipnab -N -d any --api 127.0.0.1:8443 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem
trust:  curl --cacert tls/ca.pem https://localhost:8443/health
renew:  delete the three files, run this command again, restart sipnab, and give the clients the new ca.pem
```

- Clients check the certificate against the name they connect to. When they
  connect from another machine, give each name and address they use:
  `sipnab cert create --name capture01.example.net --name 192.0.2.10 --dir tls`.
- `--days N` sets the lifetime, 1 to 3650 days. The default is 365.
- The command overwrites nothing. It exits with status 2 when a file exists.
- There are two certificates in `cert.pem`, and two keys in `key.pem`: one for
  ML-DSA-65, which is post-quantum
  ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), and one for ECDSA
  on P-256. The listener gives each client the one it can check
  ([A post-quantum certificate](post-quantum-tls.md#a-post-quantum-certificate)).
  `--algorithm ml-dsa-65` or `--algorithm es256` makes one of them alone. A
  client without ML-DSA cannot connect to a listener that has only the first.
- Another program that reads `cert.pem` may take one certificate alone. It
  takes the first, which is the ECDSA one, and so does it with `key.pem`.
- The keys that signed `cert.pem` are not kept, so a client that trusts
  `ca.pem` trusts these certificates alone. Whoever gets hold of `key.pem` can
  stand in for their names, and for no other host.
- A listener logs a warning at its start and then once a day when its
  certificate has expired, or expires within 14 days. With two certificates it
  checks both, and names the one it means. `GET /metrics` counts
  down the seconds in
  [`sipnab_tls_certificate_expiry_seconds`](prometheus-metrics.md).
  The metrics endpoint itself warns when a client connects to it.

#### Trust the certificate in a client

Copy `ca.pem` to the client, over a path you trust such as `scp`, and name
it. Never copy `key.pem`.

| Client | How it trusts the file |
|---|---|
| `curl` | `--cacert tls/ca.pem` |
| Python (`urllib`, `httpx`), Go, Rust `reqwest` | `SSL_CERT_FILE=tls/ca.pem` in the environment |
| Python `requests` | `REQUESTS_CA_BUNDLE=tls/ca.pem` |
| Node.js, Claude Code and other MCP clients on Node.js | `NODE_EXTRA_CA_CERTS=tls/ca.pem` |
| Prometheus | `tls_config: ca_file:` in the scrape job, with `scheme: https` |
| A browser | import the file as a certificate authority, or accept its warning after you compare the fingerprint |
| `sipnab --fleet-report-url` | `--fleet-report-ca-file tls/ca.pem` |
| `sipnab fleet inventory`, `members` and the other queries | `ca_file` of the `[[host]]` |
| `--vcon-forward`, `--vcon-fetch` | `--vcon-forward-ca`, `--vcon-fetch-ca`, for a store that has such a certificate |

`SSL_CERT_FILE` replaces the system's list of authorities for that process.
Set it for the one command, not for the whole shell.

#### Use a CA for more than one host

With several hosts, make a small CA, so that clients trust one file, and sign
one certificate for each capture host:

- Make the CA:

  ```bash
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout ca.key -out ca.pem -days 365 -subj "/CN=sipnab example CA"
  ```

- Make the host's key and request:

  ```bash
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout capture01.key -out capture01.csr -subj "/CN=capture01.example.net"
  ```

- Sign it, naming the host in `subjectAltName`:

  ```bash
  # Run all of these, in order.
  printf 'subjectAltName=DNS:capture01.example.net\nextendedKeyUsage=serverAuth\n' > ext.cnf
  openssl x509 -req -in capture01.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 365 -extfile ext.cnf -out capture01.pem
  ```

- Restrict the key. sipnab refuses a key every user can read (world-readable), with
  `the API TLS private key: the file can be read by every user (mode 0644); chmod o-r it` and
  exit status 2:

  ```bash
  chmod 600 capture01.key
  ```

Clients need `ca.pem`. Keep `ca.key` off the capture host.

**sipnab reads these files before it drops root.** A run started as root,
under `sudo` or as a root service, opens the capture, reads its key and
credential files, and then drops to `nobody` (or the `--user` account). So a
file only root can read (`chmod 600`) works on a root run. That covers the
REST and MCP signing keys and token files, the metrics credential, the REST,
MCP, metrics and HEP certificates and keys, the HEP CA files and
`--hep-auth-file`, `--tls-key`, `--srtp-keys`, `--dtls-keylog` and
`--redact-key-file`.

The exception is a revocation list, `--api-revoked-file` or
`--mcp-revoked-file`. sipnab reads it again whenever it changes, as the user
it dropped to, so that user must be able to read it. When it cannot, the run
stops with exit status 2 right after the drop: sipnab refuses every token
until it has read the list once, so a list it cannot read would lock every
client out. Before 0.5.301 such a list revoked nothing.

A systemd unit with `User=sipnab` starts as `sipnab` and drops nothing, so
there every file must be readable by `sipnab`. Give the service its own
account and its group read access:

```bash
# Run all of these, in order.
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin sipnab
sudo chown root:sipnab capture01.key api-signing.key mcp-signing.key metrics.auth
sudo chmod 640 capture01.key api-signing.key mcp-signing.key metrics.auth
```

### Serve all four over TLS

One run can serve all four, with one certificate:

```bash
sipnab -N \
  --hep-listen 0.0.0.0:9063 --hep-listen-transport tls \
    --hep-tls-cert capture01.pem --hep-tls-key capture01.key --hep-allow 192.0.2.0/24 \
  --api 0.0.0.0:8443 --api-signing-key-file api-signing.key \
    --api-tls-cert capture01.pem --api-tls-key capture01.key --api-allowed-host capture01.example.net \
  --mcp --mcp-transport http --mcp-bind 0.0.0.0:8731 --mcp-signing-key-file mcp-signing.key \
    --mcp-tls-cert capture01.pem --mcp-tls-key capture01.key --mcp-allowed-host capture01.example.net \
  --metrics 0.0.0.0:9443 --metrics-auth-file metrics.auth \
    --metrics-tls-cert capture01.pem --metrics-tls-key capture01.key --metrics-allowed-host capture01.example.net
```

Make the three credential files first:

```bash
# Run all of these, in order.
umask 077
openssl rand -hex 32 > api-signing.key
openssl rand -hex 32 > mcp-signing.key
printf 'scraper:%s\n' "$(openssl rand -hex 16)" > metrics.auth
```

The startup lines confirm each one:

```text
INFO sipnab::capture::hep: HEP listener started on 0.0.0.0:9063 (tls)
INFO sipnab::output::prometheus_server: Prometheus metrics server serves HTTPS only (TLS 1.2/1.3)
INFO sipnab::output::api: REST API serves HTTPS only (TLS 1.2/1.3, ALPN http/1.1)
INFO sipnab::mcp::transport::http: MCP HTTP serves HTTPS only (TLS 1.2/1.3, ALPN http/1.1)
```

With `--hep-allow` and no secret, the HEP listener also warns that it trusts
the addresses each sender claims: add `--hep-auth-file` to remove that.

Check each listener from a client that holds `ca.pem`:

```bash
# Run all of these, in order.
TOKEN="$(SIPNAB_API_SIGNING_KEY="$(cat api-signing.key)" sipnab --mint-token)"
curl --cacert ca.pem https://capture01.example.net:8443/health
curl --cacert ca.pem -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" https://capture01.example.net:8443/v1/stats
curl --cacert ca.pem -u "$(cat metrics.auth)" -s https://capture01.example.net:9443/metrics | head -1
```

```text
ok
200
# HELP sipnab_responses_total Total SIP responses by code class
```

What a client sees when something is missing:

| Request | Answer |
|---|---|
| no `--cacert` | curl exits 60: `SSL certificate problem: unable to get local issuer certificate` |
| plain `http://` to a TLS port | no HTTP answer; curl exits 1 |
| metrics without `-u` | `401` |
| a `metrics`-scope token on `/v1/stats` | `401` |

[Run sipnab as a HEP relay](examples.md#carry-the-feed-over-tcp-and-tls) shows
the HEP sender's side. A sender that does not trust the collector's issuer
stops at startup with exit status 2:

```text
Failed to create HEP sender: Failed to establish a TLS session with '127.0.0.1:19063': invalid peer certificate: UnknownIssuer
```

The listener logs nothing for that failed handshake at the default level, so
read the sender's side. The container image carries Debian's CA bundle at
`/etc/ssl/certs/ca-certificates.crt`, so a sender in it trusts a collector
whose certificate a public CA signed with no `--hep-tls-ca`. Images up to
0.5.245 hold no bundle: a sender in one of them needs `--hep-tls-ca` even for
a public CA, and stops with `no system CA bundle found; name the collector's
issuer with --hep-tls-ca` without it.

### Scrape the HTTPS metrics endpoint from Prometheus

Prometheus needs the user name, the password, and the CA. Put the password
alone in a file Prometheus can read, then add the job:

```yaml
scrape_configs:
  - job_name: sipnab
    scheme: https
    basic_auth:
      username: scraper
      password_file: /etc/prometheus/sipnab.pass
    tls_config:
      ca_file: /etc/prometheus/sipnab-ca.pem
    static_configs:
      - targets: ["capture01.example.net:9443"]
```

Prometheus 3.5.0 with that job reported the target up:

```bash
curl -s -G http://localhost:9090/api/v1/query --data-urlencode 'query=up{job="sipnab"}'
```

```text
{'__name__': 'up', 'instance': 'capture01.example.net:9443', 'job': 'sipnab'} 1
```

That line is the query's result, printed from its JSON. The REST API also
serves the metrics, on `/metrics`, to a token minted with `--token-scope
metrics`.

## Token format

```text
s2.<base64url(payload)>.<base64url(HMAC-SHA256)>
```

- `payload` is compact JSON
  `{"id":"<jti>","exp":<unix_seconds>,"aud":"<api|mcp>","scope":"<metrics|read|actions|admin|audio|inventory|fleet-report|fleet-drill>"}`.
- The signature is `HMAC-SHA256(signing_key, "s2." + base64url(payload))`.
- base64url is URL-safe, no padding.

`scope` appears **only when it narrows something**.

- A `full` token — the default — omits the claim.
  So its payload has five fields: `{"id":"<token id>","exp":<unix_seconds>,"aud":"<api|mcp|fleet>","iat":<unix_seconds>,"jti":"<random id>"}`.
- A payload carrying no `scope` means `full`.
- Seeing `scope` in a decoded payload therefore always means a scope other
  than `full`: narrower, or, for `actions` and `admin`, reaching actions
  `full` never does. See [Scope: what a token may reach](#scope-what-a-token-may-reach) above.

Verification is **stateless**. The server:

- recomputes the HMAC,
- compares it in constant time against every configured signing key,
- then checks:
  - the audience,
  - `exp > now`,
  - the scope the route demands,
  - that `id` is not revoked.

A malformed token loses (fail-closed).

## Audience binding

`aud` names the surface a token belongs to: `api`, `mcp`, or `fleet` for a
fleet center (`--token-audience fleet`, and always for `fleet-report` and
`fleet-admin`). A fleet center still takes an `api` token in this release, minted before
the audience `fleet`, and logs a warning for each token id. The next release
refuses it.

- The HTTP MCP endpoint turns away a token minted from `--api-signing-key`.
- The REST API turns away one minted from `--mcp-signing-key`.
- This holds **even when both surfaces carry the same signing
  key**.

The version prefix is part of the signed input. So an `s2` token cannot be
rewritten as another version to remove its audience.

### Replace an `s1` token

sipnab accepts only `s2` tokens. A token that begins `s1.` carries no
audience and gets `401` on both surfaces. Mint a replacement with
`--mint-token` against the signing key of the surface the client uses.

## Security notes

- Signing keys and tokens are secrets.
  Prefer `*-signing-key-file` or env over argv (argv is visible in `ps`).
- Signature and static-secret comparison runs in **constant time**.
- Do not choose a static `--api-key`/`--mcp-token` shaped like `s2.x.y`.
  - It would parse as a (failing) signed token rather than matching a static secret.
  - (An `s1.x.y` shape is no longer a recognized version.
    So sipnab treats it as an ordinary opaque secret.)
- Static secrets carry no audience.
  - If you set the same static `--api-key` and `--mcp-token`, that one secret opens both surfaces.
  - Audience binding applies to signed tokens only.
- Anyone on the path can read a bearer credential sent over plain HTTP.
  So sipnab does not start on a non-loopback address without a certificate.
  Do one of these:
  - serve the REST API over HTTPS with `--api-tls-cert` and `--api-tls-key`,
    and HTTP MCP with `--mcp-tls-cert` and `--mcp-tls-key`,
  - or terminate TLS at a reverse proxy in front of a loopback bind.
  - `--api-insecure-plain-http-on-network` and
    `--mcp-insecure-plain-http-on-network` allow plain HTTP for a TLS proxy
    in another container, with a warning at each start.
  - Passing only one of a pair stops sipnab at startup.
    It does not serve plain HTTP on a port meant for HTTPS.
  - See [API TLS](rest-api.md#api-tls) and [MCP TLS](mcp-deploy.md#mcp-tls).
