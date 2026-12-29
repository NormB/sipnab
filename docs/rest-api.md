# REST API & metrics

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

sipnab includes an optional REST API and Prometheus metrics endpoint. The `api` feature flag enables them.

- The API runs as a thread inside the sipnab process.
- It reads the same in-memory dialog/stream stores as the capture pipeline.

Most routes only read. These change state:

- `POST /v1/persistence` sets the persistence gate. So a bearer token can stop and start recording to disk.
- `POST /v1/tfps/ban`, `POST /v1/tfps/unban` and `POST /v1/actions/revert`
  ask TFPS to change its block list. They are off unless the server runs with
  `--allow-action tfps:rest`.

[CLI Reference](cli-reference.md#network-listeners) catalogs every API flag.

> **Looking for AI-agent access?** sipnab also serves the dialog / RTP / diagnostic stores over the Model Context Protocol. See [MCP Server](mcp.md).
>
> - Both read the same in-memory stores in the same process.
> - So one running instance can serve both at once.
>
> The REST and MCP response shapes are not identical. A metric that one
> surface reports and the other does not is a defect: report it as an issue.

## Getting started

### Before you start

- **A binary with the `api` feature.** `sipnab --version` lists the features:
  [Check your binary has the API](#check-your-binary-has-the-api).
- **A capture file, or capture rights on an interface.** The examples read a
  file, which needs no rights.
- **`curl` and `jq`,** for the requests and the checks on this page, and
  **`openssl`,** to generate the key. Any HTTP client can stand in for `curl`.
- **A free TCP port.** The examples use `127.0.0.1:8080`.
- **For a client on another system:** a routable address for `--api`, a key or
  a signing key, which sipnab requires on such an address, and a firewall rule
  that lets the client reach the port. The client needs the key. A client that
  reaches the server by a name needs `--api-allowed-host` with that name.
  [API TLS](#api-tls) covers encryption on that path. A client on the same
  machine changes nothing on any other system.

### Check your binary has the API

The REST API is the `api` feature.

- Every release binary and package includes it.
- A `cargo install` or source build without `--features api` or
  `--features full` does not.

The first line of `--version` lists the features:

```bash
sipnab --version
```

If `api` is missing from that list, build a binary that has it:

```bash
cargo build --release --features full
```

### Choose an API key

You create the API key yourself. There is no registration. Generate a random
one and keep it in the environment. sipnab reads it from
`SIPNAB_API_KEY`:

```bash
export SIPNAB_API_KEY="$(openssl rand -hex 32)"
```

> **Security:** every request carries the key as a Bearer token. Keep it in
> the environment rather than on the command line. That keeps it out of `ps` output.
> This is why the commands below never pass `--api-key`.

### Make a certificate

sipnab serves the API over HTTPS. Make a certificate for a first try, once:

```bash
sipnab cert create --dir tls
```

The clients on this page trust `tls/ca.pem`. [Make a
certificate](auth.md#make-a-certificate) covers other names, other clients and
your own CA.

Plain HTTP is off by default, on this machine too: while the server is down,
any local program can take its port and answer in its place. A container
network or an SSH tunnel can also make another machine look like this one.

### Start sipnab with the API

To analyze a pcap file, run it in the same shell. Then it inherits the variable:

```bash
sipnab -N -I capture.pcap --api 127.0.0.1:8080 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem
```

For live capture under `sudo`, pass the variable through.

- `sudo` drops the caller's environment by default.
- Without the key, an API on a loopback address accepts every request unauthenticated.

```bash
sudo --preserve-env=SIPNAB_API_KEY sipnab -N -d eth0 --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem
```

The process stays alive serving the API until you press Ctrl-C.

### Query the API

```bash
curl --cacert tls/ca.pem -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs
```

### Check that it answers

`/health` needs no credential. Any other route needs the key:

```bash
# Run all of these, in order.
curl --cacert tls/ca.pem -s https://127.0.0.1:8080/health; echo
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs | jq -c '{total, first: .dialogs[0].call_id}'
```

Against [`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap), the two calls print:

```text
ok
{"total":2,"first":"1-1966@10.0.2.20"}
```

### When it does not answer

| What you see | Cause and fix |
|---|---|
| `curl` exits `7`, `Failed to connect` | Nothing listens there. sipnab is not running, or it stopped at startup: read its standard error. |
| `{"status":401,"title":"Unauthorized","type":"https://sipnab.com/problems/unauthorized"}` | The request carries no key, or not the one sipnab holds. Under `sudo`, pass the variable with `--preserve-env=SIPNAB_API_KEY`. |
| `403` with `Forbidden: Host header is not allowed: <name>. If clients reach this server by that name, start sipnab with --api-allowed-host <name>.` | The client reaches the server by a name sipnab was not given. Add `--api-allowed-host <name>` ([Which `Host` names the API answers](#which-host-names-the-api-answers)). |
| sipnab prints `server error: failed to bind API to 127.0.0.1:8080: Address already in use (os error 98)` and exits `2` | Another program holds the port. Choose another port for `--api`. |
| sipnab prints `server error: REST API refuses to start: --api 0.0.0.0:8080 is non-loopback but no --api-key / SIPNAB_API_KEY or --api-signing-key / SIPNAB_API_SIGNING_KEY was supplied. Bind 127.0.0.1, or configure authentication.` and exits `2` | A routable bind needs a credential. Set `SIPNAB_API_KEY`, or a signing key ([Set up authentication](auth.md)). |
| sipnab prints `server error: REST API refuses to start: --api 127.0.0.1:8080 has no certificate` and exits `2` | The API serves HTTPS. Make a certificate ([Make a certificate](#make-a-certificate)) and add `--api-tls-cert` and `--api-tls-key` ([API TLS](#api-tls)). |
| `503` | Over the per-address rate or the in-flight cap, whatever the credential ([Bind address & connection limits](#bind-address--connection-limits)). |

> **More client code and integrations:**
>
> - For ready-to-adapt clients in several languages, read [Call the REST API from code](https://sipnab.com/docs/api-clients/).
> - For HEP forwarding, event hooks, fail2ban and syslog, read [Connect sipnab to Homer, fail2ban and syslog](https://sipnab.com/docs/integrations/).

## Authentication

Credentials are always presented the same way: an `Authorization: Bearer`
header. sipnab takes nothing else:

- not an `X-API-Key` header,
- not a query parameter,
- not HTTP Basic. Basic applies only to the standalone metrics server, below.

```bash
curl --cacert tls/ca.pem -H "Authorization: Bearer $TOKEN" https://127.0.0.1:8080/v1/dialogs
```

There are **two kinds of credential**, and the server accepts either.
[Authenticate API and MCP clients](auth.md) covers the full lifecycle of the signed kind:

- minting with `--mint-token`,
- TTLs,
- signing-key rotation,
- revocation denylists.

### Static API key

A shared secret with **no expiry**. It is the simplest to set up. You revoke it by
restarting with a different key.

Both lines below are one procedure. The server reads `SIPNAB_API_KEY` from the
environment the first line sets. Run the second on its own and the variable is
unset. On this loopback bind, that starts an API that accepts every request
unauthenticated:

- Generate a key and export it:

   ```bash
   export SIPNAB_API_KEY="$(openssl rand -hex 32)"
   ```

- Start the API in the same shell:

   ```bash
   sipnab --api 127.0.0.1:8080 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem
   ```

| Setting | Purpose |
|---|---|
| `--api-key <KEY>` / `$SIPNAB_API_KEY` | The static secret. Prefer the environment variable — argv is visible in `ps`. |

### Signed bearer tokens

Self-describing HMAC tokens that carry their own expiry and id. With them you get
expiry, rotation, and revocation **without restarting the server**. Prefer this
for CI, automation, and anything multi-client.

The token format is:

```text
s2.<base64url(payload)>.<base64url(HMAC-SHA256)>
```

Here:

- `payload` is compact JSON
  `{"id":"<token id>","exp":<unix_seconds>,"aud":"<api|mcp|fleet>","iat":<unix_seconds>,"jti":"<random id>"}`,
  with `"scope"` when the token is not `full`.
- The signature is
  `HMAC-SHA256(signing_key, "s2." + base64url(payload))`.

Verification is stateless. The server:

- recomputes the HMAC,
- compares it in constant time against every configured signing key,
- then requires:
  - the audience to match,
  - `exp > now`,
  - that `id` is not revoked.

A malformed token loses, every time (fail-closed).

**Audience binding.** `aud` names the surface the token belongs to.

- So the HTTP MCP endpoint turns away a token minted from `--api-signing-key`, and vice versa.
- This holds **even when both carry the same signing key**.
- The version prefix is part of the signed input. So an `s2` token cannot be rewritten
  as `s1` to shed its binding.

sipnab **rejects** the pre-`aud` `s1` format.

- It carries no audience. Honoring it would leave this binding best-effort.
- An `s1` token returns `401`. Re-mint with `--mint-token`.

Note that **static**
`--api-key` secrets carry no audience. The binding applies to signed tokens
only.

| Setting | Purpose |
|---|---|
| `--api-signing-key <KEY>` / `$SIPNAB_API_SIGNING_KEY` | HMAC signing key. **Repeatable** — the *first* key mints, *all* keys verify. |
| `--api-signing-key-file <FILE>` | Read one key from a file (contents trimmed). Prepended to any `--api-signing-key`, so it becomes the minting key. |
| `--api-token-ttl <SECS>` | Lifetime of a minted token. Default `3600`. |
| `--mint-token` | Sign a token with the first configured key, print it, and exit. Starts no capture and no server. |
| `--token-id <ID>` | The token's `id`, used later for revocation. Defaults to a generated id. Each token also carries its mint time and a `jti` of its own. |
| `--token-scope <SCOPE>` | `full` (default), `metrics`, `actions`, `admin`, `audio`, `inventory` or `fleet-drill` for the REST API; `fleet-report`, `fleet-admin`, `inventory` or `full` for a fleet center. See **Scope** below. |
| `--token-audience <AUDIENCE>` | `fleet` for a fleet center's token; `fleet-report` and `fleet-admin` are always `fleet`. Without it, the audience of the signing key's surface. |
| `--api-revoked-file <FILE>` | Denylist, one entry per line: a token id, `jti:<jti>`, or `<id> not-before=<RFC 3339 time>` (blanks and `#` comments ignored). See [Revocation](auth.md#revocation). |

**Scope.** Mint each client a token for the routes it needs:

| Scope | Reaches | Mint it for |
|---|---|---|
| `full` (default) | Every read route and `/metrics`. Not the action routes (`/v1/tfps/ban`, `/v1/tfps/unban`, `/v1/actions/revert`) and not the live-audio routes (`/v1/calls/live`). On a fleet center it reads the call records, `GET /v1/fleet/calls`, the legs joined across members, `GET /v1/fleet/correlated`, and, from 0.5.303, drill-downs into members, `GET /v1/fleet/dialogs`. | A dashboard or script that reads calls and streams. |
| `metrics` | `GET /metrics` only. Every other route returns `401`. | A Prometheus scrape job. |
| `actions` | Everything `full` reaches, plus the action routes that ask TFPS to ban or unban a source. The run must also enable them with `--allow-action tfps:rest`. It lifts only the bans it placed. | The system that decides to block a source. |
| `admin` | Everything `actions` reaches, and it also lifts a ban another caller placed. On a fleet center, from 0.5.303, it reads the audit record of drill-downs, `GET /v1/fleet/audit`. | An operator who must be able to lift any ban. |
| `audio` | The live-audio routes a `live_audio` vCon rule serves, and nothing else. | A speech-to-text consumer. |
| `inventory` | `GET /v1/inventory` only. Every other route returns `401`. `full` reaches the inventory too. On a fleet center it also reads `GET /v1/fleet/members` and a member's heartbeats, `GET /v1/fleet/members/{id}/history`, the traffic and alerts from its members' rollups, `GET /v1/fleet/traffic` and `GET /v1/fleet/alerts`, and not the call records: `GET /v1/fleet/calls` answers it `401`. | A fleet controller running [`sipnab fleet inventory`](fleet.md). |
| `fleet-report` | Nothing on this API: every route returns `401`, and the token's audience is `fleet`. A fleet center's `POST /v1/fleet/ingest` and, from 0.5.303, `GET /v1/fleet/asks` and `POST /v1/fleet/answers`, which no other scope reaches. | A fleet member reporting to [a fleet center](fleet.md#run-a-fleet-center), minted with the center's key and the member's name as `--token-id`. |
| `fleet-drill` | `GET /v1/fleet/drill` only, which no other scope reaches. Every other route returns `401`. From 0.5.303. | A fleet center's [drill-down](fleet.md#drill-into-a-call-the-center-does-not-hold) into this instance, minted with this instance's own key. |

The `read` scope is for MCP tokens. Minting it with `--api-signing-key`
refuses.

Mint a scrape-only credential for Prometheus, from the signing key in `$KEY`
(see **Mint a token** below):

```bash
TOKEN="$(sipnab --api-signing-key "$KEY" --mint-token --token-scope metrics)"
```

A `metrics` token cannot read who called whom, and a `full` token cannot ban a
source or listen to a call.

- **A payload with no `scope` claim is `full`.** A missing `aud`, by
  contrast, fails verification.
- **The signature covers the claim.** Stripping or editing `scope` invalidates
  the signature. So a holder cannot widen their own token.

To check the scope of a token you minted, decode its payload, the part between
the two dots:

```bash
python3 - "$TOKEN" <<'PY'
import base64, sys
p = sys.argv[1].split(".")[1]
print(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)).decode())
PY
```

A token minted with `--token-scope metrics` prints:

```json
{"id":"tok-1798014163114947","exp":1798017763,"aud":"api","scope":"metrics","iat":1798014163,"jti":"CfbEAxNQm3HEtXc8S0L_SQ"}
```

Against a server holding the same signing key, that token gets `200` on
`/metrics` and `401` on every `/v1/` route:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $TOKEN" https://127.0.0.1:8080/v1/dialogs
```

```json
{"status":401,"title":"Unauthorized","type":"https://sipnab.com/problems/unauthorized"}
```

Static `--api-key` secrets carry no claims at all. They are therefore `full`.
Scoping requires a signed token.

The scope applies to the REST API. The MCP surface has no `/metrics`.
So `--token-scope metrics` with `--mcp-signing-key`
fails at mint time. It does not produce a token that can never
authenticate.

**Mint a token.** Generate the signing key first. Everything below reads it
from `$KEY`, including the server. If you mint against one key and serve with
another, every token you handed out returns `401`:

```bash
KEY="$(openssl rand -hex 32)"
```

Then mint one token, not both. A token on the default one-hour TTL:

```bash
sipnab --mint-token --api-signing-key "$KEY"
```

A 24-hour token with an explicit id. Give one whenever the token may need
revoking before it expires. The denylist matches on that id:

```bash
sipnab --mint-token --api-signing-key "$KEY" --api-token-ttl 86400 --token-id ci-runner-1
```

**Serve with that key, and honor a denylist:**

```bash
sipnab --api 127.0.0.1:8080 \
  --api-tls-cert /etc/sipnab/tls/cert.pem --api-tls-key /etc/sipnab/tls/key.pem --api-signing-key "$KEY" \
  --api-revoked-file /etc/sipnab/revoked.txt
```

**Expiry** needs no server action. A token stops verifying once `exp <= now`.

**Rotation** comes in two independent forms.

- Rotate *tokens* by minting a new one before the old lapses and migrating clients.
  Several tokens are valid at once.
- Rotate *signing keys* by passing `--api-signing-key` more than once:
  - add the new key alongside the old,
  - mint with the new one,
  - migrate clients,
  - then drop the old key on the next restart.

**Revocation** kills a still-valid token before its `exp`:

```bash
echo "ci-runner-1" >> /etc/sipnab/revoked.txt
```

sipnab re-reads the file when its mtime changes. So the token stops working within
the next request. It needs no restart.

In releases 0.4.3 to 0.5.300, a missing file or one byte that is not UTF-8 left
every revoked token valid.
[Check the revocation file on an older release](auth.md#check-the-revocation-file-on-an-older-release)
shows how to tell.

### When sipnab requires authentication

**If you configure neither an API key nor a signing key, sipnab runs without
authentication.** It serves every endpoint to anyone who asks.

- That is deliberate only on a loopback bind.
- On a non-loopback bind with no credentials configured,
  **the server refuses to start**. It does not expose an open API:

```text
REST API refuses to start: --api 0.0.0.0:8080 is non-loopback but no
--api-key / SIPNAB_API_KEY or --api-signing-key / SIPNAB_API_SIGNING_KEY was
supplied. Bind 127.0.0.1, or configure authentication.
```

Once you configure credentials, every endpoint **except `/health`** requires
them.

- `/health` is always unauthenticated.
- Missing, malformed, non-Bearer, expired, or revoked credentials return `401 Unauthorized`.
- All comparisons are constant-time, to prevent timing side channels.

Note that sipnab checks the rate limit *before* authentication. So a client over
its per-IP budget receives `503 Service Unavailable` even when its credentials
are invalid.

### Which `Host` names the API answers

An API on loopback with no key is safe from other machines. It is not safe from a web page
in your own browser.

- A page at `http://evil.example:8080/` can point
  `evil.example` at `127.0.0.1` after it loads. This is a trick called DNS rebinding.
- The browser then treats the loopback API as the page's own site.
- So the page could read `/v1/dialogs` or send `POST /v1/persistence`.
- The one thing the page cannot change is the name the browser sends in the `Host` header.
- So sipnab checks it before anything else runs, the rate limiter included.

sipnab answers a request only when its `Host` names one of these, on any port:

- `localhost`, `127.0.0.1` or `::1` (`[::1]` in a `Host` header);
- the address `--api` binds;
- any IP address, when `--api` binds every interface (`0.0.0.0` or `::`).
  Rebinding needs a DNS name, so an address typed as an address is safe;
- a name you add with `--api-allowed-host` or `[api] allowed_hosts`. Write
  `name:port` to accept that port only.

Anything else gets `403 Forbidden`. The problem body names the rejected host and
the flag that would add it.

- A request with no `Host` at all, from an HTTP/1.0
  client, gets `400 Bad Request`.
- So does a `Host` value that does not parse.

The MCP HTTP transport applies the same rule with `--mcp-allowed-host`.

Behind a reverse proxy, add the public name clients use. Skip this if the proxy
rewrites `Host` to `127.0.0.1`:

```bash
sipnab -N -d eth0 --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem \
  --api-key "secret" --api-allowed-host sipnab.example.com
```

`--api-allowed-host '*'` turns the check off. Do that only when something in
front of sipnab already checks `Host`.

### Metrics endpoints use two different schemes

The two metrics endpoints take different credentials:

| Endpoint | Scheme |
|---|---|
| `/metrics` **on the REST API** (`--api`) | The same Bearer credential as every other REST endpoint. |
| The **standalone** metrics server (`--metrics <ADDR>`) | HTTP Basic, via `--metrics-auth <user:pass>` or `--metrics-auth-file <FILE>`. |

The standalone server applies the same fail-closed rule. A non-loopback bind
with no `--metrics-auth` / `--metrics-auth-file`, or with no certificate,
refuses to start.

## API TLS

[Secure every listener](auth.md#secure-every-listener) makes the certificate,
serves all four listeners over TLS, and scrapes the result from Prometheus.

Give sipnab a certificate and its private key. Then the REST API serves
HTTPS instead of plain HTTP on the `--api` port:

```bash
sudo sipnab -N -d eth0 --user sipnab --api 0.0.0.0:8443 --api-key "secret" \
  --api-allowed-host capture.example.net \
  --api-tls-cert /etc/sipnab/api.pem --api-tls-key /etc/sipnab/api.key
```

`--api-allowed-host` names the host clients use in the URL. A root run reads
the certificate and key before it drops to `--user`, so a key only root can
read (`chmod 600`) works. A service that starts as `sipnab`, as the packaged
unit does, reads them as `sipnab`: make them `root:sipnab`, `chmod 640`. See
[Make a certificate](auth.md#make-a-certificate).

- On a `0.0.0.0` bind, sipnab answers any IP address but no name it was not given.
- Without it, sipnab refuses the request below with `403`
  ([Which `Host` names the API answers](#which-host-names-the-api-answers)).

A client then trusts the CA that issued the certificate. With curl:

```bash
curl --cacert /etc/sipnab/ca.pem -H "Authorization: Bearer secret" https://capture.example.net:8443/v1/dialogs
```

- `--api-tls-cert` is a PEM certificate chain, the server's own certificate
  first. `--api-tls-key` is its PEM private key (`PRIVATE KEY`,
  `RSA PRIVATE KEY` or `EC PRIVATE KEY`).
- The port speaks HTTPS only. A plain-HTTP request to it fails the TLS
  handshake and is not served.
- TLS 1.2 and TLS 1.3 only; TLS 1.3 alone under `--tls-profile cnsa2`
  ([Use the CNSA 2.0 TLS profile](tls-cnsa2.md)). The server offers `http/1.1` by ALPN
  (application-layer protocol negotiation) and does not offer HTTP/2.
- Under the default TLS profile, `hybrid`, the key exchange prefers the
  hybrid post-quantum group X25519MLKEM768. sipnab agrees on it with a client that lists it first. A client that ranks
  a classical group first, or has no hybrid group, gets that classical group.
  See [Post-quantum key exchange](../SECURITY.md#post-quantum-key-exchange).
- No client certificates unless you ask for them. Clients authenticate with
  the bearer credential, as over plain HTTP. `--api-tls-client-ca` makes the
  handshake also require a certificate from your CA, and the token is still
  checked: see [Require client certificates](mtls.md).
- `[api] tls_cert` and `[api] tls_key` in
  [`sipnab.toml`](config-reference.md#api) set the same files. Each flag
  replaces its own key.

sipnab checks both files at startup. It refuses to start, and names the file,
when:

- you pass only one of the two flags. sipnab refuses to serve plain HTTP on
  a port you meant for HTTPS.
- sipnab cannot read either file
- the certificate file holds no certificate, or the key file no private key
- every user on the host can read the key file (world-readable).
  - `chmod 600` it.
  - Group-readable stays allowed, for a `root:sipnab 0640` service account.
- the key does not belong to the certificate

A client that fails its handshake, or connects and sends nothing, does not
affect anyone else:

- Each handshake runs on its own.
- Each gets 10 seconds to finish.
- At most 256 run at once, and each counts as one of the connections
  that sipnab keeps open.
- sipnab closes a connection that
  arrives while 256 handshakes are in progress straight away.

`--api-max-conn` applies over
HTTPS as it does over plain HTTP.

A non-loopback `--api` bind also needs `--api-key` or `--api-signing-key`.
Without a certificate sipnab does not start on any address, and the message
holds the commands that start it:

```text
REST API refuses to start: --api 127.0.0.1:8080 has no certificate, and plain HTTP is off by default, on this machine too: while sipnab is down, any local program can take the port and answer in its place. To serve HTTPS, make a certificate once with: sipnab cert create --dir tls; then use: --api 127.0.0.1:8080 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem. To serve plain HTTP on this machine, use: --api 127.0.0.1:8080 --api-plain-http
```

sipnab reads the certificate once, at startup. To pick up a renewed
certificate, restart sipnab.

### Terminating TLS in a reverse proxy instead

You can put a reverse proxy (nginx, Caddy, HAProxy) in front of a loopback-bound API.
This remains a good choice when the proxy already manages certificates for the
host, for example with automatic renewal:

```bash
sipnab -d eth0 --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem --api-key "secret"
# then proxy https://host/ -> https://127.0.0.1:8080 in your reverse proxy,
# and have the proxy trust tls/ca.pem
```

A proxy on the same host that cannot connect over HTTPS needs
`--api-plain-http` (or `[api] plain_http = true`) in place of the certificate.
It counts on a loopback address only, and sipnab logs a warning at each start.

When the proxy runs in another container or on another host, sipnab has to
listen on an address that is not loopback. Give sipnab a certificate and let
the proxy connect over HTTPS. If the proxy cannot do that, add
`--api-insecure-plain-http-on-network` (or `[api]
insecure_plain_http_on_network = true`): sipnab then serves plain HTTP and
logs a warning at each start. Anyone on that network can read the tokens and
the call data, so let only the proxy reach the port.

## Bind address & connection limits

The base URL is whatever you pass to `--api` (e.g., `https://127.0.0.1:8080`).

- All network listeners bind to loopback by default.
- Every address needs a certificate:
  [`--api-tls-cert`/`--api-tls-key`](#api-tls). A routable address (e.g.
  `0.0.0.0:8443`) also needs a token. sipnab does not start without them.
- Data endpoints use a `/v1/` prefix. Utility endpoints (`/health`, `/metrics`) have none.

`--api-max-conn` (default `100`) caps the API requests handled at once. A
request past it gets `503`. `0` removes the cap.

sipnab also bounds the connections themselves:

- It keeps at most 256 open at once, or `--api-max-conn` when that is more,
  and at most a quarter of the files the process may open. It closes a
  connection past that. A TLS handshake in progress counts as one of them.
- One client address holds at most half of them. An IPv6 address counts as its
  `/64`. Loopback has no such share, so a reverse proxy on the same machine can
  use them all. For a proxy on another machine that needs more than 128
  connections, set `--api-max-conn` to twice the number.
- It closes a connection whose request line and headers take longer than 30
  seconds, and one whose client takes no byte of an answer for 30 seconds. The
  second holds for an event stream and a live-audio WebSocket too.

`sipnab_listener_connections_dropped_total` counts these.

The API refuses a request body larger than 1 MiB with HTTP 413. This applies on every route that reads one:

- `POST /v1/persistence`
- `POST /v1/tfps/ban`
- `POST /v1/tfps/unban`
- `POST /v1/actions/revert`
- `POST /v1/vcon/validate`
- `POST /v1/vcon/analyze`

On the two vCon routes a gzip container may also inflate to at most 8 MiB.

A body over the limit, here 1.1 MB sent to `POST /v1/persistence`, answers:

```json
{"status":413,"title":"Payload Too Large","type":"https://sipnab.com/problems/payload-too-large"}
```

A body under the limit that does not parse is a `400` instead.

These routes read the body only after the rate limit and the credential
check: a caller without a valid credential gets `401`, and a caller over the
rate limit gets `503`, before sipnab reads any of its body.

The first four routes take one flat JSON object, with
`Content-Type: application/json`. Each of these is a `400`, and its `detail`
says which rule the body broke:

- a body that is not one JSON object, such as a JSON array,
- a key the route does not take,
- a key given twice, such as `{"enabled": false, "enabled": true}`,
- an object or an array as a value,
- a value of the wrong type, or `null` for a required key,
- text after the object.

For example, a repeated key sent to `POST /v1/persistence` answers:

```json
{"detail":"the key `enabled` appears more than once","status":400,"title":"Bad Request","type":"https://sipnab.com/problems/bad-request"}
```

Requests are additionally rate-limited to 100 per second per source IP
(`--api-rate-limit-per-peer`, `0` for no limit). Requests rejected by the rate limiter or connection cap return **`503 Service Unavailable`** (not 429).

### A refusal sent before sipnab reads the body ends the connection

sipnab can answer a request before it reads the request's body: a missing or
wrong token (`401`), a `Host` it does not answer (`403`), a method the route
does not take (`405`), a body that is not JSON (`400`), or the rate limit
(`503`). A body over 1 MiB gets its `413` as soon as sipnab has read that much
of it. Such an answer carries `Connection: close`, and
sipnab then reads and drops the rest of the body before it closes the
connection, so a client that reuses connections opens a new one for its next
request. Over HTTPS the close ends with a TLS `close_notify`.

The same holds on every sipnab HTTP listener: the REST API and its console,
[MCP over HTTP](mcp.md), the [fleet center](fleet.md#run-a-fleet-center) and the
[metrics endpoint](prometheus.md), plain and over TLS.

Limits:

- sipnab reads at most 8 MiB of a refused body, for at most 5 seconds. A
  client that sends more, or sends more slowly, gets the answer and then a
  closed connection with the rest of its body unread. No flag or
  configuration setting changes either limit.
- A request with `Expect: 100-continue` gets its refusal before it sends the
  body. sipnab does not ask for the body, and closes the connection. For a
  `413` this holds from 0.5.304, when the request declares a `Content-Length`
  over the limit. Up to 0.5.303 sipnab asks for that body first.

Before you start: sipnab with `--api` and `--api-key`, as in
[Getting started](#getting-started), and `curl`.

1. Send a refused request with a body, then a second request on the same
   connection, with `curl`'s `--next`:

   ```sh
   head -c 102400 /dev/zero | tr '\0' 'a' |
     curl --cacert tls/ca.pem -sv -X POST -H 'Content-Type: application/json' \
       --data-binary @- https://127.0.0.1:8080/v1/persistence \
       --next --cacert tls/ca.pem -s https://127.0.0.1:8080/health
   ```

2. Read the first answer's headers in curl's output.

To verify: the first answer is `401` and carries `connection: close`, curl
says it closed the connection, and sipnab answers the second request `ok` on
a new connection.

Troubleshooting:

- **The second request fails with `Connection reset by peer`,
  `RemoteDisconnected` or `SSLEOFError`.** The server is older than this
  change, or a proxy in front of sipnab answers for it. Check the version
  with `sipnab --version`, and send the request to sipnab directly.
- **The first answer has no `connection: close`.** sipnab read the whole
  body before it answered, so the connection stays open, and sipnab answers
  the second request on it.

## OpenAPI specification

sipnab publishes an OpenAPI 3.1 document covering every endpoint on this page:

- The machine-readable document, at <https://sipnab.com/openapi.json>. This repository carries the same file at [`website/static/openapi.json`](https://github.com/NormB/sipnab/blob/main/website/static/openapi.json).
- An interactive rendering of it, at <https://sipnab.com/api-reference/>.

Before you point a tool at it:

- The document describes a **full build**. A route appears only when the feature behind it compiles.
  - A build without the `vcon` feature serves no `/v1/dialogs/{call_id}/vcon`.
  - `sipnab --version` lists the features your binary has.
- `info.version` is `1`, the version in the `/v1` path prefix. It is not the
  sipnab release version, and a release that changes no endpoint leaves it
  unchanged.

[Contributor walkthroughs](internals/walkthroughs.md#regenerate-the-openapi-document)
describes how to regenerate and check the document.

### Reading the document locally

Any OpenAPI tool takes the file as-is. To render it in a browser, or to check it:

```bash
npx --yes @redocly/cli preview-docs website/static/openapi.json
```

```bash
npx --yes @redocly/cli lint website/static/openapi.json
```

You can also paste it into <https://editor.swagger.io/>, or feed it to a client generator. That is the point of publishing it.

## Web console

The web console is a page the REST API listener serves at `/console/`. It
shows the dialogs sipnab holds, one dialog in detail, and the runtime status,
in a browser.

- It is off by default. `--api-console` or `[api] console = true` turns it on.
- It only reads. It calls `GET` routes under `/v1/` and nothing else.
- It is static files compiled into the binary. It loads nothing from another
  site, and it needs no build step.
- It adds no listener and no access. The page sends the same bearer token
  `curl` sends, and the API checks it the same way.

### What the console needs

On the sipnab host:

- A binary with the `api` feature
  ([Check your binary has the API](#check-your-binary-has-the-api)).
- The REST API started with `--api`. The console has no listener of its own,
  so sipnab refuses `--api-console` on a run without `--api`
  ([The console without the API](#the-console-without-the-api)).
- A credential, as for any API client: the static key or a signed token
  ([Authentication](#authentication)). An API on a loopback address without a
  key takes an empty token field.

On other systems:

- **A browser that reaches the API address.** On the sipnab host itself, use
  `https://127.0.0.1:8080/console/`. From another machine, forward the port
  with `ssh -L 8080:127.0.0.1:8080 <host>` and use the same URL, or serve the
  API over HTTPS ([API TLS](#api-tls)).
- **HTTPS for any address that is not loopback.** The page sends the token on
  every request. Over plain HTTP anyone on the path reads it.
- **Name a reverse proxy, if you use one.** sipnab answers
  only the `Host` names it knows. Add the proxy's public name with
  `--api-allowed-host`
  ([Which `Host` names the API answers](#which-host-names-the-api-answers)).
  The proxy must forward `/console/` and `/v1/` to the same sipnab, and must
  pass the `Authorization` header through.
- **Client certificates, if the API requires them.** Import the client
  certificate into the browser first. See
  [Require client certificates](mtls.md).

### Open the console

1. Choose a key, as for any API client
   ([Choose an API key](#choose-an-api-key)):

   ```bash
   export SIPNAB_API_KEY="$(openssl rand -hex 32)"
   ```

2. Start the API with the console on:

   ```bash
   sipnab -N -I tests/pcap-samples/sip-problem-call.pcap --api 127.0.0.1:8080 \
     --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem --api-console
   ```

3. Open `https://127.0.0.1:8080/console/` in a browser.
4. Print the key with `echo "$SIPNAB_API_KEY"`, paste it into **API token**,
   and select **Connect**.
5. The header shows the uptime, the dialogs and RTP streams held, and the
   packets captured. The table lists the dialogs in the order they last
   changed.
6. Select a Call-ID to see that dialog: its fields, its SDP offers and
   answers, its RTP streams, and every call leg reachable from it. Select a
   leg's Call-ID to move to that leg.
7. Select **Load more** for the next page, **Refresh** to start the list
   again, and **Disconnect** to clear the token.

To turn the console on in the config file instead:

```toml
[api]
console = true
```

`--api-console=false` turns it off for one run over a config file that turns
it on.

### The console without the API

The flag and the key differ on a run that has no `--api`.

**sipnab refuses the flag.** `--api-console` asks this run for the console, and a
run with no `--api` cannot serve it. sipnab 0.5.243 started such a run, served
no console, and said nothing.

```sh
sipnab -N -I tests/pcap-samples/sip-problem-call.pcap --api-console
```

```text
--api-console needs the REST API, and this run does not start one. Add --api ADDR (for example --api 127.0.0.1:8080), or remove --api-console
```

- The exit code is 2.
- sipnab refuses before it reads the capture or opens a device, so the run
  prints nothing else.
- `--api-console=false` asks for nothing, so sipnab does not refuse it.

**sipnab does not use the key.** `console = true` in the `[api]` section means: serve
the console whenever the API is on. `--api` has no config key, so one config
file serves runs with the API and runs without it. A run with no `--api`
reads the file, does not use the key, and says nothing about it. The other
`[api]` keys work the same way.

```sh
sipnab -N -I tests/pcap-samples/sip-problem-call.pcap --config sipnab.toml
```

That run prints the capture's messages and serves nothing. Add
`--api 127.0.0.1:8080` to the same command, and the console is at
`https://127.0.0.1:8080/console/`.

A build without the `api` feature refuses `--api-console` as it refuses
`--api`, and ignores `[api] console` as it ignores the other `[api]` keys.

### What the console does with the token

- The token stays in the page's memory. The page does not write it to browser
  storage, a cookie or the URL.
- A reload, a closed tab or **Disconnect** clears it. Paste it again to
  continue.
- The page empties the token field as soon as you select **Connect**.
- Do not let the browser's password manager save it, on a shared machine.

### Check that it works

The page and its files need no token. Every route with data does:

```bash
# Run all of these, in order.
curl --cacert tls/ca.pem -s -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8080/console/
curl --cacert tls/ca.pem -s -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8080/v1/dialogs/tail
curl --cacert tls/ca.pem -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/tail
```

```text
200
401
200
```

Without `--api-console` the first line is `404`.

### How sipnab protects the console

- **sipnab serves the files before authentication.** A browser cannot send an
  `Authorization` header when it opens a page, so no browser could open a
  page behind the token. The files hold no captured data and are the same in
  every copy of a release.
- **Every other rule of the listener applies to the console unchanged.** That
  covers the `Host` allowlist, TLS and client certificates, the refusal of a
  routable bind without a credential, the per-address rate limit and the
  in-flight cap.
- **Each console response carries a Content-Security-Policy.** The policy is
  `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`.
  The browser then runs only the console's own scripts, sends requests only
  to the address that served the page, and refuses to show the page in a
  frame.
- **Each console response also carries** `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- **The page shows captured text as text.** A SIP header, a URI, a Call-ID and a
  user agent are all chosen by whoever sent the packet. The page writes each
  one as text, never as markup, a link or a style.

### What the console does not do yet

- Play or download call audio.
- Change anything: persistence, bans, reverts and vCon export stay with the
  API routes and the command line.
- Show the media relay views.
- Filter or sort the dialog list.

### When the console does not work

| What you see | Cause and fix |
|---|---|
| `404` at `/console/` | The console is off. Start sipnab with `--api-console`, or set `[api] console = true`. |
| sipnab exits with `--api-console needs the REST API` | The command line has `--api-console` and no `--api`. Add `--api ADDR`, or remove `--api-console` ([The console without the API](#the-console-without-the-api)). |
| The config file has `[api] console = true` and nothing serves the console | The run has no `--api`, so it does not use the key. Add `--api ADDR`. |
| The browser cannot connect | Nothing listens there, or the address is loopback on another machine. Check `--api`, then forward the port or use HTTPS. |
| `/console` shows a redirect to `/console/` | Expected. The page loads its files by relative name, so it lives under `/console/`. |
| "The API refused the token (401)" | The token is wrong, expired or revoked, or its scope does not cover reading. The page clears it. Paste a valid one. |
| "the API forbids this request (403)" naming the `Host` header | You reach sipnab by a name it was not given. Add `--api-allowed-host <name>`. |
| A `403` page before the console appears | The same `Host` check, on the page itself. Add `--api-allowed-host <name>`. |
| "the API is busy or is limiting requests" | Over the per-address rate or the in-flight cap. Wait a few seconds and select **Refresh**. |
| "no answer from the API" | sipnab stopped, the tunnel closed, or a proxy forwards `/console/` but not `/v1/`. |
| The page has no styling or does nothing | Something between the browser and sipnab rewrites the page or strips its headers. Open the browser's developer console and read the Content-Security-Policy message. |
| The page asks for the token again after a reload | Expected. The page keeps it in memory only. |

## Endpoint reference

The base URL is whatever you pass to `--api` (e.g., `https://127.0.0.1:8080`). Data endpoints use a `/v1/` prefix. Utility endpoints (`/health`, `/metrics`) have no prefix.

Each Python, Go and JavaScript example below is the core of a complete program in
[`clients/python/`](../clients/python/), [`clients/go/`](../clients/go/) or
[`clients/javascript/`](../clients/javascript/).

- The full programs add the imports and the error reporting.
- They read the base URL (`BASE`, `baseURL`,
  `base`) from `SIPNAB_URL`, default `https://127.0.0.1:8080`.
- They read the token
  (`TOKEN`, `token`) from `SIPNAB_API_KEY`, default `my-secret-token`.
- The Call-ID
  or SSRC (`CALL_ID`, `callID`, `callId`, `SSRC`, `ssrc`) is the first argument.
  It defaults to the value the curl example uses.

### GET /health

Health check endpoint. Returns `"ok"` with no authentication required.

**curl:**

```bash
curl --cacert tls/ca.pem https://127.0.0.1:8080/health
```

**Python:**

<!-- snippet: clients/python/health.py#health -->
```python
with urlopen(f"{BASE}/health", timeout=10) as resp:
    print(resp.read().decode())  # "ok"
```

**Go:**

<!-- snippet: clients/go/health/main.go#health -->
```go
resp, err := http.Get(baseURL + "/health")
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /health: %s", resp.Status)
}
body, err := io.ReadAll(resp.Body)
if err != nil {
	return err
}
fmt.Println(string(body)) // "ok"
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/health.mjs#health -->
```javascript
const resp = await fetch(`${base}/health`);
if (!resp.ok) throw new Error(`GET /health: ${resp.status} ${resp.statusText}`);
console.log(await resp.text()); // "ok"
```

---

### GET /v1/dialogs

List all tracked SIP dialogs with optional filtering and pagination.

**Query parameters:**

| Parameter | Type   | Default | Description |
|-----------|--------|---------|-------------|
| `state`   | string | --      | Filter by dialog state (`Trying`, `Ringing`, `InCall`, `Completed`, `Failed`, `Canceled`, `Redirected`, `Registered`, `Expired`, `Pending`, `Active`, `Terminated`, `Transferring`) |
| `from`    | string | --      | Filter by From user (regex pattern). sipnab ignores a pattern that is not a valid regular expression: the page is the one you get without `from`. Check the `total` against a run without it |
| `filter`  | string | --      | A [filter DSL](filter-dsl.md) expression, the language `--filter` and the TUI filter dialog use, for example `method == INVITE` or `rtp.loss > 2.0`, or a [named alias](filter-dsl.md#named-aliases) such as `problems` or `slow-setup`. A value may be bare or quoted, so `method == 'INVITE'` is the same filter. URL-encode it. A value that is neither is a `400` naming the position, never an unfiltered page. ANDed with `state` and `from` |
| `named`   | string | --      | The name of one [`[filters]` entry](filter-dsl.md#named-filters) or named alias, in place of `filter`: `named=sales` selects what `filter=@sales` selects, with or without a leading `@`. [`GET /v1/filters`](#get-v1filters) lists the entries. `filter` and `named` together are a `400`, and so is a name nothing defines; its detail lists the defined names |
| `limit`   | int    | 50      | Maximum results. Ceiling is `--api-max-rows` (1000 by default), not a fixed limit |
| `offset`  | int    | 0       | Pagination offset |
| `after`   | string | --      | Only dialogs whose first message is at or after this [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) instant, for example `2026-09-15T12:00:00Z`. An instant that does not parse is a `400` |
| `before`  | string | --      | Only dialogs whose first message is strictly before this RFC 3339 instant. With `after` it forms the half-open window `[after, before)`, the window the MCP `search_by_time` tool uses, so consecutive windows never count a dialog twice. An instant that does not parse is a `400` |

`state`, `from`, `filter` (or `named`), `after` and `before` combine with AND. `total`
counts the dialogs that pass all of them, before `offset` and `limit` page them.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs?state=Failed&limit=10" | jq .
```

**Filter aliases:** `filter` accepts the named aliases that `--filter` and the
MCP `filter` argument accept.

- It expands each one to the same expression with the same thresholds.
- Those are the thresholds the server's flags, such as `--pdd-threshold`, and
  its config file set.
- `filter=problems` and
  `filter=<the problems expansion>` return the same dialogs.
- The same rule applies
  to `filter` on `/v1/aggregate`, `/v1/dialogs/rates` and `/v1/talkers`.

Take [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap), served with
`sipnab -N -I tests/pcap-samples/sip-problem-call.pcap --api 127.0.0.1:8080 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem`.
Against it, the alias selects the four failed calls out of five dialogs:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs?filter=problems" |
  jq '{total, dialogs: [.dialogs[] | {call_id, state, final_status_code}]}'
```

```json
{
  "total": 4,
  "dialogs": [
    {
      "call_id": "busy-3a2b1c@192.0.2.30",
      "state": "Failed",
      "final_status_code": 486
    },
    {
      "call_id": "decline-7c6d5e@198.51.100.30",
      "state": "Failed",
      "final_status_code": 603
    },
    {
      "call_id": "notfound-1b2c3d@203.0.113.30",
      "state": "Failed",
      "final_status_code": 404
    },
    {
      "call_id": "unavail-4e5f60@192.0.2.50",
      "state": "Failed",
      "final_status_code": 503
    }
  ]
}
```

A [named filter](filter-dsl.md#named-filters) from the run's `[filters]`
table is `filter=@name` (`%40name` when encoded). A name the run does not
define is a `400` that lists the names it does.

sipnab parses a name that is not an alias as an expression, and it fails as
one. So a misspelled alias is a `400` that names the text. `filter=slow_setup` (underscore
instead of hyphen) answers:

```text
filter: unexpected input at position 0: 'slow_setup'
  slow_setup
  ^
valid operators: ==, !=, <=, >=, <, >, =~ (regex), in_subnet (CIDR)
see docs/filter-dsl.md for fields, values, and diagnostic aliases
```

Count the INVITE dialogs. `-G` with `--data-urlencode` encodes the expression
into the query string:

```bash
curl --cacert tls/ca.pem -s -G -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs" \
  --data-urlencode "filter=method == 'INVITE'" | jq '.total'
```

List when each dialog in one ten-second window opened:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs?after=2016-05-18T18:23:10Z&before=2016-05-18T18:23:20Z" \
  | jq '[.dialogs[].created_at]'
```

Run them against a server reading [`tests/pcap-samples/b2bua-asterisk.pcapng`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/b2bua-asterisk.pcapng).

- The first prints `2`.
- The second prints the seven instants between 18:23:11 and
  18:23:17.

**Python:**

<!-- snippet: clients/python/list_dialogs.py#list-dialogs -->
```python
query = urlencode({"state": "Failed", "limit": 10})
req = Request(
    f"{BASE}/v1/dialogs?{query}",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    data = json.load(resp)
for d in data["dialogs"]:
    print(f"{d['call_id']}: {d['state']} ({d['msg_count']} msgs)")
```

**Go:**

<!-- snippet: clients/go/list-dialogs/main.go#list-dialogs -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/dialogs?state=Failed&limit=10", nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/dialogs: %s", resp.Status)
}

var result struct {
	Dialogs []struct {
		CallID   string `json:"call_id"`
		State    string `json:"state"`
		MsgCount int    `json:"msg_count"`
	} `json:"dialogs"`
	Total int `json:"total"`
}
if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
	return err
}
for _, d := range result.Dialogs {
	fmt.Printf("%s: %s (%d msgs)\n", d.CallID, d.State, d.MsgCount)
}
fmt.Printf("%d dialogs (%d total)\n", len(result.Dialogs), result.Total)
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/list-dialogs.mjs#list-dialogs -->
```javascript
const resp = await fetch(`${base}/v1/dialogs?state=Failed&limit=10`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/dialogs: ${resp.status} ${resp.statusText}`);
const { dialogs, total } = await resp.json();
dialogs.forEach(d => console.log(`${d.call_id}: ${d.state}`));
console.log(`${dialogs.length} dialogs (${total} total)`);
```

**Response:**

```json
{
  "schema_version": 1,
  "total": 47,
  "by_method": [
    { "method": "INVITE", "count": 41 },
    { "method": "REGISTER", "count": 6 }
  ],
  "offset": 0,
  "limit": 10,
  "dialogs": [
    {
      "call_id": "12013223@203.0.113.195",
      "from_user": "alice",
      "to_user": "bob",
      "state": "Failed",
      "method": "INVITE",
      "final_status_code": 486,
      "duration_sec": 0.0,
      "msg_count": 4,
      "timing": {
        "pdd_ms": 847,
        "setup_ms": null,
        "retransmits": 2,
        "duration_ms": null
      },
      "created_at": "2026-04-13T10:30:00Z",
      "updated_at": "2026-04-13T10:30:03Z",
      "latest_message_at": "2026-04-13T10:30:03Z",
      "earliest_message_at": "2026-04-13T10:30:00Z",
      "frame": "capture.pcap#41@6f3a1c02b8d4e795"
    }
  ],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**`by_method` splits `total` by the method that opened each dialog.**

- It covers the filtered set rather than the page.
- It leads with the most frequent method.
- On a capture with OPTIONS keepalives, OPTIONS dialogs can outnumber the
  calls. Read `by_method` before the rows, then narrow with
  `filter=method == 'INVITE'` if you want the calls only.

The MCP `list_dialogs` and
`find_problems` tools return the same breakdown beside their own
`total_matched`, from the same derivation.

`frame` identifies the frame the dialog opened in, as
`<source>#<ordinal>@<digest>`. It holds:

- the capture it came from,
- the frame's position within that file,
- a digest of the frame's bytes.

The ordinal is per source file.

- So a frame keeps the same pointer whether sipnab read it on its own,
  from a directory, or as one of a glob.
- That is what makes it usable for
  comparing two runs over the same capture.

Follow one with `sipnab --show-frame`:

```bash
sipnab --show-frame 'capture.pcap#41@6f3a1c02b8d4e795'
```

The digest lets it tell you when the pointer no longer means what it
meant.

- A capture rotated, truncated or recompressed since the run yields a
  mismatch.
- Then `--show-frame` **refuses**. It does not print whatever now sits
  at that position.
- Nothing goes to stdout. So nobody can mistake a hexdump
  for an answer.
- The short form `capture.pcap#41` is what a human types. It
  prints the frame and labels it `UNVERIFIED`, because there is nothing to check
  it against.

The key is absent, not null, when the dialog has no frame. Live capture has no
file to point back into. Absent means unknown. A `frame` that is present is
always a real pointer.

A list row's `timing` carries exactly four keys, always all four.

- `pdd_ms`, `setup_ms` and `duration_ms` read **`null`** where the dialog never reached the
  message that sets them.
- `retransmits` is a plain count.

That inverts a page down.

- The single-dialog document's `timing` carries six keys. It drops the ones
  it has no value for.
- So the same idea reads as `null` here and as an absent key
  there.

Four list-row keys drop out rather than reading null:

- `frame` (above).
- `final_status_code`. It is absent, never a zero, while the dialog's INVITE, or the
  request that opened a dialog without one, has no final response.
- `input_origin`: `wire`, `hep` or `uprobe`. It names the capture
  source that delivered the message that OPENED the dialog.
  - It is the source of the first message, as `frame` is, even when one
    process captures from an interface and a HEP mirror at once.
- `tags`: the labels `--tag` gave this run's dialogs, absent when the run set
  none.

`updated_at` is the timestamp of the message processed last,
`latest_message_at` the newest timestamp among the dialog's messages, and
`earliest_message_at` the oldest. `duration_sec` runs from
`earliest_message_at` to `latest_message_at`. They differ from `created_at`
and `updated_at` only when sipnab read an older-stamped message after a newer
one, as on an `-I` set whose files overlap in time. [Which dialog time to read](output-formats.md#which-dialog-time-to-read-updated_at-or-latest_message_at)
says which to use for what.

The list rows carry `from_user`/`to_user`. The single-dialog and report
endpoints below carry `from`/`to` instead. A client that walks the list and
then fetches a dialog reads both spellings.

---

### GET /v1/dialogs/:call_id

Get full details for a single dialog by Call-ID, including associated RTP streams and media diagnosis.

When a later call uses a Call-ID again, its `call_id` is `<Call-ID>;call=2`, and its `sip_call_id` is the Call-ID its messages carry. Ask for it by its `call_id`. The Call-ID alone names the oldest of them that sipnab still holds. See [When two calls use one Call-ID](vcon.md#when-two-calls-use-one-call-id).

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs/12013223@203.0.113.195" | jq .
```

**Python:**

<!-- snippet: clients/python/get_dialog.py#get-dialog -->
```python
req = Request(
    f"{BASE}/v1/dialogs/{quote(CALL_ID, safe='')}",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    dialog = json.load(resp)
# REST returns an aggregated dialog — `msg_count`, not the messages themselves.
print(f"State: {dialog['state']}, Messages: {dialog['msg_count']}")
```

**Go:**

<!-- snippet: clients/go/get-dialog/main.go#get-dialog -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/dialogs/"+url.PathEscape(callID), nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/dialogs/%s: %s", callID, resp.Status)
}

// REST returns an aggregated dialog: `msg_count`, not the messages themselves.
var dialog struct {
	State    string `json:"state"`
	MsgCount int    `json:"msg_count"`
}
if err := json.NewDecoder(resp.Body).Decode(&dialog); err != nil {
	return err
}
fmt.Printf("State: %s, Messages: %d\n", dialog.State, dialog.MsgCount)
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/get-dialog.mjs#get-dialog -->
```javascript
const resp = await fetch(`${base}/v1/dialogs/${encodeURIComponent(callId)}`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/dialogs/${callId}: ${resp.status} ${resp.statusText}`);
const dialog = await resp.json();
console.log(`State: ${dialog.state}, Messages: ${dialog.msg_count}`);
```

**Response:**

```json
{
  "schema_version": 1,
  "call_id": "12013223@203.0.113.195",
  "from": "alice",
  "to": "bob",
  "from_display": "Alice Smith",
  "to_display": "Bob Jones",
  "state": "Completed",
  "final_status_code": 200,
  "final_status_reason": "OK",
  "method": "INVITE",
  "msg_count": 8,
  "duration_sec": 45.2,
  "timing": {
    "pdd_ms": 847,
    "setup_ms": 2134,
    "ring_ms": 1287,
    "trying_delay_ms": 12,
    "teardown_ms": 45,
    "retransmits": 0
  },
  "sdp_timeline": [
    {
      "timestamp": "2026-04-13T10:30:00Z",
      "direction": "offer",
      "codecs": ["PCMU", "PCMA", "telephone-event"],
      "media_addr": "192.0.2.1",
      "media_port": 10000,
      "mode": "sendrecv"
    },
    {
      "timestamp": "2026-04-13T10:30:02Z",
      "direction": "answer",
      "codecs": ["PCMU", "telephone-event"],
      "media_addr": "192.0.2.2",
      "media_port": 20000,
      "mode": "sendrecv"
    }
  ],
  "diagnosis": {
    "one_way_audio": false,
    "nat_mismatch": false,
    "no_media": false,
    "private_media_address": false,
    "hints": [
      "Asymmetric media may be due to comfort noise (42% CN frames)."
    ]
  },
  "streams": [
    {
      "schema_version": 1,
      "ssrc": "0x1a2b3c4d",
      "codec": "PCMU",
      "payload_type": 0,
      "src": "192.0.2.1:10000",
      "dst": "192.0.2.2:20000",
      "packets": 4820,
      "octets": 771200,
      "jitter_ms": 2.1,
      "loss_pct": 0.0,
      "orphaned": false,
      "associated_dialog": "12013223@203.0.113.195",
      "first_seen": "2026-04-13T10:30:02Z",
      "last_seen": "2026-04-13T10:30:47Z",
      "round_trip_ms": 96.0,
      "round_trip_source": "xr_voip_metrics",
      "quality_intervals": []
    }
  ],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

`quality_intervals` is empty above because the window has not closed yet. On a
call long enough to fill one, each entry carries:

- its own `mos`,
- its own `r_factor`,
- a three-state `verdict`: `acceptable`, `degraded`, or `not_scorable` for a
  codec with no published impairment value.

The stream-level MOS is a mean over
the whole call. It hides a burst shorter than the window. The
per-interval figures exist to show that burst.

- The window is five seconds by default.
- `--quality-interval` narrows it without shortening the hour of call time the
  trend covers.

`round_trip_ms` is the third of the three numbers that decide whether a call was
acceptable.

- It is the only one sipnab cannot measure for itself.
- A passive tap sees one point on the path, and a round trip is about two.
- Every figure here is an endpoint's. `round_trip_source` says which kind:

| `round_trip_source` | What it is |
|---|---|
| `xr_voip_metrics` | The reporting endpoint's own round trip between the two RTP interfaces, from an [RFC 3611](https://www.rfc-editor.org/rfc/rfc3611.html) XR block. This is the quantity [ITU-T G.114](https://www.itu.int/rec/T-REC-G.114) sets its guidance against. Accurate, and rare — most stacks never emit an XR |
| `sender_report_echo` | Derived from a receiver report's `LSR`/`DLSR` pair per [RFC 3550 section 6.4.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1), anchored on when sipnab saw the report. The full round trip when the capture point sits with the sender of the SR, and a **lower bound** otherwise, because the leg beyond the tap is not in it. Available on almost every call |

**Both keys are absent when nobody reported a round trip.** That is not the
same as zero.

- A stream with clean jitter, no loss and no `round_trip_ms` is a
  stream with one unanswered question. It is not a healthy one.
- A call can be unusable on delay alone.

**Fields drop out rather than reading `null`.** The example above is a healthy,
answered call. So it shows the fields such a call has. Anything sipnab did not
find is **absent from the object**, not present with a null value:

- `tags` when empty,
- `from_display` / `to_display` when the headers carried no display name,
- `final_status_code` / `final_status_reason` when the dialog's INVITE, or the
  request that opened a dialog without one, had no final response,
- `signaling_diagnosis` when the signaling detections found
  nothing.

Decode into a type with optional fields. A strict decoder that requires every
key above rejects most real dialogs.

A failed call adds the `signaling_diagnosis` object. That is where the answer
to "why" lives:

```json
{
  "call_id": "abc123@203.0.113.195",
  "state": "Failed",
  "final_status_code": 408,
  "final_status_reason": "Request Timeout",
  "signaling_diagnosis": {
    "final_failure": {
      "code": 408,
      "reason_phrase": "Request Timeout",
      "reason_header": null,
      "warning": null,
      "evidence": [2]
    },
    "auth_loop": null,
    "retransmissions": { "method": "INVITE", "count": 7, "span_sec": 32.0, "evidence": [0, 1, 3], "icmp_cause": "port unreachable" },
    "ack_missing": null,
    "abandoned": null,
    "post_dial_delay": null,
    "registration_failure": null,
    "icmp_unreachable": {
      "description": "port unreachable",
      "icmp_type": 3,
      "icmp_code": 3,
      "unreachable_endpoint": "192.0.2.10:5060",
      "reported_by": "198.51.100.1",
      "method": "INVITE",
      "errors": 2,
      "truncated": true,
      "evidence": [0, 1]
    },
    "hints": [
      "Call failed: 408 Request Timeout.",
      "No response to INVITE: 7 transmissions over 32.0s with nothing received — and ICMP says why: port unreachable. The count is how hard the sender tried; the ICMP finding is the cause.",
      "ICMP port unreachable: the network could not deliver the INVITE sent to 192.0.2.10:5060 (2 times), reported by 198.51.100.1. The host answered, so it is reachable — nothing was listening on that port. Check the service and the address it binds, not the network."
    ]
  }
}
```

Inside `signaling_diagnosis` the convention inverts.

- The seven always-checked
  detections are present as `null` when they found nothing. So `null` there means
  "checked, nothing found".
- Two drop out entirely instead, because neither can run
  on every capture:
  - `icmp_unreachable` needs a capture that holds ICMP at all.
  - `source_disagreement` needs a run reading from two capture sources that both
    carried the call.

[Output Formats](output-formats.md#one-object-per-dialog) covers every field
and the detection threshold behind each.

**Additional dialog fields:**

- **`final_status_code` / `final_status_reason`** -- the final response to the dialog's INVITE.
  - In a dialog without one, it is the final response to the `REGISTER`, `PUBLISH`, `SUBSCRIBE`, `MESSAGE` or `OPTIONS` that opened it.
  - Responses to other methods in the dialog (BYE, CANCEL, NOTIFY) do not count.
  - `signaling_diagnosis.final_failure.code` also carries the status for any dialog.
- **`forked_answers`** -- the `To` tag of each later leg that answered a forked INVITE `2xx`, in arrival order.
  - It is absent on a call that one leg answered.
- **`diagnosis`** -- Four booleans and a `hints` array, all five always present.
  - `one_way_audio`, `nat_mismatch` and `no_media` each name a media fault.
  - `private_media_address` is a warning rather than a fault.
    - The SDP `c=` line offered an [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918.html) or link-local address to a peer that is not itself private.
    - That stays correct inside one LAN.
    - It also stays correct behind an SBC or media proxy that rewrites the SDP downstream.
  - Three further keys drop out rather than reading null:
    - `amplitude`, what the audio itself held. It is present only on a run with `--retain-audio`.
    - `stun_sdp_mismatch`, the STUN evidence that settles `private_media_address`. It is absent on a capture holding no STUN.
    - `media_relay`, the TURN relay this call's media crossed. It is absent on a capture holding no relay.
  - [Output Formats](output-formats.md#stun-evidence-inside-the-media-diagnosis) covers both field by field.
- **`diagnosis.hints`** -- Free-text diagnostic strings from the media analyzer. Empty array when the analyzer found nothing. They cover:
  - one-way audio,
  - NAT mismatch (SDP `c=` address vs. actual RTP source),
  - comfort-noise asymmetry (shown in the example above),
  - codec / payload-type / ptime / duration asymmetry,
  - late media.
- **STIR/SHAKEN** -- With `--stir-shaken` active (requires the `tls` build feature), sipnab writes these to the capture log:
  - the attestation level,
  - orig/dest TNs,
  - verification status.

  That status is `NotChecked` or `Expired` and never anything stronger.

  - sipnab decodes the PASSporT but does not fetch the referenced certificate.
  - So it checks no signature.
  - The attestation remains the originator's claim rather than a confirmed fact.

  They are **not** part of the REST dialog JSON.

  - There is no `stir_shaken` field.
  - The results do not appear in `diagnosis.hints`.

  sipnab marks a token `Expired` per [RFC 8224 section 6.2](https://www.rfc-editor.org/rfc/rfc8224.html#section-6.2), Step 4, in one case. That is when its `iat` (issued-at) claim sits more than 60 seconds from the **capture timestamp of the packet that carried it**.

  - It is not measured from the time you run the analysis.
  - A capture you read a year later still reports which tokens were fresh on the wire.

Returns `404` if the Call-ID is not found.

---

### GET /v1/dialogs/:call_id/report

Get a structured call diagnosis report for a dialog in JSON format. It includes:

- transaction timing,
- media quality,
- one-way audio detection,
- NAT mismatch analysis,
- SDP timeline.

On a call that said why it ended, the report also carries a `termination`
object. It holds `cause_code`, `cause_text`, `protocol`, `source_header` and
`frame_ref`.

- It comes from the same assembler as the MCP answer. So this route
  and `get_dialog_report` cannot report different causes for one call.
- The field reference is in [Why the call ended](mcp-tools-core.md#why-the-call-ended).
- sipnab omits the block, and never sends `null`, when nothing on the wire named a cause.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs/12013223@203.0.113.195/report" | jq .
```

**Python:**

<!-- snippet: clients/python/dialog_report.py#dialog-report -->
```python
req = Request(
    f"{BASE}/v1/dialogs/{quote(CALL_ID, safe='')}/report",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    report = json.load(resp)
# `diagnosis` carries four booleans plus `hints` — there is no `summary` field.
hints = report["diagnosis"]["hints"]
print(f"Diagnosis: {'; '.join(hints) if hints else 'no issues detected'}")
```

**Go:**

<!-- snippet: clients/go/dialog-report/main.go#dialog-report -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/dialogs/"+url.PathEscape(callID)+"/report", nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/dialogs/%s/report: %s", callID, resp.Status)
}

// `diagnosis` carries four booleans plus `hints`; there is no `summary` field.
var report struct {
	Diagnosis struct {
		Hints []string `json:"hints"`
	} `json:"diagnosis"`
}
if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
	return err
}
if hints := report.Diagnosis.Hints; len(hints) > 0 {
	fmt.Println("Diagnosis: " + strings.Join(hints, "; "))
} else {
	fmt.Println("Diagnosis: no issues detected")
}
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/dialog-report.mjs#dialog-report -->
```javascript
const resp = await fetch(`${base}/v1/dialogs/${encodeURIComponent(callId)}/report`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/dialogs/${callId}/report: ${resp.status} ${resp.statusText}`);
const report = await resp.json();
console.log(JSON.stringify(report, null, 2));
```

**Response:**

This endpoint returns **exactly the same document shape as
`GET /v1/dialogs/{call_id}`**. For the text and Markdown report layouts, use
the MCP `get_dialog_report` tool or the CLI `--call-report`.

```json
{
  "schema_version": 1,
  "call_id": "12013223@203.0.113.195",
  "from": "alice",
  "to": "bob",
  "state": "Completed",
  "method": "INVITE",
  "msg_count": 8,
  "duration_sec": 45.2,
  "timing": {
    "pdd_ms": 847,
    "setup_ms": 2134,
    "ring_ms": 1287,
    "trying_delay_ms": 12,
    "teardown_ms": 45,
    "retransmits": 0
  },
  "sdp_timeline": [],
  "diagnosis": {
    "one_way_audio": false,
    "nat_mismatch": false,
    "no_media": false,
    "private_media_address": false,
    "hints": []
  },
  "streams": [],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

For a call with negotiated media, `sdp_timeline[]` and `streams[]` carry the
same objects shown in the `GET /v1/dialogs/{call_id}` example above.

Optional fields drop out entirely when absent. They never appear as `null`. These are
`from`, `to`, `from_display`, `to_display`, `tags`, and per-timing values.

Returns `404` if the Call-ID is not found.

---

### GET /v1/dialogs/:call_id/correlated

The other legs of this call across a B2BUA, SBC or PBX, each with the strategy
that matched it. With this, a program can stitch a carrier call back together.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/a1b2c3%40example.com/correlated | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "source_call_id": "a1b2c3@example.com",
  "legs": [
    {
      "call_id": "d4e5f6@sbc.example.com",
      "score": 100,
      "strategy": "session_id",
      "method": "header",
      "identifier_match": true,
      "observed_gap_ms": null,
      "th_callid": null
    }
  ],
  "total_matched": 1,
  "heuristic_only": false,
  "th_callid": null,
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**`strategy` names how each leg matched, and `identifier_match` says whether to
trust it.**

- `session_id` ([RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html)) and `x_call_id` compared identifiers built
  to cross a B2BUA.
- `timing_heuristic` is a guess from matching endpoints and a
  close creation time.
  - `observed_gap_ms` carries the gap it saw, so a reader
    can judge it.
  - A 15 ms gap on a quiet box and a 1,900 ms gap on a busy SBC score
    the same. They mean different things.
- `heuristic_only` is true when every leg is
  such a guess.
- `th_callid_decoded` joined an OpenSIPS `topology_hiding("C")` leg by
  decoding its Call-ID with the configured secret, and `th_callid_mapping`
  joined one because an OpenSIPS `E_SIPNAB_TH_MAP` event named both legs. See
  [Calls through topology hiding](opensips-sipnab.md#calls-through-topology-hiding).

`method` says what sipnab compared the legs on: `decoded`, `mapping` (an
`E_SIPNAB_TH_MAP` event), `header` (a SIP header both carry), `sdp` (the SDP
origin) or `timing` (the guess).

`th_callid` has a value only for the callee-side leg of an OpenSIPS
topology-hiding call: `decoded`, `no_secret`, `undecodable`, `unmatched`,
`mapped` or `conflict`. The top-level `th_callid` describes the source, and
each leg's `th_callid` describes that leg, so an answer asked from the caller
side still says which leg OpenSIPS hid and whether it joined.

**One hop.** This route answers the legs one step from the Call-ID asked about.

- To walk a whole tree, use `GET /v1/dialogs/:call_id/tree` (below), or follow
  each leg's `call_id` back into this route.
- The MCP tool `find_correlated` returns the same shape.

Returns `404` if the Call-ID is not found.

---

### GET /v1/dialogs/:call_id/tree

The whole tree of legs reachable from this call, walked transitively across a
B2BUA, SBC or PBX. `/correlated` answers one hop. This route follows every
identifier match to the end.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/a1b2c3%40example.com/tree | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "root_call_id": "a1b2c3@example.com",
  "legs": [
    { "call_id": "a1b2c3@example.com", "depth": 0, "parent_call_id": null, "score": null, "strategy": null, "method": null, "identifier_match": null, "followed": true, "th_callid": null },
    { "call_id": "d4e5f6@sbc.example.com", "depth": 1, "parent_call_id": "a1b2c3@example.com", "score": 100, "strategy": "session_id", "method": "header", "identifier_match": true, "followed": true, "th_callid": null }
  ],
  "total_legs": 2,
  "max_depth": 1,
  "truncated": false,
  "heuristic_edges": 0,
  "total_messages": 12,
  "first_activity": "2026-09-15T12:00:00+00:00",
  "last_activity": "2026-09-15T12:00:41+00:00",
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**A timing guess is a leaf.**

- `followed` is false on a leg reached by
  `timing_heuristic`.
- The walk does not search its subtree, because a guess is
  not firm enough to walk through.
- `heuristic_edges` counts the guesses in the
  tree.
- `truncated` is true when the row cap stopped the walk early.
- `th_callid` is each leg's own topology-hiding status, as on `/correlated`.
- Follow each leg's `call_id` to `/v1/dialogs/{call_id}` for its detail.

**The walk is symmetric.** Naming any leg returns the same tree, rooted at what
you named.

- The MCP tool `get_call_tree` returns the same walk, with each leg's dialog
  summary embedded.

Returns `404` if the Call-ID is not found.

---

### GET /v1/dialogs/:call_id/lint

The RFC-conformance defects this dialog trips. Each comes with its rule, severity,
basis and the RFC section it reads from. These are the same checks the CLI `--lint` runs.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/a1b2c3%40example.com/lint | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "call_id": "a1b2c3@example.com",
  "finding_count": 1,
  "findings": [
    {
      "rule_id": "SIP-3261-8.1.1.6-MAX-FORWARDS-MISSING",
      "severity": "warning",
      "basis": "should",
      "rfc": 3261,
      "section": "8.1.1.6",
      "message_index": 0,
      "observed": "no Max-Forwards header",
      "expected": "a Max-Forwards header on the request",
      "explanation": "A request with no Max-Forwards can loop indefinitely across proxies."
    }
  ],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**`basis` says how firm each finding is.**

- `must` is an RFC breach.
- `should` is a recommendation deviated from.
- `interop` is a wart deployed equipment mishandles.
- `observation` is a promise the wire contradicts.

Act on `must` findings first. The media-derived rules run too, from the
dialog's RTP streams.

The MCP tool `lint_dialog` reports the same findings from the same linter. It adds
the frame pointers and suppression accounting an agent uses.

Returns `404` if the Call-ID is not found.

---

### GET /v1/dialogs/:call_id/vcon

Export one observed dialog as a [vCon](https://datatracker.ietf.org/doc/draft-ietf-vcon-vcon-core/)
container. vCon is the IETF interchange format for a conversation record.

This route exists only in a build that carries the `vcon` feature.

- `--features full` includes it. The default build does not.
- A build without it has no route at that path. So the server answers `404` for every Call-ID.
- Check `sipnab --version`, which lists the features compiled in.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs/test-call-1%40192.0.2.1/vcon" | jq .
```

Percent-encode the `@`. A raw `@` in the path works in most clients, and the
escaped form works in all of them.

A run started with `--content-deny-header NAME` answers `403` for a dialog
whose messages carry that header. It names the header in the problem detail.
The batch export does not write that dialog either. See
[When a container is missing on purpose](vcon.md#when-a-container-is-missing-on-purpose).

**Response:** the container. Started with `--node-name capture-01` on
[`tests/fixtures/sip_call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip_call.pcap), the server answers this request with the
same members and values as the container that
[Read what came out](vcon.md#read-what-came-out) shows in full for the same
Call-ID, except `uuid` and `created_at`, which differ on every export. The
server writes the members of each object in alphabetical order.

The `sip-message-trace` attachment carries one entry per SIP message and
grows with the call.

The container arrives as a JSON object. So `jq` reads straight into it. No
field holds the whole container as a string for a client to parse a second
time.

#### What you must not conclude from this container

A sipnab vCon records an **observation**, never a recording. sipnab watched
these packets go past. It did not:

- place the call,
- record it,
- ask anyone for permission to keep the result.

Four absences follow from that:

- **No media by default — but `--retain-audio` changes that.**
  - Without it, the container carries signaling only.
  - An empty `streams` list elsewhere in
    this API means "no RTP reached this capture". A vCon says nothing at all
    about audio.
  - With `--retain-audio`, the export decodes the dialog's RTP. It
    emits the WAV **inline as base64url**, up to a 5 MiB budget.
  - Above that budget it refuses with a note. It does not truncate.
  - That is call CONTENT, not metadata, and
    the operator opted into it. Treat such a container as a recording for every
    retention and disclosure purpose.
  - [vCon](vcon.md) documents the same behavior.
- **No signature.** Nothing here carries a JWS.
  - A signature would say sipnab
    vouches for the contents of the conversation.
  - sipnab vouches only for what it saw.
- **No party name sipnab vouches for.**
  - sipnab EMITS a `name` when the wire
    carried a display name, beside `sip_display_name`.
  - Every party carries `validation: "none"`. That is a claim by whoever sent the request, not an identity
    anyone checked.
  - A display name is personal data. A redaction step must cover `name` as
    well as `sip_display_name`.
- **No consent record.** Nobody gave sipnab permission for anything. An
  empty consent field would read as "none recorded" rather than "never asked".

**Read `capture_completeness.note` before you treat a container as a record of
the call.**

- vCon has no field for "this container is an incomplete record".
- So sipnab writes the caveat into two places a consumer walks past:
  - the `analysis` body,
  - the `sipnab-capture-completeness` attachment.
- Both come from one value. So they cannot disagree.

The note names what this run read and what it
dropped:

- messages idle compaction discarded,
- SIP a port gate refused,
- blind spots the capture analysis ranked.

That is the difference between a short
call and a capture that missed most of one.

Two details worth knowing before you build on the output:

- `dialog[0].type` reaches `"incomplete"` only when sipnab observed a final
  failure response.
  - sipnab never sets it because the capture missed part of the
    call.
  - That would turn a limitation of the tap into an accusation
    against the traffic.
- `uuid` stays the same for one dialog however many times you ask for it. So a
  consumer can deduplicate on it.
  - `created_at` records when sipnab wrote the
    container. It moves on every request.
  - Two captures of the same Call-ID on one
    node share a `uuid`. This door knows the call and not the file it
    came from.

Returns `404` if the Call-ID is not found. Returns `404` for every Call-ID in a
build without the `vcon` feature.

---

### GET /v1/dialogs/:call_id/audio

The call's decoded RTP audio as a standalone `audio/wav` file. It is mono for one
direction, stereo for two. In stereo, each channel starts at the capture time of its
party's first retained packet, with silence before it, so the two parties
line up as they spoke.

- These are the same bytes the MCP `export_audio` tool writes and
  the vCon exporter inlines.
- So a `.wav` saved here verifies against a container's `content_hash`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/abc123@203.0.113.9/audio -o call.wav
```

**One stream of the call:** add `?ssrc=` to get that RTP stream alone, in
mono, instead of the whole call. The SSRC is hex, with or without `0x`.
When more than one stream of the call has the SSRC, narrow it with `src`
(the sender's `IP:port`), `dst` (the receiver's `IP:port`) or `session`
(the stream's `session` field).

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" 'https://127.0.0.1:8080/v1/dialogs/abc123@203.0.113.9/audio?ssrc=0x1A2B3C4D&src=203.0.113.9:40000' -o stream.wav
```

- No stream of the call matches: `404`, and the body lists the call's streams.
- More than one matches, a part does not parse, or `src`, `dst` or `session`
  came without `ssrc`: `400`. The body says which, and lists the matches.
- The selected stream has nothing to decode: `422`, as for the whole call.
- The how-to is [Listen to one stream of a call](call-quality.md#listen-to-one-stream-of-a-call).

**Response:** the WAV bytes, `Content-Type: audio/wav`.

- A `Content-Disposition` names the download after a sanitized Call-ID, with
  `_0x` and the SSRC added for one stream.
- An `Sipnab-Audio-Partial` header carries one bit: `true` when the file falls
  short of the call. A program branches on it without parsing the RIFF chunks.
- A `Sipnab-Dialog-Seen` header says whether this capture holds the call's SIP
  dialog.

**On a media-relay host the dialog is not required.**

- A relay sees the RTP and
  its own control traffic, never the SIP.
- So its streams carry the Call-ID the
  relay named while the capture holds no dialog.
- The route exports those streams' audio and
  answers `Sipnab-Dialog-Seen: false`.

**A provenance note travels inside the file, not only in a header.** It names:

- the mechanism (`sipnab-capture`),
- the version that wrote it,
- when the file is partial, how:
  - a wrapped payload ring,
  - a stream sipnab could not decode,
  - a direction the capture never saw,
  - silence where the RTP timestamps show no audio arrived (lost packets, or
    the sender pausing), with its length in milliseconds,
  - repeated packets sipnab dropped, and timestamp jumps longer than the
    stream that sipnab did not fill,
  - from 0.6.3, gaps that sipnab did not fill because one direction of a file
    holds at most 2 hours of silence at 48 kHz, and 12 hours at 8 kHz.

So a `.wav` forwarded and played months later
still says what it is and what it leaves out.

The audio carries only what the
capture point saw and what retention kept. It is not a recording the endpoints
made.

sipnab must have retained the payload (start the server with `--retain-audio`).
Otherwise there is nothing to decode.

- A Call-ID that neither a dialog nor any RTP
  stream carries is a `404`. Its body names both searches. For the Call-ID
  `does-not-exist@nowhere` it reads `no SIP dialog and no RTP stream
  associated with call_id 'does-not-exist@nowhere' in this capture`.
- A call this capture holds is a `422` when:
  - it carries only codecs sipnab does not decode, or
    G.729 without its tables (sipnab decodes PCMU, PCMA, G.722, Opus, and
    G.729 once [`sipnab g729 install`](g729.md) has run), or
  - this run did not keep its payload.

  The body names which. It is never a silent empty file.

---

### GET /v1/calls/live

The calls in progress whose audio this server serves. Each such call:

- matches a `[[vcon.rule]]` with `live_audio = true`,
- has not ended,
- is not withheld by `--content-deny-header`.

See
[Hear a call while it is in progress](vcon.md#hear-a-call-while-it-is-in-progress).

```bash
curl --cacert tls/ca.pem -s https://127.0.0.1:8080/v1/calls/live
```

**Response:**

```json
{"calls": [{"audio": "/v1/calls/1-4412@192.0.2.10/audio",
            "call_id": "1-4412@192.0.2.10",
            "started": "2026-10-13T09:14:02.120194+00:00",
            "state": "InCall", "streams": 2}]}
```

A server with no `live_audio` rule answers `404`.

When the server
authenticates, these routes need a token minted with `--token-scope audio`.
No other scope reaches them, `full` and the static `--api-key` included.

---

### GET /v1/calls/live/events

The same calls as server-sent events:

- on connecting, one `call` event for each
  call `GET /v1/calls/live` lists,
- then one for each call that appears.

Each event's data is the call as `GET /v1/calls/live` gives it. A transcriber
watches this and opens each call's audio socket, without polling.

```bash
curl --cacert tls/ca.pem -s -N https://127.0.0.1:8080/v1/calls/live/events
```

```text
event: call
data: {"audio":"/v1/calls/1-4412@192.0.2.10/audio","call_id":"1-4412@192.0.2.10","started":"2026-10-13T09:14:02.120194+00:00","state":"InCall","streams":2}
```

---

### GET /v1/calls/:call_id/audio

The call's audio as sipnab captures it, over a WebSocket ([RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)).
`call_id` is the call's Call-ID, as `GET /v1/calls/live` lists it. The request
must be a WebSocket upgrade. Any other request is a `400`.

The server sends:

| Message | Content |
|---------|---------|
| Text, `"type": "stream"` | A stream, before its first packet: `stream` (its index), `ssrc`, `src`, `dst`, `codec`, `rate` (samples per second) and `format` (`s16le`); for a G.729.1 stream also `decoded_as`, saying the audio is the G.729.1 core layer decoded as G.729 at 8 kHz and naming the bit rates of the frames decoded before the announcement (see [The core layer of G.729.1](g729.md#the-core-layer-of-g7291)) |
| Binary | One RTP packet's audio, or silence of the length of audio that did not arrive: where a packet's RTP timestamp is ahead of where the previous packet's audio ended, a message of zero samples covering the difference comes first. The first byte is the stream's index; the rest is 16-bit little-endian PCM at the stream's `rate`. The server sends a packet that repeats a timestamp once |
| Text, `"type": "skipped"` | A stream whose codec sipnab does not decode: `ssrc`, `codec`, `reason`. The server sends none of its packets |
| Text, `"type": "gap"` | `packets` of stream `stream` left retention before the server sent them, so the audio has a gap there |
| Text, `"type": "end"` | The call ended (`reason`); a close with code 1000 follows |

For a call that has already ended, the server sends it from its first retained packet.
It then ends and closes the socket.

- sipnab decodes the audio from what it
  retained. So sipnab must retain it. A `live_audio` rule turns retention on.
- Audio a key could not decrypt is never sent.

The server answers:

- a ping with a pong,
- a close with a close,
- a frame that breaks RFC 6455 with a close
  carrying code 1002.
  - It does the same for a client frame longer than 4096 bytes.
  - A client sends only control
    frames, which RFC 6455 caps at 125 bytes.

A Call-ID no
`live_audio` rule matches, or that `--content-deny-header` withholds, is a
`404`. sipnab keeps at most 32 of these sockets open at once, and answers one
more with `503`.

The handshake, with `curl`:

```bash
curl --cacert tls/ca.pem -s -i -N -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  "https://127.0.0.1:8080/v1/calls/1-4412@192.0.2.10/audio" --output - | head -4
```

```text
HTTP/1.1 101 Switching Protocols
upgrade: websocket
connection: Upgrade
sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
```

---

### GET /v1/persistence

Report whether this capture is still writing call content to disk.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/persistence | jq .
```

```json
{
  "enabled": true,
  "authorized": true
}
```

There are two fields. "Not writing" has two causes an operator needs to tell
apart:

- `authorized` — whether the operator started this run to write call content
  to disk at all: one of the writers below, on the command line or as a
  `[[vcon.rule]]` in the config file.
  Fixed when sipnab starts, and nothing over the network changes it.
- `enabled` — whether content is reaching disk right now.

`authorized: false` means this run was never going to write anything.
`authorized: true, enabled: false` means somebody switched it off.

**What the gate covers.** Every writer that puts call content on disk while
the run captures:

- `-O`/`--output`: sipnab writes no packet it captures while you have the
  gate off, so the pcap has a gap. At the end of the run sipnab says how many
  packets it left out.
- vCon containers: `--export-vcon`, `--export-vcon-when` and every
  `[[vcon.rule]]`.
- `--export-audio`: sipnab writes no WAV at the end of the run.
- The MCP tools that write into `--mcp-file-root`: `export_capture`,
  `export_audio`, `build_evidence_package`, `generate_repro` and
  `shutdown_server`'s `save_to`. sipnab refuses each while the gate is off.

It does not cover:

- what leaves the host over the network: `--hep-send`, a rule's
  `live_audio` and `live_rtp`;
- the save command of the terminal UI, which the operator at the terminal
  runs;
- `--evidence-out`, which writes findings rather than call content;
- the audit and journal files.

---

### POST /v1/persistence

Stop writing content, or start again up to what the command line allowed.
[Stop writing call content partway through a run](vcon.md#stop-writing-call-content-partway-through-a-run)
walks through it on a live run, and says what happens to the calls that end
while writing is off.

```bash
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"enabled":false}' \
  https://127.0.0.1:8080/v1/persistence | jq .
```

```json
{
  "enabled": false,
  "authorized": true
}
```

The answer carries the same two fields `GET` does. It reports the gate
rather than the request.

- Take a caller that asked to enable content on a run started
  without persistence flags.
- It reads back `enabled: false, authorized: false`.
- That says the request landed and changed nothing.

**This control only narrows.**

- `{"enabled": true}` restores writing as far as
  the command line allowed and no further.
- Starting sipnab without any of the writers above, and without a
  `[[vcon.rule]]`, is the way to guarantee a run writes no content. No API
  key changes that.
- Anyone holding a token can switch recording off. Nobody can switch it on.

**Body shape:** a JSON object with exactly the key `enabled`, carrying `true`
or `false`.

- Anything else answers `400` and leaves the gate where it was. That includes:
  - a missing key,
  - an extra key,
  - a string,
  - an array.
- A body the server cannot read
  never counts as permission to write.

Both routes sit behind the same authentication as every other `/v1/` route.

- A control that stops call content reaching disk is not public.
- Neither is the
  answer to whether a capture is recording.

---

> **The peer this needs.** These routes read [TFPS](https://github.com/sippulse/tfps)
> through its `tfps_ctl` program in JSON mode, the `--json` flag.
> TFPS v0.3.0 is the first release with that mode
> ([sippulse/tfps#6](https://github.com/sippulse/tfps/pull/6) added it).
> v0.2.1 and earlier do not have it.
>
> Check the `tfps_ctl` you have:
>
> ```bash
> tfps_ctl status --json
> ```
>
> - One line of JSON means it is ready.
> - `unknown option: --json` means it has no JSON mode. Against that
>   `tfps_ctl`, these routes answer with the same error and name what to install.
>
> `GET /v1/tfps/dropped` needs TFPS's `dropped` subcommand, which sippulse/tfps
> `master` gained on December 6, 2026 (commit `18609bcd`) and which no TFPS
> release has yet. Against a `tfps_ctl` without it, the route answers `502`
> with TFPS's own `unknown command: dropped` and says where the subcommand is.

### GET /v1/tfps/status

Ask whether the toll-fraud prevention system (TFPS) runs on this host, and
what it reports about itself.

TFPS is optional peer software. It condemns sources and enforces that decision
in the firewall.

- sipnab never decides a ban itself.
- It asks TFPS to ban only
  when an operator asks, and only where `--allow-action` enables it.

Point sipnab at it in one of these ways:

- `--tfps-ctl /path/to/tfps_ctl`,
- `[tfps] ctl` in the config file,
- or leave `tfps_ctl` on `PATH`.

sipnab looks for it only when one of these routes runs.
It probes nothing at startup. A machine without TFPS logs nothing.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/tfps/status | jq .
```

On a machine without TFPS, every `/v1/tfps/` route answers `200` with the same
two fields and nothing else. That is a result, not a failure of this server:

```json
{
  "installed": false,
  "reason": "tfps_ctl not found on PATH; pass --tfps-ctl or [tfps] ctl"
}
```

With TFPS installed, the answer names the executable that answered and carries
its status:

```json
{
  "installed": true,
  "tfps_ctl": "/usr/local/bin/tfps_ctl",
  "status": {
    "enforcement": "active",
    "mode": null,
    "interface": null,
    "map": "own map id 7",
    "blocked_now": 2,
    "pairs": 4,
    "peers": 4,
    "last_checkpoint": 1758200500,
    "db": "/var/lib/tfps/tfps.db",
    "version": "0.2.1"
  }
}
```

Every field is present on every answer and `null` when TFPS does not know it.

`map` names the block map TFPS read:

- `own map id N` for the one its daemon
  loaded,
- `pinned map <path>` for a pinned one,
- `null`, with `enforcement`
  `inactive` and `blocked_now` `0`, when TFPS could open none.

`mode` and
`interface` are always `null`. TFPS's JSON mode does not fill them yet.

- `pairs` and `peers` count what TFPS has learned. They are `null` when TFPS
  cannot read its database. TFPS currently reports the same number for both.
- `last_checkpoint` is Unix seconds, `null` before the first.

A `tfps_ctl` can fail in these ways:

- it exits non-zero,
- it hangs past ten seconds,
- it prints something other than the
  agreed JSON.

Each answers `502 Bad Gateway` as `application/problem+json`, with its
standard error verbatim in `detail`. When the cause is a `tfps_ctl` without
JSON mode, `detail` also says where `--json` is.

---

### GET /v1/tfps/banned

List every source TFPS holds condemned right now.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/tfps/banned | jq .
```

```json
{
  "installed": true,
  "tfps_ctl": "/usr/local/bin/tfps_ctl",
  "rows": [
    {
      "ip": "198.51.100.10",
      "reason": "user-agent",
      "detail": "pplsip",
      "first_seen": 1758200000,
      "expires": 1789748119,
      "enforced": true
    },
    {
      "ip": "198.51.100.12",
      "reason": null,
      "detail": null,
      "first_seen": null,
      "expires": null,
      "enforced": true
    }
  ],
  "total": 2,
  "returned": 2,
  "truncated": false
}
```

- `rows` holds at most `--api-max-rows` entries.
- `total` is how many TFPS
  returned. `truncated` says whether the cap withheld any.
- `reason` is the
  rule that condemned the source.
- `detail` is what it saw. For
  `user-agent`, that is the `User-Agent` the scanner sent, verbatim.
- `reason`, `detail`
  and `first_seen` are `null` for a block no audit row explains. One example is a block an
  operator made by hand.
- `first_seen` and `expires` are Unix seconds.
  `expires` is `null` for a ban that does not lapse.

---

### GET /v1/tfps/dropped

Read what each blocked source kept sending after TFPS blocked it.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/tfps/dropped | jq .
```

```json
{
  "installed": true,
  "tfps_ctl": "/usr/local/bin/tfps_ctl",
  "rows": [
    {
      "ip": "198.51.100.10",
      "drops": 4200,
      "events": 40,
      "first_seen": 1796083205,
      "last_seen": 1796086800,
      "last_port": 5060,
      "last_len": 412,
      "last_proto": "udp",
      "last_line": "OPTIONS sip:100@198.51.100.1 SIP/2.0",
      "reason": "user-agent",
      "detail": "friendly-scanner"
    }
  ],
  "total": 1,
  "returned": 1,
  "truncated": false
}
```

- `drops` is the kernel's exact count of packets TFPS's XDP program dropped,
  and `events` the sample it reported.
- `first_seen` and `last_seen` are Unix seconds.
- `last_port`, `last_len`, `last_proto` and `last_line` describe the latest
  sampled drop. `last_line` is the request line verbatim, and empty when TFPS
  sampled none.
- `reason` and `detail` say why TFPS blocked the source, as
  `/v1/tfps/banned` does. Both are `null` when nothing explains the block, and
  a manual ban adds `source`, who placed it.
- TFPS writes these rows at its checkpoint, every five minutes.

Bounded by `--api-max-rows` like `/v1/tfps/banned`.

---

### GET /v1/tfps/labels

Read the TFPS verdict log: one row per decision it reached about a source.

| Query parameter | Meaning |
|---|---|
| `limit` | Rows TFPS returns, newest first, passed through as `--limit N` when a page holds them. `0` or absent is one page of `--api-max-rows`, which also bounds a larger `limit`. |

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/tfps/labels?limit=250" | jq .
```

```json
{
  "installed": true,
  "tfps_ctl": "/usr/local/bin/tfps_ctl",
  "rows": [
    {
      "ip": "198.51.100.11",
      "reason": "scanner",
      "detail": "sipvicious",
      "first_seen": 1758200100,
      "expires": null,
      "unbanned_at": null,
      "enforced": true,
      "disposition": "block"
    }
  ],
  "total": 1,
  "returned": 1,
  "truncated": false
}
```

sipnab never asks TFPS for more than a page: the page and one row more.

- That is how `truncated` knows TFPS held more.
- So `total` here is how many TFPS
  returned, at most a page and one row. It is not the size of the log.
- For the whole log, do one of these:
  - run `tfps_ctl log --json --limit N` on the TFPS host,
  - raise `--api-max-rows` on purpose.

TFPS's audit log records only the blocks it enforced.

- So every row has `disposition` `block` and `enforced` `true`.
- The log has no columns for a ban's end. So `expires` and `unbanned_at` are
  always `null`.
- `first_seen` is Unix seconds.

---

### POST /v1/tfps/ban

Ask TFPS to condemn one source.

**Off by default.** Banning changes another system. sipnab changes no
system outside itself unless you turn that on. This route acts only when you
start the server with `--allow-action tfps:rest` (or `[actions] tfps =
["rest"]`) and the caller holds a token minted with `--token-scope actions`.

A `full` token or a static `--api-key` reads every route and acts on none.
They get `401` here. Enabled but not for REST, it answers `403` naming the
setting.

**An operator action relayed through sipnab, not a decision sipnab makes.**
Nothing sipnab detects ever comes through this route. Before it asks TFPS,
sipnab:

- checks the request against fixed rules and rate limits,
- writes it to the [actions journal](cli-reference.md#security).

The rules and limits:

- sipnab never bans `0.0.0.0`, the broadcast address, or a loopback or
  multicast address (`422`);
- every ban expires: `ttl_secs`, or an hour when absent, and 7 days at most.
  - sipnab refuses `0`, TFPS's "forever", and anything longer (`422`). It does not
    shorten them.
  - [`[action_limits]`](config-reference.md#action_limits) changes
    the default and the maximum;
- at most 10 actions a minute for the server, 5 for one caller, and one per
  address a minute (`429` with `Retry-After`).

```bash
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_ACTIONS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"ip":"198.51.100.20","ttl_secs":3600}' \
  https://127.0.0.1:8080/v1/tfps/ban | jq .
```

```json
{
  "id": "a-r-68d9c1f2-4412-3",
  "applied": true,
  "refused": null
}
```

`id` names the action in the journal.

- `sipnab --journal-show` lists it.
- `POST /v1/actions/revert` or `sipnab --revert-actions` takes it.

**Body shape:** a JSON object with `ip`, required and an IPv4 address, and
optionally `ttl_secs`.

- The TFPS block map is IPv4. `tfps_ctl` fails
  outright on an IPv6 address rather than refusing it.
  So sipnab answers `400` for one and never asks.
- The TFPS `ban` command records no free-text reason.
  So the body carries none.
- Anything else answers `400` and TFPS is never asked. That includes:
  - a missing or malformed `ip`,
  - an unknown key,
  - an array.
- The address and
  the duration reach `tfps_ctl` as arguments and never through a shell.

A ban TFPS refuses is `200` with `applied: false`. `refused` says why, in
the words TFPS uses:

- `local` for one of the host's own addresses,
- `declared` for one its `ignoreip` exempts,
- `kernel` when it could not write the block
  map.

That is the answer TFPS gave, not an error:

```json
{
  "id": "a-r-68d9c1f2-4412-4",
  "applied": false,
  "refused": "local"
}
```

`tfps_ctl` missing or failing is `502`, with its reason in `detail`.

- If `tfps_ctl` could not start, TFPS did nothing, and the journal records
  the ban as failed.
- If it ran and sipnab could not read its answer, TFPS may have banned the
  address. That covers a timeout, a non-zero exit with no result, and an
  answer that is not the JSON TFPS has given since
  [`e7ee57a`](https://github.com/sippulse/tfps/commit/e7ee57a). In that case:
  - the journal holds the ban **in doubt**, and `detail` says so;
  - `sipnab --journal-show` lists it with its address, its caller and its
    time;
  - the caller who asked, or a token with scope `admin`, can lift it with
    `POST /v1/tfps/unban`, and TFPS's answer settles it.

`503` means no action may run just now. Either:

- sipnab cannot use the journal, or
- actions are in doubt: sipnab stopped before TFPS answered for them, or
  sipnab asked TFPS and could not read its answer. They wait for TFPS
  to answer for them, or for an unban of their address.

---

### POST /v1/tfps/unban

Ask TFPS to release a source **sipnab banned**. Off by default, behind the
same two locks, rules and limits as the ban.

sipnab lifts only a ban it placed and still holds, as its journal records,
or one it asked for and holds in doubt.

- A ban TFPS placed itself, or anyone else did, answers `409`. TFPS is not
  asked.
- So a stolen token cannot use sipnab to lift TFPS's own bans.
- A ban belongs to the token that placed it. Another token answers `403`,
  and `detail` names the owner, unless the token holds scope `admin`.
- An address rests for a minute after an action on it.
  So an unban straight after the ban answers `429` with `Retry-After`.

```bash
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_ACTIONS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"ip":"198.51.100.20"}' \
  https://127.0.0.1:8080/v1/tfps/unban | jq .
```

```json
{
  "id": "a-r-68d9c1f2-4412-5",
  "applied": true,
  "refused": null
}
```

**Body shape:** a JSON object with exactly `ip`, an IPv4 address. Anything
else answers `400`.

TFPS may no longer hold the ban. It forgets manual bans
when it restarts. Then:

- the answer is `200` with `applied: false` and
  `refused: "not-blocked"`,
- sipnab no longer counts the ban as its own.

---

### POST /v1/actions/revert

Back out what sipnab did. That is either:

- the ban one action placed, or
- every ban sipnab placed that is still in force, newest first.

It is off by default, behind the same
two locks as the ban. Each unban counts against the same rate limits. So
a stolen token cannot use it to act more often.

Without scope `admin`, a token backs out only the bans it placed: `all`
covers those, and another token's `id` answers `403` naming the owner.

```bash
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_ACTIONS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"all":true}' \
  https://127.0.0.1:8080/v1/actions/revert | jq .
```

```json
{
  "reverted": ["a-r-68d9c1f2-4412-3"],
  "lapsed": [],
  "skipped_unknown": [],
  "failed": [],
  "left": []
}
```

**Body shape:** exactly one of `{"id": "<action id>"}`, such as `{"id": "a-r-68d9c1f2-4412-3"}` for the ban above, or `{"all": true}`. Anything
else answers `400`. An `id` sipnab holds no ban for answers `409`.

sipnab first asks TFPS what it holds.

- `reverted` lists the actions backed out.
- `lapsed` lists addresses whose ban TFPS had already dropped. There was
  nothing to lift.
- `skipped_unknown` lists bans TFPS shows that sipnab cannot
  prove it placed (a crash between asking and hearing back, and TFPS reporting a
  different expiry). sipnab never lifts these.
- `failed` lists reverts TFPS
  refused or sipnab could not ask it for.
- `left` lists the ones a rate limit
  stopped before sipnab reached them.

On the TFPS host, `sipnab --revert-actions all` does the same without a
server. It works with actions switched off.

All seven action and TFPS routes sit behind the same authentication as every
other `/v1/` route.

- What a firewall is dropping is not a public fact.
- A route that can ask for a ban is not one an unauthenticated caller reaches.

---

### GET /v1/streams

List all tracked RTP streams with quality metrics.

**Query parameters:**

| Parameter  | Type  | Default | Description |
|------------|-------|---------|-------------|
| `orphaned` | bool  | --      | `true` keeps only streams no dialog claims, `false` only those one does. The test is the stream's dialog association, applied from the stream's first packet, so `orphaned=true` catches short unclaimed streams as well as long ones |
| `mos_below`| float | --      | Keep only streams whose **grounded** estimated MOS is strictly below this threshold. Streams whose codec has no impairment value score a placeholder meaning "unknown", not a low score, and are never selected by this filter -- `ungrounded_excluded` in the response counts what the filter skipped |
| `limit`    | int   | 50      | Maximum results. Ceiling is `--api-max-rows` (1000 by default), not a fixed limit |
| `offset`   | int   | 0       | Pagination offset |

**curl** — every tracked stream:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/streams | jq .
```

Or narrow it to the streams that are actually degraded. Ask for those
whose estimated MOS is below a threshold:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/streams?mos_below=3.0" | jq .
```

**Python:**

<!-- snippet: clients/python/list_streams.py#list-streams -->
```python
query = urlencode({"mos_below": 3.0})
req = Request(
    f"{BASE}/v1/streams?{query}",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    data = json.load(resp)
for s in data["streams"]:
    print(f"SSRC {s['ssrc']}: MOS={s['mos']:.1f}, loss={s['loss_pct']:.1f}%")
```

**Go:**

<!-- snippet: clients/go/list-streams/main.go#list-streams -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/streams?mos_below=3.0", nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/streams: %s", resp.Status)
}

var result struct {
	Streams []struct {
		SSRC    string  `json:"ssrc"`
		MOS     float64 `json:"mos"`
		LossPct float64 `json:"loss_pct"`
	} `json:"streams"`
	Total int `json:"total"`
}
if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
	return err
}
for _, s := range result.Streams {
	fmt.Printf("SSRC %s: MOS=%.1f, loss=%.1f%%\n", s.SSRC, s.MOS, s.LossPct)
}
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/list-streams.mjs#list-streams -->
```javascript
const resp = await fetch(`${base}/v1/streams?mos_below=3.0`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/streams: ${resp.status} ${resp.statusText}`);
const { streams } = await resp.json();
streams.forEach(s =>
  console.log(`SSRC ${s.ssrc}: MOS=${s.mos.toFixed(1)}, loss=${s.loss_pct.toFixed(1)}%`)
);
```

**Response:**

```json
{
  "schema_version": 2,
  "total": 14,
  "offset": 0,
  "limit": 50,
  "ungrounded_excluded": 0,
  "streams": [
    {
      "ssrc": "0x1a2b3c4d",
      "codec": "PCMU",
      "src": "192.0.2.1:10000",
      "dst": "192.0.2.2:20000",
      "packets": 4820,
      "jitter_ms": 2.1,
      "loss_pct": 0.0,
      "orphaned": false,
      "associated_dialog": "12013223@203.0.113.195",
      "mos": 4.2,
      "mos_grounded": true,
      "mos_grounding": "published"
    }
  ],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

#### What the MOS is worth

`mos` is always a number, on every stream. It is not always a measurement.

sipnab scores MOS with the ITU-T G.107 E-model. It needs an equipment
impairment factor (`Ie`) for the codec.

- G.113 publishes one for some codecs and
  not for others.
- For a codec with none, the score falls back to a placeholder
  that means **"unknown"**.
- It does not mean "about 4.2", even though 4.2 is roughly what it
  prints.
- A placeholder and a genuine G.711 estimate are byte-identical in the
  `mos` field.

Three keys keep them apart:

| Key | Type | Meaning |
|-----|------|---------|
| `mos_grounded` | bool | `true` when `mos` rests on a real impairment value. Always present -- every stream has a grounding, and an absent key would read as "unknown", which is a different claim |
| `mos_grounding` | string | Which one: `published` (ITU-T G.113), `operator_declared` (this deployment's `[media.codec_ie]`), or `unpublished` (the placeholder) |
| `mos_note` | string | The caveat, when there is one. **Absent** for a `published` score, which has nothing to disclose |

sipnab keeps `published` and `operator_declared` apart because the remedies
differ:

- A published score that looks wrong means suspecting sipnab's vantage
  point.
- A declared one means suspecting a file on your own disk.

#### AMR-WB gets a second MOS, on its own scale

`mos` is the narrowband E-model. It cannot score a wideband codec, because the
narrowband and wideband models use different scales. An AMR-WB stream whose
mode sipnab could read gets a second figure instead:

| Key | Type | Meaning |
|-----|------|---------|
| `mos_wideband` | number | `MOS_CQEW` on the ITU-T G.107.1 wideband scale |
| `mos_wideband_context` | string | `monotic` (handset or monaural headset) or `diotic` (stereo headset or speakerphone) |
| `mos_wideband_unavailable` | string | Why there is no wideband score: `unpublished_mode` or `loss_not_computable` |

**Do not compare `mos_wideband` with `mos`.** They are different scales.
Averaging them, plotting them on one axis, or applying one threshold to both
produces a number that means nothing.

The listening context travels with the figure for these reasons:

- ITU-T G.113 (09/2024) tabulates the two separately, in Tables IV.1 and IV.3.
- At the slowest mode, 6.6 kbit/s, their `Ie,WB` values (41 and 56) differ by
  15 R-points, about 0.59 MOS.
- A capture cannot tell which the far end used. So `[media] listening_context`
  declares it. The default is `monotic`.

Two things stop a score existing, and they are different answers.

- G.113 publishes no impairment for that mode in that context.
  - That is a gap in the tables.
  - Three of the nine modes have no diotic value at all.
- Or the stream lost
  packets and G.113 publishes no robustness factor for its mode.
  - That makes this one stream impossible to score.
  - The tables are not silent in this case.

**AMR-WB under
loss on a handset is not computable from published data.** sipnab says so.
It does not substitute the figure from the other listening context.

A stream that is not AMR-WB carries none of these keys, including no reason. A
call nobody tried to score on the wideband scale is not a call that failed to.

#### AMR and AMR-WB: which mode the sender used

AMR chooses a bitrate per frame and changes it under congestion.

- The codec name does not say which one.
- The nine AMR-WB modes are about a full MOS point
  apart.
- So "AMR-WB" on its own leaves the score ambiguous.

sipnab reads the mode
out of the RTP payload header and reports what it found:

| Key | Type | Meaning |
|-----|------|---------|
| `amr_mode_kbps` | number | The one mode every readable frame used, in kbit/s. Absent when the sender switched mode during the stream |
| `amr_modes_observed` | number | How many distinct speech modes the payloads carried. Absent, never zero, when sipnab read no mode at all |

Read the two together.

- Both absent means sipnab could not read the payloads.
- An `amr_modes_observed` above 1 with no `amr_mode_kbps` means it read them and
  the sender moved.

Three things stop sipnab reading a mode. Each is a real answer rather than
a gap.

- The codec is not AMR or AMR-WB.
- No SDP for the stream reached this
  process, so the packing is unknown.
  - [RFC 4867](https://www.rfc-editor.org/rfc/rfc4867.html) defines two.
  - They put the frame type in different bits.
  - So guessing gives a plausible wrong mode rather
    than an error.
- Or the session negotiated `interleaving`, which moves every
  offset in the payload.

Comfort noise carries no mode, and sipnab does not count it.

- A stream in discontinuous transmission may send nothing but silence descriptors.
- It reports no modes observed.
- That is the honest answer: the sender described no
  speech.

Act on `mos_grounded` before acting on `mos`. Otherwise a dashboard that sorts
by MOS and shows the worst ten fills with streams nobody ever scored.

> **`schema_version` 2.** A version 1 response has no `mos_grounded`,
> `mos_grounding` or `mos_note`, and its `mos_below` filter also selected
> placeholder scores. A client that asserts on the exact key set must accept
> the three keys.

The MCP `rtp_stats` tool carries the same three keys. The TUI's stream
detail view draws the same distinction. An ungrounded score renders muted and
annotated rather than in a quality band color.

#### Who named the dialog

`dialog_assertion` says who asserted the SDP media endpoint that tied this
stream to its Call-ID:

| Value | Who said it | What the address is |
|-------|-------------|---------------------|
| `signaled` | a negotiating party, in its own SDP | that party's endpoint |
| `media-relay` | an rtpengine relay, about a port it allocated | the leg's **midpoint** |

A relay's answer is authoritative about the port. rtpengine cannot be wrong
about which socket it opened. At the same time, it is not an endpoint.

- An operator might trace one-way audio to `192.0.2.40:38664`.
- They need to know whether that
  address is the far end or the box in the middle.
- The two lead to opposite
  next steps.

sipnab emits the key whenever it knows the answer, `signaled` included.

- **Absent means nobody recorded who asserted it.**
- It never means "a party did". That is a claim.
- Keeping the two apart is why the field exists.

It answers a different question from `dialog_origin`.
That field names the capture
**source** that delivered the assertion rather than its author. See
[rtpengine relay attribution](rtpengine.md) for how a relay comes to name a
call whose signaling sipnab never saw.

---

### GET /v1/streams/:id

Get a single RTP stream by SSRC hex string (e.g., `0x1a2b3c4d` or `1a2b3c4d`).

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/streams/0x1a2b3c4d | jq .
```

**Python:**

<!-- snippet: clients/python/get_stream.py#get-stream -->
```python
req = Request(
    f"{BASE}/v1/streams/{quote(SSRC, safe='')}",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    stream = json.load(resp)
print(f"Codec: {stream['codec']}, Packets: {stream['packets']}")
```

**Go:**

<!-- snippet: clients/go/get-stream/main.go#get-stream -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/streams/"+url.PathEscape(ssrc), nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/streams/%s: %s", ssrc, resp.Status)
}

var stream struct {
	Codec   string `json:"codec"` // empty when no codec was identified
	Packets int    `json:"packets"`
}
if err := json.NewDecoder(resp.Body).Decode(&stream); err != nil {
	return err
}
fmt.Printf("Codec: %s, Packets: %d\n", stream.Codec, stream.Packets)
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/get-stream.mjs#get-stream -->
```javascript
const resp = await fetch(`${base}/v1/streams/${encodeURIComponent(ssrc)}`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/streams/${ssrc}: ${resp.status} ${resp.statusText}`);
const stream = await resp.json();
console.log(`Codec: ${stream.codec}, Packets: ${stream.packets}`);
```

**Response:** full RTP stream JSON. It includes:

- codec, packet counts, jitter, loss, associated dialog,
- the same MOS figures `GET /v1/streams` carries:
  - `mos`, `r_factor`, `mos_grounded`, `mos_grounding`,
  - `mos_note` when the MOS needs care,
  - for AMR-WB, `mos_wideband`, `mos_wideband_context` or `mos_wideband_unavailable`.

Returns `400` for invalid SSRC format, `404` if not found.

---

### GET /v1/report

The whole-capture analysis: findings across every dialog and stream, orphaned
media, STUN and ICMP evidence, and what the retention caps shed.

`GET /v1/dialogs/{call_id}/report` answers for one call. This answers for the
capture.

- It is the only REST route that can.
- Orphaned media and shed
  retention belong to no single dialog.
- So every other route is blind to them.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/report | jq .
```

**Read `complete` before the findings.** It is `false` when the capture:

- lost packets,
- hit a retention cap, or
- held frames no decoder could read.

A findings list built from such a capture is a **floor, not a
total**. A reader who takes the list at face value concludes the capture is
clean when it is merely partial.

`dialogs_examined` and `streams_examined` are the denominators behind the
findings. `frames_read` is the count `/metrics` reports as
`sipnab_capture_packets_total`.

The body is the capture analysis itself, the object `--json-analyze` prints.
It opens with `schema_version`.

- The published contract is
  [`tests/schemas/capture_analysis.schema.json`](../tests/schemas/capture_analysis.schema.json),
  spliced into the OpenAPI document as `CaptureReport`.
- `filter` never appears
  here. This route analyzes every dialog in the store.

**Query parameter:**

| Name | Legal values | If omitted |
|---|---|---|
| `format` | `json`, or `yang-json` for the same analysis [RFC 7951](https://www.rfc-editor.org/rfc/rfc7951.html)-encoded against the YANG module `sipnab-diagnosis`. Anything else is a `400`. | `json` |

`?format=yang-json` answers `Content-Type: application/yang-data+json`. That is the
media type [RFC 8040](https://www.rfc-editor.org/rfc/rfc8040.html) registers for YANG data. The body validates against the
module `sipnab --print-yang-module` prints:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  'https://127.0.0.1:8080/v1/report?format=yang-json' > analysis.json
```

```bash
yanglint -t data sipnab-diagnosis@2026-12-28.yang analysis.json
```

It is the same analysis in a different encoding. The YANG section of
[Output formats](output-formats.md) lists every difference.

This is not a
RESTCONF server. The route, the guard and the bearer token are the ones every
other route uses.

The MCP `get_capture_report` tool answers the same question, with the same
`format` spellings.

- So do `sipnab --analyze`, `--json-analyze` and
  `--yang-analyze` on the command line.
- `--report` does not. It is the tabular
  per-dialog summary and ranks nothing.

---

### GET /v1/runtime

What sipnab is doing, and what it is costing the host it runs on.

sipnab exports 69 Prometheus metrics. The listener that serves them is off
by default.

- This endpoint answers the same questions without that listener.
- It also reports:
  - sipnab's own resource use,
  - its share of the machine.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/runtime | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "process": {
    "rss_bytes": 34471936,
    "virtual_bytes": 1276837888,
    "threads": 2,
    "open_fds": 12,
    "cpu_seconds": 0.01
  },
  "host": {
    "memory_total_bytes": 131881889792,
    "memory_available_bytes": 121499242496,
    "cpus": 14,
    "basis": "host"
  },
  "impact": {
    "memory_pct": 0.026,
    "significant": false,
    "note": "sipnab holds 0.0% of the host memory total; the threshold for load-bearing is 10.0%"
  },
  "interfaces": [],
  "dialogs": { "used": 2, "capacity": 100000, "pct": 0.002 },
  "streams": { "used": 2, "capacity": 10000, "pct": 0.02 },
  "capture_sources": { "used": 1, "capacity": 65536, "pct": 0.0015 },
  "capture_sources_refused_total": 0,
  "capture_packets_total": 852,
  "capture_queue_depth_packets": 0,
  "capture_backpressure_blocks_total": 0,
  "uptime_seconds": 41,
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

On a `--hep-send` run the envelope also carries `hep_export`. It shows what the exporter
delivered, replayed, dropped and failed:

```json
"hep_export": {
  "transport": "tcp",
  "packets_sent": 18204,
  "failures": { "connect": 3, "tls_handshake": 0, "write": 0 },
  "reconnects": 1,
  "queued": 18210,
  "replayed": 212,
  "dropped": { "queue_full": 0, "stopped": 0, "unsent_at_exit": 0 },
  "queue_depth": 6,
  "delivery": "written to the connection: a write that fails is counted, the packet stays queued, and the sender dials again with backoff"
}
```

Every failure kind and every drop reason appears, zeros included.

- A failure is one failed delivery attempt. The packet stays queued and the
  sender tries it again, so losses are the `dropped` counts.
- `connect` is a collector that
  refused, or that the sender could not reach within `--hep-send-timeout`.
- `tls_handshake` is
  a collector whose certificate the sender does not accept.
- `write` is a packet
  an established connection refused.
- `queued` always equals `packets_sent` plus every `dropped` count plus
  `queue_depth`.

See [When the `--hep-send` collector goes
away](cli-reference.md#when-the---hep-send-collector-goes-away), and [When the
collector goes away](hep.md#when-the-collector-goes-away) for the counts a
collector restart left.

**Over UDP, `packets_sent` means handed to
the kernel.** A collector that is down produces no failure at all. `delivery` says
this in words. The key is absent on a run that exports nothing.

**An absent field means "not readable here", never zero.**

- Every value under
  `process` and `host` is optional because the sources are platform-specific.
- A field reported as `0` on a platform where it was never read is worse than one
  that says it does not know.

**`host.basis` names the denominator.**

- Inside a container, the real limits are
  the control group's limits rather than the machine's.
- So the basis reads
  `cgroup` and the totals
  come from `memory.max`.
- A percentage computed against the wrong total is worse
  than no percentage, because a reader believes it.

**`impact.significant` says whether sipnab's memory use is large enough to
affect the host.** It is `true` when sipnab holds at least the threshold share
of host memory. `note` states the share and the threshold.

**`interfaces` reads the interface, not the capture handle.**

- sipnab's own
  counters (`ps_recv`, `ps_drop`, `ps_ifdrop`) describe what reached sipnab.
- These describe what reached the NIC.
- The pair is what separates the two
  remedies:
  - `ps_ifdrop` climbing alongside `rx_missed_errors` is hardware that
    cannot keep up. The fix is ring size, coalescing or RSS.
  - `ps_drop` climbing
    alone is sipnab's read loop falling behind. The fix is `--buffer` or a
    tighter filter.
- The handle counter on its own cannot tell you which.

**The capture-queue fields say something only on a live capture.** On a run
that reads a file, `capture_queue_depth_packets` and
`capture_backpressure_blocks_total` appear as `0`. That is not a measurement of
a capture.

**Occupancy, not just counts.** `dialogs.used` alone is a number. Beside
`capacity` it is a decision. An operator who cannot see occupancy learns about
eviction by noticing that calls have gone missing.

**Rates are opt-in, because measuring one costs a wait.** Every counter above
is cumulative. "1,284,301 messages" answers a different question from "312
messages/second, of which 190 are OPTIONS". Add `?sample_seconds=N` to read the
counters twice across an `N`-second window:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/runtime?sample_seconds=5" | jq .rates
```

```json
{
  "window_seconds": 5,
  "packets_per_second": 412.6,
  "calls_per_second": 3.4,
  "calls_per_second_by_method": [
    ["OPTIONS", 2.8],
    ["INVITE", 0.6]
  ]
}
```

`calls_per_second_by_method` separates INVITE from OPTIONS, so keepalive
traffic does not hide the call rate.

`window_seconds` is the window sipnab **applied**, not the one you asked for.

- The request waits out the window before answering.
- So sipnab narrows a window
  longer than this route can answer inside its request timeout.
- `window_seconds` tells you that happened.

sipnab rejects `sample_seconds=0`
rather than answering it.

- An empty window returns zero deltas.
- Zero deltas
  is exactly what a healthy quiet capture looks like.

The MCP tool `runtime_stats` returns the same envelope, with the same refusal
and the same clamp.

### GET /v1/hep/senders

This route shows:

- who is feeding this run's HEP listener,
- who went silent,
- who it is turning away.

It exists only in a build with the `hep` feature. It needs a full-scope token.
Sender addresses describe your estate, so a `metrics` token gets `401`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/hep/senders | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "listening": true,
  "trust": "shared_secret_plain",
  "silence_threshold_seconds": 30,
  "packets_received": 1843,
  "packets_admitted": 1829,
  "packets_refused": 14,
  "refused_by_reason": {
    "allowlist": 0, "auth_missing": 0, "auth_mismatch": 14, "event_sender_not_listed": 0,
    "hmac_bad_format": 0,
    "hmac_bad_mac": 0, "hmac_replay": 0, "hmac_timestamp_out_of_window": 0,
    "hmac_unsupported_version": 0, "malformed": 0, "peer_tracking_full": 0,
    "rate_limit_global": 0, "rate_limit_per_peer": 0
  },
  "senders_tracked": 2,
  "senders_limit": 4096,
  "senders_silent": 1,
  "untracked_packets": 0,
  "senders": [
    {
      "source": "hep:7@192.0.2.7", "capture_id": 7, "peer": "192.0.2.7",
      "identity": "claimed_by_sender", "trust": "shared_secret_plain",
      "packets": 1604, "first_seen": "2026-09-21T12:00:00.412Z",
      "last_seen": "2026-09-21T12:14:59.880Z", "idle_seconds": 0, "silent": false
    },
    {
      "source": "hep:9@192.0.2.9", "capture_id": 9, "peer": "192.0.2.9",
      "identity": "claimed_by_sender", "trust": "shared_secret_plain",
      "packets": 225, "first_seen": "2026-09-21T12:00:01.020Z",
      "last_seen": "2026-09-21T12:09:12.334Z", "idle_seconds": 348, "silent": true
    }
  ],
  "refused_sources_tracked": 1,
  "refused_sources_limit": 256,
  "refused_sources_evicted": 0,
  "refused_sources": [
    {
      "peer": "203.0.113.66", "packets": 14, "by_reason": { "auth_mismatch": 14 },
      "first_seen": "2026-09-21T12:03:40.101Z", "last_seen": "2026-09-21T12:14:58.007Z"
    }
  ]
}
```

**A sender is the capture id it claims and the address it sent from.**

- Two proxies that both leave `--hep-id` at its default of 1 are still two rows.
- One host running two sipnab agents with different ids is two rows too.
- `source` is the same `hep:<capture-id>@<peer>` string every frame pointer from that
  sender carries. So a row and a pointer name one sender the same way.

**`identity` is always `claimed_by_sender`.**

- One shared secret serves the
  whole listener.
- sipnab asks no sender for a client certificate.
- So any sender holding the secret can claim any capture id.
- The roster reports what senders say about
  themselves, and says so.

**`silent`, never "down".** A sender is silent once it has sent nothing sipnab
admitted for `silence_threshold_seconds` (`--hep-silence-warn`).

- A PBX with no
  calls at night may legitimately send nothing.
- So the word describes what
  sipnab saw, not what happened to the sender.
- Only admitted packets count. A
  sender whose packets now fail authentication goes silent. It shows up under
  `refused_sources` instead.

**The refused-source table keys on address alone.** A refused packet proved
nothing, including the capture id it claimed.

- The table holds the 256 addresses
  refused most recently and evicts the oldest.
- So a spoofed flood rotates it
  rather than freezing it.
- `refused_by_reason` counts every refusal, and nothing
  evicts it.

**Both lists have bounds, and the totals beside them do not.**

- The sender
  table holds `senders_limit` senders (`[limits] max_tracked_peers`).
- A sender arriving after it fills still reaches the capture and counts in
  `untracked_packets`. But it gets no row.
- The table refuses new entries rather than
  recycling old ones, because it also numbers each sender's frames.
- `?limit=N` caps the rows each list returns without changing any total.

**No listener, no roster.** A run without `-L` answers `listening: false`, zero
counts and a `note`. It never answers with an empty roster that would read as "nobody is
sending".

The MCP tool `hep_senders` returns the same fields and values for the same
roster, with its keys in alphabetical order and `source_exhausted` and
`source_stopped_early` added.
`--hep-senders` prints it at the end of a headless run ([See who feeds the
listener](hep.md#see-who-feeds-the-listener)). Prometheus carries only
the aggregate counts, with no per-sender label. See
[Metrics](prometheus-metrics.md).

### GET /v1/th-mappings

The OpenSIPS topology-hiding mappings sipnab holds, one row per mapping, from
the `E_SIPNAB_TH_MAP` events the HEP listener accepted. Use it to find why one
call through `topology_hiding("C")` did not join its caller leg.

It exists only in a build with the `hep` feature, where the events can arrive.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/th-mappings?call_id=DLGCH_fl0RBn4kMSMPFR0PPjk8NmETCgM-" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "call_id": "DLGCH_fl0RBn4kMSMPFR0PPjk8NmETCgM-",
  "state": null,
  "mappings": [
    {
      "caller_call_id": "1-th-map@example.com",
      "callee_call_id": "DLGCH_fl0RBn4kMSMPFR0PPjk8NmETCgM-",
      "state": "joined",
      "caller_captured": true,
      "callee_captured": true
    }
  ],
  "total_matched": 1,
  "counts": {
    "accepted": 3, "duplicate": 0, "conflict": 0, "malformed": 0,
    "refused_full": 0, "expired": 0, "held": 3, "pending": 0
  },
  "th_callid": {
    "decoded": 0, "no_secret": 0, "undecodable": 0, "unmatched": 0,
    "mapped": 3, "conflict": 0, "undecoded_with_peer": 0
  },
  "capture_identity": {
    "node": "capture-01",
    "instance": "1f4a17c8e2b91d40-1",
    "dialog_generation": 6,
    "stream_generation": 0
  }
}
```

| Parameter | Meaning |
|-----------|---------|
| `call_id` | Only the mapping that names this Call-ID, on either side |
| `state` | Only mappings in this state: `conflict`, `pending` or `joined`. Any other word answers `400` |
| `limit` | The most rows to return, at most `--api-max-rows`. `total_matched` counts every match |

`state` is one of three values:

- `joined`: sipnab captured both legs, and the mapping joins them.
- `pending`: a leg is not captured yet. `caller_captured` and
  `callee_captured` say which one is missing.
- `conflict`: another event named one of its Call-IDs with a different
  partner, so this mapping joins nothing.

Rows come in that order of interest: conflicts first, then pending, then
joined, each by caller-side Call-ID.

**Why a call did not join.** Ask with the call's Call-ID, either leg:

- No row: no `E_SIPNAB_TH_MAP` event named it.
- `pending`: the event arrived, and the SIP of the leg marked `false` was not
  captured.
- `conflict`: two events disagree about it.

`counts` is the object `/v1/stats` returns as `th_mappings`, and `th_callid` is
the object it returns as `th_callid`. The MCP tool `th_mappings` returns the
same fields and values, and `--th-mappings` prints them at the end of a
headless run. [Find why a call through topology hiding did not
join](#find-why-a-call-through-topology-hiding-did-not-join) walks through
using it.

### Find why a call through topology hiding did not join

OpenSIPS `topology_hiding("C")` gives the callee's leg a Call-ID that shares
nothing with the caller's. When OpenSIPS sends sipnab an `E_SIPNAB_TH_MAP`
event per call, sipnab joins the two legs. When one call shows up as two
unrelated dialogs, this finds out which part did not arrive.

**Prerequisites.**

- OpenSIPS: the `event_datagram` module, the `subscribe_event` line and the
  `raise_event` lines in
  [Have OpenSIPS send the mapping](opensips-sipnab.md#have-opensips-send-the-mapping).
  Nothing else changes on OpenSIPS.
- sipnab: a build with the `hep` feature, which the release packages carry,
  listening for HEP with `--hep-listen`, with OpenSIPS's address in
  `--hep-allow`. sipnab refuses every event from a sender `--hep-allow` does
  not list.
- REST: `--api` and a key. For a run with no server, `--th-mappings` prints the
  same listing when the run ends.

**Steps.** On a running instance, read the counts, then ask about the call by
either of its Call-IDs:

```bash
# Run all of these, in order.
curl --cacert tls/ca.pem -s -H "Authorization: Bearer s3cret" https://127.0.0.1:8092/v1/stats | jq '{th_mappings, th_callid}'
curl --cacert tls/ca.pem -s -H "Authorization: Bearer s3cret" "https://127.0.0.1:8092/v1/th-mappings?call_id=DLGCH_fl0RBn4kMSMPFR0PPjk8NmETCgM-" | jq '.mappings'
```

This example's listener ran
`sipnab -N -L 127.0.0.1:9063 --hep-allow 127.0.0.1/32 --api 127.0.0.1:8092 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem --api-key s3cret`.
It received the three calls of the OpenSIPS 4.0.2 capture in
[`tests/fixtures/th-mapping/opensips-4.0-events.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/th-mapping/opensips-4.0-events.pcap), SIP over HEP and one
event each.

**Verify.** Every event joined a call when `accepted` equals `held`,
`pending` is 0 and the hidden legs are all `mapped`:

```json
{
  "th_mappings": {
    "accepted": 3,
    "conflict": 0,
    "duplicate": 0,
    "expired": 0,
    "held": 3,
    "malformed": 0,
    "pending": 0,
    "refused_full": 0
  },
  "th_callid": {
    "conflict": 0,
    "decoded": 0,
    "mapped": 3,
    "no_secret": 0,
    "undecodable": 0,
    "undecoded_with_peer": 0,
    "unmatched": 0
  }
}
```

The call asked about is one row, `joined`, with both legs captured:

```json
[
  {
    "caller_call_id": "1-th-map@example.com",
    "callee_call_id": "DLGCH_fl0RBn4kMSMPFR0PPjk8NmETCgM-",
    "state": "joined",
    "caller_captured": true,
    "callee_captured": true
  }
]
```

A headless run prints the whole table at its end with `--th-mappings`. This
run (`sipnab -N -L 127.0.0.1:9063 --hep-allow 127.0.0.1/32 --duration 10
--th-mappings --no-cli-print`) received the same three calls, then an event
pairing call 1's caller with call 2's callee, and an event for a call whose
SIP never arrived:

```text
Topology-hiding mappings: 4 mappings held, 1 pending; events: 4 accepted, 0 duplicate, 1 conflicting, 0 malformed, 0 refused (table full); 0 expired
Hidden legs held: 0 decoded, 0 no_secret, 0 undecodable, 0 unmatched, 1 mapped, 2 conflict
Caller Call-ID        Callee Call-ID                      State     Caller captured  Callee captured
----------------------------------------------------------------------------------------------------
1-th-map@example.com  DLGCH_fl0RBn4kMSMPFR0PPjk8NmETCgM-  conflict  yes              yes
2-th-map@example.com  DLGCH_fV0RBn4kMSMPFR0PPjk8NmETCgM-  conflict  yes              yes
4-th-map@example.com  DLGCH_never-captured                pending   no               no
3-th-map@example.com  DLGCH_fF0RBn4kMSMPFR0PPjk8NmETCgM-  joined    yes              yes
```

**Troubleshoot.**

- **No row for the call's Call-ID.** No event named it. Check that OpenSIPS
  raises `E_SIPNAB_TH_MAP` after `topology_hiding("C")`. Then read
  `refused_by_reason` on `/v1/hep/senders`: `event_sender_not_listed` means
  the run has no `--hep-allow` at all, and `allowlist` means OpenSIPS's
  address is not in it.
- **`pending`, with a leg marked `false` (`no` in the table).** The event
  arrived and the SIP of that leg did not. With `--hep-listen` and `-d`
  together and no filter of your own, the interface takes media only. See
  [Have OpenSIPS send the mapping](opensips-sipnab.md#have-opensips-send-the-mapping).
- **`conflict`.** Two events named one of the Call-IDs with different
  partners, so neither joins. Rows 1 and 2 above are one such pair. Check for
  two OpenSIPS instances sharing a Call-ID space, or a script that raises the
  event with the wrong variables.
- **`malformed` grows in the counts.** A datagram reached the listener from a
  listed sender and was not a valid event. Compare the script's
  `raise_event` lines with the guide's.
- **`undecodable` or `unmatched` legs, with `undecoded_with_peer` above 0.**
  sipnab tried to join these legs by decoding, not by events, and it captured
  the caller leg. Check `[sip] th_callid_secret_file` and `th_callid_prefix`.

The MCP tool [`th_mappings`](mcp-tools-signaling.md#th_mappings) takes the same
`call_id` and `state`.

### GET /v1/capabilities

What this build can do and what the operator turned on. This is the machine contract a
program reads before it asks. With it, a refusal it could have predicted does not read
as a dead end.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/capabilities | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "version": "0.5.175",
  "features": ["api", "audio", "bpf", "hep", "mcp", "metrics", "native", "tls", "tui", "vcon"],
  "can_decrypt": true,
  "can_hep": true,
  "can_plugins": false,
  "runtime": {
    "api_allow_relay_query": false,
    "api_allow_vcon_fetch": false
  },
  "libpcap": {
    "banner": "libpcap version 1.10.5 (with TPACKET_V3)",
    "version": "1.10.5",
    "named_backends": []
  }
}
```

**`features` is the one canonical list.**

- It is the same set `--version` prints and
  the MCP `server_capabilities` tool returns.
- It names only features compiled into the running binary.
- A capability absent here is one this build cannot do.
  That is a different fact from one this run did not turn on.

**`runtime` names what the operator turned on.**

- Some routes answer
  `not_permitted` because `--api-allow-relay-query` was not passed. That is not a
  missing feature.
- A program that blurs the two retries something that can
  never work.
- `api_allow_relay_query` is off unless this run may transmit a relay
  query.
- `api_allow_vcon_fetch` is off unless
  [`GET /v1/vcon/fetch/:uuid`](#get-v1vconfetchuuid) can reach a store: the run
  has `--api-allow-vcon-fetch` and the config file sets `[vcon_fetch] url`.

**`libpcap` names the library this process captures through**, as the
library reports itself at runtime.

- A gnu build or a package reports the
  host's libpcap. The sample above is Debian 13's.
- A static musl build
  reports the 1.10.6 it carries.

`named_backends` lists the alternate capture
backends (`netmap`, `dpdk`, `dag`, `snf`) that the banner names. It is
`[]` when the banner names none. That is not proof the library has none:

- libpcap names netmap in
  its banner only from 1.10.6,
- and DPDK only in a DPDK-only build.

See [which
capture backends an artifact can
reach](install.md#which-capture-backends-an-artifact-can-reach).

The MCP tool `server_capabilities` returns the same feature set and the same
`libpcap` block. The second line of `sipnab --version` prints the same
library banner.

### GET /v1/inventory

What this sipnab process is, for managing many instances as one fleet:

- its build: version, git commit and tag, target and compiled features,
- SHA-256 of the binary it is running,
- its configuration, as digests only,
- its user id and privilege drop, its pid, start time and uptime,
- its capture interfaces' error and drop counters, its capture and HEP export
  counters, and the addresses its HEP listener receives from.

It needs a token with scope `inventory`, or `full`. [`sipnab fleet
inventory`](fleet.md) reads it from every instance in a hosts file.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_INVENTORY_TOKEN" https://127.0.0.1:8080/v1/inventory | jq .
```

**Response** (from a run on 2026-11-07 of a development build, with the config path replaced by `/etc/sipnab/sipnab.toml`):

```json
{
  "schema_version": 1,
  "node_name": "edge-a",
  "build": {
    "version": "0.5.236",
    "commit": "fd7d466e",
    "tag": "",
    "dirty": true,
    "target": "aarch64-unknown-linux-gnu",
    "features": ["api", "archive", "audio", "g729", "hep", "mcp", "mcp-http", "metrics",
                 "native", "opus", "plugins", "tls", "tui", "vcon"],
    "version_line": "0.5.236 (fd7d466e-dirty) features: native,tui,audio,tls,hep,api,mcp,mcp-http,metrics,plugins,vcon,opus,archive,g729"
  },
  "binary": {
    "sha256": "d7cd2b7e57691b680a0c3900126e879f6b02794ff70c782d8cc23f77859e8e1c",
    "error": null
  },
  "signature": {
    "state": "unverified",
    "note": "sipnab does not verify its own binary. Verify the release's tarball or package for this host with `gh attestation verify <file> --repo NormB/sipnab`, unpack it, and compare the sha256 of its sipnab with binary.sha256."
  },
  "config": {
    "recorded": true,
    "source": "/etc/sipnab/sipnab.toml",
    "shadowed": [],
    "file_sha256": "12e5dc4e70eeb51bfa8f7e9440729f6b7f2b13dbbd08fb72036354fa51ec8d1f",
    "parsed_sha256": "9ec63f74e071a2c56523346eee2825d304a5846f7b8a5f92ed3bf84d920b347d",
    "argv_sha256": "510ed8abe0fa7b84f96ef05251907a8f21e3fc32fd58bdfbdc8732101ec2b4d0",
    "effective_sha256": "3ce93dee1d32b2b158b095363280b4abbd4aca7071a488c640c60a1a59a76a04",
    "secret_files": [
      {
        "setting": "--api-signing-key-file",
        "inode": 6849705,
        "mtime": "2026-11-07T12:41:19.476148542Z",
        "error": null
      }
    ]
  },
  "privilege": { "uid": 1000, "root": false, "dropped_to": null },
  "process": { "pid": 637182, "started": "2026-11-07T12:53:23Z", "uptime_seconds": 3 },
  "interfaces": [],
  "counters": {
    "capture_packets_total": 7,
    "capture_sources_refused_total": 0,
    "capture_backpressure_blocks_total": 0,
    "hep_export_failures_total": null,
    "hep_export_dropped_total": null,
    "hep_export_queue_depth": null
  },
  "hep_listener": { "listening": false, "packets_refused": 0, "senders": [], "refused_sources": [] }
}
```

**No configuration value is in the answer.**

- `file_sha256` is SHA-256 of the config file's bytes as this run read them.
- `parsed_sha256` is SHA-256 of the configuration as sipnab parsed it, after
  `${NAME}` expansion, with every object's keys sorted. Two files that differ
  only in comments, whitespace, key order or an unknown key give one value.
- `argv_sha256` is SHA-256 of the command line, without the program path.
- `effective_sha256` is SHA-256 over `parsed_sha256` and `argv_sha256`. A flag
  overrides the file, so this is the digest to compare across instances.
  `sipnab fleet inventory` shows it as `CONFIG`.
- A secret in the file or on the command line changes a digest, and its value
  never appears. A secret held in a file the configuration names, such as
  `--api-signing-key-file`, reaches the digests by its path only.

**`config.secret_files` shows a rotated key without exposing it.** One entry per
secret or credential file this run named: signing keys, token and password
files, TLS keys and certificates, HEP and vCon credentials. Each has:

- `setting`: the flag that named the file, such as `--hep-auth-file`, also when
  the value came from its config key; `[section] key` for a key with no flag,
  such as `[sip] th_callid_secret_file`; and the rule's or service's name for a
  `[[vcon.rule]]` `sign_key` or a `[[vcon.enrich]]` `auth_file`.
- `inode` and `mtime`: the file's inode number and modification time (RFC 3339,
  UTC, nanoseconds), read when the run started, before any privilege drop. A
  new file renamed over the old one gives a new `inode`; a file rewritten in
  place gives a new `mtime`.
- `error`: why sipnab could not read the file, without its path; `inode` and
  `mtime` are then `null`.

The answer holds nothing derived from a file's contents: a hash of a
low-entropy secret, such as a password, would let an `inventory` token holder
test guesses offline. It holds no path either, as it holds no configuration
value. sipnab takes the stamp once, at start: a file rotated without a restart
shows the stamp of the file the run read. `--keylog` (it grows while the run reads it) and the
revocation lists (token ids, not secrets) are not listed.

**`signature.state` is always `unverified`.** A process cannot prove which
binary it is. [Check a binary against its release](fleet.md#check-a-binary-against-its-release)
shows how to compare `binary.sha256` with the program in a verified release
package.
sipnab reads `binary.sha256` from `/proc/self/exe` on Linux, so after an upgrade
replaces the file it still names the binary that is running.

**Every field is the process's own claim.** An attacker who controls a host
can report anything.

`hep_listener.senders` lists at most `MAX_HEP_PEERS` (256) senders, each with
the `last_seen` time of its latest admitted packet.
`hep_listener.refused_sources` lists at most `MAX_HEP_PEERS` addresses the
listener refused packets from, most refused first: `peer`, `packets`, the
count per refusal reason in `by_reason` (the names `GET /v1/hep/senders`
uses), and `last_seen`, when the latest refused packet arrived. A refused
address is never in `senders`. The counts cover the listener's whole run.

`config.recorded` is `false`, and every digest `null`, for a server that did not
record its configuration at start. The MCP tool `fleet_inventory` returns the
same fields and values.

### GET /v1/fleet/drill

The calls of a time window this instance still holds, for the
[drill-down of a fleet center](fleet.md#drill-into-a-call-the-center-does-not-hold).
New in 0.5.303.

It needs a token of scope `fleet-drill`, minted with this instance's own key,
and no other scope reaches it. An instance that checks no credentials answers
`403`.

| Parameter | Value |
|---|---|
| `from` | The window's start, an RFC 3339 time. Required. |
| `to` | The window's end, not included, at most a day after `from`. Required. |
| `call_id` | A Call-ID. Give `call_id`, `filter` or both. |
| `filter` | A [filter expression](filter-dsl.md) the dialogs must match. |
| `limit` | The most dialogs the answer lists, 1 to 100. Default 20. |

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_DRILL_TOKEN" \
  "https://127.0.0.1:8080/v1/fleet/drill?call_id=1-1966%4010.0.2.20&from=2016-11-26T14:52:00Z&to=2016-11-26T15:00:00Z" | jq .
```

**Response** (from a run on 2026-12-23 of a development build that read
[`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap). The page shows four of the fields of
`dialog`):

```json
{
  "schema_version": 1,
  "status": "answered",
  "holds": {
    "memory_since": "2016-11-26T14:52:59.666393Z"
  },
  "dialogs": [
    {
      "source": "memory",
      "call_id": "1-1966@10.0.2.20",
      "dialog": {
        "call_id": "1-1966@10.0.2.20",
        "state": "Completed",
        "method": "INVITE",
        "msg_count": 6
      }
    }
  ],
  "matched": 1,
  "complete": false,
  "incomplete": [
    "this member holds calls from 2016-11-26T14:52:59Z on; the window starts before it"
  ]
}
```

- `status` is `answered`, or `aged_out` when the instance found nothing and the
  window ends before anything it holds.
- `dialog` is the answer of `GET /v1/dialogs/:call_id` for that call. `source`
  is `memory`, or `capture_files` for a call read from the files
  `[fleet] drill_history` keeps.
- `complete` is `false` when something in the window can be missing, and
  `incomplete` says why.

### GET /v1/stats

Aggregate statistics across all dialogs and streams, including PDD percentiles.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/stats | jq .
```

**Python:**

<!-- snippet: clients/python/stats.py#stats -->
```python
req = Request(
    f"{BASE}/v1/stats",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    stats = json.load(resp)
d = stats["dialogs"]
print(f"Dialogs: {d['total']} total, {d['active']} active, {d['failed']} failed")
t = stats["timing"]
print(f"PDD: p50={t['pdd_p50_ms']}ms, p95={t['pdd_p95_ms']}ms")
```

**Go:**

<!-- snippet: clients/go/stats/main.go#stats -->
```go
req, err := http.NewRequest(http.MethodGet, baseURL+"/v1/stats", nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/stats: %s", resp.Status)
}

var stats struct {
	Dialogs struct {
		Total  int `json:"total"`
		Active int `json:"active"`
		Failed int `json:"failed"`
	} `json:"dialogs"`
}
if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
	return err
}
d := stats.Dialogs
fmt.Printf("Dialogs: %d total, %d active, %d failed\n", d.Total, d.Active, d.Failed)
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/stats.mjs#stats -->
```javascript
const resp = await fetch(`${base}/v1/stats`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/stats: ${resp.status} ${resp.statusText}`);
const stats = await resp.json();
const { dialogs, timing } = stats;
console.log(`Dialogs: ${dialogs.total} total, ${dialogs.active} active`);
console.log(`PDD p50: ${timing.pdd_p50_ms}ms, p95: ${timing.pdd_p95_ms}ms`);
```

**Response:**

```json
{
  "schema_version": 2,
  "dialogs": {
    "total": 1247,
    "active": 23,
    "in_call": 9,
    "completed": 1180,
    "failed": 32,
    "canceled": 12
  },
  "streams": {
    "total": 46,
    "orphaned": 3
  },
  "th_mappings": {
    "accepted": 0, "duplicate": 0, "conflict": 0, "malformed": 0,
    "refused_full": 0, "expired": 0, "held": 0, "pending": 0
  },
  "th_callid": {
    "conflict": 0, "decoded": 0, "mapped": 0, "no_secret": 0,
    "undecodable": 0, "undecoded_with_peer": 0, "unmatched": 0
  },
  "caveats": {
    "media_creating_commands": 0
  },
  "capture_identity": {
    "node": "capture01",
    "instance": "1f4a17c8e2b91d40-1",
    "dialog_generation": 412,
    "stream_generation": 96
  },
  "source": "live",
  "capture_name": "eth0",
  "uptime_sec": 3600,
  "source_exhausted": false,
  "writing_to": null,
  "unsaved": true,
  "unanalysed_sip_messages": 0,
  "unanalysed_busiest_ports": [],
  "unanalysed_websocket_messages": 0,
  "unanalysed_websocket_ports": [],
  "timing": {
    "pdd_p50_ms": 120,
    "pdd_p95_ms": 850,
    "pdd_p99_ms": 2100
  },
  "capture_quality": {
    "kernel_dropped_packets": 0,
    "interface_dropped_packets": 0,
    "unwritten_packets": 0,
    "invalid_timestamps": 0,
    "undecodable_frames": 0,
    "undecrypted_tls_records": 0,
    "snapped_frames": 0,
    "incomplete_ip_datagrams": 0,
    "unanswered_nat_requests": 0,
    "lapsed_turn_allocations": 0,
    "lapsed_turn_allocation_streams": 0,
    "ice_role_conflicts": 0,
    "degraded": false
  }
}
```

`caveats` is the other half of that question, and it reads the opposite way.
`capture_quality` counts what the capture **lost**. `caveats` counts what
sipnab **declined**.

| Key | What it counts |
|-----|----------------|
| `media_creating_commands` | rtpengine `subscribe`, `publish` and `start recording` commands seen and deliberately not attributed |
| `tls` | TLS decryption state — **absent** unless a decryptor ran |

Those commands create media for a call without being one of its two legs.
sipnab does not attribute that media to the call, so a two-party call keeps
two streams and its one-way-audio and asymmetry checks stay valid. A non-zero
`media_creating_commands` means such media existed and is not in the call's
streams.

**`media_creating_commands` is always present, and `0` is a real answer.**

#### `caveats.tls` — is decryption working?

Absent when nobody supplied keys. That is not a decryption failure.
Flattening it into a report of zeroes would make it look like one.

When a decryptor ran:

```json
"tls": {
  "keylog_entries": 4,
  "sessions_with_keys": 1,
  "app_data_records": 900,
  "decrypted_records": 895,
  "undecrypted_records": 5,
  "unread_records": 0,
  "late_recovered": 0,
  "late_evicted": 0,
  "read_nothing": false
}
```

`unread_records`, from 0.5.304, counts the records that did not open and
hold application data. The rest are handshake messages, which carry none.

**Read `unread_records` and `read_nothing`, not the arithmetic.**

- A TLS handshake carries records
  sipnab never loads keys for.
- So `app_data_records > decrypted_records` is not by
  itself a failure.
- Deriving a verdict from the two counts sends an operator
  after keys that already work.
- `read_nothing` is `true` only for the unambiguous
  case: application data arrived and none of it opened.

That case is the reason this block exists.

- A capture holding ciphertext nobody
  can open produces a dialog listing identical to one from a quiet network.
- Without this number, there is nothing on the page to tell them apart.

`late_recovered` and `late_evicted` stay separate. "We never had the
keys" and "we had them and had already discarded the ciphertext" are different
problems.

- A larger hold fixes the second.
- Supplying keys fixes the first.

The counts are cumulative for the process. sipnab publishes them as
decryption happens. So a client can read them mid-run. It does not need to wait for
the end-of-run summary the command line prints.

The MCP `capture_status` tool carries the same block under the same name, so
this endpoint and an agent never disagree about it.

### Which capture these counts came from

`capture_identity` pairs the capture's instance with both store generations.
Compare it across calls:

- **higher generation, same instance** — the capture grew
- **different instance** — something swapped the file. Every count you
  were holding describes a different capture.

It is the **same identity** the MCP `capture_status` tool stamps its answers
with, read from the same object.

- An agent and an HTTP client polling one
  process can therefore tell they are describing one capture.
- Both see a swap the moment it happens.

sipnab reads the instance and both generations at the same moment.

`null` when nobody told this server what capture it holds.

**These answers carry `capture_identity`:** `GET /v1/dialogs`,
`/v1/dialogs/{call_id}`, `/v1/dialogs/{call_id}/report`,
`/v1/dialogs/{call_id}/correlated`, `/v1/dialogs/{call_id}/tree`,
`/v1/dialogs/{call_id}/lint`, `/v1/dialogs/compare`, `/v1/dialogs/tail`,
`/v1/dialogs/rates`, `/v1/streams`, `/v1/streams/{id}`, `/v1/report`,
`/v1/stats`, `/v1/aggregate`, `/v1/timeline`, `/v1/talkers`, `/v1/endpoints`,
`/v1/runtime`, `/v1/security/findings` and `/v1/th-mappings`.
Each one carries the identity the MCP tool answering the same question
carries, read under the same locks as the answer. These answers do not carry it:

| Answer | Why |
|---|---|
| `/v1/report?format=yang-json` | RFC 7951 allows no member at the top of the document that its YANG module does not declare. Request `format=json` for the identity. |
| `/v1/dialogs/{call_id}/vcon` | The body is the vCon container itself. MCP `export_vcon` puts the identity on the envelope around its containers. |
| `/v1/hep/senders` | The MCP `hep_senders` tool does not carry it either: the answer is the HEP listener's sender roster, not the capture's contents. |
| `/v1/capabilities`, `/v1/captures/compare`, `/v1/vcon/spool`, `/v1/vcon/fetch/{uuid}`, `/v1/tfps/*`, `/v1/relay/*` | The answer is not about the loaded capture: it describes the build, two files on the file root, the spool, the vCon store, the TFPS peer, or the media relay. |
| `/v1/persistence`, `/v1/calls/live` | No MCP tool answers the same question. |
| `/health`, `/metrics`, the audio routes | They answer text or audio, not a JSON object. |

| Key | Meaning |
|-----|---------|
| `source` | `live`, `file`, or `unknown` |
| `capture_name` | interface name when live, file path when replaying |
| `uptime_sec` | seconds since capture began |
| `source_exhausted` | `true` once sipnab reaches the end of a file source |
| `writing_to` | path sipnab saves packets to, if any |
| `unsaved` | `true` only for a **live** capture with no output file — packets held in memory and nowhere else |

**`unknown` is a real answer, not a default.** sipnab reports `unknown`
rather than guess `live` or `file`.

Read `unsaved` before you stop a capture.

- A file replay is already
  on disk, so it is never unsaved.
- A live capture with an output file is safe to
  stop.

### Count the OpenSIPS topology-hiding mappings

`th_mappings` counts the OpenSIPS `E_SIPNAB_TH_MAP` events the HEP listener
accepted from a `--hep-allow` sender, and the mappings they hold. The MCP tool
`capture_status` returns the same object.

| Key | Meaning |
|-----|---------|
| `accepted` | events that added a mapping |
| `duplicate` | events that repeated a mapping already held |
| `conflict` | events refused because a Call-ID was already mapped to another partner; the held mapping stops joining |
| `malformed` | event datagrams that were not a valid event |
| `refused_full` | events refused because the table held `[sip] th_mapping_max` mappings |
| `expired` | mappings dropped after `[sip] th_mapping_ttl_secs` with neither leg in the store |
| `held` | mappings held now |
| `pending` | mappings held now whose two legs are not both captured |

See [Have OpenSIPS send the mapping](opensips-sipnab.md#have-opensips-send-the-mapping).
To list the mappings themselves, use [`GET /v1/th-mappings`](#get-v1th-mappings).

### Count the topology-hiding legs by status

`th_callid` counts the OpenSIPS topology-hiding legs the store holds now, by
the status each leg's `th_callid` reports on `/v1/dialogs/{call_id}/correlated`.
The MCP tool `capture_status` returns the same object.

| Key | Meaning |
|-----|---------|
| `decoded` | hidden legs whose Call-ID decoded to a captured caller leg with the same From tag |
| `no_secret` | hidden legs seen with no `[sip] th_callid_secret_file` configured |
| `undecodable` | hidden legs the configured secret or prefix does not decode |
| `unmatched` | hidden legs that decoded to no captured caller leg |
| `mapped` | hidden legs an `E_SIPNAB_TH_MAP` event joined |
| `conflict` | hidden legs whose mapping a conflicting event stopped |
| `undecoded_with_peer` | `undecodable` or `unmatched` legs whose From tag is on a captured caller leg: sipnab captured the caller side, so check the secret and the prefix |

### Find SIP that `--portrange` excluded

sipnab reads SIP only on the ports `--portrange` names (default `5060-5061`).
When it reads a file, it counts the SIP it skipped on other ports and names
those ports. `capture_quality` does not include this count: sipnab lost no packet, and
it recognized the bytes as SIP.

| Key | Meaning |
|-----|---------|
| `unanalysed_sip_messages` | plain SIP with both ports outside `--portrange` |
| `unanalysed_busiest_ports` | the top five ports carrying it, busiest first |
| `unanalysed_websocket_messages` | SIP-over-WebSocket ([RFC 7118](https://www.rfc-editor.org/rfc/rfc7118.html)) outside the WebSocket port set |
| `unanalysed_websocket_ports` | the top five ports carrying that |

To check a server, read the four keys from `/v1/stats`. This server replays
[`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap) with `--portrange 5070-5080`, a range
that excludes the capture's SIP port:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/stats \
  | jq '{dialogs: .dialogs.total, unanalysed_sip_messages, unanalysed_busiest_ports}'
```

```json
{
  "dialogs": 0,
  "unanalysed_sip_messages": 23,
  "unanalysed_busiest_ports": [
    {
      "messages": 23,
      "port": 5060
    }
  ]
}
```

`dialogs` is `0` because every SIP message was on port 5060. To analyze them,
restart sipnab with a range that covers the listed ports, for example
`--portrange 5060-5061`, or `--portrange 1-65535` for every port.

For SIP over WebSocket, widening `--portrange` does not help. Set
`--ws-portrange` to the ports `unanalysed_websocket_ports` lists. This is
common behind a reverse proxy that terminates WSS, and with Kamailio, OpenSIPS
and Janus, whose WebSocket ports are outside sipnab's default
80/443/8080/8443.

Both counts are `0` on a live capture. There, the port range becomes the BPF
filter, and the kernel drops other ports before sipnab sees them.

MCP `capture_status` carries all four under the same names.

`capture_quality` says how much of the wire the rest of the response draws
from. Read it before the counts, not after. With `degraded` true:

- every number
  above it is a floor rather than a total,
- the `timing` percentiles may rest
  on substituted clock readings.

The four counters stay apart because their remedies disagree:

- **`kernel_dropped_packets`** — the capture ring was full when the packet
  arrived. Raise `-B`/`--buffer`, narrow the BPF filter, or cut `--snaplen`.
- **`interface_dropped_packets`** — the NIC or its driver discarded the packet
  before libpcap saw it. Look at the NIC, the driver or the mirror. **A bigger
  buffer cannot recover these.**
- **`unwritten_packets`** — libpcap had the packet and the output does not. A stop
  left it behind, or sipnab could not write it to `-O`. It moves when the capture
  ends. See [Are you dropping packets?](tuning-capture.md#are-you-dropping-packets).
- **`invalid_timestamps`** — the pcap timestamp was unusable. So the packet
  carries the wall clock instead. Nothing went missing. But treat post-dial delay,
  jitter, MOS and duration for this run as unreliable.

`undecodable_frames` is a fourth channel. It is the only one that is about sipnab
rather than the host.

- Nothing dropped it and no byte is missing.
- The frames arrived intact and no decoder here could read them.
- So the analysis saw none of
  their contents.
- It is what separates *this capture holds no SIP* from *sipnab
  could not read this capture*. Both otherwise report `dialogs.total`
  as `0`.

Which link types, EtherTypes and IP protocols this covers appears in
`sipnab_capture_undecodable_frames_total{reason}` on `/metrics`. The
proportion is `sipnab_capture_undecoded_fraction`.

It is **not** part of `degraded`. ARP frames count as undecodable, and nearly
every Ethernet capture holds some.

`undecrypted_tls_records`, from 0.5.304, counts the TLS records that hold
application data and that no key opened.

- The SIP inside them is in no dialog and in no count.
- It is not part of `degraded` either, because a link that also carries HTTPS
  always has some.
- On `/metrics` it is `sipnab_capture_undecrypted_tls_records`.
- [Capture SIP over TLS](tls-capture.md) shows how to get the keys.

`snapped_frames` is a fifth channel. It is neither loss nor a decode failure.

- The frames arrived, and most of them decoded.
- What is missing is payload.
- That is exactly what a signaling-only capture sets out to discard.

It matters because
the `--snaplen` warnings fire once per run. They cannot say how MUCH of a capture
came in truncated.

- A run that decoded every packet and snapped 94% of them is
  not a clean capture.
- No other key here says so.
- Raise `--snaplen` when you
  need RTP payload, audio export, or a faithful `-O` re-emit.

`incomplete_ip_datagrams` counts IP datagrams whose first fragment arrived and
whose later fragments never did.

- A SIP message in such a datagram is missing from every view.
- The usual cause is a capture filter that tests ports: only the first
  fragment carries them.
- [Requests missing, replies present](troubleshooting.md#requests-missing-replies-present)
  gives the filter clause that fixes it.

The last four keys are the only ones in this block about the **network** rather
than about the capture. Those frames arrived perfectly. What each key
describes went wrong on the wire:

| Key | What it counts, and what to do about it |
|---|---|
| `unanswered_nat_requests` | STUN and TURN transactions that went out and never came back — the signal behind a one-way-audio complaint. An endpoint that cannot learn its reflexive address (the public `address:port` a NAT gives it, which STUN exists to discover) advertises its private address in SDP, and the far end then sends media somewhere the internet cannot route, while the signaling looks healthy. Silence rather than a refusal points at something in the path discarding UDP it does not recognize, most often a firewall, IPS or secure web gateway. A refusal counts as answered: the server was reachable and said no, which is a different fault |
| `lapsed_turn_allocations` | TURN allocations still carrying traffic past the lifetime the server last granted them, with no Refresh seen in between. The one fault here with no other symptom anywhere — the relay tears the allocation down the moment its lifetime lapses, the relayed media stops with it mid-call, and no SIP message says why. A deliberate release (a Refresh with `LIFETIME` 0) never counts, because the client asked for the teardown |
| `lapsed_turn_allocation_streams` | Media streams crossing an allocation that had already lapsed. The scale beside the key above, and the reason that key is worth paging on: an allocation that lapsed with nothing on it cost nobody a call, and one carrying four streams cut off four conversations mid-sentence |
| `ice_role_conflicts` | Candidate pairs where both ICE agents claimed the same role, or where one answered `487 Role Conflict` ([RFC 8445 section 7.3.1.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.1)). ICE resolves this itself, so a single conflict is not always fatal — which is why it belongs on a dashboard rather than only in an alert. Where no pair between the two ever won nomination, the conflict is a candidate cause of media that never started |

All four fall as well as rise.

- A late answer, a Refresh that arrives afterwards
  or a later nomination each removes one.
- So read them as current readings rather
  than as running totals.
- [Prometheus Metrics](prometheus-metrics.md) publishes
  the same four numbers as gauges for a scrape.

Neither `snapped_frames`, `incomplete_ip_datagrams` nor any of those four
counts toward `degraded`.
It stays a statement about packets this host lost.

`degraded` is `true` when any of the four is non-zero.

- `false` means nothing
  was *observed* to go wrong.
- It does not mean the capture provably saw every packet.
- Loss upstream of the capture point is invisible to
  all of them. Examples:
  - an oversubscribed SPAN port,
  - a tap mirroring one direction,
  - a filter that excluded the traffic.

---

### GET /v1/aggregate

How many dialogs, grouped by one dimension. This is the "how many, by what" question,
answered over the store rather than the model.

**Query parameters:**

- `by` (required) — the dimension: one of `state`, `response_code`, `method`,
  `from.user`, `to.user`, `ua`, `src.ip`, `dst.ip`, `rtp.codec`. A key outside
  that set is a `400`.
- `filter` (optional) — a DSL expression or named alias narrowing which
  dialogs the count includes, what `/v1/dialogs?filter=` accepts. A value that
  is neither is a `400`.
- `named` (optional) — the name of a `[filters]` entry or named alias, in
  place of `filter`, what `/v1/dialogs?named=` accepts.
- `top_n` (optional) — keep the largest N buckets. The rest fold into
  `other_count`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/aggregate?by=response_code" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "group_by": "response_code",
  "buckets": [
    { "value": "200", "count": 412 },
    { "value": "486", "count": 19 },
    { "value": "(none)", "count": 7 }
  ],
  "other_count": 0,
  "distinct_values": 3,
  "total_matched": 438,
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**One dimension at a time.** Narrow with `filter` rather than asking for a
second.

- The buckets are largest first.
- Value breaks ties, so the same store
  always gives the same answer.
- `other_count` carries everything past `top_n`.
  So the buckets plus it sum to `total_matched`.
- A `(none)` bucket counts the
  dialogs with no value for the dimension.
  - "How many carry no User-Agent" is a
    real question.
  - Dropping them would break the sum.

The MCP tool `aggregate_dialogs` answers from the same `GROUPABLE` dimensions and
the same bucketing rule (`dialog_group_value_raw`).

- It fences the sender-controlled
  values for a model.
- This route returns them raw for a program.

---

### GET /v1/timeline

How many calls opened over time, in fixed-width buckets. This is the volume series a
dashboard polls.

**Query parameters:**

- `bucket_seconds` (optional) — the interval width, default 60. Zero is a `400`.
  The dialogs may span at most `MAX_TIMELINE_BUCKETS` (100,000) intervals of
  the width. A span of more is a `422` whose `detail` names a width that fits.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/timeline?bucket_seconds=300" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "buckets": [
    { "start": "2026-09-15T12:00:00+00:00", "bucket_seconds": 300, "dialogs": 42 },
    { "start": "2026-09-15T12:05:00+00:00", "bucket_seconds": 300, "dialogs": 0 },
    { "start": "2026-09-15T12:10:00+00:00", "bucket_seconds": 300, "dialogs": 51 }
  ],
  "returned": 3,
  "bucket_seconds": 300,
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**Buckets align to the epoch, not to the first call.** So two captures line up
on the same boundaries.

- The series keeps every empty interval rather than
  discarding it.
- An empty bucket is exactly what an outage looks like.
- Discarding one would hide the gap.

The MCP tool `timeline` buckets the same way.

---

### GET /v1/dialogs/compare

Two calls side by side, with the fields that differ named for you. This is the same
comparison the MCP `compare_dialogs` tool answers.

**Query parameters:**

- `a` (required) — Call-ID of the first call. A Call-ID with no dialog is a `404`.
- `b` (required) — Call-ID of the second call. A Call-ID with no dialog is a `404`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/dialogs/compare?a=call-a@example.com&b=call-b@example.com" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "a": {
    "call_id": "call-a@example.com",
    "state": "InCall",
    "final_status_code": 200,
    "msg_count": 7,
    "methods": ["ACK", "BYE", "INVITE"],
    "hints": []
  },
  "b": {
    "call_id": "call-b@example.com",
    "state": "Failed",
    "final_status_code": 486,
    "msg_count": 3,
    "methods": ["INVITE"],
    "hints": ["the callee was busy"]
  },
  "differences": ["state", "final_status_code", "msg_count", "methods"],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**`differences` names the fields that moved.**

- It is a subset of `state`,
  `final_status_code`, `msg_count` and `methods`, in that order.
- It is empty when the
  two calls match on all four.
- A client that diffs the two itself sometimes
  reports a difference that is not there. So the route names them.
- `hints` rides
  along per side but stays out of the diff.

---

### GET /v1/dialogs/tail

The dialogs that changed since your last poll. This is cursor-based change tracking.

- It is the pattern a monitoring system reaches for.
- The `/v1/dialogs`
  offset pagination cannot express it.
- It is the same question the MCP `tail_dialogs` tool
  answers.

**Query parameters:**

- `since` (optional) — the previous response's `next_cursor`, passed back
  verbatim. The route returns only dialogs changed after it. Omit it on the
  first poll. A `v2:` cursor without a whole number, a cursor version this
  sipnab does not read, or a version-1 cursor whose timestamp half is not
  [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) is a `400`.
- `limit` (optional) — the most rows to return, clamped to the server's row cap.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/dialogs/tail" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "dialogs": [
    { "call_id": "a@example.com", "state": "InCall", "updated_at": "2026-09-15T12:00:03Z" }
  ],
  "returned": 1,
  "next_cursor": "v2:42",
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**The rows are the same summaries `/v1/dialogs` returns,** in the order they
changed.

- Pass `next_cursor` back as `since` on the next poll. Only later changes come
  back.
- `next_cursor` is `v2:<N>`, the number of the last change on the page. The
  store numbers every message it processes for a dialog, one above the last,
  so a dialog that changes after the cursor comes back even when its new
  message carries a timestamp older than every row the cursor saw.
- Each number belongs to one change of one dialog, so a page boundary neither
  repeats nor skips a row.
- A version-1 cursor, `<RFC 3339>|<Call-ID>`, from an earlier sipnab still
  works: it returns dialogs updated after that instant, and the page hands
  back a `v2:` cursor.
- `next_cursor` is null when nothing changed.

See [Follow changes with a tail cursor](output-formats.md#follow-changes-with-a-tail-cursor).

---

### GET /v1/dialogs/rates

Carrier metrics per group, grouped by one dimension:

- ASR, NER, ACD,
- post-dial-delay percentiles,
- MOS p10,
- a retransmit rate.

This is the scorecard a monitoring
system polls. `/v1/aggregate` bare counts cannot express it. These are the same figures
the MCP `group_dialogs` tool computes.

**Query parameters:**

- `by` (required) — the ONE dimension to group by: the fields `/v1/aggregate`
  counts by (`state`, `response_code`, `method`, `from.user`, `to.user`, `ua`,
  `src.ip`, `dst.ip`, `rtp.codec`) plus `to_domain`, `hour` and `next_hop`. A
  key outside that set is a `400`.
- `metrics` (optional) — a comma-separated subset of `count`, `asr`, `ner`,
  `acd`, `pdd_p50`, `pdd_p95`, `mos_p10`, `retransmit_rate`. Defaults to all. An
  unknown name is a `400`.
- `filter` (optional) — a DSL expression or named alias narrowing which
  dialogs the route groups, what `/v1/dialogs?filter=` accepts. A value that is
  neither is a `400`.
- `named` (optional) — the name of a `[filters]` entry or named alias, in
  place of `filter`, what `/v1/dialogs?named=` accepts.
- `top_n` (optional) — keep the largest N groups by dialog count. The rest fold
  into `other_count`. Clamped to the server's row cap.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/dialogs/rates?by=next_hop&metrics=asr,ner,acd" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "group_by": "next_hop",
  "metrics": ["acd", "asr", "ner"],
  "units": { "acd": "seconds", "asr": "percent", "ner": "percent" },
  "groups": [
    {
      "value": "203.0.113.9:5060",
      "count": 120,
      "metrics": { "asr": 71.67, "ner": 95.0, "acd": 182.4 },
      "not_grounded": {},
      "population": {
        "dialogs": 120, "seizures": 120, "answered": 86, "delivered": 114,
        "completed_calls": 86, "pdd_measured": 118, "mos_grounded_dialogs": 0,
        "retransmits": 4
      }
    }
  ],
  "other_count": 0,
  "distinct_values": 1,
  "total_matched": 120,
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**Every figure carries the population behind it.**

- A metric its
  population cannot support comes back null, with the reason in `not_grounded`.
  It does not come back as a zero.
- An ASR of zero over a group of registrations is not a
  failing trunk.
- Groups come back largest-first by dialog count.
- `other_count`
  carries everything past `top_n`. So the groups plus it account for
  `total_matched`.
- NER credits a far-end decline (a busy or an explicit reject)
  that ASR does not, per ITU-T E.425.

---

### GET /v1/talkers

The busiest participants, ranked largest first by `ip`, `ua` or `prefix` (the
dialed number's leading digits).

- This is the volume-and-abuse view a dashboard polls.
- No other route exposes it.
- It is the same ranking the MCP `top_talkers` tool
  answers.

**Query parameters:**

- `by` (required) — `ip`, `ua`, or `prefix`. A key outside that set is a `400`.
- `filter` (optional) — a DSL expression or named alias narrowing which
  dialogs count, what `/v1/dialogs?filter=` accepts. A value that is neither is
  a `400`.
- `named` (optional) — the name of a `[filters]` entry or named alias, in
  place of `filter`, what `/v1/dialogs?named=` accepts.
- `limit` (optional) — the most rows to return, clamped to the server's row cap.
- `prefix_digits` (optional) — leading digits that make one `prefix` bucket
  (default 4). Zero is a `400`. Ignored for every other `by`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/talkers?by=ip&limit=10" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "by": "ip",
  "talkers": [
    { "key": "203.0.113.9", "dialogs": 812, "messages": 4123, "invites": 812, "answered": 640, "failed": 121, "share_pct": 67.66 }
  ],
  "truncated": true,
  "distinct_talkers": 47,
  "total_matched": 1200,
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**A dialog counts for every participant that took part in it.**

- So `ip` and `ua`
  shares sum above 100%.
- `/v1/aggregate` answers the one-bucket-per-dialog
  question instead.
- Rows rank by dialogs, then messages, then the key. So one
  store always answers in the same order.
- `distinct_talkers` counts every talker.
  So a `limit`-bounded page never reads as the whole ranking.

The `ip` key is the
message SENDER. So a proxy does not top the ranking for calls it only forwarded.

A `ua` key is a banner a stranger typed. It comes back verbatim. So a program
that renders it treats it as untrusted text.

---

### GET /v1/filters

The [named filters](filter-dsl.md#named-filters) of this run: each
`[filters]` entry's name and its definition as the config file writes it.
The `named` parameter of `/v1/dialogs`, `/v1/aggregate`, `/v1/dialogs/rates`
and `/v1/talkers` takes one of these names, and a `filter` expression refers
to one as `@name`. The route takes no parameters and reads no dialog.

sipnab resolves the table when it starts. A name saved with `F2` in the
terminal UI of the same run joins the table at once, whether sipnab wrote it
to the config file or kept it for the session only, and the list, `named`
and `@name` take it from then on. An empty `filters` list means the run
defines none.
The MCP tool [`list_named_filters`](mcp-tools-signaling.md#list_named_filters)
returns the same answer.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "filters": [
    {
      "name": "lab-failed",
      "definition": "@lab-net AND state == 'Failed'"
    },
    {
      "name": "lab-net",
      "definition": "src.ip in_subnet '192.0.2.0/24'"
    }
  ]
}
```

### GET /v1/filters/validate

Compiles a filter expression the way every `filter` parameter compiles one,
with the same aliases, `@name` references and thresholds, and says whether it
compiled. It reads no dialog.

| Parameter | Meaning |
|-----------|---------|
| `expr` | The expression, percent-encoded. Required: without it the route answers `400` |

An expression that does not compile is still a `200`:

- `valid` is `false`.
- `error` holds the parser's message, the text a `filter` parameter's `400`
  carries after `filter: `.
- `position` is where the parser stopped: the 0-based character column in
  the expression with its leading and trailing whitespace removed, the
  number `error` prints after `at position`.

`position` is `null` when the expression compiled, when the parser names no
place (an empty expression, an undefined `@name`, a depth or size limit), and
when the error is inside the expansion of an alias or an `@name`, whose
columns are not columns of the text you sent. The MCP tool
[`validate_filter`](mcp-tools-signaling.md#validate_filter) reports the same
`position`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -G -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters/validate \
  --data-urlencode "expr=state == Failed AND response_code = 486" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "expr": "state == Failed AND response_code = 486",
  "valid": false,
  "error": "unexpected input at position 34: '='\n  state == Failed AND response_code = 486\n                                    ^\nvalid operators: ==, !=, <=, >=, <, >, =~ (regex), in_subnet (CIDR)\nsee docs/filter-dsl.md for fields, values, and diagnostic aliases",
  "position": 34
}
```

### Select dialogs with a named filter

Write a filter once in the config file and use it by name from a REST client
or an MCP agent, instead of sending the whole expression with every request.

**Prerequisites.**

- sipnab: a build with the `api` feature, which the release packages carry,
  started with `--api` and a key, and a config file with a
  [`[filters]`](config-reference.md#filters) table. sipnab reads the table
  when it starts; a change to the file takes effect at the next start.
- Nothing changes on any other system.

This example's `sipnab.toml`:

```toml
[filters]
lab-net    = "src.ip in_subnet '192.0.2.0/24'"
lab-failed = "@lab-net AND state == 'Failed'"
```

**Steps.**

1. Start sipnab with the config file. This example reads
   [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap):

   ```bash
   sipnab -N -I tests/pcap-samples/sip-problem-call.pcap --config sipnab.toml --api 127.0.0.1:8080 \
     --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem \
     --api-key "$SIPNAB_API_KEY" --no-cli-print --quiet
   ```

2. In a second shell, list the names, then select dialogs by one of them:

   ```bash
   # Run all of these, in order.
   curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters | jq -c '[.filters[].name]'
   curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/dialogs?named=lab-failed" | jq -c '{total, ids: [.dialogs[].call_id]}'
   ```

**Verify.** The list names both entries, and `named=lab-failed` selects the
two failed calls from `192.0.2.0/24`:

```text
["lab-failed","lab-net"]
{"total":2,"ids":["busy-3a2b1c@192.0.2.30","unavail-4e5f60@192.0.2.50"]}
```

`filter=%40lab-failed` (the expression `@lab-failed`) selects the same two
dialogs. The same `named` parameter works on `/v1/aggregate`,
`/v1/dialogs/rates` and `/v1/talkers`.

**Troubleshoot.**

- **`400` with `named: '@lab-busy' is not a defined filter`.** The config
  defines no entry of that name. The detail lists the names it does define:

  ```text
  named: '@lab-busy' is not a defined filter. Defined in [filters]: lab-failed, lab-net. Built-in aliases: problems, slow-setup, short-calls, one-way, nat-issues, codec-asym, ptime-asym, payload-asym, duration-asym, late-media
  ```

- **`400` with `` `filter` and `named` are alternatives ``.** The request
  gave both. Give one, or write the name into the expression:
  `filter=@lab-failed AND response_code == 486`.
- **`GET /v1/filters` lists nothing.** The run did not read the file: check
  the `--config` path, and that the table's heading reads `[filters]`.
- **sipnab does not start, naming a `[filters]` entry.** The table has a bad
  name, a reference to an undefined name, a loop or an expression that does
  not parse. [`[filters]`](config-reference.md#filters) lists what sipnab
  refuses.

### Check a filter expression before using it

Find out whether an expression compiles, and where it stops when it does not,
before using it on `/v1/dialogs` or in a dashboard.

**Prerequisites.** The ones for
[Select dialogs with a named filter](#select-dialogs-with-a-named-filter). Only
an expression that uses `@name` needs a `[filters]` table.

**Steps.** Send the expression with `curl -G --data-urlencode`, which encodes
its spaces, quotes and `=` signs:

```bash
# Run all of these, in order.
curl --cacert tls/ca.pem -s -G -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters/validate --data-urlencode "expr=@lab-failed AND response_code == 486" | jq -c '{valid, position}'
curl --cacert tls/ca.pem -s -G -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters/validate --data-urlencode "expr=state == Failed AND response_code = 486" | jq -c '{valid, position}'
```

**Verify.** The first expression compiles. The second stops at column 34,
the single `=`:

```text
{"valid":true,"position":null}
{"valid":false,"position":34}
```

**Troubleshoot.**

- **`400` with `expr: give the expression to validate`.** The request has no
  `expr` parameter.
- **`valid: false` and `position: null`.** The parser names no column: the
  expression is empty, it uses an `@name` nothing defines, it is past the
  depth or size limit, or the error is inside an alias or `@name` expansion.
  `error` says which.
- **The position differs from a byte offset.** It counts characters, not
  bytes, from 0, in the expression without its leading whitespace.

### GET /v1/endpoints

Everything one endpoint did, selected by `ip` **or** `user` (exactly one).
This is the
single-participant profile you reach for when a complaint names one phone or one
extension. It reports:

- dialog counts by method and state,
- INVITE outcomes with a failure
  rate,
- REGISTER state,
- the `User-Agent` and `Server` banners it sent,
- the signaling-stack fingerprint read off its request syntax,
- a private-`Contact` rewrite check,
- its RTP streams,
- a bounded page of its most recent dialogs.

These are the same facets the MCP `describe_endpoint` tool reports.

**Query parameters:**

- `ip` (one of `ip`/`user`) — the endpoint's IP address. An address that does
  not parse is a `400`.
- `user` (one of `ip`/`user`) — a SIP URI user part, e.g. `alice`. Matched
  case-sensitively, per [RFC 3261 section 19.1.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-19.1.4).
- `limit` (optional) — the most recent-dialog summaries to return, clamped to the
  server's row cap. The counts always describe every match, not this page.

Neither selector, or both, is a `400`. An endpoint is either an address or a URI
user part. One never implies the other.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/endpoints?ip=203.0.113.9&limit=10" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "endpoint_kind": "ip",
  "endpoint": "203.0.113.9",
  "dialogs": 42,
  "by_method": { "INVITE": 40, "REGISTER": 2 },
  "by_state": { "Completed": 38, "Failed": 4 },
  "messages_sent": 210,
  "messages_received": 198,
  "calls": {
    "invites": 40,
    "with_final_status": 38,
    "failed": 4,
    "failure_rate_pct": 10.53,
    "by_final_status": { "200": 34, "486": 3, "603": 1 }
  },
  "registration": {
    "applicable": true,
    "dialogs": 2,
    "succeeded": 2,
    "failed": 0,
    "auth_loops": 0,
    "problem_call_ids": []
  },
  "user_agents": [
    { "header": "User-Agent", "value": "Grandstream GXP2140 1.0.11.3", "count": 208 }
  ],
  "stack": { "branch_cookie": "z9hG4bK", "branch_shape": "other", "callid_has_host": true, "confidence": 0, "mixed": false, "requests_read": 208, "tag_shape": "hex" },
  "contact_rewrite": null,
  "streams": {
    "count": 38,
    "orphaned": 0,
    "packets": 152000,
    "lost_packets": 12,
    "max_jitter_ms": 4.7,
    "codecs": ["PCMU", "telephone-event"]
  },
  "recent_dialogs": [
    { "call_id": "a1b2@203.0.113.9", "method": "INVITE", "state": "Completed" }
  ],
  "truncated": true,
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**The counts cover every match. Only `recent_dialogs` is a page.**

- `truncated` is
  true when the endpoint's dialog total exceeds what that page carries.
- An `ip`
  selector reads a socket. So `messages_sent`/`messages_received` count what the
  address sent and received.
- A `user` selector names a party with no socket of its
  own.
  - So both are `0`.
  - Its streams are the ones linked to its dialogs.

Banner
values and codec tokens come back **raw**. These are the values a program keys on.
The MCP surface fences them. `contact_rewrite` is `null` unless the
endpoint sent a REGISTER.

**Security findings are not here.**

- The alert engine
  files them against a source address in a ring this route does not hold.
- So they are the separate `security_findings` capability.

---

### GET /v1/security/findings

What sipnab's own armed detectors recorded, newest first. The detectors are
`scanner`, `fraud`, `digest` and `reg_flood`.

- This is the poll a SOC dashboard makes.
- It is the same ring the MCP `security_findings` tool reads.

**Query parameters:**

- `kinds` (optional) — a comma-separated subset of `scanner`, `fraud`, `digest`,
  `reg_flood`.
  - Omitted returns every kind.
  - Any other name is a `400` naming the
    four.
  - A URL query cannot repeat a key into a list. So the kinds ride in one
    comma-separated value (`kinds=scanner,fraud`).
- `since` (optional) — an RFC 3339 timestamp. The route returns only findings
  recorded strictly after it. A malformed value is a `400`.
- `limit` (optional) — the most findings to return, clamped to the server's row
  cap. `total_matched` still counts every match.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/security/findings?kinds=scanner,fraud&limit=100" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "findings": [
    { "rule_name": "scanner", "src_ip": "203.0.113.9", "detail": "method=OPTIONS ua=sipvicious detection=scanner", "timestamp": "2026-09-16T12:00:00+00:00" }
  ],
  "returned": 1,
  "total_matched": 1,
  "truncated": false,
  "armed_kinds": ["scanner"],
  "detection_armed": true,
  "scanner_response": "not_answering",
  "observation_gaps": [],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**An empty `findings` list is two different states, and `detection_armed` tells
them apart.**

- When it is `false`, this run armed no detector. So nothing could
  have fired.
  - The response then carries a `note` saying exactly that.
  - A reader must NOT take an empty list for a clean bill of health.
- When it is
  `true`, an empty list means the armed detectors saw nothing to report.

Arm a
detector with `--kill-scanner`, `--fraud-detect`, `--digest-leak` or
`--reg-flood`.

**`scanner_response` says whether sipnab answers the scanners it detects.**
`scanner` in `armed_kinds` says only that sipnab detects scanners.

- `off`: scanner detection is not armed.
- `detect_only`: the run uses `--kill-scanner-detect-only`. sipnab detects
  scanners and never answers them.
- `not_answering`: sipnab detects scanners and does not answer them, because
  the run reads a capture file, runs the interactive TUI, or could not start
  its scanner-kill worker.
- `answering`: the scanner-kill worker is running and sends a SIP reply to
  each detected scanner.

**An armed detector can also say it could not see.** `observation_gaps` lists
what it cannot establish from this capture. It is per detector and narrowed by `kinds`.
Each entry is `{ rule_name, reason, seen, unestablished, detail }`.

- `reg_flood`
  files `reason: "no_answers"` when the capture holds REGISTERs and no final
  response to any of them.
- It files `reason: "unanswered"` when some credentialed
  REGISTERs drew no final response inside `--reg-flood-transaction-timeout`.
- An
  empty `findings` beside an entry here means "could not tell", not "clean".
- The entry names no source and never becomes a finding.
- The array is always present.
  It is empty when there is nothing to say.

`total_matched` counts every finding the filter admits across the
whole retained ring (bounded by `--findings-history`). So a `limit`-bounded page
is never mistaken for the whole history.

The `detail` line is a string the
detector built from observed traffic. Its `ua=` half is a banner a stranger
typed.

- It comes back **raw**, the value a program keys on.
- The MCP tool fences it.

---

### GET /v1/captures/compare

Diff two capture files by aggregate. Per dimension, it shows:

- how many dialogs fell in
  each bucket in each capture,
- how far that moved.

The route ranks the rows so "today is worse
than yesterday, and here is where" is the first row.

- This is the query a monitoring
  system polls.
- It is the same diff the MCP `compare_captures` tool answers.

**Query parameters:**

- `a` (required) — the baseline capture, a bare filename inside `--api-file-root`.
- `b` (required) — the capture held against it, a bare filename in the same
  root. A name that resolves to the same file as `a` is a `400`.
- A name with a separator, a `..`, an absolute prefix or a control character,
  or a symbolic link that resolves outside the root, is a `400`.
- `dimensions` (optional) — a comma-separated subset of the aggregate vocabulary
  (`state`, `response_code`, `method`, `from.user`, `to.user`, `ua`, `src.ip`,
  `dst.ip`, `rtp.codec`). Omitted takes `state` and `response_code`.
- `top_n` (optional) — rows per dimension, clamped to the server's row cap.
  Everything past it sums into an `(other)` bucket.

**Password-protected archives.** `a` or `b` may name a ZIP, encrypted or not.

- sipnab tries the passwords the operator configured at start-up first (see
  [Archives](cli-reference.md#archives)).
- A client may add one in the
  `Sipnab-Archive-Password` request header.
- sipnab uses it for that request
  only and never remembers it.

The rules for the header:

- **Only from this host, unless the operator allows more.**
  - sipnab accepts the header from a loopback client: a local tool or a TLS
    proxy on the same host.
  - A remote client gets `403`. That holds when sipnab serves HTTPS itself
    with `--api-tls-cert` too.
  - `--api-accept-archive-passwords` lets remote clients send it. Pass it only
    when TLS encrypts the connection, through `--api-tls-cert` or a TLS proxy
    in front, so the password does not cross the network in the clear.
- **Never in the URL.** A query parameter named like a password gets `400`,
  on every route.
  - The answer advises you to treat that password as exposed.
  - URLs land in proxy and access logs.
- **sipnab limits wrong passwords.**
  - After 5 wrong passwords for one archive
    within 15 minutes, that client gets `429` with `Retry-After` for that
    archive.
  - sipnab counts a client by a fingerprint of its bearer token. It uses
    its address when the client sends none.
  - sipnab logs each wrong password at `warn` with
    that fingerprint, the archive's name and the count.
  - The log never holds the password.
- **No surrounding spaces.** HTTP trims leading and trailing whitespace from
  a header value ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html)).
  - So a password that starts or ends with a space
    cannot travel in this header.
  - Configure it on the server instead.
- **No cache keeps a copy.** Some responses carry `Cache-Control:
  no-store`. These are every response to a request carrying the header, and every one that read a password-protected archive.
- **A locked archive answers `422`**, naming `encrypted_no_password` or
  `encrypted_wrong_password` per member. No response repeats the password or
  its length.

`printf` is a shell builtin, so the password never appears in a process list.
`curl -H @-` reads the header from stdin.

```bash
printf 'Sipnab-Archive-Password: %s\n' "$(pass show pcaps/lab)" | curl --cacert tls/ca.pem -s -H @- -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/captures/compare?a=evidence.zip&b=today.pcap" | jq .
```

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/captures/compare?a=yesterday.pcap&b=today.pcap&dimensions=response_code" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "a": { "filename": "yesterday.pcap", "packets": 41003, "dialogs": 812, "streams": 640, "dialogs_dropped": 0 },
  "b": { "filename": "today.pcap", "packets": 52110, "dialogs": 941, "streams": 733, "dialogs_dropped": 0 },
  "dimensions": [
    {
      "dimension": "response_code",
      "buckets": [
        { "value": "503", "a": 1, "b": 60, "delta": 59 },
        { "value": "200", "a": 700, "b": 690, "delta": -10 }
      ],
      "other": { "value": "(other)", "a": 111, "b": 191, "delta": 80 },
      "distinct_values": 7
    }
  ],
  "summary": "'yesterday.pcap' (812 dialogs) is the baseline; 'today.pcap' (941 dialogs) is held against it, so delta is b minus a. Neither is the capture this server holds."
}
```

**Buckets rank by how far they MOVED, not by how big they are.**

- The largest
  bucket is usually the one that changed least.
- So ranking by movement puts the
  answer first.
- A value present in one capture only reads as zero on the other
  side. "This appeared today" is the finding.
- `dialogs_dropped` above zero
  means that side hit the dialog ceiling. Its counts are a floor.

Bucket values
come back **raw**.

- A `ua` or `from.user` bucket is a banner a stranger typed.
- This route hands a program the value it keys on.
- The MCP tool fences
  those dimensions.

**This route reads files off disk, so it is opt-in.**

- Each name is a bare
  FILENAME, never a path.
- The route refuses a separator, a `..`, or a symlink
  that resolves out of the root.
- A dialog-free file that reported why it read
  nothing is a `422`. It is not a diff whose every bucket collapsed to zero.
- The route answers `503`
  until an operator starts the server with `--api-file-root <DIR>`.

---

### POST /v1/vcon/validate

Check a vCon container by the rules of the version its `vcon` member names.

- This is the producer-and-
  conserver boundary.
- There, a store that would refuse a container can warn whoever
  built it first, before it reaches the store.
- It is the one route that validates input
  a caller holds rather than reading the capture.

**curl:**

```bash
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" -H "Content-Type: application/json" \
  --data-binary @container.json https://127.0.0.1:8080/v1/vcon/validate | jq .
```

**Response:**

```json
{
  "schema_version": 3,
  "verdict": "invalid",
  "syntax": "0.4.0",
  "draft": "draft-ietf-vcon-vcon-core-04",
  "schema_id": "https://ietf.org/vcon/schemas/unsigned-vcon.json",
  "schema_path": "tests/schemas/vcon.schema.json",
  "errors": [
    { "instance_path": "", "keyword": "required", "detail": "missing required properties: uuid, created_at" }
  ],
  "notes": []
}
```

**`verdict` is `valid` or `invalid`.**

- `valid` is a clean pass.
- `invalid` carries every finding in `errors`.

The `vcon` member of the container picks the rules.

- sipnab checks `"0.4.0"` against the working group's
  draft-ietf-vcon-vcon-core-04 schema, vendored unchanged.
- sipnab checks `"0.5.0"`, which is what it writes, against the
  [draft-ietf-vcon-vcon-core-05 schema](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#appendix-C), vendored
  unchanged, and against rules of that draft a schema cannot state.
- sipnab checks a container with no `vcon` by the version its members are of.
  Checked as `0.5.0`, the missing `vcon` is a finding, `4.1.1-present`, as
  vcon-server 0.6.0 refuses such a container by default (its tenant setting
  `unversioned_vcons`). sipnab checks any other
  value as `0.5.0`, and the `vcon` member is a finding.
- `syntax`, `draft` and `schema_path` say which rules sipnab applied.
  `schema_id` is the same for both, because both schemas have one `$id`.
- `notes` holds what sipnab noticed that does not change the verdict.
- [Which draft checks a container](vcon.md#which-draft-checks-a-container)
  lists the rules, and what sipnab does not check.

The response is `schema_version` 3.

- Version 2 had no `syntax`, `draft` or `notes`, and checked every container
  against the core-04 schema.
- Version 1 also carried `deviations`, `explanations` and a
  `valid-except-documented-deviation` verdict.

The body must be the JSON object itself, not a string holding it. A non-object
is a `400`.

For a signed, encrypted or gzip format container, sipnab validates the unsigned
vCon inside.

- The body's `Content-Type` is `application/json`, `application/vcon`,
  `application/vcon+json` or, for the gzip format, `application/vcon+gzip`.
  Another is a `400`.
- sipnab opens it with the server's `--vcon-key`, `--vcon-signer-ca` and
  `--vcon-signer-sha256`: see
  [A signed, encrypted or compressed container](vcon.md#a-signed-encrypted-or-compressed-container).
- A container that does not open is a `422` with the reason: a signature that
  does not verify, a signer the checks refuse.
- For an encrypted container with no `--vcon-key`, the report judges the layout of
  section 6.3 of draft-ietf-vcon-vcon-core-05, with the note `6.3-not-decrypted`.
- A signature that names its chain by `x5u` alone, with no `--vcon-x5u-ca`,
  leaves the vCon read and checked, with the note `6.2-not-verified`.
- A body sent as `application/vcon+gzip` that is not gzip is a `400`, on this
  route and on `POST /v1/vcon/analyze`.
- [Which draft checks a container](vcon.md#which-draft-checks-a-container) lists
  every rule and note.

A container whose `critical` lists an extension sipnab does not support is a `422` naming each one.

- sipnab supports `sip-signaling` and `CC`.
- [Section 4.1.4 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.4) forbids operating on such a container.

The MCP tool `validate_vcon` runs the same validation.

---

### POST /v1/vcon/analyze

Rebuild the SIP messages a stored vCon container holds and analyze them, apart
from the capture this server holds. The answer carries:

- per dialog:
  - the `--json-dialogs` object,
  - the signaling diagnosis,
  - the message ladder,
- the capture analysis.

It reads no store and writes none. The body is the container, in any form
`POST /v1/vcon/validate` takes: sipnab opens a signed, encrypted or gzip
format container first, and one that does not open answers
`verdict: unreadable` with the reason. A gzip format container:

```bash
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" -H "Content-Type: application/vcon+gzip" \
  --data-binary @call.vcon.json.gz 'https://127.0.0.1:8080/v1/vcon/analyze' | jq -c '{verdict, call_id: .dialogs[0].call_id}'
```

```json
{"verdict":"analyzed","call_id":"1-1966@10.0.2.20"}
```

- `limit` (default 50, ceiling
  `--api-max-rows`) bounds the dialogs returned.
- `total_dialogs` counts them all.

**curl**: the container is the one `--export-vcon 1-1966@10.0.2.20 --node-name tap-a` writes from
[`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap). The filter keeps the summary
fields. The output is from sipnab 0.5.299. sipnab derives the `uuid` from the
capture's absolute path among other inputs, so a container exported from
another checkout carries another one:

```bash
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" -H "Content-Type: application/json" \
  --data-binary @call.vcon.json "https://127.0.0.1:8080/v1/vcon/analyze?limit=10" \
  | jq '{verdict, uuid, messages_rebuilt, total_dialogs, truncated, schema_findings, not_recomputed, first_finding: .analysis.findings[0].kind, ladder: [.dialogs[0].ladder[].label]}'
```

**Response:**

```json
{
  "verdict": "analyzed",
  "uuid": "0158a120-0392-89c0-8efc-cc671cecf5f2",
  "messages_rebuilt": 6,
  "total_dialogs": 1,
  "truncated": false,
  "schema_findings": [],
  "not_recomputed": [
    "media: a vCon carries no RTP, so no stream, MOS, jitter or loss was computed from it",
    "the producer's analysis holds 1 media_quality row(s), its own numbers, not recomputed",
    "request-URI: not stored for 3 request(s), which carry sip:request-uri-not-stored.invalid",
    "header order: the trace keys headers by name, so their order across names is the container's, not the wire's, and headers the producer did not store (credential headers, when sipnab produced it) are absent"
  ],
  "first_finding": "rebuilt_from_vcon",
  "ladder": [
    "INVITE (SDP)",
    "100 Trying",
    "200 OK (SDP)",
    "ACK",
    "BYE",
    "200 OK"
  ]
}
```

**`verdict` is `analyzed` or `unreadable`.**

- `unreadable` means the container
  stores no SIP message sipnab can rebuild, or is not a vCon at all. `reason`
  says which.
- `schema_findings` lists every place the container disagrees with
  the schema, in the shape `POST /v1/vcon/validate` uses.
  - It appears beside either verdict.
  - A finding never stops the analysis.

A container that went through vcon.store,
with `extensions` as an object, still gets an analysis. The section
[A container the schema refuses is still read](vcon.md#a-container-the-schema-refuses-is-still-read)
writes `store-shape.vcon.json`:

```bash
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" -H "Content-Type: application/json" \
  --data-binary @store-shape.vcon.json "https://127.0.0.1:8080/v1/vcon/analyze" \
  | jq '{verdict, total_dialogs, schema_findings}'
```

```json
{
  "verdict": "analyzed",
  "total_dialogs": 1,
  "schema_findings": [
    {
      "instance_path": "/extensions",
      "keyword": "type",
      "detail": "expected type \"array\", found object"
    }
  ]
}
```

`not_recomputed` lists what a container cannot reproduce.

- A vCon stores no RTP. So sipnab computes no media statistic.
- `stored_media_quality` carries the producer's own numbers verbatim.
- The analysis opens with a
  `rebuilt_from_vcon` finding.

The body must be the JSON object itself, not a string holding it. A non-object
is a `400`. A container whose `critical` lists an extension sipnab does not
support answers `verdict: unreadable`, with a reason naming each one.

The MCP tool [`analyze_vcon`](mcp-tools-vcon.md#analyze_vcon) runs the
same analysis and answers with the same body. Its section describes every
field.

---

### GET /v1/vcon/spool

The state of the vCon export spool this run writes into. It shows:

- containers pending, delivered and failed,
- for each failed container, the `<name>.error.json`
  record the forwarder wrote beside it. That record holds the store's status and the start of
  its answer.

It reads the directory `--export-vcon-dir` names. It also reads the
forwarder's default `delivered/` and `failed/` directories beside it. A run
started without `--export-vcon-dir` answers `503` naming the flag.

The answer is a snapshot of files on disk, taken when `as_of` says.

- The forwarder (`sipnab --vcon-forward`) is a separate process. It may move a file a
  moment later.
- This route sends, fetches, moves and deletes nothing.
- The MCP
  tool `vcon_spool_status` and `sipnab --vcon-spool-status` give the same
  answer.
- The MCP tool also fences the store's answer as
  untrusted text and cuts it to `--mcp-max-body-bytes`.
- This route returns it as
  the forwarder kept it.

Paging:

- `?limit=` bounds the list of failed records (default 50, ceiling
  `--api-max-rows`).
- `?cursor=` takes the previous answer's `next_cursor`.
- The three counts always describe the whole spool.

A run with several [export rules](vcon.md#write-calls-by-rule) writes one
spool per rule.

- `?rule=` names the rule whose spool to read. The flags' rule is
  `--export-vcon-when`.
- With a single spool, a request can leave it out.
- These answer `400` listing the
  run's rule names:
  - several spools and no `rule`,
  - a `rule` the run does not have.
- The answer's `rule` field says which rule's spool it
  describes.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/vcon/spool?limit=50" | jq .
```

**Response**, from a run started with `--export-vcon-dir vcons` over a spool
holding one container of each kind:

```json
{
  "schema_version": 1,
  "as_of": "2026-10-12T06:49:34.783Z",
  "note": "A snapshot of files on disk at as_of. The vCon forwarder (sipnab --vcon-forward) is a separate process that moves files out of the spool; whatever produced this answer sends, fetches, moves and deletes nothing. The delivered and failed directories are the forwarder's defaults beside the spool; a forwarder started with --vcon-forward-done or --vcon-forward-failed moves files elsewhere, and those are not counted.",
  "spool": { "path": "vcons", "exists": true },
  "delivered_dir": { "path": "vcons/delivered", "exists": true },
  "failed_dir": { "path": "vcons/failed", "exists": true },
  "pending": 1,
  "delivered": 1,
  "failed": 1,
  "failures": [
    {
      "file": "refused.vcon.json",
      "record": {
        "at": "2026-10-11T11:58:02Z",
        "body": "{\"error\":\"vCon already exists\"}",
        "body_truncated": false,
        "file": "refused.vcon.json",
        "method": "POST",
        "reason": null,
        "status": 409,
        "url": "https://vcon.example.com/v1/vcons"
      }
    }
  ],
  "returned": 1,
  "truncated": false,
  "next_cursor": null
}
```

A spool directory that does not exist yet counts as empty, with `exists:
false`: the capture creates it when it writes its first container. `record` is
null when a failed container has no readable record beside it.
`record_problem` then says why.

Only a build with the `vcon`
feature registers this route.

---

### GET /v1/vcon/fetch/:uuid

One vCon container from the operator's vCon store, by uuid, returned in the
answer. sipnab writes no file.

- It connects to the store the `[vcon_fetch]` section of the config file
  configures, so it is off unless the run has `--api-allow-vcon-fetch`.
- The store, its kind, the credential and the decryption key come from
  `[vcon_fetch]` only. The client gives the uuid and nothing else, and the
  answer never holds a key or the credential.
- The request, the credential, the CA, the size limit, the decryption and
  the signer checks are the same as `sipnab --vcon-fetch`
  ([Fetch a stored vCon](vcon.md#fetch-a-stored-vcon)).
- The MCP tool [`fetch_vcon`](mcp-tools-vcon.md#fetch_vcon) gives the same
  answer. Its section describes every field.

| Status | When |
|---|---|
| `200` | The container, with `stored_form`, `decrypted`, `signature_verified`, `signature_algorithm` (from 0.6.0 on), `signer_sha256` and `schema_findings` |
| `400` | The uuid is not 1 to 64 characters, each a letter, a digit or `-`. sipnab sends nothing |
| `404` | The store answered `404` |
| `502` | Anything else the fetcher refuses: another status, a timeout, an answer over `[vcon_fetch] max_size`, another uuid inside, a key that does not decrypt, a signer that fails a check. `detail` says which, with the credential removed |
| `503` | No `--api-allow-vcon-fetch`, or no `[vcon_fetch] url`; `detail` names the flag or the keys. Also the rate limit |

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:18080/v1/vcon/fetch/0158a120-0392-8751-9a04-9decf1485b22 \
  | jq -c 'del(.container)'
```

**Response**, from a run started with `--api-allow-vcon-fetch` and a
`[vcon_fetch]` conserver store holding that container, `container` left out:

```json
{"decrypted":false,"schema_findings":[],"schema_version":1,"signature_algorithm":null,"signature_verified":false,"signer_sha256":null,"stored_form":"unsigned","uuid":"0158a120-0392-8751-9a04-9decf1485b22"}
```

Without the flag:

```json
{"detail":"fetching a vCon from the store is off on this server: start sipnab with --api-allow-vcon-fetch, and configure the store in [vcon_fetch]","status":503,"title":"Service Unavailable","type":"https://sipnab.com/problems/unavailable"}
```

Only a build with the `vcon` feature registers this route.

---

### GET /v1/relay/stats

[Ask a media relay about itself](relay-statistics.md#ask-over-rest) walks
through the six `/v1/relay/` routes on a live relay.

The relay's own global counters, tiered `relay_reported`.

- It transmits once to the
  address `--rtpengine-control` names.
- It sits behind `--api-allow-relay-query` on a live
  run.

Every response is HTTP 200 with a top-level `outcome`:

- `ok` with the counters,
- or one of the five classifications (`not_configured`,
  `not_permitted`, `unreachable`, `refused`, `suspect`) when no clean answer came
  back.

A refusal is 200, not a 4xx. The route exists. The relay is what did not
answer.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/relay/stats | jq .
```

### GET /v1/relay/stats/polled

The newest reading of the relay's global counters that this run's own
`--relay-stats-interval` poll obtained, tiered `relay_reported`.

- It sends nothing to the relay. It needs no `--api-allow-relay-query`.
- Starting a poll is CLI only: a headless run started with
  `--rtpengine-control` and `--relay-stats-interval` polls, and this route
  reads what that poll obtained.
- The reading has the form `GET /v1/relay/stats` returns, with `origin:
  "polled"`, `interval_secs`, `obtained_at` and `age_secs`, the seconds since
  the relay answered.

`outcome` is one of three values:

- `ok` with the reading,
- `no_reading_yet` when the poll runs and has obtained nothing,
- `not_polling` when this run does not poll.

`last_poll` names the newest attempt (`unreachable` or `suspect`, with `at`
and `detail`) when it failed after the reading it sits beside. A reader that
sees `age_secs` grow while `last_poll` is present is reading a poll that has
stopped getting answers.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/relay/stats/polled | jq '{outcome, age_secs, interval_secs}'
```

The MCP tool `relay_stats_polled` returns the same fields and values. [Read the newest poll without asking again](relay-statistics.md#read-the-newest-poll-without-asking-again)
walks through it.

### GET /v1/relay/stats/names

Which statistics the relay knows.

- sipnab obtains them by asking the relay, not from a table
  built into sipnab.
- So a caller learns what to ask for before a request fails on
  a name this build lacks.
- Names only, no values.
- Same `outcome` envelope and
  same live-source gate as `/v1/relay/stats`.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/relay/stats/names | jq .
```

### GET /v1/relay/stats/call/:call_id

The relay's own counters for one call, by Call-ID, tiered `relay_reported`.

- A relay that does not hold the call answers in its own words.
- sipnab reports that as
  `outcome: refused` with the relay's reason. It does not render it as counters.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/relay/stats/call/1-7@203.0.113.9" | jq .
```

### GET /v1/relay/compare/:call_id

The relay's `totals.RTP.packets` for one call beside sipnab's own measured
count.

- It names both tiers.
- It carries a word verdict and a note.
- The two are never summed.
- A call
  this capture measured no RTP for reads `outcome: not_configured` naming the
  capture.
- A relay that does not hold the call reads `refused`.

Polling on an
interval is not offered over REST at all.

- It is a standing instruction to
  transmit.
- That belongs to the operator who owns the host, i.e. the CLI.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/relay/compare/1-7@203.0.113.9" | jq .
```

---

### GET /v1/relay/holdings

Every Call-ID the live relay is holding right now.

- This TRANSMITS one control
  request.
- So it sits behind `--api-allow-relay-query` on a live source.
- Otherwise it reads
  `not_permitted`/`not_configured`, exactly as the stats routes do.

It closes the gap a passive decoder cannot.

- A call already in progress when sipnab
  started left no control exchange to read.
- That is the case during incident
  response.

These are the same holdings the MCP `query_relay` tool lists. `?max_calls=<N>`
caps the list, and the relay marks the rest `truncated`. Without it the cap is
`--relay-holdings-max`, or 32. Above 1024, sipnab asks for 1024 and the body
carries `cap_clamped` with the number asked for and the ceiling.
`max_calls=0` is a 400 problem and sends nothing.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/relay/holdings?max_calls=500" | jq .
```

The body carries `outcome: ok` with `call_ids` and `truncated`, or one of the
five classifications. `outcome` is the field a client branches on first.

---

### GET /v1/relay/holdings/:call_id

What the relay holds for one call:

- each tag it bridges,
- that tag's negotiated
  ports and SSRCs,
- the codec.

It uses the same gate and 200-classification rule as the
list route. It TRANSMITS one control request. It is the same per-call view the
MCP `query_relay` tool returns.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/relay/holdings/1-7@203.0.113.9" | jq .
```

The `call_ids`, tags and ports are the relay's own words. They come back raw, the
values a program keys on.

---

### GET /v1/relay/sessions

What the live relay holds, and whether media reaches it each way.

- It sends one `list`, then one `query` for `?call_id=<CALL-ID>` and, with
  `?scan=true`, one per held call, up to the cap in all: `?max_calls=<N>`,
  or `--relay-holdings-max`, or 32. Above 1024, sipnab asks for 1024 and
  the body carries `cap_clamped`. `max_calls=0` is a 400 problem and sends
  nothing. See
  [Choose how many held calls one ask covers](relay-statistics.md#choose-how-many-held-calls-one-ask-covers).
- It TRANSMITS, so it sits behind `--api-allow-relay-query` on a live source,
  and reads `not_permitted`/`not_configured` otherwise.
- Each party's RTP socket gets a `verdict` from the relay's own counters and
  clock: `never_received` (0 packets in, and the socket never `confirmed`),
  `stalled` (its `last packet` more than 2 s behind the newest in the same
  reply, with `no_packet_for_s`), `flowing`, or `not_reported`.
- A call with an early media branch carries `unjudged` and no `directions`;
  its sockets' counters are still there.
- `not_queried` names every listed call this ask did not query, and
  `truncated` is true when `list` returned as many as it asked for.
- `sip_dialog` is `ended` for a call whose SIP dialog this server saw end,
  else `not_seen_ended`: the relay keeps a deleted call for its delete delay,
  30 s by default, and does not mark it.
- Each direction names its SIP `party` (`caller`, `callee`,
  `not_in_dialog`, `dialog_not_seen`) and `user`, what this server's
  capture saw sent to the socket (`captured`), and `agreement`:
  `both_counted`, `relay_only`, `capture_only` or `neither`. Each call
  carries its `sip_state`.
- `?problems_only=true` keeps the directions `never_received` or `stalled`
  and the calls that have one; `?verdict=<words>` keeps the verdicts named,
  comma-separated. A kept call has no socket table, and `filter` counts what
  the answer left out. An unknown word, or a pair that keeps nothing, is a 400 and
  sends nothing. See
  [Ask only for the calls with a problem](relay-statistics.md#ask-only-for-the-calls-with-a-problem).
- Each answer carries a `snapshot_id`. `?changed_since=<id>` adds
  `changes`: calls `added` and `gone`, `verdicts` that changed, `moved`
  calls and engines `not_compared`. An id this server no longer keeps (it
  keeps 16) reads `cursor_expired`. See
  [See what changed since the last ask](relay-statistics.md#see-what-changed-since-the-last-ask).
- Each `list` and `query` takes one transaction from the engine's ask
  budget (66, refilled at 33 a minute, shared with MCP agents). A call the
  budget cannot cover is in `not_queried` with `reason`; a `list` it cannot
  cover is not sent, and the answer reads `not_permitted`. See
  [Know how often REST callers and agents may ask an engine](relay-statistics.md#know-how-often-rest-callers-and-agents-may-ask-an-engine).
- Every value is `relay_reported`. A value the relay did not report is
  absent, never 0.

It is the same snapshot `--relay-sessions --json` prints and the MCP
`query_relay` tool returns with `sessions: true`.

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/relay/sessions?scan=true" | jq .
```

The body carries `outcome: ok` with the snapshot, or one of the five
classifications when the relay did not answer its `list`. A call the relay
declined to answer about is in `calls` with its own `outcome` and `detail`.
[See whether media reaches the relay](relay-statistics.md#see-whether-media-reaches-the-relay)
shows a live answer.

---

## Add operator notes to a capture

The REST API has no route that reads or writes operator notes. Add notes in
the TUI, or write a pcapng copy of the capture that carries them with
`--notes <FILE> --write-annotated <OUTPUT>`. sipnab does not read packet
comments back from a capture, so no route shows them.

## Status codes

| Code | When |
|------|------|
| `200` | Success |
| `400` | Malformed request (e.g. invalid SSRC on `/v1/streams/{id}`) |
| `401` | Missing/invalid/expired/revoked bearer token |
| `403` | A refused request. The causes: a `Host` header the server does not accept (see [Which `Host` names the API answers](#which-host-names-the-api-answers)); `/v1/dialogs/{call_id}/vcon` for a dialog that carries the run's `--content-deny-header`; a [`/v1/tfps/` action](#post-v1tfpsban) or [`/v1/actions/revert`](#post-v1actionsrevert) when the operator has not enabled actions for REST, or when another token placed the ban and this one does not hold scope `admin`; an archive password sent from another host to [`/v1/captures/compare`](#get-v1capturescompare) |
| `404` | Unknown `call_id` or stream id — and every `call_id` on `/v1/dialogs/{call_id}/vcon` in a build without the `vcon` feature, which registers no route at that path |
| `408` | The handler ran past the 30-second per-request cap. Every route sits behind it, so no slow client holds a connection slot open |
| `409` | [`POST /v1/tfps/unban`](#post-v1tfpsunban) or [`/v1/actions/revert`](#post-v1actionsrevert) for a ban sipnab did not place |
| `413` | A request body larger than 1 MiB (see [Bind address & connection limits](#bind-address--connection-limits)) |
| `422` | The request is well formed but sipnab does not act on it. The causes: a ban address or lifetime the rules do not allow; a vCon container that does not open, or whose `critical` list names an extension sipnab does not support ([`POST /v1/vcon/validate`](#post-v1vconvalidate)); an audio route for a call with nothing sipnab can decode; a locked or unreadable archive on [`/v1/captures/compare`](#get-v1capturescompare). `detail` names the reason |
| `429` | An action rate limit, or too many wrong archive passwords from one client on [`/v1/captures/compare`](#get-v1capturescompare). The answer carries `Retry-After` |
| `500` | The answer would not serialize. Documented on `/v1/dialogs/{call_id}`, its `/report` and `/vcon` variants, `/v1/streams/{id}` and `/v1/report` |
| `502` | The toll-fraud prevention peer a `/v1/tfps/` route asked exited non-zero, hung, or answered off the contract; `detail` carries its standard error |
| `503` | Rejected by the rate limiter or the connection cap (these never answer `429`), or a route this server was not started to serve: [`/v1/captures/compare`](#get-v1capturescompare) without `--api-file-root`, [`/v1/vcon/fetch/:uuid`](#get-v1vconfetchuuid) without `--api-allow-vcon-fetch` and `[vcon_fetch]`, an action while sipnab cannot use the actions journal. `detail` names the flag to add |

## Recipes (curl + jq)

Every recipe reads the server address from `$API` and the key from `$KEY`.
Set both in the shell you run the recipes in. Without `$KEY`, every recipe
except the health check returns `401`.

- Have `curl` trust the server's certificate:

   ```bash
   export CURL_CA_BUNDLE=tls/ca.pem
   ```

- Set the API address:

   ```bash
   API="https://127.0.0.1:8080"
   ```

- Set your key:

   ```bash
   KEY="my-secret-token"
   ```

Each recipe below is a complete command. Run the one that answers your
question.

Check that the server is up. `/health` is the one endpoint that takes no
credential:

```bash
curl -fsS "$API/health"
```

List the failed dialogs:

```bash
curl -fsS "$API/v1/dialogs?state=Failed&limit=20" -H "Authorization: Bearer $KEY" | jq
```

List the dialogs from one user (`from=` is a regular expression):

```bash
curl -fsS "$API/v1/dialogs?from=alice&limit=20" -H "Authorization: Bearer $KEY" | jq
```

Get one dialog by Call-ID:

```bash
curl -fsS "$API/v1/dialogs/abc123@host" -H "Authorization: Bearer $KEY" | jq
```

Get the same dialog as a JSON call report:

```bash
curl -fsS "$API/v1/dialogs/abc123@host/report" -H "Authorization: Bearer $KEY" | jq
```

List only the streams already linked to a dialog:

```bash
curl -fsS "$API/v1/streams?orphaned=false" -H "Authorization: Bearer $KEY" | jq
```

List only the streams below a MOS threshold:

```bash
curl -fsS "$API/v1/streams?mos_below=3.5" -H "Authorization: Bearer $KEY" | jq
```

Read the aggregate counters and post-dial delay percentiles:

```bash
curl -fsS "$API/v1/stats" -H "Authorization: Bearer $KEY" | jq
```

Export every dialog to CSV, for a spreadsheet or a comparison with the
switch's own call records:

```bash
curl -fsS "$API/v1/dialogs?limit=1000" -H "Authorization: Bearer $KEY" \
  | jq -r '.dialogs[] | [.call_id, .method, .state, .from_user, .to_user, .duration_sec] | @csv'
```

Against [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap) it prints:

```text
"completed-9f8e7d@192.0.2.10","INVITE","Completed","alice","bob",20.01
"busy-3a2b1c@192.0.2.30","INVITE","Failed","carol","dave",1.81
"decline-7c6d5e@198.51.100.30","INVITE","Failed","erin","frank",1.81
"notfound-1b2c3d@203.0.113.30","INVITE","Failed","grace","heidi",1.81
"unavail-4e5f60@192.0.2.50","INVITE","Failed","ivan","judy",1.81
```

Print one line per stream with a poor MOS, for an alerting hook. It prints
nothing while every stream is healthy:

```bash
curl -fsS "$API/v1/streams?mos_below=3.0" -H "Authorization: Bearer $KEY" \
  | jq -r '.streams[] | "LOW MOS: SSRC=\(.ssrc) MOS=\(.mos) call=\(.associated_dialog)"'
```

Count the dialogs by final response code, one count per call:

```bash
curl -fsS "$API/v1/aggregate?by=response_code" -H "Authorization: Bearer $KEY" \
  | jq -r '.buckets[] | "\(.count)  \(.value)"'
```

```text
1  200
1  404
1  486
1  503
1  603
```

The REST API does not return individual SIP messages. For per-message data,
use the CLI NDJSON mode: `sipnab -N --json` emits one record per message. See
[Output Formats](output-formats.md).

## Client examples

The website's API Client Examples page has full end-to-end clients: <https://sipnab.com/docs/api-clients/>.

- They cover bearer auth, pagination, `/metrics` scraping and error handling.
- They are in curl, Python (sync + async), Node/TypeScript, Rust, and Go.

## Security model

- Every network listener binds to loopback by default.
- When you configure a key or a signing key, every route except `/health`
  requires a bearer credential.
  - `/metrics` on the `--api` server takes the same credential.
  - The standalone `--metrics` server uses HTTP Basic instead.
  - Action routes need an `actions` token, and live-audio routes an `audio`
    token.
- Rate limiting applies to every route except `/health`: 100 requests per
  second per source IP by default. `--api-rate-limit-per-peer 0` removes it.
- `--api-max-conn` caps the requests handled at once.
- Key and token comparison runs in constant time.
- Serve HTTPS with `--api-tls-cert` and `--api-tls-key`, or put a reverse
  proxy in front (see [API TLS](#api-tls)).

> **Note:** The API runs as a thread in the sipnab process, not as a separate
> OS process. It does not expose TLS key material. It does expose call
> content: SIP messages inside vCon exports, and decoded audio when the run
> retains it (`--retain-audio`). Four routes change state:
> `POST /v1/persistence`, and the three TFPS action routes
> (`POST /v1/tfps/ban`, `POST /v1/tfps/unban`, `POST /v1/actions/revert`)
> when `--allow-action` enables them.
>
> Choose the API bind address and protect the key accordingly.

### Fleet center routes

`sipnab fleet serve` answers these routes, not the capture API's. Mint its
tokens with the center's `--signing-key-file`.

| Route | Scope | Parameters | Answers |
|---|---|---|---|
| `POST /v1/fleet/ingest` | `fleet-report` | NDJSON body of heartbeats, call records and rollups | `accepted`, `duplicate`, `calls`, `rollups` |
| `GET /v1/fleet/members` | `inventory` | `member`, `silent`, `limit` (at most 1000), `cursor` | Every member, by id, with `more` and `next` |
| `GET /v1/fleet/members/{id}/history` | `inventory` | `from`, `to`, `limit` (at most 1000), `cursor` | The member's heartbeats, newest first |
| `GET /v1/fleet/calls` | `full` | `member`, `call_id`, `from`, `to`, `limit` (at most 1000), `cursor`, `versions` (`newest` or `all`, from 0.5.303 on) | Call records, newest first; from 0.5.303 on, the newest record of each call unless `versions=all` |
| `GET /v1/fleet/correlated` | `full` | `member`, `call_id`, `window_secs` | The other legs of one call |
| `GET /v1/fleet/traffic` | `inventory` | `from`, `to`, `member`, `group_by`, `step_secs`, `limit` | Rollups grouped |
| `GET /v1/fleet/alerts` | `inventory` | `recent_mins`, `baseline_hours` | The alerts, each with `since` |
| `GET /v1/fleet/dialogs` (from 0.5.303) | `full` | `from`, `to`, `call_id`, `filter`, `limit`, `member`; or `drill_id`; `wait_secs` | A drill-down: every member asked, with its status and the calls it found |
| `GET /v1/fleet/audit` (from 0.5.303) | `admin` | `from`, `to`, `limit` (at most 1000) | The drill-downs asked, newest first |
| `GET /v1/fleet/asks` (from 0.5.303) | `fleet-report` | `wait` (at most 60) | The asks that wait for this member |
| `POST /v1/fleet/answers` (from 0.5.303) | `fleet-report` | JSON body: `kind`, `id`, and `answer` or `refused` | `taken`, `status` |
| `GET /v1/inventory` | `inventory` | none | The center's build, process, settings and counts |
| `GET /metrics` | `metrics` | none | The center's series, Prometheus text format |
| `GET /healthz` | none | none | `200` while the process answers |
| `GET /readyz` | none | none | `200` when it serves and can write its store, else `503` |

`from` and `to` are RFC 3339 times. The span includes `from` and not `to`. A
paged answer holds `more` and `next`: pass `next` back as `cursor`, as it
came, for the page after. [Run a fleet center](fleet.md#run-a-fleet-center)
shows each answer.

### GET /metrics

Prometheus-compatible metrics endpoint, documented on its own page:
[Prometheus Metrics](prometheus-metrics.md).

- The endpoints above return what sipnab saw: dialogs, streams, messages.
- `/metrics` returns counters about sipnab itself, in the Prometheus text
  format, for a scraper to poll.
- On the `--api` server it takes the same bearer credential as every other
  route. A `metrics`-scoped token reaches it and nothing else.
