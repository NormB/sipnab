# REST API

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use the REST API when a script, a dashboard or another program must read what
sipnab sees: calls, audio quality, counts and findings. sipnab answers HTTPS
requests with JSON, while it captures or after it has read a file.

- **Try it:** [Getting started](#getting-started) goes from nothing to a first
  answer.
- **Find a route:** the [endpoint reference](#endpoint-reference) lists all of
  them. A route is one path that you can request, such as `/v1/dialogs`.
- **Copy a command:** [Recipes](#recipes-curl--jq) has one for each common question.

Most routes only read. These change something:

- `POST /v1/persistence` stops or resumes writing calls to disk. So a client that
  holds the key can stop your recording.
- `POST /v1/tfps/ban`, `POST /v1/tfps/unban` and `POST /v1/actions/revert`
  ask TFPS, a program that blocks addresses, to change its block list. They are off
  unless the server runs with `--allow-action tfps:rest`.

[CLI Reference](cli-reference.md#network-listeners) lists every option of the API.
For an AI agent, use the [MCP server](mcp.md) instead. One sipnab can serve both.

## Getting started

### Before you start

- **A binary with the `api` feature.** `sipnab --version` lists the features:
  [Check your binary has the API](#check-your-binary-has-the-api).
- **A capture file, or capture rights on an interface.** The examples read a
  file, which needs no rights.
- **`curl` and `jq`,** for the requests and the checks, and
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

The key is a password for the API. You make it yourself, and there is no
registration. These commands write a random key to a file that only you can read,
and set the variable that sipnab reads it from:

```bash
# Run all of these, in order.
(umask 077; openssl rand -hex 32 > api.key)
export SIPNAB_API_KEY="$(cat api.key)"
```

Every request carries the key. Keep it in the variable, not on the command line,
where `ps` shows it to every user. So the commands on this page do not use
`--api-key`.

### Make a certificate

sipnab serves the API over HTTPS, which needs a certificate. Make one for a first
try. You do this once:

```bash
sipnab cert create --dir tls
```

`tls/cert.pem` and `tls/key.pem` are for sipnab. `tls/ca.pem` is for the clients:
with it, `curl` knows that it talks to your server. [Make a
certificate](auth.md#make-a-certificate) covers other names, other clients and
your own CA.

Plain HTTP is off by default, on this machine too: while the server is down,
any local program can take its port and answer in its place. A container
network or an SSH tunnel can also make another machine look like this one.

### Start sipnab with the API

Download a sample with two calls, and start sipnab on it in the same shell:

```bash
# Run all of these, in order.
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap
sipnab -N -I sip-rtp-g711.pcap --no-cli-print --api 127.0.0.1:8080 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem
```

`-N` runs without the terminal UI, and `--no-cli-print` leaves out one line for each
message. sipnab reads the file and then keeps running, to answer requests. It is
ready when it prints `REST API listening on 127.0.0.1:8080`. The other lines with
`INFO` are normal. Stop it with Ctrl-C at the end.

For live capture under `sudo`, pass the variable through.

- `sudo` drops the caller's environment by default.
- Without the key, an API on a loopback address accepts every request unauthenticated.

```bash
sudo --preserve-env=SIPNAB_API_KEY sipnab -N -d eth0 --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem
```

### Query the API

Open a second terminal in the same directory. The key is not set there yet, so
set it, and then ask for the calls:

```bash
# Run all of these, in order.
export SIPNAB_API_KEY="$(cat api.key)"
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs | jq .
```

The answer holds `total`, the number of calls and other dialogs, and `dialogs`, a
list with one entry for each. [GET /v1/dialogs](api-routes-calls.md#get-v1dialogs)
explains every field.

### Check that it answers

`/health` needs no credential. Any other route needs the key:

```bash
# Run all of these, in order.
curl --cacert tls/ca.pem -s https://127.0.0.1:8080/health; echo
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs | jq -c '{total, first: .dialogs[0].call_id}'
```

With the sample file, this prints:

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
| `fleet-report` | Nothing on this API: every route returns `401`, and the token's audience is `fleet`. A fleet center's `POST /v1/fleet/ingest` and, from 0.5.303, `GET /v1/fleet/asks` and `POST /v1/fleet/answers`, which no other scope reaches. | A fleet member reporting to [a fleet center](fleet-center.md), minted with the center's key and the member's name as `--token-id`. |
| `fleet-drill` | `GET /v1/fleet/drill` only, which no other scope reaches. Every other route returns `401`. From 0.5.303. | A fleet center's [drill-down](fleet-calls.md#drill-into-a-call-the-center-does-not-hold) into this instance, minted with this instance's own key. |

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
[MCP over HTTP](mcp.md), the [fleet center](fleet-center.md) and the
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

sipnab publishes an OpenAPI 3.1 document covering every route of the API:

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

sipnab can also show its calls in a browser, on the same address as the API.
[Open the web console](web-console.md) shows how. It is off until you add
`--api-console`.

- <a id="what-the-console-needs"></a>[What the console needs](web-console.md#what-you-need)
- <a id="open-the-console"></a>[Open the console](web-console.md#open-the-console)
- <a id="the-console-without-the-api"></a>[The console without the API](web-console.md#the-console-without-the-api)
- <a id="what-the-console-does-with-the-token"></a>[What the console does with the token](web-console.md#what-the-console-does-with-the-token)
- <a id="check-that-it-works"></a>[Check that it works](web-console.md#check-that-it-works)
- <a id="how-sipnab-protects-the-console"></a>[How sipnab protects the console](web-console.md#how-sipnab-protects-the-console)
- <a id="what-the-console-does-not-do-yet"></a>[What the console does not do yet](web-console.md#what-the-console-does-not-do-yet)
- <a id="when-the-console-does-not-work"></a>[When the console does not work](web-console.md#when-the-console-does-not-work)

## Endpoint reference

Each route has a section on one of three pages. Select a route to read what it
takes and what it answers. In a path, `:call_id` stands for the Call-ID of a call.

**[API routes for calls and streams](api-routes-calls.md)**

| Route | What you get |
|---|---|
| <a id="get-v1dialogs"></a><a id="get-v1-dialogs"></a>[`GET /v1/dialogs`](api-routes-calls.md#get-v1dialogs) | A page of calls and other dialogs, with filters |
| <a id="get-v1dialogstail"></a><a id="get-v1-dialogs-tail"></a>[`GET /v1/dialogs/tail`](api-routes-calls.md#get-v1dialogstail) | What changed since your last request |
| <a id="select-dialogs-with-a-named-filter"></a>[Select dialogs with a named filter](api-routes-calls.md#select-dialogs-with-a-named-filter) | Use a filter from the configuration file |
| <a id="check-a-filter-expression-before-using-it"></a>[Check a filter expression before using it](api-routes-calls.md#check-a-filter-expression-before-using-it) | Find a mistake in a filter |
| <a id="get-v1filters"></a><a id="get-v1-filters"></a>[`GET /v1/filters`](api-routes-calls.md#get-v1filters) | The named filters of this run |
| <a id="get-v1filtersvalidate"></a><a id="get-v1-filters-validate"></a>[`GET /v1/filters/validate`](api-routes-calls.md#get-v1filtersvalidate) | Whether a filter is correct |
| <a id="get-v1dialogscall_id"></a><a id="get-v1-dialogs-call-id"></a>[`GET /v1/dialogs/:call_id`](api-routes-calls.md#get-v1dialogscall_id) | Everything about one call |
| <a id="get-v1dialogscall_idreport"></a><a id="get-v1-dialogs-call-id-report"></a>[`GET /v1/dialogs/:call_id/report`](api-routes-calls.md#get-v1dialogscall_idreport) | The call report as JSON |
| <a id="get-v1dialogscall_idcorrelated"></a><a id="get-v1-dialogs-call-id-correlated"></a>[`GET /v1/dialogs/:call_id/correlated`](api-routes-calls.md#get-v1dialogscall_idcorrelated) | The other legs of the call |
| <a id="get-v1dialogscall_idtree"></a><a id="get-v1-dialogs-call-id-tree"></a>[`GET /v1/dialogs/:call_id/tree`](api-routes-calls.md#get-v1dialogscall_idtree) | All legs of the call as a tree |
| <a id="get-v1dialogscompare"></a><a id="get-v1-dialogs-compare"></a>[`GET /v1/dialogs/compare`](api-routes-calls.md#get-v1dialogscompare) | Two calls side by side |
| <a id="get-v1dialogscall_idlint"></a><a id="get-v1-dialogs-call-id-lint"></a>[`GET /v1/dialogs/:call_id/lint`](api-routes-calls.md#get-v1dialogscall_idlint) | Where the call breaks a SIP rule |
| <a id="get-v1dialogscall_idvcon"></a><a id="get-v1-dialogs-call-id-vcon"></a><a id="what-you-must-not-conclude-from-this-container"></a>[`GET /v1/dialogs/:call_id/vcon`](api-routes-calls.md#get-v1dialogscall_idvcon) | The call as a vCon |
| <a id="get-v1dialogscall_idaudio"></a><a id="get-v1-dialogs-call-id-audio"></a>[`GET /v1/dialogs/:call_id/audio`](api-routes-calls.md#get-v1dialogscall_idaudio) | The audio as a WAV file |
| <a id="get-v1callslive"></a><a id="get-v1-calls-live"></a>[`GET /v1/calls/live`](api-routes-calls.md#get-v1callslive) | Calls in progress with live audio |
| <a id="get-v1callsliveevents"></a><a id="get-v1-calls-live-events"></a>[`GET /v1/calls/live/events`](api-routes-calls.md#get-v1callsliveevents) | A message when such a call starts |
| <a id="get-v1callscall_idaudio"></a><a id="get-v1-calls-call-id-audio"></a>[`GET /v1/calls/:call_id/audio`](api-routes-calls.md#get-v1callscall_idaudio) | The audio of a call as it arrives |
| <a id="get-v1streams"></a><a id="get-v1-streams"></a><a id="what-the-mos-is-worth"></a><a id="amr-wb-gets-a-second-mos-on-its-own-scale"></a><a id="amr-and-amr-wb-which-mode-the-sender-used"></a><a id="who-named-the-dialog"></a>[`GET /v1/streams`](api-routes-calls.md#get-v1streams) | A page of audio streams, with their quality |
| <a id="get-v1streamsid"></a><a id="get-v1-streams-id"></a>[`GET /v1/streams/:id`](api-routes-calls.md#get-v1streamsid) | Everything about one stream |

**[API routes for counts and findings](api-routes-counts.md)**

| Route | What you get |
|---|---|
| <a id="get-v1stats"></a><a id="get-v1-stats"></a><a id="caveatstls--is-decryption-working"></a><a id="caveats-tls-is-decryption-working"></a>[`GET /v1/stats`](api-routes-counts.md#get-v1stats) | Totals of calls, streams and messages |
| <a id="which-capture-these-counts-came-from"></a>[Which capture these counts came from](api-routes-counts.md#which-capture-these-counts-came-from) | Tell the counts of two runs apart |
| <a id="find-sip-that---portrange-excluded"></a><a id="find-sip-that-portrange-excluded"></a>[Find SIP that `--portrange` excluded](api-routes-counts.md#find-sip-that---portrange-excluded) | SIP on ports that sipnab did not read |
| <a id="count-the-opensips-topology-hiding-mappings"></a>[Count the OpenSIPS topology-hiding mappings](api-routes-counts.md#count-the-opensips-topology-hiding-mappings) | The mapping counts in `/v1/stats` |
| <a id="count-the-topology-hiding-legs-by-status"></a>[Count the topology-hiding legs by status](api-routes-counts.md#count-the-topology-hiding-legs-by-status) | The leg counts in `/v1/stats` |
| <a id="get-v1aggregate"></a><a id="get-v1-aggregate"></a>[`GET /v1/aggregate`](api-routes-counts.md#get-v1aggregate) | Calls counted by state, code, user or address |
| <a id="get-v1timeline"></a><a id="get-v1-timeline"></a>[`GET /v1/timeline`](api-routes-counts.md#get-v1timeline) | Calls started in each interval |
| <a id="get-v1dialogsrates"></a><a id="get-v1-dialogs-rates"></a>[`GET /v1/dialogs/rates`](api-routes-counts.md#get-v1dialogsrates) | Answer rates and delays for each route or carrier |
| <a id="get-v1talkers"></a><a id="get-v1-talkers"></a>[`GET /v1/talkers`](api-routes-counts.md#get-v1talkers) | Who takes part in the most calls |
| <a id="get-v1endpoints"></a><a id="get-v1-endpoints"></a>[`GET /v1/endpoints`](api-routes-counts.md#get-v1endpoints) | Everything one address or user did |
| <a id="get-v1capturescompare"></a><a id="get-v1-captures-compare"></a>[`GET /v1/captures/compare`](api-routes-counts.md#get-v1capturescompare) | What differs between two capture files |
| <a id="get-v1report"></a><a id="get-v1-report"></a>[`GET /v1/report`](api-routes-counts.md#get-v1report) | What is wrong in the whole capture |
| <a id="get-v1securityfindings"></a><a id="get-v1-security-findings"></a>[`GET /v1/security/findings`](api-routes-counts.md#get-v1securityfindings) | Scanners, fraud and floods that sipnab saw |
| <a id="get-v1hepsenders"></a><a id="get-v1-hep-senders"></a>[`GET /v1/hep/senders`](api-routes-counts.md#get-v1hepsenders) | Who sends HEP, and whom sipnab refuses |
| <a id="get-v1th-mappings"></a><a id="get-v1-th-mappings"></a>[`GET /v1/th-mappings`](api-routes-counts.md#get-v1th-mappings) | Which legs OpenSIPS says belong together |
| <a id="find-why-a-call-through-topology-hiding-did-not-join"></a>[Find why a call through topology hiding did not join](api-routes-counts.md#find-why-a-call-through-topology-hiding-did-not-join) | From the missing leg to the cause |

**[API routes for the server, vCons and other systems](api-routes-server.md)**

| Route | What you get |
|---|---|
| <a id="get-health"></a>[`GET /health`](api-routes-server.md#get-health) | Whether the server is up |
| <a id="get-v1runtime"></a><a id="get-v1-runtime"></a>[`GET /v1/runtime`](api-routes-server.md#get-v1runtime) | What sipnab does and how much memory and CPU it uses |
| <a id="get-v1capabilities"></a><a id="get-v1-capabilities"></a>[`GET /v1/capabilities`](api-routes-server.md#get-v1capabilities) | What this build can do |
| <a id="get-v1inventory"></a><a id="get-v1-inventory"></a>[`GET /v1/inventory`](api-routes-server.md#get-v1inventory) | Version, settings and state, for a fleet |
| <a id="get-v1fleetdrill"></a><a id="get-v1-fleet-drill"></a>[`GET /v1/fleet/drill`](api-routes-server.md#get-v1fleetdrill) | Calls of a time window, for a fleet center |
| <a id="get-metrics"></a>[`GET /metrics`](api-routes-server.md#get-metrics) | Counters for Prometheus |
| <a id="get-v1persistence"></a><a id="get-v1-persistence"></a>[`GET /v1/persistence`](api-routes-server.md#get-v1persistence) | Whether sipnab writes calls to disk |
| <a id="post-v1persistence"></a><a id="post-v1-persistence"></a>[`POST /v1/persistence`](api-routes-server.md#post-v1persistence) | Stop or resume writing. **Changes state** |
| <a id="post-v1vconvalidate"></a><a id="post-v1-vcon-validate"></a>[`POST /v1/vcon/validate`](api-routes-server.md#post-v1vconvalidate) | Check a vCon |
| <a id="post-v1vconanalyze"></a><a id="post-v1-vcon-analyze"></a>[`POST /v1/vcon/analyze`](api-routes-server.md#post-v1vconanalyze) | Analyze the SIP messages in a vCon |
| <a id="get-v1vconspool"></a><a id="get-v1-vcon-spool"></a>[`GET /v1/vcon/spool`](api-routes-server.md#get-v1vconspool) | vCons that wait, went out or failed |
| <a id="get-v1vconfetchuuid"></a><a id="get-v1-vcon-fetch-uuid"></a>[`GET /v1/vcon/fetch/:uuid`](api-routes-server.md#get-v1vconfetchuuid) | One vCon from your store |
| <a id="get-v1relaystats"></a><a id="get-v1-relay-stats"></a>[`GET /v1/relay/stats`](api-routes-server.md#get-v1relaystats) | The counters of the relay |
| <a id="get-v1relaystatspolled"></a><a id="get-v1-relay-stats-polled"></a>[`GET /v1/relay/stats/polled`](api-routes-server.md#get-v1relaystatspolled) | The counters that this run read last |
| <a id="get-v1relaystatsnames"></a><a id="get-v1-relay-stats-names"></a>[`GET /v1/relay/stats/names`](api-routes-server.md#get-v1relaystatsnames) | Which counters the relay has |
| <a id="get-v1relaystatscallcall_id"></a><a id="get-v1-relay-stats-call-call-id"></a>[`GET /v1/relay/stats/call/:call_id`](api-routes-server.md#get-v1relaystatscallcall_id) | The relay's counters for one call |
| <a id="get-v1relaycomparecall_id"></a><a id="get-v1-relay-compare-call-id"></a>[`GET /v1/relay/compare/:call_id`](api-routes-server.md#get-v1relaycomparecall_id) | The relay's packet count beside yours |
| <a id="get-v1relayholdings"></a><a id="get-v1-relay-holdings"></a>[`GET /v1/relay/holdings`](api-routes-server.md#get-v1relayholdings) | The calls that the relay holds |
| <a id="get-v1relayholdingscall_id"></a><a id="get-v1-relay-holdings-call-id"></a>[`GET /v1/relay/holdings/:call_id`](api-routes-server.md#get-v1relayholdingscall_id) | What the relay holds for one call |
| <a id="get-v1relaysessions"></a><a id="get-v1-relay-sessions"></a>[`GET /v1/relay/sessions`](api-routes-server.md#get-v1relaysessions) | Whether media reaches the relay for each call |
| <a id="get-v1tfpsstatus"></a><a id="get-v1-tfps-status"></a>[`GET /v1/tfps/status`](api-routes-server.md#get-v1tfpsstatus) | Whether TFPS runs and blocks |
| <a id="get-v1tfpsbanned"></a><a id="get-v1-tfps-banned"></a>[`GET /v1/tfps/banned`](api-routes-server.md#get-v1tfpsbanned) | The blocked addresses |
| <a id="get-v1tfpsdropped"></a><a id="get-v1-tfps-dropped"></a>[`GET /v1/tfps/dropped`](api-routes-server.md#get-v1tfpsdropped) | What blocked addresses kept sending |
| <a id="get-v1tfpslabels"></a><a id="get-v1-tfps-labels"></a>[`GET /v1/tfps/labels`](api-routes-server.md#get-v1tfpslabels) | The decisions of TFPS |
| <a id="post-v1tfpsban"></a><a id="post-v1-tfps-ban"></a>[`POST /v1/tfps/ban`](api-routes-server.md#post-v1tfpsban) | Block an address. **Changes another system** |
| <a id="post-v1tfpsunban"></a><a id="post-v1-tfps-unban"></a>[`POST /v1/tfps/unban`](api-routes-server.md#post-v1tfpsunban) | Release an address. **Changes another system** |
| <a id="post-v1actionsrevert"></a><a id="post-v1-actions-revert"></a>[`POST /v1/actions/revert`](api-routes-server.md#post-v1actionsrevert) | Take back blocks that sipnab placed. **Changes another system** |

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
| `403` | A refused request. The causes: a `Host` header the server does not accept (see [Which `Host` names the API answers](#which-host-names-the-api-answers)); `/v1/dialogs/{call_id}/vcon` for a dialog that carries the run's `--content-deny-header`; a [`/v1/tfps/` action](api-routes-server.md#post-v1tfpsban) or [`/v1/actions/revert`](api-routes-server.md#post-v1actionsrevert) when the operator has not enabled actions for REST, or when another token placed the ban and this one does not hold scope `admin`; an archive password sent from another host to [`/v1/captures/compare`](api-routes-counts.md#get-v1capturescompare) |
| `404` | Unknown `call_id` or stream id — and every `call_id` on `/v1/dialogs/{call_id}/vcon` in a build without the `vcon` feature, which registers no route at that path |
| `408` | The handler ran past the 30-second per-request cap. Every route sits behind it, so no slow client holds a connection slot open |
| `409` | [`POST /v1/tfps/unban`](api-routes-server.md#post-v1tfpsunban) or [`/v1/actions/revert`](api-routes-server.md#post-v1actionsrevert) for a ban sipnab did not place |
| `413` | A request body larger than 1 MiB (see [Bind address & connection limits](#bind-address--connection-limits)) |
| `422` | The request is well formed but sipnab does not act on it. The causes: a ban address or lifetime the rules do not allow; a vCon container that does not open, or whose `critical` list names an extension sipnab does not support ([`POST /v1/vcon/validate`](api-routes-server.md#post-v1vconvalidate)); an audio route for a call with nothing sipnab can decode; a locked or unreadable archive on [`/v1/captures/compare`](api-routes-counts.md#get-v1capturescompare). `detail` names the reason |
| `429` | An action rate limit, or too many wrong archive passwords from one client on [`/v1/captures/compare`](api-routes-counts.md#get-v1capturescompare). The answer carries `Retry-After` |
| `500` | The answer would not serialize. Documented on `/v1/dialogs/{call_id}`, its `/report` and `/vcon` variants, `/v1/streams/{id}` and `/v1/report` |
| `502` | The toll-fraud prevention peer a `/v1/tfps/` route asked exited non-zero, hung, or answered off the contract; `detail` carries its standard error |
| `503` | Rejected by the rate limiter or the connection cap (these never answer `429`), or a route this server was not started to serve: [`/v1/captures/compare`](api-routes-counts.md#get-v1capturescompare) without `--api-file-root`, [`/v1/vcon/fetch/:uuid`](api-routes-server.md#get-v1vconfetchuuid) without `--api-allow-vcon-fetch` and `[vcon_fetch]`, an action while sipnab cannot use the actions journal. `detail` names the flag to add |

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
   KEY="$SIPNAB_API_KEY"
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

[Call the REST API from code](https://sipnab.com/docs/api-clients/) has complete programs to copy.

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

## Fleet center routes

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

`from` and `to` are [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) times. The span includes `from` and not `to`. A
paged answer holds `more` and `next`: pass `next` back as `cursor`, as it
came, for the page after. [Run a fleet center](fleet-center.md)
shows each answer.

## Next

- [Call the REST API from code](https://sipnab.com/docs/api-clients/)
- [Set up authentication](auth.md)
- [Prometheus metrics](prometheus-metrics.md)
