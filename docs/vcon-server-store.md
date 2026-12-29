# Store sipnab's vCons in vcon-server

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

[vcon-server](https://vcon-server.com) stores
[vCons](glossary.md#vcon), encrypted at rest, and serves them back over HTTPS.
This page sends the containers sipnab writes to it with `sipnab
--vcon-forward`, the forwarder that
[Deliver the spool to a store](vcon-deliver.md#deliver-the-spool-to-a-store)
describes, and reads one back with `sipnab --vcon-fetch`.

This vcon-server is not the conserver that
[Add a vCon server to an OpenSIPS voice stack](vcon-server.md) installs. That
one takes vCons on `/vcon/external-ingress` and has its own kind,
`conserver`. This one takes them on `POST /vcons` with a bearer key. No kind
names it: the `generic` kind with three flags reaches it.

The forwarder sends each container byte for byte: it does not change what
sipnab wrote.

## Before you start

- **A sipnab binary that carries the `vcon` feature.** The forwarder and the
  fetcher are part of it. `sipnab --version` lists the features of a binary.
  - The `-noaudio` packages carry it from 0.5.253.
  - The static musl build does not carry it.
- **A running vcon-server on the other system**, reachable over HTTPS from
  this machine. Its address is `https://<host>:8443` on this page; `8443` is
  the port its configuration's `listen` names.
- **The CA certificate that issued the server's TLS certificate**, as a PEM
  file. A vcon-server usually has a certificate from a private CA. This page
  calls the file `ca.pem`.
- **A tenant key with the `write` scope**, and the `read` scope to read
  containers back. The operator of the other system makes it, on the server
  host. `tenant create` needs the server stopped. `key create` also works while
  it runs:

  ```sh
  # Run all of these, in order.
  vcon-server tenant create sipnab --config /etc/vcon-server/vcon-server.toml
  vcon-server key create --config /etc/vcon-server/vcon-server.toml \
    --tenant "$TENANT" --scope write --scope read --label sipnab
  ```

  `tenant create` prints the tenant's id. Set `TENANT` to it before
  `key create`. `key create` prints the key's id and
  its `token`, shown this once. The steps call the token `$VCON_KEY`. A key
  expires in 90 days unless `--expires-days` or `--no-expiry` says otherwise.
- **Containers to send**: a spool that `--export-vcon-when` with
  `--export-vcon-dir`, or a `[[vcon.rule]]`, writes. [Write calls by rule](vcon-rules.md#write-calls-by-rule)
  says how.
- **A decision on what may leave the machine.**
  [Send sipnab's vCons to vcon.store](vcon-store.md#before-you-send-anything)
  lists what a container carries, and `--redact` removes the identities.

## Tested on

Every command on this page ran on 2026-12-12 on Ubuntu 24.04.5 (aarch64):

| Software | Version |
|---|---|
| sipnab | 0.5.285 (the container image) and a build of `main` |
| vcon-server | 0.4.24, the aarch64 release binary |

On 2026-12-13 every command ran again, in Debian 13 containers (aarch64),
with sipnab 0.5.287 and the vcon-server 0.4.25 aarch64 release binary, and
gave the same answers.

The log lines and answers quoted below are the first run's. The `422` entry
is the exception: its log line and problem type are from a run of the test
below on 2026-12-15, against vcon-server 0.4.24.
[`tests/vcon_server_peer_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/vcon_server_peer_test.rs)
runs the same commands against a vcon-server release binary that
`SIPNAB_VCON_SERVER` names: delivery with `201`, the read-back byte for byte,
the `409`, the `422` and the `401`. CI has no vcon-server, so that test runs only where
you set the variable.

On 2026-12-16 that test ran against two vcon-server release binaries
(aarch64), with a build of sipnab's `main` after 0.5.295:

| vcon-server | Containers written as `0.5.0` | Containers written as `0.4.0` |
|---|---|---|
| 0.5.0 | Every one stored, `201` | Every one stored, `201` |
| 0.4.27 | Every one stored, `201` | Every one stored, `201` |

"Every one" is every call of every capture in sipnab's repository, and the
forms the next section lists.

## Which draft the containers follow

sipnab writes `"vcon": "0.5.0"`, the syntax of draft-ietf-vcon-vcon-core-05.
Releases up to 0.5.295 wrote `"0.4.0"`, and
[`[vcon] syntax = "0.4.0"`](vcon-deliver.md#write-the-previous-syntax-for-a-store-that-needs-it)
still writes it. It is a deprecated setting, and no vcon-server release needs
it: leave it out for this store.

- vcon-server 0.4.27 and earlier store a container of either version without
  checking the rules of its draft.
- vcon-server from 0.5.0 checks each container against every rule of the
  draft its `vcon` member names, and answers `422` with the `rule`, the
  `draft` and a `pointer` when the container breaks one. It accepts both
  versions.
- On 2026-12-16 the vcon-server 0.5.0 release stored every container sipnab
  wrote from the captures in its repository, in each syntax: answered and
  failed calls, transfers, text messages, key presses, a call's legs in one
  container, `--redact`, the identity-only container of a deny header, and
  inline audio.
- The same release answered `422`, rule `4.1.10-session-must`, to a `0.5.0`
  container with its `sessions` removed.
- The 0.4.27 release stored the same containers, in each syntax, the same day.

## Signed and encrypted containers

- vcon-server stores an encrypted container without reading the vCon inside.
- It checks the vCon inside a signed container by the same rules as an
  unsigned one.
- With `signatures.require = true` in its configuration, it refuses a signed
  container that no trusted key signed. Its operator adds the public key of
  your `sign_cert` to `signatures.trusted_keys`, as a JWK.
  - An RSA `sign_key` signs `RS256`, the algorithm core-05 recommends, which
    vcon-server verifies from 0.4.27. Write the key's modulus and exponent as
    an `RSA` JWK: `{"keys": [{"kty": "RSA", "n": "<the modulus, base64url>", "e": "AQAB"}]}`.
  - An EC P-256 `sign_key` signs `ES256`, which vcon-server also verifies,
    from an `EC` JWK. See [Which key to choose](vcon-sign-encrypt.md#which-key-to-choose).
  - An ML-DSA `sign_key`, from sipnab 0.6.0 on, signs `ML-DSA-44`, `ML-DSA-65`
    or `ML-DSA-87`. Its JWK has the `kty` `AKP`
    ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)). vcon-server
    0.5.0 does not verify it: look in the release notes of vcon-server for
    ML-DSA before you sign with one.
- With `signatures.require` on, vcon-server refuses an encrypted container,
  whose signature it cannot read, unless the tenant's `encrypted_vcons`
  setting is `accept`.
- The runs of 2026-12-16 stored one container a `sign_only` rule wrote and one
  an `encrypt_to` rule wrote, in each syntax, with `signatures.require` off.
- On 2026-12-17 the 0.5.0 release, with `signatures.require` on and the
  public key of sipnab's RSA `sign_key` trusted, verified and stored the
  `RS256` container. It stored the `RSA-OAEP` container under
  `encrypted_vcons = "accept"`, and answered `bad-signature` to the same call
  signed by a key it did not trust.

## Put the key in a file

vcon-server takes the key as `Authorization: Bearer <token>`. The `generic`
kind sends the header line exactly as the file holds it, so write the whole
line. Only you may read the file:

```sh
# Run all of these, in order.
umask 077
printf 'Authorization: Bearer %s\n' "$VCON_KEY" > vcon-server.auth
```

- The forwarder refuses a file other users can read or write, and exits `2`.
- It never prints the key, and removes it from any answer it keeps.
- `SIPNAB_VCON_FORWARD_AUTH` can hold the same line instead of the file.

## Send them

`STORE` below is the server's address. Set it to yours.

```sh
# Run all of these, in order.
STORE=https://vcon.example.net:8443
sipnab --vcon-forward spool \
  --vcon-forward-url "$STORE/vcons" \
  --vcon-forward-auth-file vcon-server.auth \
  --vcon-forward-ca ca.pem \
  --vcon-forward-content-type application/vcon \
  --vcon-forward-once
echo "exit $?"
```

What each flag does here:

| Flag | Why |
|---|---|
| `--vcon-forward-url "$STORE/vcons"` | The `generic` kind, the default, posts to the URL as written. `/vcons` is vcon-server's ingest route |
| `--vcon-forward-auth-file vcon-server.auth` | The `Authorization: Bearer` line |
| `--vcon-forward-ca ca.pem` | Trust the private CA, and only it. Use `--vcon-forward-extra-ca` instead to trust the host's CA bundle as well |
| `--vcon-forward-content-type application/vcon` | The media type vcon-server serves vCons with. It took `application/json` too in the run above |
| `--vcon-forward-once` | One pass, then exit. Leave it out to keep watching the spool |

For each container, the forwarder logs a `delivered` line with the store's
answer and moves the file to `spool/delivered`:

```text
INFO sipnab::app::vcon_forward: vCon forwarder watching 'spool', delivering to https://localhost:8443/vcons
INFO sipnab::app::vcon_forward: delivered test-call-1_192.0.2.1-d3da5f38d2fde06a.vcon.json: POST https://localhost:8443/vcons answered 201; moved to 'spool/delivered'
```

vcon-server answers `201` for a uuid it did not hold, and `200` for the same
container sent again. Both count as delivered. With `--vcon-forward-once`,
the exit status is:

- `0` when the store accepted every container, or there was none;
- `1` when the store refused any container, or any is still waiting;
- `3` when the store answered `401` or `403`.

The same settings can live in `sipnab.toml`:

```toml
[vcon_forward]
url = "https://vcon.example.net:8443/vcons"
auth_file = "/etc/sipnab/secrets/vcon-forward.auth"
ca = "/etc/sipnab/ca.pem"
content_type = "application/vcon"
```

## Check that the store holds each container

Read the spool's counts without sending anything:

```sh
sipnab --vcon-spool-status spool
```

The delivery worked when `pending` and `failed` are `0` and `delivered` is the
number of containers the export wrote.

Then read one back by its uuid, with the same key file and CA. The `generic`
kind takes a URL template holding `{uuid}`. The uuid is the container's
`uuid` member. sipnab derives it from the call and from the host that wrote
it, so yours differs from the one in the log below. `jq` reads it:

```sh
# Run all of these, in order.
UUID=$(jq -r .uuid spool/delivered/test-call-1_192.0.2.1-d3da5f38d2fde06a.vcon.json)
sipnab --vcon-fetch "$UUID" \
  --vcon-fetch-url "$STORE/vcons/{uuid}" \
  --vcon-fetch-auth-file vcon-server.auth --vcon-fetch-ca ca.pem \
  --vcon-fetch-out fetched
cmp "fetched/$UUID.vcon.json" \
  spool/delivered/test-call-1_192.0.2.1-d3da5f38d2fde06a.vcon.json && echo same
```

The fetcher logs one line, and `cmp` finds the stored container identical to
the one sipnab sent:

```text
INFO sipnab::app::vcon_fetch: 018bcfe5-6800-834d-872c-02716ccaa297: written to fetched/018bcfe5-6800-834d-872c-02716ccaa297.vcon.json
same
```

## Run it as a service

The forwarder is a long-running process of its own: drop
`--vcon-forward-once`. In a container, beside the capture that writes the
spool, run this command. It ran on 2026-12-13 with the published images
`ghcr.io/normb/sipnab:0.5.285` and `0.5.287`, against vcon-server 0.4.25:

```sh
docker run -d --name sipnab-forward --restart unless-stopped \
  --network host --user root \
  --cap-drop ALL --cap-add SETUID --cap-add SETGID \
  -v sipnab-spool:/var/spool/sipnab-vcon \
  -v sipnab-secrets:/etc/sipnab/secrets:ro \
  -v /etc/sipnab/ca.pem:/etc/sipnab/ca.pem:ro \
  ghcr.io/normb/sipnab:0.5.285 -F --user sipnab \
  --vcon-forward /var/spool/sipnab-vcon/all \
  --vcon-forward-url https://localhost:8443/vcons \
  --vcon-forward-auth-file /etc/sipnab/secrets/vcon-forward.auth \
  --vcon-forward-ca /etc/sipnab/ca.pem \
  --vcon-forward-content-type application/vcon
```

- `-F` keeps it in the foreground, so the container's log is its log.
- `--user root` before the image starts it as root. The image's own user is
  `sipnab`, which cannot read a key file that root owns with mode 0600: without
  it, the forwarder stops at once with
  `--vcon-forward-auth-file '/etc/sipnab/secrets/vcon-forward.auth': Permission denied (os error 13)`.
- Started as root, it reads the key file and the CA as root, then runs as
  `--user sipnab`, which must own the spool.
  [Run the forwarder or the fetcher from root](vcon-store.md#run-the-forwarder-or-the-fetcher-from-root)
  says more.
- `--cap-add SETUID --cap-add SETGID` let it change to that user. Under
  `--cap-drop ALL` alone, it stops with
  `failed to drop privileges: setgroups failed: Operation not permitted (os error 1)`.
- `--network host` lets `localhost` reach a vcon-server that publishes `8443`
  on the host's loopback.

[Run sipnab as a service](run-as-a-service.md) covers a systemd unit. The
forwarder's flags are the same there.

## When something does not work

- **A container lands in `spool/failed` with status `409`.**
  - vcon-server already holds another container under that uuid:
    `Another vCon holds the uuid`. The log line reads:

    ```text
    WARN sipnab::app::vcon_forward: refused a.vcon.json: POST https://localhost:8443/vcons answered 409; moved to 'spool/failed' beside a.vcon.json.error.json. Why: the store holds another vCon with this uuid, and whether that one holds as much as this one could not be read: GET https://localhost:8443/vcons/018bcfe5-6800-834d-872c-02716ccaa297 answered 403. Give the key the scope to read
    ```

  - sipnab writes a call again when it has more to say of it. The forwarder
    replaces the stored vCon with a `PUT` that names the stored version in
    `If-Match`, as vcon-server requires. It does so only when the new version
    holds everything the stored one does.
  - A key with the `write` scope is enough for the containers this release
    delivered. The forwarder keeps vcon-server's `ETag` beside them, in
    `<uuid>.etag`. For a container an earlier release delivered, the forwarder
    reads the stored vCon, so the key also needs the `read` scope.
  - [Find and resend refused containers](vcon-deliver.md#find-and-resend-refused-containers)
    says how to send it again.
- **A container lands in `spool/failed` with status `422`.**
  - vcon-server read the container and found that it breaks a rule the server
    checks. The log line reads:

    ```text
    WARN sipnab::app::vcon_forward: refused c.vcon.json: POST https://localhost:8443/vcons answered 422; moved to 'spool/failed' beside c.vcon.json.error.json. Why: The vCon has no uuid
    ```

  - The run exits `1`. The forwarder does not send that container again,
    because the same bytes get the same answer.
  - `spool/failed/c.vcon.json.error.json` holds the answer. Its `body` is
    vcon-server's problem document, and the last part of `type` names the
    rule. For a container with no `uuid`, the `body` reads:

    ```json
    {"status":422,"title":"The vCon has no uuid","type":"https://vcon-server.com/problems/missing-uuid"}
    ```

  - `sipnab --vcon-spool-status spool` prints that record for each container
    in `spool/failed`.
  - What to do depends on the `type`:

    | The `type` ends with | What it means | What to do |
    |---|---|---|
    | `missing-uuid`, `bad-uuid` or `missing-created-at` | The vCon lacks `uuid` or `created_at`, or its `uuid` is not in the text form of a UUID | sipnab writes both members. Find the program that wrote or changed the file, and correct it |
    | `not-json`, `duplicate-member`, `no-form`, `too-deep` or `not-a-vcon` | The file is not a vCon the server can read | Keep every file that is not a complete container out of `spool` |
    | `uuid-mismatch` | A signature's header names another `uuid` than the vCon it signs | sipnab refuses the same container ([The uuid a signature names](vcon-analyze.md#the-uuid-a-signature-names)). Sign the vCon again |
    | `bad-payload`, `bad-signature`, `bad-jws`, `bad-jwe`, `missing-algorithm`, `alg-none`, `repeated-header-parameter`, `missing-chain` or `bad-chain` | A signed or encrypted container breaks a rule for its members, its headers or its signer | Read the `title`. Correct the program that signed or encrypted the container |
    | `bad-critical` or `unsupported-extension` | `critical` is not a list of names, or it names an extension the server does not support | sipnab writes no `critical`. Find the program that added it |
    | `analysis-unsourced` or `voice-unspecified` | The tenant's settings require a member the container lacks | Ask the server's operator which setting applies |

  - A newer vcon-server checks more rules than an older one. So a container
    that one release stored can get `422` from the next. Act on the `type` in
    the record, not on this table, when the two differ.
  - After you correct the cause, export the call again, or move the corrected
    file from `spool/failed` into `spool`. Then run the forwarder again.
- **The forwarder exits `3` and logs `answered 401`.**
  - The key is wrong, revoked or expired, or the file does not hold the
    `Authorization: Bearer` line. Every container stays in `spool`.

    ```text
    ERROR sipnab::app::vcon_forward: vCon forwarder stopped: POST https://localhost:8443/vcons answered 401 for b.vcon.json: "{"status":401,"title":"A valid bearer key is needed","type":"https://vcon-server.com/problems/unauthorized"}". A 401 refuses the credentials or the client for every container alike, so nothing more is sent and every container stays in the spool. Check the credential, and that nothing replaces the User-Agent: a Cloudflare front refuses some clients with a 403 whose body names error code 1010
    ```

  - vcon-server answers `403` to a key without the `write` scope, and the
    forwarder stops the same way.
- **The log says `invalid peer certificate: UnknownIssuer; will retry`.**
  - The forwarder does not trust the server's certificate: `--vcon-forward-ca`
    is missing or names another CA. The container waits in `spool`.

    ```text
    WARN sipnab::app::vcon_forward: b.vcon.json: https://localhost:8443/vcons not reached: sending: invalid peer certificate: UnknownIssuer; will retry
    ```

- **The forwarder exits `2` and names the auth file's mode.**
  - Other users can read the key file. Run `chmod 600` on it.
