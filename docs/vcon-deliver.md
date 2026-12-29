# Deliver and fetch vCons

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

sipnab writes containers into a directory, the **spool**. A second sipnab process
sends them to a store, and can fetch them back. This page has the rules of the
spool, the sending and the fetching.

For a guide with one store from start to end, take
[Store sipnab's vCons in vcon-server](vcon-server-store.md) or
[Send sipnab's vCons to vcon.store](vcon-store.md).

## Before you start

- **A sipnab binary with the `vcon` feature.** `sipnab --version` lists it. The
  release packages have it, the static musl build does not. See
  [Check that the binary carries the export](vcon.md#check-that-the-binary-carries-the-export).
- **A directory with containers.** `--export-vcon-dir` or a
  [rule](vcon-rules.md) writes one.
- **A store, its URL and a key** that the store gave you. To set one up on this
  machine, see [Add a vCon server](vcon-server.md).
- **A change on another system:** the store keeps a copy of each container, with
  the names, numbers and audio in it. Decide first what may leave this machine.

## Send one container

This writes the completed call of a sample capture into `spool`. It is a test
call:

```sh
# Run all of these, in order.
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap
sipnab -N -I sip-rtp-g711.pcap --export-vcon-when "state == 'Completed'" --export-vcon-dir spool --no-cli-print --quiet
```

```text
Wrote 1 vCon container(s) to 'spool'.
```

Put the store's key in a file that only you can read. `$KEY` stands for the key:

```sh
# Run all of these, in order.
umask 077
printf '%s\n' "$KEY" > conserver.key
```

Send what is in the spool. This is for a conserver or a vcon-server on this
machine. `--allow-http` permits plain HTTP to this machine only. For a store
elsewhere, give an `https://` URL and leave it out:

```sh
sipnab --vcon-forward spool --vcon-forward-once --vcon-forward-kind conserver \
  --allow-http --vcon-forward-url http://127.0.0.1:8000 \
  --vcon-forward-auth-file conserver.key
```

The last line that it logs is:

```text
vCon forwarder: 1 delivered, 0 refused, 0 still waiting
```

## Check that it worked

Ask for the state of the spool, here with [jq](https://jqlang.org/) to show the
three counts:

```sh
sipnab --vcon-spool-status spool | jq -c '{pending, delivered, failed}'
```

```json
{"pending":0,"delivered":1,"failed":0}
```

The file is now in `spool/delivered`. "Delivered" means that the store
answered with success. To be sure that it kept the call, [fetch it back](#fetch-one).

## The spool contract, for a bridge that consumes it

`--export-vcon-dir` is a queue, and it never runs alone.

- It pairs with `--export-vcon-when`. That flag names the dialogs to emit, in the same expression
  language `--filter` speaks.
- Each flag requires the other.
- `--export-vcon-when` conflicts with the single-call `--export-vcon`.
  - One writes a container per matching dialog.
  - The other writes exactly one.

```bash
sipnab -N -d eth0 --export-vcon-when "state == 'Failed'" --export-vcon-dir /var/spool/vcon
```

The capture process never sends a container anywhere.

- The export path writes files and makes no outbound connection.
- Delivering them to a store is the job of a separate process that watches the directory.
- sipnab includes one, `sipnab --vcon-forward`.
  [Deliver the spool to a store](#deliver-the-spool-to-a-store) describes it.
- Any other program can do the same job.

These are the guarantees a forwarder may rely on.

**When a container appears depends on where the calls come from.**

- On a live capture (`-d` or `--hep-listen`), sipnab writes a matching call's
  container while it keeps capturing.
  - It checks every five seconds.
  - It writes a call once the call has ended and has been quiet for five seconds.
    Ended means Completed, Canceled, Failed, Redirected, Expired or Terminated.
  - Expect the container about ten seconds after the call's last message, at the latest.
  - The call can change after that. [When a call changes after sipnab wrote it](#when-a-call-changes-after-sipnab-wrote-it)
    says when sipnab writes it again.
- sipnab writes a call that has not ended once it has carried no SIP message
  and no RTP packet for 120 seconds.
  - This covers a call whose BYE sipnab never saw. For example, a phone lost power, or the capture point missed the
    packet.
  - Without it, sipnab would never write that call.
  - The container's `call_ended` field is `false`. Its completeness note says the call had not
    ended when sipnab wrote it (see
    [When the call had not ended](vcon-read.md#when-the-call-had-not-ended)).
  - If the BYE, or any other new message, arrives later, sipnab writes the call again.
  - sipnab writes a call on hold with no media for 120 seconds early, in the same way.
  - Idle compaction keeps a quiet call's opening request and outcome. It drops the messages between them.
    - It runs after `[limits] idle_compact_after_secs` (600 seconds by default).
    - So it does not reach a call before the live export writes it.
    - A live export run with that setting below 120 seconds warns at startup. Compaction could then
      drop a call's middle messages before sipnab writes its container.
- A live capture that you stop writes nothing more. Stop means `systemctl stop`, SIGTERM, Ctrl-C, or an MCP
  client that goes away.
  - sipnab does not write calls it had not yet written on the way out. Stopping sipnab must leave
    no call data behind.
- A live run can end on its own (`--duration`, `--autostop`).
  - It writes the matching calls the checks had not reached yet.
  - It does not write a second copy of any container already written.
  - Its last line counts both, for example `Wrote no further vCon containers to 'spool'
    at the end of the run; 1 container(s) were written there as their calls
    ended.`
- With `-I`, sipnab reads the whole capture and writes every container at the
  end, as before.

sipnab refuses some flags on a live capture:

- `--redact`, `--redact-map` and `--content-deny-tombstone` with `--export-vcon-when`,
- `--redact` and `--redact-map` with `--export-vcon`.

These flags write their files at the end of the run. A stopped live run never gets there. Use them with `-I`.

### When a call changes after sipnab wrote it

A message can arrive after a live export wrote the call: the BYE of a call
whose media stopped long before, or a late answer. sipnab compares what the
call holds now with what its container holds:

| The call now has | sipnab |
|---|---|
| Nothing the container lacks, such as a retransmission only | writes nothing, and counts it in `sipnab_vcon_versions_unchanged_total` |
| More, and everything the container holds | writes the call again, under the same name and `uuid` |
| More, but no longer part of what the container holds, such as audio that `[limits] max_audio_bytes` released | keeps the container, writes the new version beside it as `<container>.withheld`, and logs one warning that names the call |

A `.withheld` file is a vCon with the late messages, for a person to read. No
forwarder sends it, because its name does not end in `.json`, and nothing
deletes it but you. sipnab writes it when the call ends or goes quiet, and
again only when the call has more to say after that. Its audio file, for
`audio = "url"`, has `-withheld` in its name. `--export-vcon` writes the file
beside `--vcon-out`. On stdout there is only the warning.

A new version says that it replaces the first:

- It keeps the `uuid` and the `created_at`, and carries `updated_at`, the time of this write.
  The first version has no `updated_at`, unless the rule is `live = true`.
- Its `sipnab-capture-completeness` attachment has a `replaces` member. For example:

  ```json
  "replaces": {
    "written_at": "2026-01-05T12:02:10+00:00",
    "because": "the call ended"
  }
  ```

- A rule with `live = true` writes versions all through a call, and adds no `replaces`.
  The table applies to it from the version of the ended call on, which it always writes.
- A rule that seals its containers also gives the new version a `uuid` of its own and `amended_from`. See
  [Encrypt what a rule writes](vcon-sign-encrypt.md#encrypt-what-a-rule-writes).

So that a later version has the audio of the first, sipnab keeps the audio of
a written call:

- for 32 seconds after the last message and the last RTP packet of a call that
  ended, the longest a sender repeats a SIP message;
- for `--active-idle-window` (3600 seconds by default) after the last message
  or RTP packet of a call that did not end.

`[limits] max_audio_bytes` bounds all of it.

### When two calls use one Call-ID

[RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) asks for a Call-ID no other call uses. Load generators, replayed
captures and some systems that count Call-IDs from a process number use one
again. sipnab takes the later call as a call of its
own, with its own container:

- Its `uuid` comes from its own first message, so it is the same whichever
  call sipnab saw first.
- `sip_call_id` is the Call-ID on the wire.
- The file name has `_call_2`, `_call_3` and so on after the Call-ID. When the
  spool still holds another call's container under a name, the new file has
  the `uuid` in its name.
- Everywhere sipnab names a call by its Call-ID, the later call is
  `<Call-ID>;call=2`. Give that to `--export-vcon`, to the REST API or to an
  MCP tool. The Call-ID alone names the oldest of them that sipnab still holds.

In doubt, sipnab keeps one call. An INVITE without a `To` tag starts a later
call only 32 seconds or more after the last message of the first one, and only
when one of these holds:

- The first call ended with a BYE.
- The INVITE is the first call's own again, with the same CSeq and Via branch,
  more than 64 seconds after that message.
- The first call ended without an answer, and the INVITE comes from another
  caller (`From` tag).

So these stay one call:

- a proxy that tries one target after another, whatever the time between them;
- two calls that use one Call-ID at the same time, or within 32 seconds. The
  vCon then holds what the second one adds to the first. When the second only
  repeats the messages of the first, as a replayed capture does, sipnab writes
  nothing for it and counts it in `sipnab_vcon_versions_unchanged_total`.

`--dialog-track branch` groups by transaction, so these rules do not apply to it.

**A name resolves to a whole container, or to nothing.** Every write:

- stages the bytes under a dot-prefixed sibling,
- flushes them to the filesystem,
- renames into place.

So a reader polling the directory never sees a truncated
container. A write that fails leaves the previous one intact. The staging
file is in the destination directory itself, so the rename stays within one
filesystem.

**Delete a staging file left behind.**

- sipnab writes it as `.<container>.partial`. So an ordinary listing and a `*.json` glob both skip
  it.
- A failed write removes it.
- One left behind means sipnab stopped mid-write. Deleting it is safe.

**Names are stable, and sipnab reuses them.** A container's file name comes
from its Call-ID:

- An underscore replaces every character outside `[A-Za-z0-9._-]`.
- An underscore also replaces a leading dot. So no container name starts with one.
- The name ends in a hyphen, 16 hexadecimal characters of the SHA-256 of the Call-ID,
  and `.vcon.json`. An example is `1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json`.
- Re-exporting the same dialog to the same directory overwrites its file.
  - It does not accumulate a second one.
  - That is what makes the directory a queue and not a log.

Two dialogs can have Call-IDs that differ only outside that character set, or only
beyond the first 180 characters. They still get two names:

- The readable part of the name can match.
- The SHA-256 suffix differs.

**With `--redact`, the name is `<uuid>.vcon.json`, with the redacted `uuid`.**

- So the original Call-ID and the host address inside it appear in none of these:
  - the spool,
  - the `--vcon-digest` lines,
  - the forwarder's `delivered/` and `failed/` directories and log lines.
- The name matches the `uuid` inside the container. Releases before 0.6.1 made
  the name from a pseudonym of the Call-ID, which joined the calls of one host.
- With the same `--redact-key-file`, a re-export produces the same
  name and overwrites the file.
- An encrypted or signed container has its `uuid` as its name with or without `--redact`.

**A container is complete when it appears.** There is no partial state, no
lock file and no sentinel to wait for. Read it, forward it, delete it.

**Deleting is the consumer's job.** sipnab never removes a container it wrote.
So a spool nobody drains grows without bound.

**Reconcile the spool with `--vcon-digest`.** The flag prints a SHA-256 of
every container written on standard output, in `sha256sum` format. Each line
names the file relative to the spool directory, so run the check from inside
it:

```sh
sipnab -N -I sip-rtp-g711.pcap --export-vcon-when 'method == "INVITE"' --export-vcon-dir spool --vcon-digest --no-cli-print --quiet > SHA256SUMS
```

```text
Wrote 2 vCon container(s) to 'spool'.
```

```sh
cd spool && sha256sum -c ../SHA256SUMS
```

```text
1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json: OK
1-1968_10.0.2.20-cdd887baa4507e9a.vcon.json: OK
```

The digest is not a signature, and it is outside the container. It matches
the file sipnab wrote, not the object a store holds after it adds fields on
ingest. To sign the container itself, use a rule with `sign_only` or
`encrypt_to` (see [Sign without encrypting](vcon-sign-encrypt.md#sign-without-encrypting)).

### Stop writing call content partway through a run

You can tell a running capture to stop writing call content, and to start
again, without a restart. Use it when someone asks you to stop recording calls
while the capture itself must go on. It stops every writer of call content:

- vCon containers (`--export-vcon-when`, `--export-vcon`, `[[vcon.rule]]`),
- the `-O` pcap,
- `--export-audio`,
- the MCP tools that write into `--mcp-file-root`.

[What the gate covers](api-routes-server.md#get-v1persistence) lists what it does not
stop, such as what leaves the host over the network.

**Before you start.**

- The run writes call content with one of those writers, and serves the REST
  API (`--api`). The `api` feature is in every release package, and the
  `vcon` feature is in the ones [Before you start](vcon.md#before-you-start) names.
- The control is `GET` and `POST /v1/persistence`. Any token the API accepts
  can use it.
- It only narrows. A run started without any of those writers reports
  `"authorized": false`, and no request makes it write.
- In sipnab 0.5.232 and earlier the control stops vCon containers only:
  `-O`, `--export-audio` and the MCP file tools go on writing, and a run whose
  only writer is `-O` reports `"authorized": false`. From 0.5.233 the
  control stops them all.
- In sipnab 0.5.232 and earlier, a run that writes through `[[vcon.rule]]`
  and serves `--api` reports `"authorized": false` from the start, and its
  rules write no container.
  [#630](https://github.com/NormB/sipnab/pull/630) fixes it in 0.5.233.
  On 0.5.232 and earlier, use `--export-vcon-when` on a run that
  serves the API.

**Steps.** This run takes its calls from a HEP listener, so it keeps
running while calls come and go. [Collect and forward
HEP](hep.md#have-your-sip-server-send-hep) has the lines a SIP server needs to
send it:

```sh
# Run all of these, in order.
export SIPNAB_API_KEY="$(openssl rand -hex 32)"
sipnab -N --no-cli-print -L 127.0.0.1:19060 \
  --export-vcon-when "state == 'Completed'" --export-vcon-dir live-spool \
  -O live.pcap --api 127.0.0.1:18080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem &
sleep 2
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" -H 'Content-Type: application/json' \
  -d '{"enabled":false}' https://127.0.0.1:18080/v1/persistence
```

```json
{"authorized":true,"enabled":false}
```

Send it a call. Here a second sipnab replays sipnab's test call,
[`tests/fixtures/sip_call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip_call.pcap), to the listener as HEP:

```sh
sipnab -N --no-cli-print --quiet -I tests/fixtures/sip_call.pcap -H 127.0.0.1:19060
```

**Verify.** Fifteen seconds after the call ended, `live-spool` was still
empty, and `GET /v1/persistence` answered
`{"authorized":true,"enabled":false}`.

To start writing again:

```sh
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" -H 'Content-Type: application/json' \
  -d '{"enabled":true}' https://127.0.0.1:18080/v1/persistence
```

What happened to the call that ended while writing was off:

- **The run still held it.** sipnab wrote it on the next sweep after
  `{"enabled":true}`, within about ten seconds. Its `capture_completeness`
  says `"gate_closed_during_run": true`
  ([When a container is missing on purpose](vcon-read.md#when-a-container-is-missing-on-purpose)).
- **The run ended first.** A run with `--duration 20` that ended with writing
  off wrote no container for the call. Turning writing back on after the end
  wrote nothing either.

So turning writing off holds containers back while the run keeps the calls.
A run that ends before you turn writing back on writes none of them.

The `-O` pcap is different: a packet captured while writing is off is never
written, even after writing is back on. Stop the run, the job the first
block started:

```sh
kill -INT %1
```

As it stops, it says how many packets the file left out:

```text
-O/--output holds a gap: 7 packet(s) were not written while persistence is off: an operator closed it with POST /v1/persistence {"enabled": false}
```

`sipnab -N -I live.pcap --report` lists no dialog: the call's seven SIP
messages arrived while writing was off.

Every result above is from a run of sipnab 0.5.299 on 2026-12-18.

**When it does not work.**

- `{"authorized":false,"enabled":false}`, and `{"enabled":true}` changes
  nothing: the run started without any writer of call content. Restart it
  with one. On sipnab 0.5.232 and earlier only the vCon writers count, and a
  `[[vcon.rule]]` does not; see the notes above.
- `400`: the body is not exactly `{"enabled": true}` or `{"enabled": false}`.
- `401`: the token is missing, wrong or expired.
  [POST /v1/persistence](api-routes-server.md#post-v1persistence) lists every answer.

## Deliver the spool to a store

`sipnab --vcon-forward` is a second sipnab process, started on its own.

- It delivers the containers in an `--export-vcon-dir` spool to a vCon store over
  HTTP or HTTPS.
- It needs the `vcon` feature, like the export. The glibc and macOS release
  builds and the `-noaudio` packages carry it. The static musl tarballs do not.
- It captures nothing. sipnab refuses `--vcon-forward` beside any of these:
  - `-d`, `-I`, `--hep-listen`,
  - a capture filter,
  - a listener,
  - an export flag.
- So the capture process keeps making no outbound connection.

Captures carry personal data, and a store belongs to another party. Decide
what may leave the machine before you forward anything:

- `--redact` on the export replaces identities and addresses with references, as [Redact a container](vcon.md#redact-a-container) says.
- [What may you conclude](vcon-read.md#someone-handed-you-a-sipnab-vcon-what-may-you-conclude)
  lists what a container carries.

### Run it

The forwarder needs two things:

- where the store is,
- the credential that authenticates you.

Give the store's URL once, in a shell variable. Put the
one header that authenticates you in a file that only you can read.

- The forwarder refuses the file when your group or other users can read it.
  This is the same rule sipnab applies to its other secret files.
- The file holds one line, `Header-Name: value`:

```sh
# Run all of these, in order.
STORE_URL='http://127.0.0.1:8000/vcon/external-ingress?ingress_list=sipnab'
umask 077
printf 'x-conserver-api-token: %s\n' "$KEY" > vcon-forward.auth
sipnab --vcon-forward ./spool --allow-http --vcon-forward-url "$STORE_URL" \
  --vcon-forward-auth-file vcon-forward.auth --vcon-forward-once
echo "exit $?"
```

`$KEY` is the key the store gave you. `--allow-http` permits plain HTTP to this
machine only. Leave it out for an `https://` URL.

- For a store that takes a bearer token, the line is `Authorization: Bearer <token>` instead.
- The value never appears in a log line, an error message or a failure record.
- The forwarder removes it from any store answer it keeps, even one that echoes the request back.

The credential can come from the environment instead of a file.

- `SIPNAB_VCON_FORWARD_AUTH` holds exactly what the file would hold.
- The `--vcon-forward-auth` flag takes the same value.
  - But a flag's value is visible in the process list to other users of the host.
  - So prefer the variable or the file.
- The credential has one source.
  - sipnab refuses the variable or the flag beside `--vcon-forward-auth-file` or `[vcon_forward] auth_file`.
  - It refuses an empty one.
- A capture run ignores the variable.

```sh
# Run all of these, in order.
export SIPNAB_VCON_FORWARD_AUTH="x-conserver-api-token: $KEY"
sipnab --vcon-forward ./spool --allow-http --vcon-forward-url "$STORE_URL" --vcon-forward-once
```

`--vcon-forward-once` makes one pass and exits. The exit codes are:

- `0` when the store accepted every container, or the spool held none,
- `1` when the store refused one, or one is still waiting,
- `2` when sipnab refuses a setting given on the command line,
- `3` when the store refused the credentials or the client.

Some configuration errors exit differently:

- A config file sipnab refuses exits `1`, as on any run.
- So does an `[vcon_forward]
  auth_file` that sipnab cannot read or that holds no credential.
- The same file named by `--vcon-forward-auth-file` exits `2`.

Without `--vcon-forward-once`, the forwarder makes a pass every
`--vcon-forward-interval` seconds (default 5) until SIGTERM or SIGINT.

- Stopping it means stopping. It sends nothing more after the signal.
- A container it had not reached stays in the spool for the next run.

### Choose the store kind

Stores differ in three ways:

- where they take a container,
- how they authenticate,
- what they answer for a uuid they hold.

`--vcon-forward-kind` (or `[vcon_forward] kind`) names the kind of store.

- The kind supplies those values.
- So you give the store's base URL and the bare key:

| Kind | Ingest path added to a base URL | The header a bare key goes in | A uuid it holds |
|---|---|---|---|
| `generic` (default) | none: the URL is the endpoint | not accepted: give `Header-Name: value` | not measured |
| `vcon-store` | `/v1/vcons` | `Authorization: Bearer <key>` | `409`: see [When the store already holds the uuid](#when-the-store-already-holds-the-uuid) |
| `conserver` | `/vcon/external-ingress?ingress_list=sipnab` | `x-conserver-api-token: <key>` | `204`, and the store replaces its copy |

No kind changes the container sent. The last column is what each store
answered in a measurement. For vcon.store, see
[Replace a container the store already holds](vcon-store.md#replace-a-container-the-store-already-holds). A
conserver also answers `422` for a body that is not JSON or has no `uuid`, and
`403` for a missing or wrong key.

Every kind counts any `2xx` as delivered. The
`sipnab` ingress list is the one that
[Run sipnab with a vCon server](vcon-sipnab.md) creates.

An explicit setting overrides each value the kind supplies:

- A URL that names a path is the endpoint as written.
  - The kind adds its path only to a URL with none (`https://api.vcon.store`, not
    `https://api.vcon.store/v1/vcons`).
- The forwarder sends a credential that is a full `Header-Name: value` line as
  written.
  - The kind forms the header only from a bare key.
  - So give a key that itself holds a colon as the full line.
- `--vcon-forward-replace-url` applies to any kind. No kind sets one.

```sh
# Run all of these, in order.
STORE_URL=http://127.0.0.1:8000
umask 077
printf '%s\n' "$KEY" > conserver.key
sipnab --vcon-forward ./spool --vcon-forward-kind conserver \
  --allow-http --vcon-forward-url "$STORE_URL" --vcon-forward-auth-file conserver.key \
  --vcon-forward-once
```

### Write the previous syntax for a store that needs it

sipnab writes vCon `0.5.0`, the syntax of draft-ietf-vcon-vcon-core-05. A
store that accepts only `0.4.0` refuses those containers. For such a store,
set `syntax` in the `[vcon]` section of the configuration file:

```toml
[vcon]
syntax = "0.4.0"
```

- Every container the process writes then names `0.4.0` and follows
  draft-ietf-vcon-vcon-core-04.
  - That holds for every door: `--export-vcon`, `--export-vcon-when`, each
    `[[vcon.rule]]`, `GET /v1/dialogs/{call_id}/vcon`, the MCP `export_vcon`
    tool and the `vcon` member of an enrichment request.
  - A signed or encrypted container holds a `0.4.0` vCon inside.
- The containers are the ones sipnab 0.5.295 wrote, the last release that
  wrote `0.4.0`.
  - [`tests/vcon_syntax_0_4_0_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/vcon_syntax_0_4_0_test.rs)
    compares them byte for byte with what the released 0.5.295 binary wrote
    from every capture in the repository.
  - Three things differ: the sipnab version a container carries, the time
    of the run, and the `parties` of a recording of two channels. 0.5.295 left
    `parties` out when it could not attribute a channel, against section 4.3.4
    of the draft.
  - A `--redact` export differs on purpose: 0.5.295 left identities in it
    ([Redact a container](vcon.md#redact-a-container)).
- **This is a deprecated setting.** sipnab logs one warning at startup when
  it finds the key, and a later release removes it. Delete the key once your
  store accepts `0.5.0`.
- The key has no flag and no environment variable. sipnab refuses any value
  other than `"0.5.0"` and `"0.4.0"` at startup, with exit 1, and names both.
- The setting changes what sipnab writes. It reads both versions either way:
  `-I`, `--vcon-validate`, `--vcon-fetch` and the other readers.

What each store answered to each syntax:

| Store | Checked | The default, `0.5.0` | `syntax = "0.4.0"` |
|---|---|---|---|
| vcon.store, the hosted service | 2026-12-16 | `400`, `vcon must be "0.4.0" when present` | Needed. It is the syntax the service accepts |
| vcon-server 0.5.0 | 2026-12-16 | `201`, checked against the rules of draft-ietf-vcon-vcon-core-05 | `201`, checked against the rules of draft-ietf-vcon-vcon-core-04. Not needed |
| vcon-server 0.4.27 and earlier | 2026-12-16, with 0.4.27 | `201`. It checks the rules of neither draft | `201`. Not needed |
| A self-hosted conserver, vcon library 0.9.2 | 2026-12-16 | `201`, and it returned `sessions` and `events` as sent | Not needed |

- The vcon-server rows are runs of
  [`tests/vcon_server_peer_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/vcon_server_peer_test.rs)
  against the two release binaries, with every container sipnab writes from
  the captures in its repository, in each syntax.
- The vcon.store and conserver rows are one `0.5.0` container, exported from
  [`tests/fixtures/sip_call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip_call.pcap).

A `0.4.0` container says the same call with other members:

| `0.5.0` | `0.4.0` |
|---|---|
| `sessions[]`: one Session Object per SIP dialog, with `start`, `duration`, `parties`, `originator` and `session_id` | No `sessions`. `session_id` and `originator` are on the Dialog Object |
| `events[]`, each with `type` and `sessions` | `party_history` on the signaling Dialog Object, each entry with `event` |
| A `blind-transfer` or `consultative-transfer` event for each REFER the capture shows accepted | A `transfer` Dialog Object for the first REFER, accepted or not, and a placeholder `recording` beside an attended one |
| A recording that lost its first frames is `dialog[0]`; the Session Object has the call's `start` and `duration` | A `recording-set` at `dialog[0]` with the call's `start` and `duration`, and the recording after it |
| A `text` object's `parties` is its sender; an `incomplete` object's, the caller | The sender then the receiver; both parties |
| `redacted_from`, `amended_from` | `redacted`, `amended` |

The other sections of this page describe `0.5.0`.

### Keep the settings in sipnab.toml

Every forwarder flag has a key in the `[vcon_forward]` section of the
[config file](config-reference.md#vcon_forward). The exceptions are `--vcon-forward`, `--vcon-forward-once` and
`--vcon-forward-auth`.

- A flag overrides its key.
- So a file holds the standing settings, and a command line changes one for one run:

```toml
[vcon_forward]
kind = "conserver"
allow_http = true
url = "http://127.0.0.1:8000"
auth_file = "/etc/sipnab/conserver.key"
done = "/var/spool/sipnab-vcon-sent"
failed = "/var/spool/sipnab-vcon-held"
interval = 5
```

```sh
sipnab --vcon-forward /var/spool/sipnab-vcon --config /etc/sipnab/vcon-forward.toml
```

sipnab checks each key by the rule its flag follows.

- Some errors stop any run that loads the file:
  - a number out of range,
  - an unknown kind,
  - a first back-off longer than the cap.
- A URL or a credential the forwarder cannot use stops the
  forwarder at startup. The message names the key.

### Deliver to two stores

One forwarder delivers to one store.

- It moves each container out of the spool once the store accepts it.
- So two forwarders cannot share one spool. The
  first would take every container from the second.

To deliver to two stores, chain them:

- The second forwarder's spool is the first one's delivered directory.
- Each has its own delivered directory.
- Run each as a process of its own, in two terminals or as two services.

The first delivers to a conserver:

```sh
sipnab --vcon-forward ./spool --vcon-forward-kind conserver \
  --allow-http --vcon-forward-url http://127.0.0.1:8000 --vcon-forward-auth-file conserver.key \
  --vcon-forward-done ./spool/delivered
```

The second delivers what the first delivered to vcon.store:

```sh
sipnab --vcon-forward ./spool/delivered --vcon-forward-kind vcon-store \
  --vcon-forward-url https://api.vcon.store --vcon-forward-auth-file vcon-store.key \
  --vcon-forward-done ./spool/delivered/vcon-store
```

A container reaches the second store only after the first accepted it.

- A container the first refused stays in the first one's failed directory.
- It never reaches the second.

### What it does with each container

The forwarder POSTs the file's bytes unchanged. It sends these headers:

- `Content-Type`:
  - `application/json` for a JSON container, or the type
    `--vcon-forward-content-type` (`[vcon_forward] content_type`) names:
    `application/vcon+json` or `application/vcon`;
  - `application/vcon+gzip` for a gzip format container, known by its first
    two bytes `1f 8b`, whatever that setting says.
    [draft-ietf-vcon-vcon-core-05 section 6.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.4)
    says a gzip vCon should carry the media type `application/vcon+gzip`
    wherever a media type travels, such as an HTTPS `Content-Type` header.
- `User-Agent: sipnab/<version>`,
- the header from the file.

Choose the content type for your store:

- Keep the default, `application/json`, for a conserver: a conserver answers
  `422` to a container sent as `application/vcon`, and accepts it as
  `application/json` or `application/vcon+json`.
- Set `application/vcon`, the type section 7.1 registers, for a store that
  asks for it.
- The forwarder reads the uuid a `409` replace needs from inside a gzip
  format container too.

**Keep gzip format files out of a conserver's spool.** A conserver answers
`500 Internal Server Error` to a gzip format body sent as
`Content-Type: application/vcon+gzip`, the type the forwarder sends. The
forwarder never sends `Content-Encoding`.

- sipnab's own rules never write the gzip format.
  - `compress = "gzip"` compresses the vCon inside the signed or encrypted
    form. That file is JSON, so the forwarder sends it as JSON.
  - Whether a conserver accepts a signed or encrypted container depends on
    its version: check with one container before you forward a spool.
- The forwarder retries a `5xx` the way it retries any `5xx`:
  - It leaves the file in the spool, and the back-off doubles up to
    `--vcon-forward-backoff-cap` (default 300 seconds).
  - It sets no limit on the number of tries. While the forwarder runs, the
    file draws a `500` at most once per back-off, and it never moves to
    `failed/`.
  - With `--vcon-forward-once`, the file stays in the spool and the run
    exits `1`.
  - The forwarder keeps the back-off in memory, so after a restart it starts
    again at `--vcon-forward-backoff-first`.

Before it sends a container, the forwarder runs sipnab's own check on it, the
one `--vcon-validate` runs. The forwarder does not send a container that
breaks a rule, and moves it to the failed directory.

Then it moves the file by the answer:

| The store answers | The forwarder |
|---|---|
| `2xx` | moves the file to `--vcon-forward-done`, `delivered/` in the spool by default, under its own name, and logs a `delivered` line |
| `401` or `403` | stops. The answer refuses the credentials or the client, so every container would draw it: the forwarder sends nothing more, moves no file, logs one error line naming the status and the first 200 bytes of the answer, and exits `3`, with or without `--vcon-forward-once` |
| `409`: the store holds another container with this `uuid` | compares the two. See [When the store already holds the uuid](#when-the-store-already-holds-the-uuid) |
| any other `4xx` | moves the file to `--vcon-forward-failed`, `failed/` in the spool by default, beside `<name>.error.json`, and logs one line naming the file, the status and the reason |
| `5xx`, a timeout, or no connection | leaves the file in the spool and tries it again after `--vcon-forward-backoff-first` seconds (default 2), then twice that, and so on up to `--vcon-forward-backoff-cap` seconds (default 300). The other containers are not held up |

`<name>.error.json` holds:

- the status,
- the method and URL,
- the first `--vcon-forward-max-error-body` bytes (default 8192) of the store's answer,
- `reason`: why, in words. The log line ends with the same words. It quotes at
  most 500 bytes of the store's answer (`MAX_WORDS`), or names at most 3
  faults of sipnab's own check (`MAX_NAMED_FAULTS`).

A file never takes the place of another call's in either directory: the
second gets a number, as in `<name>.2.vcon.json`.

Some answers count as no answer:

- An answer whose status line and headers exceed `--vcon-forward-max-response-head`
  bytes (default 65536) counts as no answer.
- The container then waits for a retry.

The delivered and failed directories must be on the
spool's file system. That way, every move is a rename.

To see the spool's state, use any of these:

- run `sipnab --vcon-spool-status <SPOOL_DIR>`,
- call [`vcon_spool_status`](mcp-tools-vcon.md#vcon_spool_status) on the capture's MCP
  server,
- read [`GET /v1/vcon/spool`](api-routes-server.md#get-v1vconspool) from its
  REST server.

All three give one answer.

- It counts the containers pending in the spool and in the default
  `delivered/` and `failed/` directories.
- It returns each failed container's `<name>.error.json` record.
- It reads files and nothing else.
- The answer is a snapshot dated by its `as_of` field. The forwarder may move a file a moment
  later.

For example, after a forwarder run in which vcon-server stored one container
and refused another with `422`:

```sh
sipnab --vcon-spool-status spool
```

```json
{
  "schema_version": 1,
  "as_of": "2026-11-03T14:37:33.956Z",
  "note": "A snapshot of files on disk at as_of. The vCon forwarder (sipnab --vcon-forward) is a separate process that moves files out of the spool; whatever produced this answer sends, fetches, moves and deletes nothing. The delivered and failed directories are the forwarder's defaults beside the spool; a forwarder started with --vcon-forward-done or --vcon-forward-failed moves files elsewhere, and those are not counted.",
  "spool": {"path": "spool", "exists": true},
  "delivered_dir": {"path": "spool/delivered", "exists": true},
  "failed_dir": {"path": "spool/failed", "exists": true},
  "pending": 0,
  "delivered": 1,
  "failed": 1,
  "failures": [
    {
      "file": "junk.vcon.json",
      "record": {
        "at": "2026-11-03T14:37:31Z",
        "body": "{\"detail\":[{\"type\":\"missing\",\"loc\":[\"body\",\"vcon\"],\"msg\":\"Field required\",\"input\":{\"x\":1}},{\"type\":\"missing\",\"loc\":[\"body\",\"uuid\"],\"msg\":\"Field required\",\"input\":{\"x\":1}},{\"type\":\"missing\",\"loc\":[\"body\",\"created_at\"],\"msg\":\"Field required\",\"input\":{\"x\":1}}]}",
        "body_truncated": false,
        "file": "junk.vcon.json",
        "method": "POST",
        "reason": null,
        "status": 422,
        "url": "http://127.0.0.1:18000/vcon/external-ingress?ingress_list=sipnab"
      }
    }
  ],
  "returned": 1,
  "truncated": false,
  "next_cursor": null
}
```

Read it this way:

- `pending` counts containers the forwarder has not yet sent, or is still
  retrying. A count that keeps rising means the forwarder has stopped or cannot
  reach the store: read its log.
- `delivered` counts containers the store accepted. A `2xx` means the store
  took the request, not that it stored the container. Check the store.
- `failed` counts containers the store refused. Each entry in `failures`
  carries the store's status and body. Fix the cause, move the file back into
  the spool, and the forwarder sends it again.
- `"exists": false` on `spool` means the path is wrong, or nothing has written
  to it yet. The command still exits `0`.

The forwarder reads the spool by the contract above.

- It skips dot-prefixed names and names that do not end in `.json`. So it never reads a staging file.
- sipnab can rewrite a container under the same name because the call changed.
  - The rewritten file is a new container to the forwarder, and it goes out again.
  - That holds when the rewrite lands after delivery.
  - It also holds when the rewrite lands while the send is in flight.
  - The forwarder checks that the file it moves is the file it
    sent. It leaves a newer one in the spool for the next pass.

### When the store already holds the uuid

sipnab writes a call again when it has more to say of it, under the same
`uuid` ([When a call changes after sipnab wrote it](#when-a-call-changes-after-sipnab-wrote-it)).
The forwarder replaces the stored container with a later version only when
that version holds everything the stored one does. It compares the SIP
messages, the recordings, and the number of attachments, analyses, dialogs and
events:

| The stored container | The forwarder |
|---|---|
| holds everything this one does | sends nothing more, and moves the file to `delivered/` |
| holds less, and nothing this one lacks | replaces it with a `PUT` whose `If-Match` names the stored version |
| holds something this one lacks, such as a transcript another program added | moves the file to `failed/`, and the reason says what each holds |
| does not open to the forwarder's key (`401` or `403`), or the store serves none there (`405` or `501`) | moves the file to `failed/`, and the reason says so. With `--vcon-forward-replace-url`, it replaces the stored one |
| does not arrive: the store does not answer, or answers `408`, `429` or `5xx` | tries again after its back-off, 12 times (`MAX_LOOKS`), counted from the forwarder's start. Then it moves the file to `failed/` |
| does not come back for another reason, such as `404` or a redirect, with or without `--vcon-forward-replace-url` | moves the file to `failed/`, and the reason names the status |

The forwarder learns what the store holds in one of two ways:

- **From the first delivery.** A store such as vcon-server answers an accepted
  container with `Location` and `ETag`. The forwarder keeps both in the
  delivered directory, as `<uuid>.etag`, with a list of what the container
  held. The key needs no scope but the one to write.
- **From the store.** With no `.etag` file, the forwarder reads the stored
  container after the `409`: at the replace URL, at the read path of the
  store's kind, or at the ingest URL with `/<uuid>` after it. The key then
  needs the scope to read.

A store that gives no `ETag` needs `--vcon-forward-replace-url` for a replace.
A `409` never counts as delivered on its own.

### Find and resend refused containers

A refusal needs a person: the forwarder does not send the container again.

**How you learn of one.**

- Each refusal logs one warning. It starts with `refused <name>`, and ends
  with `Why:` and the reason.
- The forwarder logs how many refused containers are in the failed directory
  when it starts and when it stops. As it stops, it also logs how many it
  delivered and refused, and how many still wait.
- With `--vcon-forward-once`, a refusal makes the exit code `1`.
- The capture process publishes
  `sipnab_vcon_spool_failed_containers{rule="<name>"}` on its metrics endpoint.
  See [vCon export spools](prometheus-metrics.md#vcon-export-spools).

**Look at them.** This prints the reason for each:

```sh
sipnab --vcon-spool-status ./spool | jq -r '.failures[] | "\(.file): \(.record.reason)"'
```

**Resend one.** Correct the cause, such as the key's scope or a rule of the
store. Then move the container back into the spool, without its record:

```sh
# Run all of these, in order.
NAME=1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json
rm "./spool/failed/$NAME.error.json"
mv "./spool/failed/$NAME" ./spool/
```

A running forwarder sends it on its next pass. **Verify** with
`--vcon-spool-status`: `failed` is one lower, and `delivered` one higher.

**When the store refuses it again:**

- `sipnab's own check refuses it`: write the container again from the capture
  with this version of sipnab. Sending a file again does not change it.
- `neither holds all of the other`: compare the two. Fetch the stored one with
  [`--vcon-fetch`](#fetch-a-stored-vcon) and keep both. The refused file is
  the only copy of what the stored one lacks.
- `Give the key the scope to read`: the forwarder has no `.etag` file for this
  `uuid`, because an earlier release delivered it, or somebody deleted the file.

### Trust a store's certificate

Over `https://`, the forwarder and the fetcher verify the store's
certificate against the host's CA bundle. Two settings change that, the same
pair the HEP sender has (`--hep-tls-ca` and `--hep-tls-extra-ca`):

| Forwarder | Fetcher | What the client trusts |
|-----------|---------|------------------------|
| -- | -- | the host's CA bundle |
| `--vcon-forward-ca <FILE>` | `--vcon-fetch-ca <FILE>` | only the CA certificates in the file |
| `--vcon-forward-extra-ca <FILE>` | `--vcon-fetch-extra-ca <FILE>` | the host's CA bundle and the CA certificates in the file |

Use the second form for a store whose certificate a private CA issued, on a
host whose public roots should still count. sipnab refuses the two together,
and refuses the second form on a host with no CA bundle to add to. In the
config file the keys are `ca` and `extra_ca` in `[vcon_forward]` and
`[vcon_fetch]`. A flag of either form replaces both keys of its section.

### Key exchange with the store

Over `https://`, under the default TLS profile, `hybrid`, the forwarder and
the fetcher offer the hybrid post-quantum group X25519MLKEM768 first, as
every sipnab TLS client does
(see [SECURITY.md](../SECURITY.md#post-quantum-key-exchange)).

- **To [vcon-server](https://github.com/NormB/vcon-server):** its listener has the same groups. It takes X25519MLKEM768 wherever the client
  lists it ([its page on post-quantum TLS](https://vcon-server.com/docs/post-quantum-tls/)). So the
  link agrees on X25519MLKEM768 over TLS 1.3. A classical group there means
  one end lacks the hybrid group: sipnab 0.5.282 and earlier, for example,
  used rustls's ring provider, which has none.
- **To a store without the hybrid group** (an OpenSSL before 3.5, for
  example): the link agrees on a classical group the store chooses. With
  X25519 there is no extra round trip, because the first ClientHello carries
  an X25519 key share too; with secp256r1 or secp384r1 the store asks for
  one more (a HelloRetryRequest).
- **To check it:** read the vcon-server log (releases after 0.4.20). It logs, once per group since
  it started, `the first TLS connection since the start to agree on this
  key-exchange group` with `group=X25519MLKEM768` or the classical group.

### What it guarantees, and what it does not

- **A `2xx` means the store accepted the container, not that it kept it.**
  - The forwarder logs `delivered`, never `stored`.
  - A store can answer `204` for a container it then fails to write.
  - To know the store kept a container, fetch it back
    (see [Fetch a stored vCon](#fetch-a-stored-vcon)).
- **It never makes a stored container poorer.**
  - It replaces one only with a version that holds everything the stored one does, unless
    you name a replace URL for a store it cannot read.
- **The bytes are sipnab's.** The forwarder never changes a container. It
  sends the file's bytes, whatever the kind.
- **It does not retry a refusal.**
  - This covers a `4xx` other than a `401`, a `403` or a `409` it can settle.
  - That container stays in the failed directory until a person reads the
    record and decides.
- **A refused credential stops it, and moves nothing.**
  - A wrong key draws a `401` or `403` for every container.
  - So the forwarder stops at the first one and leaves the whole spool where it is.
  - The log line quotes the start of the answer. For example, a Cloudflare front that refuses the client answers `403` with
    `error code: 1010`.
  - Fix the credential or the client, and start the forwarder again.
- **It does not delete anything.**
  - The delivered directory keeps a copy of every container. Every copy is call data.
  - Delete them on a schedule that suits you.
- **It adds no signature and no consent.**
  - It sends each container as the rule wrote it.
  - A store may sign what it receives. That signature is the
    store's, over an observation.
  - sipnab records no consent.
- **It sends one container at a time**, in name order, one connection each.

### Register lifecycle statements with a transparency service

With `--vcon-forward-scitt-url` (or `[vcon_forward] scitt_url`), the
forwarder registers SCITT lifecycle statements for each container it delivers.
[Section 5 of draft-howe-vcon-lifecycle-01](https://datatracker.ietf.org/doc/html/draft-howe-vcon-lifecycle-01#section-5)
names the events:

- `vcon_created`, for a container sipnab wrote once: it has no `updated_at`,
  or one equal to `created_at`. The capture process makes no outbound
  connection, so the forwarder registers the creation when it delivers the
  container. For a signed container the dates are those of the vCon inside. For
  an encrypted one the forwarder sees no date, and registers `vcon_sent` alone.
- `vcon_sent`, for every delivery: what the forwarder sent, to which store, and when.

```toml
[vcon_forward]
url = "https://vcon.example.com/v1/vcons"
auth_file = "/etc/sipnab/vcon.auth"
scitt_url = "https://ts.example.com"
scitt_auth_file = "/etc/sipnab/scitt.auth"
scitt_sign_key = "/etc/sipnab/scitt.key"
scitt_issuer = "https://pbx.example.com/sipnab"
```

Give the public key to the operator of the service, who has to admit it.
`openssl pkey -in scitt.key -pubout` prints it.

**What the tests cover, and what they do not.**

- [`tests/vcon_scitt_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/vcon_scitt_test.rs)
  checks the statements against a mock service, and reads them with the
  [`scitt`](https://crates.io/crates/scitt) crate 0.2.0, which shares no code
  with sipnab.
- With `SIPNAB_SCITT_SERVER` set to a scitt-server 0.2.0 program, it runs that
  service with the policy it makes by default. The service registers what
  sipnab signs with an `ML-DSA-65` key, and the test verifies each receipt. It
  refuses a statement signed `ES256`.
- On 2026-11-03 the forwarder ran against the SCITT API emulator
  ([scitt-community/scitt-api-emulator](https://github.com/scitt-community/scitt-api-emulator),
  commit `6e677607` of 2024-11-22, an archived repository). The emulator
  refused both statements with `400`, and `<name>.scitt` recorded:

  ```text
  "detail": "Claim does not have a CWTClaims header parameter"
  ```

  The refusal is the emulator's defect, not sipnab's. The emulator looks for
  the CWT Claims under COSE header label 14, a value from before
  registration. [RFC 9597 section 2](https://www.rfc-editor.org/rfc/rfc9597.html#section-2)
  registers label 15 for the CWT Claims header parameter, and sipnab writes
  them there.
- Before you depend on this, register one statement with the service you
  plan to use, and read `<name>.scitt` as described below.

**The statement.** The lifecycle draft names the events and defines no
statement format. sipnab follows the SCITT drafts that define one:

- Each statement is a COSE_Sign1 Signed Statement, POSTed to
  `<scitt_url>/entries` as `application/cose`, as
  [section 2.3 of draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.3)
  defines.
- The protected header carries what
  [section 6 of draft-ietf-scitt-architecture-22](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-architecture-22#section-6)
  requires:
  - `alg` (1), after the key:
    - ML-DSA, from 0.6.0 on: `ML-DSA-44` is `-48`, `ML-DSA-65` is `-49` and
      `ML-DSA-87` is `-50`
      ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).
    - EC P-256: ES256, `-7`
      ([RFC 9053 section 2.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1)).
    - RSA: RS256, `-257`
      ([RFC 8812 section 2](https://www.rfc-editor.org/rfc/rfc8812.html#section-2)).
  - CWT Claims (15): `iss` (1) is `scitt_issuer`, a URI of at most
    8192 characters, `sub` (2) is
    `urn:uuid:<uuid>`, and `iat` (6) is the time of signing.
  - `kid` (4), without `scitt_sign_cert`: the thumbprint of the key
    ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html), SHA-256), by
    which the service finds the key it admitted.
  - `x5chain` (33), with `scitt_sign_cert`: its certificate chain, leaf first.
    A service that knows the key alone can refuse it.
  - `payload-hash-alg` (258): SHA-512, `-44`, and `preimage-content-type`
    (259): `application/json`.
- **The payload is a hash**, from 0.6.0 on: the SHA-512 of a JSON object, as a
  hash envelope ([RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html)). A
  log keeps what it gets for ever, so it gets no text. scitt-server refuses
  any other payload by default. Earlier releases sent the JSON itself.
- The JSON object has `event`, `vcon_uuid`, `vcon_hash` (the
  `sha512-` hash of the container's bytes as delivered), `at`, and for
  `vcon_sent` the store's URL in `to`. It carries no party data. It is in
  `<name>.scitt`: whoever is to check the statement needs it.
- The key is a PEM ML-DSA, RSA or EC P-256 key, the same kinds an encrypting
  `[[vcon.rule]]` names in `sign_key`, readable by its owner only. The first
  certificate in `scitt_sign_cert`, if you give one, must be the key's own. sipnab refuses a
  pair that does not match before it sends anything, naming both settings:
  exit 2 when `--vcon-forward-scitt-sign-key` named the key, 1 when
  `scitt_sign_key` did.

**What the service answered** goes into `<name>.scitt` beside the delivered
container, one entry per statement. This file has the shape sipnab writes. The
`location` values are the service's own. `<statement>` and `<receipt>` stand
for the statement and the receipt, base64url-encoded, and `<JSON>` for the
JSON object whose hash the statement holds, as a string:

```json
{"statements": [
  {"event": "vcon_created", "algorithm": "ML-DSA-65",
   "statement": "<statement>", "content": "<JSON>", "status": 201,
   "location": "https://ts.example.com/entries/1", "receipt": "<receipt>"},
  {"event": "vcon_sent", "algorithm": "ML-DSA-65",
   "statement": "<statement>", "content": "<JSON>",
   "status": 202, "poll_status": 204, "pending": true,
   "location": "https://ts.example.com/entries/2"}]}
```

- `algorithm`, `statement` and `content`, from 0.6.0 on, are there whatever
  the service answered. Keep the file: a receipt proves nothing without them.
- `201`: the receipt, base64url, as the service returned it, and its
  `Location`.
- `202`: the `Location` of the receipt. sipnab polls it for the receipt, as
  [section 2.4 of the SCRAPI draft](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.4)
  describes. `poll_status` is the status of the last poll.
  - Each poll is a `GET` with `Accept: application/cose` and the
    `scitt_auth_file` header.
  - `200`: the answer is the receipt, kept in `receipt` as a `201`'s is.
  - `204`, or `202`: the registration is still running; sipnab polls again.
  - `429` or a `5xx`: sipnab polls again; `poll_error` holds the answer
    until a later poll replaces it.
  - Any other `4xx`, such as the `404` of a registration that failed
    ([section 2.4.3](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.4.3)):
    `error` holds its problem, and polling ends.
- Before each poll sipnab waits for the last answer's `Retry-After`, as a
  minimum ([section 5.1](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-5.1)).
  Without one, it waits 125 to 250 milliseconds, then twice as long after
  each poll ("exponential backoff with jitter"), for at most 16
  polls.
- **The polling stays within `timeout`** (`--vcon-forward-timeout`), which
  counts from the statement's `POST`. sipnab starts no poll whose wait would
  reach it. When the time runs out, `pending` is `true` and `location` is
  kept: the registration is running, and you can fetch the receipt from
  that URL later. A stop does the same, and sipnab sends no further
  statement.
- **sipnab polls a `Location` only on the service's own origin**: the
  scheme, host and port of `scitt_url`. A path alone, such as
  `/entries/2`, is on it. Any other `Location` is not fetched, so
  the `scitt_auth_file` header goes to no other host; `poll_error` says so.
- A receipt longer than 65536 bytes: `error` says so, and
  sipnab keeps no part of it.
- Any other status: `error` holds the `title` and `detail` of the service's
  Concise Problem Details, or the start of its answer.
- No answer: `error` says why, and there is no `status`.

The file name does not end in `.json`, so the delivered directory still counts
containers only. sipnab logs and records a statement that does not register,
and does not retry it. The store already holds the container, so the
delivery stands.

**What sipnab does not register.**

- `vcon_deleted`: sipnab deletes no container. The delivered directory keeps
  each one until you remove it.
- The other events of section 5, such as `vcon_received` and
  `vcon_consent_revoked`, describe acts sipnab does not perform.

**What the drafts leave open, and sipnab chose.**

- The lifecycle draft defines no payload, no subject and no content type.
  sipnab's choices are the ones listed under the statement.
- The architecture draft lets a transparency service's registration policy
  refuse an algorithm. The service then answers with `400`, and
  `<name>.scitt` records it. scitt-server admits `ML-DSA-65` and `ML-DSA-87`
  by default, and neither RS256 nor `ML-DSA-44`.
- Authentication is out of the SCRAPI draft's scope
  ([section 4.3](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-4.3)).
  `scitt_auth_file` sends one header line, as the store's `auth_file` does.

## Fetch a stored vCon

`sipnab --vcon-fetch` is the forwarder's counterpart.

- It is a separate sipnab process.
- It reads containers back from a store by uuid, and writes each to a file.
- It needs the `vcon` feature.
- Like the forwarder, it captures nothing.
  - sipnab refuses it beside any capture source, listener or export flag.
  - So the capture process keeps making no outbound connection, unless the
    operator opts a server in as
    [Fetch from an agent or a REST client](#fetch-from-an-agent-or-a-rest-client)
    describes.

### Fetch one

Give the store's base URL, its kind, and a file holding the key. The file is readable only
by you. The fetcher writes each container to `<uuid>.vcon.json` in
`--vcon-fetch-out`:

```sh
# Run all of these, in order.
umask 077
printf '%s\n' "$KEY" > conserver.key
sipnab --vcon-fetch 018bcfe5-6800-8a6b-a667-78f1c5213800 \
  --vcon-fetch-kind conserver --allow-http --vcon-fetch-url http://127.0.0.1:8000 \
  --vcon-fetch-auth-file conserver.key --vcon-fetch-out fetched
echo "exit $?"
```

`$KEY` is the key the store gave you. Give several uuids after `--vcon-fetch`.
Or give `-` to read them from standard input, one per line:

```sh
sipnab --vcon-fetch - --vcon-fetch-kind conserver --allow-http --vcon-fetch-url http://127.0.0.1:8000 --vcon-fetch-auth-file conserver.key --vcon-fetch-out fetched < uuids.txt
```

`SIGTERM`, `SIGINT` and `SIGHUP` stop a fetch. While sipnab waits for the
list on standard input, it stops reading and fetches nothing, not even the
uuids given on the command line. While it fetches, it finishes the uuid it is
on and asks for no more. The run exits 0, or 129 after `SIGHUP`, unless a
uuid fetched before the stop failed. 0.5.234 and earlier waited for the end of
standard input and ignored the signal.

Each fetcher flag has a key in the `[vcon_fetch]` section of the
[config file](config-reference.md#vcon_fetch). The flag overrides the key. The exceptions are `--vcon-fetch`, `--vcon-fetch-out` and
`--vcon-fetch-overwrite`. The
[CLI reference](cli-reference.md#vcon-fetcher) lists every flag.

### The store kinds

| Kind | Read path added after the path in the URL | The header a bare key goes in | What the store wraps around the container |
|---|---|---|---|
| `generic` (default) | none: the URL is a template holding `{uuid}` | not accepted: give `Header-Name: value` | nothing |
| `vcon-store` | `/v1/vcons/{uuid}` | `Authorization: Bearer <key>` | a top-level `_meta` member, which the fetcher removes |
| `conserver` | `/vcon/{uuid}` | `x-conserver-api-token: <key>` | nothing |
| `vcon-mcp` | `/api/v1/vcons/{uuid}` | `Authorization: Bearer <key>` | a `success` member set to `true`, beside the container in a `vcon` member; the fetcher keeps the `vcon` member |

A URL that names a path keeps it. The kind's read path follows it.

- For example, for a conserver served under `/api`, give `--allow-http --vcon-fetch-url http://127.0.0.1:8000/api`.
- The fetcher takes a URL holding `{uuid}` as written, for any kind.

### What it does with each answer

| The store answers | The fetcher |
|---|---|
| `2xx` with the container | writes it to `<uuid>.vcon.json`, mode `0600`, without the kind's envelope, every other byte as the store sent it. With `--vcon-fetch-decrypt-key`, it writes an encrypted container decrypted: see [Fetch an encrypted vCon](#fetch-an-encrypted-vcon). It verifies a signed container first: see [A signed container](#a-signed-container) |
| `2xx` with a body larger than `--vcon-fetch-max-size`, not JSON, without the kind's envelope, or holding another uuid | writes nothing for that uuid |
| `404` | writes nothing for that uuid, and logs that the store holds none |
| `401` or `403` | stops: asks for no further uuid, and exits `3` |
| another status, a timeout or no connection | writes nothing for that uuid, logs the status and the start of the answer with the credential removed, and goes on to the next uuid. It does not retry |

The fetcher checks each container it writes against the vendored vCon schema.

- A container the schema refuses is still written, as the store holds it.
  - It is the store's record. You need it to see what is wrong.
- The log line lists each finding, and the run exits `1`.

For example, vcon-server `d441470b` returns a container it stored with `null`
in place of each optional member the sender left out. Fetching a container
sipnab sent to it on 2026-11-03 wrote the file, exited `1`, and logged findings
such as:

```text
WARN sipnab::app::vcon_fetch: 018bcfe5-6800-85e2-9169-dfa7890bbb52: written to fetched/018bcfe5-6800-85e2-9169-dfa7890bbb52.vcon.json, but the schema refuses it (9 finding(s)): /amended (type): expected type "object", found null; /attachments/2 (required): missing required properties: mediatype; /attachments/2 (required): missing required properties: start, party, dialog; /dialog/0/mediatype (type): expected type "string", found null; /dialog/0/url (type): expected type "string", found null; /dialog/0 (dependencies): `url` is present, which requires: content_hash; /parties/0/tel (type): expected type "string", found null; /parties/1/tel (type): expected type "string", found null; /parties/2/tel (type): expected type "string", found null
```

The container sipnab sent passed the schema. The findings describe what the
store gives back, so compare the fetched file with the delivered one before
you report the container as wrong.

A file that already exists is not replaced.

- The fetcher does not ask the store for that uuid, and the run exits `1`.
- `--vcon-fetch-overwrite` replaces it.
- Neither form writes through a symbolic link.

Exit codes:

- `0` when the fetcher wrote every container and the schema accepts
  each,
- `1` when it wrote none for some uuid, or the schema refuses one,
- `2` when sipnab refuses a setting given on the command line,
- `3` when the store refused the credential or the client.

A config file sipnab refuses exits `1`, as on any
run.

### Fetch an encrypted vCon

A container that an [encrypting rule](vcon-sign-encrypt.md#encrypt-what-a-rule-writes) wrote is in
the encrypted form, and a store hands it back as the forwarder sent it. Give the
fetcher the private key of the `encrypt_to` certificate, readable by its owner
only, and it writes the vCon inside:

```sh
sipnab --vcon-fetch 0158a120-0392-81a5-a0a3-98c35ae1193c \
  --vcon-fetch-kind conserver --allow-http --vcon-fetch-url http://127.0.0.1:8000 \
  --vcon-fetch-auth-file conserver.key --vcon-fetch-out fetched \
  --vcon-fetch-decrypt-key /etc/sipnab/vcon-recipient.key
```

For each encrypted container the fetcher:

- finds the uuid in the container's `unprotected` header;
- decrypts it with the key;
- verifies the signature of the signed form inside against the first
  certificate in its `x5c`;
- inflates the payload when it is gzip (it starts with the gzip magic bytes
  `1f 8b`), stopping at `--vcon-fetch-max-size` bytes;
- checks that the vCon inside holds the uuid asked for;
- checks it against the vendored schema;
- writes it to `<uuid>.vcon.json`, mode `0600`.

The log line gives the SHA-256 fingerprint of the certificate the signature
verified against. Compare it with your signing certificate:
`openssl x509 -noout -fingerprint -sha256 -in vcon-signing.crt`.

If the key does not decrypt the container, the signature does not verify,
a header carries a JWE `zip`, or a gzip payload inflates past
`--vcon-fetch-max-size`, the fetcher writes nothing for that uuid and the run exits `1`. Without
`--vcon-fetch-decrypt-key`, it writes an encrypted container as the store
holds it, and says so in its log line.

#### Check who signed it

A valid signature shows that the holder of the key in `x5c` signed the
container. It does not show who that is. Two settings make the fetcher check
the signer before it writes anything. Neither needs a key for a signed container.
An encrypted container needs `--vcon-fetch-decrypt-key` as well: without it, the
signer is out of reach, and the fetcher writes nothing for it and names the flag.

- `--vcon-fetch-signer-ca <FILE>` (`[vcon_fetch] signer_ca`): the signing
  certificate must chain, through the intermediate certificates the
  container carries in `x5c`, to a CA certificate in this PEM file, and every
  certificate in that chain must be within its validity period now. The value
  `system` uses the host's CA bundle, the one the fetcher trusts for HTTPS;
  write `./system` for a file of that name. The fetcher does not check the
  signing certificate's extended key usage.
- `--vcon-fetch-signer-sha256 <HEX>` (`[vcon_fetch] signer_sha256`): the
  signing certificate's SHA-256 fingerprint must be this one. Write it as
  `openssl x509 -noout -fingerprint -sha256` prints it, or as 64 hex digits
  without colons, in either case.

```sh
sipnab --vcon-fetch 0158a120-0392-81a5-a0a3-98c35ae1193c \
  --vcon-fetch-kind conserver --allow-http --vcon-fetch-url http://127.0.0.1:8000 \
  --vcon-fetch-auth-file conserver.key --vcon-fetch-out fetched \
  --vcon-fetch-decrypt-key /etc/sipnab/vcon-recipient.key \
  --vcon-fetch-signer-ca /etc/sipnab/vcon-signing-ca.pem
```

With both, the fetcher applies both, to an encrypted container and to a
signed one alike. With either, it writes nothing for a container whose signer
fails the check, nor for a container that is not signed, which has no signer
to check. The log line says why and the run
exits `1`. When a container carries more than one signature, the checks
apply to the first, the one the log line names.

### A signed container

A container in the signed form that is not encrypted
([draft-ietf-vcon-vcon-core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2))
needs no key. The fetcher verifies it as `-I`, `analyze_vcon` and
`validate_vcon` do, by the same function:

- it verifies the signature of every signed layer against the first
  certificate in that layer's `x5c`;
- it refuses a layer whose signature header names a `uuid` other than the
  uuid of the vCon inside
  ([The uuid a signature names](vcon-analyze.md#the-uuid-a-signature-names));
- it checks the outermost signer against `--vcon-fetch-signer-ca` and
  `--vcon-fetch-signer-sha256` when the operator sets them;
- it checks that the vCon inside holds the uuid asked for, and checks that
  vCon against the vendored schema;
- it writes the container as the store holds it, signature included, to
  `<uuid>.vcon.json`, mode `0600`, and the log line gives the signer's SHA-256
  fingerprint.

The fetcher writes nothing for a signed container whose signature does not
verify, or whose signer fails a check, and the run exits `1`, as `-I` refuses
to read it.

### Read what came back

Each file is one vCon, as JSON.

- `-I` reads it the way it reads a capture.
  For example: `sipnab -N -I fetched/<uuid>.vcon.json --analyze` (see
  [Analyze a stored vCon](vcon-analyze.md#analyze-a-stored-vcon)).
- Any JSON tool reads it too.
  For example: `jq '.parties, .dialog[].type' fetched/<uuid>.vcon.json`.

### Fetch from an agent or a REST client

A running sipnab server can read one container from the same store by uuid
and hand it back in the answer:

- the MCP tool [`fetch_vcon`](mcp-tools-vcon.md#fetch_vcon), with
  `--mcp-allow-vcon-fetch`;
- [`GET /v1/vcon/fetch/{uuid}`](api-routes-server.md#get-v1vconfetchuuid), with
  `--api-allow-vcon-fetch`.

Each door is off unless the run has its flag, because this is the one way a
server process connects to a vCon store. The store comes from the
`[vcon_fetch]` keys in the config file and from nowhere else:

- `url`, `kind` and `auth_file` say where and with which credential;
- `decrypt_key`, `signer_ca` and `signer_sha256` decrypt an encrypted container
  and check who signed it, as they do for the fetcher;
- `timeout`, `max_size`, `max_response_head`, `ca` and `extra_ca` apply as
  they do for the fetcher.

The caller gives a uuid and nothing else. It never names a URL, a kind or a
key, and the answer never holds a key or the credential. Each request makes
the checks the fetcher makes, by the same function, and writes no file. With a
door's flag and no `[vcon_fetch] url`, that door refuses each request and names
the keys. A `[vcon_fetch]` store whose credential or key file sipnab cannot
read stops the run at startup, naming the flag.

```toml
[vcon_fetch]
kind = "conserver"
allow_http = true
url = "http://127.0.0.1:8765"
auth_file = "store.key"
```

```sh
sipnab -N -I sip-rtp-g711.pcap --config sipnab.toml --api 127.0.0.1:18080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem \
  --api-key "$SIPNAB_API_KEY" --api-allow-vcon-fetch
```

```sh
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:18080/v1/vcon/fetch/0158a120-0392-8751-9a04-9decf1485b22 \
  | jq -c 'del(.container)'
```

```json
{"decrypted":false,"schema_findings":[],"schema_version":1,"signature_algorithm":null,"signature_verified":false,"signer_sha256":null,"stored_form":"unsigned","uuid":"0158a120-0392-8751-9a04-9decf1485b22"}
```

`container` holds the vCon: decrypted when the store held it encrypted and
the config sets `decrypt_key`, else as the store holds it. `decrypted`,
`signature_verified`, `signature_algorithm` (from 0.6.0 on) and
`signer_sha256` say which checks it passed. A signed
container that is not encrypted comes back as stored, signature included,
with `signature_verified: true` once its signature verifies, as
[A signed container](#a-signed-container) describes.

### Hand calls to a store from an agent

An agent connected to sipnab's MCP server can export calls for a store
itself. Two parts of the server help it do that in a checked order:

- the prompt `vcon-handoff`, which a client lists under `prompts/list` and
  fetches with `prompts/get`;
- the resource template `sipnab://vcon/{call_id}`, which reads one call's
  container through `resources/read`.

Neither needs a flag beyond `--mcp`, and neither sends anything to a store.
The agent, or you, hands the containers over afterwards. The run needs the
`vcon` feature for the export, and `mcp`. Every release package carries `mcp`,
and [Before you start](vcon.md#before-you-start) names the ones that carry `vcon`.

A client that shows MCP prompts offers `vcon-handoff` by name. Over the stdio
wire, these lines ask for it and then read one container:

```sh
# Run all of these, in order.
{ printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"doc","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"vcon-handoff","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"sipnab://vcon/1-1966@10.0.2.20"}}'
  sleep 3; } | sipnab -N --mcp -I tests/pcap-samples/sip-rtp-g711.pcap --quiet > mcp.out
```

The answer to `id` 2 is the procedure the agent follows, in five steps:

```text
You are exporting vCon containers with sipnab for another system to store.

1. `capture_status` -- a container built from a partly-parsed capture is missing messages, and the store cannot tell.
2. `validate_filter` on the filter that selects the calls. Read `valid` and `total_matched` against `total_dialogs`: a filter that does not parse, or that matches nothing on a full capture, is the finding, not an empty export.
3. `export_vcon` with that `filter`, never one `call_id` at a time. If `truncated` is true, `total_matched` says how many were left out; narrow the filter rather than reporting the page as the set. Read each container's `completeness` block: audio refused for size looks, to a reader, like a call with no audio.
4. `validate_vcon` on each exported container, passed as `container`. Passing `call_id` instead exports a second document with a different creation time, so its result describes a container you did not send.
5. Record each container's `digest` (SHA-256 of the container) and its `call_id`. The store's ledger entry is compared against that digest; a digest you did not record cannot be matched later.

Hand over only containers that came back `valid`. For any that did not, report the `instance_path` and `keyword` of each finding rather than editing the container to pass.
```

The answer to `id` 3 holds the container as text, under
`contents[0].text`, with `mimeType` `text/plain`. Parse that text as JSON.

What to check before anything leaves:

- Every `validate_vcon` verdict is `valid`. The prompt tells the agent to hand
  over nothing else, and to report each finding rather than edit the container.
- `truncated` on `export_vcon` is `false`, or `total_matched` says how many
  calls the page left out.
- The `digest` the agent recorded for each container matches the SHA-256 of
  the bytes the store received.

When it does not work:

- `prompts/get` answers `prompt 'vcon-handoff' is not served: it calls
  validate_filter, export_vcon, validate_vcon, which this server does not
  load. Add the bundle(s) signaling, vcon with --mcp-tools or [mcp] tools.`
  The server started with `--mcp-tools` naming too few bundles, here
  `core` alone, and `prompts/list` comes back empty. Add the bundles the
  message names ([Choosing which tools load](mcp-tools.md#choosing-which-tools-load)).
- `resources/read` answers `call_id 'nosuch@192.0.2.1' not found`, with
  `reason` `not_found`: the capture holds no call with that Call-ID. List the
  calls with `list_dialogs`.

## Fetch the audio a vCon names

A rule with `audio = "url"` writes each recording beside its container, and
the container names it by `url`, `mediatype` and `content_hash`. An
encrypting rule writes the file as its own JWE.
`--vcon-audio-fetch` gets the audio back from a container and its key:

```sh
sipnab --vcon-audio-fetch fetched/0158a120-0392-891a-9455-bc2e6fad94df.vcon.json --vcon-audio-fetch-out audio --vcon-key recipient.key
```

```text
INFO sipnab::app::bootstrap: --vcon-audio-fetch: wrote 'audio/0158a120-0392-891a-9455-bc2e6fad94df-dialog0.wav'
```

The `INFO` line shows with `SIPNAB_LOG=info`. For each recording Dialog
Object with a `url`, sipnab:

1. Opens the container the way `-I` does: unsigned, signed, encrypted or gzip, with `--vcon-key`, `--vcon-signer-ca` and `--vcon-signer-sha256`, or their `[vcon_input]` keys.
2. Fetches the file over `https://`, trusting the host's CA bundle, `--vcon-audio-fetch-ca` alone, or `--vcon-audio-fetch-extra-ca` as well.
   - sipnab refuses a `url` that is not `https://` without connecting. [Section 2.4.1 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.4.1) requires HTTPS for retrieval, to protect the privacy of the file's contents.
   - With `--vcon-audio-fetch-local`, sipnab reads the file from the directory that holds the container instead, by the last segment of the `url`: for a spool whose files your storage does not serve yet.
3. Checks the file against the `content_hash`, the hash of the file as written ([section 2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.2)), before anything else reads it. sipnab refuses a file that does not match, names the dialog, and writes nothing for it.
   - A `content_hash` is one token or an array of tokens. sipnab checks every `sha512-` token, skips tokens of other algorithms, and refuses a recording whose `content_hash` has no `sha512-` token.
4. Decrypts a JWE with the key that opens the container, through the same code. Its `cty` must be the recording's `mediatype`.
5. Writes the audio to `<uuid>-dialog<N>.wav`, or `.ogg` for `audio/ogg`, in `--vcon-audio-fetch-out`, mode `0600`. `<N>` is the recording's index in `dialog`. sipnab never replaces a file that exists.

sipnab carries on to the next recording after a refusal. Exit `0` when sipnab
wrote every recording, `1` when the container does not open, names no
recording by `url`, or sipnab refused any recording, and `2` when sipnab
cannot use a key, CA or output directory.

To read the spool on the host that wrote it:

```sh
sipnab --vcon-audio-fetch spool/0158a120-0392-891a-9455-bc2e6fad94df.vcon.json --vcon-audio-fetch-out audio --vcon-audio-fetch-local --vcon-key recipient.key
```

An unencrypted rule's WAV goes through the same steps, without the
decryption.

**Publish the audio where the `url` points.** sipnab writes the audio file
and serves nothing. Whatever serves `audio_url_base` over HTTPS must hold
each file under its own name. Copying the `.wav` files from the rule's `dir`
into the web server's directory for that path is enough. Any HTTPS server
does. On 2026-11-03 this ran with a rule whose `audio_url_base` was
`https://127.0.0.1:18443/audio/`, a private CA in `ca.pem`, and this Python
standard-library server, saved as `serve.py`, which serves the `www` directory:

```python
import functools, http.server
from ssl import PROTOCOL_TLS_SERVER, SSLContext
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory="www")
httpd = http.server.HTTPServer(("127.0.0.1", 18443), handler)
ctx = SSLContext(PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("srv.pem", "srv.key")
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
```

```sh
# Run all of these, in order.
mkdir -p www/audio
cp spool/*.wav www/audio/
python3 serve.py &
sipnab --vcon-audio-fetch spool/1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json --vcon-audio-fetch-out audio --vcon-audio-fetch-ca ca.pem
```

It wrote `audio/<uuid>-dialog0.wav`, 136516 bytes, and exited `0`. The
certificate must name the host in the `url`, here `IP:127.0.0.1` in its
subject alternative names.

When a fetch fails, sipnab names the dialog and the URL, writes nothing for
that recording, and exits `1`:

| sipnab prints | Cause and fix |
|---|---|
| `sending: invalid peer certificate: UnknownIssuer` | The server's certificate does not chain to the host's CA bundle. Give the issuing CA with `--vcon-audio-fetch-ca` (only that CA) or `--vcon-audio-fetch-extra-ca` (that CA and the bundle). |
| `answered 404` | The server does not hold the file under that name. Copy it from the rule's `dir`. |
| `content_hash does not match the file: the file is not the one the vCon names; nothing was written` | The server holds a different file under that name, for example one replaced or re-encoded after sipnab wrote it. Serve the file sipnab wrote. |

## When delivery or fetching does not work

| sipnab prints | Cause and fix |
|---|---|
| `is plain HTTP: use https://, or allow plain HTTP to this machine with --allow-http`, exit 2 | Give an `https://` URL. For a store on this machine, add `--allow-http` |
| `Connection refused (os error 111); will retry`, exit 1 with `--vcon-forward-once` | Nothing listens at that address. The container stays in the spool. Start the store and run the command again |
| `vCon forwarder stopped:` and `answered 403`, exit 3 | The store refused the key. sipnab moved no file. Correct the key and run the command again |
| `can be read or written by other users (mode 0644); chmod 600 it`, exit 2 | Run `chmod 600` on the key file |
| `No such file or directory (os error 2)` after `--vcon-forward`, exit 2 | The spool does not exist. Check the path, or write a container first |
| `1 refused` | The store did not take the container. [Find and resend refused containers](#find-and-resend-refused-containers) |

To send a container again, move its file from `spool/delivered` or
`spool/failed` back into `spool`.

## Next

- [Analyze stored vCons](vcon-analyze.md)
- [Look up an error message](errors.md)
