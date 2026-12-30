# API routes for the server, vCons and other systems

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use this page to look up the routes about sipnab itself, about stored vCons, and
about the systems beside it: a media relay, and TFPS, a program that blocks
addresses. The routes that change something are all here.

The examples use the server of [Start sipnab with the API](rest-api.md#start-sipnab-with-the-api):
its address, its certificate in `tls/ca.pem`, and the key in `$SIPNAB_API_KEY`. In a
path, `:call_id` stands for the Call-ID of a call.

The examples in Python, Go and JavaScript are the core of complete programs in
[`clients/`](../clients/). The programs read the address from `SIPNAB_URL` and the
key from `SIPNAB_API_KEY`.

## The server

### GET /health

Health check endpoint. Returns `"ok"` with no authentication required.

**curl:**

```bash
curl --cacert tls/ca.pem https://127.0.0.1:8080/health
```

<details>
<summary>The same in Python, Go and JavaScript</summary>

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

</details>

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
- `inode` and `mtime`: the file's inode number and modification time ([RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html),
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
[drill-down of a fleet center](fleet-calls.md#drill-into-a-call-the-center-does-not-hold).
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

### GET /metrics

Prometheus-compatible metrics endpoint, documented on its own page:
[Prometheus Metrics](prometheus-metrics.md).

- The other routes return what sipnab saw: dialogs, streams, messages.
- `/metrics` returns counters about sipnab itself, in the Prometheus text
  format, for a scraper to poll.
- On the `--api` server it takes the same bearer credential as every other
  route. A `metrics`-scoped token reaches it and nothing else.

## Writing to disk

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
- `--export-mermaid-dir`: sipnab writes no diagram at the end of the run.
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

### POST /v1/persistence

Stop writing content, or start again up to what the command line allowed.
[Stop writing call content partway through a run](vcon-deliver.md#stop-writing-call-content-partway-through-a-run)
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
> `GET /v1/tfps/dropped` needs TFPS v0.4.0 or later, the first release with the
> `dropped` subcommand. Against an older `tfps_ctl`, the route answers `502`
> with TFPS's own `unknown command: dropped` and names the release to install.

## Stored vCons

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
  [A signed, encrypted or compressed container](vcon-analyze.md#a-signed-encrypted-or-compressed-container).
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
[A container the schema refuses is still read](vcon-analyze.md#a-container-the-schema-refuses-is-still-read)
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

A run with several [export rules](vcon-rules.md#write-calls-by-rule) writes one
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
  ([Fetch a stored vCon](vcon-deliver.md#fetch-a-stored-vcon)).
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

## The media relay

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

## Blocked addresses (TFPS)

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
- `total` is how many sources TFPS holds. `truncated` says whether the cap
  withheld any.
- `reason` is the
  rule that condemned the source.
- `detail` is what it saw. For
  `user-agent`, that is the `User-Agent` the scanner sent, verbatim.
- `reason` is in TFPS's own words: `auth-failed` and `auth-unproven`, for
  example, [count rejected passwords](tfps.md#operate-it). It is `manual` for a
  ban an operator made.
- For a block that TFPS has no record of, `reason`, `detail` and `first_seen`
  are `null`.
- `first_seen` and `expires` are Unix seconds.
  `expires` is `null` for a ban that does not lapse.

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

The sources with the most drops come first, at most `--api-max-rows` of them.

- `truncated` says whether TFPS holds more.
- If it does, `total` is absent: TFPS does not say how many.
- For the whole list, run `tfps_ctl dropped --json --limit N` on the TFPS
  host.

### GET /v1/tfps/labels

Read the TFPS verdict log: one row per decision it reached about a source.

| Query parameter | Meaning |
|---|---|
| `limit` | Rows in the answer, newest first. `0` or absent is one page of `--api-max-rows`, which also bounds a larger `limit`. |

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

`truncated` says whether TFPS holds more rows than these.

- If it does, `total` is absent: TFPS does not say how many.
- For the whole log, do one of these:
  - run `tfps_ctl log --json --limit N` on the TFPS host,
  - raise `--api-max-rows` on purpose.

TFPS's audit log records only the blocks it enforced.

- So every row has `disposition` `block` and `enforced` `true`.
- The log has no columns for a ban's end. So `expires` and `unbanned_at` are
  always `null`.
- `first_seen` is Unix seconds.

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
- sipnab gives TFPS no reason for a ban, so the body carries none. TFPS lists
  the ban as `manual`.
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

## Next

- [API routes for calls and streams](api-routes-calls.md)
- [Status codes](rest-api.md#status-codes)
