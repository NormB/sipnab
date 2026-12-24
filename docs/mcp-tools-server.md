# MCP tool reference: server bundle

The `server` bundle reports on the sipnab process and its capture path:
capture health, HEP senders, resource use and build capabilities. It asks a
fleet center for its members' traffic and alerts, and it stops the server.

Load only these tools with `--mcp-tools server`, or combine bundles as
[Choosing which tools load](mcp-tools.md#choosing-which-tools-load) describes.
Every tool on this page follows the [rules every tool
follows](mcp-tools.md#rules-every-tool-follows), and each section states only
what its tool does differently. The [MCP tool reference](mcp-tools.md) lists
the other bundles and finds any tool by name.

| Tool | Parameters | Returns |
|---|---|---|
| [`runtime_stats`](#runtime_stats) | `sample_seconds?` | What sipnab is doing and what it costs the host: its own memory, threads, descriptors and CPU; the host's totals and the basis they came from; its share of them and whether that share is load-bearing; per-interface counters; store occupancy against the caps |
| [`capture_health`](#capture_health) | `sample_seconds` | Capture-path counters read twice: run totals, deltas across the window, `undecoded_fraction`, and undecodable frames by reason |
| [`fleet_inventory`](#fleet_inventory) | -- | What this process is, for a fleet controller: build, binary SHA-256, signature state, configuration digests, privilege, uptime, interface, capture and HEP counters, and HEP sender addresses |
| [`fleet_traffic`](#fleet_traffic) | `from?`, `to?`, `member?`, `group_by?`, `step_secs?`, `limit?` | A fleet center's traffic over a window, from its members' rollups: calls, ASR, NER, ACD, setup-time and MOS percentiles, retransmissions, loss and findings, grouped by member, time, next hop, To domain, response class or codec. Needs `[fleet] center_file` |
| [`fleet_alerts`](#fleet_alerts) | `recent_mins?`, `baseline_hours?` | What a fleet center's alert rules find now: silent members, a version split, and members whose ASR, median MOS or capture drops moved against their own baseline. Needs `[fleet] center_file` |
| [`hep_senders`](#hep_senders) | `limit?` | Who feeds this run's HEP listener: each sender, its count, when it was last heard and whether it went silent, and every address the listener refused, by reason |
| [`server_capabilities`](#server_capabilities) | -- | sipnab version, the optional features this binary carries, and the libpcap it runs |
| [`shutdown_server`](#shutdown_server) | `dry_run?`, `save_to?`, `discard_unsaved?` | **Destructive.** Stops the process. Needs `--mcp-allow-shutdown`; dry-run by default |


## Survey — what is in this capture

Start here when you have a capture and no particular suspect. These answer "what is in it", "how much", and "is the server even seeing traffic".

### `runtime_stats`

What sipnab is doing, and what it is costing the host it runs on.

Use it to answer "is this server healthy" without a metrics listener. sipnab
exports 67 Prometheus metrics, and the listener that serves them is off by
default. This tool reports process, host and store state over MCP without
that listener.

Starts no capture. Every field below answers at once. The one optional
parameter, `sample_seconds`, adds rates and makes the call wait that long.

**Parameters:** `sample_seconds?` (u32, optional) — 1 to 30. sipnab clamps a
larger value to 30, and `rates.window_seconds` reports the window applied. `0`
fails with `invalid_params`. Omitted, the response has no `rates` block and
the call does not wait.

The example runs against
[`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap):

```jsonc
// runtime_stats {}
{
  "schema_version": 1,
  "process": {
    "rss_bytes": 23654400, "virtual_bytes": 1258172416,
    "threads": 3, "open_fds": 10, "cpu_seconds": 0.01
  },
  "host": {
    "memory_total_bytes": 131881897984,
    "memory_available_bytes": 55933124608,
    "cpus": 14, "basis": "host"
  },
  "impact": {
    "memory_pct": 0.01793604760136965, "significant": false,
    "note": "sipnab holds 0.0% of the host memory total; the threshold for load-bearing is 10.0%"
  },
  "interfaces": [],
  "dialogs": { "used": 2, "capacity": 100000, "pct": 0.002 },
  "streams": { "used": 2, "capacity": 50000, "pct": 0.004 },
  "capture_sources": { "used": 1, "capacity": 65536, "pct": 0.00152587890625 },
  "capture_sources_refused_total": 0,
  "capture_packets_total": 852,
  "capture_queue_depth_packets": 0,
  "capture_backpressure_blocks_total": 0,
  "uptime_seconds": 0,
  "capture_identity": {
    "node": "capture-01", "instance": "12e28118df11310000ef0c-2",
    "dialog_generation": 14, "stream_generation": 2
  },
  "source_exhausted": true,
  "source_stopped_early": false
}
```

A `--hep-send` run also carries `hep_export`: the transport, `packets_sent`,
`failures` by kind (`connect`, `tls_handshake`, `write`, every kind present),
`reconnects`, `queued`, `replayed` after an outage, `dropped` by reason
(`queue_full`, `stopped`, `unsent_at_exit`, every reason present),
`queue_depth`, and `delivery`, which says what "sent" means on that transport.
Over UDP it means handed to the kernel: a collector that is down produces no
failure. The shape is the same as `GET /v1/runtime`'s, from the same collector.

How to read it:

- **An absent field means "not readable here", never zero.** Every value
  under `process` and `host` is optional, because the sources are
  platform-specific.
- **`host.basis` names the denominator.** Inside a container the basis reads
  `cgroup` and the totals come from the control group's `memory.max`, not the
  machine's memory.
- **`impact.significant: true` means sipnab's own memory use is load-bearing
  on this host**, at or above the threshold `note` states (10% of the host
  memory total).
- **`interfaces` reads the network interface, not the capture handle.**
  Compare the two to choose a remedy: `ps_ifdrop` climbing with
  `rx_missed_errors` means the NIC cannot keep up (adjust ring size,
  coalescing or RSS); `ps_drop` climbing alone means sipnab's read loop is
  falling behind (raise `--buffer` or tighten the capture filter).
- **The capture-queue fields are absent without a capture meter.** A run
  replaying a file through the API omits `capture_queue_depth_packets` and
  `capture_backpressure_blocks_total`, rather than reporting `0`.
- **Read occupancy against capacity.** `dialogs.pct` and `streams.pct` near
  100 mean the store is about to evict calls.
- **`capture_identity` names the capture `dialogs.used` and `streams.used`
  count.** It is the identity [`capture_status`](mcp-tools-core.md#capture_status)
  reports, read at the same moment as the occupancy.

**To get rates, pass `sample_seconds`.** Every counter above is cumulative.
With `sample_seconds`, sipnab reads the counters twice across that window and
adds a `rates` member to the same envelope, with calls broken down by method
so that OPTIONS keepalives and INVITEs appear apart. Every other member is as
above. The `rates` member alone:

```jsonc
// runtime_stats { "sample_seconds": 2 }, the value of "rates"
{
  "window_seconds": 2,
  "packets_per_second": 0.0,
  "calls_per_second": 0.0,
  "calls_per_second_by_method": [["INVITE", 0.0]]
}
```

The rates in that example are zero because the file had finished loading
before the window opened. On a live capture they carry the traffic seen during
the window.

`window_seconds` is the window sipnab **applied**: sipnab clamps a longer
request to 30 seconds. `sample_seconds: 0` fails with `invalid_params`:

```text
sample_seconds must be at least 1. A zero-second window observes nothing, and a response of zero deltas reads as a quiet capture.
```

The REST endpoint `GET /v1/runtime` returns the same envelope, with the same
refusal and the same 30-second cap.

### `capture_health`

Reads the capture counters, waits, and reads them again. The response carries
the run totals **and** the change across that window, which turns a pile of
monotonic counters into a rate.

You must pass `sample_seconds`: this tool has no default window. The call
blocks for that long.

Use [`capture_status`](mcp-tools-core.md#capture_status) for what the counters
say right now, and `capture_health` for what they did over a window you chose:
whether the process is dropping packets **now**, not only since it started.

Three questions it answers on a busy production server:

- **Does the capture path drop packets under load?** Read
  `in_window.kernel_dropped` and `in_window.interface_dropped`. They are
  reported separately because their fixes differ: a bigger ring buffer
  (`--buffer`) cures the first and does nothing for the second.
- **What is on this wire that sipnab cannot decode?** Read
  `undecodable_by_reason`. Each entry names the reason as a code and carries
  the number that identifies it: the link type, the EtherType, or the IP
  protocol.
- **What does the encapsulation-aware capture filter cost?** Run the same
  window twice, once with `--capture-tunnels` and once without, and compare
  `in_window.packets` against the two drop counters.

| Name | Type | Legal values | If omitted |
|---|---|---|---|
| `sample_seconds` | u32 | 1 to 30. A larger value clamps to 30, and `window.requested_seconds` beside `window.applied_seconds` reports both. Zero fails with `sample_seconds must be at least 1`. | Required — the call fails with `missing field \`sample_seconds\``. |

**The call blocks for the whole window**, so a client with a short request
timeout should ask for a few seconds rather than 30.

The example runs against
[`tests/pcap-samples/SIP_CALL_RTP_G711`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/SIP_CALL_RTP_G711),
a capture file, so the totals hold the whole file and the window is empty:

```jsonc
// capture_health { "sample_seconds": 2 }
{
  "schema_version": 1,
  "attachment": 3,
  "window": {
    "requested_seconds": 2,
    "applied_seconds": 2,
    "observed_ms": 2001
  },
  "totals": {
    "packets": 4269,
    "kernel_dropped": 0,
    "interface_dropped": 0,
    "invalid_timestamps": 0,
    "undecodable_frames": 164
  },
  "in_window": {
    "packets": 0,
    "kernel_dropped": 0,
    "interface_dropped": 0,
    "invalid_timestamps": 0,
    "undecodable_frames": 0
  },
  "undecoded_fraction": 0.038416490981494494,
  "undecoded_fraction_in_window": 0.0,
  "undecodable_by_reason": [
    { "reason": 2, "number": null, "frames": 164, "frames_in_window": 0 }
  ],
  "undecodable_reasons_dropped": 0,
  "dialogs_tracked": 4,
  "streams_tracked": 5,
  "clock": {
    "synchronized": true,
    "max_error_us": 918000,
    "est_error_us": 0,
    "available": true
  },
  "capture_sources": { "held": 1, "limit": 65536, "refused": 0 },
  "source_exhausted": true,
  "source_stopped_early": false
}
```

Every response carries `capture_sources`: how many capture sources the source
table holds, its limit (`[limits] max_capture_sources`), and packets from a new
source it refused because it was full. Counts only, never the names.

On a run with a HEP listener (`-L`), the response also carries `hep`: the
listener's counts, and nothing else.

```jsonc
  "hep": {
    "senders_tracked": 1, "senders_silent": 0, "packets_received": 33,
    "packets_admitted": 10, "packets_refused": 23, "untracked_packets": 0
  }
```

Integers only, like the rest of the response. For which senders, their
addresses and the ids they claim, ask [`hep_senders`](#hep_senders). Without
a listener the `hep` key is absent.

**To check whether the whole capture arrived, read `source_stopped_early`.**
It is `true` when a file's read ended before the file did: `libpcap error:
truncated dump file`, a file that would not open, or a read that hit an error
part-way through. The newest file of a ring buffer that sipnab or another
program is still writing commonly reads this way.

> **This tool starts no capture.** With `--mcp` attached to a live interface,
> the counters already accumulate, so a rate costs two reads and a wait. The
> handler opens no device, names no interface, and writes no file.

> **No value in this response is a string.** The response holds integers,
> codes, two proportions and the clock's booleans, so it carries no packet
> content. The reasons travel as codes, and their meanings are in the tables
> below.

#### `attachment` — what this server has packets from

| Code | Meaning |
|---|---|
| `1` | Nothing attached. No capture context reached this server. |
| `2` | A live source: a capture interface or a HEP listener (`-L`). |
| `3` | A capture file replaying. |

With code `1`, every counter is zero because there is nothing to count, not
because the wire is quiet. No code is `0`.

#### `undecodable_by_reason` — the reason codes

| `reason` | Meaning | What `number` carries | Where to start |
|---|---|---|---|
| `1` | The pcap link type has no decoder here | The DLT number | `editcap -T ether` converts a `DLT_NULL` (0) or `DLT_LINUX_SLL` (113) file |
| `2` | The link layer named a payload that is not IP | The EtherType, or `null` when the link layer records none | `34887` is `0x8847`, so the mirror carries MPLS. `2054` is ARP, which every Ethernet capture carries and nothing needs to decode |
| `3` | An IP header decoded, and its payload is no transport sipnab handles | The outermost IP protocol, or `null` when the decoder recorded none | `47` is GRE and `4`/`41` are IP-in-IP. `--capture-tunnels` widens the filter to reach inside them |
| `4` | The frame is shorter than a header it claims | `null` | Raise `--snaplen`. A cut frame is a capture setting, not a parser gap |
| `5` | A decoder rejected the bytes | `null` | Save a sample and open an issue |

Use `number` to find the action: reason `1` with number `0` means a
`DLT_NULL` file to convert, where reason `1` alone would not say which. In the
example above, reason `2` with `number: null` means the link layer named a
non-IP payload and recorded no EtherType. `frames` counts the whole run and
`frames_in_window` the sample. An entry whose `frames_in_window` is `0`
describes a problem that has already stopped.

`undecodable_reasons_dropped` counts frames whose specific number did not fit
the per-reason tables behind these counters. When it is non-zero, the
breakdown adds up to less than `totals.undecodable_frames`.

#### Choose a sampling window

sipnab caps the window at 30 seconds, because the call blocks the agent that
made it for the whole window, and many MCP clients cancel a call that has not
answered within 60 seconds. At 10,000 packets per second, 30 seconds samples
300,000 packets. For a longer view, call the tool repeatedly and read
`totals`.

To compute a rate, divide by `window.observed_ms`, not by `sample_seconds`:
the handler can wake late on a loaded host, and `observed_ms` is the measured
wall-clock window.

#### Check the clock before matching calls across servers

The `clock` object (`synchronized`, `max_error_us`, `est_error_us`,
`available`) comes from `adjtimex(2)` at report time, so it reflects a host
that lost its time source after sipnab started.

Within one capture the clock does not matter: one clock stamped every packet.
It matters when you correlate calls across servers.
[`find_correlated`](mcp-tools-signaling.md#find_correlated)'s
`timing_heuristic` matches dialogs that started within the leg-correlation
window of each other, two seconds unless `--leg-correlation-window` says
otherwise. A clock three seconds fast fails to correlate legs that belong
together, and a slow one pulls unrelated legs inside the window. Widening the
window widens this exposure.

Before trusting a time-based match across servers, read `clock` from both, and
prefer a leg matched by any strategy other than `timing_heuristic`. Every other
strategy compares an identifier, so it does not depend on the clock.

`available: false` means the platform gave no answer. It does not mean the
clock lost synchronization.

### `hep_senders`

Who is feeding this run's HEP listener, who went silent, and who it is turning
away. Exists in a build with the `hep` feature. Starts nothing and waits for
nothing: it reads the roster the listener keeps.

The example comes from one host: a listener started with
`sipnab --mcp -N -L 127.0.0.1:8070 --hep-auth s3cret`, one sender started with
`sipnab -N -I tests/pcap-samples/sip-rtp-g711.pcap -H 127.0.0.1:8070 --hep-id 7 --hep-auth s3cret`,
and a second sender with the wrong secret (`--hep-id 9 --hep-auth wrong`).
Both senders share the address `127.0.0.1`:

```jsonc
// hep_senders {}
{
  "listening": true,
  "packets_admitted": 10,
  "packets_received": 20,
  "packets_refused": 10,
  "refused_by_reason": {
    "allowlist": 0,
    "auth_mismatch": 10,
    "auth_missing": 0,
    "event_sender_not_listed": 0,
    "hmac_bad_format": 0,
    "hmac_bad_mac": 0,
    "hmac_replay": 0,
    "hmac_timestamp_out_of_window": 0,
    "hmac_unsupported_version": 0,
    "malformed": 0,
    "peer_tracking_full": 0,
    "rate_limit_global": 0,
    "rate_limit_per_peer": 0
  },
  "refused_sources": [
    {
      "by_reason": {
        "auth_mismatch": 10
      },
      "first_seen": "2026-10-18T15:29:53.069Z",
      "last_seen": "2026-10-18T15:29:53.138Z",
      "packets": 10,
      "peer": "127.0.0.1"
    }
  ],
  "refused_sources_evicted": 0,
  "refused_sources_limit": 256,
  "refused_sources_tracked": 1,
  "schema_version": 1,
  "senders": [
    {
      "capture_id": 7,
      "first_seen": "2026-10-18T15:29:52.818Z",
      "identity": "claimed_by_sender",
      "idle_seconds": 2,
      "last_seen": "2026-10-18T15:29:52.830Z",
      "packets": 10,
      "peer": "127.0.0.1",
      "silent": false,
      "source": "hep:7@127.0.0.1",
      "trust": "shared_secret_plain"
    }
  ],
  "senders_limit": 4096,
  "senders_silent": 0,
  "senders_tracked": 1,
  "silence_threshold_seconds": 30,
  "source_exhausted": false,
  "source_stopped_early": false,
  "trust": "shared_secret_plain",
  "untracked_packets": 0
}
```

`refused_by_reason` carries all thirteen reasons, zeros included.

| Name | Type | Legal values | If omitted |
|---|---|---|---|
| `limit?` | u32? | The most rows `senders` and `refused_sources` each carry, up to the server's row cap (`--mcp-max-rows`). `0` means the default. The totals beside each list always count everything. | 50 rows per list |

**The questions it answers.** Is proxy seven still sending? Read its row's
`silent` and `idle_seconds`. Why does the new PBX not show up? Look for its
address under `refused_sources`: `auth_mismatch` is the wrong shared secret,
`auth_missing` a sender with no key at all, `allowlist` an address `--hep-allow`
does not cover, and `hmac_timestamp_out_of_window` a sender whose clock has
drifted.

**`identity` is always `claimed_by_sender`.** One shared secret serves the
whole listener, so any sender holding it can claim any capture id. The roster
reports what senders say about themselves.

**Silent is not down.** A sender is silent once the listener has admitted
nothing from it for `silence_threshold_seconds` (`--hep-silence-warn`). A PBX with no
calls at night may send nothing at all.

**No listener, no roster.** A server with no `-L` returns `listening: false`
and a `note`:

```text
this run has no HEP listener (-L/--hep-listen), so there are no senders to report
```

Every value is sipnab's own count, a claimed id, an address or a time, and no
byte of any packet, so the response carries no untrusted-content note. `GET /v1/hep/senders` returns the same fields and values for the same
roster. The MCP answer differs in two ways: its keys are in alphabetical order,
and it adds `source_exhausted` and `source_stopped_early`. `--hep-senders`
prints the roster at the end of a headless run.

### `fleet_inventory`

What this sipnab process is, for a fleet controller that manages many
instances: its build, the SHA-256 of its binary, its configuration as digests,
its privilege, its uptime and its counters. Starts nothing and waits for
nothing.

**Parameters:** none.

The example ran on 2026-12-18 with the release 0.5.299 binary, against
[`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap)
with `--node-name edge-a --no-config`:

```jsonc
// fleet_inventory {}
{
  "schema_version": 1,
  "node_name": "edge-a",
  "build": {
    "version": "0.5.299", "commit": "7e58d7e3", "tag": "v0.5.299", "dirty": false,
    "target": "aarch64-unknown-linux-gnu",
    "features": ["api", "archive", "audio", "bpf", "fleet-store", "g729", "hep", "mcp",
                 "mcp-http", "metrics", "native", "opus", "plugins", "tls", "tui", "vcon"],
    "version_line": "0.5.299 (v0.5.299 7e58d7e3) features: native,tui,audio,tls,hep,api,mcp,mcp-http,metrics,plugins,bpf,vcon,opus,archive,g729,fleet-store"
  },
  "binary": {
    "sha256": "081d0534d9d3fac978f69909d06bd79c4d13c872fd9df8a650af727329c138b8",
    "error": null
  },
  "signature": {
    "state": "unverified",
    "note": "sipnab does not verify its own binary. Verify the release's tarball or package for this host with `gh attestation verify <file> --repo NormB/sipnab`, unpack it, and compare the sha256 of its sipnab with binary.sha256."
  },
  "config": {
    "recorded": true, "source": null, "shadowed": [], "file_sha256": null,
    "parsed_sha256": "2cbf26417d902c3e83823b19690bb3a0b84815f452445c8a6087970f22e0fcf5",
    "argv_sha256": "67e45974222ec0717b854385cfc3b976dbfde749f88c199e98b6fcc7e2b49cb5",
    "effective_sha256": "140fe4f07c07e03ab144027a8d92b51e40c2630375323f9124cde44c3d00255c",
    "secret_files": []
  },
  "privilege": { "uid": 1000, "root": false, "dropped_to": null },
  "process": { "pid": 3899246, "started": "2026-12-18T15:16:09Z", "uptime_seconds": 2 },
  "interfaces": [],
  "counters": {
    "capture_packets_total": 852, "capture_sources_refused_total": 0,
    "capture_backpressure_blocks_total": 0, "hep_export_failures_total": null,
    "hep_export_dropped_total": null, "hep_export_queue_depth": null
  },
  "hep_listener": { "listening": false, "packets_refused": 0, "refused_sources": [], "senders": [] }
}
```

- No configuration value and no command-line argument is in the answer, only
  their SHA-256 digests. A secret in either changes a digest and never appears.
- `signature.state` is always `unverified`. Compare `binary.sha256` with the
  program in a verified release package, as
  [Check a binary against its release](fleet.md#check-a-binary-against-its-release)
  shows.
- Every field is the process's own claim.

`GET /v1/inventory` returns the same document, from the same builder. Unlike
most tools, the answer carries no `source_exhausted` or `source_stopped_early`:
it describes the process, not a result read from the capture. A `read` token
reaches this tool. [Manage many
sipnab instances](fleet.md) reads the REST route from every instance.

### `fleet_traffic`

A fleet center's traffic over a window, summed from the rollups its members
send each interval. The tool asks the center that `[fleet] center_file` names
and returns the center's answer: the center computes the rates, once.
The answer holds counts by member, next hop, `To` domain, response class and
codec, and no number, URI or Call-ID. A next hop, `To` domain or codec comes
from a packet, and a response class is the member's word, so each arrives
[fenced](mcp-protocol.md#untrusted-capture-text), and the provenance note
follows the answer.

| Parameter | Type | Meaning | When omitted |
|---|---|---|---|
| `from?` | string? | Intervals that start at this [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) time or later. The window is at most 31 days. | An hour before `to` |
| `to?` | string? | Intervals that start before this RFC 3339 time. | Now |
| `member?` | string? | One member's rollups only. | Every member |
| `group_by?` | string? | Dimensions, comma-separated: `member`, `time`, `next_hop`, `to_domain`, `response_class`, `codec`. | One total, no groups |
| `step_secs?` | u64? | Width of a `time` group, 60 to 86400 seconds. | 3600 |
| `limit?` | usize? | Most groups returned, the most calls first, 1 to 1000. `other` sums the rest, and `total` counts everything. | 100 |

The example ran on 2026-12-18 with a development build after 0.5.298, against
a center with two members, `edge-a` reading
[`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap)
and `edge-b` reading
[`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap).
Release 0.5.299, run the same way later that day, answered the same groups
and counts. Only the times differ. This release fences the codec values,
as shown:

```jsonc
// fleet_traffic {"group_by": "codec"}
{
  "schema_version": 1,
  "from": "2026-12-17T23:24:05Z", "to": "2026-12-18T00:24:05Z",
  "group_by": ["codec"],
  "members": 2, "rollups": 2, "capture_drops": 0,
  "complete": true, "files_read": 1, "files_not_read": 0, "refused": [],
  "groups": [
    { "codec": "⟦untrusted-capture-data⟧(none)⟦/untrusted-capture-data⟧",
      "calls": 5, "answered": 1, "asr": 0.2, "ner": 0.6, "acd_secs": 17.91,
      "setup_ms": { "p50": 3000, "p95": 3000, "over_max": 0 },
      "mos": { "p05": null, "p50": null, "scored": 0 },
      "loss_pct": null, "retransmits": 0, "findings": {} },
    { "codec": "⟦untrusted-capture-data⟧PCMU⟦/untrusted-capture-data⟧",
      "calls": 1, "answered": 1, "asr": 1.0, "ner": 1.0, "acd_secs": 8.499,
      "setup_ms": { "p50": 100, "p95": 100, "over_max": 0 },
      "mos": { "p05": 4.4, "p50": 4.4, "scored": 1 },
      "loss_pct": 0.0, "retransmits": 0, "findings": { "finding": 1, "one_way_audio": 1 } }
  ],
  "other": null,
  "total": { "calls": 6, "answered": 2, "asr": 0.333, "ner": 0.667, "acd_secs": 13.205,
             "setup_ms": { "p50": 100, "p95": 3000, "over_max": 0 },
             "mos": { "p05": 4.4, "p50": 4.4, "scored": 1 },
             "loss_pct": 0.0, "retransmits": 0, "findings": { "finding": 1, "one_way_audio": 1 } }
}
```

- `complete` is `false` when the center could not read a file of rollups.
  `refused` names each one and why.
- A percentile is the upper bound of its fixed bin, so the rollups of many
  members sum without loss. A setup time past 30 seconds counts in
  `over_max`.
- A call with no codec, or no answer, counts under `(none)`.

`GET /v1/fleet/traffic` on the center and `sipnab fleet traffic --json`
return the same document, unfenced. Without `[fleet] center_file` and,
from 0.5.303 on, `[fleet] mcp_tools = true`, the call fails with `no fleet center`
(in 0.5.302 `center_file` alone turns the tool on). The tool is
off by default because, once on, every MCP token of scope `read` reads the
fleet's traffic and alerts through the center file's token. Mint that token
with `--token-members` to bound the members it reaches. A center without the
history store answers `501`, and the
tool fails naming it. [Send rollups and watch the fleet's
traffic](fleet.md#send-rollups-and-watch-the-fleets-traffic) sets up the
members and the center.

### `fleet_alerts`

What a fleet center's alert rules find now, from the members' heartbeats and
rollups. The tool asks the center that `[fleet] center_file` names and returns
the center's answer.

| Parameter | Type | Meaning | When omitted |
|---|---|---|---|
| `recent_mins?` | u64? | The recent window, ending now, 1 to 1440 minutes. | 15 |
| `baseline_hours?` | u64? | The baseline window before it, 1 to 168 hours. | 6 |

The example ran against the same center as the `fleet_traffic` example.
Release 0.5.299 answered the same, at its own times:

```jsonc
// fleet_alerts {}
{
  "schema_version": 1,
  "now": "2026-12-18T00:24:05Z",
  "recent_from": "2026-12-18T00:09:05Z",
  "baseline_from": "2026-12-17T18:09:05Z",
  "count": 0, "alerts": [],
  "complete": true, "files_read": 1, "files_not_read": 0, "refused": []
}
```

The rules are `member_silent`, `identity_conflict`, `clock_skew`,
`token_expiring`, `asr_drop`, `mos_drop`, `drops_rising`, `member_expired`,
`version_split` and `center_degraded`. [The rule
table](fleet.md#send-rollups-and-watch-the-fleets-traffic) gives each one's
threshold. An alert's `detail` arrives fenced: a `version_split` detail
quotes the versions members claim. `GET /v1/fleet/alerts` on the center and
`sipnab fleet alerts --json` return the same document, unfenced.

### `server_capabilities`

What this binary can do, what this server permits and loaded, the limits it
answers under, and which libpcap it captures through. Ask it before requesting
decryption, HEP, a file export or a capture swap, to learn whether the build
carries the feature and the operator enabled the flag, instead of learning it
from a refusal.

No parameters. The example is a full-feature build replaying a file with no
opt-in flags:

```jsonc
// server_capabilities {}
{
  "schema_version": 1,
  "version": "0.5.304",
  "features": ["api", "archive", "audio", "bpf", "fleet-store", "g729", "hep", "mcp",
               "mcp-http", "metrics", "native", "opus", "plugins", "tls", "tui", "vcon"],
  "can_decrypt": true,           // tls
  "can_hep": true,               // hep
  "can_plugins": true,           // plugins
  "runtime": {
    "mcp_file_root": null,         // the --mcp-file-root directory when set
    "mcp_allow_shutdown": false,
    "mcp_allow_export": false,
    "mcp_allow_open_capture": false,
    "mcp_allow_tls_capture": false,
    "mcp_allow_save_findings": false,
    "mcp_allow_relay_query": false,  // true only on a live capture with --rtpengine-control
    "mcp_allow_vcon_fetch": false,   // true with --mcp-allow-vcon-fetch and a [vcon_fetch] url
    "hep_delivery_trust": "port-gated-only",  // hmac-verified, plain-secret or port-gated-only
    "mcp_allow_actions": []          // ["tfps"] with --allow-action tfps:mcp
  },
  "libpcap": {
    "banner": "libpcap version 1.10.4 (with TPACKET_V3)",
    "version": "1.10.4",             // null when the banner carries none
    "named_backends": []             // ["netmap"] when the banner names netmap
  },
  "limits": {
    "max_rows": 1000,                // --mcp-max-rows
    "max_body_bytes": 4096,          // --mcp-max-body-bytes
    "max_inline_media_bytes": 5242880, // --vcon-max-inline-media; null without vcon
    "max_wait_seconds": 60           // --mcp-max-wait-seconds
  },
  "tools": [  // what tools/list returns
    "actions_revert", "aggregate_dialogs", "analyze_vcon", "await_condition",
    "build_evidence_package", "cancel_find_in_captures", "capture_health",
    "capture_status", "check_codec_negotiation", "compare_captures", "compare_dialogs",
    "decode_evidence", "decode_ng", "describe_endpoint", "diagnose_registration",
    "evaluate_expectations", "explain_attribution", "explain_response_code",
    "explain_rule", "export_audio", "export_capture", "export_vcon", "fetch_vcon",
    "find_correlated", "find_in_captures", "find_in_captures_status", "find_problems",
    "fleet_alerts", "fleet_inventory", "fleet_traffic", "generate_fail2ban_rule",
    "generate_repro", "generate_wireshark_filter", "get_call_tree", "get_capture_report",
    "get_dialog", "get_dialog_report", "get_message", "get_sdp_timeline", "group_dialogs",
    "hep_senders", "lint_dialog", "list_captures", "list_dialogs", "list_named_filters",
    "list_tls_libraries", "media_diagnostics", "open_capture", "query_relay",
    "reconcile_orphans", "relay_compare", "relay_stats", "relay_stats_polled",
    "render_ladder", "rtp_stats", "runtime_stats", "save_findings", "search_by_time",
    "search_messages", "security_findings", "server_capabilities", "show_evidence",
    "shutdown_server", "siprec_metadata", "start_tls_capture", "stop_tls_capture",
    "tail_dialogs", "tfps_ban", "tfps_banned", "tfps_dropped", "tfps_labels",
    "tfps_status", "tfps_unban", "th_mappings", "timeline", "top_talkers", "triage_call",
    "validate_filter", "validate_message", "validate_vcon", "vcon_directory_report",
    "vcon_spool_status"
  ],
  "bundles": [  // bundles loaded whole
    "core", "signaling", "captures", "security", "media", "relay", "tfps", "server",
    "vcon", "tls"
  ],
  "prompts": [  // what prompts/list returns
    "triage-outage", "carrier-escalation", "codec-interop-audit",
    "post-change-verification", "vcon-handoff"
  ],
  "resource_templates": [  // what resources/templates/list returns
    "sipnab://live/dialogs/{call_id}", "sipnab://lint/{rule_id}",
    "sipnab://filter/{alias}", "sipnab://reference/{topic}", "sipnab://schema/{tool}",
    "sipnab://vcon/{call_id}"
  ]
}
```

`runtime.mcp_allow_relay_query` is true only when `query_relay`,
`relay_stats` and `relay_compare` can actually transmit: the run reads a live
interface, `--rtpengine-control` names the relay, and the operator passed
`--mcp-allow-relay-query`. A file replay never transmits, so the flag alone
does not set it.
`runtime.mcp_allow_vcon_fetch` is true only when
[`fetch_vcon`](mcp-tools-vcon.md#fetch_vcon) can reach a store: the operator
passed `--mcp-allow-vcon-fetch` and the config file sets `[vcon_fetch] url`.
Reporting it contacts no store.
`runtime.mcp_allow_actions` lists the action targets `--allow-action` enabled
for MCP callers, by name.

`limits` are the ceilings this server holds every response to, as the operator
set them. [Response bounding](mcp-tools.md#response-bounding) says what each one bounds.
`tools` is the loaded tool set after `--mcp-tools` selected it. `bundles` lists
each built-in bundle whose tools all appear in `tools`, counting only the tools
this build carries, so a selection of single tool names lists no bundle those
tools only partly fill. `prompts` and `resource_templates` are the names `prompts/list` and
`resources/templates/list` return, in the same order.

`features` lists the features compiled into this binary. `runtime` reports
what the **operator** enabled on this server.

`hep_delivery_trust` says what an endpoint a relay asserted over HEP is worth on
this run, decided once at startup by the HEP listener's authentication:
`hmac-verified` with `--hep-auth-mode hmac` and a secret, `plain-secret` with a
secret and the default `plain` mode, and `port-gated-only` when sipnab checks no
secret, which includes every run that does not listen for HEP. An endpoint the
HEP listener delivered carries the same value in its `delivery_trust`. A HEP
datagram read off a capture interface or a file, `--hep-parse` included,
reached no listener and is `port-gated-only`.

`libpcap` reports the libpcap this process loaded, as `pcap_lib_version()`
returns it. A gnu build or a package loads the host's libpcap, a static musl
build carries its own, and a macOS build loads the one macOS ships, so the
same sipnab version can report different libraries on different hosts.

`named_backends` lists the alternate capture backends (`netmap`, `dpdk`,
`dag`, `snf`) that the banner names. It matches the second line of
`sipnab --version` and the `libpcap` block of REST `GET /v1/capabilities`.

A backend missing from it may still be present: libpcap names netmap in
its banner only from 1.10.6, and DPDK only in a DPDK-only build. [Which capture backends
an artifact can reach](install.md#which-capture-backends-an-artifact-can-reach)
has the per-artifact table.


## Capture control (opt-in, off by default)

The tools that change server state rather than read it. Every one stays off until you turn it on server-side.

### `shutdown_server`

**Destructive.** Requires `--mcp-allow-shutdown`, which is off by default.
Without it every call fails, whatever the arguments say:

```text
shutdown is disabled: start sipnab with --mcp-allow-shutdown to permit it. A stock server cannot be stopped by an agent.
```

It arrives as `invalid_params` (-32602) with `data.reason: "not_enabled"`.

| Name | Type | Legal values | If omitted |
|---|---|---|---|
| `dry_run?` | bool? | `true` reports what would happen. `false` stops the process. | **`true`** — the safe value is the default, so stopping takes a deliberate second call. |
| `save_to?` | string? | A bare filename inside `--mcp-file-root` to write the capture to before stopping. Needs `--mcp-allow-export`. | sipnab writes nothing. On a live capture holding unsaved packets, the call then refuses unless `discard_unsaved` is `true`. |
| `discard_unsaved?` | bool? | `true` accepts losing the packets a live capture holds in memory. | `false` — a live capture with unsaved packets refuses to stop. |

Returns `dry_run`, `would_stop`, `live`, `unsaved`, `dialogs`, `streams`,
`saved_to`, `confirmed_by_operator`, `note`, `source_exhausted`,
`source_stopped_early` and `schema_version`. Read
`would_stop` rather than assuming: it is `false` on a dry run, on a refusal and
on a declined confirmation alike, and `note` says which.

```jsonc
// shutdown_server {}   — no arguments means DRY RUN
{
  "schema_version": 1,
  "dry_run": true,
  "would_stop": false,
  "live": false,
  "unsaved": false,
  "dialogs": 2,
  "streams": 2,
  "saved_to": null,
  "confirmed_by_operator": null,
  "note": "dry run — nothing stopped. Call again with dry_run=false to stop.",
  "source_exhausted": true,
  "source_stopped_early": false
}
```

Stopping takes a second call with `dry_run: false`, which answers
`"would_stop": true` and `"note": "shutdown requested"`, and the process
exits. On a **live** capture holding packets written nowhere, it refuses
unless you pass `save_to` or `discard_unsaved: true`.

**Where the client can carry the question, sipnab asks a person.** If your
client declared MCP's `elicitation` capability, a `dry_run: false` call sends a
real `elicitation/create` request and waits for the answer. Only `accept`
carrying `confirm: true` stops the process:

```jsonc
// shutdown_server { "dry_run": false }, confirmation declined
{
  "schema_version": 1,
  "dry_run": false,
  "would_stop": false,
  "live": false,
  "unsaved": false,
  "dialogs": 2,
  "streams": 2,
  "saved_to": null,
  "confirmed_by_operator": false,
  "note": "the confirmation was declined; nothing was done",
  "source_exhausted": true,
  "source_stopped_early": false
}
```

`confirmed_by_operator` is `null` where sipnab asked nobody — a dry run, or a
client that declared no elicitation capability. That case is **not** a
refusal: `dry_run: false` alone then stops the process. `save_to` writes only
on the path that
actually stops, so a declined confirmation leaves no file behind. See
[the protocol page](mcp-protocol.md#confirming-the-two-irreversible-ones).
