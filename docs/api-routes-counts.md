# API routes for counts and findings

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use this page to look up the routes that return numbers about many calls, or what
sipnab found wrong. They suit a dashboard, a report or an alarm.

The examples use the server of [Start sipnab with the API](rest-api.md#start-sipnab-with-the-api):
its address, its certificate in `tls/ca.pem`, and the key in `$SIPNAB_API_KEY`. In a
path, `:call_id` stands for the Call-ID of a call.

The examples in Python, Go and JavaScript are the core of complete programs in
[`clients/`](../clients/). The programs read the address from `SIPNAB_URL` and the
key from `SIPNAB_API_KEY`.

## Counts and rates

### GET /v1/stats

Aggregate statistics across all dialogs and streams, including PDD percentiles.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/stats | jq .
```

<details>
<summary>The same in Python, Go and JavaScript</summary>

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

</details>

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
| `/v1/report?format=yang-json` | [RFC 7951](https://www.rfc-editor.org/rfc/rfc7951.html) allows no member at the top of the document that its YANG module does not declare. Request `format=json` for the identity. |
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
- [Requests missing, replies present](troubleshoot-sipnab.md#requests-missing-replies-present)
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

## Findings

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
- `since` (optional) — an [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) timestamp. The route returns only findings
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

## HEP senders and topology hiding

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

## Next

- [API routes for calls and streams](api-routes-calls.md)
- [Prometheus metrics](prometheus-metrics.md)
