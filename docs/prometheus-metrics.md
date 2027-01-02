# Prometheus metrics

sipnab exposes Prometheus-compatible metrics. Either of two feature flags
enables them:

- the `api` feature flag, served on the REST API's port;
- the `metrics` feature, a standalone server on `--metrics`.

Both emit the same families.

This is a different surface from the [REST API](rest-api.md).

- The REST API returns what sipnab SAW: dialogs, streams, messages.
- These are numbers ABOUT sipnab: what it captured, what it lost, and what it
  could not read.

They also authenticate differently. See
[Authentication](rest-api.md#authentication).

It is also different from HEP, the Homer Encapsulation Protocol:

- HEP carries SIP messages. sipnab receives them with
  [`--hep-listen`](cli-reference.md#network-listeners) or forwards them with
  `--hep-send`, and Homer stores the signaling itself.
- Prometheus carries no SIP. A scrape says how many packets sipnab dropped,
  not which calls they belonged to.

A deployment can use both.

## Scrape the metrics of a capture file

The server here presents the certificate that `sipnab cert create --dir tls`
makes, and its clients trust `tls/ca.pem`. Make it once:
[Make a certificate](auth.md#make-a-certificate).

With `--api`, sipnab keeps serving after it has read a file, until you stop
it. On a loopback address with no API key, `/metrics` needs no token. Start
it:

```bash
sipnab -N -I tests/pcap-samples/sip-sdp-example.pcap --api 127.0.0.1:19392 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem --no-cli-print
```

From a second terminal, read it:

```bash
curl --cacert tls/ca.pem -s https://127.0.0.1:19392/metrics | head -n 38
```

The first 38 lines of the scrape:

```text
# HELP sipnab_dialogs_total SIP dialogs that reached each end state since the start
# TYPE sipnab_dialogs_total counter
sipnab_dialogs_total{state="canceled"} 0
sipnab_dialogs_total{state="completed"} 1
sipnab_dialogs_total{state="expired"} 0
sipnab_dialogs_total{state="failed"} 0
sipnab_dialogs_total{state="redirected"} 0
sipnab_dialogs_total{state="registered"} 0
sipnab_dialogs_total{state="terminated"} 0

# HELP sipnab_dialogs SIP dialogs held now, by state
# TYPE sipnab_dialogs gauge
sipnab_dialogs{state="active"} 0
sipnab_dialogs{state="canceled"} 0
sipnab_dialogs{state="completed"} 1
sipnab_dialogs{state="expired"} 0
sipnab_dialogs{state="failed"} 0
sipnab_dialogs{state="incall"} 0
sipnab_dialogs{state="pending"} 0
sipnab_dialogs{state="redirected"} 0
sipnab_dialogs{state="registered"} 0
sipnab_dialogs{state="ringing"} 0
sipnab_dialogs{state="terminated"} 0
sipnab_dialogs{state="transferring"} 0
sipnab_dialogs{state="trying"} 0

# HELP sipnab_messages_total SIP messages since the start, labeled by the method that opened each dialog
# TYPE sipnab_messages_total counter
sipnab_messages_total{method="INVITE"} 7

# HELP sipnab_responses_total Total SIP responses by code class
# TYPE sipnab_responses_total counter
sipnab_responses_total{code="1xx"} 2
sipnab_responses_total{code="2xx"} 2
sipnab_responses_total{code="3xx"} 0
sipnab_responses_total{code="4xx"} 0
sipnab_responses_total{code="5xx"} 0
sipnab_responses_total{code="6xx"} 0
```

Stop sipnab with Ctrl-C when you have finished. The standalone `--metrics` server
exits with the run, so on a file run it is reachable only while sipnab reads
the file.


## GET /metrics

Prometheus-compatible metrics endpoint. It returns metrics in the Prometheus
text exposition format (`text/plain; version=0.0.4`).

The Python, Go and JavaScript examples are the core of the `metrics` programs in
[`clients/`](../clients/). CI compiles and runs those programs against a sipnab
replaying a committed capture. Those programs read:

- the base URL from `SIPNAB_URL`, default `https://127.0.0.1:8080`;
- the token from `SIPNAB_API_KEY`, default `my-secret-token`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/metrics
```

**Python:**

<!-- snippet: clients/python/metrics.py#metrics -->
```python
req = Request(
    f"{BASE}/metrics",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    print(resp.read().decode(), end="")  # Prometheus text format
```

**Go:**

<!-- snippet: clients/go/metrics/main.go#metrics -->
```go
req, err := http.NewRequest(http.MethodGet, baseURL+"/metrics", nil)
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
	return fmt.Errorf("GET /metrics: %s", resp.Status)
}
body, err := io.ReadAll(resp.Body)
if err != nil {
	return err
}
fmt.Print(string(body)) // Prometheus text format
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/metrics.mjs#metrics -->
```javascript
const resp = await fetch(`${base}/metrics`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /metrics: ${resp.status} ${resp.statusText}`);
process.stdout.write(await resp.text()); // Prometheus text format
```

**Response** (text/plain): the same text as the scrape above.

The metric families:

| Metric | Type | Notes |
|---|---|---|
| `sipnab_dialogs_total{state}` | counter | Times a dialog reached a state that ends it, since the process started: `completed`, `canceled`, `failed`, `redirected`, `registered`, `expired`, `terminated`. Every one of them appears on every scrape, at `0` where it has not happened. A dialog counts again when it reaches such a state again, such as a phone that registers after its registration ran out. Up to 0.6.10 this family held the dialogs in memory, in every state, and fell; for that number use `sipnab_dialogs{state}`. |
| `sipnab_dialogs{state}` | gauge | From 0.6.11. Dialogs sipnab holds now, by state: the seven above and `trying`, `ringing`, `incall`, `transferring`, `pending`, `active`. Every state appears on every scrape. A finished dialog stays until `--limit` makes room for a new one. |
| `sipnab_dialogs_active` | gauge | Dialogs in one of six active states: `Trying`, `Ringing`, `InCall`, `Transferring`, `Pending`, `Active`. `Pending` and `Active` are SUBSCRIBE dialogs, which carry no media, so **this is not a count of calls**: a host serving presence traffic reports a non-zero value with no call up. For calls, use `sipnab_calls_active`. |
| `sipnab_calls_active` | gauge | Calls that are up right now: dialogs in `InCall`, and nothing else. A dialog enters `InCall` on the 200 OK to its INVITE and leaves on the BYE. Compare it against a carrier's simultaneous-call limit. Never greater than `sipnab_dialogs_active`; the difference is calls still in setup plus subscriptions. |
| `sipnab_th_mapping_events_total{outcome}` | counter | OpenSIPS `E_SIPNAB_TH_MAP` events the HEP listener accepted from a `--hep-allow` sender, by outcome: `accepted` (a new mapping), `duplicate` (one already held), `conflict` (a Call-ID already mapped to another partner; refused, and the held mapping stops joining), `malformed` (not a valid event) and `refused_full` (the table held `[sip] th_mapping_max`). Every outcome appears on every scrape, at `0` where none happened. See [Have OpenSIPS send the mapping](opensips-sipnab.md#have-opensips-send-the-mapping). |
| `sipnab_th_mappings_expired_total` | counter | Mappings dropped because neither leg was in the store for `[sip] th_mapping_ttl_secs`. |
| `sipnab_th_mappings_held` | gauge | Mappings held now. |
| `sipnab_th_mappings_pending` | gauge | Mappings held whose two legs are not both captured. A value that stays up means the SIP the events name is not reaching sipnab: with `--hep-listen` as well as `-d` and no filter of your own, the interface takes media only. To see which mappings, use [`GET /v1/th-mappings?state=pending`](api-routes-counts.md#get-v1th-mappings), the MCP `th_mappings` tool, or `--th-mappings`. |
| `sipnab_th_callid_legs{status}` | gauge | OpenSIPS topology-hiding legs held now, by status: `decoded`, `no_secret`, `undecodable`, `unmatched`, `mapped` and `conflict`, the values `th_callid` takes on `/v1/dialogs/{call_id}/correlated`. Every status appears on every scrape, at `0` where the store holds none. No per-call label. |
| `sipnab_th_callid_undecoded_with_peer` | gauge | Of the `undecodable` and `unmatched` legs, those whose From tag is on a captured caller leg. sipnab captured the caller side, so a non-zero value points at `[sip] th_callid_secret_file` or `th_callid_prefix` rather than the capture. |
| `sipnab_messages_total{method}` | counter | SIP messages sipnab put into a dialog since the process started, labeled by the method that opened the dialog. Every message of an INVITE dialog, its responses, `ACK` and `BYE` included, counts under `method="INVITE"`. At most 64 methods (`MAX_CUSTOM_METHODS`) that sipnab does not know by name have their own label; any beyond that count under `method="other"`. |
| `sipnab_responses_total{code}` | counter | SIP responses sipnab put into a dialog since the process started, grouped by class: `1xx`, `2xx`, `3xx`, `4xx`, `5xx`, `6xx`. Every class appears on every scrape, at `0` where the capture saw none. |
| `sipnab_rtp_streams_active` | gauge | RTP streams a dialog claims, however long ago their last packet arrived: the same number as `sipnab_rtp_streams{status="established"}`. A call whose media stopped five minutes ago still counts until `--max-streams` makes room for a new one. |
| `sipnab_rtp_streams_total{status}` | counter | RTP streams since the process started: `established` counts a stream once a dialog claims it, `orphaned` counts a stream that [ended](#when-a-stream-or-a-call-counts) with no dialog claiming it. |
| `sipnab_rtp_streams{status}` | gauge | From 0.6.11. RTP streams sipnab holds now: `established` when a dialog claims the stream, `orphaned` when none does. No age threshold applies: a stream unclaimed for two seconds counts as `orphaned`. |
| `sipnab_kill_responses_sent_total{mode}` | counter | Scanner-kill responses sent, by source mode: `raw` (source-spoofed via a raw socket) or `ephemeral` (sipnab's own port). Alert on unexpected `ephemeral` to catch a silent spoof fallback. |
| `sipnab_capture_packets_total` | counter | Packets the capture handed to the processing pipeline since the process started, counted before parsing. A frame sipnab cannot parse still counts, so read it with `sipnab_capture_undecoded_fraction`. One process-wide total covering every input (`-I` files, live devices, HEP) and every worker of the parallel pipeline. A line that stops climbing means packets stopped arriving. |
| `sipnab_reassembly_timeouts_total` | counter | IP fragments whose datagram never completed, plus TCP streams that went idle, dropped once older than the 30-second reassembly TTL. Entries evicted because the reassembly table was full are not counted here. |
| `sipnab_capture_kernel_dropped_packets_total` | counter | Packets the kernel discarded because the capture ring buffer was full when they arrived (`ps_drop`). Non-zero means the analysis is incomplete: dialogs may be missing messages, and RTP loss figures overstate what was on the wire. The remedy is a larger `-B`/`--buffer`, a narrower BPF filter, or a smaller `--snaplen`. Always zero for a `-I` file replay, which has no ring. |
| `sipnab_capture_interface_dropped_packets_total` | counter | Packets the interface or its driver discarded before libpcap saw them (`ps_ifdrop`). A larger `-B` does not recover these; look at the NIC, the driver, or the mirror. Alert on it separately from the kernel drops, because the remedies differ. |
| `sipnab_capture_unwritten_packets_total` | counter | Captured packets that did not reach the output: a stop left them in the capture buffer or in sipnab's queue, or sipnab could not write them to `-O`. It moves when the capture ends. |
| `sipnab_capture_invalid_timestamps_total` | counter | Packets whose pcap timestamp did not parse, which sipnab stamped with the wall clock instead. sipnab loses no packet, but every timing figure from the run reads a substituted clock: post-dial delay, [RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html) jitter, MOS and call duration. |
| `sipnab_capture_undecodable_frames_total{reason}` | counter | Frames that reached the parser and produced no packet, grouped by reason. Labels are `unsupported_link_type_<dlt>`, `not_ip_ethertype_0x<hhhh>`, `no_transport_ip_protocol_<n>`, `truncated_frame`, `decode_error`, the `_unrecorded` variants of the EtherType and protocol labels (the decoder did not report the number), and `reason_not_retained` for frames past the tally's slot limit, so that `sum()` over the family equals the true total. `unsupported_link_type_0` is a `DLT_NULL` file, which `editcap -T ether` converts. Absent on a capture that decoded cleanly, so alert on `sipnab_capture_undecoded_fraction` instead. Both servers emit it. |
| `sipnab_capture_snapped_frames_total` | counter | Frames the capture's own `--snaplen` cut short (`caplen < origlen`). The frames arrived and most decoded; what is missing is payload. Raise `--snaplen` if you need RTP payload, audio export, or a faithful `-O` re-emit. |
| `sipnab_capture_incomplete_ip_datagrams_total` | counter | IP datagrams whose first fragment arrived and whose later fragments never did, counted when reassembly gives them up: at the reassembly TTL, at the entry cap, or at the end of the input. A SIP message in such a datagram is missing. The usual cause is a capture filter that tests ports, which passes only the first fragment; see [Requests missing, replies present](troubleshoot-sipnab.md#requests-missing-replies-present). |
| `sipnab_capture_undecrypted_tls_records` | gauge | From 0.5.304. TLS records that hold application data and that no key opened, with a TLS key or without one. The SIP in them is in no dialog, so a quiet `sipnab_messages_total` beside a number here is not a quiet network. A gauge: a key that arrives late opens records and lowers it. Not part of `sipnab_capture_quality_degraded`, because a link that also carries HTTPS always has some. In TLS 1.3 without the handshake's keys, the first 8 records of a direction (`MAX_HANDSHAKE_RECORDS`) can be the handshake, so they are not counted. sipnab matches records per connection, for 16384 connections at once (`MAX_CONNECTIONS`). |
| `sipnab_nat_unanswered_requests` | gauge | STUN and TURN transactions that went out and never drew a reply. A refusal counts as answered. An endpoint that cannot learn its reflexive address advertises its private address in SDP, and the call then has one-way or no audio while signaling looks healthy. A common cause is a security appliance (web filter, secure web gateway, firewall or IPS) dropping UDP it does not recognize. A gauge: a late answer lowers it. |
| `sipnab_nat_lapsed_turn_allocations` | gauge | TURN allocations still carrying traffic past the lifetime the server last granted, with no Refresh seen in between. A relay tears an allocation down when its lifetime lapses, and the relayed media stops mid-call with no SIP message to explain it. A capture that started late or lost a packet can miss a Refresh the client sent. A deliberate release (a Refresh with `LIFETIME` 0) is never counted. A gauge: a Refresh seen later lowers it. |
| `sipnab_nat_lapsed_turn_allocation_streams` | gauge | Media streams observed crossing a TURN allocation that had already lapsed: the number of calls a lapse affected. Counted by distinct SSRC inside the ChannelData frames on the allocation's channels, so RTCP does not inflate it. A gauge: a Refresh seen later lowers it. |
| `sipnab_nat_ice_role_conflicts` | gauge | Candidate pairs where both ICE agents claimed the same role, or where one answered `487 Role Conflict` ([RFC 8445 section 7.3.1.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.1)). ICE usually resolves a conflict itself, at the cost of repeated checks; a steady rate points at two endpoints configured with the same role, or a B2BUA relaying one side's role attribute to the other. Where no pair between the two was ever nominated, the conflict is a candidate cause of media that never started. A gauge: a later nomination on the same pair lowers it. |
| `sipnab_capture_undecoded_fraction` | gauge | Share of captured frames sipnab could not decode, `0` to `1`, on every scrape. It separates "this capture holds no SIP" from "sipnab could not read this capture", which otherwise both show `sipnab_messages_total` at zero. At `1`, nothing else in the scrape describes traffic sipnab read. A small non-zero value is normal on Ethernet, where ARP and other non-IP traffic is undecodable. |
| `sipnab_capture_quality_degraded` | gauge | `1` when any of the four loss counters (kernel drops, interface drops, unwritten packets, invalid timestamps) is above zero, `0` otherwise. Undecodable frames are not included; use `sipnab_capture_undecoded_fraction` with a threshold for those. `0` means nothing surfaced as wrong. Loss upstream of the capture point, such as an oversubscribed SPAN port, a tap mirroring one direction, or a filter that excluded the traffic, does not appear in any of them. |
| `sipnab_input_limit_drops_total{limit}` | counter | From 0.6.2. What sipnab refused or dropped because the input reached one of its fixed limits. Every `limit` is on every scrape: `nested_channel_data` (datagrams with TURN ChannelData inside ChannelData), `held_tcp_data` (holes in TCP streams given up because the data behind them was at its limit), `srtp_keys` (SRTP keys from SDP, the ones longest without use), `srtp_key_tries` (SRTP packets that came before sipnab had tried their key), `tls_remainder` (times that bytes after a TLS record began no record), `sdp_exchanges` and `forked_answers` (entries past the limits of a dialog), `ip_fragments` (datagrams in too many fragments), `empty_ip_fragments` (fragments without data), `tls_lockon_pairs` (address pairs of a TLS session), `hep_connections` (HEP connections refused, or closed while they were quiet) and, from 0.6.3, `srtp_keys_unused` (SRTP keys dropped before a packet had used them, also counted in `srtp_keys`), `rtp_clock_rates` (streams whose SDP gave a clock rate that the codec cannot have), `ami_sightings` (sightings of an Asterisk manager interface past the first 256) and `hook_values` (events whose exec hook got a shortened value). Normal traffic keeps them at `0`, or close to it. Only `srtp_keys` can climb on a busy site with SRTP, where most keys it counts are those of calls that ended. Another value that climbs means that someone sends input made to use up memory or time, or that a sender has a fault. The [fault model](fault-model.md#memory-bounds-class-3) lists the limits. |
| `sipnab_capture_queue_depth_packets` | gauge | Packets currently queued between the capture reader and the processing thread. |
| `sipnab_capture_backpressure_blocks_total` | counter | Times the capture reader blocked on a full queue. |
| `sipnab_capture_sources` | gauge | Capture sources held in the source table: input files, the device, HEP senders, traced processes. Both servers fill it. |
| `sipnab_capture_sources_max` | gauge | The source table's limit, `[limits] max_capture_sources` / `--max-capture-sources`. |
| `sipnab_capture_sources_refused_total` | counter | Packets whose new capture source the full table refused. They are still analyzed, but carry no `frame` pointer for `--show-frame`. Nonzero means raise `max_capture_sources`. |
| `sipnab_hep_senders` | gauge | Senders the `--hep-listen` listener is tracking, each keyed by the capture id it claims and the address it sent from. Present only on a run with a HEP listener. A total only, with no series per sender: to see which sender stopped, use [`GET /v1/hep/senders`](api-routes-counts.md#get-v1hepsenders) (full scope), the MCP `hep_senders` tool, or `--hep-senders`. Both servers fill it. |
| `sipnab_hep_datagrams_received_total` | counter | HEP packets the listener received, admitted or refused. With the refused family below, `received - sum(refused)` is what reached the capture. |
| `sipnab_hep_datagrams_refused_total{reason}` | counter | HEP packets the listener refused, by reason: `allowlist`, `rate_limit_global`, `rate_limit_per_peer`, `peer_tracking_full`, `malformed`, `auth_missing`, `auth_mismatch`, the five `hmac_*` reasons (`hmac_bad_format`, `hmac_unsupported_version`, `hmac_timestamp_out_of_window`, `hmac_bad_mac`, `hmac_replay`), and `event_sender_not_listed` (an `E_SIPNAB_TH_MAP` event on a listener with no `--hep-allow`). Every reason appears on every scrape of a run with a listener, at `0` where the listener refused none. A climbing `auth_mismatch` or `hmac_bad_mac` is a sender with the wrong key; `hmac_timestamp_out_of_window` is a sender with a drifting clock. Both servers fill it. |
| `sipnab_hep_export_packets_total` | counter | Packets the `--hep-send` exporter delivered as far as its transport can tell. Over TCP and TLS, the exporter wrote it to the connection. **Over UDP, the exporter handed it to the kernel**, and the series climbs whether or not a collector is listening; check the collector's own `sipnab_hep_senders` or its roster for delivery. Present only on a run that exports. |
| `sipnab_hep_export_failures_total{kind}` | counter | Delivery **attempts** that failed, by the step that failed: `connect` (the collector refused, or the sender could not reach it within `--hep-send-timeout`), `tls_handshake` (it connected and the certificate was not one the sender accepts, or the session broke), `write` (an established connection or the socket refused the packet, or the collector closed the connection). A failed attempt loses nothing: the packet stays queued and the sender retries with backoff, so read losses off `sipnab_hep_export_dropped_total`. Every kind appears, at `0` where nothing failed. A climbing `tls_handshake` after a collector rebuild is a certificate the sender does not trust. Present only on a run that exports. |
| `sipnab_hep_export_queued_total` | counter | Packets the capture handed to the exporter's queue. Every one ends up sent, dropped, or still queued: `queued = packets + dropped + queue_depth`. Present only on a run that exports. |
| `sipnab_hep_export_replayed_total` | counter | Packets delivered after waiting out a collector outage in the queue, in capture order. Present only on a run that exports. |
| `sipnab_hep_export_reconnects_total` | counter | Times the collector became reachable again after an outage, a collector down at startup included. Present only on a run that exports. |
| `sipnab_hep_export_dropped_total{reason}` | counter | Packets discarded undelivered, by why: `queue_full` (the queue was at `--hep-send-queue` while the collector was unreachable, and this was the oldest packet in it), `stopped` (still queued when a signal stopped the run; sipnab flushes nothing at a stop), `unsent_at_exit` (the input ended and the collector stayed unreachable for the grace period). Every reason appears, at `0` where sipnab dropped nothing, so an alert on `queue_full` reads zero rather than no-data. Present only on a run that exports. |
| `sipnab_hep_export_queue_depth` | gauge | Packets queued for the collector now, neither sent nor dropped. Near zero while the collector keeps up; it climbs through an outage and falls as the queue replays. Present only on a run that exports. |
| `sipnab_tls_unapproved_last_use_timestamp_seconds{direction,algorithm}` | gauge | From 0.6.0 on: when a TLS connection of sipnab's own last used an algorithm that `--tls-profile approved` does not offer, in Unix seconds, since the process started. `algorithm` is `X25519` (alone) or `ChaCha20-Poly1305`; `direction` is `inbound` for a client of a listener and `outbound` for a server sipnab connects to. Absent while no connection has used one. No series names a peer; the log does. See [The coming default](post-quantum-tls.md#the-coming-default). |
| `sipnab_tls_certificate_expiry_seconds{listener}` | gauge | From 0.6.0 on: the seconds until the certificate of a TLS listener expires, negative once it has. For a listener with two certificates, the one that expires first. `listener` is `api` (the fleet center's too), `mcp`, `metrics` or `hep`. Absent on a run with no TLS listener. The log warns once a day from 14 days before the end; `sipnab_tls_certificate_expiry_seconds < 1209600` alerts at the same time. |
| `sipnab_listener_connections_dropped_total{listener,reason}` | counter | From 0.6.2 on: connections a listener of sipnab closed before it answered them, or while it did. `listener` is `api`, `mcp` or `metrics`. `reason` is `full` (as many connections as the listener keeps, or keeps for one address, were open), `slow` (the handshake or the request took too long) or `stalled` (the client took none of the answer). Only pairs that have happened appear. The summary at the end of a run gives the same counts. |
| `sipnab_diagnosis_total{type}` | counter | Calls that [ended](#when-a-stream-or-a-call-counts) with each media finding, since the process started. A call with two findings counts under both. Five labels appear on every scrape, at `0` where nothing raises them: `one_way_audio`, `nat_mismatch`, `no_media`, `private_media_address` (the SDP `c=` line offered an address the far end cannot route back to) and `private_media_address_confirmed` (the subset where STUN evidence shows nothing rewrote that address). `dead_air` and `clipping` measure the decoded audio, so they appear only on a run started with `--retain-audio`; their absence means the run kept no samples, not that the calls were fine. |
| `sipnab_security_alerts_total{type}` | counter | Security alerts by the detector that fired: `scanner`, `fraud`, `digest`, `reg_flood`. From 0.6.11 these four appear on every scrape, at `0` until they fire; a rule of your own appears once it has fired. At most 128 distinct names; any beyond that count under `type="other"`, so the total stays right. |
| `sipnab_mcp_tool_calls_total{tool,outcome}` | counter | MCP tool calls, by the tool asked for and how the call ended: `ok`, `tool_error` (the tool answered with an error), or `refused` (the rate limit, the concurrency limit, a scope check, unknown arguments, or a name no tool answers to). A name no tool answers to still counts. At most 256 distinct tool names; any beyond that count under `tool="other"`. Absent until the first tool call. It always agrees with the `mcp_audit` log lines. |
| `sipnab_mcp_tool_duration_seconds{tool}` | histogram | How long each MCP tool takes to answer, in seconds, measured from the same instant as the audit line's `elapsed_ms`. Fixed boundaries at 1/5/10/25/50/100/250/500ms and 1/2.5/5/10s. Emits `_bucket{tool,le}`, `_count{tool}`, `_sum{tool}`. |
| `sipnab_mcp_tool_response_bytes_total{tool}` | counter | Text content bytes each MCP tool has returned: the payload an agent reads, without the JSON-RPC envelope and its escaping. Divide by `sipnab_mcp_tool_duration_seconds_count{tool}` for the average answer size, and see `--mcp-max-rows` and `--mcp-max-body-bytes` to bound it. A refused call returns no content and does not move this counter. |
| `sipnab_pdd_seconds` | histogram | Post-dial delay distribution, one value per call, counted when it first rings. Boundaries at 0.5/1/2/3/5s, then `[diagnosis] post_dial_delay_secs` and twice it (11s and 22s at the default), so a query reproduces the finding sipnab raises. Emits `sipnab_pdd_seconds_bucket{le}`, `_count`, `_sum`. |
| `sipnab_mos` | histogram | RTP MOS distribution, one value per stream, counted when the stream [ends](#when-a-stream-or-a-call-counts). Boundaries at 1, 2, 2.5, 3, 3.5, 4, 4.5 and 5, plus `[quality] mos_warn` and `mos_bad` (4 and 3 at the shipped settings). |
| `sipnab_jitter_ms` | histogram | RTP jitter distribution, one value per stream that ended. A ladder at 5/10/20ms, plus `[quality] jitter_warn_ms` and `jitter_bad_ms` and multiples above them (30/50/100/200ms at the shipped settings). |
| `sipnab_loss_percent` | histogram | RTP packet-loss distribution, one value per stream that ended. A ladder at 0.1/0.5%, plus `[quality] loss_warn_pct` and `loss_bad_pct` and multiples above them (1/2/5/10/20% at the shipped settings). |

### Counters only climb

Every series of type `counter` or `histogram` counts since the process started
and never falls while it runs. So `rate()` and `increase()` over them mean what
they say. A restart starts them at `0` again, which Prometheus allows for.

Up to 0.6.10 that was not so for the dialog, message, response, stream and
diagnosis counters and for the post-dial delay, MOS, jitter and loss
histograms. They described the calls in memory and fell when a call left, and
`rate()` read each fall as a restart.

The gauges say what is true now, and fall as well as rise:

- `sipnab_dialogs`, `sipnab_dialogs_active`, `sipnab_calls_active`,
  `sipnab_rtp_streams` and `sipnab_rtp_streams_active` follow what sipnab
  holds,
- a late STUN answer clears an unanswered request,
- a TURN Refresh unsays a lapsed allocation.

Alert on the value of a gauge, never on its `rate()` or `increase()`.

### When a stream or a call counts

The quality of a stream and the findings of a call are final only at the end,
so sipnab counts them then, once:

- **A stream ends** after 30 seconds without a packet, when `--max-streams`
  makes room for a new one, or at the end of the input. One that sends again
  after such a pause is not counted a second time.
- **A call ends** 30 seconds after the last message of a dialog in a state
  that ends it, or at the end of the input. A call whose `BYE` the capture
  missed ends after 5 minutes with no message, once its streams have ended.

An hour-long call with poor audio is therefore in `sipnab_mos` at its end, not
during it. To look at the calls of this moment, use
[`GET /v1/streams`](api-routes-calls.md#get-v1streams) or the MCP tools.

With a small `--limit`, a call can leave memory within those 30 seconds. Then
its findings are not counted.

The four types of `sipnab_security_alerts_total{type}` read `0` until one fires,
whether or not the run has its detector on.

### vCon export spools

A run that writes a vCon spool (`--export-vcon-dir`, or a `[[vcon.rule]]`)
publishes these. A run that writes none publishes none of them. sipnab counts
the files at each scrape, in the spool and in its default `failed/` directory.
A forwarder started with `--vcon-forward-failed` puts refused containers
elsewhere, and they are not counted.

| Metric | Type | Description |
|---|---|---|
| `sipnab_vcon_spool_waiting_containers{rule}` | gauge | Containers waiting for the forwarder. A value that keeps rising means the forwarder has stopped, or cannot reach the store. |
| `sipnab_vcon_spool_failed_containers{rule}` | gauge | Containers a store or sipnab's own check refused. Alert on any value above `0`: each one needs a person. See [Find and resend refused containers](vcon-deliver.md#find-and-resend-refused-containers). |
| `sipnab_vcon_versions_withheld_total` | counter | Calls that changed after sipnab wrote their vCon, and that it did not write again, because the new container would have held less. |
| `sipnab_vcon_versions_unchanged_total` | counter | Times messages arrived for a call after sipnab wrote its vCon, and the vCon holds all of them already, such as retransmissions. sipnab wrote nothing. |

### Fleet member reporting

A run that reports to a fleet center (`[fleet] report_url`) publishes these
gauges. A run that is no member publishes none of them. They are the
scrape's view of the inventory's `fleet_report`
([What a member shows about its reporting](fleet-members.md#what-a-member-shows-about-its-reporting)).

| Metric | Type | Description |
|---|---|---|
| `sipnab_fleet_report_waiting` | gauge | `1` while the center cannot take the member's spool, else `0`. |
| `sipnab_fleet_report_waiting_files` | gauge | Files waiting in the member's spool, of every kind. |
| `sipnab_fleet_report_waiting_call_batches` | gauge | Of those, sealed files of call records. |
| `sipnab_fleet_report_failed_files` | gauge | Files the center refused for good, kept in the spool's `failed/`. |
| `sipnab_fleet_report_oldest_waiting_seconds` | gauge | Age of the oldest waiting file. Absent while nothing waits. |
| `sipnab_fleet_report_last_delivered_timestamp_seconds` | gauge | When the center last took a delivery, in Unix seconds. Absent until the first one. |
| `sipnab_fleet_report_token_expires_timestamp_seconds` | gauge | When the member's token expires, in Unix seconds. Alert well before it: `sipnab_fleet_report_token_expires_timestamp_seconds - time() < 7 * 86400`. |


## Choose a scrape target

sipnab serves the same metrics on two ports. Scrape whichever one the run
already has:

- `/metrics` on the REST API's port, when the run has `--api`. It takes the
  API's bearer token.
- The standalone metrics server, when the run has `--metrics`. It takes
  `--metrics-auth-file` credentials, and can serve HTTPS (see
  [Metrics TLS](#metrics-tls)).

Both publish the same series with the same values, so a rule or dashboard
built against one works against the other. Every series in the table above is
on both.

### Which `Host` names the metrics server answers

The standalone metrics server refuses a request whose `Host` header names a
host it does not know, as the REST API does. This stops DNS rebinding: a web
page that points its own name at `127.0.0.1` cannot read a loopback endpoint
through your browser.

- It answers `localhost`, `127.0.0.1`, `::1` and the address `--metrics`
  binds, on any port. On a `0.0.0.0` or `::` bind it answers any IP address.
- Any other name gets `403`, before the credential check. A request with no
  `Host` gets `400`.
- When Prometheus scrapes by name, add that name with
  `--metrics-allowed-host capture01.example.net` (repeatable), or list it
  in `[metrics] allowed_hosts` in `sipnab.toml`. A `name:port` entry
  accepts that port only.
- `--metrics-allowed-host '*'` turns the check off. Pair that with a
  firewall that admits only your scrapers.

## Prometheus scrape config

```yaml
# prometheus.yml
scrape_configs:
  - job_name: sipnab
    scheme: https
    tls_config:
      ca_file: /etc/prometheus/sipnab-ca.pem
    authorization:
      credentials: your-api-key
    static_configs:
      - targets: ['127.0.0.1:8080']
    scrape_interval: 15s
```

`ca_file` is a copy of the certificate sipnab presents, or of the CA that
issued it ([Make a certificate](auth.md#make-a-certificate)).

A scrape interval of 5 to 15 seconds suits the endpoint. Scrape cost grows
with the number of dialogs held (`--limit`).

## Metrics TLS

[Secure every listener](auth.md#secure-every-listener) makes the certificate,
serves all four listeners over TLS, and scrapes the result from Prometheus.

Give sipnab a certificate and its private key. Then the standalone metrics
server (`--metrics`) serves HTTPS instead of plain HTTP on its port:

```bash
sudo sipnab -N -d eth0 --user sipnab --metrics 0.0.0.0:9090 \
  --metrics-auth-file /etc/sipnab/metrics.auth \
  --metrics-tls-cert /etc/sipnab/metrics.pem --metrics-tls-key /etc/sipnab/metrics.key \
  --metrics-allowed-host capture01.example.net
```

A run started as root reads the credential file, the certificate and the key
before it drops to `--user`, so files only root can read work. A run that starts
as an ordinary user, as the packaged service does, needs them readable by that
user (`chown root:sipnab`, `chmod 640`). See
[Make a certificate](auth.md#make-a-certificate).

Check it with curl, trusting the CA that issued the certificate. The
credential file holds `user:pass`. That is what `curl -u` takes:

```bash
curl --cacert /etc/sipnab/ca.pem -u "$(cat /etc/sipnab/metrics.auth)" https://capture01.example.net:9090/metrics
```

- `--metrics-tls-cert` is a PEM certificate chain, the server's own
  certificate first.
- `--metrics-tls-key` is its PEM private key
  (`PRIVATE KEY`, `RSA PRIVATE KEY` or `EC PRIVATE KEY`).
- The port speaks HTTPS only. A plain-HTTP request to it fails the TLS
  handshake and is not served.
- TLS 1.2 and TLS 1.3 only; TLS 1.3 alone under `--tls-profile cnsa2`
  ([Use the CNSA 2.0 TLS profile](tls-cnsa2.md)).
- Under the default TLS profile, `hybrid`, the key exchange prefers the
  hybrid post-quantum group X25519MLKEM768. sipnab agrees on it with a scraper that lists it first. A scraper that
  ranks a classical group first, or has no hybrid group, gets that classical
  group. See
  [Post-quantum key exchange](../SECURITY.md#post-quantum-key-exchange).
- No client certificates.
  - Scrapers authenticate with `--metrics-auth` or `--metrics-auth-file`, as
    over plain HTTP.
  - The credential now crosses the network encrypted.
- `[metrics] tls_cert` and `[metrics] tls_key` in
  [`sipnab.toml`](config-reference.md#metrics) set the same files. Each flag
  replaces its own key.

sipnab checks both files at startup. It refuses to start, naming the file, in
each of these cases:

- you give only one of the pair;
- it cannot read either file;
- the certificate file holds no certificate, or the key file no private key;
- every user on the host can read the key file (world-readable). `chmod 600` it.
  Group-readable stays allowed.
- the key does not belong to the certificate.

Every bind needs a certificate, and a non-loopback bind also `--metrics-auth`
or `--metrics-auth-file`: sipnab does not start without them.
[Secure every listener](auth.md#secure-every-listener) has the two options
that allow plain HTTP for a TLS proxy.

A scrape has 5 seconds in total for its TLS handshake and its request, and 10
seconds to read the answer. sipnab then closes the connection. The same holds
on plain HTTP, without the handshake.

The `--metrics-max-conn`
limit counts HTTPS connections the same way. sipnab closes a connection over
that limit without a reply, because a plain-text `503` would be unreadable
inside TLS.

sipnab reads the certificate once, at startup. To pick up a renewed
certificate, restart sipnab.

The Prometheus job for an HTTPS endpoint names the scheme, the CA, and the
Basic credential:

```yaml
# prometheus.yml
scrape_configs:
  - job_name: sipnab
    scheme: https
    tls_config:
      ca_file: /etc/prometheus/sipnab-ca.pem
    basic_auth:
      username: prometheus
      password_file: /etc/prometheus/sipnab-metrics.password
    static_configs:
      - targets: ['capture01.example.net:9090']
```

The certificate must name the host Prometheus connects to, here
`capture01.example.net`, in its subject alternative names.

A sample Grafana dashboard JSON ships in the repo at [`contrib/grafana/sipnab-dashboard.json`](https://github.com/NormB/sipnab/blob/main/contrib/grafana/sipnab-dashboard.json).
