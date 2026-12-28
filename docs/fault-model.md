# sipnab — fault model

How sipnab behaves when its input is hostile or its environment fails, and
how to tell from a run whether something went wrong. This page covers:

- the fault classes a SIP/RTP capture tool faces,
- what sipnab guarantees for each,
- what you see when one happens, and what to do.

A capture tool reads bytes from an untrusted network. The governing rule is:
**no sequence of bytes an attacker can put on the wire (or in a capture file)
may crash sipnab, hang it, or grow its memory without bound.** A crash in a
parser would be a remote denial of service against the capture process.

[Testing: Failure-path coverage](internals/testing.md#failure-path-coverage)
lists the tests that pin each guarantee.

## Fault classes

| # | Class | Surface | Guarantee |
|---|-------|---------|-----------|
| 1 | **Hostile packet bytes** | every parser reachable from raw frames | A malformed frame produces a parse error, never a crash. Each frame gets a bounded amount of work and memory. |
| 2 | **Hostile capture file** | pcap/pcapng reader | A malformed or truncated file produces a clean error, never a crash. |
| 3 | **Resource exhaustion** | dialog table, RTP stream table, reassembly, audio buffers | Every table keyed by attacker-chosen values has a ceiling and evicts. Memory stays bounded under a flood of unique keys. |
| 4 | **Capture-source faults** | live capture loop | An interface going down, a permission failure or a receive error ends the capture with a clean error, never a hang. |
| 5 | **Output-sink faults** | JSON, Prometheus, fail2ban, `--on-dialog-exec` and `--on-quality-exec` hooks, REST API | sipnab reports a write failure. Packet data reaches hook commands only as environment variables, and sipnab strips line breaks from alert log values. |
| 6 | **Concurrency and shutdown** | channels, signals, locks | Ctrl-C stops the run cleanly. sipnab checks every send to a thread that has already exited, so it causes no crash. |

## Malformed packets and capture files (classes 1 and 2)

A malformed SIP message, SDP body or RTP header does not stop the run. sipnab
marks the message as a parse error and continues with the next packet.

The project fuzzes every parser reachable from packet or file bytes, with 28 targets: sip, sdp, rtp, rtcp, hep, websocket,
filter-dsl, stir-shaken, tls-records, srtp-keys, keylog-line,
pcap-reader, dtls, tcp-reassembly, siprec, rtpengine-ng, stun, llmnr,
archive-password, g729-decode, fleet-batch, fleet-rollup, fleet-call-keys,
fleet-seal, fleet-files, fleet-history, fleet-token, fleet-answer.
The eight fleet targets cover what a fleet center reads from members and
from its own disk.

Each parser has fixed upper bounds on what it reads:

| Input | Bound |
|---|---|
| SIP header fields per message | 200 |
| One folded SIP header | 8 KB |
| WebSocket payload | 64 KB |
| TLS record length | 18432 octets |
| Nested IP or GRE encapsulation | 5 layers |
| Nested TURN ChannelData | 1 frame |
| Fragments of one IP datagram | 1366 |
| STUN message | read up to its first `FINGERPRINT` attribute |
| STUN `SOFTWARE` and `REALM` text | 127 characters |
| Codec names of one SDP body | 128 |
| RTP clock rate that SDP gives a codec sipnab decodes | 8,000 to 48,000 Hz; outside that, the codec's own rate |
| RTP clock rate that SDP gives any other format | 1,000 to 148,500,000 Hz; outside that, the stream keeps the rate it had |
| Silence in one direction of exported audio | 345,600,000 samples: 2 hours at 48 kHz, 12 hours at 8 kHz |
| TLS library found in use, for a uprobe | 64 MiB, and one symbol table |

### Check that a run read the whole capture

sipnab reads a capture file that ends in the middle of a packet up to the
break. It then reports the partial read in three places, so a script and a
person both see it.

Read it with nothing else asked for:

```sh
sipnab -N -I truncated.pcap --no-cli-print
```

The log, on standard error:

```text
2026-10-18T15:23:04.490014Z  INFO sipnab::capture::file: Reading from 'truncated.pcap'
2026-10-18T15:23:04.520968Z ERROR sipnab::capture::file: Error reading pcap file 'truncated.pcap': truncated dump file; tried to read 296 captured bytes, only got 182
2026-10-18T15:23:04.545776Z ERROR sipnab::capture::file: Stopped reading 'truncated.pcap' early: Error reading pcap file: truncated dump file; tried to read 296 captured bytes, only got 182. Continuing with the rest of the set.
2026-10-18T15:23:04.602032Z  WARN sipnab::capture::file: Read 4 packets: 0 of 1 file(s) read in full, 1 stopped early
2026-10-18T15:23:04.622948Z  INFO sipnab::app::batch: sipnab: 4 packets captured, 4 SIP messages, 0 RTP packets across 0 streams
```

The exit status is `1` instead of `0`.

`--report` ends with the same finding:

```sh
sipnab -N -I truncated.pcap --report --no-cli-print
```

Its output on standard output:

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
test-call-1@192.0.2.1            1001           1002           InCall       200    2s         4      0.5s     -

INCOMPLETE RUN — this report does not describe the whole capture:
  - 1 of 1 capture file(s) was not read to the end; every report from this run rests on a partial read
```

`--json-dialogs` ends with a `sipnab_run` record, which a script can test with
`input_complete`:

```sh
sipnab -N -q -I truncated.pcap --json-dialogs --no-cli-print
```

Its output on standard output:

```text
{"call_id":"test-call-1@192.0.2.1","diagnosis":{"hints":[],"nat_mismatch":false,"no_media":false,"one_way_audio":false,"private_media_address":false},"duration_sec":2.0,"final_status_code":200,"final_status_reason":"OK","frame":"truncated.pcap#0@4ed7f4560fa79e74","from":"1001","input_origin":"wire","method":"INVITE","msg_count":4,"schema_version":1,"sdp_timeline":[],"state":"InCall","streams":[],"timing":{"pdd_ms":500,"retransmits":0,"ring_ms":1500,"setup_ms":2000,"trying_delay_ms":100},"to":"1002"}
{"sipnab_run":{"archives":{"cut_short":false},"capture":{"unwritten_packets":0},"files":{"given":1,"not_reached":0,"read_in_full":0,"skipped":0,"stopped_early":1},"input_complete":false,"plugins":{"failed":0,"loaded":0,"requested":0},"port_gate":{"sip_outside_portrange":0,"sip_outside_ws_ports":0},"reasons":["1 of 1 capture file(s) was not read to the end; every report from this run rests on a partial read"],"retention":{"messages_dropped":0}}}
```

These outputs came from the first 1,500 bytes of
[`tests/fixtures/sip_call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip_call.pcap). To fix the input, copy the capture again from
its source.

A `--plugin` that fails to load produces the same exit status `1` and sets
`plugins.failed` in the same record.

From 0.5.304, so does a run over capture files that found no SIP and no RTP and
could not read what was there. The record then has the counts under `unread`:
`tls_records` for TLS records no key opened, `frames` for frames sipnab cannot
decode, when they are at least half of the capture.

### A parser that panics

A panic in a parser is a sipnab defect. When one happens while sipnab reads
a captured frame, a record of a capture file, an archive member, a vCon
container, a packet a HEP listener received, a SIP message or an RTP frame it
decodes to audio, sipnab stops reading that one input and goes on with the
run. It
logs a warning, `contained a panic at <location>: <message>`, and you see:

| Input | What you see |
|---|---|
| A captured frame | The frame counts as `decode_error` in `sipnab_capture_undecodable_frames_total`, and the run goes on with the next frame. |
| A record of a capture file | `Error reading pcap file '<file>': the record reader panicked: <message>`. sipnab keeps the packets read before it. |
| An archive member | `'<archive>/<member>' could not be read past this point: the decoder panicked: <message>`. |
| A vCon container given to `-I` | sipnab skips the container and reports `cannot read the vCon container: the parser panicked: <message>`. |
| A packet a HEP listener received | The listener refuses the packet as `malformed` in `sipnab_hep_datagrams_refused_total`, as it refuses one that does not parse, and goes on with the next packet. |
| A SIP message | sipnab drops the message, as it drops one that does not parse, and goes on with the next packet. |
| An RTP frame decoded to audio | The frame is missing from the audio and counts with the frames that failed to decode: a WAV export reports `PARTIAL: <n> frame(s) failed to decode`. |

To report it, [open an issue](https://github.com/NormB/sipnab/issues/new/choose) with the warning and, if you can share it, the input.

## Memory bounds (class 3)

An attacker can invent unlimited unique Call-IDs or SSRCs. Each table keyed by
them has a ceiling:

| Table | Setting | Default | At the ceiling |
|-------|---------|---------|----------------|
| Dialogs | `--limit` | 100000 | Evicts the oldest dialog. With `--no-rotate`, drops new dialogs instead. |
| RTP streams | `--max-streams` | 50000 | Evicts the oldest stream. |
| Messages per dialog | none | 500 | Drops messages past the cap. |
| Audio frames per stream | none | 1500 | Keeps the most recent frames. |
| IP fragment and TCP reassembly | none | 10,000 entries, 30 s | Evicts entries past the cap or older than 30 seconds. |
| Data held for one TCP direction | `--max-tcp-buffer` | 65536 bytes, 1024 segments | Hands on what is in order. When a hole blocks the stream, gives the hole up and hands on the data behind it. sipnab holds the data without its packets. For each blocked direction it also keeps the last packet, with its whole frame. |
| SDP offers, answers and transfers per dialog | none | 500 | Keeps the first 100 and the newest 400 on the timeline. |
| Answered forks per dialog | none | 64 | Does not list later ones. |
| SRTP keys learned from SDP | none | 16,384, and 4 hours without use | Drops the key longest without use. A key in use stays. When no packet used the dropped key and its offer is less than 3 minutes old, sipnab says so, because its call may still ring. A flood of offers can do that. |
| SRTP keys in one SDP | none | 64 | Learns the first 64 usable keys. |
| SRTP key tries | none | 16 for each packet, saved up to 2 million | A new stream tries every key at its first packet. Without saved tries, it goes on with the next keys at its next packet. |
| Incomplete TLS record per direction | none | one record | Drops bytes that begin no record. |
| Address pairs per TLS session that joined late | none | 64 | Forgets the pair longest without a record. |
| Tries to find the place in a TLS session that joined late | none | 8 million for the run | Does not decrypt such a session. One address pair can spend half of the tries that remain, so about two dozen forged pairs can use up all of it. Each TLS data record gives 64 tries back. While forged records keep coming, a session that joined late can stay closed. |
| HEP connections over TCP or TLS | none | 256, of which 128 from one address may have delivered nothing | Closes a connection that is 30 seconds old and has delivered no accepted packet: the oldest from the address that holds the most of them. When there is none and the listener has no shared secret, an address with more than 128 gives up the connection that was quiet longest, after 30 seconds to another address and after 5 minutes to itself. Otherwise refuses the new connection, so several hosts together can keep the listener full. |
| TLS sessions | none | 16,384 | Drops the sessions of keys that no handshake confirmed, then the session longest without a record. |
| Sightings of an Asterisk manager interface | none | 256 | Goes on counting the ones it lists, and does not list later ones. |
| TLS libraries found in use, for a uprobe | none | 64 | Probes root's own files first, then the ones that the most processes use, and says how many it left out. |
| TLS writes the eBPF backend holds for their send | none | 4096 | Loses new messages and does not count them. The [uprobe page](uprobe-walkthrough.md#what-this-cannot-do) says when. |

sipnab counts what it drops at the fixed limits in
`sipnab_input_limit_drops_total{limit}` on `/metrics`. When such a drop leaves
something out of the analysis, the
[capture quality line](errors.md#the-parts-of-the-capture-quality-line) says so.

Both dialog policies keep memory bounded.

- The default evicts the oldest dialog, so new calls keep arriving.
- `--no-rotate` never evicts a tracked dialog. Under a flood, sipnab drops new
  calls instead.

## Capture, output and shutdown (classes 4 to 6)

- **Live capture.** A device that fails to open, or a capture filter that fails
  to compile, stops sipnab at startup with an error. A receive error during
  the capture ends the capture: sipnab logs it at error level and exits
  non-zero, because every report from the run rests on a partial read.
- **Hook commands.** `--on-dialog-exec` and `--on-quality-exec` pass packet
  data as `$SIPNAB_*` environment variables, never interpolated into a shell
  command line. At most 100 hook commands wait to run at once. A byte that a
  variable cannot hold becomes U+FFFD, and sipnab shortens a value that is too
  long for one. `$SIPNAB_SHORTENED` names what it shortened. A hook has no
  standard input, and cannot write on the wire of an MCP server on standard
  output.
  - One variable takes at most 96 KiB, its name included. In a JSON value, each
    string keeps at most 4096 bytes, then 512, then 64, until the value fits.
  - All variables of one event together stay under 600 KiB. A captured value
    can still keep a hook from starting where the stack limit (`ulimit -s`,
    `LimitSTACK=`) is under about 2.5 MiB.
  - A hook reads `/dev/null` as its standard input, so a `--chroot` directory
    needs that device.
- **MCP calls.** A tool that reads files or asks a relay runs on its own
  thread, so REST, `/health` and `/metrics` answer meanwhile. Following frame
  pointers stops after 10 seconds, and the answer names each pointer not
  reached. sipnab opens no further capture after that limit, but it does not
  cut short the one it is opening. One `evaluate_expectations` call judges at
  most 100 rules. It reads the calls and streams of one moment, so on a live
  capture new packets wait until it ends, and so do answers that read them.
  A connection holds at most 16 resource subscriptions and the server 256. All
  subscribers of one resource share one read of its content a second.
- **Logs and JSON.** JSON output escapes every value. Alert log values have
  carriage returns and line feeds removed, so packet data cannot forge a log
  line. The MCP audit line percent-encodes the tool name and the request id a
  client sends.
- **Text outputs.** The text sipnab prints on standard output and standard
  error, and its reports, show U+FFFD in place of each control character and
  text-direction override a captured message holds. The direction marks of
  Hebrew and Arabic names stay. JSON escapes control characters, and the files
  of `-O` keep the exact bytes. Reports and other text answers also show `src=`
  as `src\=` and `[ALERT]` as `[ALERT\]`, so no log filter takes a row for an
  event.
- **HTTP servers.** Each listener bounds the time and the number of its
  connections. A request over a request cap gets `503`; sipnab closes a
  connection over a connection cap. The table below has the limits.
- **Shutdown.** Ctrl-C stops the run cleanly.

| Limit | REST API, console | MCP over HTTP | Fleet center | Metrics |
|---|---|---|---|---|
| Connections open at once | 256, or `--api-max-conn` when that is more | 256 | 4096 | `--metrics-max-conn` |
| Request line and headers | 30 s | 30 s | 30 s | 5 s, the TLS handshake included |
| Request body | 1 MiB, in the 30 s of the request | 2 MiB, in 30 s | 4 MiB, in 30 s | None |
| A peer that takes none of the answer | Closed after 30 s | Closed after 30 s | Closed after 30 s | The answer has 10 s in total |

- The first three keep to a share of the files the process may open: a quarter
  for the API and for MCP, three quarters for a fleet center.
- A TLS handshake in progress counts as a connection of the first three.
- One address holds at most half of the connections of the first three, and
  half of the TLS handshakes in progress. An IPv6 address counts as its `/64`.
  Loopback, where a reverse proxy connects from, has no such share. A proxy on
  another machine counts as one address.
- At most 32 live-audio WebSockets are open at once; one more gets `503`.
- The API and MCP open two vCon containers at once, on threads of their own.
  What one inflates to is at most 8 MiB.
- `sipnab_listener_connections_dropped_total` and the summary at the end of a
  run count what a listener closed.

## Known gaps

- A transient receive error on a live capture ends the capture. sipnab does
  not retry.
- An interface going down during a live capture ends the capture the same way.
- Opus decoding, for WAV export, uses `opus-decoder`, a pure-Rust crate.
  Opus encoding, used only for vCon recordings in builds with the `opus`
  feature, uses libopus through the `opus` crate. The build compiles libopus
  from source rather than taking it from the system. sipnab checks the length
  of what it passes to either, and does not fuzz the codec itself.
- A full disk while writing a pcap or WAV file produces an error. No test
  covers that path.

## Memory-safety boundary

sipnab is a Rust program. Rust marks code that the compiler cannot check for
memory safety as `unsafe`. The tree holds 58 blocks outside `#[cfg(test)]`, across 21 files, the
largest groups in [`src/capture/uprobe/perf.rs`](https://github.com/NormB/sipnab/blob/main/src/capture/uprobe/perf.rs) (9), [`src/crash/frames.rs`](https://github.com/NormB/sipnab/blob/main/src/crash/frames.rs) (8) and
[`src/rtp/playback.rs`](https://github.com/NormB/sipnab/blob/main/src/rtp/playback.rs) (8).

- Every block is a call into the operating system or another foreign library.
- Every block carries a `// SAFETY:` comment stating why it is sound, and the
  build fails on a block without one.
