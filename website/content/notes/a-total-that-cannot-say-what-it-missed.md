+++
title = "How sipnab reports what a capture missed"
date = 2026-09-01
updated = 2026-12-23
description = "The counters that say which packets a capture lost or could not use, the markers a partial run adds to its output, and the record that ties an output back to the command that produced it."

[extra]
kind = "feature"
+++

## In short

A count of calls only means something if you know whether sipnab saw all of the
traffic. Four things can keep traffic out of the count:

- The network or the operating system can drop packets before sipnab reads
  them.
- sipnab can fail to decode some of them.
- sipnab sets aside SIP on unexpected ports.
- sipnab cannot read SIP over TLS without the keys.

sipnab does three things about this:

- It counts each of these separately.
- It adds a marker to its output when a run read only part of its input.
- It can write a record of the exact command that produced a result.

## Who this is for

Anyone who reads sipnab's call counts, reports or JSON output and needs to know
whether they describe all of the traffic. This includes scripts and AI agents
that consume that output.

## What it does

### Nine separate loss counters

Each counter has a different cause and a different remedy. So sipnab keeps them
apart instead of adding them together.

MCP is the Model Context Protocol, the interface an AI agent uses to call
sipnab's tools. Over MCP, all but the last are in the `capture_quality` block of
`capture_status`.

| Counter | What it counts | What to do |
|---|---|---|
| `kernel_dropped_packets` | Packets the operating system discarded because the capture buffer was full. | Raise `-B`/`--buffer`, narrow the BPF filter, or lower `--snaplen`. |
| `interface_dropped_packets` | Packets the network card or its driver discarded before the capture library saw them. | Look at the network card, its driver or the mirror port. A bigger buffer does not recover these. |
| `unwritten_packets` | Captured packets a stop left behind, or that sipnab could not write to `-O`. From 0.5.302. | Look at the disk under `-O`, and stop the run once, not twice. |
| `invalid_timestamps` | Packets whose recorded time was unusable, so sipnab stamped them with the current clock. | Nothing is missing, but every timing figure from the run (setup delay, jitter, call quality score, duration) rests on a substituted clock. |
| `undecodable_frames` | Frames that arrived intact but that no sipnab decoder could read. | Separates "this capture holds no SIP" from "sipnab could not read this capture", which both show zero dialogs. |
| `undecrypted_tls_records` | TLS records with application data that no key opened. The SIP in them is in no dialog. From 0.5.304. | Pass the key log the endpoint wrote during the capture with `--keylog`. |
| `snapped_frames` | Frames the capture's own `--snaplen` cut short. | Raise `--snaplen` if you need RTP payload, audio export or a faithful re-emit. |
| `incomplete_ip_datagrams` | IP datagrams whose first fragment arrived and whose later fragments never did. A SIP message in one is missing. | Fix a capture filter that tests ports: it passes only the first fragment. |
| `unanalysed_sip_messages` | SIP whose source and destination ports are both outside `--portrange`. | Widen `--portrange` to the ports named in `unanalysed_busiest_ports`. |

`capture_quality.degraded` is `true` when any of the first four counters is
above zero. `degraded` leaves out `undecodable_frames`:

- ARP is the protocol that maps addresses on a local network.
- ARP is undecodable to sipnab and appears on almost every capture.
- So the flag would always be true.

It leaves out `undecrypted_tls_records` for the same reason: a link that also
carries HTTPS always has some.

`--portrange` defaults to `5060-5061`. sipnab recognizes SIP on other ports as
SIP. Then it leaves it out of every dialog and count. Four keys report it:

- For plain SIP:
  - `unanalysed_sip_messages`
  - `unanalysed_busiest_ports` (the five busiest ports carrying that SIP)
- For SIP carried over WebSocket:
  - `unanalysed_websocket_messages`
  - `unanalysed_websocket_ports`

The WebSocket pair is separate because widening `--portrange` recovers none of
it.

- SIP over WebSocket needs `--ws-portrange`.
- Its default set is 80, 443, 8080 and 8443.

On the command line, `--analyze` lists the port-range loss first, as a `BLIND`
finding. `BLIND` is the severity sipnab gives to anything that limits what the
analysis could see. The second check in
[Check five things before you act on a sipnab finding](@/notes/a-finding-is-a-floor-not-a-verdict.md)
shows that finding and the MCP fields on a capture whose SIP is on port 5080.

### Markers on a partial run

sipnab may not be able to read all of its input. Then the run exits with
status 1. It also says so in its output. A program reading the output through a
pipe does not see the exit status.

- `--report` ends with an `INCOMPLETE RUN` block that names each reason.
  The block also appears when sipnab read the whole input but `--portrange`
  or `--ws-portrange` set SIP aside, or idle compaction dropped stored
  messages.
- `--json-dialogs` writes one extra line after the dialogs.
  - The line sits under a top-level `sipnab_run` key that no dialog object has.
  - Its `input_complete` field comes from the same test as the exit status.
  - A complete run writes no extra line.
- Over MCP, answers drawn from the capture carry two fields:
  - `source_exhausted`: sipnab has read the source to its end.
  - `source_stopped_early`: the read ended before the source did.
- Some tools answer from something other than the loaded capture. They do not
  carry these fields. Examples are `explain_response_code`, `query_relay`,
  `relay_stats` and the TFPS tools.
- `capture_health` reads the loss counters twice:
  - at the call,
  - again after a sampling window you choose.
  - So it can show whether the capture is losing packets now, rather than at
    some time since the run started.

### A record of the command

`--run-provenance-file FILE` appends one JSON line to `FILE` at startup.
sipnab writes it after reading its configuration file, but before that
configuration takes effect and before it opens a capture device. The record
holds:

- the command-line arguments,
- the working directory,
- the user,
- the start time,
- the version and build features,
- the capture instance token that MCP and REST answers also carry.

How sipnab handles the file:

- It opens the file for append and never truncates it.
- It creates it with mode `0600` (readable only by its owner) when it does not
  exist.
- If sipnab cannot write the record, it does not run.

## How to turn it on

- The loss counters, the `BLIND` finding and the partial-run markers are always
  on.
- The command record is off until you pass `--run-provenance-file`.

## Detect a capture file that ends early

These commands run from the root of a sipnab checkout. The first copies the
first 30,000 bytes of a repository capture. The copy ends part-way through a
packet.

```bash
head -c 30000 tests/pcap-samples/sip-rtp-g711.pcap > cut.pcap
```

```bash
sipnab -N -q -I cut.pcap --json-dialogs --no-cli-print 2>/dev/null
```

```json
{"call_id":"1-1966@10.0.2.20","diagnosis":{"hints":["RTP flowed 10.0.2.15:27942 -> 10.0.2.20:6000 only (SSRC 0x343da99b). No reverse media flow detected."],"nat_mismatch":false,"no_media":false,"one_way_audio":true,"private_media_address":false},"duration_sec":0.004,"final_status_code":200,"final_status_reason":"OK","frame":"cut.pcap#0@db88659b94678546","from":"sipp","from_display":"PCMU/8000","input_origin":"wire","method":"INVITE","msg_count":4,"schema_version":1,"sdp_timeline":[{"codecs":["PCMU"],"direction":"offer","media_addr":"10.0.2.20","media_port":6000,"mode":"recvonly","timestamp":"2016-11-26T14:52:59.666393+00:00"},{"codecs":["PCMU","telephone-event"],"direction":"answer","media_addr":"10.0.2.15","media_port":27942,"mode":"sendonly","timestamp":"2016-11-26T14:52:59.670743+00:00"}],"state":"InCall","streams":[{"associated_dialog":"1-1966@10.0.2.20","codec":"PCMU","dialog_assertion":"signaled","dscp":0,"dst":"10.0.2.20:6000","first_seen":"2016-11-26T14:52:59.689083+00:00","frame":"cut.pcap#5@ae02f78d2d48b4f0","input_origin":"wire","jitter_ms":0.0065016585598163595,"last_seen":"2016-11-26T14:53:02.049070+00:00","loss_pct":0.0,"mos":4.3580999873438255,"mos_grounded":true,"mos_grounding":"published","octets":19040,"orphaned":false,"packets":119,"payload_type":0,"quality_intervals":[],"r_factor":90.79984396019456,"schema_version":1,"src":"10.0.2.15:27942","ssrc":"0x343da99b"}],"timing":{"retransmits":0,"setup_ms":4,"trying_delay_ms":0},"to":"test","to_display":"test"}
{"sipnab_run":{"archives":{"cut_short":false},"files":{"given":1,"not_reached":0,"read_in_full":0,"skipped":0,"stopped_early":1},"input_complete":false,"plugins":{"failed":0,"loaded":0,"requested":0},"port_gate":{"sip_outside_portrange":0,"sip_outside_ws_ports":0},"reasons":["1 of 1 capture file(s) was not read to the end; every report from this run rests on a partial read"],"retention":{"messages_dropped":0}}}
```

- The first line is the one dialog sipnab read before the file ended.
- The second is the `sipnab_run` line.
- The exit status of the run is 1.

The same file with `--report`:

```bash
sipnab -N -q -I cut.pcap --report --no-cli-print
```

```text
2026-12-18T15:17:59.864714Z ERROR sipnab::capture::file: Error reading pcap file 'cut.pcap': truncated dump file; tried to read 214 captured bytes, only got 178
2026-12-18T15:17:59.864751Z ERROR sipnab::capture::file: Stopped reading 'cut.pcap' early: Error reading pcap file: truncated dump file; tried to read 214 captured bytes, only got 178. Continuing with the rest of the set.
2026-12-18T15:17:59.864767Z  WARN sipnab::capture::file: Read 124 packets: 0 of 1 file(s) read in full, 1 stopped early
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags            
-------------------------------------------------------------------------------------------------------------------------
1-1966@10.0.2.20                 sipp           test           InCall       200    0s         4      -        -               

RTP Streams:
SSRC         PT   Codec    Clock  Source                Destination           Pkts    Lost   Loss%   Jitter   Dur    Kbps   
--------------------------------------------------------------------------------------------------------------------------
0x343da99b   0    PCMU     8000   10.0.2.15:27942       10.0.2.20:6000        119     0      0.0%    0ms      2s     65     

INCOMPLETE RUN — this report does not describe the whole capture:
  - 1 of 1 capture file(s) was not read to the end; every report from this run rests on a partial read
Stopped reading 'cut.pcap' early: Error reading pcap file: truncated dump file; tried to read 214 captured bytes, only got 178. Continuing with the rest of the set.
Run incomplete: 1 of 1 capture file(s) was not read to the end; every report from this run rests on a partial read.
```

The first three lines and the last two go to standard error. The run exits
with status 1. Every output on this page is from sipnab 0.5.299.

## Record which command produced a result

```bash
sipnab -N -q --node-name lab -I tests/pcap-samples/sip-register.pcap --analyze --no-cli-print --run-provenance-file runs.jsonl
```

```bash
jq -c '{seq, record, argv, version, instance: .capture.instance}' runs.jsonl
```

```json
{"seq":1,"record":"run","argv":["sipnab","-N","-q","--node-name","lab","-I","tests/pcap-samples/sip-register.pcap","--analyze","--no-cli-print","--run-provenance-file","runs.jsonl"],"version":"0.5.299 (v0.5.299 7e58d7e3) features: native,tui,audio,tls,hep,api,mcp,mcp-http,metrics,plugins,bpf,vcon,opus,archive,g729,fleet-store","instance":"3c201218f2621e8cd345db-1"}
```

The record also carries `ts`, `started`, `cwd`, `uid`, `user`, `pid` and
`features`. The `jq` filter above leaves them out.

A path sipnab cannot write to stops the run with exit status 2:

```bash
sipnab -N -q -I tests/pcap-samples/sip-register.pcap --analyze --no-cli-print --run-provenance-file missing-dir/runs.jsonl
```

```text
--run-provenance-file missing-dir/runs.jsonl: No such file or directory (os error 2). sipnab refuses to run without the provenance record it was asked for -- a missing record would otherwise be indistinguishable from a run nobody asked to record
```

## Limits

- Up to 0.5.303, TLS that sipnab could not decrypt was in no counter.
  - A run over a file of SIP over TLS with no key exited 0.
  - `--analyze` printed `No problems found`, and MCP answered `complete: true`.
  - From 0.5.304 the counter is there, `--analyze` lists the records as a
    `BLIND` finding, and a run that read nothing else exits 1.
- `degraded: false` means no counter recorded a loss. It does not prove the
  capture saw every packet.
  - Loss before the capture point is invisible to all of them.
  - Examples are an overloaded mirror port, a tap that copies one direction
    only, or a filter that excluded the traffic.
- SIP set aside by `--portrange` does not change the exit status, and it does
  not add a `sipnab_run` line to `--json-dialogs`.
  - sipnab reports it in four places: the `BLIND` finding of `--analyze`, the
    `INCOMPLETE RUN` block of `--report`, messages on standard error, and the
    `unanalysed_*` keys over MCP.
- With `-q`, sipnab does not print the summary line that names port-range
  losses at the end of a run. It still prints the warnings on standard error.

## Terms used here

- **Capture**: a file of recorded network packets, or a live recording from a
  network interface.
- **SIP**: Session Initiation Protocol, the messages that set up, change and end
  calls.
- **Dialog**: one call or registration, from its first SIP message to its last.
- **Port**: the number that identifies which service on a machine a packet is
  for.
- **Frame**: one packet as stored in a capture.
- **Capture buffer**: the memory the operating system fills with packets until
  sipnab reads them.
- **BPF filter**: a rule that tells the operating system which packets to hand
  to sipnab.
- **Snaplen**: the number of bytes kept from each packet.
- **Mirror port** (also SPAN port) and **tap**: switch features or devices that
  copy traffic to the machine running the capture.
- **Jitter**: variation in the arrival time of audio packets.
- **Idle compaction**: sipnab removing stored SIP messages from calls that
  have been idle, to limit memory use.
- **WebSocket**: a protocol that browsers use. It can carry SIP.
- **MCP**: Model Context Protocol, the interface an AI agent uses to call
  sipnab's tools.
- **REST**: sipnab's HTTP interface.
- **TFPS**: a toll-fraud prevention service that sipnab can query.
- **Exit status**: the number a program returns when it ends. 0 means success.
- **jq**: a command-line program that selects fields from JSON.

## Related guides

- [The two counters mean different things](@/docs/tuning-capture.md#the-two-counters-mean-different-things)
- [Interface and driver drops](@/docs/tuning-capture.md#interface-and-driver-drops)
- [When the answer is partial](@/docs/cli.md#when-the-answer-is-partial)
- [`--run-provenance-file` in the Security flags](@/docs/cli.md#security)
- [Find SIP that `--portrange` excluded](@/docs/api-routes-counts.md#find-sip-that-portrange-excluded)
- [Rules every tool follows](@/docs/mcp-tools.md#rules-every-tool-follows)
- [`capture_status`](@/docs/mcp-tools-core.md#capture-status) and
  [`capture_health`](@/docs/mcp-tools-server.md#capture-health)
