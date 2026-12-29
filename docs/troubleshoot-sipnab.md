# Fix a problem with sipnab

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use this page when sipnab itself does not do what you want: it shows no calls, it stops
with a message, or a client cannot reach it. When sipnab works and the calls are
bad, use [Troubleshooting](troubleshooting.md).

## Read the last lines first

A run without `-q` ends with a line that counts what it read. It says where to look. With the sample
[`sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap):

```bash
sipnab -N -I sip-problem-call.pcap --no-cli-print
```

```text
2026-12-28T14:57:12.365345Z  INFO sipnab::capture::file: Reading from 'sip-problem-call.pcap'
2026-12-28T14:57:12.365443Z  INFO sipnab::capture::file: File reader finished: 23 packets total, through 'sip-problem-call.pcap'
2026-12-28T14:57:12.365476Z  INFO sipnab::capture::file: Read 23 packets: 1 of 1 file(s) read in full
2026-12-28T14:57:12.365782Z  INFO sipnab::app::batch: sipnab: 23 packets captured, 23 SIP messages, 0 RTP packets across 0 streams
```

| The last line says | What it means | Go to |
|---|---|---|
| `0 packets captured` | Nothing reached sipnab | [A live capture that sees nothing](#a-live-capture-that-sees-nothing) |
| Packets, and `0 SIP messages` | The packets hold no SIP that sipnab can read, or the SIP is on another port | [Start here](troubleshooting.md#start-here-one-pass-over-everything), then [Encrypted SIP](#encrypted-sip-that-does-not-decrypt) |
| SIP messages, and `0 RTP packets` | The calls are there, and their audio is not in the capture. The audio often takes another way than the signaling | [Attribute media on an rtpengine relay](rtpengine.md) when a relay carries it |

Lines with `INFO` are normal. A line with `WARN` or `ERROR` names a problem.
[Error messages](errors.md) explains them.

## Find what you see

| What you see | Section |
|---|---|
| `Permission denied on 'eth0'` on a live capture | [Live capture says Permission denied](#live-capture-says-permission-denied) |
| "No SIP traffic found" on a link that you know carries calls | [A live capture that sees nothing](#a-live-capture-that-sees-nothing) |
| Large requests (an INVITE with a big SDP) are missing, and their replies are there | [Requests missing, replies present](#requests-missing-replies-present) |
| A HEP collector (`-L`) shows no calls, or one proxy's calls are missing | [A HEP collector that receives nothing](#a-hep-collector-that-receives-nothing) |
| SIP is over TLS and the calls never appear | [Encrypted SIP that does not decrypt](#encrypted-sip-that-does-not-decrypt) |
| Somebody handed you a `.tgz` or `.tar` of captures, and the run looks short | [An archive of captures](#an-archive-of-captures) |
| The systemd service does not start, or stops and stays down | [A service that does not start](#a-service-that-does-not-start) |
| A setting in `sipnab.toml` has no effect | [A setting that has no effect](#a-setting-that-has-no-effect) |
| A run stops with `Permission denied` on a key, token, certificate or revocation file | [A key file sipnab cannot read](#a-key-file-sipnab-cannot-read) |
| A client of the REST API, MCP or metrics gets `401`, `403`, `404` or `503` | [A client the listener turns away](#a-client-the-listener-turns-away) |
| A client or HEP sender fails the TLS handshake | [A TLS handshake that fails](#a-tls-handshake-that-fails) |
| `Failed to create output file` for a `-O` path, or for a `--split` file mid-run | [An output file sipnab cannot create](#an-output-file-sipnab-cannot-create) |
| `--export-vcon` refuses, cannot find the call, or writes no audio | [A vCon export that fails](#a-vcon-export-that-fails) |
| The disk fills, or memory grows, on a long run | [A long run that fills the disk or the memory](#a-long-run-that-fills-the-disk-or-the-memory) |
| A terminal interface still runs, and uses CPU, after its window or tmux session has gone | [A terminal interface that outlives its terminal](#a-terminal-interface-that-outlives-its-terminal) |
| `sipnab --vcon-fetch -`, or a run given a pipe with `-I`, keeps running after `SIGTERM` | [A run that ignores SIGTERM while it waits for input](#a-run-that-ignores-sigterm-while-it-waits-for-input) |
| sipnab itself stopped with "sipnab panicked at" | [Send us a crash report](#send-us-a-crash-report) |
| sipnab refused to start, or stopped with another message | [Error messages](errors.md): look up the message by its text |

## Live capture says Permission denied

```text
Permission denied on 'eth0'. Grant capture capabilities once (Linux), then re-run without sudo:
```

The process lacks `CAP_NET_RAW` and `CAP_NET_ADMIN`. Which fix applies
depends on how sipnab runs. sipnab reads `NoNewPrivs` and `CapBnd` from
`/proc/self/status` (`NoNewPrivs` as it read at startup, before sipnab sets
the flag on itself) and looks for a container marker (`/.dockerenv`,
`/run/.containerenv`, or a `container` environment variable), and the lines
under the message name the cause it found:

| How it runs | Cause | Fix |
|---|---|---|
| From a shell, as your user | The binary has no file capabilities, or an upgrade replaced it and cleared them | `sudo sipnab --setup-caps` |
| Under systemd with `NoNewPrivileges=true` | `NoNewPrivileges` stops file capabilities taking effect, so `setcap` cannot help | `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN` in the unit ([Write a unit of your own](run-as-a-service.md#write-a-unit-of-your-own)) |
| In the container image, newer than 0.5.245 | The container's bounding set lacks `CAP_NET_RAW` (`--cap-drop ALL`, or a policy that drops it), or a shell starts sipnab under `--security-opt no-new-privileges` | `docker run --cap-add NET_RAW --cap-add NET_ADMIN`, with sipnab as the entrypoint ([Capture live traffic in the container](install.md#capture-live-traffic-in-the-container)) |
| In the container image, 0.5.245 or earlier, or in another container as a non-root user | The sipnab binary has no file capabilities, so its user gets no capabilities, even with `--cap-add` | A newer tag, or `docker run --user root`; sipnab drops to `nobody` after it opens the capture |
| In a container or unit whose bounding set lacks `CAP_NET_RAW` | Nothing inside the process, root included, can gain a capability missing from its bounding set | `docker run --cap-add=NET_RAW`, or `CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN` in the unit |

Each cause has its own first line after `Permission denied on '<dev>'.`:

| sipnab found | The message continues with |
|---|---|
| `NoNewPrivs: 1` at startup | `This process runs with NoNewPrivs set (systemd NoNewPrivileges=yes, or a container started with no-new-privileges)`, then the `AmbientCapabilities=` lines |
| `CAP_NET_RAW` missing from `CapBnd` | `CAP_NET_RAW is not in this process's capability bounding set`, then `docker run --cap-add=NET_RAW` and `CapabilityBoundingSet=` |
| A container marker, and neither of the above | `This process runs in a container (/.dockerenv) as a user that holds no capture capability`, then `docker run --user root --cap-add=NET_RAW --cap-add=NET_ADMIN <image>` |
| None of these | `Grant capture capabilities once (Linux), then re-run without sudo:`, then `sipnab --setup-caps`, `sudo` and `setcap` |

To check which cause applies, read the same two lines sipnab reads:

```bash
grep -E '^(NoNewPrivs|CapBnd)' /proc/self/status
```

Run it in the environment sipnab runs in, for example in the container with
`docker exec`. `NoNewPrivs: 1` is the first cause. In `CapBnd`, bit 13 is `CAP_NET_RAW` and bit 12 is
`CAP_NET_ADMIN`. `capsh` decodes the mask into names.

## A live capture that sees nothing

`sipnab -d eth0` runs, exits cleanly, and reports **No SIP traffic found**.
But you know the link carries calls, and `tcpdump -i eth0` shows them.

Check what sipnab asked the kernel for.

- Run with `SIPNAB_LOG=info`.
- Read the `Auto-generated BPF filter:` line.
- Take that exact expression to tcpdump, against the same interface or against
  a capture from it:

```bash
tcpdump -r capture.pcap -nn 'portrange 5060-5061' | wc -l
```

Zero there means the filter never matched. The **kernel** drops those frames
before sipnab sees them, so no counter, metric, `NOT DECODED` line or report
shows them missing.

The usual cause is encapsulation.

- A port filter matches the outer headers only.
- So SIP inside a VLAN tag, QinQ, PPPoE or MPLS never matches one.

Confirm by comparing. Against the repository's 32-frame PPPoE sample,
[`tests/pcap-samples/DTMFsipinfo.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/DTMFsipinfo.pcap), the plain filter above counts `0`. The
same filter behind the PPPoE keyword counts all 32:

```bash
tcpdump -r tests/pcap-samples/DTMFsipinfo.pcap -nn 'pppoes and portrange 5060-5061' | wc -l
```

**If you passed your own filter (a positional expression or `--bpf-file`),
that is the cause.** sipnab uses your expression exactly as typed and never
edits it.

For a filter that names no VLAN, MPLS, PPPoE or link-layer offset, sipnab warns
at startup, except on a capture of loopback (`lo`, `lo0`) only:

```text
Your BPF filter is used as given and was not modified. Note that a port-based filter is matched against the outer headers only: it will not see SIP inside a VLAN tag, QinQ, PPPoE or MPLS, and the packets are dropped in the kernel where no sipnab counter can report them. Drop the filter to get sipnab's encapsulation-aware one, or add --capture-tunnels for UDP-tunneled signaling.
```

Drop it and let sipnab generate one.

- The generated filter carries an arm for VLAN, QinQ, PPPoE, VLAN-over-PPPoE and
  one or two MPLS labels.
- That arm fires on Ethernet and on both Linux cooked headers alike.
- Omitting `-d` on Linux therefore costs no encapsulation coverage.

On raw IP from a tun device and on the two loopback headers, sipnab leaves the
arm out. None of those link types carries a tag.

Two cases the generated filter still does not cover:

- **SIP inside a UDP tunnel** (GTP-U, VXLAN, GENEVE).
  - Off by default, and sipnab warns about it at startup.
  - BPF cannot reach the inner port. So the only way to cover it is to take the
    whole port.
  - Add `--capture-tunnels`, and size the buffer for the extra volume first
    ([Tuning
    capture](tuning-capture.md)).
- **SIP on a port outside `--portrange`**. Widen it (see [Start
  here](troubleshooting.md#start-here-one-pass-over-everything)).

The generated filter also admits RTP on any port.

- It does so untagged only, over IPv4 and IPv6 without extension headers.
- Media inside a VLAN tag or a tunnel needs a filter of your own that names it.

The generated filter also misses SIP inside an encapsulation **and** in an
IPv4 header with options. Untagged IPv4 with options matches.

To confirm which of these you are looking at, run the generated filter and a
plain `portrange` over the same capture with `tcpdump -r`, and compare the
counts.

## Requests missing, replies present

A live capture shows a dialog with its replies but without the request that
started it. The missing requests are the large ones: an INVITE with a large SDP
body, a request with many `Via` or `Record-Route` headers, a MESSAGE with a
large body. Reading a capture file of the same traffic with `-I` shows them.

**Purpose.** Get every fragment of a SIP message larger than the path MTU to
reassembly, and see when the capture lost a message this way.

**Why it happens.** A UDP datagram larger than the MTU travels as IP
fragments. Only the first fragment carries the UDP header and its ports.
A capture filter that tests ports (`port 5060`, `portrange 5060-5061`) passes
the first fragment and rejects the others in the kernel. Reassembly never
gets them, and the kernel does not count them as dropped.

**Prerequisites.**

- sipnab 0.5.276 or later. Older releases generate a filter that drops the
  later fragments too.
- No change on the SIP servers or the network. To confirm that the traffic is
  fragmented, `tcpdump` on the capture host helps.

**Steps.**

1. Check whether you gave a capture filter of your own: an expression after
   the options, `--bpf-file`, or `[capture] bpf_filter` in the configuration.
2. If you did not, the filter sipnab generates passes IP fragments of UDP, TCP
   and ESP, inside VLAN, QinQ, PPPoE and MPLS too. You need nothing else.
3. If you did, sipnab warns at startup when the filter tests ports and passes
   no later fragment, and the warning gives the filter to use instead:

   ```text
   Your BPF filter is used as given and was not modified. Note that a port-based filter is matched against the outer headers only: it will not see SIP inside a VLAN tag, QinQ, PPPoE or MPLS, and the packets are dropped in the kernel where no sipnab counter can report them. Drop the filter to get sipnab's encapsulation-aware one, or add --capture-tunnels for UDP-tunneled signaling. A port-based filter also does not match the later fragments of an IP datagram, which carry no ports, so a SIP message larger than the path MTU is dropped in the kernel after its first fragment and never reassembled (counted as incomplete_ip_datagrams). To keep those fragments, use this filter: (port 5060 or port 5061) or (ip[6:2] & 0x1fff != 0) or (ip6[6] = 44)
   ```

   Append the clause to your filter, or drop the filter:

   ```bash
   sudo sipnab -N -d eth0 '(port 5060 or port 5061) or (ip[6:2] & 0x1fff != 0) or (ip6[6] = 44)'
   ```

**Verify.**

- The end-of-run summary has no `IP datagram(s) arrived as a first fragment`
  part.
- `capture_status` (MCP) and the REST capture-quality block report
  `incomplete_ip_datagrams: 0`, and `/metrics` reports
  `sipnab_capture_incomplete_ip_datagrams_total 0`.
- The dialogs that lacked their request now hold it.

**Troubleshoot.**

- `incomplete_ip_datagrams` is not zero with no filter of your own: the
  capture point missed fragments. Check the kernel and interface drop counts
  beside it, then capture closer to the traffic.
- The fragments arrive with the Fragment header behind two or more IPv6
  extension headers: classic BPF cannot walk that chain, so the generated
  filter does not match them. Capture without a filter for that traffic.
- `--no-reassembly` reads each fragment on its own, so a fragmented request
  never reads as one message. Remove it.
- On a run that takes signaling from `--hep-listen` and media from `-d`, the
  interface filter passes media only, so it takes no SIP fragments. The HEP
  sender delivers each SIP message whole.

[The generated filter passes IP fragments](encapsulations.md#the-generated-filter-passes-ip-fragments)
describes the filter terms.

## A HEP collector that receives nothing

A `-L` listener that shows no calls has one of two problems. The silence
warning in its log already tells you which. The listener warns when it admits
nothing for 30 seconds (`--hep-silence-warn`):

- `HEP listener on 0.0.0.0:9060: no packets for 30s — upstream sender may be
  down (UDP gives no error for a dead peer); capture is still listening` means
  nothing arrived at all. The sender is not reaching the port. Check:
  - the address and port it targets
  - the firewall
  - whether the SIP server is mirroring at all
- `HEP listener on 0.0.0.0:9060: no packets admitted for 30s — 30 arrived and
  every one was refused, mostly auth_mismatch (the auth key does not match this
  listener's secret), the last of those from 192.0.2.7; the sender is reaching
  this port and being turned away; capture is still listening` means packets
  arrive and sipnab turns every one away.
  - The line names the reason most of them met, and the peer that sent them.
  - The network is fine, and the sender's configuration is not.

Some proxies may get through while one does not. Then no warning fires, because
the listener as a whole is busy. Ask the roster instead:

- `--hep-senders` at the end of a headless run
- `GET /v1/hep/senders`
- the MCP `hep_senders` tool
- `s` from the TUI's capture-health panel ([recipe "Find who feeds the collector and who it refuses"](recipes-collect.md#find-who-feeds-the-collector-and-who-it-refuses))

A proxy that stopped shows as `silent`. A proxy that sends and gets refused has
no sender row. Its address appears under `refused_sources` with the reason:

| Reason | What to fix |
|---|---|
| `auth_mismatch` | The sender's shared secret differs from `--hep-auth-file` |
| `auth_missing` | The sender sends no key, and this listener requires one |
| `allowlist` | The sender's address is outside every `--hep-allow` range |
| `hmac_timestamp_out_of_window` | The sender's clock is off by more than `--hep-hmac-window`; fix NTP there |
| `hmac_bad_mac` | A wrong key under `--hep-auth-mode hmac`, or a packet altered on the way |
| `hmac_unsupported_version` | The sending sipnab predates the current HMAC token; upgrade it |
| `hmac_bad_format` | The packet carries no HMAC token this listener can read: most often a sender in `--hep-auth-mode plain` against a listener in `hmac` mode. Set the same mode on both |
| `hmac_replay` | A token this listener has already accepted, inside the window: a packet sent twice, or replayed |
| `rate_limit_global`, `rate_limit_per_peer` | Traffic above `--hep-rate-limit` or `--hep-rate-limit-per-peer` |
| `peer_tracking_full` | More senders at once than `[limits] max_tracked_peers` |
| `malformed` | The bytes are not HEP; check the sender speaks HEP v3, or v2 over UDP |
| `event_sender_not_listed` | An OpenSIPS `E_SIPNAB_TH_MAP` event on a listener with no `--hep-allow`; list OpenSIPS's address there ([Have OpenSIPS send the mapping](opensips-sipnab.md#have-opensips-send-the-mapping)) |

The roster names senders by the capture id each claims and the address it
sends from. Give each sender its own id (`--hep-id` on a sipnab agent). Then
two agents on one host stay apart.

The sender may itself be a sipnab (`--hep-send`). Then ask it too.

- Over TCP or TLS, a first connect that fails stops the sender's run at
  startup with exit status `2`:

  ```text
  Failed to create HEP sender: Failed to connect HEP sender to '127.0.0.1:19301' over TCP: Connection refused (os error 111)
  ```

  Start the collector, or correct the address, then start the sender again.
- Its `runtime_stats` or `GET /v1/runtime` carries `hep_export`.
- A headless run ends with one `HEP export to` line. A UDP run of
  `sipnab -N -I tests/pcap-samples/sip-rtp-g711.pcap --hep-send
  127.0.0.1:19999 --no-cli-print` ends with:

  ```text
  HEP export to 127.0.0.1:19999 over udp: 10 packet(s) sent, 10 queued, 0 replayed after an outage, none dropped, 0 still queued, none failed, 0 reconnect(s); sent means handed to the kernel: UDP reports no delivery, so a collector that is down produces no failure here unless its host refuses with ICMP
  ```

  - `none dropped`, or the number lost and each reason: `queue_full`,
    `stopped` or `unsent_at_exit`. These are the only packets lost.
  - `N failed attempt(s)`, with each kind and its count, such as
    `9 failed attempt(s) (connect 8, write 1)`. A failed attempt keeps its
    packet queued, so a failure is not a loss.
    - `connect` and `write` failures are a collector that went down or became
      unreachable. The sender redials with backoff and replays the queue.
    - `tls_handshake` failures are a collector whose certificate the sender
      does not accept.
  - `replayed after an outage` counts what the sender held and delivered once
    the collector came back. [When the collector goes
    away](hep.md#when-the-collector-goes-away) shows a restart.

Over UDP the sender cannot tell.

- A collector that is down produces no failure.
- So the collector's roster is the only witness.

The plaintext legs may show while the proxy's TLS or WebSocket legs do not.
Then look at the NOT DECODED line.

- OpenSIPS and Kamailio tracers name TLS and WebSocket legs over HEP with IP
  protocol numbers 22 and 50. sipnab 0.5.188 and later decode both. See
  [How `--hep-listen` reads the transport](cli-reference.md#how---hep-listen-reads-the-transport).
- The collector may report `no transport (IP protocol 22)` or `ESP not
  NULL-encrypted (IP protocol 50)`. Then it is older than 0.5.188: upgrade it.
- Any other number is one no tracer convention covers. Check the sender's
  configuration.

## Encrypted SIP that does not decrypt

The calls are on port 5061, and sipnab reports nothing. Or it reports fewer
messages than the phone did.

- Decryption has several independent ways to produce that one symptom.
- One log line separates most of them.

**Command:**

```bash
SIPNAB_LOG=info sipnab -N -I capture.pcapng --portrange 1-65535 --report
```

**What to look for.** One line decides where to go next:

```text
TLS decryption active: 6 secret(s) from embedded DSB in capture.pcapng
```

Its **presence** means keys reached sipnab and were usable. Its **absence**
means they did not, whatever else the run printed.

### Keys arrived and there are still no calls

Widen the port range. This is the most common ending.

- Decryption and port filtering are separate steps.
- The second still applies afterwards.

sipnab says so rather than staying silent:

```text
SIP outside --portrange 5060-5061 is being skipped: 1 message(s) so far,
in no count, no dialog, and no output. Busiest port(s): 15061 (1).
```

Re-run with `--portrange 1-65535`. A lab or a carrier trunk on a non-standard
TLS port produces exactly this.

### No `TLS decryption active` line at all

Three causes, in the order they are cheapest to rule out.

**The binary has no `tls` feature.** It is a build-time feature, not a runtime
flag. A build without it ignores the whole subject:

```bash
sipnab --version
```

`tls` must appear in the feature list it prints. If it is absent, no flag helps.
Rebuild with `--features tls`, or install a build that has it.

**The keylog covers different sessions.**

- Keys only exist for handshakes the producer was running for.
- A keylog started after the `INVITE` cannot decrypt that call.
- Neither can one from a different host.
- Compare the line count against the number of TLS sessions in the capture
  before you blame the file.

**The producer is a pipe and nothing is reading it yet.** See [A FIFO keylog, and capture appears to hang](#a-fifo-keylog-and-capture-appears-to-hang).

### A FIFO keylog, and capture appears to hang

`--keylog` accepts a named pipe, so the keys never touch a disk (recipe 7f in
the [cookbook](examples.md)). sipnab opens the pipe without waiting for a
writer and reads it as a stream. Check that it recognized the pipe:

```bash
SIPNAB_LOG=info sipnab -N -I capture.pcap --keylog kl.fifo --report 2>&1 | grep FIFO
```

```text
2026-10-16T11:52:15.421081Z  INFO sipnab::app::bootstrap: TLS decryption: kl.fifo is a FIFO, reading it as a live stream
```

That line means the capture does not wait for the producer. If it is present
and no keys arrive, the producer is not writing to that pipe: check the path
you gave the producer.

If the line is absent and the run stalls until something writes to the pipe,
or loads no keys from a pipe that has them, the binary is older than the
FIFO support. Install the current release, then run the command again.

### Keys loaded at first, then stopped

The producer rotated or truncated the file. sipnab detects both and reloads
the file from the beginning, with one warning that names the file and ends in
one of these:

```text
was truncated by its producer — reloading it from the beginning
was replaced by its producer — reloading it from the beginning
```

Look for that warning first. If there is no warning and no new keys, the
producer is not writing to the path you passed: check its configuration.

### eCapture refuses to start in `-m pcap` mode

```text
couldn't add a ingress filter to interface 1: netlink receive: no such file
or directory
```

That is the kernel, not eCapture. `-m pcap` attaches a TC classifier to the
interface as well as its uprobes. So it needs `CONFIG_NET_CLS_BPF`:

```bash
zcat /proc/config.gz | grep NET_CLS_BPF
```

`# CONFIG_NET_CLS_BPF is not set` means this mode cannot run on that kernel.

- Use `-m keylog` instead ([Decrypt traffic from a daemon you cannot restart](recipes-tls.md#decrypt-traffic-from-a-daemon-you-cannot-restart)).
- It needs only the uprobes, and runs there.

A missing `/sys/kernel/btf/vmlinux` is **not** a reason to expect failure.
eCapture falls back to its own non-CO-RE bytecode. It logs which file it
loaded.

## An archive of captures

`-I session.tgz` reads every capture in the archive, the way `-I dir/` reads a
directory. Read the lines sipnab prints before the analysis starts. They say
what came out of the archive and what did not:

```text
Skipping 'session.tgz/lab/cell-trace.pcap': empty (0 bytes)
'session.tgz' unpacked (gzip > tar): 12 capture(s) to read, 1 member(s) not read, 1 directory entr(ies)
-I resolved to 12 capture file(s), 1 archive member(s) not read (each named above with its reason)
```

- **`not a capture (starts with {head}, which is not pcap or pcapng)`**: the
  member is not pcap or pcapng. `{head}` is its first four bytes in hex, which
  identify what it is. A text file starts with printable bytes: a member
  `notes.txt` holding `call notes` reads `Skipping 'session.tgz/lab/notes.txt':
  not a capture (starts with 63 61 6c 6c, which is not pcap or pcapng)`.
- **`xz data, which sipnab does not unwrap`** (or `zstd`, `bzip2`, LZ4).
  - Unpack that member with the tool that made it.
  - Then point `-I` at what comes out.
  - sipnab reads ZIP and 7z members itself, password-protected ones
    included. A build without the `archive` feature names them here instead
    ([Read captures from tar, ZIP and 7z archives](archives.md)).
- **`encrypted, and no password was supplied`** or **`encrypted, and no
  password supplied opens it`**: a locked ZIP or 7z member. Give sipnab the
  password ([Read a password-protected ZIP or 7z](archives.md#read-a-password-protected-zip-or-7z)).
- **`has link type N, which sipnab does not decode`**.
  - The member is a capture of something other than IP, such as an LTE or NR
    MAC log from a test handset.
  - Its frames appear under NOT DECODED.
  - Nothing else in the run changes.
- **`could not be read past this point`** or **`ends before its archive says
  it should`**: the archive stops early.
  - sipnab keeps what arrived.
  - The run ends `INCOMPLETE RUN` with exit status `1`, because members past
    that point are in no report.
- **`decompressing reached the N-byte ceiling`**: the archive inflates past
  `--max-gunzip-bytes`. For an archive you trust, raise it.

The [CLI reference](cli-reference.md#archives-read-like-directories) covers the
rest:

- how nesting works
- how frame pointers name a member
- where the unpacked copies live while the run reads them

## A service that does not start

`systemctl status sipnab` names the exit status, and `journalctl -u sipnab -n
20` the reason. sipnab prints that reason at every log level.

- **Exit status 2**: a flag, or a pair of flags, sipnab refuses. The usual one
  on a service is a listener bound to a routable address with no credential:

  ```text
  server error: REST API refuses to start: --api 0.0.0.0:18080 is non-loopback but no --api-key / SIPNAB_API_KEY or --api-signing-key / SIPNAB_API_SIGNING_KEY was supplied. Bind 127.0.0.1, or configure authentication.
  ```

- **Exit status 1**: a runtime failure, or a value in `sipnab.toml` it
  refuses. A HEP listener with no allowlist or secret exits 1 when
  `[hep] listen` in `sipnab.toml` names it, and 2 when `--hep-listen` does.
- **Exit status 101**: sipnab panicked. See
  [Send us a crash report](#send-us-a-crash-report).
- **Exit status 129**: something sent `SIGHUP`, or the terminal of a terminal
  interface run went away. sipnab stopped as it does for
  `SIGTERM`, and the packaged unit's `Restart=on-failure` starts it again.
  0.5.233 and earlier did not handle `SIGHUP`: the service went `inactive`
  with `Result=success` and stayed down until started again.

[When the service does not start](run-as-a-service.md#when-the-service-does-not-start)
lists each refusal message with its fix.

## A setting that has no effect

Ask sipnab which file it read and what it made of it:

```bash
sipnab -D --config /etc/sipnab/sipnab.toml
```

Then check, in order:

- **A misspelled key.** sipnab ignores an unknown key and warns:
  `WARN sipnab::config: Unknown config key: capture.snaplenn`. In the terminal
  interface that warning does not show unless you set `SIPNAB_LOG`: a TUI run
  logs errors only by default.
- **Another file.** sipnab reads only the first file it finds. `-D` prints
  `# Loaded from:` and, when a later candidate also exists, `# Also present
  and NOT read:`. See [File Locations](config-reference.md#file-locations).
- **A flag.** A flag beats the same key in the file. A systemd unit or drop-in
  may pass one.
- **A running service.** sipnab reads the file at startup only. Restart it.

## A key file sipnab cannot read

```text
metrics auth: --metrics-auth-file '/etc/sipnab/metrics.auth': Permission denied (os error 13)
```

A run started as root reads its key, token, credential and certificate files
before it drops to `nobody` (or the `--user` account), so a file only root can
read works there. This message means the user sipnab started as cannot read
the file. Under the packaged unit that user is `sipnab`: make the file
`root:sipnab` mode `640`, as [Make a certificate](auth.md#make-a-certificate)
shows. Every listener names a TLS certificate or key the same way, by its
flag, path and reason:

```text
--mcp-tls-key: /etc/sipnab/mcp.key: Permission denied (os error 13)
```

In 0.5.244 and earlier the MCP message was the path alone, such as
`/etc/sipnab/mcp.key`.

A root run reads the `[vcon_fetch]` store's files (`auth_file`,
`decrypt_key`, `ca`, `extra_ca`, `signer_ca`) before the drop as well:
`--api-allow-vcon-fetch` and `--mcp-allow-vcon-fetch` read them when the
servers start. 0.5.238 and earlier read them after the drop and stopped with
exit status 2:

```text
--api-allow-vcon-fetch: [vcon_fetch] auth_file '/etc/sipnab/fetch.auth': Permission denied (os error 13)
```

The credential's permission rule is the same as before, applied as the user
sipnab runs as after the drop. sipnab refuses a credential that user owns
when other users can read it, and accepts one that root or another account
owns whatever its mode:

```text
--api-allow-vcon-fetch: [vcon_fetch] auth_file '/etc/sipnab/fetch.auth' can be read or written by other users (mode 0640); chmod 600 it
```

A revocation list is different, because sipnab reads it again whenever it
changes, as the user it dropped to:

```text
--api-revoked-file '/etc/sipnab/revoked': Permission denied (os error 13). user 'nobody', which this run dropped privileges to, cannot read it, and sipnab refuses every token until it has read the list once. Make it readable by that user (for example root:<its group> 0640)
```

The run stops with exit status 2. Make the file readable by the `--user`
account, for example `root:sipnab` mode `640` with `--user sipnab`.

## A client the listener turns away

| Answer | Listener | Cause |
|---|---|---|
| `401` | REST API, MCP | No bearer token, an expired or revoked one, one from the other surface's key, or one scoped too narrowly for the route. A `metrics` token gets `401` on `/v1/stats` |
| `401` | MCP `/health` | No token: on MCP, `/health` needs one. The REST API's `/health` does not |
| `401` | metrics | No HTTP Basic credential, on a routable bind |
| `403` | REST API, MCP, metrics | The `Host` header names a host not on `--api-allowed-host`, `--mcp-allowed-host` or `--metrics-allowed-host` |
| `404` | metrics `/health` | The standalone metrics server has no `/health`. Check `/metrics` instead |
| `503` | REST API, MCP, metrics | The client is over its rate limit or the in-flight cap. The limiter runs before authentication, so `503` says nothing about the credential |

[Use a token](auth.md#use-a-token) explains each REST and MCP status, and how
to read the `WWW-Authenticate` challenge MCP adds to a `401`.

## A TLS handshake that fails

- **curl exits 60 with `SSL certificate problem: unable to get local issuer
  certificate`.** The client does not trust the issuer of sipnab's
  certificate. Pass it with `--cacert ca.pem`.
- **curl exits 1, or a client reports a reset, against an `http://` URL.** The
  listener serves HTTPS only once it has a certificate. Use `https://`.
- **A HEP sender stops at startup with exit status 2:**

  ```text
  Failed to create HEP sender: Failed to establish a TLS session with '127.0.0.1:19063': invalid peer certificate: UnknownIssuer
  ```

  The sender does not trust the collector's issuer. Name it with
  `--hep-tls-ca`. The listener logs nothing for the failed handshake at the
  default level, so this line on the sender is the evidence.
- **A HEP sender in the container image stops with `no system CA bundle
  found; name the collector's issuer with --hep-tls-ca`.** Images up to
  0.5.245 have no CA bundle. Pull a newer tag, which carries Debian's bundle,
  or mount the issuer's certificate and name it with `--hep-tls-ca`.

[API TLS](rest-api.md#api-tls), [MCP TLS](mcp-deploy.md#mcp-tls) and
[Carry the feed over TCP and TLS](recipes-collect.md#carry-the-feed-over-tcp-and-tls)
set each listener up.

## An output file sipnab cannot create

**Problem:** one of these happens:

- A root run with `-O`, `--export-vcon-dir`, `--vcon-out` or `--redact-map`
  stops at startup with exit code `1`.
- A long run stops when `--split` rotates.

It stops with a line such as:

```text
Failed to create output file '/var/tmp/e2e/rtp03.pcap': Permission denied (os error 13). sipnab dropped privileges to user 'nobody' before opening output; make the directory writable by that user (e.g. install -d -o nobody <dir>), pass --user <name> for a user that can write there, or --no-priv-drop.
```

**Why:** run as root, sipnab opens the capture device and then drops
privileges.

- It drops to `nobody`, unless `--user` or `[privilege] user` names another
  account.
- It creates the `-O` file after the drop, and each `--split` file later still.
- So the drop user creates the file, not root.
- sipnab checks right after the drop that the drop user can create each of
  those outputs.
- So the refusal comes before the first packet, not when the file is first
  needed.

A directory made with a plain `sudo mkdir` is `root:root` mode `0755`. `nobody`
may read it but not write it.

**Command:** pick one.

Give the directory to the drop user:

```bash
sudo install -d -o nobody /var/tmp/e2e
```

Or run as an account that can already write there (`sipcap` is an example
name):

```bash
sudo sipnab -N -d any -O /var/tmp/e2e/rtp03.pcap --user sipcap udp
```

Or keep root for the whole run:

```bash
sudo sipnab -N -d any -O /var/tmp/e2e/rtp03.pcap --no-priv-drop udp
```

**What to look for:** the text after the file name is the operating system's
reason.

- `Permission denied` is the privilege drop above.
- `No such file or
  directory` means the directory does not exist. sipnab does not create it, so
  make it first.
- The privilege sentence appears only when sipnab did drop privileges.
  - A run without it may still say `Permission denied`.
  - That means your own account may not write there.

## A vCon export that fails

`--export-vcon` may fail in one of three ways. Each has one usual cause.

- It refuses to run.
- It cannot find the call.
- It writes a container with no audio in it.

### sipnab refuses `--export-vcon`

```text
--export-vcon needs the 'vcon' Cargo feature, which this build does not carry. Rebuild with --features vcon (or --features full); `sipnab --version` lists the features a binary was built with
```

The run stops with exit status `2`. The exporter is behind a non-default Cargo
feature, so a default build does not carry it. Check what you have:

```sh
sipnab --version        # the feature list is on the version line
```

If `vcon` is absent, build one that has it:

```sh
cargo build --release --features vcon
```

### `--export-vcon` says the Call-ID is not there

```text
Call-ID 'x@y' not found in tracked dialogs, so there is no dialog to export. --report lists the Call-IDs this run holds.
```

The run exits with status `1`. It holds no dialog under that Call-ID.
`--report` lists the ones it does hold.

- The usual cause is a Call-ID copied with surrounding quotes, or a truncated
  one.
- The second is a capture that never saw the dialog open.

Quote the Call-ID in the shell. Most contain `@`. Many contain characters
your shell would otherwise interpret.

### The container came out with no audio in it

The `recording` dialog object carries no `body`. Read the `media_note` in the
container. It states what the run kept, and is never a finding that the call
was silent:

```bash
grep -o '"media_note": "[^"]*"' call.vcon.json
```

```text
"media_note": "No audio payload retained: sipnab measured 425 RTP packet(s) of PCMU on 1 decodable stream, but kept none of their payload, so there is nothing to decode. This is a statement about what this run kept, not a finding that the call was silent. Most often audio payload retention was off — start the server with --retain-audio to hold payload for export. With retention already on, the other causes are a --snaplen that truncated the payload away before sipnab saw it, or packets that carried no payload at all."
```

Export again with `--retain-audio`:

```bash
sipnab -N -I capture.pcap --retain-audio --export-vcon 'abc123@host' --vcon-out call.vcon.json --no-cli-print
```

Then check that the recording now has a body:

```bash
jq -c '.dialog[] | {type, has_body: has("body"), mediatype}' call.vcon.json
```

```json
{"type":"recording","has_body":true,"mediatype":"audio/x-wav"}
```

Audio also has an inline size budget, `--vcon-max-inline-media` (default
5 MiB). sipnab refuses a recording over it rather than truncating it, and the
caveat names the size it turned down. Raise the budget only if the system that
receives the container accepts larger bodies.

## A long run that fills the disk or the memory

- **Disk.** A live run with `-O` writes one file until it stops. Add
  `--split filesize:N` and `--split-keep N` to keep a fixed number of files
  ([Run a capture that stops on its own](recipes-capture.md#run-a-capture-that-stops-on-its-own)).
  The audit and provenance files grow without limit: rotate them with
  `logrotate` and `copytruncate`
  ([Rotate the audit and provenance files](run-as-a-service.md#rotate-the-audit-and-provenance-files)).
- **Memory.** sipnab holds the dialogs, streams and findings of the whole run,
  up to caps that evict the oldest
  ([Keep a long-running capture inside a memory
  budget](recipes-capture.md#keep-a-long-running-capture-inside-a-memory-budget)).
  A restart empties them.

## A terminal interface that outlives its terminal

sipnab 0.5.234 has a defect: a terminal interface run whose terminal goes
away keeps running. You closed the window, the SSH session dropped, or
something killed the tmux server, and `sipnab` still shows in `ps` in state `R`, using
CPU. It does not stop on `SIGTERM`.

- **Fix:** upgrade to 0.5.235 or later. From 0.5.235, sipnab stops on its
  own within a second of losing its terminal, and exits 129.
- **On 0.5.234:** end the process with `SIGKILL`. First check that the pid
  is that run. Replace 12345 with its pid:

  ```bash
  ps -o pid,stat,etime,args -p 12345
  ```

  Then end it:

  ```bash
  kill -KILL 12345
  ```

From 0.5.235, a terminal interface whose terminal is still
there also stops on `SIGTERM`, `SIGINT` and `SIGHUP`. 0.5.234 ignored all three.
0.5.233 and earlier ignored `SIGTERM` and `SIGINT`, and `SIGHUP` ended the
process at once, with no end-of-run summary.

0.5.235 to 0.5.260 can still keep running in one case: the terminal goes in
the moment sipnab reads a key from it. The process shows in state `R` and uses
a full CPU, on macOS and on Linux. In CI on macOS, 1 launch in 60 did this
after `tmux kill-session`.

- **Fix:** upgrade to 0.5.261 or later. sipnab reads its terminal
  itself, and a read that finds the terminal gone stops the run, with exit
  status 129.
- **On 0.5.235 to 0.5.260:** end the process with `SIGKILL`, as above.

## A run that ignores SIGTERM while it waits for input

sipnab 0.5.234 and earlier have a defect: `sipnab --vcon-fetch -` whose
standard input stays open with nothing to read keeps waiting. `SIGTERM`,
`SIGINT` and `SIGHUP` do not stop it. A run given a FIFO or a pipe with `-I`
(`-I /dev/stdin`, a process substitution, a named pipe) can wait the same way, and such
an input never worked.

- **Fix:** upgrade to 0.5.235 or later. From 0.5.235, sipnab stops
  `--vcon-fetch -` within a second of the signal. It fetches nothing and exits 0, or 129 after `SIGHUP`. It
  refuses a FIFO, a pipe or a device given to `-I` at startup, with exit
  status 1. Save the capture to a file and give that file instead.
- **On 0.5.234 or earlier:** end the input. Close the program that writes to
  sipnab's standard input, or end the `--vcon-fetch -` run with `SIGKILL`.
  First check that the pid is that run. Replace 12345 with its pid:

  ```bash
  ps -o pid,stat,etime,args -p 12345
  ```

  Then end it:

  ```bash
  kill -KILL 12345
  ```

## Send us a crash report

When sipnab hits a bug it cannot recover from, it stops. It prints where, the
message, and the path of the report:

```text
sipnab panicked at src/main.rs:152:9:
  | panic-selftest: intentional panic to verify crash handling
crash report written to /home/you/.local/state/sipnab/sipnab-crash-20260923-191230-2507858-0.log
```

That file is what we need. You do not have to reproduce the crash or install
anything extra.

- **Find the report.** It is the path on the `crash report written to` line.
  - By default reports land in `~/.local/state/sipnab/`, and in
    `/var/lib/sipnab/` under the packaged systemd unit.
  - Each name has the form `sipnab-crash-<date>-<time>-<pid>-<n>.log`.
  - sipnab keeps the newest 20 reports and removes older ones; see
    [How many crash reports sipnab keeps](run-as-a-service.md#how-many-crash-reports-sipnab-keeps).
  - A `report_dir` in the
    [`[crash]` config section](config-reference.md#crash) moves them.
  - If you closed the terminal, list the newest one:

```bash
ls -t ~/.local/state/sipnab/sipnab-crash-*.log | head -1
```

- **Check what it contains before you send it.** The report is plain text. It holds:
  - the panic message
  - the source line
  - the thread name
  - the version
  - the build ID of the executable
  - its load address
  - one raw address per stack frame, up to 256 frames

  It contains no capture data and no packets. But:

  - The panic message can quote a value sipnab was handling.
  - The path names your home directory.
  - Read it and redact what you need to.
- **Send it.** [Open an issue](https://github.com/NormB/sipnab/issues/new/choose).
  - Attach the `.log` file.
  - Add the output of `sipnab --version` and the command you ran.

Under a systemd unit, the default report directory may not be writable. The
journal then holds the report's text and the line `failed to write crash
report: Read-only file system (os error 30)`. Copy the text from the journal,
and see [Keep crash reports](run-as-a-service.md#keep-crash-reports).

A panic in the parser of one input does not stop the run. sipnab drops that
frame, packet, record or archive member, logs one warning such as
`contained a panic at <location>: <message>`, and goes on. It writes no
crash report for it. Send that line, with `sipnab --version` and the input if
you can share it.

A core dump is not needed, and it is not safe to share.

- A core holds the process's memory.
- That memory includes the SIP messages and media it had captured.
- Only turn on `core = true` if we ask for a core. Then keep it on your side.

### What the report records, and how we read it

The release strips every sipnab binary it publishes.

- So the backtrace in the report cannot name a function.
- Most of its lines read `<unknown>`.
- The `Image:` and `Raw frames` sections are what make it readable anyway:

```text
Image:
  Path:      /usr/bin/sipnab
  Build ID:  edbd855707e15a8b69f6e0fb3f0ac2bf925c23b1
  Load base: 0xaaaac4090000
  Target:    aarch64-unknown-linux-gnu

Raw frames (runtime return address, then image+address of the call in
that image's file. Resolve these against the symbol file named by
the ID above):
    0  0xaaaac4a904d4  sipnab+0xa004d3
    1  0xaaaac4a8ffe8  sipnab+0x9fffe7
```

Each release publishes a symbol file for every binary it ships, built by the
same compile:

- `sipnab-<version>-<target>.debug` for Linux
- `sipnab-<version>-<target>.dSYM.zip` for macOS
- The `-noaudio` binaries inside the `-noaudio` `.deb` and `.rpm` packages have
  their own, with `-noaudio` in the name.

The `Build ID` (Linux) or `UUID` (macOS) line pairs the report with exactly one
of them. So a rebuild cannot stand in for it.

To resolve a report yourself:

- Download the symbol file named by the report's version and `Target:` line
  from the [release page](https://github.com/NormB/sipnab/releases).
- Name it once in a shell variable, here for an aarch64 glibc report. Then the
  commands below paste as they are:

```bash
DEBUG=$(ls sipnab-*-aarch64-unknown-linux-gnu.debug)
```

Check that it is the right one:

```bash
readelf -n "$DEBUG" | grep 'Build ID'
```

The ID must equal the report's `Build ID` line.

Then pass the hexadecimal offset of each `sipnab+0x` address, such as `0xa004d3` from `sipnab+0xa004d3`, to `addr2line`. The two below are the first
frames of the example report above:

```bash
addr2line -f -C -i -e "$DEBUG" 0xa004d3 0x9fffe7
```

Or to `llvm-symbolizer`, if you have LLVM:

```bash
llvm-symbolizer --obj="$DEBUG" 0xa004d3 0x9fffe7
```

Each address prints the function, and the source file and line it came from, in the form `src/<file>.rs:<line>`.

- The numbers after `+` are addresses inside the file.
- So they work however the system placed the binary in memory.
- They point at the call instruction, one byte before the return address in
  the first column.
- So each frame names the line that made the call.
- For the `x86_64-unknown-linux-musl` binary, from 0.5.303, a frame can name a
  different function from the one that ran. The linker keeps one copy of
  functions that compile to the same machine code, and the copy keeps one name.
  The frames above and below it show which function made the call.

On macOS:

- Unzip the `.dSYM.zip`.
- Compare `dwarfdump --uuid sipnab.dSYM` with the report's `UUID` line.
- Pass the numbers after `sipnab+` to `atos`.
  - On macOS they are addresses in the binary's own layout, which starts at
    `0x100000000`.
  - So they look larger than the Linux ones.
- Put them in `ADDRS`, separated by spaces:

```bash
atos -o sipnab.dSYM/Contents/Resources/DWARF/sipnab $ADDRS
```

For `gdb` or a core file on Linux, put the `.debug` file in the same directory
as the `sipnab` binary.

- The binary's `.gnu_debuglink` names that file.
- `gdb` loads it from there without further setup.

## Next

- [Error messages](errors.md): every message that stops a run, with what to do
- [Troubleshooting](troubleshooting.md): from what the caller says to the cause
- [Run sipnab as a service](run-as-a-service.md)
