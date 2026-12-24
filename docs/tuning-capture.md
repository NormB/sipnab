# Tuning capture on a busy server

Use this page when a live capture drops packets.

- sipnab's defaults already suit a busy production link.
- So check first whether you are dropping anything at all.
- If you are, change the settings below in the order they appear. That is the
  order that helps most.

**Start here, always:** find out whether you are actually dropping packets.
Every other decision on this page depends on that number, and sipnab reports it.

---

## Before you start

- **sipnab on the machine that captures,** as [Install](install.md) says.
- **Capture rights on the interface.** Run sipnab with `sudo`, or grant the
  rights once with `sipnab --setup-caps`. The examples use `sudo`.
- **Linux, for the ring and driver sections.** The kernel capture buffer, the
  ring formats and the `ethtool` steps describe Linux.
- **`ethtool` and `ip`,** for
  [Interface and driver drops](#interface-and-driver-drops). On Debian and
  Ubuntu the `ethtool` and `iproute2` packages have them.
- **The name of the interface that carries the calls.** `ip -brief link` lists
  the interfaces. The examples use `eth0`.
- **Nothing on any other system.** Every setting on this page changes the
  machine that captures: the flags of one sipnab run, and in one section the
  offload settings of one interface.

## Are you dropping packets?

sipnab polls libpcap's kernel counters once a second and reports two numbers.

```text
PACKETS ARE BEING DROPPED on 'eth0' (kernel buffer: 18432, interface/driver: 0).
The analysis for this run is INCOMPLETE — dialogs may be missing messages and
RTP loss figures will overstate what was on the wire. This run's kernel capture
buffer is 64 MiB: raise it with -B/--buffer, narrow the capture with a BPF
filter, or reduce --snaplen. Interface drops are not fixed by a bigger buffer;
they point at the NIC or driver.
```

You get that warning the moment the first drop happens. You also get a summary
at the end of the capture:

```text
Live capture on 'eth0' finished: 4821003 packets captured, but 18432 dropped by
the kernel buffer and 0 by the interface — THIS ANALYSIS IS INCOMPLETE
```

A run with no drops ends with this line:

```text
Live capture on 'eth0' finished: 4821003 packets, no drops
```

`no drops` covers the whole way from the interface to the `-O` file. sipnab
can still lose a packet after the kernel captured it. Then the line leaves out
`no drops`, and a warning says how many packets, and where:

```text
Captured packets were lost — THIS CAPTURE IS INCOMPLETE: 133 left unread in the
capture buffer at the stop, 79 left in sipnab's queue at the stop
```

| Where | Why | What to do |
|---|---|---|
| in the capture buffer, in sipnab's queue | A stop reads on for at most three seconds, or until a second stop signal. The rest stays behind. | Send one signal and wait. If three seconds are not enough, give sipnab less work: see [Give sipnab less work](#give-sipnab-less-work). |
| not written to `-O` | The disk is full, or a write failed. The run exits `1`. | Free the disk, or set `--min-free-disk`. |

Packets that arrive after a stop, or past `--count` and `--autostop filesize`,
are not lost and not counted. Releases up to 0.5.301 counted none of these, and
said `no drops`.

### The two counters mean different things

| Counter | libpcap field | What it means | What fixes it |
|---|---|---|---|
| **kernel buffer** | `ps_drop` | The ring was full when the packet arrived. sipnab was not draining fast enough. | [The kernel capture buffer](#the-kernel-capture-buffer--b----buffer) (`-B`), [Capture less: BPF filters](#capture-less-bpf-filters) (BPF), [Snapshot length](#snapshot-length---snaplen--and-why-it-decides-your-ring-capacity) (`--snaplen`), [Which interfaces](#which-interfaces-any-versus-named) (device) |
| **interface/driver** | `ps_ifdrop` | The NIC or its driver discarded the packet before libpcap ever saw it. | ["Interface and driver drops"](#interface-and-driver-drops) — **a bigger buffer cannot fix this** |

Read the two counters before you change anything. A larger `-B` reduces
`kernel buffer` drops only. It has no effect on `interface/driver` drops.

### Both numbers describe a capture handle, not an interface

sipnab reads libpcap's counters for each capture handle this run opened.
libpcap keeps those counters per handle.

- A *handle* is one capture socket.
- An *interface* is the NIC every process on the host shares.

The difference changes what a zero means and what a total covers.

- **Zero drops means this run missed nothing.**
  - It says nothing about the interface.
  - Another sniffer on the same NIC keeps its own counters.
  - Neither run can read the other's.
- **One run can hold several handles.**
  - `--multi-device` opens one per named interface.
  - `--cores N` on a live device opens N sockets on one interface
    ([On a live device it means capture sockets, not workers](#on-a-live-device-it-means-capture-sockets-not-workers)).
  - sipnab adds each handle's increment to one process-wide pair. So the
    totals cover the whole run rather than any single socket.
  - The first-drop warning names the device that dropped. That tells you where
    to act.
- **The packet count beside them is sipnab's own tally**, not a libpcap
  counter.
  - It counts frames sipnab read.
  - The drop pair is what says how many more the wire carried.

### Where the two numbers appear

sipnab reports both counters on four surfaces. It keeps them apart on every one
of them. So whichever you are looking at can answer "which kind of drop is
this?"

| Surface | How they appear |
|---|---|
| Live warning | The moment the first drop happens, a warning such as `PACKETS ARE BEING DROPPED on 'eth0' (kernel buffer: 120, interface/driver: 0). The analysis for this run is INCOMPLETE — dialogs may be missing messages and RTP loss figures will overstate what was on the wire. This run's kernel capture buffer is 64 MiB: raise it with -B/--buffer, narrow the capture with a BPF filter, or reduce --snaplen. Interface drops are not fixed by a bigger buffer; they point at the NIC or driver.` |
| End-of-run summary | A warning such as `Live capture on 'eth0' finished: 52310 packets captured, but 120 dropped by the kernel buffer and 0 by the interface — THIS ANALYSIS IS INCOMPLETE`, or, with nothing dropped, an info line such as `Live capture on 'eth0' finished: 52310 packets, no drops` |
| `--report` | one sentence each, and each names only the fixes that apply to it |
| `--metrics` (Prometheus) | `sipnab_capture_kernel_dropped_packets_total` and `sipnab_capture_interface_dropped_packets_total`, as separate counters |

Alert on each Prometheus counter separately. Each one has its own fix, and a
sum of the two does not say which fix applies.

The REST API and MCP report the same pair on the capture-quality object:

- `kernel_dropped_packets` and `interface_dropped_packets`.
- `unwritten_packets` counts the captured packets a stop left behind or `-O` did
  not take. It moves when the capture ends. In Prometheus it is
  `sipnab_capture_unwritten_packets_total`.
- They sit beside the `invalid_timestamps`, `undecodable_frames`,
  `undecrypted_tls_records` (from 0.5.304) and snapped-frame counts. Those make
  up the rest of a capture's quality.
- See [`GET /v1/stats`](rest-api.md#get-v1stats).

> **What a drop does to the analysis.**
>
> - A dropped SIP message means a dialog reconstructs wrong.
>   - A missing `BYE` leaves a call that never ends.
>   - A missing `200 OK` leaves one that never answered.
> - A dropped RTP packet counts as network loss that did not happen on the
>   wire. MOS and loss figures read worse than the call was.

---

## The kernel capture buffer (`-B` / `--buffer`)

**Default: 64 MiB per capture device.**

This is the ring libpcap fills and sipnab drains. It absorbs the difference
between two times:

- when packets arrive (bursty, driven by your traffic);
- when sipnab gets scheduled to read them (jittery, driven by your kernel).

Change it first.

Busy trunk — give it room for a bigger burst:

```bash
sudo sipnab -N -d eth0 -B 256
```

Small or embedded host — cap the memory instead:

```bash
sudo sipnab -N -d eth0 -B 8
```

> **The packet count a buffer holds depends on other settings.**
>
> - On the TUI's ring, libpcap divides the buffer into fixed-size slots. Their
>   size comes from `--snaplen`.
> - So how many *packets* 64 MiB holds depends on:
>   - the snapshot length;
>   - whether NIC offloads are on — anywhere from ~1,000 to ~41,000;
>   - whether you named an interface at all.
> - Read [Snapshot length](#snapshot-length---snaplen--and-why-it-decides-your-ring-capacity) and [Which interfaces: `any` versus named](#which-interfaces-any-versus-named) before concluding that a bigger `-B` did not help.

Rules of thumb:

- **Raise it** when `kernel buffer` drops are non-zero and CPU is *not* pinned.
  - Dropping with idle CPU means bursts.
  - Bursts are exactly what a ring absorbs.
- **Do not raise it** when the drops persist and a core is at 100%.
  - A bigger ring buys a longer burst, not more throughput.
  - You are not keeping up on average, and no buffer size fixes that.
  - Go to [Capture less: BPF filters](#capture-less-bpf-filters).
- **Lower it** on `--multi-device` runs.
  - The cost is **per device**.
  - Eight interfaces at the default reserve half a gigabyte of kernel memory.

### It degrades rather than failing

Asking the kernel for a large ring can fail with `ENOMEM` on a small or loaded
host. sipnab does not treat that as fatal. Instead it:

- halves the request and retries, down to a 2 MiB floor;
- tells you when it settled for less:

```text
'eth0': the kernel refused a 64 MiB capture buffer; capturing with 16 MiB
instead. This host will tolerate a smaller burst before dropping — watch the
drop counters, and set -B/--buffer explicitly to pin a size.
```

sipnab honors an explicit small `-B` exactly and never promotes it upward.
`-B 1` on a constrained box means 1 MiB. It refuses `-B 0` and `--snaplen 0`,
which would capture nothing, with exit `2`. `sipnab -N -I capture.pcap -B 0`
prints:

```text
error: invalid value '0' for '--buffer <MIB>': 0 is not in 1..=4294967295
```

The same values in `[capture]` stop the run with exit `1`:
`invalid config value: [capture] snaplen must be > 0`.

### Request a buffer larger than 2047 MiB

The largest buffer sipnab can request is 2047 MiB. sipnab reduces a larger `-B`
to 2047 MiB and logs a warning before it opens the device:

```text
-B/--buffer 5000 MiB exceeds the 2047 MiB ceiling (pcap_set_buffer_size takes a
C int); capturing with 2047 MiB instead.
```

The run continues with 2047 MiB. To use more memory for capture, open more
than one ring: name several interfaces with `--multi-device`, or spread one
interface across sockets with
[`--cores`](#on-a-live-device-it-means-capture-sockets-not-workers).

### `--buffer-budget` is a different buffer

Two settings carry the word. They sit on opposite sides of the kernel boundary.

- `-B` sizes the kernel ring.
- `--buffer-budget` sizes the in-process queue between the capture thread and
  the processing loop.
  - It is in MiB, and it defaults to 64.
  - sipnab turns that budget into a packet count at an assumed 2 KiB average.
  - It then clamps the result to between 10,000 and 5,000,000 packets.

Raise it when processing lags behind a bursty capture the ring is already
absorbing. It does nothing for a ring that overflows. The kernel discards those
packets before this queue ever sees them.

---

## Capture less: BPF filters

A BPF (Berkeley Packet Filter) expression selects packets in the kernel.

- A BPF filter runs **in the kernel**, before the ring.
- So filtered traffic costs no buffer space, no copy, and no parse.

**A live capture already has one.** Give sipnab no expression of your own, and
it does this:

- It compiles one from `--portrange` (default 5060-5061).
- It then adds an arm that reaches SIP inside one VLAN tag, QinQ, a PPPoE
  Session header or an MPLS label stack.
- It logs the expression it installed, on standard error, in the line that
  starts `Auto-generated BPF filter:`. Any live `-N` run shows it.

The baseline is therefore signaling-only already. This section is about
narrowing further or about letting media back in.

**Your expression replaces that one entirely.** sipnab never edits what you
typed.

- So an expression of your own drops the encapsulation arm.
- It also makes `--capture-tunnels` inert.
- Two warnings cover that:
  - one when a port-based expression shows no sign of handling encapsulation;
  - one naming `--capture-tunnels` as ignored when you passed it beside a
    filter of your own.

Careful with the flag name:

- `--filter` is sipnab's own matching language, applied to messages after
  capture.
- The BPF expression is the trailing argument, or a file named by
  `--bpf-file`.

Only SIP signaling, and nothing tagged:

```bash
sudo sipnab -N -d eth0 "port 5060 or port 5061"
```

Signaling plus one media range:

```bash
sudo sipnab -N -d eth0 "port 5060 or (udp portrange 10000-20000)"
```

One customer's traffic:

```bash
sudo sipnab -N -d eth0 "host 203.0.113.10"
```

Use a narrower filter first when drops persist while a core is at 100%. A
larger buffer does not raise the rate at which sipnab reads packets. A filter
lowers the number it has to read.

**Keep the filter in `sipnab.toml`** for a capture you run often. A positional
filter or `--bpf-file` replaces it for one run:

```toml
[capture]
bpf_filter = "port 5060"
```

**The same filter applies to a capture file.** `-I` reads through it too: the
sample capture's 633 packets came down to its 33 SIP messages, with the filter
given either way:

```bash
sipnab -N -I sample-call.pcap --report --no-cli-print 'port 5060'
```

```text
INFO sipnab::app::batch: sipnab: 33 packets captured, 33 SIP messages, 0 RTP packets across 0 streams
```

**Put the filter last.** Everything after the first word sipnab does not
recognize as an option is the filter. sipnab refuses an option that comes
after it, with exit `2`:

```text
error: `--config` comes after the capture filter `INVITE`, and sipnab reads every word from the filter on as filter text: put options before the filter, or quote the filter if `--config` is part of it
```

A SIP word as the filter, as `sngrep` and `sipgrep` take, does not compile
(exit `1`):

```text
Capture source failed to open: Failed to compile BPF filter 'INVITE' against 'website/static/demos/sample-call.pcap'. sipnab reads only a capture (BPF) filter after its options. To match SIP text, use -e '<pattern>': sngrep and sipgrep take a match expression there first, and sipnab does not.: libpcap error: can't parse filter expression: syntax error
```

**Change it while the TUI runs.** `B` opens the
[Capture filter editor](keybindings.md#capture-filter-editor), which narrows or
widens the running filter and re-reads a capture file under the new one.

> **Careful with RTP.**
>
> - Filtering to `port 5060` alone gives you signaling with no media.
> - So every stream turns orphan and every MOS figure disappears.
> - If you want quality metrics, the filter must admit the negotiated media
>   ports too.

---

## Snapshot length (`--snaplen`) — and why it decides your ring capacity

**Default: 65535** — the whole frame.

`--snaplen` sets how many bytes of each packet sipnab captures. On Linux it
also sets how many packets the TUI's capture ring holds.

- The TUI uses libpcap's TPACKET_V2 ring. Every slot in that ring has the same
  size, set from the snapshot length. A buffer holds `buffer size ÷ slot size`
  packets, however small the packets are.
- libpcap reduces the slot to the interface MTU plus 18 bytes only on an
  Ethernet device (link type `EN10MB`) with NIC offloads off.
- `any`, sipnab's default device on Linux, has link type `LINUX_SLL2`. Its slot
  stays at the full snapshot length whatever the offload settings.
- Headless runs use a different ring. See
  "Which ring you get", below.

Slot size and capacity of the default 64 MiB buffer on the TUI's ring:

| Device | Link type | Offloads | Effective slot | 64 MiB ring holds |
|---|---|---|---|---|
| **`any` (sipnab's default)** | `LINUX_SLL2` | no effect | ~65 KB | **~1,000 packets** |
| `eth0` | `EN10MB` | on (common default) | ~65 KB | **~1,000 packets** |
| `eth0` | `EN10MB` | off | MTU+18 ≈ 1518 B | **~41,000 packets** |

With the default device and default snaplen, a 64 MiB TUI ring holds about a
thousand packets.

### Fit more packets in the ring

Three changes raise the packet count. Each one helps alone, and they combine.

- **Cap the snaplen.** A 1600-byte snaplen gives slots a little over 1.6 KB,
  so 64 MiB holds tens of thousands of packets:

  ```bash
  sudo sipnab -d eth0 --snaplen 1600
  ```

- **Name the interface.** Only a named Ethernet interface can use the
  MTU-sized slot. Read
  [Which interfaces: `any` versus named](#which-interfaces-any-versus-named)
  before you make that change, because a named device can miss call legs that
  `any` sees.
- **Turn the offloads off** ([Interface and driver drops](#interface-and-driver-drops)).
  With offloads on, the kernel delivers merged frames that were not on the
  wire, and the Ethernet slot stays at 65 KB.

**`--capture-profile` picks the number for you.**

- `signaling` asks for a snaplen of 1500 — one MTU.
  - That keeps a whole INVITE carrying a long `Record-Route` set, ISUP
    encapsulation or a fat SDP offer.
  - It drops the bulk of every RTP packet.
- `full` is 65535, the default.
- An explicit `--snaplen` takes precedence over the profile.

A snaplen shorter than a SIP message cuts the message, and sipnab cannot parse
the cut message. A single INVITE with a long `Record-Route` set, a long
`Contact`, ISUP encapsulation or a large SDP offer often exceeds 400 bytes.
`sipnab_capture_snapped_frames_total` counts how many frames arrived truncated.

```bash
sudo sipnab -N -d eth0 --capture-profile signaling
```

> **Truncation is lossy, and not everything survives it.**
>
> - A small `--snaplen` breaks audio reconstruction.
>   - `--retain-audio`, Opus decode, the TUI's WAV save and the MCP
>     `export_audio` tool all need whole RTP payloads.
> - It degrades `-O` capture re-emit to truncated frames.
> - sipnab records the captured and original length of each packet, so the
>   metrics count the truncated frames.

To limit only how much sipnab *parses* without truncating what it *captures*,
use `-S`/`--limitlen` instead. That is a parser bound, not a capture bound.

---

### Which ring you get: TPACKET_V2 for the TUI, V3 for everything else

sipnab picks the capture mode from the run mode:

| Run mode | Immediate mode | Ring libpcap uses |
|---|---|---|
| TUI | on | TPACKET_V2: fixed-size slots, sized from `--snaplen` |
| Every run without the TUI (`-N`) | off | TPACKET_V3: blocks sized independently of `--snaplen` |

- In the TUI, each packet reaches the screen as soon as it arrives.
- A headless run lets libpcap batch packets into blocks. sipnab sets the block
  timeout to 5 ms, so libpcap delivers a block that does not fill after that
  timeout.
- libpcap uses TPACKET_V3 only when its build includes it. Check the second line
  of `sipnab --version`, which names the libpcap the binary runs:

```bash
sipnab --version | tail -n 1
```

```text
libpcap version 1.10.4 (with TPACKET_V3); alternate capture backends named: none
```

On a headless run, `--snaplen` and the offload settings still decide how many
bytes of each packet sipnab copies. The slot arithmetic in
[Snapshot length](#snapshot-length---snaplen--and-why-it-decides-your-ring-capacity)
applies to the TUI.

---

## Which interfaces: `any` versus named

**Default on Linux: `any` — every interface at once, loopback included.**

sipnab defaults to `any` so that it captures every call leg. SIP servers often send
signaling over loopback or a container bridge. Capture `eth0` alone and these
legs are absent:

- a B2BUA talking to a registrar over `127.0.0.1`;
- a containerized stack bridging SIP across `docker0`;
- a proxy handing calls to a media server over a veth pair.

A dialog missing one leg reconstructs wrong, in the same way as
[Are you dropping packets?](#are-you-dropping-packets) describes for dropped
packets.

`any` has four costs: three in performance and one in coverage.

### What `any` costs you

- **The TUI's ring holds about 40 times fewer packets.**
  - Every slot stays at the full snapshot length, 65535 bytes by default,
    whatever the interface MTU or `ethtool` settings.
  - At the 64 MiB default that is about 1,000 slots, against about 41,000 for
    a named Ethernet interface with offloads off.
  - [Snapshot length](#snapshot-length---snaplen--and-why-it-decides-your-ring-capacity) explains the slot size.
- **It cannot capture in promiscuous mode.**
  - sipnab does not request promiscuous mode on `any`, because the
    pseudo-device does not support it.
  - Promiscuous mode is on by default for a named device, and `--no-promisc`
    turns it off.
  - So **`any` misses traffic not addressed to the host**. On a SPAN port or
    tap that mirrors calls the capture host is not a party to, name the
    interface.
- **It runs one capture thread.**
  - Naming devices allows `--multi-device`.
  - That starts one coordinator thread plus **one capture thread per
    interface**.
  - Each has its own ring and its own drain loop.
  - `any` is one device. So it is one thread and one ring no matter how many
    interfaces the traffic actually arrives on.
  - `--cores N` ([On a live device it means capture sockets, not workers](#on-a-live-device-it-means-capture-sockets-not-workers))
    is the other way to get more than one socket. It works on a single device
    rather than on a list.
- **It sweeps interfaces you never wanted.**
  - `any` also picks up loopback, `docker0`, veth pairs, tunnels and
    management interfaces.
  - Every one of those packets costs a BPF evaluation.
  - Each packet the filter passes also takes a slot in the same ring as the
    traffic you want.

### Side by side

| Property | `any` (the default) | Named — `-d eth0` / `-d eth0,eth1 --multi-device` |
|---|---|---|
| **Loopback / container legs** | Captured | **Missed unless you name those interfaces too** |
| **Link type** | `LINUX_SLL2` | `EN10MB` |
| **MTU-sized TUI ring slot ([Snapshot length](#snapshot-length---snaplen--and-why-it-decides-your-ring-capacity))** | **Never** | Once offloads are off |
| **64 MiB ring holds** | ~1,000 packets | ~41,000 with offloads off (~1,000 with them on) |
| **Promiscuous mode** | **Unavailable** | On by default; `--no-promisc` to disable |
| **Capture threads** | 1 | 1 per named device under `--multi-device` |
| **Packets filtered and copied** | Every interface, `lo` and `docker0` included | Only the interfaces you named |

### Which one is right

**Stay on `any`** when any of these hold:

- You are diagnosing rather than monitoring.
- You do not yet know which interface carries the traffic.
- SIP genuinely crosses loopback or container bridges and you have not
  enumerated those interfaces.
- The drop counters from [Are you dropping packets?](#are-you-dropping-packets)
  read `no drops`.

**Name your interfaces** when any of these hold:

- [Are you dropping packets?](#are-you-dropping-packets) shows sustained
  `kernel buffer` drops.
- You are running a long-lived headless capture on a known topology.
- You need promiscuous mode, because the switch mirrors the traffic to you
  rather than addressing it to you.
- You have several busy interfaces and one thread cannot drain them all.

### The recommendation for a busy server

Name what you need, open them in parallel, and turn the offloads off so the
clamp can run:

First disable the offloads, once per interface you intend to capture:

```bash
sudo ethtool -K eth0 gro off lro off gso off tso off
```

Then name those interfaces and open them in parallel:

```bash
sudo sipnab -N -d eth0,eth1 --multi-device -B 256 "port 5060 or port 5061"
```

Naming the devices addresses all four costs:

- The slots are now clamped to MTU+18. So the same 64 MiB holds tens of
  thousands of packets instead of ~1,000.
- Promiscuous mode is back.
- There is one capture thread per interface.
- Nothing goes to `docker0`.

The smaller slot needs both steps:

- On `any`, the slot stays at the full snapshot length whatever the `ethtool`
  settings.
- A named device with offloads on still has slots of about 65 KB
  ([Snapshot length](#snapshot-length---snaplen--and-why-it-decides-your-ring-capacity)).

**Check that no call leg is missing.** A leg on an interface you did not name
is not captured, and sipnab reports no error for it. List the interfaces and
their addresses:

```bash
ip -brief address
```

If any SIP endpoint answers on `127.0.0.1` or a container bridge, add `lo` or
`docker0` to the `-d` list rather than accepting the gap.

- `--multi-device` costs `-B` **per device** ([The kernel capture buffer](#the-kernel-capture-buffer--b----buffer)).
- So eight interfaces at the default reserve half a gigabyte.
- Name what you need and no more.

---

## Give sipnab less work

- `--no-rtp` — skip RTP/RTCP entirely when you only care about signaling.
  - A call with media carries far more RTP packets than SIP messages. In
    `sip-rtp-g711.pcap` from the test samples, 839 of the 852 packets are RTP.
  - So this is the largest single reduction available short of a BPF filter.
- `--no-dialog` — skip dialog reconstruction.
- `-N` / `--no-tui` — do not render a TUI you are not watching.
- `--quiet-bad-parse` — silence per-packet parse notices on dirty links.
- Avoid per-message output (`--json`, `--text-dump`) on a high-rate live
  capture unless you are consuming it.
  - Formatting and writing every message is real work on the capture path.

### Drop whole dialogs by method

A trunk's OPTIONS keepalives or a registrar's REGISTER traffic can fill the
dialog store and hide the calls you came for. `--drop-method` drops every
dialog started by a method at ingest, and `--only-method` keeps only the dialogs
started by the methods you name. A dropped dialog takes no memory and no
dialog number.

- What you need: nothing on another system; the flags act on what sipnab
  reads. Names are the SIP methods sipnab knows, in any case: INVITE, ACK,
  BYE, CANCEL, REGISTER, OPTIONS, PRACK, SUBSCRIBE, NOTIFY, PUBLISH, INFO,
  REFER, MESSAGE, UPDATE, and the extension method KDMQ (Kamailio's DMQ
  replication between cluster nodes).
- Steps: name the methods on the command line, or in `[capture]` of the
  configuration file. On a live capture, drop the keepalives and
  registrations:

```sh
sipnab -d eth0 --drop-method OPTIONS,REGISTER
```

- On a file, keep only the calls:

```sh
sipnab -N -I capture.pcap --only-method INVITE --report
```

- In the configuration file:

```toml
[capture]
drop_methods = ["OPTIONS"]
```

- A kept dialog keeps every message, whatever its method: a call keeps its
  ACK, BYE, re-INVITE and in-dialog OPTIONS.
- With `--cores N` the workers keep every message and the decision happens
  when their results merge, so the result equals `--cores 1`.
- Check it: TUI status line 1 shows `Dropped by method: N`, and the capture
  analysis (`--json-analyze`) holds a `dropped_by_method` finding with the
  same count.
- On a Kamailio cluster node, leave out the DMQ replication between the
  nodes:

```sh
sipnab -d eth0 --drop-method KDMQ
```

- When sipnab refuses to start with `unknown SIP method`, correct the name.
  The flags take no other extension method than the ones the list names.
- When a call you expect is missing under `--only-method INVITE`, check that
  the capture holds its INVITE: sipnab decides a message whose dialog start
  it never saw by the message's own method.
- sipnab remembers the most recent 65,536 refused dialogs. It decides a later
  message of an older one again by its own method.

---

## Interface and driver drops

If `interface/driver` is non-zero, the packets never reached libpcap. `-B` is
irrelevant. Look outside sipnab:

- **NIC ring buffers**
  - `ethtool -g eth0` to inspect, `ethtool -G eth0 rx 4096` to raise.
  - This is the NIC's own ring, distinct from libpcap's.
- **Offloads**
  - GRO/LRO/GSO make the kernel hand you reassembled super-frames.
  - Those no longer match what was on the wire.
  - For accurate capture: `ethtool -K eth0 gro off lro off gso off tso off`.
- **IRQ affinity and RPS**
  - A single core servicing all NIC interrupts is a common ceiling on a busy
    server.
- **A tap or SPAN port that is already oversubscribed**
  - If the mirror source is dropping, nothing on the capture host can recover
    it.

### Read the interface's own counters

The server here presents the certificate that `sipnab cert create --dir tls`
makes, and its clients trust `tls/ca.pem`. Make it once:
[Make a certificate](auth.md#make-a-certificate).

sipnab's two drop counters describe its capture handle. The interface keeps
counters of its own in `/sys/class/net`, and sipnab reports them beside its
own on the runtime surface: REST `GET /v1/runtime` and the MCP `runtime_stats`
tool. Start the capture with the REST API on:

```bash
sudo sipnab -N -d eth0 --api 127.0.0.1:8080 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem
```

Then, from another terminal:

```bash
curl --cacert tls/ca.pem -s https://127.0.0.1:8080/v1/runtime | jq .interfaces
```

A run on a lab bridge, `hepx`, answered:

```json
[
  {
    "mtu": 1500,
    "name": "hepx",
    "operstate": "down",
    "rx_bytes": 771185,
    "rx_dropped": 0,
    "rx_errors": 0,
    "rx_missed_errors": 0,
    "rx_packets": 1469,
    "speed_mbps": null
  }
]
```

- `interface/driver` drops that climb with `rx_missed_errors` are the NIC
  running out of ring: raise it with `ethtool -G`, or spread the load with RSS.
- `kernel buffer` drops that climb while these stay flat are sipnab's own
  ring: go back to [The kernel capture buffer](#the-kernel-capture-buffer--b----buffer).
- A run with `--api` keeps serving after the capture ends, until you stop it
  with Ctrl-C, so the numbers stay readable.
- In the TUI, `h` opens [Capture health](keybindings.md#capture-health), with
  the same loss counters.

### A different capture backend: `netmap:`

libpcap can read through netmap instead of the kernel's packet socket.

- The device name selects it: `--device netmap:eth0`.
- The libpcap behind a binary decides whether it can.
- That libpcap differs by artifact.

Where to check:

- [Which capture
  backends an artifact can
  reach](install.md#which-capture-backends-an-artifact-can-reach) has the
  table.
- The second line of `sipnab --version` names the libpcap your binary runs and
  the alternate backends its banner names.

That page also lists which sipnab versions support netmap on each artifact.

> **Warning:** use a `netmap:` device only on an interface dedicated to
> capture, such as a SPAN or mirror port. Never use it on one the host needs.
> netmap takes the interface's rings away from the kernel. So the host stops
> receiving that interface's traffic for as long as the capture runs. On the
> interface that carries your SIP service, that stops the service.

---

## Offline: `--cores`

`--cores N` names a different resource on each source. So read the one that
matches your run.

Reading files (`-I`), it is N parallel reconstruction workers.

- sipnab assigns packets to workers by host pair.
- Each worker has its own dialog and RTP-stream stores.

```bash
sipnab -N -I tests/pcap-samples/sip-rtp-g711.pcap --cores 4 --report
```

The output from a checkout, with standard error and standard output on one
terminal:

```text
2026-10-18T15:25:36.977718Z  INFO sipnab::parallel: Reading from 'tests/pcap-samples/sip-rtp-g711.pcap'
2026-10-18T15:25:36.982695Z  INFO sipnab::capture::file: Read 852 packets: 1 of 1 file(s) read in full
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
1-1966@10.0.2.20                 sipp           test           Completed    200    8s         6      -        -
1-1968@10.0.2.20                 sipp           test           InCall       200    0s         4      -        -

RTP Streams:
SSRC         PT   Codec    Clock  Source                Destination           Pkts    Lost   Loss%   Jitter   Dur    Kbps
--------------------------------------------------------------------------------------------------------------------------
0x343da99b   0    PCMU     8000   10.0.2.15:27942       10.0.2.20:6000        425     0      0.0%    0ms      8s     64
0x343ffa34   8    PCMA     8000   10.0.2.15:28102       10.0.2.20:6000        414     0      0.0%    0ms      8s     64
2026-10-18T15:25:37.046636Z  INFO sipnab::app::batch: sipnab: 852 packets, 10 SIP messages, 839 RTP packets across 2 streams (4 cores)
```

The closing line names the worker count. On the reference corpus, throughput
stops rising beyond four workers. Extra workers add memory without adding
speed. [Benchmarks](benchmarks.md) has the measured figures.

### What `--cores N` keeps the same as `--cores 1`

`--cores 1` reads every packet in order into one dialog store and one stream
store. `--cores N` gives each host pair to one worker and merges the workers'
stores at the end of the input. The merge rebuilds what the one store holds:

- **`--limit` and `--max-streams` bound the whole run, not each worker.** The
  merge admits the streams in the order sipnab read their first packets, and
  evicts at the cap the streams `--cores 1` evicts. When the dialogs do not
  fit under `--limit`, the merge replays every SIP message in read order:
  under rotation it opens a Call-ID again that the cap evicted and that then
  sent more, and with `--no-rotate` it counts each refused Call-ID once.
- **Idle compaction happens at the same sweeps.** `--cores 1` sweeps each time
  the capture's newest timestamp enters a new five-second interval. The
  readers record where those sweeps fall, and the merge compacts each dialog
  at them, between its messages. A dialog compacted while idle and then used
  again keeps the same messages at every `--cores`.
- **Every worker reads the relay control traffic.** The dispatcher copies to
  every worker a HEP datagram to the HEP mirror port (9060), which can carry
  rtpengine's `ng` SDP, and every UDP datagram to or from the
  `--rtpproxy-control` socket. Each worker then binds the media they name to
  its call at the same point in the capture, wherever that media's host pair
  is.
- **sipnab counts rtpproxy retries per proxy.** A retry is a proxy sending a
  cookie it sent before. A cookie two proxies both use is two commands.
- **Durations run from each dialog's oldest message to its newest, and
  idleness from its newest.** On an `-I` set whose files overlap in time, the
  message sipnab reads last can be older than the newest, and the one it reads
  first newer than the oldest. `duration_sec` runs from `earliest_message_at`
  to `latest_message_at`, and idle compaction and the active counts measure
  from `latest_message_at`, at every `--cores`. See
  [Which dialog time to read](output-formats.md#which-dialog-time-to-read-updated_at-or-latest_message_at).

Two differences remain:

- **One worker over `--limit` on its own.** A worker whose host pairs alone
  hold more than `--limit` dialogs evicts or refuses them before the merge,
  and the merge never sees those messages. It adds that worker's own
  evictions and refusals to its counts, and the dialogs can differ from those
  of `--cores 1`.
- **A stream evicted by `--max-streams` and then sent to again.** `--cores 1`
  opens it again, holding the packets after its return. A worker that did not
  evict it holds one stream of all its packets, and the merge evicts that
  stream whole.

[`tests/cores_parity_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/cores_parity_test.rs) runs each case at `--cores 1`, 2, 4 and 8 and
compares the outputs.

### On a live device it means capture sockets, not workers

`--cores N` on `-d <device>` asks the kernel to spread that interface across N
`AF_PACKET` sockets through `PACKET_FANOUT`.

- Each socket gets its own ring and its own drain loop.
- A bigger `-B` gives a deeper ring that one thread still empties alone.
- Linux only. Elsewhere sipnab captures on one socket and logs the reason.

Before you use it:

- **It widens capture, not analysis.**
  - Every socket feeds the same channel and the same processing loop.
  - So `--cores 8` is not eight cores of reconstruction.
- **`-B` is per socket.**
  - N sockets ask the kernel for N rings of that size.
  - So `--cores 8` at the 64 MiB default reserves half a gigabyte.
  - sipnab states the total out loud when it opens the group.
- **A kernel that refuses `PACKET_FANOUT` gets one socket.**
  - sipnab tests `PACKET_FANOUT` on one socket first. If the kernel refuses it, sipnab
    logs a warning and captures on a single socket.

```bash
sudo sipnab -N -d eth0 --cores 4 -B 32 "port 5060 or port 5061"
```

Reach for it when both of these hold:

- [Are you dropping packets?](#are-you-dropping-packets) shows sustained
  `kernel buffer` drops on ONE busy interface;
- [The kernel capture buffer](#the-kernel-capture-buffer--b----buffer) through [Which interfaces: `any` versus named](#which-interfaces-any-versus-named) have not cleared them.

Several interfaces is `--multi-device` ([Which interfaces: `any` versus named](#which-interfaces-any-versus-named)) instead.

---

## A worked starting point

```bash
sudo sipnab -N -d eth0 \
  -B 256 \
  --snaplen 1600 \
  --report \
  "port 5060 or port 5061 or (udp portrange 10000-20000)"
```

Note that this already makes the interface choice from [Which interfaces: `any` versus named](#which-interfaces-any-versus-named).

- It names `eth0` rather than taking `any`.
- So confirm no SIP leg lives on loopback or a container bridge before adopting
  it.

Then read the drop line at the end.

- If it says `no drops`, stop there. You can then undo settings one at a
  time, for example the snaplen, while the line still says `no drops`.

- If it does not, work down these in that order:
  - [The kernel capture buffer](#the-kernel-capture-buffer--b----buffer)
  - [Capture less: BPF filters](#capture-less-bpf-filters)
  - [Which interfaces: `any` versus named](#which-interfaces-any-versus-named)
  - [Give sipnab less work](#give-sipnab-less-work)
  - [Interface and driver drops](#interface-and-driver-drops)
- Re-measure after each change rather than applying all of them at once.

---

## Check that it worked

Run the capture for a fixed time under real load, then read its last line:

```bash
sudo sipnab -N -d eth0 --duration 60 \
  -B 256 \
  --snaplen 1600 \
  "port 5060 or port 5061"
```

A run that kept up ends with an info line such as
`Live capture on 'eth0' finished: 0 packets, no drops`, with the packet count
of the run in place of `0`.

A run that fell behind ends with a warning that holds both counters and
`THIS ANALYSIS IS INCOMPLETE`. Change one setting and run the check again.

This check ran as `root` in a container with no network (Ubuntu 24.04,
Linux 6.8, aarch64) on the interface `lo` for 2 seconds. It printed
`Capturing on 'lo' (link_type=1, snaplen=1600)` and
`Live capture on 'lo' finished: 0 packets, no drops`, and exited 0. Not run
for this section: a capture under load, and the `ethtool` steps, which change
a network interface.

## When something does not work

| Symptom | Cause | What to do |
|---|---|---|
| `Permission denied on 'eth0'.`, exit 1 | The run has no capture rights. A run without them gets this message for an interface that does not exist as well | Run with `sudo`, or run `sipnab --setup-caps` once |
| `Failed to activate capture on 'eth0': libpcap error: No such device exists`, then `Available devices:` and a list, exit 1 | No interface has that name | Take a name from the list |
| `invalid value '0' for '--buffer <MIB>'`, exit 2 | `-B 0` and `--snaplen 0` would capture nothing | Give a value of 1 or more |
| `Failed to compile BPF filter`, exit 1 | The capture filter after the options is not valid BPF | Correct the filter. [Capture less: BPF filters](#capture-less-bpf-filters) has filters that compile |
| A warning that starts `'eth0': the kernel refused a` | The kernel had no memory for the buffer `-B` asked for, and sipnab took a smaller one | Free memory or ask for less, as [It degrades rather than failing](#it-degrades-rather-than-failing) says |
| The last line still counts drops by the kernel buffer | sipnab read slower than packets arrived | Work down the list in [A worked starting point](#a-worked-starting-point) |
| The last line counts drops by the interface | The interface or its driver dropped them before libpcap saw them. A larger `-B` does not change this count | [Interface and driver drops](#interface-and-driver-drops) |
| A warning that starts `a SIP/TCP message from`, or the `capture quality:` line counts `SIP/TCP message(s) longer than the reassembly ceiling` | A SIP over TCP message passed `--max-tcp-buffer` (64 KiB by default), for example one with an ISUP body. sipnab dropped it, and reading resumed at the next message | Raise `--max-tcp-buffer` or `[limits] max_tcp_buffer` above the largest message, then run again. Check: the warning no longer appears and the call has its messages |
| A warning that starts `a WebSocket frame declaring`, or the `capture quality:` line counts `WebSocket frame(s) longer than the 65536-byte frame limit` | A SIP over WebSocket frame was longer than 64 KiB, the frame limit. sipnab dropped the frame and did not analyze the SIP in it | No setting changes this limit. Capture the call on its SIP over UDP or TCP leg if the network has one |
| A warning that starts `the RTP stream store reached its cap`, or the `retention:` line counts `oldest RTP stream(s) discarded at capacity` | More RTP streams than `--max-streams` (50000 by default) were open at once, and sipnab discarded the oldest | Raise `--max-streams` or `[limits] max_streams`, then run again. Check: the warning no longer appears |

---

## Related

- [CLI reference](cli-reference.md#capture) — every capture flag
- [Configuration](config-reference.md#capture) — the `[capture]` section
- [Benchmarks](benchmarks.md) — measured throughput and method
- [Troubleshooting](troubleshooting.md)
