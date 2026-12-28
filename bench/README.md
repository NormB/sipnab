# Benchmark harness

Everything needed to reproduce the numbers on the [benchmarks
page](../docs/benchmarks.md). Nothing here depends on a private repository.

That is the point of this directory. For twenty-nine releases the benchmarks
page claimed "every number here is reproducible … the exact commands above are
the full recipe" while the corpus generator and comparison harness lived in an
unpublished internal repo. Nobody could re-run those numbers — not even on the
reference host named in the methodology. The first three scripts below are that
missing recipe. `live-capture.sh` is a different animal: an operator-only
harness that measures the *live* capture path, needs root, and produces no
number on the benchmarks page.

## Contents

| script | what it does |
|---|---|
| `carrier.py` | generates the synthetic carrier corpus (stdlib Python 3, no deps) |
| `scaling.sh` | sipnab throughput + peak RSS across `--cores` values |
| `compare.sh` | sipnab against the terminal viewer / the CLI matcher / voipmonitor on one corpus |
| `live-capture.sh` | live-capture loss under synthetic load in a private netns (root) |
| `regression-gate.sh` | the throughput gate: a build against the latest release, measured alternately; at night on the reference host, and on each release pull request on a hosted runner (`--ratio-only`) |
| `fetch-reference.sh` | fetches the latest release's aarch64 binary, the gate's reference |

## Reproducing the published tables

Benchmarks are measured against a **checksum-verified release artifact**, never
a local dev build, on an otherwise idle host:

```sh
# Run all of these, in order.
gh release download v0.5.47 -R NormB/sipnab \
  -p 'sipnab-0.5.47-aarch64-unknown-linux-gnu.tar.gz*'
sha256sum -c sipnab-0.5.47-aarch64-unknown-linux-gnu.tar.gz.sha256
tar xzf sipnab-0.5.47-aarch64-unknown-linux-gnu.tar.gz
BIN=./sipnab-0.5.47-aarch64-unknown-linux-gnu/sipnab
```

**Multi-core scaling** and the **tool comparison** use the fixed-state corpus —
a bounded pool of 100 Call-IDs and 200 RTP streams, so dialog state stays
constant and the measurement isolates the packet path:

```sh
# Run all of these, in order.
python3 bench/carrier.py --calls 5000 --out corpus.pcap
# 535000 packets (35000 SIP, 500000 RTP = 93.5%), 100 Call-IDs, 200 streams

bench/scaling.sh "$BIN" corpus.pcap 535000 --cores 1,2,4,8 --runs 5
bench/compare.sh "$BIN" corpus.pcap 535000 --runs 5
```

**The carrier sweep** uses unique dialogs per call (`--call-ids 0
--stream-pairs 0`), because a memory sweep has to let state grow with call
volume. With the bounded pools it measures buffer memory and mislabels it as
state growth:

```sh
# Run all of these, in order.
for c in 500 2000 8000 20000; do
  python3 bench/carrier.py --calls $c --call-ids 0 --stream-pairs 0 \
    --out sweep-$c.pcap
done
bench/scaling.sh "$BIN" sweep-20000.pcap 2140000 --cores 4 --runs 5
```

## Method

- **median-of-5 after one discarded warmup**, so the corpus is in page cache for
  every timed run
- wall clock from a nanosecond clock, not `time -f %e` — the latter resolves to
  10 ms, which on a sub-second corpus is two significant figures
- peak RSS from GNU `time -f %M`
- `pkts/s = packets ÷ wall-clock seconds`, startup included
- output is deterministic: same arguments in, byte-identical pcap out

## The nightly throughput gate

`regression-gate.sh` is what the `Throughput` workflow runs. Use it the same
way locally to check a build against the latest release before you push a
change to the packet path.

Prerequisites: an aarch64 Linux host (the baseline belongs to the reference
host), `gh`, Python 3, and GNU `time`.

```sh
# Run all of these, in order.
cargo build --features full --release
tag=$(gh release view -R NormB/sipnab --json tagName --jq .tagName)
name="sipnab-${tag#v}-aarch64-unknown-linux-gnu"
gh release download "$tag" -R NormB/sipnab -p "$name.tar.gz" -p "$name.tar.gz.sha256"
sha256sum -c "$name.tar.gz.sha256" && tar xzf "$name.tar.gz"
bench/regression-gate.sh --reference "$name/sipnab" target/release/sipnab
```

Verify: the last line is `OK`, and every `round` line shows the load average
it ran at.

| exit | meaning | what to do |
|---|---|---|
| 0 | the candidate is within the floor of the reference | nothing |
| 1 | the candidate is slower than the floor ratio, or the harness produced no figure | bisect; do not lower the baseline |
| 1 | the reference measured under the floor of the baseline, at a load of less than one per core: the last release itself is slow | measure that release against the commit in `bench/baseline.json` |
| 2 | usage error | read the usage line |
| 3 | the reference measured under the floor of the baseline, at a load of one per core or more: too loaded to judge | re-run on a quieter host |

`SIPNAB_BENCH_ROUNDS` (default 5) sets the rounds. `SIPNAB_BENCH_QUIET_WAIT`
(default 1200 s) and `SIPNAB_BENCH_IDLE_PCT` (default 90) bound the wait for a
quiet host; `SIPNAB_BENCH_QUIET_WAIT=0` skips it. `SIPNAB_BENCH_BASELINE_FILE`
names another baseline file in place of `bench/baseline.json`; the gate's own
tests use it, so that a stand-in slowed by host load is not refused as too
loaded to judge before its ratio is read. Without `--reference` the gate
compares the candidate against the baseline alone.

A release pull request runs it with `--ratio-only` on a hosted runner. That
leaves the baseline out, asks for `ratio_floor_pct` of the reference, and with
`--fixed-point <binary>` for the same share of the release that
`bench/baseline.json` names in `fixed_point`. `fetch-reference.sh DIR
fixed-point` fetches that one. It measures two corpora: the one above, 93.5%
RTP, whose ratios decide, and one of SIP alone with a Call-ID per call, because
signaling can lose speed that the first does not show. SIP alone refuses nothing
yet and only warns: how far apart two equal binaries come out on that runner has
to be measured first. `--ratio-only --sip-only` measures it alone.

## Live capture

`live-capture.sh` measures something the three scripts above cannot: what
happens to packets between the wire and sipnab's parser.

An offline run cannot lose a packet on the way in. It never touches the kernel
ring, the in-kernel BPF, the TPACKET_V2/V3 choice or `poll(2)`, and although it
does traverse the same capture→processing channel, a file read is self-paced —
backpressure slows the reader rather than dropping anything, because the file
waits. A live capture has none of those luxuries, and four of the changes
shipped in 0.5.77 land squarely on that difference: the 64 MiB default kernel
buffer, TPACKET_V3 on headless runs, `poll(2)` off the per-packet path, and the
auto-grow effects queue. **Every throughput claim about them is still reasoned
from syscall counts and ring arithmetic. Nothing has been measured. This script
is the instrument, not the result.**

```mermaid
flowchart LR
  CP["bench/carrier.py<br/>synthetic only — 10.1.x.x / 10.2.x.x,<br/>02:00:.. MACs, call-NNNN@sipnab.bench,<br/>payload bytes(160)"]
  subgraph NS["netns sipnab-bench — lo, snb-tx, snb-rx only. No address, no route, IPv6 off"]
    TR["tcpreplay --stats 1 -i snb-tx<br/>PLANE A — what was offered"]
    TX(["snb-tx"])
    RX(["snb-rx"])
    SN["sipnab -N -d snb-rx --duration Ns --api 127.0.0.1:8081<br/>trailing BPF: udp and (port 5060 or portrange 10000-10199)"]
    MT["PLANE C — what sipnab lost<br/>GET /metrics, scraped inside the netns"]
    TR --> TX
    TX -- "veth pair" --> RX
    RX -- "PLANE B — what was delivered<br/>rx_packets, rx_dropped, rx_missed_errors,<br/>ethtool rx_queue_0_drops" --> SN
    SN --> MT
  end
  CP --> TR
```

The three planes are reported side by side and **never summed**: they answer
different questions, and adding them together would hide which one moved.

**It accepts no capture path.** Where its siblings take `<corpus.pcap>` as their
second argument, this script has no such argument — no flag, no environment
variable, no config key. It invokes `carrier.py` itself and writes the corpus
into a run-scoped temporary directory. That is deliberate: the real corpus at
`/srv/pcaps` carries PII, and deleting the capability to point at it
beats blocklisting a path that a copy or a symlink defeats. `carrier.py` is
wholly synthetic and byte-identical for identical arguments.

Run the self-test first — it needs no root, no namespace and no capture device,
and it is what CI runs:

```sh
bash bench/live-capture.sh --self-test
```

Then the measurement itself, against a checksum-verified release artifact
(`$BIN` from the download block above — a default `cargo build` has no `api`
feature, so `--api` binds nothing and the whole measurement plane is silently
absent):

```sh
sudo bench/live-capture.sh "$BIN"
```

It needs root because it creates and destroys the network namespace
`sipnab-bench` and opens a capture handle. It refuses to start if that namespace
already exists, and it never deletes one it did not create.

### What it cannot measure

- **A NIC.** The capture interface is one end of a `veth` pair. There is no
  hardware ring, no NAPI budget, no interrupt coalescing, no RSS, and no
  meaningful offload — `ethtool -K` on a veth mostly changes nothing, and
  `tcpreplay` sends via `AF_PACKET` raw, which bypasses segmentation offload
  anyway. A veth figure bounds the software path; it is not a line-rate result
  and must not be quoted as one.
- **1 Gbps.** `carrier.py` paces media by integer division of a 20 ms packet
  time (`writer.step = max(1, PTIME_USEC // (2 * len(state)))`,
  `carrier.py:326`), so only rungs that divide evenly give an exact rate. The
  two either side of a gigabit are 500,000 pps (≈856 Mbps of 214-byte frames)
  and 1,000,000 pps (≈1.712 Gbps). **The ladder straddles 1 Gbps and cannot hit
  it.** No result from this harness may be written up as "passed at 1 Gbps".
- **Queue depth and backpressure — on the route it scrapes.**
  `sipnab_capture_queue_depth_packets` and
  `sipnab_capture_backpressure_blocks_total` are emitted unconditionally by
  `format_metrics` (`src/output/prometheus.rs:476` and `:488`), but the only
  code that ever populates them is the standalone `--metrics` server
  (`src/output/prometheus_server.rs:114`). That server is no longer TUI-only:
  `servers::start_servers` launches it for headless runs too, and batch hands
  it a real `CaptureMeter` (`src/app/servers.rs:190`, `src/app/batch.rs:1879`) —
  so a headless run given `--metrics <addr>` does export live readings.
  The harness, however, scrapes the `--api` route, and `grep -c CaptureMeter
  src/output/api.rs` still returns `0`: on that route both series are a hard
  zero no matter what the queue is doing. The harness reports them as
  unavailable with that reason rather than recording the zero — that would be
  fabrication, not measurement. Teaching the harness to also start and scrape
  `--metrics` is the open follow-up that would turn these two cells into
  readings.
- **MOS, jitter and loss on a bounded-pool rung.** The rate ladder holds dialog
  state constant (`--call-ids 100 --stream-pairs 100`) so that only pps varies,
  which means many calls share one 5-tuple and SSRC and sequence numbers repeat
  (`carrier.py:266`). Every reconstruction figure on those rungs is meaningless
  by construction. Only the unique-dialog headline run (`--call-ids 0
  --stream-pairs 0`) produces interpretable ones.

A word on the BPF: sipnab auto-generates `portrange 5060-5061` from
`--portrange` when a live source is given no filter (`src/app/bootstrap.rs:337`).
Under that default the kernel discards 100% of the RTP and the run reports a
pristine baseline having measured nothing, which is why the harness always
passes an explicit trailing filter covering both the signaling port and the
generated media range.

## voipmonitor

voipmonitor is not packaged for most distributions and a host install pulls in
a database service, so it is built from source in a container:

```sh
# Run all of these, in order.
docker build -f bench/voipmonitor.Dockerfile -t voipmonitor:bench bench/
VM_IMAGE=voipmonitor:bench VM_CONF=bench/vm.conf \
  bench/compare.sh "$BIN" corpus.pcap 535000 --runs 5
```

`compare.sh` uses a native `voipmonitor` if one is on `PATH`; otherwise it uses
`VM_IMAGE`. With neither, it reports voipmonitor as `MISSING` rather than
omitting the row — a comparison table with a silently absent competitor reads
exactly like a comparison it won.

Three things keep the container measurement fair, and all three matter:

- **The timing loop runs inside one container.** Timing `docker run` per
  invocation charges voipmonitor ~0.8 s of container startup, which on the 535k
  corpus is longer than sipnab's entire run. That alone would fabricate a
  several-fold sipnab win out of the measurement apparatus.
- **`sdp_multiplication = 0`.** The corpus reuses SDP media endpoints, so
  voipmonitor's default DoS guard (`=3`) suppresses the duplicate-SDP streams —
  it would do *less* RTP association than sipnab and flatter sipnab's numbers.
- **The config disables spooling, not analysis.** Verify this rather than trust
  it: re-run with `savesip`/`savertp` set to `yes` and a writable `spooldir`,
  and voipmonitor should emit one SIP and one RTP capture per call, each
  carrying both directions. sipnab itself will read those files back
  (`sipnab -N -I <spooled>.pcap --report`), which is a convenient cross-check.

What remains asymmetric: voipmonitor runs containerized while the terminal SIP tools
and sipnab run natively. On Linux that is namespaces, not virtualization, so
CPU-bound parsing is near native — but the cost, whatever it is, lands on
voipmonitor's number.
