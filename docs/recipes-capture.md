# Recipes for live and large captures

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use these recipes to watch traffic as it passes, to keep a capture running for a
long time, and to read files that are very large or that hold SIP inside a
tunnel.

For a first live capture, take the first one.

## Start a live capture

**Problem:** You want sipnab watching the SIP on this machine now, and to know
it is seeing it.

Live capture needs capture rights. Grant them to the binary once, then run it
as yourself ([Capture live traffic without
root](install.md#capture-live-traffic-without-root) has the alternatives):

```bash
sipnab --setup-caps
```

On Linux, with no `-d`, sipnab captures on every interface at once, loopback
included. Name one when you know where the SIP is:

```bash
sipnab -N -d eth0 --duration 30 --report
```

A name sipnab cannot open stops the run with exit `1`, and the next line lists
every interface it can open, after `Available devices:`:

```text
Capture source failed to open: Failed to activate capture on 'eth9': libpcap error: No such device exists
```

**What to look for:**

- The start of the run names the interface and the filter it installed:
  `Capturing on 'hepx' (link_type=1, snaplen=65535)` on a lab bridge, and
  `Auto-generated BPF filter:` followed by the expression.
- The end of the run counts what it saw and what it dropped. One call through
  that bridge ended with `Live capture on 'hepx' finished: 13 packets, no drops`.
- `No SIP traffic found` on a link you know carries calls is
  [A live capture that sees nothing](troubleshoot-sipnab.md#a-live-capture-that-sees-nothing).

**Pitfalls:**

- The kernel filters out SIP on a port other than 5060-5061. Widen
  `--portrange` ([Read a capture whose SIP is not on port 5060](recipes-calls.md#read-a-capture-whose-sip-is-not-on-port-5060)).
- A busy server can drop packets. [Tune capture on a busy
  server](tuning-capture.md) starts with how to tell.

## Live capture, narrow to a single user

**Problem:** A user reports their calls are flaky. Capture only their traffic in real time.

**Commands:**

Capture on eth0, and keep only this user's calls. The filter matches From or To:

```bash
sudo sipnab -d eth0 --filter "from.user == '1001' OR to.user == '1001'"
```

The same capture as text instead of the TUI, with one JSON object per SIP message:

```bash
sudo sipnab -N -d eth0 --filter "from.user == '1001' OR to.user == '1001'" --json
```

**What to look for:**

- The TUI's call list updates as new dialogs appear. Press `Tab` to switch to the RTP stream view. Press `Enter` on a stream to see jitter/loss/MOS history.
- With `--json`, each SIP message is one line of JSON. Pipe to `jq` or `tee` to a log.
  - For one line per call, use `--json-dialogs` instead. It prints when the run ends.

**Pitfalls:**

- Live capture needs `CAP_NET_RAW` (Linux) or root. `sipnab --setup-caps` grants the binary `cap_net_raw,cap_net_admin+ep` once, and you skip `sudo` after that ([Start a live capture](#start-a-live-capture)).
- The filter DSL evaluates against complete dialog records.
  - It evaluates once the dialog state machine has enough information.
  - That is typically after the first response.
  - It is earlier for fields that only depend on the request.
- For per-header regex filtering on individual messages, use the older `--from`, `--to`, `--contact`, `--ua` flags.
  - `sipnab --help` lists them.

## Run a live capture without giving sipnab root

**Problem:** Security refuses to sign off on a packet capture running as root.
And `sudo sipnab` on every invocation is what the procedure currently says.

Grant the binary the two capabilities live capture needs, once:

```bash
sipnab --setup-caps
```

Then run it as an ordinary user, with no `sudo`:

```bash
sipnab -N -d eth0 --duration 60
```

Where a run must start as root, for example from a script that already runs under `sudo`, name the user sipnab drops to after it opens the capture:

```bash
sudo sipnab -N -d eth0 --user sipnab
```

To also confine the run to a directory, name it with `--chroot`. sipnab looks the user up before it changes root, so an empty directory works ([Confine it to a directory](least-privilege.md#confine-it-to-a-directory)):

```bash
sudo sipnab -N -d eth0 --user nobody --chroot /var/lib/sipnab/jail
```

**What to look for:**

- `--setup-caps` sets `cap_net_raw,cap_net_admin+ep` via `setcap`, prints nothing, and exits.
  - It re-invokes itself through `sudo` when it is not already root.
  - `getcap "$(command -v sipnab)"` then prints `cap_net_admin,cap_net_raw=ep`.
- The capability run logs `Capturing on 'eth0'` and nothing about privileges: it never had root to drop.
- The `--user` run logs `Dropped privileges to user 'sipnab' (uid=996, gid=996)`, with your host's ids.
  - With no `--user`, a root run drops to `nobody`.
  - The user must exist. The `.deb` and `.rpm` packages create `sipnab`; otherwise `sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin sipnab`.
- Under systemd, `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN` with `User=sipnab` does the job for the unit ([Run sipnab as a service](#run-sipnab-as-a-service)).

**Pitfalls:**

- **`setcap` does not survive a new binary.**
  - Every upgrade, every rebuild, every package update drops it.
  - The failure looks like a permissions problem that appeared from nowhere.
  - Re-run `--setup-caps` after an upgrade.
- **`--chroot` needs a directory that exists.**
  - Debian 13 has no `/var/empty` at all. There `--chroot /var/empty` exits 1 with `chroot(/var/empty) failed: No such file or directory`.
  - 0.5.233 and earlier also looked the drop user up inside the new root, so a directory with no `etc/passwd` stopped every root run with `Failed to drop privileges: User 'nobody' not found`.
- sipnab opens its capture device, keylog file or FIFO and config **before** the drop.
  - A keylog path under `/run` is unreachable afterwards ([Decrypt without writing the keys to disk](recipes-tls.md#decrypt-without-writing-the-keys-to-disk)).
  - It creates `-O` and `--split` files **after** the drop, as the drop user. See [An output file sipnab cannot create](troubleshoot-sipnab.md#an-output-file-sipnab-cannot-create).
- `--sandbox` and `--seccomp` narrow the files and system calls the process can reach after startup ([Capture with the least privilege](least-privilege.md)).
- `--no-priv-drop` keeps the privileges for the rest of the run.
  - It is not the way to fix a permissions error.
  - Forging kill responses does not need it.
  - sipnab opens the raw socket before the drop, and hands it to the scanner-kill worker process.
  - That process never keeps root either way.

## Run sipnab as a service

**Problem:** The capture should survive a reboot and an SSH disconnect, and write somewhere you can find it.

The `.deb` and `.rpm` packages install a unit already: `sudo systemctl enable --now sipnab` starts it.
For an install from the installer or a tarball, create the user first:

```bash
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin sipnab
```

The packaged unit makes the certificate in `/etc/sipnab/tls` when it first
starts. Without that unit, make it once with
`sudo sipnab cert create --dir /etc/sipnab/tls`:
[Make a certificate](auth.md#make-a-certificate).

Then write the unit. This one captures `eth0` as the `sipnab` user:

```ini
# /etc/systemd/system/sipnab.service
[Unit]
Description=sipnab SIP capture
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/sipnab -N -d eth0 --syslog \
  --metrics 127.0.0.1:9100 \
  --metrics-tls-cert /etc/sipnab/tls/cert.pem --metrics-tls-key /etc/sipnab/tls/key.pem \
  --alert-json
User=sipnab
Group=sipnab
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
StateDirectory=sipnab
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

- Reload systemd so it reads the new unit:

  ```bash
  sudo systemctl daemon-reload
  ```

- Enable the service, and start it.
  - `restart` starts a stopped sipnab.
  - It also restarts a running one on the new unit. `enable --now` would leave that one as it is:

  ```bash
  # Run all of these, in order.
  sudo systemctl enable sipnab
  sudo systemctl restart sipnab
  ```

- Follow its log:

  ```bash
  journalctl -u sipnab -f
  ```

**What to look for:**

- `ps -o user= -C sipnab` prints `sipnab`.
- The journal has `Capturing on 'eth0'` and `Prometheus metrics server listening on 127.0.0.1:9100`.

**Pitfalls:**

- sipnab writes its log to stderr, and systemd puts that in the journal with or without `--syslog`.
  - `--syslog` sends the security alerts, and only those, to syslog with facility `local0`.
  - `--alert-json` adds each alert as a JSON line on stderr.
- `AmbientCapabilities=` with `User=sipnab` is what lets the unit capture without being root.
  - Leave `User=` out and the unit starts as root. sipnab then drops to `nobody` after it opens the capture.
  - `setcap` on the binary does not work in this unit: `NoNewPrivileges=yes` stops a file capability taking effect.
- A live run with no `-O` writes no capture file.
  - If you want the packets kept, say where, in a directory the `sipnab` user can write, such as `/var/lib/sipnab`.

[Run sipnab as a service](run-as-a-service.md) covers the packaged unit, drop-ins, signals, crash reports, log rotation and a service that does not start.

## Run a capture that stops on its own

**Problem:** A capture running over a weekend either fills the disk, or waits for somebody to stop it at the wrong moment.

Stop after a packet count, a wall-clock duration, or a size:

```bash
sudo sipnab -N -d eth0 -n 500000 --duration 8h --autostop filesize:2048 -O /var/capture/sip.pcapng --pcapng
```

Or keep capturing forever inside a fixed budget. Rotate, and delete the oldest chunks:

```bash
sudo sipnab -N -d eth0 -O /var/capture/sip.pcapng --pcapng --split filesize:50 --split-keep 8
```

`--split duration:N` rotates every N seconds instead. A 16-second run that
rotated every 5 seconds and kept 2 files:

```bash
sipnab -N -d hepx -O rot/sip.pcapng --pcapng --split duration:5 --split-keep 2 --duration 16 --no-cli-print
```

```text
INFO sipnab::capture::writer: Writing packets to 'rot/sip.pcapng' (pcapng, mode=raw)
INFO sipnab::capture::writer: Rotating output to 'rot/sip_00001.pcapng' (seq=1, wrote 16624 bytes in 5.007842473s)
INFO sipnab::capture::writer: Rotating output to 'rot/sip_00002.pcapng' (seq=2, wrote 16424 bytes in 5.003898045s)
INFO sipnab::capture::writer: Deleted 'rot/sip.pcapng' to keep the last 2 split file(s) (--split-keep): 1 deleted so far this run
INFO sipnab::app::batch: sipnab: 1 older split file(s) deleted by --split-keep (each one written by this run)
```

The first file takes the name you gave, and each rotation adds a five-digit
number before the extension: `sip_00001.pcapng`, `sip_00002.pcapng`. The
time counts from a file's first packet. When it is up, sipnab closes the file
and opens the next, also on a quiet link. A file with no packet in it stays
open until it has one. Releases up to 0.5.301 rotated only when the next packet
arrived. [Collect a directory of rotated captures into one
analysis](#collect-a-directory-of-rotated-captures-into-one-analysis) reads the
set back as one capture.

**What to look for:**

- `filesize` counts **MiB**, the same unit `--split filesize` and `-B` use.
  - So `filesize:2048` stops at what a file browser calls 2 GiB.
- `-n`/`--count` counts every packet received from the capture source.
  - On a HEP listener, that includes packets later dropped by the allowlist, the rate limiter or authentication.
  - It works on a file too. `-n 100` on the sample capture ends with `Read 100 packets: 0 of 1 file(s) read in full, 1 stopped early`.
- sipnab refuses a condition it cannot meet before it captures anything, with exit `2`:
  - `--count 0`: `error: invalid value '0' for '--count <N>': 0 is not in 1..18446744073709551615`.
  - `--autostop size:10`: `Invalid --autostop: Unknown autostop condition: 'size'. Expected 'duration' or 'filesize'`.

**Pitfalls:**

- `--split-keep` **deletes** capture files.
  - It touches only the files that running process created and named.
  - So anything else in the directory stays.
  - But leave it off whenever the capture is evidence you cannot retake.
- A run killed mid-capture leaves behind whatever it had not yet deleted.
  - The next run does not adopt it.

### Record in a script

A script or a test starts the capture, waits until it runs, makes the calls,
stops it and checks that no packet is missing. You need the capture rights
[Install](install.md) describes, and a directory you can write. No other system
changes.

```bash
# Run all of these, in order.
sipnab -N --no-config --no-cli-print -d eth0 -O run.pcap "udp port 5060" 2> run.log &
pid=$!

# 1. Ready: the interface is open and every packet from here on is captured.
until grep -q "Capturing on 'eth0'" run.log; do
  kill -0 "$pid" 2> /dev/null || { cat run.log; exit 1; }
  sleep 0.1
done

# 2. Make the calls here.

# 3. Stop, and wait for the file to be complete.
kill -INT "$pid"
wait "$pid" || { cat run.log; exit 1; }

# 4. Check: this line says that nothing is missing.
grep "no drops" run.log || { cat run.log; exit 1; }
```

```text
INFO sipnab::capture::live: Live capture on 'eth0' finished: 5000 packets, no drops
```

- **`--no-config` (`-F`) reads no config file.** Otherwise a filter, a port
  range or a limit in the `sipnab.toml` of the machine changes what the test
  records.
- **`Capturing on '<device>'` is the ready signal.** sipnab logs it on standard
  error once the capture is open, one line for each device. Leave `SIPNAB_LOG`
  unset or at `info`: `warn` and `off` hide it.
- **One stop signal is enough, with no pause before it.** sipnab reads what
  the kernel and its own queue still hold, writes it and closes the file.
  - That takes well under a second, and at most three.
  - A second signal ends it at once, and so gives up the rest. So does the first
    one while a run past its `--duration` still writes. A signal within 200 ms
    of the start of the stop is part of it, because `timeout` sends its signal
    twice.
  - Releases up to 0.5.301 lost the packets of the last moment, and still said
    `no drops`. With one of those, wait 0.1 s before the signal.
- **`no drops` covers the whole way** from the interface to the file. When
  something is missing, a warning says how many packets, and where:

  ```text
  WARN sipnab::capture::live: Captured packets were lost — THIS CAPTURE IS INCOMPLETE: 133 left unread in the capture buffer at the stop, 79 left in sipnab's queue at the stop
  ```

- **The exit status** is `1` when sipnab could not write the file, and `0` for a
  stop, drops included. So check the line too.

**Read the file while the capture runs.** A packet is in the file within about a
tenth of a second, also when no other follows. `--packet-buffered` (`-U`, as in
tcpdump) writes each packet as it arrives. After each write, the file ends with
a whole packet. A reader that catches sipnab in the middle of a write can see
part of one, so read again before you call the file cut.

**Rotate between the steps of a test.** `SIGUSR1` closes the current file and
opens the next, within about a tenth of a second and without waiting for a
packet:

```bash
# Run all of these, in order.
kill -USR1 "$pid"
until [ -e run_00001.pcap ]; do sleep 0.01; done
capinfos -c run.pcap
```

- When the next file exists, the one before it is complete.
- No packet is in two files, and none is in no file. So `mergecap` over all of
  them gives the whole capture.
- A packet that arrives close to the signal can be on either side of it.
- Two signals within a tenth of a second can make one rotation. Wait for the
  next file before you send another.
- A signal with nothing captured since the last one rotates too, and leaves a
  valid file with no packets. Before the first packet there is no file yet, so
  the rotation waits for it.

**If root cannot create the file.** Started as root, sipnab opens the interface
and then becomes the user `nobody`. That user creates every file, so sipnab
stops at the start when `nobody` cannot write the directory:

```text
Failed to create output file 'run.pcap': Permission denied (os error 13). sipnab dropped privileges to user 'nobody' before opening output; make the directory writable by that user (e.g. install -d -o nobody <dir>), pass --user <name> for a user that can write there, or --no-priv-drop.
```

There are three ways out:

- **Give `nobody` a directory:** `sudo install -d -o nobody /var/capture`.
- **Become somebody else:** `--user "$USER"` writes as you, into your own
  directory.
- **Stay root:** `--no-priv-drop`. Then root parses what arrives from the
  network, so keep it to a test network.

sipnab does not open the file before it changes user. The kernel checks who
creates a file at each new file, so the first would open and the next rotation
would fail in the middle of the capture. The files belong to the user sipnab
became, with the mode your `umask` leaves of `0666`.

## Keep a long-running capture inside a memory budget

**Problem:** A capture that should run for a week dies on day three under the out-of-memory killer.

Five caps bound what a run retains, and each bounds a different thing:

```bash
sipnab -N -I capture.pcap --limit 20000 --max-streams 4000 --max-lost-sequences 4000 --findings-history 500 --report --no-cli-print
```

The in-flight queue between capture and processing has a budget of its own.
It is separate from the kernel ring `-B` sizes:

```bash
sudo sipnab -N -d eth0 --buffer-budget 128 -B 128
```

**What to look for:**

- `-l`/`--limit` is **not** a concurrency limit.
  - Nothing removes a completed dialog.
  - So the bound scales with uptime rather than with load.
  - A box carrying five concurrent calls still evicts once 100,000 calls have completed.
- The eviction count appears wherever a dialog count appears.
  - So a run that hit a cap says so, rather than quietly answering from a truncated store.

**Pitfalls:**

- Eviction drops the **oldest** dialogs. Those are the ones a post-mortem wants.
  - On a long run, prefer rotating output files ([Run a capture that stops on its own](#run-a-capture-that-stops-on-its-own)).
  - Do not rely on the store to hold a week.
- `--max-groups` bounds `--group-by` keys. It is a separate map from `--limit`.
  - A run that groups a week of traffic by source address needs both raised.

## Read a very large capture faster

**Problem:** A multi-gigabyte capture takes long enough that you stop using the tool.

```bash
sipnab -N -I huge.pcap --cores 8 --report
```

Offline, `--cores N` runs N reconstruction workers.

- It shards packets by host pair.
- Each worker has private dialog and RTP-stream stores.

**Pitfalls:**

- It prints the whole-capture views: `--report`, `--json-dialogs`, `--analyze`
  and `--call-report`. It prints no per-message lines.
- It refuses, with exit 2, a flag it does not carry out: per-message output and
  matching, the security detectors, decryption keys, DTMF, exec hooks, servers,
  HEP forwarding, `--replay` and confinement. Drop `--cores` for those:

  ```text
  --cores 8 does not do what --hexdump asks for: the parallel reader rebuilds dialogs per shard and prints only whole-capture views, so it would skip them and still exit 0. Drop --cores for these, or keep --cores and ask for a whole-capture view instead (--json-dialogs, --report, --analyze, --call-report).
  ```
- On a **live** device, `--cores` means something different: N capture sockets.
  - That widens capture, not analysis.
  - Processing stays on one thread either way.
  - See [tuning](tuning-capture.md#offline---cores).
- `--cores` and `--metrics` do not combine usefully offline.
  - The run exits before a scrape lands, and sipnab says so.

## Collect a directory of rotated captures into one analysis

**Problem:** `tcpdump -C -W` left you 27 files, and the call you want crosses three of them.

`-I` takes a file, a **directory** or a **glob**. It is repeatable.

- sipnab reads the files in the order their packets arrived, never by filename.
- A ring buffer wraps. So `tg.pcap7` can hold older traffic than `tg.pcap0`:

```bash
sipnab -N -I '/var/captures/*.pcap' --report --no-cli-print
```

Descend into subdirectories, which is off by default:

```bash
sipnab -N -I '/var/captures/*.pcap' --recursive --report --no-cli-print
```

**What to look for:**

- One store serves the whole set.
  - So a dialog whose INVITE is in one file and whose BYE is in another comes out as one call.
- Gzip-compressed files (`ring-3.pcap.gz`) join the set as they are, and so does every capture in a `.tgz` or a password-protected ZIP ([Archives read like directories](cli-reference.md#archives-read-like-directories)).
  - sipnab stops inflating one input at `--max-gunzip-bytes` (1 GiB). Raise it for captures you compressed yourself.
  - It reads a pcapng's embedded names and TLS secrets into memory only up to `--max-metadata-file-bytes` (2 GiB), and refuses a larger file. A `dumpcap -b` ring member can pass that. Raise it for captures you made.
- `sipnab -N -I /var/captures --input-name 'tg.pcap[0-4]'` narrows a **directory** to the files worth reading.
  - sipnab matches the pattern against the filename alone.
  - So it behaves the same at every depth under `--recursive`.
  - When `-I` names one file directly, the pattern must match that file's name.
    - If it does not, sipnab exits 1 and says `--input-name filters only files found in a directory or by a glob`.
    - Compressed files follow the same rule: `'*.pcap'` does not match `call.pcap.gz`.

**Pitfalls:**

- `-l`/`--limit` bounds dialogs for the whole **run**, not per file.
  - A 27-file directory reaches the cap 27 times sooner than one file does.
  - Eviction drops the oldest dialogs. Those are the worst ones to lose for a post-mortem.
  - Raise it ([Keep a long-running capture inside a memory budget](#keep-a-long-running-capture-inside-a-memory-budget)).
- `--recursive` is off by default.
  - Descending silently can analyze several times the traffic you pointed at.
  - Nothing in the output would say so.

**Runnable example:** [Export the calls of one customer from rotated captures](client-examples.md#export-the-calls-of-one-customer-from-rotated-captures):

- reads a directory of rotated captures,
- exports one customer's calls,
- checks the export holds them whole.

## Replay a capture at its original pace

**Problem:** You want to watch an old capture unfold as it happened: a TUI
session for a colleague, or a script that reacts to calls as they arrive.

`--replay` reads a capture file and waits out the gaps between its packets:

```bash
sipnab -N -I sample-call.pcap --replay
```

```text
INFO sipnab::capture::file: Replaying from 'sample-call.pcap' with original timing
22:13:20.000 192.0.2.10:5060 -> 192.0.2.20:5060 REGISTER UDP
22:13:20.004 192.0.2.20:5060 -> 192.0.2.10:5060 401 Unauthorized UDP
22:13:20.011 192.0.2.10:5060 -> 192.0.2.20:5060 REGISTER UDP
22:13:20.017 192.0.2.20:5060 -> 192.0.2.10:5060 200 OK UDP
```

The sample capture spans 16.03 seconds, and the replay took 16.2 seconds.
Without `--replay`, the same run took 0.05 seconds.

**Pitfalls:**

- `--replay` reads a file. It sends nothing onto the network.
- `--cores` refuses it, because the parallel reader does not keep time.

## Read SIP that arrives in TCP segments or IP fragments

**Problem:** A capture full of SIP over TCP shows half the messages.
Or a large INVITE with many codecs and ICE candidates never parses.

sipnab reassembles IP fragments and TCP segments by default. Two limits bound what that costs:

```bash
sipnab -N -I capture.pcap --max-reassembly 500 --reassembly-ttl 15 --report --no-cli-print
```

sipnab drops a message larger than the TCP buffer, rather than growing one into memory.
Raise it for a switch that sends very large bodies:

```bash
sipnab -N -I capture.pcap --max-tcp-buffer 262144 --report --no-cli-print
```

Turn reassembly off when the capture is pure single-packet UDP. Then reassembly is only overhead:

```bash
sipnab -N -I capture.pcap --no-reassembly --report --no-cli-print
```

**What to look for:**

- `--report` counts frames no decoder could read separately from frames that were never captured.
  - A capture that lost the second half of every large INVITE reports differently from one that never saw them.
- sipnab holds an incomplete datagram or half-read stream for `--reassembly-ttl` seconds. Then it sweeps it.
  - On a lossy path, that sweep is where a truncated message goes.
  - Its count is what tells you the path is lossy.

**Pitfalls:**

- `--no-reassembly` is the inverse of segment reassembly.
  - On a TCP or TLS capture, it does not make the run faster in any useful sense.
  - It makes every multi-segment message unparseable.
- A `--snaplen` that cut the frame short is a different problem with the same symptom.
  - Reassembly cannot restore bytes the capture never took ([Measure whether the loss is yours or the network's](recipes-audio.md#measure-whether-the-loss-is-yours-or-the-networks)).

## Read SIP over WebSocket from a WebRTC gateway

**Problem:** A WebRTC leg is invisible.
The browser talks SIP over WebSocket ([RFC 7118](https://www.rfc-editor.org/rfc/rfc7118.html)) to Kamailio, OpenSIPS or Janus.
The capture shows TCP and no calls.

The shipped WebSocket port set is 80, 443, 8080, 8443.

- That is the browser's view of the web, not a deployment's.
- Behind a reverse proxy, sipnab sees whichever port the proxy forwards to:

```bash
sipnab -N -I capture.pcap --ws-portrange 1-65535 --report --no-cli-print
```

Or name the port the gateway actually listens on:

```bash
sipnab -N -I capture.pcap --ws-portrange 5066-5066 --report --no-cli-print
```

sipnab refuses a WebSocket frame whose payload exceeds 64 KiB (65,536 bytes).
It does not reassemble it.

- No SIP message comes close.
- So a frame that large is either not SIP or not well-formed.

**What to look for:**

- sipnab tallies the SIP-over-WebSocket it declined to unwrap, and names the ports it was on.
  - So a run with the default set still tells you where the traffic is.
- A range **replaces** the shipped set, exactly as `--portrange` replaces the default signaling ports.
  - Naming 5066 alone stops unwrapping 443.

**Pitfalls:**

- WSS is TLS. Unwrapping the WebSocket framing needs the TLS decrypted first. Use one of:
  - a keylog ([Decrypt SIP over TLS when you can restart the phone or server — key log file (SSLKEYLOGFILE)](recipes-tls.md#decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server--key-log-file-sslkeylogfile)),
  - a uprobe ([Read TLS with no keys at all](recipes-tls.md#read-tls-with-no-keys-at-all)).
  - `--ws-portrange` alone does nothing for it.
- When the media goes peer to peer, a browser leg carries no RTP that a server-side tap can see.
  - Put the capture where the media is.
  - Or read the relay's account of it ([Find out where a stream's endpoint came from](recipes-audio.md#find-out-where-a-streams-endpoint-came-from)).

## Read SIP carried inside a GTP-U or VXLAN tunnel

**Problem:** On a mobile core or a data-center fabric, the SIP is real and the capture is empty.
Every packet is an outer UDP header with the call inside it.

`--capture-tunnels` takes all traffic on the tunnel ports, so the inner SIP reaches sipnab.
With no value, it covers GTP-U (2152), VXLAN (4789) and GENEVE (6081):

```bash
sudo sipnab -N -d eth0 --capture-tunnels
```

Name the ports yourself for a non-standard deployment. Linux's pre-IANA VXLAN port is one example:

```bash
sudo sipnab -N -d eth0 --capture-tunnels=8472
```

It applies to a file too, where the tunnel is already in the bytes:

```bash
sipnab -N -I capture.pcap --capture-tunnels --report --no-cli-print
```

**What to look for:**

- Without the flag, the auto-generated filter still sees VLAN, QinQ, PPPoE and MPLS-encapsulated SIP.
  - Those cost nothing to add, and are already on.
  - Tunnels are the case that is off.
- The dialogs come out with the **inner** addresses.
  - Those are the ones the SIP layer used, and the ones a routing argument is about.

**Pitfalls:**

- This is not a narrowing filter.
  - BPF cannot walk a GTP-U extension-header chain to reach the inner port.
  - So the only way to cover these is to take everything on the port.
  - On a mobile core, that is the entire user plane.
  - Size `-B` for it ([Keep a long-running capture inside a memory budget](#keep-a-long-running-capture-inside-a-memory-budget)).
- sipnab ignores the flag when you supply your own BPF expression.
  - Your filter is then the whole filter, tunnel ports included or not.

## Configure sipnab from a file instead of a long command line

**Problem:** The capture command has grown to eleven flags, three of them thresholds.
It now lives in four places that disagree.

Print the configuration this invocation would actually use, and exit:

```bash
sipnab -D
```

Point at a file explicitly. A systemd unit should do this, rather than rely on search order:

```bash
sipnab --dump-config --config /etc/sipnab/sipnab.toml
```

Ignore every config file. That is how you prove a behavior comes from the flags, and not from a file you forgot:

```bash
sipnab -D --no-config
```

**What to look for:**

- A flag beats the file.
  - Several knobs carry no built-in flag default.
  - That keeps "not typed" and "typed the default" distinguishable.
  - It also gives the config key something to override.
  - The eight quality thresholds ([Set the quality thresholds to your own network](recipes-audio.md#set-the-quality-thresholds-to-your-own-network)) and `--mcp-max-rows` are among them.
- `-D` is the fastest way to settle "is this host reading the config I think it is".
  - It answers before any capture starts.

**Pitfalls:**

- `-D` dumps the **effective** configuration.
  - That includes values that came from a file you did not name.
  - Add `--no-config` to see the flags alone.
- A config file is per host. The tool set an MCP server registers is usually per client.
  - Set the host default in `[mcp] tools`.
  - Give each client its own list with `--mcp-tools`.
  - That flag replaces the config list rather than adding to it.

## Install shell completions

**Problem:** sipnab has a long flag for nearly everything in these recipes, and you are typing them from memory.

```bash
sipnab --completions bash
```

Write it where your shell looks for it:

```bash
sipnab --completions zsh
```

**What to look for:**

- Accepted shells are `bash`, `elvish`, `fish`, `powershell` and `zsh`.
  - The script goes to stdout. So redirect it: `sipnab --completions bash > /etc/bash_completion.d/sipnab`.
  - From 0.6.4 on, `sipnab completions bash` does the same.
- sipnab generates the completions from the same flag definitions `--help` prints.
  - So they cannot drift from the binary that produced them.

**Pitfalls:**

- Regenerate after an upgrade.
  - A completion file from an older build offers flags the new binary may have renamed.
  - That is the one failure mode a completion has.
- Completions know the flags, not your captures. They do not complete a Call-ID or a filter expression.

## Next

- [Run sipnab as a service](run-as-a-service.md)
- [Recipes for calls that went wrong](recipes-calls.md)
