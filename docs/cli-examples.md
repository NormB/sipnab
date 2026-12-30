# Command-line examples

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use this page when you know what you want to do and need a command to copy. The
first part has short commands for common jobs. The second part takes each option
that answers one question about a capture, and shows what it prints.

In the first part, `capture.pcap` stands for your file and `eth0` for your
network interface. Commands that capture live traffic need `sudo` or
[the right to capture](least-privilege.md#grant-capture-rights-to-the-binary).

The second part reads sample captures from `tests/pcap-samples/`, a directory of
the sipnab source code. Without the source code, download the two samples that
most of the examples read, one with failed calls and one with audio. Then these
examples run as they stand here. A few others read more files of the source code:

```sh
# Run all of these, in order.
mkdir -p tests/pcap-samples
curl -fsSL -o tests/pcap-samples/sip-problem-call.pcap https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap
curl -fsSL -o tests/pcap-samples/sip-rtp-g711.pcap https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap
```

For longer explanations, see [Recipes for common tasks](examples.md). For what
each option does, see the [CLI reference](cli-reference.md).

## Copy a one-line command

- `sipnab -d eth0` — capture on eth0
- `sipnab -I capture.pcap` — read from pcap file
- `sipnab -N --json -I capture.pcap` — non-interactive JSON output
- `sipnab --problems` — show problematic calls
- `sipnab --kill-scanner -d eth0` — detect SIP scanners
- `sipnab --from alice --to bob` — filter by From/To headers
- `sipnab 'host 192.0.2.1 and port 5060'` — capture filter (BPF): frames that do not match are never read
- `sipnab --filter "method == 'INVITE' AND rtp.mos < 3.0"` — advanced filter DSL
- `sipnab -N -I capture.pcap --call-report "abc123@host" --markdown --no-cli-print` — generate detailed report for a call
- `sipnab -d eth0 -H 192.0.2.50:9060` — capture with HEP mirror
- `sipnab -d eth0 --keylog /tmp/sslkeys.log --keylog-watch` — live TLS decryption

## Common recipes

### Debug a failed call

Start by listing every failed call in the pcap. The Call-IDs worth chasing come from this list.

```bash
sipnab -N -I capture.pcap --filter "state == 'Failed'"
```

With one of those Call-IDs in hand, print just that dialog's call flow.

```bash
sipnab -N -I capture.pcap --call-report "abc123@host"
```

- sipnab prints the report alone. Before 0.6.4 every message of the capture came first, unless you gave `--no-cli-print`.
- A Call-ID that is not in the capture ends the run with status `1`. sipnab names up to three similar ones.

When the finding belongs in a ticket, write the same report as Markdown to a file. Do not read it on the terminal.

```bash
sipnab -N -I capture.pcap --call-report "abc123@host" --markdown --no-cli-print > report.md
```

### Monitor live SIP quality

Watch live traffic for calls that are already degraded:

- MOS below 3.0, or
- audio flowing in only one direction.

```bash
sudo sipnab -N -d eth0 --filter "rtp.mos < 3.0 OR one_way == true"
```

Feed the same set of problem calls into a monitoring pipeline as NDJSON. Keep a copy on disk at the same time.

```bash
sudo sipnab -N -d eth0 --problems --json | tee /var/log/sipnab/problems.ndjson
```

Hand each quality drop to an external alerting script rather than reading it yourself.

- `--exec-rate-limit` bounds the invocations per second.
- So one bad trunk cannot fork a process per stream.

```bash
sudo sipnab -d eth0 --on-quality-exec "/usr/local/bin/pagerduty-alert.sh" \
  --quality-threshold 3.0 --exec-rate-limit 5
```

### Measure post-dial delay across calls

Find the calls whose setup took longer than three seconds. The output is NDJSON for whatever consumes it next.

```bash
sipnab -N -I capture.pcap --filter "pdd > 3.0" --json
```

The `--slow-setup` alias asks the same question against the run's own post-dial delay threshold.

- The threshold is 11 seconds, unless `--pdd-threshold` or `[diagnosis] post_dial_delay_secs` moves it.
- So a quick check needs no filter expression at all.

```bash
sipnab -N -I capture.pcap --slow-setup --report
```

### Security monitoring

Detect SIP scanning and append it in fail2ban's format to the log its jail reads.

- `--kill-scanner` is what detects.
- `--fail2ban` only chooses the format, so leaving it out leaves the log empty.

Every example below passes `-N`:

- `-N` runs the detectors and writes `--fail2ban` lines. The fail2ban output
  needs `-N`.
- The interactive TUI (the default when you leave `-N` off) runs the same
  detectors and shows their findings, but never sends a response to a
  scanner.
- `--cores N` refuses the detection flags with exit 2: the parallel reader
  runs no detectors. sipnab refuses `--stir-shaken` with them. Drop `--cores` to detect.

```bash
sudo sipnab -N -d eth0 --kill-scanner --fail2ban >> /var/log/sipnab/scanners.log
```

Before that log reaches a jail, run the same detectors over a capture of an ordinary hour. Read the list of addresses they would ban.

- On a carrier trunk it routinely names your own SBCs.
- The reason: the enumeration signature and a busy hunt group look alike.

```bash
sipnab -N -I capture.pcap --kill-scanner --fail2ban \
  | grep -oE 'src=[^ ]+' | sort | uniq -c | sort -rn
```

Audit a capture for digest credentials that went out where anyone could read them.

```bash
sipnab -N -I capture.pcap --digest-leak
```

Run the whole sweep at once: scanners, fraud heuristics, and registration floods. Alerts go to both syslog and structured JSON.

```bash
sudo sipnab -N -d eth0 --kill-scanner --fraud-detect --reg-flood \
  --alert syslog --alert json --syslog
```

### Export for Wireshark analysis

Print a display filter to paste into Wireshark after opening the capture.

```bash
sipnab -N -I capture.pcap --wireshark
```

Or print a `tshark` command that applies a display filter to the capture. Use this when the next step is a shell pipeline rather than the Wireshark GUI.

```bash
sipnab -N -I capture.pcap --tshark-filter 'sip.from.user == "1001"'
```

After the per-message lines it prints the command to run:

```text
tshark -r 'capture.pcap' -Y 'sip.from.user == "1001"' -V
```

### Export call audio as WAV

Audio export is a TUI workflow. See [Keybindings](keybindings.md#rtp-streams).

The law regulates capturing or recording calls: see
[Laws on capturing and recording calls](recording-law.md). A run that uses
the terminal UI on a capture that holds audio prints [the recording-law notice](cli-reference.md#the-recording-law-notice).

### Pipe through jq for custom analysis

Count failures by response code. The dominant one is then obvious.

```bash
sipnab -N -I capture.pcap --filter "state == 'Failed'" --json \
  | jq -r 'select(.is_request == false) | .status_code' \
  | sort | uniq -c | sort -rn
```

List every distinct User-Agent the capture saw. This finds the odd endpoint out.

```bash
sipnab -N -I capture.pcap --json \
  | jq -r '.ua // empty' | sort -u
```

### Bound, split, and multi-interface captures

Stop after a fixed packet count and summarize the capture.

```bash
sipnab -N -d eth0 -n 1000 --report
```

Roll to a new pcapng every 50 MiB. Then a long capture does not become one file too large to open.

```bash
sipnab -d eth0 -O /var/captures/sip.pcapng --pcapng --split filesize:50
```

Keep only the newest four of those files. Then a long capture fits a fixed amount of disk.

- `--split-keep` **deletes** the older files as rotation creates new ones.
- It deletes only the files this run wrote.
- It needs `--split`. Without it nothing rotates, and sipnab refuses the run with exit 2.

```bash
sipnab -d eth0 -O /var/captures/sip.pcapng --pcapng --split filesize:50 --split-keep 4
```

Stop the capture after 200 MiB of output in all. `--autostop filesize` counts every split file together, the files `--split-keep` deleted included, so this run writes four 50 MiB files and stops:

```bash
sipnab -N -d eth0 -O /var/captures/sip.pcapng --pcapng --split filesize:50 --autostop filesize:200
```

- Verify: the run ends by itself, and `ls -l /var/captures` shows `sip.pcapng` and `sip_00001.pcapng` to `sip_00003.pcapng`, about 200 MiB together.
- Troubleshoot: before 0.5.264, `--autostop filesize` read only the size of the open file, which each rotation starts again, so with a `--split` smaller than the limit the run never stopped. Upgrade, or stop that run with `--duration` or Ctrl-C.
- In the TUI (no `-N`), the limit stops the capture and closes `-O` the same way. The status line shows `Autostop: filesize limit reached (200 MiB)`, and the session stays open on the calls captured so far. Releases up to 0.5.285 ignored `--autostop` in the TUI and wrote on past the limit.
- `--autostop duration:N` ends the run N seconds after it started, also when no packet arrives: sipnab checks the limit at least every 100 ms. Releases up to 0.5.285 checked it only when a packet arrived, so on an idle link the run went on past N until the next packet.

Stop the capture while 2 GiB are still free under `/var/captures`. The run closes its files and exits `4`:

```bash
sipnab -N -d eth0 -O /var/captures/sip.pcapng --pcapng --split filesize:50 --min-free-disk 2G
```

Follow a capture with another program as it grows. `--packet-buffered` puts each packet in the file as it arrives:

```bash
sipnab -N -d eth0 -O /var/captures/sip.pcap --packet-buffered
```

Pipe the packets to another program as they arrive:

```bash
sipnab -N -d eth0 -O /dev/stdout --packet-buffered --no-cli-print | tcpdump -n -r -
```

Turn the free-disk check off, the 1 GiB warning included, for a run on a disk that always has less than 1 GiB free:

```bash
sipnab -N -d eth0 -O /var/captures/sip.pcapng --min-free-disk 0
```

**The drop user creates the output files.** Run as root, sipnab does this:

- It opens the capture device.
- It drops privileges to `nobody` (or the `--user` you name) before it creates the `-O` file.
- It creates every `--split` file later still.
- Right after the drop, before it reads the first packet, it checks that the drop user can create these:
  - the `-O` file,
  - `--export-vcon-dir`,
  - `--vcon-out`,
  - `--redact-map`.

So a directory only root may write ends the run at startup with exit code `1`. One example is a directory made with a plain `sudo mkdir`:

```text
Failed to create output file '/var/captures/sip.pcapng': Permission denied (os error 13). sipnab dropped privileges to user 'nobody' before opening output; make the directory writable by that user (e.g. install -d -o nobody <dir>), pass --user <name> for a user that can write there, or --no-priv-drop.
```

There are three fixes:

- Give the directory to the drop user with `sudo install -d -o nobody /var/captures`.
- Pass `--user` naming an account that can already write it.
- Keep root for the whole run with `--no-priv-drop`.

> **`--split-keep` deletes capture files.** sipnab deletes nothing unless you
> pass the flag. It deletes nothing at `--split-keep 0`. The reason: a capture
> is very often the only copy of the evidence.
>
> - sipnab deletes only the files the running process created and named.
> - It never lists the directory. So a file left beside them stays where it is:
>   - a file from an earlier run, from another tool, or from you,
>   - however closely its name resembles a rotation.
>
> A run that dies mid-capture leaves behind whatever it had not yet deleted.
>
> - The next run starts its own list and never adopts those files.
> - sipnab names each file it deletes in the log.
> - It counts them in the closing summary.

Capture across every interface at once. Timestamp each message relative to the one before it.

- On Linux the `any` pseudo-device is what makes this every interface.
- `--multi-device` is for naming a specific list, as below.

```bash
sipnab -d any --delta-time
```

Capture on two named interfaces instead, one libpcap handle each.

```bash
sipnab -d eth0,eth1 --multi-device --delta-time
```

> **Tip:** Every output flag (`--json`, `--report`, `--fail2ban`, etc.) needs `-N`, unless `--call-report` or `--export-vcon` is also given. Think of `-N` as "non-interactive mode". It disables the TUI and writes to stdout instead.

## Questions about a capture

Each option in this part answers one question after sipnab has read the capture,
then exits. `--no-cli-print` leaves out the SIP messages, and `--quiet` leaves out
the summary at the end. Each section also shows the answer as JSON, and names the
REST route and the MCP tool that give the same answer.

### Call volume over time

Count the calls that opened in each five-second interval:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --timeline=5 --no-cli-print --quiet
```

```text
Call volume: 3 buckets of 5 s, 5 dialogs
Start                      Dialogs
----------------------------------
2023-11-14T22:13:20+00:00  2
2023-11-14T22:13:25+00:00  2
2023-11-14T22:13:30+00:00  1
```

Give the width after `=`. A bare `--timeline` uses 60-second intervals. An
interval with no call in it shows a count of zero, so a gap in traffic shows
as a row of zeros.

One histogram holds at most 100,000 intervals. When the calls span more
intervals of the width than that, sipnab prints no histogram, writes on stderr
how many intervals the span needs and a width that fits, and exits 1. Run it
again with that width or a wider one.

Count only the failed calls:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --timeline=5 --no-cli-print --quiet --filter 'state == Failed'
```

```text
Call volume: 3 buckets of 5 s, 4 dialogs
Start                      Dialogs
----------------------------------
2023-11-14T22:13:20+00:00  1
2023-11-14T22:13:25+00:00  2
2023-11-14T22:13:30+00:00  1
```

Read the answer as JSON. `capture_identity` names the run that produced it,
so it differs from run to run. `jq` drops it here:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --timeline --json --no-cli-print --quiet | jq -c 'del(.capture_identity)'
```

```json
{"schema_version":1,"buckets":[{"start":"2023-11-14T22:13:00+00:00","bucket_seconds":60,"dialogs":5}],"returned":1,"bucket_seconds":60}
```

The REST route `GET /v1/timeline?bucket_seconds=60` and the MCP tool
`timeline` answer the same question about a loaded capture.

### Dialogs by one dimension

Count the calls in a capture by their state:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --count-by state --no-cli-print --quiet
```

```text
Dialogs by state: 2 values, 5 dialogs
Value      Dialogs
------------------
Failed     4
Completed  1
```

The values are largest first, and values with the same count are in
alphabetical order. A dialog with no value for the dimension counts under
`(none)`.

Keep only the first values with `--top`. The last line sums the rest:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --count-by response_code --top 2 --no-cli-print --quiet
```

```text
Dialogs by response_code: 5 values, 5 dialogs
Value  Dialogs
--------------
200    1
404    1
Other: 3 dialogs in 3 values past --top 2
```

Count one dimension at a time. To count a subset of the calls, narrow the run
with `--filter` instead of adding a second dimension. Count who the failed calls
were for, keeping three:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --count-by to.user --filter 'state == Failed' --top 3 --no-cli-print --quiet
```

```text
Dialogs by to.user: 4 values, 4 dialogs
Value  Dialogs
--------------
dave   1
frank  1
heidi  1
Other: 1 dialog in 1 value past --top 3
```

Read the answer as JSON. `jq` drops `capture_identity`, which names the run:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --count-by state --json --no-cli-print --quiet | jq -c 'del(.capture_identity)'
```

```json
{"schema_version":1,"group_by":"state","buckets":[{"value":"Failed","count":4},{"value":"Completed","count":1}],"other_count":0,"distinct_values":2,"total_matched":5}
```

The REST route `GET /v1/aggregate?by=state` and the MCP tool
`aggregate_dialogs` answer the same question about a loaded capture.

### Carrier metrics by one dimension

Print the answer-seizure ratio (ASR), network effectiveness ratio (NER),
average call duration (ACD), post-dial delay (PDD), the tenth-percentile MOS and
the retransmit rate for each call state:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --rates-by state --no-cli-print --quiet
```

```text
Carrier metrics by state: 2 values, 5 dialogs
Value      Dialogs  asr  ner  acd   pdd_p50  pdd_p95  mos_p10  retransmit_rate
------------------------------------------------------------------------------
Failed     4        0    50   -     -        -        -        0
Completed  1        100  100  17.9  850      850      -        0
Units: asr percent, ner percent, acd seconds, pdd_p50 milliseconds, pdd_p95 milliseconds, mos_p10 mos, retransmit_rate retransmissions per dialog
-: the group's population could not support the figure; --json names why in not_grounded
```

- `asr` and `ner` are percentages of the INVITEs that reached a final
  response. NER also credits the outcomes the far end decided, such as busy
  and decline, so it can be higher than ASR.
- `acd` is the mean conversation time of the calls answered and torn down
  inside the capture.
- `-` means the group holds no call to compute the figure from. Here the far
  end answered none of the failed calls, so that group has no ACD.

`--rates-by` takes every `--count-by` dimension, plus `to_domain`, `hour` and
`next_hop`. `--top` keeps the largest groups and sums the rest:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --rates-by response_code --top 2 --no-cli-print --quiet
```

```text
Carrier metrics by response_code: 5 values, 5 dialogs
Value  Dialogs  asr  ner  acd   pdd_p50  pdd_p95  mos_p10  retransmit_rate
--------------------------------------------------------------------------
200    1        100  100  17.9  850      850      -        0
404    1        0    0    -     -        -        -        0
Other: 3 dialogs in 3 values past --top 2
Units: asr percent, ner percent, acd seconds, pdd_p50 milliseconds, pdd_p95 milliseconds, mos_p10 mos, retransmit_rate retransmissions per dialog
-: the group's population could not support the figure; --json names why in not_grounded
```

Under `--json`, each group carries its population, and `not_grounded` says why
each `null` figure is missing:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --rates-by state --json --no-cli-print --quiet | jq -c '.groups[] | {value, asr: .metrics.asr, ner: .metrics.ner, acd_why: .not_grounded.acd}'
```

```json
{"value":"Failed","asr":0.0,"ner":50.0,"acd_why":"no call in this group was both answered and torn down inside the capture, so no conversation was timed"}
{"value":"Completed","asr":100.0,"ner":100.0,"acd_why":null}
```

The REST route `GET /v1/dialogs/rates?by=state` and the MCP tool
`group_dialogs` answer the same question about a loaded capture.

### The busiest talkers

Rank the addresses that sent the most dialogs, keeping three:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --talkers ip --top 3 --no-cli-print --quiet
```

```text
Talkers by ip: 10 talkers, 5 dialogs
Talker      Dialogs  Messages  INVITEs  Answered  Failed  Share%
----------------------------------------------------------------
192.0.2.20  1        4         1        1         0       20
192.0.2.10  1        3         1        1         0       20
192.0.2.30  1        2         1        0         1       20
Other: 7 talkers past --top 3
```

Among talkers with the same number of dialogs, the one with more messages comes
first, then the lower key.
`Share%` is the share of the counted dialogs each talker took part in. A
dialog counts for every participant, so the shares can add up to more than
100.

Rank the dialed numbers by their first five digits:

```sh
sipnab -I tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap --talkers prefix --prefix-digits 5 --no-cli-print --quiet
```

```text
Talkers by prefix: 2 talkers, 5 dialogs
Talker  Dialogs  Messages  INVITEs  Answered  Failed  Share%
------------------------------------------------------------
10009   3        10        0        0         0       60
10008   2        17        1        1         0       40
```

`prefix` uses four digits when `--prefix-digits` is not given. Four digits put
both numbers under one prefix:

```sh
sipnab -I tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap --talkers prefix --prefix-digits 4 --no-cli-print --quiet
```

```text
Talkers by prefix: 1 talker, 5 dialogs
Talker  Dialogs  Messages  INVITEs  Answered  Failed  Share%
------------------------------------------------------------
1000    5        27        1        1         0       100
```

Rank the software by its `User-Agent` or `Server` banner:

```sh
sipnab -I tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap --talkers ua --no-cli-print --quiet
```

```text
Talkers by ua: 2 talkers, 5 dialogs
Talker                            Dialogs  Messages  INVITEs  Answered  Failed  Share%
--------------------------------------------------------------------------------------
X-Lite 4 release 4.0 stamp 58832  4        9         1        1         0       80
Asterisk PBX 1.6.0.6              2        4         1        1         0       40
```

The REST route `GET /v1/talkers?by=ip` and the MCP tool `top_talkers` answer
the same question about a loaded capture.

### Every leg of one call

A call through a B2BUA, an SBC or a PBX is several dialogs, one per hop. Name
one of them to see the others as a tree:

```sh
sipnab -I tests/pcap-samples/b2bua-asterisk.pcapng --call-tree b2bua-caller-synth@203.0.113.1 --no-cli-print --quiet
```

```text
Call tree from b2bua-caller-synth@203.0.113.1: 2 legs, depth 1, 28 messages, 1 timing guess
Leg                                   Strategy          Method  Score  Match  Followed  TH
------------------------------------------------------------------------------------------
b2bua-caller-synth@203.0.113.1        root              -       -      -      yes       -
  b2bua-leg-synth@203.0.113.101:5060  timing_heuristic  timing  50     guess  no        -
```

- Each hop indents the leg two more spaces.
- `Match` is `identifier` when the legs share an identifier (a header named
  in `[sip] xcid_headers`, `Session-ID`, the SDP origin, P-Charging-Vector or
  a Via branch, or a topology-hidden Call-ID that decodes to the other leg's
  or that OpenSIPS named in an `E_SIPNAB_TH_MAP` event), and `guess` when
  only their timing ties them. [Follow one call across its legs](follow-a-call.md)
  shows how to get an identifier match.
- `Method` says how sipnab made the link: `decoded` (an OpenSIPS
  topology-hiding Call-ID, decoded with the configured secret; see
  [Calls through topology hiding](opensips-sipnab.md#calls-through-topology-hiding)),
  `mapping` (an OpenSIPS `E_SIPNAB_TH_MAP` event named both legs),
  `header` (a SIP header both legs carry: one named in `[sip] xcid_headers`,
  `Session-ID`, `P-Charging-Vector` or a Via branch), `sdp` (the SDP
  origin) or `timing` (the guess).
- `Followed` is `no` on a guess: sipnab lists the leg but does not look for
  that leg's own matches, so one wrong guess does not pull in unrelated calls.
- `TH` is the leg's own OpenSIPS topology-hiding status, `-` for a leg that
  is not hidden: `decoded`, `no_secret`, `undecodable`, `unmatched`, `mapped`
  or `conflict`. To see the mappings behind `mapped` and `conflict`, use
  `--th-mappings`.

The Call-ID must match exactly, and `--report` lists the ones the run holds. Under
`--json`, each leg names its parent and depth:

```sh
sipnab -I tests/pcap-samples/b2bua-asterisk.pcapng --call-tree b2bua-caller-synth@203.0.113.1 --json --no-cli-print --quiet | jq -c '.legs[] | {call_id, depth, strategy, followed}'
```

```json
{"call_id":"b2bua-caller-synth@203.0.113.1","depth":0,"strategy":null,"followed":true}
{"call_id":"b2bua-leg-synth@203.0.113.101:5060","depth":1,"strategy":"timing_heuristic","followed":false}
```

The REST route `GET /v1/dialogs/{call_id}/tree` and the MCP tool
`get_call_tree` walk the same tree.

### The other legs of one call

List the calls sipnab ties to one call, and how:

```sh
sipnab -I tests/fixtures/th-callid/opensips-4.0-default.pcap --correlate 1-th-call@example.com --no-cli-print --quiet
```

```text
Legs correlated with 1-th-call@example.com: 5 legs
Leg                                 Strategy          Method  Score  Match       Gap ms  TH
--------------------------------------------------------------------------------------------------
DLGCH_fl0RBn4qMT8jMAAWMiQgPypeBgE+  sdp_origin        sdp     90     identifier  -       no_secret
2-th-call@example.com               timing_heuristic  timing  50     guess       999     -
DLGCH_fV0RBn4qMT8jMAAWMiQgPypeBgE+  timing_heuristic  timing  50     guess       1000    no_secret
3-th-call@example.com               timing_heuristic  timing  50     guess       1999    -
DLGCH_fF0RBn4qMT8jMAAWMiQgPypeBgE+  timing_heuristic  timing  50     guess       2000    no_secret
```

OpenSIPS passed the call's SDP through to the callee leg, so the two legs carry
one SDP origin, an identifier, and the score is high. An SDP origin counts only
while both legs were open, and only when no two calls in the capture used it on
one hop at once, because SIPp and some endpoints reuse one origin across calls
([When an SDP origin counts](follow-a-call.md#when-an-sdp-origin-counts)). The
other rows are the capture's two later calls, tied by timing alone.

When no identifier ties two legs and only their timing does, the match is a
guess, `Gap ms` shows how far apart the two calls began, and the answer says
so:

```sh
sipnab -I tests/pcap-samples/b2bua-asterisk.pcapng --correlate b2bua-caller-synth@203.0.113.1 --no-cli-print --quiet
```

```text
Legs correlated with b2bua-caller-synth@203.0.113.1: 1 leg
Leg                                 Strategy          Method  Score  Match  Gap ms  TH
--------------------------------------------------------------------------------------
b2bua-leg-synth@203.0.113.101:5060  timing_heuristic  timing  50     guess  3       -
Every leg here is a timing guess: no identifier ties it to this call.
```

A call that no other leg ties to prints no rows and exits 0. A Call-ID the run
did not track exits 1. `--call-tree` follows these matches leg by leg. The
REST route `GET /v1/dialogs/{call_id}/correlated` and the MCP tool
`find_correlated` answer for one leg as this flag does.

### Two calls side by side

Compare a call that failed with another, to see what they have in common:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --compare-dialogs busy-3a2b1c@192.0.2.30 unavail-4e5f60@192.0.2.50 --no-cli-print --quiet
```

```text
Comparing busy-3a2b1c@192.0.2.30 (A) with unavail-4e5f60@192.0.2.50 (B): 1 field differs
Field              A           B           Differs
--------------------------------------------------
state              Failed      Failed      
final_status_code  486         503         differs
msg_count          4           4           
methods            ACK,INVITE  ACK,INVITE  
Hints for A: Call failed: 486 Busy Here.
Hints for B: Call failed: 503 Service Unavailable.
```

Give the two Call-IDs after the flag, each matched exactly. sipnab compares the
four fields in the table, and `differs` marks the ones that are not the same.
It lists the hints for each call without comparing them.

Under `--json`, `differences` names the fields that differ:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --compare-dialogs completed-9f8e7d@192.0.2.10 busy-3a2b1c@192.0.2.30 --json --no-cli-print --quiet | jq -c '{differences, a: .a.final_status_code, b: .b.final_status_code}'
```

```json
{"differences":["state","final_status_code","msg_count","methods"],"a":200,"b":486}
```

The REST route `GET /v1/dialogs/compare`, given the two Call-IDs as `a` and `b`,
and the MCP tool `compare_dialogs` compare the same fields.

### Everything one endpoint did

Name an address to see what it did in the capture, keeping its three most
recent dialogs:

```sh
sipnab -I tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap --endpoint-ip 192.168.10.2 --top 3 --no-cli-print --quiet
```

```text
Endpoint ip 192.168.10.2: 5 dialogs
Dialogs by method: INVITE 1, OPTIONS 1, REGISTER 1, SUBSCRIBE 2
Dialogs by state: Completed 2, Registered 1, Terminated 2
Messages: 14 sent, 13 received
Calls: 1 INVITE, 1 with a final response, 0 failed (0%); final responses: 200 x1
Registration: 1 dialog, 1 succeeded, 0 failed, 0 authentication loops
Banners: User-Agent Asterisk PBX 1.6.0.6 (4)
Signaling stack: chan_sip, 2 of 3 observations agree, from 4 requests
Media: 1 stream (0 orphaned), 2 packets, 0 lost, max jitter 0.03 ms, codecs PCMU
Most recent dialogs (3 of 5):
Call-ID                                       Method     State       Final  Started
------------------------------------------------------------------------------------------------------------
ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E.  INVITE     Completed   200    2010-09-27T07:12:58.755873+00:00
MDA3MzcwMWQxNmNhNTBmMTZiNGNkY2JjYjZkNzViZTM.  SUBSCRIBE  Terminated  404    2010-09-27T07:12:50.010873+00:00
OGY5ZTk4MzFkYzZhM2FlYjNjNTA3ZTM2ZWY0YzI1ODA.  SUBSCRIBE  Terminated  404    2010-09-27T07:12:50.003249+00:00
```

- `Messages` counts what the address sent and what other hosts sent to it.
- `Banners` are the `User-Agent` and `Server` values it sent.
- `Signaling stack` names the SIP library its requests look built by, and how
  many of three observations (the Via branch, the From tag and the Call-ID)
  agree.
- The counts cover every dialog the address took part in. `--filter` does not
  narrow them, and `--top` bounds only the list of recent dialogs.

Name a SIP user instead, matched against the user part of each dialog's From
and To:

```sh
sipnab -I tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap --endpoint-user 10009 --top 2 --no-cli-print --quiet
```

```text
Endpoint user 10009: 5 dialogs
Dialogs by method: INVITE 1, OPTIONS 1, REGISTER 1, SUBSCRIBE 2
Dialogs by state: Completed 2, Registered 1, Terminated 2
Calls: 1 INVITE, 1 with a final response, 0 failed (0%); final responses: 200 x1
Registration: 1 dialog, 1 succeeded, 0 failed, 0 authentication loops
Banners: none
Signaling stack: not inferred
Media: 3 streams (0 orphaned), 997 packets, 370 lost, max jitter 0.56 ms, codecs PCMU
Most recent dialogs (2 of 5):
Call-ID                                       Method     State       Final  Started
------------------------------------------------------------------------------------------------------------
ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E.  INVITE     Completed   200    2010-09-27T07:12:58.755873+00:00
MDA3MzcwMWQxNmNhNTBmMTZiNGNkY2JjYjZkNzViZTM.  SUBSCRIBE  Terminated  404    2010-09-27T07:12:50.010873+00:00
```

A user has no message counts, because messages belong to an address. Under
`--json`, the answer has the fields `GET /v1/endpoints` returns:

```sh
sipnab -I tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap --endpoint-ip 192.168.10.2 --json --no-cli-print --quiet | jq -c '{dialogs, messages_sent, messages_received, calls: .calls.invites}'
```

```json
{"dialogs":5,"messages_sent":14,"messages_received":13,"calls":1}
```

```sh
sipnab -I tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap --endpoint-user 10009 --json --no-cli-print --quiet | jq -c '{dialogs, by_method, codecs: .streams.codecs}'
```

```json
{"dialogs":5,"by_method":{"INVITE":1,"OPTIONS":1,"REGISTER":1,"SUBSCRIBE":2},"codecs":["PCMU"]}
```

The REST route `GET /v1/endpoints`, given `ip` or `user`, and the MCP tool
`describe_endpoint` describe the same endpoint.

### One call's ladder as a Mermaid diagram

Draw the messages of one call for a ticket, a wiki or a Markdown page:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --export-mermaid unavail-4e5f60@192.0.2.50 --quiet
```

```text
sequenceDiagram
    autonumber
    participant p0 as 192.0.2.50:5060
    participant p1 as 192.0.2.60:5060

    p0->>p1: INVITE (SDP)
    Note right of p1: +0.000s
    p1-->>p0: 100 Trying
    Note right of p0: +0.004s
    p1-->>p0: 503 Service Unavailable
    Note right of p0: +1.800s
    p0->>p1: ACK
    Note right of p1: +1.810s
```

- Each note gives the time since the first message. The post-dial delay, an SDP
  change and a retransmission stand there too.
- A diagram stops at 200 messages and says so in its last note.
- `--markdown` puts the source in a `mermaid` block, which a Markdown viewer
  draws.

With `all` and a directory, every call the filter selects gets a file:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --export-mermaid all --export-mermaid-dir diagrams --problems --quiet
```

- The file name is the Call-ID with every character other than a letter, a
  digit, `-`, `_` or `.` written as `_`, and `.mmd`.
- When two Call-IDs give one name, the second file gets a number: `a_b.mmd`,
  then `a_b-2.mmd`.
- sipnab never replaces an existing file: the run stops there and exits 1.

One call goes to a file in the same way:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --export-mermaid unavail-4e5f60@192.0.2.50 --export-mermaid-dir ticket --quiet
```

`GET /v1/dialogs/{call_id}/report?format=mermaid` and the MCP tool
`render_ladder` with `format: "mermaid"` draw the same diagram.

### One call's audio as a WAV file

Write the decoded audio of one call to a file:

```sh
sipnab -I tests/pcap-samples/sip-rtp-g711.pcap --export-audio 1-1966@10.0.2.20 --no-cli-print --quiet
```

```text
Exported 8.5s of mu-law audio (425 frames, PCMU/8000Hz) to 1-1966_10.0.2.20.wav — PARTIAL: media in only ONE direction reached this capture; no stream going the other way was observed. That may be a one-way call, or a capture point that only sees one leg -- this file cannot tell you which.
```

- The file is in the current directory, named after the Call-ID with every
  character other than a letter, a digit, `-`, `_` or `.` replaced by `_`.
- One stream makes a mono file and two make a stereo one.
- The summary says when the file holds less than the call. Here the capture
  saw the audio in one direction only, so the summary says `PARTIAL`. The
  file carries the same note inside it.
- sipnab does not keep audio unless asked. `--export-audio` asks, for this run,
  as `--retain-audio` does.
- The law regulates recording call audio: see
  [Laws on capturing and recording calls](recording-law.md). A run with
  `--export-audio` prints
  [the recording-law notice](cli-reference.md#the-recording-law-notice).

Name the file with `--export-audio-out`:

```sh
sipnab -I tests/pcap-samples/sip-rtp-g711.pcap --export-audio 1-1966@10.0.2.20 --export-audio-out call.wav --no-cli-print --quiet
```

```text
Exported 8.5s of mu-law audio (425 frames, PCMU/8000Hz) to call.wav — PARTIAL: media in only ONE direction reached this capture; no stream going the other way was observed. That may be a one-way call, or a capture point that only sees one leg -- this file cannot tell you which.
```

sipnab never replaces an existing file: if the file is there, the run exits 1
and leaves it as it was. Under `--json`, the answer names the file and what it
holds:

```sh
sipnab -I tests/pcap-samples/sip-rtp-g711.pcap --export-audio 1-1966@10.0.2.20 --export-audio-out call.wav --json --no-cli-print --quiet
```

```json
{"schema_version":1,"path":"call.wav","summary":"Exported 8.5s of mu-law audio (425 frames, PCMU/8000Hz) to call.wav — PARTIAL: media in only ONE direction reached this capture; no stream going the other way was observed. That may be a one-way call, or a capture point that only sees one leg -- this file cannot tell you which.","partial":true,"dialog_seen":true,"duration_secs":8.5,"sample_rate":8000,"channels":1,"bytes":136514}
```

`partial` and `dialog_seen` are the two facts the REST route
`GET /v1/dialogs/{call_id}/audio` sends as headers beside the same WAV bytes.
The MCP tool `export_audio` writes the same file into its file root.

### One stream of a call as a WAV file

`--export-audio-ssrc` writes one RTP stream of the call alone, in mono.
`--export-audio-src`, `--export-audio-dst` and `--export-audio-session` pick
among streams that share the SSRC. The how-to is
[Listen to one stream of a call](call-quality.md#listen-to-one-stream-of-a-call).

The law regulates capturing or recording calls: see
[Laws on capturing and recording calls](recording-law.md). A run that uses
`--export-audio` prints [the recording-law notice](cli-reference.md#the-recording-law-notice).

**Examples**

The stream by its SSRC and sender's socket:

```sh
sipnab -I tests/pcap-samples/sip-rtp-g711.pcap --export-audio 1-1966@10.0.2.20 --export-audio-ssrc 0x343DA99B --export-audio-src 10.0.2.15:27942 --export-audio-out stream.wav --no-cli-print --quiet
```

```text
Exported 8.5s of mu-law audio (425 frames, PCMU/8000Hz) to stream.wav — PARTIAL: media in only ONE direction reached this capture; no stream going the other way was observed. That may be a one-way call, or a capture point that only sees one leg -- this file cannot tell you which.
```

The stream by its SSRC, receiver's socket and session, as JSON:

```sh
sipnab -I tests/pcap-samples/sip-rtp-g711.pcap --export-audio 1-1966@10.0.2.20 --export-audio-ssrc 0x343DA99B --export-audio-dst 10.0.2.20:6000 --export-audio-session 0 --export-audio-out stream2.wav --json --no-cli-print --quiet
```

```json
{"schema_version":1,"path":"stream2.wav","summary":"Exported 8.5s of mu-law audio (425 frames, PCMU/8000Hz) to stream2.wav — PARTIAL: media in only ONE direction reached this capture; no stream going the other way was observed. That may be a one-way call, or a capture point that only sees one leg -- this file cannot tell you which.","partial":true,"dialog_seen":true,"duration_secs":8.5,"sample_rate":8000,"channels":1,"bytes":136514}
```

A sender's socket no stream of the call has exits 1 and lists the call's
streams:

```sh
sipnab -I tests/pcap-samples/sip-rtp-g711.pcap --export-audio 1-1966@10.0.2.20 --export-audio-ssrc 0x343DA99B --export-audio-src 10.0.2.15:9 --no-cli-print --quiet
```

```text
--export-audio: no stream of call '1-1966@10.0.2.20' matches ssrc 0x343DA99B, src 10.0.2.15:9; its streams: 0x343DA99B 10.0.2.15:27942 -> 10.0.2.20:6000 session 0
```

A session no stream has exits 1 the same way:

```sh
sipnab -I tests/pcap-samples/sip-rtp-g711.pcap --export-audio 1-1966@10.0.2.20 --export-audio-ssrc 0x343DA99B --export-audio-session 1 --no-cli-print --quiet
```

```text
--export-audio: no stream of call '1-1966@10.0.2.20' matches ssrc 0x343DA99B, session 1; its streams: 0x343DA99B 10.0.2.15:27942 -> 10.0.2.20:6000 session 0
```

`--export-audio-dst` without `--export-audio-ssrc` exits 1:

```sh
sipnab -I tests/pcap-samples/sip-rtp-g711.pcap --export-audio 1-1966@10.0.2.20 --export-audio-dst 10.0.2.20:6000 --no-cli-print --quiet
```

```text
--export-audio: --export-audio-ssrc: dst only narrows the stream an ssrc names: give the ssrc too
```

The capture holds one direction of this call, so its one stream is still
marked `PARTIAL`. In a call captured both ways, one stream's file carries no
such note.

### Check a vCon file against the schema

Check a vCon container by the rules of the version its `vcon` member names:
`0.4.0` by the draft-ietf-vcon-vcon-core-04 schema sipnab ships, `0.5.0` by
the draft-ietf-vcon-vcon-core-05 one.
[Which draft checks a container](vcon.md#which-draft-checks-a-container)
has the rule for a container that names neither.

```sh
sipnab --vcon-validate tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json
```

```text
tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json: valid as vCon 0.4.0 (draft-ietf-vcon-vcon-core-04)
```

`--vcon-validate` reads the file and exits. It needs no capture, so give no
`-I`. For a signed or encrypted container, sipnab checks the unsigned vCon
inside.

The exit status is the verdict, so a CI step can stop on a container that does
not conform:

- `0`: the container is valid.
- `3`: the container is invalid. sipnab prints one row per finding: the JSON
  Pointer to the value, the schema keyword that refused it, and why.
- `1`: sipnab could not check it: the file is missing, it is not JSON, it is
  JSON but not an object, or a `critical` extension forbids reading it.

Under `--json`, the answer is the one `POST /v1/vcon/validate` returns:

```sh
sipnab --vcon-validate tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json --json
```

```json
{"schema_version":3,"verdict":"valid","syntax":"0.4.0","draft":"draft-ietf-vcon-vcon-core-04","schema_id":"https://ietf.org/vcon/schemas/unsigned-vcon.json","schema_path":"tests/schemas/vcon.schema.json","errors":[],"notes":[]}
```

The MCP tool `validate_vcon` runs the same check on a container an agent
passes it.

### Compare two captures

Hold one capture against another, such as today's against yesterday's, and see
what moved:

```sh
sipnab --compare-captures tests/pcap-samples/sip-problem-call.pcap tests/pcap-samples/sip-rtp-g711.pcap
```

```text
A: tests/pcap-samples/sip-problem-call.pcap, 23 packets, 5 dialogs, 0 streams
B: tests/pcap-samples/sip-rtp-g711.pcap, 852 packets, 2 dialogs, 2 streams

By state:
Value      A  B  Change
-----------------------
Failed     4  0  -4
InCall     0  1  +1
Completed  1  1  0

By response_code:
Value  A  B  Change
-------------------
200    1  2  +1
404    1  0  -1
486    1  0  -1
503    1  0  -1
603    1  0  -1

'tests/pcap-samples/sip-problem-call.pcap' (5 dialogs) is the baseline; 'tests/pcap-samples/sip-rtp-g711.pcap' (2 dialogs) is held against it, so delta is b minus a.
```

- The first file, A, is the baseline. `Change` is B minus A, so a negative
  change means the value became rarer.
- Each dimension lists the values that moved most first.
- sipnab reads both files and exits. It needs no capture, so give no `-I`.

Choose the dimensions with `--compare-dimensions`, and keep fewer values with
`--top`. An `(other)` row sums the values past the cut:

```sh
sipnab --compare-captures tests/pcap-samples/sip-problem-call.pcap tests/pcap-samples/sip-rtp-g711.pcap --compare-dimensions method,ua --top 1
```

```text
A: tests/pcap-samples/sip-problem-call.pcap, 23 packets, 5 dialogs, 0 streams
B: tests/pcap-samples/sip-rtp-g711.pcap, 852 packets, 2 dialogs, 2 streams

By method:
Value   A  B  Change
--------------------
INVITE  5  2  -3

By ua:
Value    A  B  Change
---------------------
(none)   5  0  -5
(other)  0  2  +2

'tests/pcap-samples/sip-problem-call.pcap' (5 dialogs) is the baseline; 'tests/pcap-samples/sip-rtp-g711.pcap' (2 dialogs) is held against it, so delta is b minus a.
```

`(none)` counts the dialogs with no value for the dimension. Here no call in A
carried a `User-Agent`. Compare the codecs the two captures carried:

```sh
sipnab --compare-captures tests/pcap-samples/sip-problem-call.pcap tests/pcap-samples/sip-rtp-g711.pcap --compare-dimensions rtp.codec
```

```text
A: tests/pcap-samples/sip-problem-call.pcap, 23 packets, 5 dialogs, 0 streams
B: tests/pcap-samples/sip-rtp-g711.pcap, 852 packets, 2 dialogs, 2 streams

By rtp.codec:
Value   A  B  Change
--------------------
(none)  5  0  -5
PCMA    0  1  +1
PCMU    0  1  +1

'tests/pcap-samples/sip-problem-call.pcap' (5 dialogs) is the baseline; 'tests/pcap-samples/sip-rtp-g711.pcap' (2 dialogs) is held against it, so delta is b minus a.
```

Under `--json`, the answer is the one `GET /v1/captures/compare` returns. List
the values that moved in each dimension:

```sh
sipnab --compare-captures tests/pcap-samples/sip-problem-call.pcap tests/pcap-samples/sip-rtp-g711.pcap --json | jq -c '[.dimensions[] | {dimension, moved: [.buckets[] | select(.delta != 0) | .value]}]'
```

```json
[{"dimension":"state","moved":["Failed","InCall"]},{"dimension":"response_code","moved":["200","404","486","503","603"]}]
```

The REST route reads its two files from `--api-file-root`, and its summary adds
that neither file is the capture the server holds. The MCP tool
`compare_captures` runs the same comparison.

### Find the files that hold a call

Find which of several captures hold failed calls:

```sh
sipnab --find-in-files tests/pcap-samples/sip-problem-call.pcap tests/pcap-samples/sip-rtp-g711.pcap tests/pcap-samples/sip-auth-failure.pcapng --problems
```

```text
Found in 3 of 3 files; every file was read.
File                     Dialogs  First Call-ID
----------------------------------------------------------------------
sip-problem-call.pcap    4        busy-3a2b1c@192.0.2.30
sip-rtp-g711.pcap        2        1-1966@10.0.2.20
sip-auth-failure.pcapng  1        auth-fail-register-synth@203.0.113.1
```

- The filter is the one a run with the same flags applies: `--filter`, a
  diagnostic alias such as `--problems`, and `--since`/`--until`.
- Each row is a file with a match, how many of its dialogs matched, and the
  first matching Call-ID.
- sipnab reads the files and exits. It needs no capture, so give no `-I`.

Name a directory to search the capture files directly in it. Here the search is
for one Call-ID:

```sh
sipnab --find-in-files tests/pcap-samples --filter 'call_id == "busy-3a2b1c@192.0.2.30"'
```

```text
Found in 1 of 36 files; not complete: 34 of 36 read, so a file not read may hold a match.
File                   Dialogs  First Call-ID
------------------------------------------------------
sip-problem-call.pcap  1        busy-3a2b1c@192.0.2.30
Not read: c07-sip-r2.cap: Failed to open pcap file 'tests/pcap-samples/c07-sip-r2.cap': libpcap error: unknown file format
Not read: rtsp-packets.cap: Failed to open pcap file 'tests/pcap-samples/rtsp-packets.cap': libpcap error: unknown file format
```

The two `.cap` files are in a format sipnab does not read, so the answer says
it could not read every file, and the run exits 1. When a search is not
complete, a call it did not find may still be in a file it did not read.

Under `--json`, `complete` says whether sipnab read every file:

```sh
sipnab --find-in-files tests/pcap-samples/sip-problem-call.pcap tests/pcap-samples/sip-rtp-g711.pcap --filter 'state == Failed' --json | jq -c '{complete, files: [.matches[] | {filename, dialogs_matched}]}'
```

```json
{"complete":true,"files":[{"filename":"sip-problem-call.pcap","dialogs_matched":4}]}
```

The MCP tool `find_in_captures` runs the same search over its file root.

### Fail a build on what a capture shows

[Fail a build on what a capture shows](expectations.md) walks through writing a
suite, running it in a pipeline and reading its failures.

Write the thresholds the traffic must meet in a suite file, and let the exit
status fail the CI step that runs it. Each rule names a metric (`count`,
`asr`, `lint_errors`, or a MOS percentile such as `mos_p10`), a comparison,
and a threshold, and may narrow itself with a `filter:` scope:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --expect tests/fixtures/expect/sip-problem-call.expect.toml --no-cli-print --quiet
```

```text
Expectations: fail, 1 of 3 rules passed, 2 failed
Rule                  Metric  Op  Threshold  Observed  Sample  Verdict
----------------------------------------------------------------------
calls captured        count   >=  5          5         5       pass
answer-seizure ratio  asr     >=  50         20        5       fail
no busy answers       count   ==  0          1         5       fail
answer-seizure ratio: 20 is NOT >= 50 over 5 seizure(s)
no busy answers: 1 is NOT == 0 over 5 dialog(s)
```

The run exits with the suite's verdict:

- `0`: every rule that ran passed.
- `3`: at least one rule failed, as here. `3` is the code every sipnab check
  exits with when the input fails it, so a pipeline can tell a failed rule
  from a run that failed (`1`).
- `2`: no rule ran, because every rule's population was below the
  `min_sample` it declared. A suite that checked nothing does not pass.

sipnab reads and checks the suite before it reads the capture, so a misspelled
metric or a filter that does not parse stops the run at once with exit `2`. The
rules judge every dialog of the capture: each rule's `scope` narrows it, and
`--filter` does not. For `lint_errors` rules, `--lint-suppress-file` applies.

Under `--json`, the answer is the report the MCP tool `evaluate_expectations`
returns, and `exit_code` is the run's exit status:

```sh
sipnab -I tests/pcap-samples/sip-problem-call.pcap --expect tests/fixtures/expect/sip-problem-call.expect.toml --json --no-cli-print --quiet | jq -c '{verdict, exit_code, failed: [.results[] | select(.verdict == "fail") | .name]}'
```

```json
{"verdict":"fail","exit_code":3,"failed":["answer-seizure ratio","no busy answers"]}
```

### Ask the relay which calls it holds

During an incident, ask the media relay which calls it is carrying right now,
without starting a capture. sipnab sends the relay named by
`--rtpengine-control` one `list` request, prints the Call-IDs it answers with,
and exits:

```sh
sudo sipnab -d eth0 --rtpengine-control 127.0.0.1:22222 --relay-holdings
```

```text
Holdings of relay (rtpengine at 127.0.0.1:22222), asked 2026-10-25T08:10:20.740734142+00:00
3 calls held.
Call-ID
--------------------------------
a84b4c76e66710@192.0.2.10
3848276298220188511@198.51.100.7
1-4242@192.0.2.10
```

Asking transmits, so sipnab asks only from a live source: an interface
(`-d`) or a HEP listener (`-L`). On a run that reads a file it asks nothing,
says why, and exits `2`. sipnab answers before it opens the capture, so the
run reads no packet and answers no other query flag.

The relay returns at most 32 Call-IDs unless you ask for a different number.
When it returns as many as you asked for, it may hold more, and the answer
says so:

```sh
sudo sipnab -d eth0 --rtpengine-control 127.0.0.1:22222 --relay-holdings --relay-holdings-max 2
```

```text
Holdings of relay (rtpengine at 127.0.0.1:22222), asked 2026-10-25T08:12:28.613317624+00:00
2 calls returned, as many as asked for, so the relay may hold more.
Call-ID
--------------------------------
a84b4c76e66710@192.0.2.10
3848276298220188511@198.51.100.7
```

On a busy relay, raise the limit. A HEP listener is a live source too, so a
host that only receives HEP can ask:

```sh
sipnab -L 0.0.0.0:9060 --rtpengine-control 127.0.0.1:22222 --relay-holdings --relay-holdings-max 500
```

rtpengine answers over UDP, and a large list may not fit in one datagram.

Under `--json`, the answer is the body `GET /v1/relay/holdings` returns:

```sh
sudo sipnab -d eth0 --rtpengine-control 127.0.0.1:22222 --relay-holdings --json
```

```json
{"call_ids":["a84b4c76e66710@192.0.2.10","3848276298220188511@198.51.100.7","1-4242@192.0.2.10"],"kind":"calls","obtained_at":"2026-10-25T08:10:20.788134229+00:00","origin":"asked","outcome":"ok","relay":"relay (rtpengine at 127.0.0.1:22222)","truncated":false}
```

A relay that sends no answer is not a relay that holds no calls. sipnab
prints the reason on stderr and exits `1`. Under `--json` the answer names the
classification instead of a list:

```text
--relay-holdings: unreachable: relay (rtpengine at 127.0.0.1:22222) did not answer (no reply from 127.0.0.1:22222 within 2s); asked, nothing came back
```

```json
{"detail":"relay (rtpengine at 127.0.0.1:22222) did not answer (no reply from 127.0.0.1:22222 within 2s); asked, nothing came back","outcome":"unreachable","responsibility":"relay_or_network"}
```

### Ask the relay whether media reaches it

`--relay-sessions` goes one step past `--relay-holdings`: for each held call
it asks the relay what it counted on each of the call's sockets, and says per
direction whether media reaches the relay. It needs the same live source and
exits the same way. [See whether media reaches the relay](relay-statistics.md#see-whether-media-reaches-the-relay)
shows it against a live relay and explains each verdict. With
`--relay-sessions-call <CALL-ID>` it asks about that call alone, listed or
not. A Call-ID the relay does not hold comes back in the relay's own words,
and the run still exits `0`, because the relay answered its `list`:

```sh
sipnab -N -L 127.0.0.1:0 --rtpengine-control 192.0.2.11:22222 --relay-sessions --relay-sessions-call gone-1@192.0.2.21 2>/dev/null
```

```text
Sessions of relay (rtpengine at 192.0.2.11:22222), asked 2026-11-04T17:20:52.730910958+00:00 (relay_reported)
reachable; 0 calls listed; queried 0 of 0; also asked about 1 call the relay did not list
Note: a relay keeps a call it was told to delete for its delete delay (30 s by default) and its answer does not mark it; a call sipnab did not see end in SIP may have ended up to about 30 s ago.
Note: stalled means no packet for more than 2 s while another socket of the same call received one; silence suppression, comfort noise, hold and loss bursts were not measured and can also produce it.

gone-1@192.0.2.21  refused: relay (rtpengine at 192.0.2.11:22222) for call gone-1@192.0.2.21: Unknown call-id

Call gone-1@192.0.2.21 (relay_reported)
refused: relay (rtpengine at 192.0.2.11:22222) for call gone-1@192.0.2.21: Unknown call-id
```

This example writes the harness relay's address as `192.0.2.11` and its
clients' as `192.0.2.21`.

To print only the calls with a silent direction, add
`--relay-sessions-problems-only`. The run still asks about every held call
up to the cap:

```bash
sipnab -N -L 127.0.0.1:0 --rtpengine-control 192.0.2.11:22222 --relay-sessions --relay-sessions-problems-only --json 2>/dev/null
```

To keep the verdicts you name, use `--relay-sessions-verdict`:

```bash
sipnab -N -L 127.0.0.1:0 --rtpengine-control 192.0.2.11:22222 --relay-sessions --relay-sessions-verdict stalled 2>/dev/null
```

Both apply when you give both. This keeps only the directions that never
received media:

```bash
sipnab -N -L 127.0.0.1:0 --rtpengine-control 192.0.2.11:22222 --relay-sessions --relay-sessions-problems-only --relay-sessions-verdict never_received 2>/dev/null
```

[Ask only for the calls with a problem](relay-statistics.md#ask-only-for-the-calls-with-a-problem)
explains the answer.

## Next

- [Answer questions about a capture](capture-queries.md), which starts from the question and not from the option
- [CLI reference](cli-reference.md)
