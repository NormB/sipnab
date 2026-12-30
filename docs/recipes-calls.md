# Recipes for calls that went wrong

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use these recipes when you have a capture and want to know which calls failed,
and why. Each one gives the commands, what to look for in the output, and the
mistakes that people make.

If you do not know where to begin, take the first one.

## Triage a pcap fast

**Problem:** Someone handed you a `capture.pcap` and asked "is anything wrong?"

**Commands:**

Open the call list and scan it visually — the interactive TUI:

```bash
sipnab -I capture.pcap
```

The same capture without the TUI. `-N` prints one line per SIP message, and then a totals line.
A message line shows time, source, destination, method or status, and transport:

```bash
sipnab -N -I capture.pcap
```

One line per call instead. Each line shows state, final response code, duration and PDD
(post-dial delay). `--no-cli-print` drops the per-message lines:

```bash
sipnab -N -I capture.pcap --report --no-cli-print
```

A one-flag diagnostic sweep. `--problems` keeps only these calls:

- the calls that failed,
- the calls that show any of these:
  - one-way audio,
  - high loss or jitter,
  - a NAT mismatch,
  - retransmits,
  - slow setup,
  - a media asymmetry,
  - late media.

What to look for, below, gives the exact expression:

```bash
sipnab -N -I capture.pcap --problems
```

The same selection as a per-call table, which is usually the quickest read:

```bash
sipnab -N -I capture.pcap --problems --report --no-cli-print
```

From 0.6.5 on, a list under the table says why each call is there. A completed
call with bad audio looks healthy in the table, and the list names the fault.
For [`Asterisk_ZFONE_XLITE.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap):

```text
Why these calls are listed:
10009 -> 10008, 07:12:58, ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E.
  - Loss 64.3 %, bad from 5 %: RTP 192.168.10.41:64508 -> 192.168.10.40:49848, 369 of 574 packets missing (first packet Asterisk_ZFONE_XLITE.pcap#27)
  - One direction is shorter: 15.8 s and 11.5 s of audio
```

- Each line names the figure and the limit it reached.
- `--show-frame` prints the packet, for example `--show-frame Asterisk_ZFONE_XLITE.pcap#27`.
- `--loss-bad-pct` and `--jitter-bad-ms` set where bad audio begins. The TUI, `--analyze` and `--call-report` use the same two limits.

The same sweep in JSON, for piping into another tool:

```bash
sipnab -N -I capture.pcap --problems --json
```

The same sweep spelled the long way. `--problems` expands to the `problems` DSL alias. So this selects exactly the same calls.

```bash
sipnab -N -I capture.pcap --filter problems
```

Without `--report`, the `--problems` sweep prints a flagged call's messages.
It starts at the message that made the call a problem.

- For a failed call, that is the final error response and the ACK after it.
- The end-of-capture totals line follows on stderr.

[`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap)
is a sample in the repository. It holds four failed calls. Against it, the first lines read:

```text
22:13:24.800 192.0.2.40:5060 -> 192.0.2.30:5060 486 Busy Here UDP
22:13:24.810 192.0.2.30:5060 -> 192.0.2.40:5060 ACK UDP
22:13:27.800 198.51.100.40:5060 -> 198.51.100.30:5060 603 Decline UDP
22:13:27.810 198.51.100.30:5060 -> 198.51.100.40:5060 ACK UDP
```

**What to look for:**

- The `--problems` **flag** and the **DSL alias** reached with `--filter problems` expand to one and the same expression: `state == 'Failed' OR one_way == true OR rtp.loss >= 5.0 OR rtp.jitter >= 50.0 OR nat_mismatch == true OR retransmits > 3 OR pdd > 11.0 OR codec_asymmetry == true OR ptime_asymmetry == true OR payload_asymmetry == true OR duration_asymmetry == true OR late_media == true`.
  - Either spelling flags the same calls.
  - So an empty answer means the capture is probably clean.
- The end-of-capture summary distinguishes RTP packets from RTP streams: `852 packets captured, 10 SIP messages, 839 RTP packets across 2 streams`.
  - A capture with media but no SIP usually means the SIP signaling happened off-pcap.
  - For example: a different VLAN, a different host, or a different port.

**Pitfalls:**

- The TUI requires a tty. If you're SSH'd in without `-t`, force `-N` mode.
- For large pcaps (>1 GB), prefer `-N` first. The TUI loads everything into memory.

**Runnable example:** [Triage a capture to one verdict](client-examples.md#triage-a-capture-to-one-verdict) turns this triage into one verdict and an exit status.
It also tells a capture with nothing to judge apart from a clean one.

## Find every failed call, grouped by response code

**Problem:** "We had a spike in failures around 14:00. What was it?"

**Commands:**

Count the failed calls by their final response code. Each call counts once,
under the code that ended it:

```bash
sipnab -N -I capture.pcap --count-by response_code --filter "state == 'Failed'" --no-cli-print --quiet
```

Against [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap):

```text
Dialogs by response_code: 4 values, 4 dialogs
Value  Dialogs
--------------
404    1
486    1
503    1
603    1
```

[Answer questions about a capture](capture-queries.md) covers `--count-by`
and the other counts: by user, address or codec, carrier metrics, and calls
over time.

To see every response the failed calls drew, provisional ones included, read
the messages instead. `sipnab -N --json` emits per-message records, not
per-dialog summaries.

- It writes one JSON line per SIP message.
- The `status_code` field is on response messages.
- `--filter` evaluates against the dialog. So all messages from matched dialogs flow through.
- Combine the two, and you get a histogram of every response code seen during failed dialogs:

Every failed call's response messages — Call-ID, status_code and reason:

```bash
sipnab -N -I capture.pcap --filter "state == 'Failed'" --json \
  | jq 'select(.is_request == false) | {call_id, status_code, reason}'
```

A histogram of the response codes seen in failed dialogs:

```bash
sipnab -N -I capture.pcap --filter "state == 'Failed'" --json \
  | jq -r 'select(.is_request == false) | .status_code' \
  | sort | uniq -c | sort -rn
```

A detailed report for one failure, in Markdown, ready to paste into a ticket:

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --markdown > failure-report.md
```

The histogram output looks like (`uniq -c` count, then status code):

```text
     23 100
     14 486
      6 503
      3 488
```

**What to look for:**

- A 401/407 spike usually means a credential-rotation push hit the wrong realm.
- A 408 spike on outbound is upstream timeout. Check rtpengine / SBC.
- A 488 spike (Not Acceptable Here) usually means a codec mismatch.
  - Combine with [Find why a call sounds bad in one direction only](recipes-audio.md#find-why-a-call-sounds-bad-in-one-direction-only).

**Pitfalls:**

- The `jq` histogram counts *all* response codes seen in messages of failed dialogs.
  - So a single failed call with `100 Trying → 488` contributes both 100 and 488.
  - For the final response per call, use `--count-by response_code`.
- `status_code` is a per-message field, on `--json` lines and in the message
  list of `/v1/dialogs/{id}`.
  - The per-call field is `final_status_code`. `--json-dialogs` and every row
    of the REST API's `/v1/dialogs` carry it.

**Runnable example:** [Group failed calls by response code](client-examples.md#group-failed-calls-by-response-code) works over REST. It:

- groups each failed call once under its final code,
- names the calls,
- adds the ones answered and never acknowledged (recipe "Find calls that answered and were never acknowledged").

## Filter for the five things you look for most

The filter DSL has 42 fields and 8 operators, plus any header as `header.<name>`. `final_status_code` is a second name for `response_code`. These five cover most operational triage:

Slow setup. This is every dialog whose post-dial delay (PDD) exceeded 3 seconds.
PDD is the time from the INVITE to the first `180 Ringing` or `183 Session Progress`:

```bash
sipnab -N -I capture.pcap --filter "pdd > 3.0" --json
```

REGISTER dialogs that failed:

```bash
sipnab -N -I capture.pcap --filter "method == 'REGISTER' AND state == 'Failed'" --json
```

Short calls. These completed, but in under 10 seconds. That usually points at a UX or cancellation problem:

```bash
sipnab -N -I capture.pcap --filter "duration < 10.0 AND state == 'Completed'" --json
```

Heavy retransmits. These are the signature of packet loss on the SIP path:

```bash
sipnab -N -I capture.pcap --filter "retransmits > 5" --json
```

A specific User-Agent, matched as a regex:

```bash
sipnab -N -I capture.pcap --filter "ua =~ '(?i)friendly.*scanner|sipvicious'" --json
```

For per-call asymmetry checks, see [Find why a call sounds bad in one direction only](recipes-audio.md#find-why-a-call-sounds-bad-in-one-direction-only).
Those checks cover a different codec on each leg, late media, and so on.

**Pitfalls:**

- String comparisons are case-sensitive. State names must match exactly (`'Completed'`, not `'completed'`). For a case-insensitive match, put `(?i)` at the start of a regex: `ua =~ '(?i)friendly-scanner'`.
- Boolean fields only support `==` and `!=`. `one_way > true` is a parse error.

## Collect messages by call, host or method

**Problem:** A busy capture interleaves twenty calls. Reading it message by message means reconstructing each call in your head.

```bash
sipnab -N -I capture.pcap --group-by call-id
```

```bash
sipnab -N -I capture.pcap --group-by src --json
```

sipnab emits messages sharing the field together, **reordered but not reformatted**.
So `--json` output stays one valid object per line, and anything downstream keeps working.

Accepts `call-id`, `from`, `to`, `method`, `src`, `dst`.

**Pitfalls:**

- Requires `-N`/`--no-tui`.
- It buffers until the capture ends. So it is an offline tool.
  - On a live device you get nothing until you stop it.
- `--max-groups` (default 100000) bounds that buffer.
  - A capture with more distinct keys drops the excess, rather than growing without limit.

## Search a capture for a header or a body string

**Problem:** You know a string that identifies the traffic. You do not know which calls carry it. The string can be:

- a `P-Asserted-Identity`,
- an `X-` header your SBC adds,
- a trunk group name.

`-e` is the positional match expression: a regex against the whole raw message.
Once any message in a dialog matches, sipnab shows every later message of that dialog too:

```bash
sipnab -N -I capture.pcap -e 'X-Trunk-Group' -i
```

Whole words only, with two messages of context after each hit:

```bash
sipnab -N -I capture.pcap -e 'INVITE' -w -A 2
```

Multi-line headers folded into one line before matching. A regex spanning a wrapped `Contact` needs this:

```bash
sipnab -N -I capture.pcap -e 'User-Agent' -i --single-line
```

Everything that does **not** match, for finding the odd one out:

```bash
sipnab -N -I capture.pcap -v -e 'OPTIONS'
```

`-v` still follows dialogs. Once one message of a dialog prints, every later message of that dialog prints too, including messages that match.
For example, `-v -e 'BYE'` against [`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap) prints the INVITE first. The BYE and its `200 OK` then print as part of that dialog.
Each message prints as a summary line followed by the message itself. To read only the summary lines, keep the lines that start with a time. Against a copy of that capture named `capture.pcap`:

```bash
sipnab -N -I capture.pcap -v -e 'BYE' | grep -E '^[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} '
```

```text
14:52:59.666 10.0.2.20:5060 -> 10.0.2.15:5060 INVITE (SDP) UDP
14:52:59.666 10.0.2.15:5060 -> 10.0.2.20:5060 100 Trying UDP
14:52:59.670 10.0.2.15:5060 -> 10.0.2.20:5060 200 OK (SDP) UDP
14:52:59.670 10.0.2.20:5060 -> 10.0.2.15:5060 ACK UDP
14:53:08.170 10.0.2.15:5060 -> 10.0.2.20:5060 BYE UDP
14:53:08.170 10.0.2.20:5060 -> 10.0.2.15:5060 200 OK UDP
14:53:08.286 10.0.2.20:5060 -> 10.0.2.15:5060 INVITE (SDP) UDP
14:53:08.286 10.0.2.15:5060 -> 10.0.2.20:5060 100 Trying UDP
14:53:08.290 10.0.2.15:5060 -> 10.0.2.20:5060 200 OK (SDP) UDP
14:53:08.290 10.0.2.20:5060 -> 10.0.2.15:5060 ACK UDP
```

The last four lines are the second call in the capture, `1-1968@10.0.2.20`. It has no BYE, so none of its messages match, and `-v` prints it whole.

**What to look for:**

- `-e` matches the message text. `--filter` matches the reconstructed dialog.
  - Use `-e` for "which calls mention this string".
  - Use `--filter` for "which calls behaved this way".
  - `payload =~ '<regex>'` in the filter DSL is the bridge. It selects a dialog when any of its messages matches the regex.
- Add `--hexdump` when the argument is about bytes rather than text. For example:
  - a header with trailing whitespace,
  - a body whose line endings are wrong.

**Pitfalls:**

- `-e` is a regex.
  - So `.` and `+` in a phone number or a header name match more than you meant.
  - Escape them, or add `-w`.
- The trailing positional argument is a **BPF** filter, not a match expression.
  - `sipnab -I capture.pcap INVITE` asks libpcap to compile `INVITE`, and fails.
  - The match expression needs `-e`.

## Analyze a capture into one machine-readable verdict

**Problem:** You have a pipeline, not a person. It needs one answer per capture, not a stream of messages.

```bash
sipnab -N -I capture.pcap --analyze
```

```bash
sipnab -N -I capture.pcap --json-analyze
```

Against [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap),
`--analyze --no-cli-print --quiet` prints:

```text
Capture analysis: 2 finding(s) across 5 dialog(s), 0 stream(s), 23 frame(s) read.

1. [MAJOR] Call failed 5xx/6xx — 1 call(s)
   The call ended on a server-class or global failure (RFC 3261 §21.5, §21.6). Unlike a 4xx these are never an ordinary call outcome: something on the path or at the far end was unable to serve the request. A callee who declined (600, 603, 607, 608) is not among them.
   Evidence:
     - Call-ID unavail-4e5f60@192.0.2.50 | 192.0.2.50:5060 -> 192.0.2.60 | 2023-11-14 22:13:32.000 UTC | status_code=503 | Service Unavailable

2. [MINOR] Call failed 4xx, or declined — 3 call(s)
   The call ended on a request failure (RFC 3261 §21.4), or the callee declined it (600, 603, 607, 608). Many of these are ordinary call outcomes — 486 Busy Here, 603 Decline, 404 for a misdialed number, 480 for a phone that is off — so this is listed to be ruled out rather than acted on. The codes are named below; a run of 403 or 408 is not an ordinary outcome.
   Evidence:
     - Call-ID busy-3a2b1c@192.0.2.30 | 192.0.2.30:5060 -> 192.0.2.40 | 2023-11-14 22:13:23.000 UTC | status_code=486 | Busy Here
     - Call-ID decline-7c6d5e@198.51.100.30 | 198.51.100.30:5060 -> 198.51.100.40 | 2023-11-14 22:13:26.000 UTC | status_code=603 | Decline
     - Call-ID notfound-1b2c3d@203.0.113.30 | 203.0.113.30:5060 -> 203.0.113.40 | 2023-11-14 22:13:29.000 UTC | status_code=404 | Not Found
```

Up to 0.5.303, a call the callee declined (603) counts as a 5xx/6xx failure.

`--json-analyze` emits **one object**, not one line per finding.

- The frames read and the dialogs examined are properties of the run, not of any finding.
- So a clean capture still serializes to something that states them.
- A per-finding stream would make "no findings" and "never ran" identical.
- That is the distinction a pipeline most needs.

**Pitfalls:**

- This is a summary, not a substitute for `--report`.
  - It tells you the capture's verdict, not each stream's jitter.
- SIP outside `--portrange` is never counted, but the analysis says so.
  - It opens with `THIS ANALYSIS IS INCOMPLETE` and a `[BLIND] SIP discarded by --portrange` finding that counts the messages, so such a capture never reads as clean.
  - Widen the range, `--portrange 1-65535`, and read the capture again.

**Runnable example:** [Triage a capture to one verdict](client-examples.md#triage-a-capture-to-one-verdict) reads this object. It exits:

- `0` for clean,
- `1` for problems,
- `2` for inconclusive. That is for a capture with no SIP to judge.

## Measure the gap between consecutive messages

**Problem:** The ladder looks correct, and the call still feels slow.
Or a retransmission argument needs the actual timers, rather than "it looked immediate".

`--delta-time` replaces the wall clock in front of each message with the gap since the previous one:

```bash
sipnab -N -I capture.pcap --delta-time
```

Against [`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap), the first two summary lines read:

```text
+0.000s 10.0.2.20:5060 -> 10.0.2.15:5060 INVITE (SDP) UDP
+0.000s 10.0.2.15:5060 -> 10.0.2.20:5060 100 Trying UDP
```

Add the full header block of the bodyless messages. Otherwise they print as a one-line summary:

```bash
sipnab -N -I capture.pcap --delta-time --show-empty
```

Group the messages by call first. Then the gaps you are reading belong to one ladder:

```bash
sipnab -N -I capture.pcap --group-by call-id --delta-time
```

**What to look for:**

- 500 ms, then 1 s, then 2 s, then 4 s between copies of one request is [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html)'s Timer A backing off.
  - That is a retransmission.
  - It says the first copy never reached anything that would answer it.
  - It does not say that the sender is chatty.
- A long gap before `180 Ringing` is post-dial delay. It belongs to the far end.
- A long gap before `100 Trying` belongs to the next hop. The next hop should answer immediately.

**Pitfalls:**

- Without `--group-by`, a busy capture interleaves twenty calls.
  - Then the "gap" is the time to the next message of **any** of them.
- sipnab computes each delta from capture timestamps.
  - Two captures from two machines are only comparable if their clocks are ([Compare the same call at two nodes](#compare-the-same-call-at-two-nodes)).

## Find calls that answered and were never acknowledged

**Problem:** Calls answer and drop a second later, or the switch logs "no ACK".
A `200 OK` with no `ACK` behind it is a call that both sides' CDRs record as connected. Nobody could speak on it.

Two timers decide when sipnab treats silence as a fault, rather than as a capture that stopped early:

```bash
sipnab -N -I capture.pcap --ack-timeout 5 --analyze
```

`--no-final-response-timeout` does the same for an `INVITE` that never drew a final response at all:

```bash
sipnab -N -I capture.pcap --no-final-response-timeout 30 --analyze
```

**What to look for:**

- The defaults are the RFC 3261 timers:
  - Timer H (32 s) for the missing ACK,
  - Timer C (180 s) for the missing final response.
  - A capture shorter than the timer cannot distinguish a fault from a truncation.
  - That is exactly why sipnab does not call it one.
- Lower them when the capture is short and the calls are local.
  - A five-second `--ack-timeout` on a LAN is a real finding.
  - The same number on an international trunk is a stopwatch running against the network.

**Pitfalls:**

- Lowering `--no-final-response-timeout` reports **every call still ringing when the capture stopped**.
  - On a live tap, that is a normal state and not a fault.
  - Read it against how the capture ended.
- These change what sipnab reports, not what the capture holds.
  - A missing ACK that arrived after the last packet in the file is missing from the file, not from the network.

**Runnable example:** [Group failed calls by response code](client-examples.md#group-failed-calls-by-response-code) lists the calls answered and never acknowledged, beside the failed ones.

## Read a capture whose SIP is not on port 5060

**Problem:** A trunk capture shows almost no SIP. The calls are in the file. The signaling is on 5070, or 5080, or whatever port the SBC uses.

`--portrange` gates signaling only.

- sipnab skips SIP whose source and destination both sit outside the range.
- That traffic then appears in no message count, no dialog and no output format.

Widen the gate to everything the file holds:

```bash
sipnab -N -I capture.pcap --portrange 1-65535 --report --no-cli-print
```

Or name the range you actually run. That keeps a busy file fast:

```bash
sipnab -N -I capture.pcap --portrange 5060-5090 --report --no-cli-print
```

**What to look for:**

- sipnab counts the SIP the gate discarded, and names the busiest ports it was on.
  - So a default run tells you what to widen to, instead of reporting a quiet capture.
- Media is never gated by `--portrange`, because RTP uses SDP-negotiated dynamic ports.
  - A too-narrow signaling range does not hide the streams.
  - It hides the calls they belong to.
  - The streams then arrive as orphans.

**Pitfalls:**

- On a **live** device, the range becomes the BPF filter when you supply no filter of your own.
  - There the kernel drops the traffic.
  - So nothing downstream (this counter included) can see it was ever there.
- SIP over WebSocket has a gate of its own, `--ws-portrange`.
  - Widening this one does not widen that one ([Read SIP over WebSocket from a WebRTC gateway](recipes-capture.md#read-sip-over-websocket-from-a-webrtc-gateway)).

## Follow a load generator's traffic by transaction, not by call

**Problem:** A SIPp run or a proxy under test reuses one `Call-ID` across hundreds of transactions.
The whole capture then reconstructs as a single enormous dialog.

`--dialog-track branch` groups by SIP transaction (the `Via` branch), instead of by `Call-ID`:

```bash
sipnab -N -I capture.pcap --dialog-track branch --report --no-cli-print
```

**What to look for:**

- A single ordinary call yields **several** units under `branch`.
  - RFC 3261 gives the ACK to a 2xx a new branch, and the BYE another.
  - That is the transaction view, not a miscount.
- Compare the two counts.
  - A capture whose `call-id` count is 1 and whose `branch` count is 400 is a load generator.
  - One where they are close is ordinary traffic.

**Pitfalls:**

- sipnab computes every dialog-level diagnosis per tracked unit. That includes one-way audio, codec asymmetry and PDD.
  - Under `branch`, those units are transactions.
  - So a per-call figure is not what you get.
- Switch back to `call-id` (the default) before quoting durations or MOS at anyone.

## Compare the same call at two nodes

**Problem:** The SBC says it sent the call. The PBX says it never arrived. Both are looking at their own logs.

Capture at both ends, and read the same `Call-ID` from each.
Set `CALL_ID` to the call you are chasing first:

- Set the Call-ID:

  ```bash
  CALL_ID='a84b4c76e66710@pc33.atlanta.example.com'
  ```

- Write the report from the SBC capture:

  ```bash
  sipnab -N -I sbc.pcap --call-report "$CALL_ID" --markdown > sbc.md
  ```

- Write the report from the PBX capture:

  ```bash
  sipnab -N -I pbx.pcap --call-report "$CALL_ID" --markdown > pbx.md
  ```

- Compare the two:

  ```bash
  diff sbc.md pbx.md
  ```

What the difference tells you:

- **Present at the SBC, absent at the PBX**: it never crossed.
  - Look at routing, firewall, or the network in between.
- **Present at both, different bodies**: something rewrote it.
  - An SBC that changes SDP addresses is doing its job.
  - One that drops a header is not.
- **Present at both, different timing**: the message crossed, but late.
  - Compare against the retransmission timers in each report.

**Pitfalls:**

- Clocks.
  - Two captures from two machines are only comparable if their clocks are.
  - A few hundred milliseconds of skew makes a normal exchange look like a retransmission.
  - Check NTP before reading timing differences as evidence.
- A B2BUA **changes the `Call-ID`** between its legs by design.
  - So this recipe compares a proxy's two sides, not a B2BUA's.
  - For a B2BUA, find the other leg's Call-ID first with
    `--correlate <CALL-ID>`, then report each leg. See
    [Follow one call across its legs](follow-a-call.md).

**Runnable example:** one node may see the signaling and another the media, as a proxy and an rtpengine relay do.
Then neither report holds the whole call.
[Join one call seen at two nodes](client-examples.md#join-one-call-seen-at-two-nodes) joins them over REST.

## Narrow a capture to when the problem happened

**Problem:** The complaint says the calls failed "between ten and eleven this morning".
The capture covers the whole day. Every report you run lists the calls from before and after the window too.

Give the window with `--since` and `--until`, in [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html):

```bash
sipnab -N -I capture.pcap --json-dialogs --no-cli-print --quiet --since 2026-10-09T10:00:00Z --until 2026-10-09T11:00:00Z
```

Each line is one call whose first message falls in the window.
The window joins `--filter`. So the failed calls in that hour are:

```bash
sipnab -N -I capture.pcap --report --filter "state == 'Failed'" --since 2026-10-09T10:00:00Z --until 2026-10-09T11:00:00Z
```

**What to look for:**

- **The window is half-open.**
  - A call that started at exactly 10:00:00 is in.
  - One at exactly 11:00:00 belongs to the next hour.
  - Back-to-back windows count every call once.
- **The same window on every surface.**
  - REST's `GET /v1/dialogs?after=2026-10-09T10:00:00Z&before=2026-10-09T11:00:00Z` and the MCP `search_by_time` tool return the same calls for the same capture.
- **An empty answer says why.** Sometimes no call in the capture started inside the window. Then:
  - the run exits 0 with an empty listing,
  - it prints the span the capture's calls do cover on stderr.
  - So a window typed in local time instead of UTC is visible at once.

**Pitfalls:**

- Write the instant in UTC (`Z`) or with its offset (`+02:00`).
  - sipnab refuses a time with no offset, exit 2, because it names no instant.
- The window bounds when a call **started**.
  - A call that started at 09:59 and failed at 10:05 is outside it.

## Find the transferred calls

**Problem:** "Someone transferred the caller and then the call dropped." You need
the calls that carried a transfer, and whether each transfer finished.

A blind or attended transfer is a REFER inside the call
([RFC 3515](https://www.rfc-editor.org/rfc/rfc3515.html)). The `Refer-To` header of the REFER names where the call should go. sipnab
keeps the call in the state `Transferring` from the REFER until the NOTIFY
that ends the transfer's subscription, then returns it to the call's own
state. It needs no setting, and nothing changes on the PBX.

List the calls whose messages carry a `Refer-To`:

```bash
sipnab -N -I capture.pcap --filter "header.Refer-To =~ '.'" --report --no-cli-print --quiet
```

Against [`tests/fixtures/refer/refer-transfer.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/refer/refer-transfer.pcap),
two calls through a proxy in which Alice asks Bob to call Carol:

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
refer-done-1@example.com         alice          bob            Completed    200    0s         25     0.0s     -
refer-pending-1@example.com      alice          bob            Transferring 200    0s         17     0.0s     -
```

- `refer-done-1@example.com` ran its transfer to the end: Bob reported
  `200 OK` in a NOTIFY that terminated the subscription, and Alice hung up.
- `refer-pending-1@example.com` is still `Transferring`: the capture ended
  after a NOTIFY reporting `100 Trying`. A call left in this state at the end of
  a long capture is a transfer that never reported its result.

Narrow to one destination by matching the target, for example
`--filter "header.Refer-To =~ 'carol'"`. Count the outcomes with
`--count-by state` and the same filter.

An exported vCon records a transfer the far end accepted as an event, with
the party who asked for it, the party it moved and the target. For
`refer-done-1@example.com`, `--export-vcon` writes
`{"type":"blind-transfer","sessions":0,"party":0,"transferee":1,"transfer_target":2,"target_session":1}`
and the event's `time` in `events`. See
[A transfer the capture shows accepted](vcon-read.md#a-transfer-the-capture-shows-accepted).

**Pitfalls:**

- `method` in the filter language is the method that opened the call, so
  `method == 'REFER'` does not find a REFER inside an INVITE call. Match the
  header instead.
- A REFER outside an established call moves no call to `Transferring`.

## Next

- [Recipes for audio and quality](recipes-audio.md)
- [Recipes for sharing evidence](recipes-share.md)
