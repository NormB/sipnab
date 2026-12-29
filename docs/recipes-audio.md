# Recipes for audio and quality

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use these recipes when somebody hears nothing, hears one side only, or hears a
bad line. They also cover keys that a menu does not get (DTMF), and how to
listen to a call.

For "no audio" or "one-way audio", take the first one.

## Diagnose a one-way audio complaint

**Problem:** A user said "I can hear them but they can't hear me." There's a Call-ID in the ticket.

**Commands:**

First, confirm the diagnosis engine flagged it.
The diagnosis block lives on the dialog-level JSON that `--call-report` emits. It is not on per-message records.

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --json --no-cli-print \
  | jq '{call_id, state, diagnosis}'
```

Then get the human-readable call report. It shows NAT mismatch, SDP offer/answer, and media path:

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --markdown --no-cli-print
```

Finally, inspect the actual RTP streams for that call in the TUI:

```bash
sipnab -I capture.pcap
#   → press '/' to search, type 'abc123', Enter
#   → Tab to switch to RTP streams view
#   → Enter on each stream to see packet count, jitter, loss
```

The first command should print a diagnosis object like:

```json
{
  "call_id": "abc123@host",
  "state": "Completed",
  "diagnosis": {
    "one_way_audio": true,
    "nat_mismatch": true,
    "no_media": false,
    "hints": [
      "RTP flowed 203.0.113.7:41002 -> 192.0.2.5:16386 only (SSRC 0x1a2b3c4d). No reverse media flow detected.",
      "RTP arrived from 203.0.113.7:41002 at 192.0.2.5:16386, and no SDP in this dialog advertised 203.0.113.7 (it offered 198.51.100.20:16384) — the media source was rewritten, typically by NAT, so replies sent to 198.51.100.20:16384 never reach it.",
      "One-way audio combined with NAT mismatch — media likely being sent to the wrong address."
    ]
  }
}
```

**What to look for:**

- `diagnosis.one_way_audio: true` confirms the engine saw RTP in only one direction: no stream ran the other way, and comfort noise did not explain it (`--cn-suppression-ratio`).
- The ports in the hint are where the fix goes.
  - Each side advertises a receive port in its SDP.
  - Under symmetric RTP ([RFC 4961](https://www.rfc-editor.org/rfc/rfc4961.html)), each side should send from that same port.
  - A hint reading `advertised 16384 but sends from 41002` means the far end is replying to a port nothing is sending from.
  - So no NAT pinhole was ever opened there.
  - Go and check that firewall rule, port-forward or RTP port range.
  - When the ports agree, the hint stays quiet about them.
- `diagnosis.nat_mismatch: true` is the usual root cause.
  - RTP arrived from an address that no SDP in the call advertised.
  - So the far end sends its audio to the advertised address, where nobody listens.
- In the TUI's RTP stream view, look for a call with a stream in one direction only.
  - sipnab lists a stream once it has seen a packet of it. The direction with no row is the silenced one.

**Pitfalls:**

- Both streams may show packets while the user still reports silence.
  - Then the issue is downstream of sipnab (codec mismatch, jitter buffer underflow, bad headset).
  - Use [Find why a call sounds bad in one direction only](#find-why-a-call-sounds-bad-in-one-direction-only) for codec asymmetry checks.

**Runnable example:** [Diagnose one-way audio, and whose loss it is](client-examples.md#diagnose-one-way-audio-and-whose-loss-it-is) runs these for one Call-ID:

- this diagnosis,
- the asymmetry checks of recipe "Find why a call sounds bad in one direction only",
- the capture-loss check of recipe "Measure whether the loss is yours or the network's".

## Find why a call sounds bad in one direction only

**Problem:** A call sounds bad in one direction. The codec/ptime might differ between legs.

Five asymmetry signals compare the two directions of a call: codec, packetization interval (ptime), payload type, duration and late media.

- You select calls by them with `--filter`.
- The `diagnosis` block of the dialog JSON does not carry them.
- `--filter` accepts the alias name directly (`codec-asym`).
- It falls back to the raw DSL expression if it isn't an alias.
- Both forms are equivalent.

All five asymmetry checks at once, via the `problems` DSL alias.
The `--problems` flag expands to the same expression. So either spelling works:

```bash
sipnab -N -I capture.pcap --filter problems --json
```

Targeted, one signal at a time:

- `sipnab -N -I capture.pcap --filter codec-asym    --json` — different codec on each leg
- `sipnab -N -I capture.pcap --filter ptime-asym    --json` — different packetization interval on each leg
- `sipnab -N -I capture.pcap --filter payload-asym  --json` — same codec, different dynamic payload type
- `sipnab -N -I capture.pcap --filter duration-asym --json` — the two streams ran for noticeably different lengths
- `sipnab -N -I capture.pcap --filter late-media    --json` — media started well after the answering 200 OK

The equivalent raw-DSL forms, for the two most common of those:

- `sipnab -N -I capture.pcap --filter "codec_asymmetry == true"  --json`
- `sipnab -N -I capture.pcap --filter "ptime_asymmetry == true"  --json`

Multiple signals OR'd together require raw DSL. An alias name covers only one signal each:

```bash
sipnab -N -I capture.pcap \
       --filter "codec_asymmetry == true OR ptime_asymmetry == true OR late_media == true" \
       --json
```

From an MCP client, multiple alias names go through `find_problems` instead:
`tools/call find_problems {"kinds": ["codec-asym", "ptime-asym", "late-media"]}`.
See the MCP docs for the full client-side syntax.

**What to look for:**

- `codec_asymmetry: true` on a call from PSTN to internal:
  - This is usually a transcoding policy that fired in one direction only.
- `ptime_asymmetry: true` between two SIP UAs:
  - One is using `ptime=20`, the other `ptime=30`.
  - Some downstream jitter buffers can't handle the mismatch.
- `payload_asymmetry: true`:
  - Same codec, but each side picked a different dynamic payload type number.
  - This causes audio cut-out on RFC-strict implementations.
- `late_media: true`:
  - Media starts noticeably after the answering 200 OK.
  - This usually means an SBC is doing late-attach NAT.
  - The first real RTP arrives only after media-binding.

**Pitfalls:**

- `sipnab -N --filter '<expr>' --json` emits **per-message** records for every message of every matching dialog.
  - Pipe through `jq -s 'unique_by(.call_id)'` if you want one record per affected call.
- The `diagnosis` block in CLI `--json` output and in the REST API exposes only these:
  - `one_way_audio`,
  - `nat_mismatch`,
  - `no_media`,
  - `private_media_address`,
  - `stun_sdp_mismatch`, an object that is present only when sipnab found that mismatch,
  - `amplitude`, only on a run with `--retain-audio`,
  - free-form `hints`.
- The five asymmetry booleans are filterable via the DSL, but aren't in the JSON shape.
  - If you need them in your output, use the MCP `find_problems` tool.
  - JSON `--call-report` uses the same dialog projection and does not add them.

**Runnable example:** [Diagnose one-way audio, and whose loss it is](client-examples.md#diagnose-one-way-audio-and-whose-loss-it-is) asks all five asymmetry filters about one call.
It asks them beside the call's one-way diagnosis.

## Measure whether the loss is yours or the network's

**Problem:** RTP loss figures look terrible.
Before you escalate to the carrier, you need to know the capture itself was not the thing dropping packets.

A lossy capture does not produce a smaller answer. It produces a **wrong** one.

- sipnab counts a dropped RTP packet as network loss that never happened.
- So MOS reads worse than the call actually was.

sipnab polls libpcap's kernel counters once a second. It reports two numbers that mean different things:

```text
PACKETS ARE BEING DROPPED on 'eth0' (kernel buffer: 18432, interface/driver: 0).
```

| Counter | libpcap field | What it means | What fixes it |
|---|---|---|---|
| kernel buffer | `ps_drop` | The ring was full when the packet arrived. sipnab was not draining fast enough. | a bigger `-B`, a narrower BPF filter, a lower `--snaplen` |
| interface/driver | `ps_ifdrop` | The NIC or its driver discarded it before libpcap ever saw it. | **a bigger buffer cannot fix this** — it is the NIC |

The same two numbers appear in four places.
So whichever surface you are on can answer the question:

```bash
sipnab -N -I capture.pcap --report          # named separately, each with its own fix
```

```bash
sipnab -N -d eth0 --metrics 127.0.0.1:9100 \
  --metrics-tls-cert tls/cert.pem --metrics-tls-key tls/key.pem  # sipnab_capture_kernel_dropped_packets_total
                                            # sipnab_capture_interface_dropped_packets_total
```

A clean run says so explicitly, so silence is never ambiguous:

```text
Live capture on 'eth0' finished: 4821003 packets, no drops
```

**Pitfalls:**

- Operators routinely respond to *any* drop by raising `-B`.
  - That does nothing at all for interface drops.
  - It wastes memory while the real problem goes unaddressed.
- Both counters at zero does not mean the capture is complete.
  - A frame can arrive intact and still be unreadable.
  - Or `--snaplen` can cut it short.
  - `--report` counts those separately. See [tuning](tuning-capture.md#are-you-dropping-packets).

**Runnable example:** [Diagnose one-way audio, and whose loss it is](client-examples.md#diagnose-one-way-audio-and-whose-loss-it-is) ends a one-way-audio diagnosis with this answer. Either:

- the loss is the network's, or
- the capture host dropped packets, and the loss figures include them.

## Check whether comfort noise explains a one-way finding

**Problem:** A mobile or VoLTE trunk reports one-way audio on calls that were fine.
Or a trunk that really is one-way reports nothing.

`--cn-suppression-ratio` is a share of a call's packets.

- That share must be comfort noise before sipnab accepts comfort noise as the explanation for media in one direction.
- It is the one threshold that **suppresses** a finding.
- So getting it wrong fails silently:

```bash
sipnab -N -I capture.pcap --cn-suppression-ratio 0.6 --report --no-cli-print
```

Lower it where a call carrying any comfort noise at all is still expected to be bidirectional:

```bash
sipnab -N -I capture.pcap --cn-suppression-ratio 0.1 --one-way --json-dialogs
```

**What to look for:**

- A trunk with aggressive voice activity detection routinely passes 30 % comfort noise.
  - Above the ratio, one-way audio is never reported on it.
  - If a trunk has stopped producing one-way findings entirely, this is the first knob to check.
- `media_diagnostics` ([Ask why the MOS is what it is](recipes-agents.md#ask-why-the-mos-is-what-it-is)) counts the comfort-noise frames and the silence periods per stream.
  - That is the measurement this ratio governs.

**Pitfalls:**

- sipnab refuses values of 0 and above 1 by name, in the flag and in the config file.
  - So a config file is not the lenient way in.
- Raising it is a statement about the trunk, not about the call.
  - Set it per capture source rather than globally.

## Diagnose a codec mismatch

**Problem:** Calls to one destination fail immediately. The far end says "your equipment is wrong".

```bash
sipnab -N -I capture.pcap --filter "state == 'Failed'" --json
```

Then set `CALL_ID` to the `call_id` of one failed call from that output. Ask for its report:

```bash
CALL_ID='a84b4c76e66710@pc33.atlanta.example.com'
```

```bash
sipnab -N -I capture.pcap --call-report "$CALL_ID" --markdown
```

A `488 Not Acceptable Here` after an INVITE is the signature.

- The call report puts the offered and answered codec lists next to each other.
- That is the part that settles it.
- Say the offer contains only `PCMU`, and the far end supports only `G729`.
  - Then no configuration on your side of the trunk was ever going to work.

**Pitfalls:**

- `488` is not always codec.
  - It also covers unsupported transport or an unacceptable `ptime`.
  - Read the SDP, not just the status code.
- A re-INVITE can renegotiate mid-call.
  - So a call that answered can still fail this way later.
  - Filter on the dialog, not the first transaction.

## Find out why DTMF does not reach the IVR

**Problem:** Callers press keys and the IVR does not respond. Everyone blames the IVR.

DTMF travels three different ways. The failure is nearly always that the two ends chose differently:

- as `telephone-event` packets inside the RTP stream ([RFC 4733](https://www.rfc-editor.org/rfc/rfc4733.html), formerly [RFC 2833](https://www.rfc-editor.org/rfc/rfc2833.html)),
- as SIP `INFO` requests,
- as audio tones inside the voice stream (in-band).

Check each in turn.

Decode `telephone-event` packets with `-t`. Each completed key press logs one line, with the digit masked as `x`:

```bash
sipnab -N -t -I capture.pcap --no-cli-print
```

Against a copy of [`tests/pcap-samples/SIP_DTMF2.cap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/SIP_DTMF2.cap) named `capture.pcap`, with the log narrowed to the DTMF lines:

```bash
sipnab -N -t -I capture.pcap --no-cli-print 2>&1 | grep DTMF
```

```text
2026-10-18T15:32:47.738695Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:47.739635Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:47.739860Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:47.740061Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:47.740330Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:47.740555Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:47.740806Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
```

No `DTMF digit` line means no `telephone-event` packet reached the capture point.

List the SIP `INFO` requests:

```bash
sipnab -N -I capture.pcap --json | jq -c 'select(.method == "INFO") | {call_id, timestamp, src}'
```

Against [`tests/pcap-samples/DTMFsipinfo.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/DTMFsipinfo.pcap):

```text
{"call_id":"2091060b-146f-e011-809a-0019cb53db77@admind-desktop","timestamp":"2011-04-27T08:14:36.869586+00:00","src":"178.45.73.241"}
{"call_id":"2091060b-146f-e011-809a-0019cb53db77@admind-desktop","timestamp":"2011-04-27T08:14:40.600416+00:00","src":"178.45.73.241"}
{"call_id":"2091060b-146f-e011-809a-0019cb53db77@admind-desktop","timestamp":"2011-04-27T08:15:46.275825+00:00","src":"178.45.73.241"}
{"call_id":"2091060b-146f-e011-809a-0019cb53db77@admind-desktop","timestamp":"2011-04-27T08:15:48.231547+00:00","src":"178.45.73.241"}
```

Then check that both ends negotiated `telephone-event`. Show every message whose SDP names it:

```bash
sipnab -N -I capture.pcap -e 'telephone-event'
```

Look for an `a=rtpmap:<pt> telephone-event/8000` line in the offer **and** in the answer.

- One side may offer it while the other does not.
- Then that side sends in-band audio tones instead.
- Those tones survive G.711. G.729 destroys them.

To see which key the caller pressed, add `--dtmf-cleartext` beside `-t` and raise the log level to `debug`.
sipnab then logs a second line, at `debug`, carrying the digit:

```bash
SIPNAB_LOG=debug sipnab -N -t --dtmf-cleartext -I capture.pcap --no-cli-print
```

Against the same capture, with the log narrowed to the DTMF lines:

```bash
SIPNAB_LOG=debug sipnab -N -t --dtmf-cleartext -I capture.pcap --no-cli-print 2>&1 | grep DTMF
```

```text
2026-10-18T15:32:49.233270Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.233324Z DEBUG sipnab::app::batch: DTMF cleartext digit='6' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.234066Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.234080Z DEBUG sipnab::app::batch: DTMF cleartext digit='7' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.234294Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.234300Z DEBUG sipnab::app::batch: DTMF cleartext digit='8' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.234498Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.234504Z DEBUG sipnab::app::batch: DTMF cleartext digit='9' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.234773Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.234778Z DEBUG sipnab::app::batch: DTMF cleartext digit='1' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.235005Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.235010Z DEBUG sipnab::app::batch: DTMF cleartext digit='2' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.235262Z  INFO sipnab::app::batch: DTMF digit='x' duration=120ms SSRC 0x5711bf84
2026-10-18T15:32:49.235267Z DEBUG sipnab::app::batch: DTMF cleartext digit='3' duration=120ms SSRC 0x5711bf84
```

Digits are often PINs and card numbers. Everyone who can read the log can read them.
Without `-t`, `--dtmf-cleartext` has no effect.

**Pitfalls:**

- In-band DTMF through a low-bitrate codec is not a bug you can fix in signaling.
  - The codec destroys the tones before they reach the IVR.
- A `telephone-event` payload type that differs between offer and answer (101 vs 96) is legal and still works.
  - A mismatch in whether it exists at all is not.

## Inspect what NAT did to a call

**Problem:** One-way audio, and the SDP addresses look like private space. You suspect NAT traversal failed but cannot prove where.

```bash
sipnab -N -I capture.pcap --stun
```

```bash
sipnab -N -I capture.pcap --json-stun
```

You get one record per STUN/TURN transaction and per TURN allocation.
Each carries a `record` field naming which it is. That tells you:

- whether the endpoint ever learned its public address,
- whether the relay allocation succeeded,
- whether the candidate it then advertised in SDP matches either.

**Pitfalls:**

- STUN rides on the media ports. So a capture filtered to port 5060 contains none of it.
  - Capture the media range too, or use `--portrange`.
- A missing STUN transaction is not proof of a broken client.
  - An endpoint with a public address does not need one.

## Find out where a stream's endpoint came from

**Problem:** A report gives the address a call's media went through. The address can come from three places:

- SDP the two parties exchanged,
- a relay sipnab asked,
- a mirrored datagram anybody on the segment could have sent.

Which one it came from decides what the claim is worth. Every other surface renders the three identically.

Start the server with the relay's control address. Opt in to the one tool that transmits:

```bash
sudo sipnab -N --mcp -d eth0 --rtpengine-control 127.0.0.1:22222 --mcp-allow-relay-query --quiet
```

`explain_attribution` answers for one call, endpoint by endpoint. Against [`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap),
`explain_attribution { "call_id": "1-1966@10.0.2.20" }` answers with two endpoints.
Each endpoint also carries `input_origin` and `observed_at`, and the answer carries the envelope members `call_id`, `capture_identity`, `dialog_seen`, `schema_version`, `source_exhausted` and `source_stopped_early`.
The other members, selected with the `jq` filter
`{endpoints: [.endpoints[] | {address, port, asserted_by, delivery_trust, delivery_note}], unauthenticated_endpoints}`, are:

```json
{
  "endpoints": [
    {
      "address": "10.0.2.15",
      "port": 27942,
      "asserted_by": "signaled",
      "delivery_trust": "not-relay-asserted",
      "delivery_note": "the parties' own claim in SDP, not a relay's statement about its allocation"
    },
    {
      "address": "10.0.2.20",
      "port": 6000,
      "asserted_by": "signaled",
      "delivery_trust": "not-relay-asserted",
      "delivery_note": "the parties' own claim in SDP, not a relay's statement about its allocation"
    }
  ],
  "unauthenticated_endpoints": 0
}
```

`reconcile_orphans` says **why** a stream has no dialog. It does not just count the ones that do not.
Against [`tests/fixtures/rtpengine-media-only.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/rtpengine-media-only.pcap), which holds media and no signaling,
`reconcile_orphans { "limit": 2 }` returns two of the four orphans.
Each orphan also carries `asserted_by`, `dst`, `named_endpoint`, `note` and `src`.
Selected with the `jq` filter `{orphans: [.orphans[] | {ssrc, reason}], total_orphans, relay_was_consulted}`, the answer reads:

```json
{"orphans":[{"ssrc":168430090,"reason":"never-named"},{"ssrc":185273099,"reason":"never-named"}],"total_orphans":4,"relay_was_consulted":false}
```

`query_relay` asks the relay itself about a call that was already up when the capture started.
`decode_ng` decodes one captured relay control message, and says which path carried it.

**What to look for:**

- `delivery_trust` values, strongest first:
  - `asked`: sipnab asked the relay over its control socket, so no third party could answer.
  - `hmac-verified`
  - `plain-secret`
  - `port-gated-only`: **the source is not authenticated**.
  - `not-relay-asserted`: the parties' own SDP claim.
  - With no posture configured, sipnab reports the weakest reading.
    - A tool whose job is telling you what a claim is worth must not round up in the absence of information.
  - The posture is the HEP listener's.
    - A relay datagram read off a capture interface (`input_origin: wire`) is `port-gated-only`, whatever the listener checks.
    - So is a HEP datagram `--hep-parse` unwraps off an interface or a file, although it reports `input_origin: hep`.
    - `decode_ng` reads frames from a capture file, so it reports `port-gated-only` for every frame.
- `reconcile_orphans` has three verdicts. The difference is the point:
  - `relay-asserted-but-no-dialog` means the **signaling** is missing, not the media.
  - `signaled-but-no-dialog` means the capture missed the dialog, or its SDP predates the capture.
  - `never-named` means nothing in the capture named the endpoint at all.
- `relay_was_consulted: false` beside a `never-named` verdict means **nobody asked**.
  - That is an absence of evidence, not evidence of absence.

**Pitfalls:**

- `query_relay` needs three things, and says which one is missing:
  - `--mcp-allow-relay-query`,
  - the relay control flag,
  - a **live** source.
  - A run reading a file can obtain no transmit permit.
- **There is no address parameter.**
  - The destination comes from `--rtpengine-control` and from nowhere else.
  - An address sipnab could otherwise infer is one it learned from packets.
  - That is a host that was a relay during the capture, and may be somebody's laptop now.
- `--rtpengine-control` transmits `list`, `query` and `statistics`, and nothing else. This is structural.
  - `statistics` goes only with a relay-statistics request, such as `--relay-stats`.
  - `offer`, `answer`, `delete` and `start recording` each change a production relay.
  - None is representable on that path.

## Set the quality thresholds to your own network

**Problem:** Every stream shows yellow, or nothing ever does.
The shipped thresholds describe a general network, and yours is not one.

The eight quality knobs carry no built-in command-line default.
So a value you do not pass leaves the config file's value in charge.
[Measure call quality](call-quality.md#set-the-thresholds-to-your-network) shows the `[quality]` file form, what the thresholds change, and how to check that sipnab took them:

```bash
sipnab -N -I capture.pcap --mos-warn 4.0 --mos-bad 3.2 --jitter-warn-ms 20 --jitter-bad-ms 50 --loss-warn-pct 1.0 --loss-bad-pct 3.0 --report --no-cli-print
```

Round-trip time has its own pair, read from RTCP when the capture carries it:

```bash
sipnab -N -I capture.pcap --rtt-warn-ms 150 --rtt-bad-ms 300 --report --no-cli-print
```

The one MOS input a passive tap cannot measure is the one-way delay.
Declare it, rather than letting the default stand:

```bash
sipnab -N -I capture.pcap --one-way-delay 40 --report --no-cli-print
```

**What to look for:**

- A MOS built on an assumed delay is only as good as the assumption.
  - `media_diagnostics` ([Ask why the MOS is what it is](recipes-agents.md#ask-why-the-mos-is-what-it-is)) reports `delay.assumed: true` when nothing supplied one.
  - That is the flag to read before quoting a score to a carrier.
- `--pdd-threshold` defaults to ITU-T E.721's target for an **international** connection.
  - A capture does not say what kind of call it holds.
  - A network that knows its traffic is local or toll wants a tighter number.

The signaling and media findings have thresholds of their own, under
`[diagnosis]` in the configuration file. Each finding and the setting that
moves it:

| Finding | Flag | Config key under `[diagnosis]` | Default |
|---|---|---|---|
| Slow post-dial delay, and the `pdd` term of `--problems` and `--slow-setup` | `--pdd-threshold` | `post_dial_delay_secs` | 11.0 s |
| A `2xx` never acknowledged | `--ack-timeout` | `ack_timeout_secs` | 32.0 s |
| An `INVITE` with no final response | `--no-final-response-timeout` | `no_final_response_secs` | 180.0 s |
| Duration asymmetry between the two legs | `--duration-asymmetry-pct` and `--duration-asymmetry-secs` (a call must clear both) | `duration_asymmetry_pct`, `duration_asymmetry_secs` | 5.0 %, 2.0 s |
| Late media after the `200 OK` | `--late-media-ms` | `late_media_ms` | 500 ms |
| One-way audio withheld when comfort noise explains it | `--cn-suppression-ratio` | `cn_suppression_ratio` | 0.3 |

A tighter late-media threshold reports a delay the default lets pass:

```bash
sipnab -N -I capture.pcap --late-media-ms 40 --json-dialogs --no-cli-print --quiet | jq -c '.diagnosis.hints'
```

Against [`tests/pcap-samples/sip-over-tcp.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-over-tcp.pcap),
whose media starts 47 ms after the answer, the default prints `[]` and this
prints:

```json
["Late media: RTP started 47 ms after 200 OK — far end was slow to send, or the media path wasn't ready when signaling completed."]
```

A looser duration threshold quiets a B2BUA whose legs never end together.
[`tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap)
reports `Duration asymmetry: A leg lasted 15.8s, B leg 11.5s (Δ 4.4s)` at the
defaults, and nothing with `--duration-asymmetry-secs 5`.

**Pitfalls:**

- Thresholds change which figures the output colors, and which ones it reports.
  - They do not change the measurement.
  - So widening one to quiet a report hides the finding rather than fixing it.
- `--one-way-delay` is a declaration about the observed path.
  - Declaring one you have not measured trades an honest default for a confident wrong number.

## Export RTP audio as WAV

**Problem:** A call sounds bad. You want the actual audio to listen to or share.

### Export a WAV from the command line

Name the call with `--export-audio`. sipnab reads the capture, writes the
call's decoded audio to a WAV file and prints what it wrote. Against
[`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap):

```bash
sipnab -N -I capture.pcap --export-audio 1-1966@10.0.2.20 --export-audio-out call.wav --no-cli-print
```

```text
Exported 8.5s of mu-law audio (425 frames, PCMU/8000Hz) to call.wav — PARTIAL: media in only ONE direction reached this capture; no stream going the other way was observed. That may be a one-way call, or a capture point that only sees one leg -- this file cannot tell you which.
```

- `--export-audio-out <FILE>` names the file. Without it, the name is the
  Call-ID with every character other than a letter, a digit, `-`, `_` or `.`
  replaced by `_`, plus `.wav`: here `1-1966_10.0.2.20.wav`, in the current
  directory.
- The file is mono for one stream and stereo for two.
- sipnab never overwrites a file. An existing one exits 1:
  `--export-audio: Failed to create WAV file: 1-1966_10.0.2.20.wav: File exists (os error 17)`
  is what a second run without `--export-audio-out` printed.
- A Call-ID the capture does not hold exits 1:
  `--export-audio: no SIP dialog and no RTP stream associated with call_id 'nosuch@example.com' in this capture`.
- `--no-cli-print` keeps the capture's SIP messages off the terminal, so the
  export line is the only output on stdout.
- `--export-audio` keeps the call's audio payload for the run by itself. It
  needs no `--retain-audio`.

### Export a WAV over REST

A server started with `--retain-audio` returns a call's audio from
`GET /v1/dialogs/{call_id}/audio`:

```bash
sipnab -N -I capture.pcap --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem --retain-audio --no-cli-print
```

```bash
curl --cacert tls/ca.pem -s -o call.wav -w '%{http_code} %{content_type}\n' 'https://127.0.0.1:8080/v1/dialogs/1-1966@10.0.2.20/audio'
```

```text
200 audio/wav
```

Without `--retain-audio` the same request answers `422` with a body that
starts `No audio payload retained`. The MCP `export_audio` tool writes the
same file under `--mcp-file-root`.

### Export one stream of a call

To write one stream of a call instead of the whole call, name it by its
SSRC: `--export-audio-ssrc` on the CLI, `?ssrc=` on REST, `ssrc` on the MCP
tool. See [Listen to one stream of a call](call-quality.md#listen-to-one-stream-of-a-call).

### Export a WAV from the TUI

The TUI saves either one RTP stream or a whole call. Which one depends on
the view you press F2 in:

| View | What the WAV holds |
|---|---|
| RTP Streams list | The highlighted stream only, mono |
| Stream Detail | The stream it shows only, mono |
| Call list | The highlighted call's streams: mono for one, stereo for two |
| Call flow | The call's streams: mono for one, stereo for two |

Prerequisites: the capture must carry the RTP payload. On a live capture,
use `--capture-profile full` or a `--snaplen` large enough for the packets.

Save one stream:

```bash
sipnab -I capture.pcap
#   → press Tab to switch to the RTP Streams list
#     (or press r in a call flow to list that call's streams)
#   → highlight the stream (Up/Down); each direction of each party is its own row
#   → F2 opens the Save dialog with WAV already chosen
#   → Enter to save
```

Save the whole call: highlight the call in the call list, or open its call
flow, then press F2, cycle the format (Tab or Up/Down) to WAV and press Enter.

A timestamped `.wav` lands at the path you choose.
The Save dialog also exposes PCAP, PCAP-NG, PCAP+RTP (with the audio), TXT, JSON, NDJSON, CSV, HTML, Markdown, RTP JSON, SIPp XML and NOTES formats.
WAV is the format you want for audio.

Calls with more than two streams:

- A conference, a re-INVITE that adds a party, an SSRC change or a transfer
  gives a call more than two streams. The RTP Streams list shows every one.
- A WAV carries two channels. A whole-call save writes the first two streams and
  says in its status line and in the file's note how many it left out.
- To keep every stream, save each one from the RTP Streams list.

Verify: the status line of a one-stream save starts with the stream's SSRC
and sockets, as the list shows them, for example
`Stream 0x0000B001 (198.51.100.200:50002 -> 198.51.100.11:40002): Exported 0.2s of mu-law audio`.
`ffprobe -v error -show_entries stream=channels -of csv=p=0 out.wav` prints `1`
for a one-stream save.

Troubleshoot:

- `No RTP stream selected`: the list shows no stream, because the capture holds
  none or a search or filter hides every row. Clear the search, then save again.
- `Stream not found`: sipnab no longer holds the stream shown in Stream Detail.
  Go back to the list and pick a stream it still shows.
- `WAV export failed` naming the codec or `No audio payload retained`: the
  selected stream has nothing sipnab can decode. The other streams of the call
  are not written in its place.

### Save stream quality numbers from the TUI

The RTP JSON save writes each stream's jitter, packet loss, MOS and counters
as one JSON array. It saves the same streams a WAV save from the same view
would:

| View | What the file holds |
|---|---|
| RTP Streams list | The highlighted stream only |
| Stream Detail | The stream it shows only |
| Call list | The highlighted call's streams; with no call highlighted, every stream |
| Call flow | The call's streams |

Prerequisites: a capture with RTP. RTP JSON decodes no audio, so it needs no
payload and saves streams of any codec.

Steps:

1. Open the view whose streams you want, and highlight the stream or call.
2. Press F2.
3. Cycle the format to RTP JSON (Tab or Up/Down). The dialog's `Streams:` line
   says which streams the file is to hold, for example
   `Streams: only stream 0x0000B001 (198.51.100.200:50002 -> 198.51.100.11:40002)`.
4. Press Enter.

Verify: the status line names the streams sipnab saved, then the count, for example
`Stream 0x0000B001 (198.51.100.200:50002 -> 198.51.100.11:40002): Saved 1 RTP stream (JSON) to out.rtp.json`,
`Whole call: Saved 4 RTP streams (JSON) to out.rtp.json` or
`Every stream: Saved 9 RTP streams (JSON) to out.rtp.json`.
`jq length out.rtp.json` prints the count.

Troubleshoot:

- `No RTP stream selected`: the stream list shows no stream. Clear the search,
  then save again. sipnab writes no file and keeps any file already at the path.
- `Stream not found`: sipnab no longer holds the stream shown in Stream Detail.
- `No RTP streams associated with this dialog`: the call has no stream sipnab
  linked to it. Save from the RTP Streams list, which shows every stream.
- You wanted every stream: save from the call list with no call highlighted,
  or select each stream in turn.

### Live audio playback (TUI)

You may have built with the `audio` feature (in default). Then:

- Press `Enter` on a stream to open Stream Detail.
- Then `Shift+P` plays that stream through your local audio device.
- Playback decodes G.711 (`PCMU`, `PCMA`) and Opus. A G.722 or G.729 stream
  exports to WAV but does not play.
- Only Stream Detail binds that key. The stream list ignores it.

### Check whether the file holds the whole call

Every exported WAV carries a comment recording its origin. The comment holds:

- the sipnab version,
- the mechanism (`sipnab-capture`),
- whether anything is missing.

Read it with any tool that shows RIFF metadata:

```bash
ffprobe -v error -show_entries format_tags -of default=noprint_wrappers=1 call.wav
```

```text
TAG:comment=Produced by sipnab 0.5.232 via mechanism sipnab-capture. Audio decoded from RTP payload this run retained; it is bounded by where the capture point sat and by what retention kept, and is not a recording made by the endpoints. INCOMPLETE. — PARTIAL: media in only ONE direction reached this capture; no stream going the other way was observed. That may be a one-way call, or a capture point that only sees one leg -- this file cannot tell you which.
```

A complete file says `No omissions recorded`.
A partial one says `INCOMPLETE` and names the reason, because these are different problems:

| The note says | What happened | What to do |
|---|---|---|
| `the payload ring wrapped and dropped N earlier frame(s)` | The call was longer than the `[limits] max_audio_frames` cap. The file holds the END of it. | Raise or remove `[limits] max_audio_frames` |
| `the [limits] max_audio_bytes retention budget was reached and released N earlier frame(s)` | The audio retained across every call reached the budget, and the oldest stream gave up its earliest frames. The file holds the END of it. | Raise `[limits] max_audio_bytes` |
| `N earlier frame(s) were released after this call's vCon container was written` | A live capture wrote this call's vCon, which carries the audio, and then released it | Read the audio from the vCon container |
| `N of M stream(s) on this call are NOT in this file` | A WAV carries two channels; a call of three or more streams does not fit | Save each stream from the RTP Streams list ([Export a WAV from the TUI](#export-a-wav-from-the-tui)) |
| `(G729)` beside that | sipnab did not decode a G.729 stream: the host has no codebook tables, or the binary lacks the `g729` feature | Run `sipnab g729 install` ([G.729 decoding](g729.md)), then export again. `sipnab --version` lists `g729` when the binary carries it |
| `N frame(s) failed to decode` | The decoder rejected individual Opus frames | Check for truncation (`--snaplen`) |
| `media in only ONE direction reached this capture` | sipnab saw no stream going the other way. Either the call really was one-way, or the capture point only sees one leg | Check where the tap sits before treating it as a fault |

sipnab writes the note after the audio.
So the first 44 bytes stay a standard WAV header, and every player reads the file normally.

**Pitfalls:**

- Codecs sipnab decodes to WAV:
  - G.711 µ-law (`PCMU`, payload type 0),
  - G.711 A-law (`PCMA`, payload type 8),
  - G.722 (payload type 9),
  - Opus (dynamic payload type; the `rtpmap` name matches in any case),
  - G.729 (payload type 18), when the binary carries the `g729` feature and you have installed the codebook tables.
    [G.729 audio](g729.md) covers `sipnab g729 install`.
  - Other codecs (AMR, GSM, video) are not decoded. The export names the codec it skipped.
- A call whose only stream is G.729, on a host without the tables, exits 1 with
  `--export-audio: No stream on this call carries a codec that decodes to WAV (found: G729)`
  and the line that names `sipnab g729 install`.
- **An export refusing with "No audio payload retained" is telling you about the run, not the call.**
  - It means this run kept no payload to decode.
  - Most often, that is because retention was off.
  - It is not a finding that the call was silent.
- On a host with no audio device, such as a headless server, the TUI disables playback.
  - It shows a message suggesting F2 → WAV instead.
- A vCon export with `--retain-audio` carries each call's audio inside the container as a `recording` ([Export one call to a conversation archive as a vCon](recipes-share.md#export-one-call-to-a-conversation-archive-as-a-vcon)).

## Next

- [Measure call quality](call-quality.md)
- [Recipes for HEP, relays and metrics](recipes-collect.md)
