# Troubleshooting

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use this page when calls fail, drop or sound bad, and you have a capture of them. Find
what the caller says in the table, go to that section, and run its commands in
order.

When sipnab itself is the problem, for example it shows no calls or does not start, go to
[A problem with sipnab itself](#a-problem-with-sipnab-itself).

## Find your symptom

| What the caller says | Look first at | Section |
|---|---|---|
| "It just says the number is unavailable" / the call never connects | The response code. It names the reason | [Failed calls](#failed-calls) |
| "It rings and rings, then nothing" / 408, or no response at all | The `ICMP` lines at the end of the run. The network may have said why | [Nothing came back](#nothing-came-back-408-or-silence-ask-the-network) |
| "It hangs up after 30 seconds" / after exactly 15 or 30 minutes | Who sent the BYE, and how long after the answer | [Dropped calls](#dropped-calls-call-answers-then-disconnects-mid-conversation) |
| "Calls to that one carrier fail immediately" / 488 | The codecs that the caller offered | [488 Not Acceptable Here](#488-not-acceptable-here-codec-mismatch) |
| "They can hear me but I can't hear them" | NAT: audio from an address that nobody announced | [One-way audio](#one-way-audio) |
| "Dead air" / "the line went quiet" but the call stayed up | The sound itself, with `--retain-audio` | [Dead air and clipping](#dead-air-and-clipping) |
| "It sounds choppy / robotic / underwater" | Loss and jitter of each stream | [Poor call quality](#poor-call-quality) |
| Every call in the capture looks lossy at once | Whether sipnab lost the packets, and not the network | [Tuning capture](tuning-capture.md), then [Poor call quality](#poor-call-quality) |
| "There's a long pause before it rings" | Whether the phone had to repeat its request | [Slow call setup](#slow-call-setup-post-dial-delay) |
| "Audio dies as soon as they answer" / works internally, not externally | The address that the SDP names for the audio | [NAT traversal issues](#nat-traversal-issues) |
| "The phones keep dropping off" / no inbound calls arrive | The registrar's answer, and the time it grants | [Registration failures](#registration-failures) |
| "Something is hammering the PBX" / probes across unknown extensions | Which address asks, and with what program | [SIP scanner detection](#sip-scanner-detection) |
| The two legs of a call through OpenSIPS `topology_hiding("C")` do not join | The mapping that OpenSIPS sends | [Troubleshooting the OpenSIPS mapping](opensips-sipnab.md#6-troubleshooting), or [Decode the hidden Call-ID](opensips-sipnab.md#decode-the-hidden-call-id) |
| Nothing yet. You have a capture and a complaint | Every call with a problem, in one list | [Start here](#start-here-one-pass-over-everything) |

The commands say `capture.pcap`. Put the name of your file there. Where they say
`abc123@host`, put a Call-ID from your own list.

**No capture at hand?** These samples from the repository show some of the symptoms:

| Section | Sample |
|---|---|
| Failed calls | [`sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap) |
| 488 Not Acceptable Here | [`sip-488-codec-reject.pcapng`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-488-codec-reject.pcapng) |
| One-way audio | [`sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap) |
| Poor call quality | [`Asterisk_ZFONE_XLITE.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap) |
| NAT traversal issues | [`stun_sdp_mismatch.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/stun_sdp_mismatch.pcap) |
| Registration failures | [`sip-auth-failure.pcapng`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-auth-failure.pcapng) |
| SIP scanner detection | [`sip-scanner-and-register-flood.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip-scanner-and-register-flood.pcap) |

## Start here: one pass over everything

You do not know yet which problem you have? `--problems` lists every call that has one:

```bash
sipnab -N -q -I capture.pcap --problems --report --no-cli-print
```

With `sip-problem-call.pcap`, which holds five calls:

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
busy-3a2b1c@192.0.2.30           carol          dave           Failed       486    1s         4      -        -
decline-7c6d5e@198.51.100.30     erin           frank          Failed       603    1s         4      -        -
notfound-1b2c3d@203.0.113.30     grace          heidi          Failed       404    1s         4      -        -
unavail-4e5f60@192.0.2.50        ivan           judy           Failed       503    1s         4      -        -

Why these calls are listed:
carol -> dave, 22:13:23, busy-3a2b1c@192.0.2.30
  - The call failed: 486 Busy Here (packet sip-problem-call.pcap#7)
erin -> frank, 22:13:26, decline-7c6d5e@198.51.100.30
  - The call failed: 603 Decline (packet sip-problem-call.pcap#11)
grace -> heidi, 22:13:29, notfound-1b2c3d@203.0.113.30
  - The call failed: 404 Not Found (packet sip-problem-call.pcap#15)
ivan -> judy, 22:13:32, unavail-4e5f60@192.0.2.50
  - The call failed: 503 Service Unavailable (packet sip-problem-call.pcap#19)
```

Four calls failed. The fifth was good, so it is not in the list. From 0.6.5 on, the
lines under the table give the reason for each. Take a Call-ID and ask
for the report of that call:

```bash
sipnab -N -q -I capture.pcap --call-report 'abc123@host' --no-cli-print
```

The last lines, under `Issues Detected` and `Signaling Issues`, name what sipnab found.
Then go to the section for it.

`--problems` looks for more than failed calls: one-way audio, high loss or jitter, NAT
mismatches, many retransmissions, slow setup, and a difference in codec, packet
time, payload type or duration between the two directions. It is
shorthand for the full Filter-DSL expression `state == 'Failed' OR one_way == true OR rtp.loss >= 5.0 OR rtp.jitter >= 50.0 OR nat_mismatch == true OR retransmits > 3 OR pdd > 11.0 OR codec_asymmetry == true OR ptime_asymmetry == true OR payload_asymmetry == true OR duration_asymmetry == true OR late_media == true`, with the default thresholds.

### Check that sipnab reads your SIP port

SIP often runs on another port than 5060: carrier trunks and SBCs use 5070 or 5080.

- `--portrange` defaults to `5060-5061`.
- sipnab skips any SIP message whose source and destination ports both fall
  outside it.
- Skipped messages reach no count, no dialog and no output.

For a file, sipnab says so on stderr and again at the end of the run:

```text
NOT ANALYZED: 1 further SIP message(s) were seen on ports outside --portrange
and are in none of the totals above. Busiest: 8090 (1). Re-run with
--portrange 1-65535 to include them.
```

When you see that line, or when the call you look for is missing, add
`--portrange 1-65535` to every command on this page and start again.

On a **live** capture the range becomes the filter in the kernel. The other traffic
never reaches sipnab, and nothing reports it missing. Set the range before you
capture.

### Check that sipnab could decode the packets

- Some frames are on a link type, EtherType or IP protocol sipnab has no
  decoder for. Such a frame produces nothing.
- It counts as a packet (it arrived).
- It contributes to no message, dialog or stream.

sipnab reports those separately, with the numbers that name them:

```text
NOT DECODED: 3 of 3 frame(s) (100.0%) produced nothing and are in none of
the counts above. Reasons: unsupported link type 147 (3). NOTHING IN THIS
CAPTURE WAS READ — every frame failed to decode, so the totals above
describe no traffic whatsoever and a zero among them is not evidence of
absence.
```

This line shows the difference between two cases:

- *there is no SIP in this capture*
- *I could not read one single frame of this*

The totals alone render both cases identically. When the share is high:

- Treat every zero on this page as **unknown**, not as a finding.
- Fix the decode first.

The number in each reason is what you act on:

| Reason | What it means | What to do |
|---|---|---|
| `unsupported link type N` | The pcap's DLT has no decoder here. [Link types](encapsulations.md#link-types) lists the ones sipnab reads, and `147` to `162` are the private-use `DLT_USER` range. | Convert it: `editcap -T ether in.pcap out.pcap`. If the link type is one sipnab should read, open an issue naming the number. |
| `not IP (EtherType 0xNNNN)` | The frame decoded and carried no IP. `0x0806` is ARP, `0x8847` MPLS, `0x88CC` LLDP. | ARP and LLDP are ordinary background -- expect a few on any Ethernet capture. A large MPLS or PPPoE share means the mirror is giving you the encapsulated form. |
| `ESP not NULL-encrypted (IP protocol 50)` | IPsec ESP whose payload failed the checks that prove NULL encryption, so it carries real encryption, or a protection sipnab cannot read. | sipnab takes no ESP keys. Take the capture inside the tunnel, or run the lab with NULL encryption, which sipnab reads. See [Tunnels above the link layer](encapsulations.md#tunnels-above-the-link-layer). |
| `no transport (IP protocol N)` | IP decoded, and its payload is no transport sipnab handles. `2` is IGMP, `89` OSPF, `103` PIM. | Routing and multicast control traffic is ordinary background. A large share of another number means a tunnel sipnab does not strip. |
| `truncated frame` | The frame is shorter than a header it declares. | Raise `--snaplen` on the capture, or re-take it. |
| `decode error` | The decoder rejected the bytes outright. | Usually a corrupt or mis-declared file; try `editcap` or `tshark -r` on it. |

### Check where the capture comes from

The answer is in the capture only when both of these are true:

- It covers the time of the call.
- It comes from a point that sees both directions.

## Failed calls

A call that fails gets a response code, and the code says why. List the failed calls:

```bash
sipnab -N -q -I capture.pcap --filter "state == 'Failed'" --report --no-cli-print
```

The column `Code` has the code of each call. To get the reason in words as well,
one line for each response, use `jq`:

```bash
sipnab -N -I capture.pcap --filter "state == 'Failed'" --json \
  | jq -c 'select(.is_request == false) | {call_id, status_code, reason}'
```

With [`sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap):

```json
{"call_id":"busy-3a2b1c@192.0.2.30","status_code":486,"reason":"Busy Here"}
{"call_id":"decline-7c6d5e@198.51.100.30","status_code":603,"reason":"Decline"}
{"call_id":"notfound-1b2c3d@203.0.113.30","status_code":404,"reason":"Not Found"}
{"call_id":"unavail-4e5f60@192.0.2.50","status_code":503,"reason":"Service Unavailable"}
```

For a ticket, write the report of one call to a file. The redirect overwrites
`report.md` in the current directory.

`--no-cli-print` is not optional here.

- Without it, sipnab dumps every message in the capture ahead of the report.
- The file you attach then opens with hundreds of lines of raw SIP.

```bash
sipnab -N -I capture.pcap --call-report "abc123@host" --markdown --no-cli-print > report.md
```

**What to look for:** the code.

| Code | Meaning | Typical fix |
|------|---------|-------------|
| 401/407 | Authentication required | Check credentials, realm mismatch, nonce expiry |
| 403 | Forbidden | ACL/IP allowlist, registration required, call barring |
| 404 | Not found | Bad dial plan, missing route, number not provisioned |
| 408 | Request timeout | Endpoint unreachable, DNS failure, firewall |
| 486 | Busy here | Endpoint occupied, no call waiting. Not a fault |
| 488 | Not acceptable here | Codec mismatch, SDP incompatibility -- full recipe [below](#488-not-acceptable-here-codec-mismatch) |
| 503 | Service unavailable | Upstream overload, trunk down, proxy crash |
| 603 | Decline | The callee refused the call. Not a fault |

**Next steps:**

- The response code may be 408, or you may see high `retransmits`. Then the problem is network-level.
  - Check connectivity and firewall rules before touching SIP config.
  - [Nothing came back](#nothing-came-back-408-or-silence-ask-the-network) turns that "network-level" guess into evidence.

## Nothing came back (408, or silence): Ask the network

A 408 and a call that simply stops both look like "the far end did not answer". Usually that is an inference from silence. Sometimes it is not.

- A router or the host itself may have sent an ICMP error quoting your request.
- Then the network stated the cause, and sipnab reads it.

Any run that saw such an error ends with a capture-wide tally on stderr. So you do not have to go looking for it. A run that saw none prints nothing:

```text
ICMP: 4 error(s) quoting a SIP request, naming 2 unreachable endpoint(s).
Busiest: 192.0.2.10:5060 (2, port unreachable), 192.0.2.11:5080 (2, host unreachable).
```

When you see that line, pull the affected calls out as one object each. Then read the finding:

```bash
sipnab -N -I capture.pcap --json-dialogs --no-cli-print --quiet \
  | jq -c 'select(.signaling_diagnosis.icmp_unreachable) |
           {call_id, method,
            code: (.final_status_code // .signaling_diagnosis.final_failure.code),
            icmp: .signaling_diagnosis.icmp_unreachable}'
```

Then read one of them in full. The report:

- lays the ICMP finding beside the SIP timeline
- names the messages it came from

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --no-cli-print
```

```text
Signaling Issues:
  - Final failure: 408 Request Timeout
    meaning: The server could not produce a response in time. The callee may be unreachable or unresponsive.
    evidence: #2 408 Request Timeout
  - ICMP port unreachable: 192.0.2.10:5060 unreachable (2 times), reported by 198.51.100.1
    evidence: #0 OPTIONS, #1 OPTIONS
```

**What to look for:**

| Field | What it tells you |
|-------|-------------------|
| `description` | The network's own words -- `port unreachable`, `host unreachable`, `administratively prohibited`. Each points somewhere different. |
| `unreachable_endpoint` | The socket that did not answer. **This is the machine to go and look at.** |
| `reported_by` | The device that noticed and said so -- usually a working router in the path. Do not send an engineer here. |
| `errors` | Exact count of such errors for this call. Two or three says the peer was consistently unreachable, not momentarily busy. |

**Next steps:**

- `port unreachable` means the host is up and nothing is listening on that port.
  - Check that the SIP service is running and bound where you think.
  - Check that the port in the `Contact`/`Via` matches what it actually listens on.
  - **This is not a network fault.**
- `host unreachable` or `network unreachable` is a routing problem short of the destination.
  - The reporter names the hop that gave up.
  - Nothing reached the host, so the capture says nothing about its ports.
- `administratively prohibited` (v4 codes 9, 10, 13; v6 type 1 code 1) is a **firewall or router ACL, not a dead host**.
  - The peer may be perfectly healthy and answering everyone else.
  - The fix is on the filtering device.
  - That is a different team from the one you call about an unreachable host.
  - Count the two kinds separately before you dispatch anyone. One capture can
    hold both.
- No ICMP at all does **not** clear the network.
  - Most firewalls drop ICMP errors outright.
  - The summary can only report what the capture holds.

A call may show both `retransmissions` and `icmp_unreachable`. Read them together rather than as two problems.

- The retransmission count is how hard the sender tried.
- The ICMP error is why nothing came back.

sipnab annotates the retransmission finding with `icmp_cause`.

- It stops offering its own guess at the reason.
- It keeps the count. "11 OPTIONS over 300 s" and "3 INVITEs over 3 s" are the same cause. They are a very different operational picture.

There is no `icmp` field in the Filter DSL. So select these calls with `jq` on `--json-dialogs` as above, not with `--filter`.

## Dropped calls (call answers, then disconnects mid-conversation)

The call sets up fine and both sides talk. Then it dies partway through. This often happens after a suspiciously round number of minutes.

Enumerate the calls that established and then ended early. These calls completed, but were far shorter than a real conversation:

```bash
sipnab -N -I capture.pcap --filter "duration < 120.0 AND state == 'Completed'" --json \
  | jq -r '.call_id' | sort -u
```

Then print the messages of one of those calls. They show who sent the BYE, and exactly when. Substitute a Call-ID from the list above for `abc123@host`:

```bash
sipnab -N -I capture.pcap --filter "call_id == 'abc123@host'" | grep -E '^[0-9]{2}:'
```

One line prints for each message, for example:

```text
14:52:59.666 10.0.2.20:5060 -> 10.0.2.15:5060 INVITE (SDP) UDP
14:52:59.666 10.0.2.15:5060 -> 10.0.2.20:5060 100 Trying UDP
14:52:59.670 10.0.2.15:5060 -> 10.0.2.20:5060 200 OK (SDP) UDP
14:52:59.670 10.0.2.20:5060 -> 10.0.2.15:5060 ACK UDP
14:53:08.170 10.0.2.15:5060 -> 10.0.2.20:5060 BYE UDP
14:53:08.170 10.0.2.20:5060 -> 10.0.2.15:5060 200 OK UDP
```

For the media, print when each RTP stream started and stopped. Only the JSON form of the call report has these times:

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --json --no-cli-print \
  | jq '.streams[] | {src, dst, packets, first_seen, last_seen}'
```

Match the signature:

- **BYE about 32 seconds after the answer**: the callee sent its `200 OK` again and again,
  and the caller's `ACK` never reached it. After 32 seconds it gives up.
  - Look for repeated `200 OK` lines, and no `ACK` after them.
  - The usual cause is a wrong address in the `Contact` or `Record-Route` header.
    See [NAT traversal issues](#nat-traversal-issues).
- **BYE at a round interval after answer**: [RFC 4028](https://www.rfc-editor.org/rfc/rfc4028.html) **session-timer expiry**.
  - The interval is exactly 15 min, 30 min or 1 h. For example: 200 OK at `14:00:02`, BYE at `14:30:02`.
  - One side never sent (or never received) the session refresh re-INVITE/UPDATE.
  - It tore the call down when `Session-Expires` ran out.
- **RTP last packet well before the BYE**: a NAT/firewall **idle timeout silently dropped the media path**.
  - The stream's `last_seen` is minutes earlier than the BYE.
  - The endpoint's RTP-timeout watchdog eventually hung up.
- **BYE from the carrier side, accompanied by SIP retransmits**: trunk-side reset, or an upstream element recycling the session.

**Next steps:**

- Session timer:
  - Align `Min-SE` / `Session-Expires` between PBX and trunk.
  - Confirm the negotiated refresher actually sends the refresh before expiry.
- NAT/firewall:
  - Enable RTP keepalives (or comfort noise) on the endpoints.
  - Raise the firewall's UDP session timeout above the keepalive interval.
- Disable SIP ALG on intermediate NAT devices. It corrupts dialogs in ways that surface as mid-call drops.

<!-- "488 Not Acceptable Here" is the SIP reason phrase verbatim ([RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html)).
Sentence-casing it would name a response that does not exist. -->
<!-- vale sipnab.Headings = NO -->

## 488 Not Acceptable Here (codec mismatch)

An INVITE comes back `488 Not Acceptable Here`. The callee (or an SBC in the path) found no common codec between the SDP offer and what it supports.

Find every 488 rejection in the capture:

```bash
sipnab -N -I capture.pcap --filter "state == 'Failed'" --json \
  | jq -c 'select(.status_code == 488) | {call_id, status_code, reason}'
```

With [`sip-488-codec-reject.pcapng`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-488-codec-reject.pcapng):

```json
{"call_id":"codec-reject-synth","status_code":488,"reason":"Not Acceptable Here"}
```

Then compare the SDP offer against the answer for one of those calls. Substitute its Call-ID for `abc123@host`:

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --json --no-cli-print \
  | jq -c '.sdp_timeline[] | {direction, codecs, media_addr, media_port}'
```

The call report's `sdp_timeline` lists each offer and answer with its codecs. The text form of the report does not have it.

- A 488 means there is no overlap.
- For example, the offer carries only `G729`, while the callee's profile allows only `PCMU, PCMA`.
- The reject may come from an SBC. Then the offer may never have reached the far end at all.

**Next steps:** Do one of these, so the offer and answer share at least one codec:

- Enable transcoding on the SBC/media server.
- Add the missing codec to the endpoint/trunk profile.

<!-- vale sipnab.Headings = YES -->

## One-way audio

The audio (RTP) goes in one direction only. The caller hears the callee, or the other way round, but not both.

List the calls with one-way audio:

```bash
sipnab -N -q -I capture.pcap --one-way --report --no-cli-print
```

Then ask why, for one of them. `Issues Detected` at the end names what sipnab found:

```bash
sipnab -N -q -I capture.pcap --call-report 'abc123@host' --no-cli-print
```

With [`sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap) and its first call, `1-1966@10.0.2.20`, it says:

```text
Issues Detected:
  - RTP flowed 10.0.2.15:27942 -> 10.0.2.20:6000 only (SSRC 0x343da99b). No reverse media flow detected.
```

In this sample that is not a fault: the caller asked to receive only (`recvonly` in its
SDP), as a caller does who listens to an announcement. Look for `recvonly` and `sendonly`
before you look for a fault.

For a program, `--json` gives one record for each SIP message of these calls. Select the
fields that you need with `jq`. Against [`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap):

```bash
sipnab -N -I tests/pcap-samples/sip-rtp-g711.pcap --one-way --json | jq -c '{is_request, method, status_code, call_id, from, to}'
```

```json
{"is_request":true,"method":"BYE","status_code":null,"call_id":"1-1966@10.0.2.20","from":"test <sip:test@10.0.2.15:5060>;tag=QvN92t713vSZK","to":"\"PCMU/8000\" <sip:sipp@10.0.2.20:5060>;tag=1"}
{"is_request":false,"method":null,"status_code":200,"call_id":"1-1966@10.0.2.20","from":"test <sip:test@10.0.2.15:5060>;tag=QvN92t713vSZK","to":"\"PCMU/8000\" <sip:sipp@10.0.2.20:5060>;tag=1"}
```

`--one-way` is shorthand for a Filter-DSL condition. To combine it with others, write that condition out:

```bash
sipnab -N -I capture.pcap --filter "one_way == true" --json
```


### First: check whether the network already answered

Before reasoning about NAT, look at the end of the run.

- Something may have sent an ICMP error about the media itself.
- Then the network has already stated the cause, and there is nothing to infer:

```text
ICMP: 27 error(s) quoting non-SIP traffic, 27 of them media, across 6 flow(s). Attributed to a stream or SDP endpoint: 27; matched nothing this capture holds: 0.
  ICMP port unreachable: RTP (payload type 0) from 192.0.2.5:42180 to 198.51.100.9:21750 could not be delivered (11 times), reported by 198.51.100.9. This is one of the media streams in this capture (1 call(s) affected). Audio sent that way is discarded before it arrives, which is heard as one-way or missing audio. The host answered, so it is reachable -- nothing was listening on that port. Check the service and the address it binds, not the network.
```

sipnab ties each media ICMP error to a call by trying these matches in order,
and each line names the one that succeeded:

- the quoted datagram's own 5-tuple against a tracked stream
- the SSRC inside the quote
- either socket against a tracked stream endpoint
- an SDP-advertised media address, or the RTCP port one above it ([RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html) Section 11)

The first two identify the stream itself. The last two identify an address the
stream used, or one the SDP offered.

A quote that matches nothing is still counted and printed, under `matched
nothing this capture holds`. The endpoint it names is real. Widen the capture
to include that endpoint's traffic, then read the run again.

**What to look for:**

- ICMP errors against the media ports (above).
  - This is a stated cause, not an inference.
  - Read these before anything else in this section.
- `nat_mismatch == true` alongside `one_way`.
  - RTP reached the capture point from an address no SDP in the dialog advertised.
  - That is what a NAT rewriting the media source looks like.
  - This is the most common cause.
- Codec asymmetry in the SDP offer/answer. One side offers a codec the other doesn't support.
- RTP ports in the SDP that never receive traffic. A firewall is blocking the return path.

**Next steps:**

- The run may have printed a media ICMP line. Then act on that first.
  - It names the socket that rejected the audio and the device that reported it.
  - Nothing below can improve on a router's own statement.
- Check NAT: `sipnab -N -I capture.pcap --filter "one_way == true AND nat_mismatch == true" --json`
- If NAT is the cause: enable `fix_nated_contact` / `fix_nated_register` on the proxy, or deploy a TURN server.
- If NAT is clean:
  - Verify symmetric RTP.
  - Check for SIP ALG on intermediate firewalls (disable it).
  - Confirm both endpoints negotiate a common codec.

## Dead air and clipping

The hardest silent call to find is the one where nothing is wrong with the
packets.

- A gateway may send full-rate frames of digital silence.
- It puts every packet on the wire, in sequence, at the right rate, in both
  directions.
- Loss is zero and jitter is zero.
- The MOS is 4.36.
- No other check on this page fires.

Counting comfort-noise frames does not find it either. Those frames say "I am
sending silence", and this gateway is not saying anything.

So sipnab measures the audio itself. It needs the samples, which means
`--retain-audio`. Set `CALL_ID` to the call that went quiet, then run:

```bash
CALL_ID='a84b4c76e66710@pc33.atlanta.example.com'
```

```bash
sipnab -N -I capture.pcap --retain-audio --call-report "$CALL_ID" --json --no-cli-print
```

For a clean call, here the first call in the repository sample
[`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap), the report's `diagnosis.amplitude`
object reads:

```json
{
  "streams_measured": 1,
  "dead_air": false,
  "clipping": false,
  "streams": [
    {
      "ssrc": "0x343da99b",
      "src": "10.0.2.15:27942",
      "dst": "10.0.2.20:6000",
      "codec": "PCMU",
      "report": {
        "sample_rate": 8000,
        "duration_ms": 8500,
        "full_scale": 32124,
        "floor_dbfs": -60.0,
        "window_ms": 100,
        "min_dead_air_ms": 1000,
        "clip_threshold": 31802,
        "min_clip_run": 3,
        "dead_air": [],
        "dead_air_ms": 0,
        "clipping": [],
        "clipped_samples": 0
      }
    }
  ]
}
```

The `diagnosis.amplitude` object appears only on a run that kept the samples.
**Absent means not measured, never "clean"**. The same command without
`--retain-audio` prints `null`.

There are two measurements. Each has the threshold that produced it beside the number:

| Finding | What it measures | Threshold |
|---|---|---|
| `dead_air` | Windows whose RMS sits below a floor relative to the codec's own full scale, for at least 1,000 milliseconds in a row | -60 dBFS, measured over 100 ms windows |
| `clipping` | Runs of at least 3 consecutive samples at 99% of the codec's full scale or beyond | The codec's ceiling, not the 16-bit container's: 32,124 for G.711 mu-law, 32,256 for A-law |

Both are **amplitude measurements, not quality scores.** They report what the
samples did, and they do not change the MOS.

**Reading the result.**

- Dead air with a start time near the answer points at the media path.
  - Check [NAT traversal issues](#nat-traversal-issues) and
    [One-way audio](#one-way-audio) first.
  - A call that never carried audio is a different fault from one that stopped.
- Dead air starting mid-call, with packets still flowing both ways, is the
  gateway or the far-end mixer.
- Clipping is a gain stage.
  - Something upstream is driving the encoder into its ceiling.
  - No network change fixes it.

`sipnab_diagnosis_total{type="dead_air"}` and `{type="clipping"}` count calls
that ended with that finding. Neither ticks on a run that kept no audio.

## Poor call quality

[ITU-T G.109](https://www.itu.int/rec/T-REC-G.109-199909-I/en) grades the
E-model rating R, which ITU-T G.107 Annex B converts to MOS:

- Below R 70 (MOS 3.6), G.109 finds many users dissatisfied.
- Below R 60 (MOS 3.1), it finds nearly all of them dissatisfied.
- Below R 50 (MOS 2.6), G.109 does not recommend the connection.

Find the calls in a capture whose MOS fell below 3.0, past the "nearly all
users dissatisfied" line:

```bash
sipnab -N -I capture.pcap --filter "rtp.mos < 3.0" --json
```

You should see the SIP messages of every matching call as NDJSON, one record per message.
To list only which messages and calls matched, select those fields with `jq`.
Against [`tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap):

```bash
sipnab -N -I tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap --filter "rtp.mos < 3.0" --json | jq -c '{is_request, method, status_code, call_id}'
```

```json
{"is_request":true,"method":"INVITE","status_code":null,"call_id":"ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E."}
{"is_request":false,"method":null,"status_code":200,"call_id":"ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E."}
{"is_request":true,"method":"ACK","status_code":null,"call_id":"ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E."}
{"is_request":true,"method":"BYE","status_code":null,"call_id":"ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E."}
{"is_request":false,"method":null,"status_code":200,"call_id":"ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E."}
```

These records say *which* calls are bad. Pull the per-stream numbers (`jitter_ms`, `loss_pct`, quality intervals) with `--call-report <call-id>`.

To watch a live interface instead:

- Widen the same filter to jitter spikes and let it run.
- Each matching call prints as it happens.
- Live capture needs raw-socket access, hence `sudo`:

```bash
sudo sipnab -N -d eth0 --filter "rtp.mos < 3.0 OR rtp.jitter > 50" --json
```

**What to look for:**

| Metric | Threshold | Likely cause |
|--------|-----------|--------------|
| `rtp.mos` < 3.0 | Quality degradation | Aggregated impairment -- check jitter and loss |
| `rtp.jitter` > 30ms | Congestion or buffering | Network saturation, Wi-Fi, VPN overhead |
| `rtp.loss` > 2% | Packet drops | Overloaded links, QoS misconfiguration, carrier issue |

**Next steps:**

- Jitter is high but loss is low: the problem is buffering or path instability.
  Check for Wi-Fi hops, VPN tunnels, or missing QoS marking.
- Loss is high:
  - First rule out sipnab itself.
  - Then run a path MTR/traceroute to find where packets are dropping.
- The run logs a warning that starts `IMPOSSIBLE RATE:`: sipnab read the
  same traffic twice, such as a capture and its copy in one `-I` directory.
  [Measure call quality](call-quality.md#when-something-does-not-work) quotes
  the warning in full. Every count and rate in that run is too high,
  the loss and MOS included. Read one copy.
- To see when in the call the quality changed, and what the far end reported
  over RTCP, see [Measure call quality](call-quality.md).

> **Before you chase high loss on the network, check whether *sipnab* dropped the packets.**
>
> - A capture may lose packets to a full kernel ring buffer.
> - It then reports the missing RTP as network loss.
> - The numbers look identical, and the fix is on the wrong machine.
>
> sipnab warns on the first drop. It prints a summary at the end of a live capture.
>
> - You may see that warning.
> - Or loss may look implausibly high across *every* call at once.
> - In either case, the figure is measuring your capture rather than the call.
>
> [Tuning capture on a busy server](tuning-capture.md) covers:
>
> - how to read the two drop counters
> - what each one means
> - what to change
>
> This applies to live capture only.
>
> - An offline `-I` read of an existing pcap loses nothing.
> - The pcap itself may have lost detail in capture, by whatever wrote it.

### Deep-dive with stream detail

In the TUI, open the **Stream Detail** view:

- Navigate to a call's flow view, press `F6` to show its RTP streams, and
  press `Enter` on a stream's row.
- Or press `r` to jump to the streams list, then `Enter` on a stream.

This view shows:

- **MOS and jitter sparklines**.
  - These are visual trend graphs across the stream's lifetime.
  - They make it easy to spot the exact moment quality degraded.
- **Quality intervals**.
  - This is a per-interval breakdown of MOS, jitter, and loss.
  - You can correlate degradation with specific time windows.
- **Burst/gap analysis** ([RFC 3611](https://www.rfc-editor.org/rfc/rfc3611.html)).
  - It distinguishes between bursty loss (congestion events) and gap loss (steady-state impairment).
  - Bursty loss points to queue overflow.
  - Gap loss points to a consistently lossy link.
- **Silence detection**.
  - It identifies periods where no RTP was flowing.
  - These can indicate hold events, codec DTX, or network black holes.

This same data is available in the browser analyzer at [sipnab.com/analyze/](https://sipnab.com/analyze/) under the **Streams** tab.

## Slow call setup (post-dial delay)

[ITU-T E.721](https://www.itu.int/rec/T-REC-E.721-199905-I/en) Table 2
targets a mean post-selection delay, under normal load, of 3.0 s for a local
connection, 5.0 s for a toll one and 8.0 s for an international one.

Find the calls whose post-dial delay passed the 3-second local target:

```bash
sipnab -N -I capture.pcap --filter "pdd > 3.0" --json
```

The `--slow-setup` alias asks a looser question than that filter.

- It expands to `pdd > 11.0`, sipnab's own post-dial-delay threshold.
- That threshold comes from the same table: 95 percent of international
  connections should take no longer than 11.0 s.
- A capture does not say what kind of call it holds. So the shipped figure is
  the most generous one.

A network that knows its traffic is local or toll wants a tighter one.

- Pass `--pdd-threshold 6.0` (or set `[diagnosis] post_dial_delay_secs`).
- Both `--slow-setup` and `--problems` move with it.

Pair the alias with `--report` for a summary instead of per-message records:

```bash
sipnab -N -I capture.pcap --slow-setup --report
```

**What to look for:**

- High `retransmits` alongside high PDD. The caller keeps retransmitting the INVITE, for one of two reasons:
  - The first one never landed.
  - The remote side is slow to respond.
- DNS resolution delays. These are common when the proxy does NAPTR/SRV lookups for every call.
- Deep proxy chains adding latency at each hop.

**Next steps:** Compare `pdd` with `retransmits`.

- If retransmits > 0, the delay is network loss or an unresponsive next hop.
- If retransmits == 0 but PDD is still high, the downstream server is slow to route.
  Check its logs, database lookups, or LCR table performance.

## NAT traversal issues

Each side says in its SDP to which address the other one must send the audio. NAT changes
addresses on the way, so the address in the SDP can be one that the other side cannot reach.

Find the calls whose audio came from an address that no SDP of the call named:

```bash
sipnab -N -I capture.pcap --filter "nat_mismatch == true" --json
```

The `--nat-issues` alias selects the same calls. As a list, one line for each call:

```bash
sipnab -N -q -I capture.pcap --nat-issues --report --no-cli-print
```

**What to look for:** `nat_mismatch == true` means RTP for the call reached the capture point from an address that no SDP in the dialog advertised.

- The far end therefore sends its media to the address the SDP named.
- Nothing answers on that address.
- So the return path fails, even though signaling completed.

sipnab compares addresses only, not ports. NAT and RTP proxies rewrite the port on healthy calls too.

**Next steps:**

- **Proxy-side:** Enable `fix_nated_contact` and `fix_nated_register` (OpenSIPS/Kamailio). They rewrite Contact headers with the observed source address.
- **Endpoint-side:** Configure STUN/TURN on the phone or softclient, so it discovers its public address.
  - **Check that it worked**. See [NAT discovery went unanswered](#nat-discovery-went-unanswered) below.
  - A phone configured with a STUN server it cannot reach behaves exactly like a phone with no STUN at all.
- **Network-side:** Disable SIP ALG on every NAT device in the path. SIP ALGs almost always make things worse.

### The SDP offered a private address

`private_media_address == true` means the dialog advertised a private address in its `c=` line.

- The address is [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918.html),
  [RFC 4193](https://www.rfc-editor.org/rfc/rfc4193.html) or link-local.
- The peer it went to is not itself private.

sipnab raises this as a **warning, not a fault**. There are two situations, and
only one of them fails:

- Something downstream rewrites the SDP: an SBC, an ALG, or a media proxy.
  - The address the far end finally sees is routable.
  - This is correct, common, and there is nothing to do.
- Nothing rewrites it.
  - The far end sends media to an address the internet cannot route.
  - The call still signals cleanly and answers `200`.
  - The audio is one-way.

Without more to go on, sipnab cannot tell those apart from one capture. So it
reports the evidence rather than a verdict.

Carrier-grade NAT space ([RFC 6598](https://www.rfc-editor.org/rfc/rfc6598.html),
`100.64.0.0/10`) is NOT flagged. It is routable inside the carrier that
assigned it, so a mobile call that offers it can work.

**Unless STUN settles it.** The capture may also hold the client's STUN or
TURN exchange. Then:

- The two situations stop being indistinguishable.
- The `stun_sdp_mismatch` object on the diagnosis carries the proof:

| What STUN shows | What it means |
|---|---|
| A mapped or relayed address in public space, and the SDP named the private one anyway | Nothing rewrote it. The client *knew* its routable address and did not use it. |
| The probe drew no reply, and the STUN server is itself public | The client tried to reach the internet and could not, so it fell back to the private address. |
| The probe drew no reply, but the STUN server is on the LAN | This proves nothing — a LAN-only exchange says nothing about internet reachability, and sipnab stays quiet. |

The first two raise `private_media_address` **on their own**, with no observed
stream needed. So a call whose media never arrived at all still gets the
finding.

The correlation is by the client's IP address. The STUN exchange and the
dialog share nothing.

- The evidence may sit well outside the call: merged captures, or a probe from
  an earlier registration.
- Then the finding says so.
- A persistent NAT-discovery failure is an inference about the client, not an
  observation of this call.

### NAT discovery went unanswered

sipnab reads STUN and TURN. It reports transactions that went out and never
came back. Against
[`tests/fixtures/stun_nat_probe.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/stun_nat_probe.pcap),
`sipnab -N -I tests/fixtures/stun_nat_probe.pcap --no-cli-print` logs these two lines:

```text
2026-10-18T15:27:34.907106Z  WARN sipnab::app::batch: STUN/TURN: 192.0.2.10:5060 sent Binding to 198.51.100.20:3478 2 time(s) and got no reply (traversal-2.1.0 45). An endpoint that cannot learn its reflexive address falls back to advertising its PRIVATE address in SDP, which the far end cannot route back to — the usual cause of a call that signals cleanly and carries audio one way. Note WHAT is missing: no reply at all, rather than a refusal. Silence points at something dropping the packets in the path rather than at the server refusing them, and on school, campus and corporate networks the usual culprit is a security appliance — web filter, secure web gateway, firewall or IPS — discarding UDP it does not recognize. Check whether such a device sits in this path and whether it permits UDP to the STUN/TURN port before suspecting the server.
2026-10-18T15:27:34.907131Z  WARN sipnab::app::batch: STUN/TURN: 1 of 2 transaction(s) went unanswered.
```

**How this leads to one-way audio.** It is the first link in the
one-way-audio chain above.

- The phone asks the network what address the outside world sees it as.
- It gets nothing.
- It falls back to the only address it knows: its private one.
- It then writes that address into its SDP.
- Everything after that looks healthy.

**Read what is MISSING, not just that something is.** A reply that never comes
is a different fault from a reply that says no:

| What you see | What it means |
|---|---|
| No reply at all | Something in the path is discarding the packets. On school, campus and corporate networks that is most often a security appliance -- web filter, secure web gateway, firewall or IPS -- dropping UDP it does not recognize. Check whether one sits in this path and whether it permits UDP to the STUN/TURN port **before** suspecting the server. |
| An error response | The server was reachable and refused. sipnab counts this as answered, not as unanswered. Look at the code: `401`/`438` are authentication, not connectivity. |
| A reply arrives, media still one-way | STUN worked. The fault is downstream -- check the SDP the far end actually received, and see [The SDP offered a private address](#the-sdp-offered-a-private-address). |

A retransmission counts as **one** unanswered question with N attempts, not N
questions. A phone that retries five times has asked once, and nothing answered it
five times.

**A capture holding nothing else is still worth reading.**

- One Binding Request sent twice with no answer, and no SIP at all, is not an
  empty capture.
- It is the cause of a one-way-audio complaint.
- sipnab says so: its "No SIP traffic found" line goes on "but this capture is
  not empty" and names the unanswered transaction.

`sipnab_nat_unanswered_requests` carries the same signal for a dashboard. See
[Prometheus Metrics](prometheus-metrics.md).

`sipnab --stun` prints the whole exchange as a table. It shows one row per transaction,
what came back, and how long it took. `--json-stun` is the same thing as NDJSON.

### A relayed call that went quiet halfway through

A TURN allocation has a lifetime. The client must Refresh it before that
lifetime runs out.

- The client may not do so, or its Refresh may never reach the server.
- Then the relay tears the allocation down.
- The media stops **mid-call**.

This is the only fault sipnab reports that has no other symptom anywhere.

- No SIP message says the audio stopped.
- The signaling shows a healthy call that went quiet.
- Both endpoints are still happily sending into a relay that no longer exists.

sipnab flags it wherever the run reports anything:

- on stderr as `TURN: N
  allocation(s) were still carrying traffic after the lifetime they were last
  granted had run out`
- as `LAPSED` in the `--stun` allocations table
- as `lapsed: true` in `--json-stun`
- as a `turn_allocation_lapsed` finding in `--analyze`
- as `sipnab_nat_lapsed_turn_allocations` for a dashboard, `/v1/stats` and the
  MCP `capture_status` tool

Two things it does **not** claim:

- It says no Refresh was *seen*,
  never that none was *sent*. A capture that
  started late or lost a packet cannot tell those apart.
- A Refresh carrying `LIFETIME` 0 is a deliberate release. It is never
  reported, because the client asked for the teardown.

**Find the audio that stopped with the relay.** sipnab unwraps TURN
ChannelData, so the RTP inside it appears in the stream list as ordinary media
with phone-to-relay addresses. These surfaces name which streams the relay
carried:

- The `--stun` allocations section says which channel carried which SSRC.
- The lapsed-allocation lines say `media on it:`.
- The `--analyze` finding counts `relayed_streams`.
- `--json-stun` puts a `channels` array on the allocation.
- A relayed call's own diagnosis carries `media_relay`, naming the relay its
  audio crossed.

On a dashboard, `sipnab_nat_lapsed_turn_allocation_streams` is the scale beside
the allocation count. A relay torn down with nothing on it cost nobody a call.

### Both ICE agents think they are in charge

ICE gives one agent the **controlling** role and the other **controlled**.
The controlling one picks the candidate pair. When both claim the same role:

- The agent that notices answers `487 Role Conflict`
  ([RFC 8445 section 7.3.1.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.1)).
- One side switches role.
- It repeats every check it had already sent.

Often ICE fixes this itself, and the call costs a round trip. Where it does not:

- Nothing is ever nominated.
- The call has no media path.
- The signaling looks perfectly healthy.

The usual source is one of these:

- two endpoints configured with the same role
- a B2BUA relaying one side's role attribute straight to the other

sipnab reports it:

- on stderr as `ICE: N candidate pair(s) show a role conflict`
- as a `ROLE CONFLICT` line in the `--stun` ICE section
- as an `ice_role_conflict` finding in `--analyze`
- in the `ice` record of `--json-stun`
- as `sipnab_nat_ice_role_conflicts` for a dashboard, `/v1/stats` and the MCP
  `capture_status` tool

Each report says whether the conflict **resolved**. Resolved means the agents
nominated a pair between them anyway, and the conflict cost one round trip.
`UNRESOLVED` means no pair was ever nominated: that conflict is a candidate
cause of media that never started, and is the one to act on.

```text
ICE:   192.0.2.11:50006 <-> 203.0.113.11:16002: 2 487 response(s), UNRESOLVED -- no pair between them was ever nominated, so this is a candidate cause of media that never started
```

The same section answers the question ICE otherwise leaves unanswered: which
candidate pair won.

- `nominated 192.0.2.10:50004 -> 203.0.113.9:16000` is the ICE analogue of the
  mapped address.
- It names the path the media actually took.

**Nothing** may have answered a single check. Then the ICE section says so
outright: ICE never completed, so the call has no media path.

- Those individual transactions also appear in the unanswered list below it.
- That is where sipnab reports the silence itself: one silence, stated once.

## SIP scanner detection

Scanners are programs that try many SIP servers for extensions and weak passwords. Find
their addresses first, then let a tool such as fail2ban block them.

Look for the names of known scanners in a capture. This only reads the file, and sends nothing:

```bash
sipnab -N -I capture.pcap --filter "ua =~ 'friendly-scanner|sipcli|sipvicious'"
```

To detect them on a live interface: append fail2ban-compatible lines to a log file fail2ban can watch.

- `--kill-scanner` additionally sends the kill response back to the scanner.
- To detect and send nothing, use `--kill-scanner-detect-only` instead. See
  [Detect scanners without answering them](recipes-security.md#detect-scanners-without-answering-them).
- So run `--kill-scanner` only where you mean to:

```bash
sudo sipnab -N -d eth0 --kill-scanner --fail2ban >> /var/log/sipnab/scanners.log
```

**What to look for:**

- known scanner fingerprints (`friendly-scanner`, `sipvicious`, `sipcli`)
- high REGISTER rates from a single source
- sequential extension enumeration (INVITE to 100, 101, 102, and upward)

**Next steps:**

- Count who the detectors would ban *before* fail2ban sees any of it.
  - On a carrier trunk the enumeration signature and a busy hunt group look alike.
  - The addresses at the top of this list are routinely your own SBCs:

   ```bash
   sipnab -N -I capture.pcap --kill-scanner --fail2ban \
     | grep -oE 'src=[^ ]+' | sort | uniq -c | sort -rn
   ```

   Put every address you recognize into the jail's `ignoreip`. Raise `maxretry` until the list holds only what you meant. A jail that bans your carrier takes the phone system down more thoroughly than the scanner would have.

   sipnab does that arithmetic for you and hands back the rule itself. `--recommend-block` groups the detections by source. It prints one block per accused address, with:

   - the evidence
   - the counter-evidence
   - a `fail2ban`, `nftables` or `iptables` rule

   ```bash
   sipnab -N -I capture.pcap --kill-scanner --recommend-block fail2ban --no-cli-print
   ```

   **sipnab recommends and does not apply.**

   - It reaches no firewall, holds no credential and runs nothing.
   - The output is text you read first.
   - Read the `COUNTER-EVIDENCE:` line of every block before you run any of it.
   - An address that also completed a registration or a call is a working peer. For those:
     - The address-specific dialects arrive commented out.
     - The fail2ban dialect arrives with an `ignoreip` line already filled in.
- Then point fail2ban at the log file.
  - `--fail2ban` chooses the **format** and detects nothing on its own.
  - `--kill-scanner` produces `scanner_detected` lines. Add `--kill-ua` to it to match another User-Agent; sipnab refuses `--kill-ua` alone.
  - `--reg-flood` produces `reg_flood` lines.
  - Without one of those, the log stays empty while looking like an all-clear.
  - sipnab warns on stderr when you ask for the format with no scanner detector armed.
- For broader detection, combine flags: `sudo sipnab -N -d eth0 --kill-scanner --fraud-detect --reg-flood --alert syslog`
- Use `--digest-leak` to check if any endpoints are leaking credentials in cleartext.

### The run stops answering scanners when stderr goes away

`--kill-scanner` sends its responses from a separate worker process, which writes its log lines to the run's stderr.

- Before 0.5.263, the worker ended at its next log line when a write to that stderr failed. Two examples: a pipe whose reader had exited (`2>&1 | head`), and a full disk.
- From then on the run detected scanners and answered none, and its `DISABLED` warning went to the same lost stderr.
- Since 0.5.263, the worker drops a log line it cannot write, and keeps answering.
- To keep the log lines themselves, send stderr to a file or to the journal, not to a pipe that can end before the run.

## Registration-flood timers

`--reg-flood` counts a failure only when all of these hold:

- A registrar's `401` or `407` answers a REGISTER that already carried credentials.
- The answer is on the same transaction.
- It arrives before that transaction ends.

Three settings decide what it reports:

- `--reg-flood-threshold` (`[security] reg_flood_threshold`, default 50).
  - How many such failures from one source make a flood.
- `--reg-flood-window` (`[security] reg_flood_window_secs`, default 1 second).
  - How much capture time one count spans.
  - Raise it to catch a slow guessing run, such as one refused REGISTER every few seconds.
- `--reg-flood-transaction-timeout` (`[security] reg_flood_transaction_timeout_ms`,
  default 32000 ms).
  - How long a REGISTER stays open to its challenge.
  - sipnab treats a challenge that arrives later as a stray and never counts it.

These are not the `--alert reg-flood:50/10s:5m` rule. That rule sits on top.

- It counts the flood findings this detector files, per source.
- It decides when to raise an alert, and how long to stay quiet afterward.
- The settings above decide whether a finding exists at all.

**Set the transaction timeout to your Timer F.**

- [RFC 3261 section
  17.1.2.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.2.2) ends a
  non-INVITE transaction, REGISTER included, at Timer F, 64 times T1.
- [Section
  17.1.1.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.1.1) sets T1 to
  500 ms by default.
- It recommends a larger value on links known to have a longer round trip.
- That is where the default 32 seconds comes from.

Pick the value this way:

- Your phones or SBC run T1 above 500 ms: set `64 x T1`.
  - T1 at 1 s gives `64000`.
  - T1 at 2 s gives `128000`.
- You capture on the registrar side of a stateful proxy, and its final-response
  timer is longer than that: set the proxy's timer instead. The proxy keeps
  relaying the registrar's answer until that timer fires.
  - OpenSIPS: the [`tm` module](https://opensips.org/docs/modules/3.6.x/tm.html)
    `fr_timeout` is in **seconds** (default 30), so multiply by 1000. Its
    `T1_timer` is in milliseconds (default 500).
  - Kamailio: the [`tm` module](https://www.kamailio.org/docs/modules/stable/modules/tm.html)
    `fr_timer` is already in **milliseconds** (default 30000).
    - Its `retr_timer1` is T1 in milliseconds (default 500).
    - `max_noninv_lifetime` (default 32000) caps a non-INVITE transaction at
      Timer F.
- Neither applies: leave the default. Both proxies ship a 30-second
  final-response timer, inside the default 32 seconds.

`fr_inv_timeout` (OpenSIPS) and `fr_inv_timer` (Kamailio) govern INVITE
transactions only. So they never apply to a REGISTER.

**When the capture cannot show a failure.** The detector counts the
registrar's answers. A capture without them gives it nothing to count. At
the end of the run `--reg-flood` then warns one of these:

- `reg_flood cannot establish
  credential failures`: the capture holds no answer to any REGISTER.
- `reg_flood
  cannot establish the outcome of N of M credentialed REGISTER(s)`: some went
  unanswered inside the transaction timeout.

The MCP `security_findings` tool and `GET /v1/security/findings` carry the same
statement in `observation_gaps`. It names no source and bans nothing.

Fix the capture first:

- Capture both directions of the registrar's traffic.
- Check that no capture filter keeps requests only.
- The answers may be present but slow. Then raise
  `--reg-flood-transaction-timeout` as described above.

**Symptom of a timeout set too short:**

- A registrar on a slow or congested link answers late.
- sipnab drops its `401`s as strays.
- So a credential-stuffing run against it never reaches the threshold.

**Symptom of one set too long:** a stray challenge on a reused branch can settle
a REGISTER that the client gave up on long ago.

The accepted range is 1000-600000 ms.

## Registration failures

A phone tells the server where it is with a `REGISTER` request, and repeats it before the
time runs out. When that fails, no calls reach the phone, and often it cannot call either.

Find the refused registrations:

```bash
sipnab -N -I capture.pcap --filter "method == 'REGISTER' AND state == 'Failed'" --json
```

For one line per registration rather than one per message, read the
`registration_failure` finding.

- It answers this question directly.
- It also catches the failure that is not a rejection at all.
  - A registrar may grant less time than the phone asked for.
  - Then the phone re-registers far more often than it planned:

```bash
sipnab -N -I capture.pcap --json-dialogs --no-cli-print --quiet \
  | jq -c 'select(.signaling_diagnosis.registration_failure) |
           {call_id, from} + .signaling_diagnosis.registration_failure'
```

`kind` is `rejected` or `shortened_expiry`. On the second, compare
`requested_expiry_sec` against `granted_expiry_sec`. With
[`sip-auth-failure.pcapng`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-auth-failure.pcapng), the registrar
refused with 403:

```json
{"call_id":"auth-fail-register-synth@203.0.113.1","from":"alice","code":403,"evidence":[0,3],"granted_expiry_sec":null,"kind":"rejected","requested_expiry_sec":null}
```

> `final_status_code` on a `REGISTER` dialog is the registrar's final answer to
> the REGISTER. A challenge that was then answered does not count.
>
> - So it shows that the registrar refused a registration.
> - It does not show why it granted a short expiry.
> - `registration_failure` names both.

**What to look for:**

| Code | Meaning | Typical fix |
|------|---------|-------------|
| 401/407 | Auth challenge | Normal first response -- check if the phone retries with credentials. If it doesn't, credentials are misconfigured. |
| 403 | Forbidden | IP not in ACL, registration not allowed for this user, or domain mismatch |
| 423 | Interval too brief | The registrar wants a longer expiry. Increase the registration interval on the phone. |

**Next steps:**

- This sequence is healthy: a REGISTER gets 401, then a second REGISTER with credentials, then 200.
- Repeated 401s with no successful registration: the password or auth username is wrong.
- `retransmits > 3` on REGISTERs: the registrar may be unreachable.

Three or more challenges with no 200 is exactly what `signaling_diagnosis.auth_loop` reports. Its `kind` separates the two causes:

- `credential_failure`: the phone answers and is re-challenged. The password is wrong.
- `silent_drop`: the phone never sends `Authorization` at all. It has none configured, or does not understand the challenge.

## Reports, audio and the browser analyzer

These are tasks rather than symptoms, so the cookbook carries them:

- A Markdown or JSON report of one call, for a ticket:
  [recipe "Generate a call report (text / Markdown / JSON)"](recipes-share.md#generate-a-call-report-text--markdown--json).
  A failure count per response code:
  [recipe "Find every failed call, grouped by response code"](recipes-calls.md#find-every-failed-call-grouped-by-response-code).
- The call's audio as a WAV, to hear what the caller heard:
  [recipe "Export RTP audio as WAV"](recipes-audio.md#export-rtp-audio-as-wav).
  - It lists the codecs sipnab decodes.
  - A call with two streams exports as one stereo file, with the first stream
    on the left channel.
- A capture read in the browser with nothing installed and nothing uploaded:
  [recipe "Analyze a pcap without installing anything"](recipes-share.md#analyze-a-pcap-without-installing-anything).

## A problem with sipnab itself

These sections are on [Fix a problem with sipnab](troubleshoot-sipnab.md):

| What you see | Section |
|---|---|
| `Permission denied on 'eth0'` on a live capture | <a id="live-capture-says-permission-denied"></a>[Live capture says Permission denied](troubleshoot-sipnab.md#live-capture-says-permission-denied) |
| "No SIP traffic found" on a link that you know carries calls | <a id="a-live-capture-that-sees-nothing"></a>[A live capture that sees nothing](troubleshoot-sipnab.md#a-live-capture-that-sees-nothing) |
| Large requests (an INVITE with a big SDP) are missing, and their replies are there | <a id="requests-missing-replies-present"></a>[Requests missing, replies present](troubleshoot-sipnab.md#requests-missing-replies-present) |
| A HEP collector (`-L`) shows no calls, or one proxy's calls are missing | <a id="a-hep-collector-that-receives-nothing"></a>[A HEP collector that receives nothing](troubleshoot-sipnab.md#a-hep-collector-that-receives-nothing) |
| SIP is over TLS and the calls never appear | <a id="encrypted-sip-that-does-not-decrypt"></a>[Encrypted SIP that does not decrypt](troubleshoot-sipnab.md#encrypted-sip-that-does-not-decrypt). Its parts: <a id="keys-arrived-and-there-are-still-no-calls"></a>[Keys arrived and there are still no calls](troubleshoot-sipnab.md#keys-arrived-and-there-are-still-no-calls), <a id="no-tls-decryption-active-line-at-all"></a>[No `TLS decryption active` line at all](troubleshoot-sipnab.md#no-tls-decryption-active-line-at-all), <a id="a-fifo-keylog-and-capture-appears-to-hang"></a>[A FIFO keylog, and capture appears to hang](troubleshoot-sipnab.md#a-fifo-keylog-and-capture-appears-to-hang), <a id="keys-loaded-at-first-then-stopped"></a>[Keys loaded at first, then stopped](troubleshoot-sipnab.md#keys-loaded-at-first-then-stopped), <a id="ecapture-refuses-to-start-in--m-pcap-mode"></a><a id="ecapture-refuses-to-start-in-m-pcap-mode"></a>[eCapture refuses to start in `-m pcap` mode](troubleshoot-sipnab.md#ecapture-refuses-to-start-in--m-pcap-mode) |
| Somebody handed you a `.tgz` or `.tar` of captures, and the run looks short | <a id="an-archive-of-captures"></a>[An archive of captures](troubleshoot-sipnab.md#an-archive-of-captures) |
| The systemd service does not start, or stops and stays down | <a id="a-service-that-does-not-start"></a>[A service that does not start](troubleshoot-sipnab.md#a-service-that-does-not-start) |
| A setting in `sipnab.toml` has no effect | <a id="a-setting-that-has-no-effect"></a>[A setting that has no effect](troubleshoot-sipnab.md#a-setting-that-has-no-effect) |
| A run stops with `Permission denied` on a key, token, certificate or revocation file | <a id="a-key-file-sipnab-cannot-read"></a>[A key file sipnab cannot read](troubleshoot-sipnab.md#a-key-file-sipnab-cannot-read) |
| A client of the REST API, MCP or metrics gets `401`, `403`, `404` or `503` | <a id="a-client-the-listener-turns-away"></a>[A client the listener turns away](troubleshoot-sipnab.md#a-client-the-listener-turns-away) |
| A client or HEP sender fails the TLS handshake | <a id="a-tls-handshake-that-fails"></a>[A TLS handshake that fails](troubleshoot-sipnab.md#a-tls-handshake-that-fails) |
| `Failed to create output file` for a `-O` path, or for a `--split` file mid-run | <a id="an-output-file-sipnab-cannot-create"></a>[An output file sipnab cannot create](troubleshoot-sipnab.md#an-output-file-sipnab-cannot-create) |
| `--export-vcon` refuses, cannot find the call, or writes no audio | <a id="a-vcon-export-that-fails"></a>[A vCon export that fails](troubleshoot-sipnab.md#a-vcon-export-that-fails). Its parts: <a id="sipnab-refuses---export-vcon"></a><a id="sipnab-refuses-export-vcon"></a>[sipnab refuses `--export-vcon`](troubleshoot-sipnab.md#sipnab-refuses---export-vcon), <a id="--export-vcon-says-the-call-id-is-not-there"></a><a id="export-vcon-says-the-call-id-is-not-there"></a>[`--export-vcon` says the Call-ID is not there](troubleshoot-sipnab.md#--export-vcon-says-the-call-id-is-not-there), <a id="the-container-came-out-with-no-audio-in-it"></a>[The container came out with no audio in it](troubleshoot-sipnab.md#the-container-came-out-with-no-audio-in-it) |
| The disk fills, or memory grows, on a long run | <a id="a-long-run-that-fills-the-disk-or-the-memory"></a>[A long run that fills the disk or the memory](troubleshoot-sipnab.md#a-long-run-that-fills-the-disk-or-the-memory) |
| A terminal interface still runs, and uses CPU, after its window or tmux session has gone | <a id="a-terminal-interface-that-outlives-its-terminal"></a>[A terminal interface that outlives its terminal](troubleshoot-sipnab.md#a-terminal-interface-that-outlives-its-terminal) |
| `sipnab --vcon-fetch -`, or a run given a pipe with `-I`, keeps running after `SIGTERM` | <a id="a-run-that-ignores-sigterm-while-it-waits-for-input"></a>[A run that ignores SIGTERM while it waits for input](troubleshoot-sipnab.md#a-run-that-ignores-sigterm-while-it-waits-for-input) |
| sipnab itself stopped with "sipnab panicked at" | <a id="send-us-a-crash-report"></a>[Send us a crash report](troubleshoot-sipnab.md#send-us-a-crash-report). Its parts: <a id="what-the-report-records-and-how-we-read-it"></a>[What the report records, and how we read it](troubleshoot-sipnab.md#what-the-report-records-and-how-we-read-it) |
| sipnab refused to start, or stopped with an error message | [Error messages](errors.md): look up the message by its text |

## Still stuck?

Build custom queries with the [Filter DSL](filter-dsl.md). It offers:

- 42 fields plus any header by name
- named filters
- regex support
- boolean logic

See the [CLI Reference](cli-reference.md) for every flag and more recipes.

The capture itself may be the problem. For example:

- drops on a busy link
- a full kernel ring buffer
- loss that appears on every call at once

Then see [Tuning capture on a busy server](tuning-capture.md).

## Next

- [Recipes for calls that went wrong](recipes-calls.md)
- [Measure call quality](call-quality.md)
- [Fix a problem with sipnab](troubleshoot-sipnab.md)
