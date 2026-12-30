# What do you want to do?

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Ten things that people do with sipnab. Each part has the first command, what it
prints, and the page with the rest. If you have not used sipnab yet, begin with
[Getting started](get-started.md).

| I want to | Go to |
|---|---|
| Know which calls are in a capture | [See the calls](#see-the-calls-in-a-capture) |
| Know why a call failed | [Find the reason](#find-out-why-a-call-failed) |
| Know if the audio was good | [Check the audio](#check-if-the-audio-was-good) |
| Watch calls as they happen | [Watch live](#watch-calls-live) |
| Give the result to a script or to Wireshark | [Export](#export-calls) |
| Keep sipnab running on a server | [Run it as a service](#run-it-as-a-service) |
| Store calls in vcon-server | [Send vCons](#send-calls-to-a-vcon-server) |
| Let an AI tool answer questions about calls | [Use it from an AI tool](#use-it-from-an-ai-tool) |
| Read SIP that TLS encrypts | [Read TLS](#read-encrypted-sip-with-the-key) |
| Hide names and numbers | [Protect personal data](#protect-personal-data) |

The examples read two public captures. Download both, and run the commands in
the same directory:

```bash
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap
```

```bash
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap
```

In each command, `-N` prints text and does not open the full-screen view, `-q`
leaves out progress messages, `-I` names the file, and `--no-cli-print` leaves
out the SIP messages.

## See the calls in a capture

```bash
sipnab -N -q -I sip-problem-call.pcap --report --no-cli-print
```

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
completed-9f8e7d@192.0.2.10      alice          bob            Completed    200    20s        7      0.8s     -
busy-3a2b1c@192.0.2.30           carol          dave           Failed       486    1s         4      -        -
decline-7c6d5e@198.51.100.30     erin           frank          Failed       603    1s         4      -        -
notfound-1b2c3d@203.0.113.30     grace          heidi          Failed       404    1s         4      -        -
unavail-4e5f60@192.0.2.50        ivan           judy           Failed       503    1s         4      -        -
```

[Getting started](get-started.md#list-the-calls) explains the columns. A capture can
also hold registrations and keepalives. They get a line too.

More: [Answer questions about a capture](capture-queries.md) counts calls by
code, by user and by hour. [Filter calls and streams](filter-dsl.md) shows how to
pick some of them.

## Find out why a call failed

Add `--problems` to see only the calls that failed or sounded bad:

```bash
sipnab -N -q -I sip-problem-call.pcap --problems --report --no-cli-print
```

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

From 0.6.5 on, the list under the table gives the reason for each call and the
packet that shows it.

Then ask for one of them by its Call-ID. The last lines say more about the reason:

```bash
sipnab -N -q -I sip-problem-call.pcap --call-report 'notfound-1b2c3d@203.0.113.30' --no-cli-print | tail -4
```

```text
Signaling Issues:
  - Final failure: 404 Not Found
    meaning: The user does not exist at the domain. Verify the Request-URI and check registration status.
    evidence: #2 404 Not Found
```

More: [Troubleshoot a call](troubleshooting.md) starts from what the caller says,
for example "I hear nothing" or "the call drops after 30 seconds".

## Check if the audio was good

The second capture has a call with bad audio in one direction. Ask for that
call, and keep the lines with a MOS:

```bash
sipnab -N -q -I Asterisk_ZFONE_XLITE.pcap --call-report 'ZDYzOWVlNjEwM2NjZTBjNzliNmM1ZTNiOGZjNWFhN2E.' --no-cli-print | grep 'mos='
```

```text
  RTP 192.168.10.40->192.168.10.41 PCMU SSRC=0xb72a7104 pkts=790 jitter=1ms loss=0.1% mos=4.33 R=89.6
  RTP 192.168.10.41->192.168.10.40 PCMU SSRC=0xbee0f2ed pkts=205 jitter=0ms loss=64.3% mos=1.02 R=8.6
  RTP 192.168.10.41->192.168.10.2 PCMU SSRC=0xbee0f2ed pkts=2 jitter=0ms loss=0.0% mos=4.36 R=90.8
```

One line is one direction of the audio. **MOS** estimates how it sounded, from 1.0
(bad) to 4.5 (excellent). The first direction was good. In the second, 64 of 100
packets never arrived, so the person at `192.168.10.40` could hardly understand
anything. The third line has 2 packets, too few to say much.

This needs the audio packets. A copy of the SIP messages alone, such as a HEP
feed from a proxy, has none.

More: [Measure call quality](call-quality.md), and for silence
[One-way audio](troubleshooting.md#one-way-audio).

## Watch calls live

Allow sipnab to read the network. You do this once on Linux, and again after
each upgrade:

```bash
sudo sipnab --setup-caps
```

Then start it as your own user. `any` stands for all network interfaces:

```bash
sipnab -d any
```

New calls appear in the list. `Enter` opens one, `Esc` goes back, `F1` shows the
keys, and `q` then `y` leaves. On a Mac, run `sudo sipnab` and leave out the
first command.

If the list stays empty: is this the machine that the SIP packets go through, and
does your server use other ports than 5060 and 5061? `--portrange` names others.

More: [Walk through the terminal UI](tui-walkthrough.md),
[Install: capture live traffic without root](install.md#capture-live-traffic-without-root).

## Export calls

**For a script:** one JSON object for each call, on a line of its own.

```bash
sipnab -N -q -I sip-problem-call.pcap --problems --json-dialogs --no-cli-print > failed.json
```

**For Wireshark:** a new capture with a part of the packets. `-O` names the new
file. The last words are a filter as in `tcpdump`, here one address:

```bash
sipnab -N -q -I sip-problem-call.pcap -O busy.pcap --no-cli-print host 192.0.2.30
```

It prints no result. The first time you save packets or audio, sipnab prints a
notice about the law on recording. Look into the new file:

```bash
sipnab -N -q -I busy.pcap --report --no-cli-print
```

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
busy-3a2b1c@192.0.2.30           carol          dave           Failed       486    1s         4      -        -
```

`--problems` and `--filter` choose what sipnab shows. They do not choose what `-O`
writes: only the words at the end do that.

More: [Choose an output format](output-formats.md) for JSON, CSV and the rest, and
[Export call audio as WAV](cli-examples.md#export-call-audio-as-wav).

## Run it as a service

The `.deb` and `.rpm` packages bring a systemd unit that captures on all
interfaces. It is off until you start it:

```bash
sudo systemctl enable --now sipnab
```

```bash
systemctl status sipnab --no-pager
```

`active (running)` means that it works. The one-line installer does not install
the unit: use the package, or write a unit of your own.

More: [Run sipnab as a service](run-as-a-service.md), and
[Scrape Prometheus metrics](prometheus-metrics.md) for numbers from it.

## Send calls to a vCon server

A **vCon** is a JSON file with one conversation: who took part, when, and what
they said. [vcon-server](https://vcon-server.com/) stores them.

First let sipnab write the calls into a directory. This takes the answered
call of the sample:

```bash
sipnab -N -q -I sip-problem-call.pcap --export-vcon-when "state == 'Completed'" --export-vcon-dir spool --no-cli-print
```

It says `Wrote 1 vCon container(s) to 'spool'.` Then send what is in the
directory. Replace the address with that of your server. The two files hold its
write key and the certificate of its CA:

```bash
sipnab --vcon-forward spool --vcon-forward-url https://vcon.example.net:8443/vcons \
  --vcon-forward-auth-file vcon-server.auth --vcon-forward-ca ca.pem --vcon-forward-once
```

The static musl build of sipnab cannot write vCons. `sipnab --version` lists
`vcon` when yours can.

More: [Store sipnab's vCons in vcon-server](vcon-server-store.md) says how to make
both files and how to check the result. [Export a call as a vCon](vcon.md) says
what is in one.

## Use it from an AI tool

sipnab speaks **MCP** (Model Context Protocol), the way in which AI tools such as
Claude Code use other programs. For Claude Code, in the directory of the capture:

```bash
claude mcp add sipnab -- sipnab --mcp -N -I "$PWD/sip-problem-call.pcap" --quiet
```

Then ask: "Why did the call from Ivan fail?" The tool asks sipnab, and gets the
`503` that you saw above. It can read the calls. It cannot write files or change
anything on your machine until you allow that with an option of its own.

What sipnab answers goes to the company that runs the AI model, with names, numbers
and addresses in it. Decide first if you may send that.

More: [Connect an AI agent (MCP)](mcp.md) for other tools and for a check without
one.

## Read encrypted SIP with the key

TLS encrypts SIP, so a capture of it shows no calls. sipnab can read it
when you have the **key log**, a text file that the phone or the server writes
with the secret of each connection. Try it with a small capture and its key log:

```bash
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/fixtures/tls_unread/tls13_gcm.pcap
```

```bash
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/fixtures/tls_unread/tls13_gcm.keylog
```

A key log is a secret. sipnab does not take one that every user can read:

```bash
chmod 600 tls13_gcm.keylog
```

```bash
sipnab -N -q -I tls13_gcm.pcap --keylog tls13_gcm.keylog --report --no-cli-print
```

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
tls13_gcm@example.com            alice          bob            Ringing      -      0s         2      0.2s     -
```

`Ringing` is right: this capture ends before anybody answers the call. A line with
`Key material is NOT locked into RAM` can come first. It is a warning: this
machine may write the key to its swap space. The result is the same.

Without `--keylog` the table is empty, and sipnab says `INCOMPLETE RUN`.

More: [Capture SIP over TLS](tls-capture.md) says how to get a key log from your
server, and what to do when you have no key.

## Protect personal data

A capture holds names, numbers and addresses, and often the audio. `--redact`
takes them out of a vCon, so that you can give it to somebody else:

```bash
sipnab -N -q -I sip-problem-call.pcap --export-vcon 'busy-3a2b1c@192.0.2.30' --redact --vcon-out redacted.vcon.json --no-cli-print
```

The caller was Carol. Count the lines that still name her:

```bash
grep -c carol redacted.vcon.json
```

```text
0
```

`--redact` changes only the vCon. The other outputs, and the capture itself, keep
the real data. So do not send the capture along.

More: [Redact a container](vcon.md#redact-a-container),
[Laws on capturing and recording calls](recording-law.md), and
[Capture with the least privilege](least-privilege.md).

## If it does not work

- [Getting started](get-started.md#when-something-does-not-work) has the first
  messages that people meet.
- [Look up an error message](errors.md) has all of them.
- [Troubleshoot a call](troubleshooting.md) begins with what the caller noticed.
