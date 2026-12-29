# Recipes for common tasks

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

A recipe answers one question about calls: the commands to copy, what to look for
in the output, and the mistakes that people make. Find your question in the
tables, for example a failed call, one-way audio, NAT, jitter and loss, or a long
post-dial delay (the wait before the phone rings).

Each recipe stands alone. If you are new here, take
[Triage a pcap fast](recipes-calls.md#triage-a-pcap-fast). For a command without the explanation,
see [Look up a one-liner by task](#look-up-a-one-liner-by-task).

In the commands, `capture.pcap` stands for your file and `eth0` for your network
interface. Commands that capture live traffic need `sudo` or
[the right to capture](least-privilege.md#grant-capture-rights-to-the-binary).

## What do you want to do?

**Find out what went wrong**, all on the page [Recipes for calls that went wrong](recipes-calls.md)

| Goal | Recipe |
|---|---|
| Work out whether anything is wrong with a capture | <a id="triage-a-pcap-fast"></a>[Triage a pcap fast](recipes-calls.md#triage-a-pcap-fast) |
| See which calls failed, and why | <a id="find-every-failed-call-grouped-by-response-code"></a>[Find every failed call, grouped by response code](recipes-calls.md#find-every-failed-call-grouped-by-response-code) |
| Write a filter for common triage | <a id="filter-for-the-five-things-you-look-for-most"></a>[Filter for the five things you look for most](recipes-calls.md#filter-for-the-five-things-you-look-for-most) |
| Read a busy capture call by call | <a id="collect-messages-by-call-host-or-method"></a>[Collect messages by call, host or method](recipes-calls.md#collect-messages-by-call-host-or-method) |
| Find every call that mentions a string | <a id="search-a-capture-for-a-header-or-a-body-string"></a>[Search a capture for a header or a body string](recipes-calls.md#search-a-capture-for-a-header-or-a-body-string) |
| Get one machine-readable verdict per capture | <a id="analyze-a-capture-into-one-machine-readable-verdict"></a>[Analyze a capture into one machine-readable verdict](recipes-calls.md#analyze-a-capture-into-one-machine-readable-verdict) |
| Read the timers behind a slow call | <a id="measure-the-gap-between-consecutive-messages"></a>[Measure the gap between consecutive messages](recipes-calls.md#measure-the-gap-between-consecutive-messages) |
| Chase calls that answer and then drop | <a id="find-calls-that-answered-and-were-never-acknowledged"></a>[Find calls that answered and were never acknowledged](recipes-calls.md#find-calls-that-answered-and-were-never-acknowledged) |
| Work out why a capture shows almost no SIP | <a id="read-a-capture-whose-sip-is-not-on-port-5060"></a>[Read a capture whose SIP is not on port 5060](recipes-calls.md#read-a-capture-whose-sip-is-not-on-port-5060) |
| Read a load test that reuses one Call-ID | <a id="follow-a-load-generators-traffic-by-transaction-not-by-call"></a><a id="follow-a-load-generator-s-traffic-by-transaction-not-by-call"></a>[Follow a load generator's traffic by transaction, not by call](recipes-calls.md#follow-a-load-generators-traffic-by-transaction-not-by-call) |
| Settle "we sent it" / "we never got it" | <a id="compare-the-same-call-at-two-nodes"></a>[Compare the same call at two nodes](recipes-calls.md#compare-the-same-call-at-two-nodes) |
| Look only at the hour the problem happened | <a id="narrow-a-capture-to-when-the-problem-happened"></a>[Narrow a capture to when the problem happened](recipes-calls.md#narrow-a-capture-to-when-the-problem-happened) |
| Find the calls someone transferred | <a id="find-the-transferred-calls"></a>[Find the transferred calls](recipes-calls.md#find-the-transferred-calls) |

**Chase audio and quality complaints**, all on the page [Recipes for audio and quality](recipes-audio.md)

| Goal | Recipe |
|---|---|
| Chase a "no audio" or "one-way audio" complaint | <a id="diagnose-a-one-way-audio-complaint"></a>[Diagnose a one-way audio complaint](recipes-audio.md#diagnose-a-one-way-audio-complaint) |
| Work out why a call sounds bad in one direction | <a id="find-why-a-call-sounds-bad-in-one-direction-only"></a>[Find why a call sounds bad in one direction only](recipes-audio.md#find-why-a-call-sounds-bad-in-one-direction-only) |
| Know whether the loss is mine or the network's | <a id="measure-whether-the-loss-is-yours-or-the-networks"></a><a id="measure-whether-the-loss-is-yours-or-the-network-s"></a>[Measure whether the loss is yours or the network's](recipes-audio.md#measure-whether-the-loss-is-yours-or-the-networks) |
| Explain one-way findings on a VoLTE trunk | <a id="check-whether-comfort-noise-explains-a-one-way-finding"></a>[Check whether comfort noise explains a one-way finding](recipes-audio.md#check-whether-comfort-noise-explains-a-one-way-finding) |
| Diagnose a codec mismatch to a vendor | <a id="diagnose-a-codec-mismatch"></a>[Diagnose a codec mismatch](recipes-audio.md#diagnose-a-codec-mismatch) |
| Work out why DTMF never lands | <a id="find-out-why-dtmf-does-not-reach-the-ivr"></a>[Find out why DTMF does not reach the IVR](recipes-audio.md#find-out-why-dtmf-does-not-reach-the-ivr) |
| See what NAT/STUN/TURN did | <a id="inspect-what-nat-did-to-a-call"></a>[Inspect what NAT did to a call](recipes-audio.md#inspect-what-nat-did-to-a-call) |
| Know what a media-address claim is worth | <a id="find-out-where-a-streams-endpoint-came-from"></a><a id="find-out-where-a-stream-s-endpoint-came-from"></a>[Find out where a stream's endpoint came from](recipes-audio.md#find-out-where-a-streams-endpoint-came-from) |
| Decide what counts as bad audio on my network | <a id="set-the-quality-thresholds-to-your-own-network"></a>[Set the quality thresholds to your own network](recipes-audio.md#set-the-quality-thresholds-to-your-own-network) |
| Listen to the audio | <a id="export-rtp-audio-as-wav"></a>[Export RTP audio as WAV](recipes-audio.md#export-rtp-audio-as-wav) |

**Capture live, at scale, or through tunnels**, all on the page [Recipes for live and large captures](recipes-capture.md)

| Goal | Recipe |
|---|---|
| Start a live capture and check it sees SIP | <a id="start-a-live-capture"></a>[Start a live capture](recipes-capture.md#start-a-live-capture) |
| Watch one user's traffic live | <a id="live-capture-narrow-to-a-single-user"></a>[Live capture, narrow to a single user](recipes-capture.md#live-capture-narrow-to-a-single-user) |
| Capture without running as root | <a id="run-a-live-capture-without-giving-sipnab-root"></a>[Run a live capture without giving sipnab root](recipes-capture.md#run-a-live-capture-without-giving-sipnab-root) |
| Keep a capture running across reboots | <a id="run-sipnab-as-a-service"></a>[Run sipnab as a service](recipes-capture.md#run-sipnab-as-a-service) |
| Capture overnight without filling the disk | <a id="run-a-capture-that-stops-on-its-own"></a>[Run a capture that stops on its own](recipes-capture.md#run-a-capture-that-stops-on-its-own) |
| Stop a week-long capture from eating the box | <a id="keep-a-long-running-capture-inside-a-memory-budget"></a>[Keep a long-running capture inside a memory budget](recipes-capture.md#keep-a-long-running-capture-inside-a-memory-budget) |
| Read a very large capture faster | <a id="read-a-very-large-capture-faster"></a>[Read a very large capture faster](recipes-capture.md#read-a-very-large-capture-faster) |
| Read a call that spans several capture files | <a id="collect-a-directory-of-rotated-captures-into-one-analysis"></a>[Collect a directory of rotated captures into one analysis](recipes-capture.md#collect-a-directory-of-rotated-captures-into-one-analysis) |
| Watch an old capture unfold at its own pace | <a id="replay-a-capture-at-its-original-pace"></a>[Replay a capture at its original pace](recipes-capture.md#replay-a-capture-at-its-original-pace) |
| Read SIP split across TCP segments | <a id="read-sip-that-arrives-in-tcp-segments-or-ip-fragments"></a>[Read SIP that arrives in TCP segments or IP fragments](recipes-capture.md#read-sip-that-arrives-in-tcp-segments-or-ip-fragments) |
| See the WebRTC leg of a call | <a id="read-sip-over-websocket-from-a-webrtc-gateway"></a>[Read SIP over WebSocket from a WebRTC gateway](recipes-capture.md#read-sip-over-websocket-from-a-webrtc-gateway) |
| Capture SIP inside a mobile or fabric tunnel | <a id="read-sip-carried-inside-a-gtp-u-or-vxlan-tunnel"></a>[Read SIP carried inside a GTP-U or VXLAN tunnel](recipes-capture.md#read-sip-carried-inside-a-gtp-u-or-vxlan-tunnel) |
| Move eleven flags into a config file | <a id="configure-sipnab-from-a-file-instead-of-a-long-command-line"></a>[Configure sipnab from a file instead of a long command line](recipes-capture.md#configure-sipnab-from-a-file-instead-of-a-long-command-line) |
| Stop typing flags from memory | <a id="install-shell-completions"></a>[Install shell completions](recipes-capture.md#install-shell-completions) |

**Read encrypted traffic**, all on the page [Recipes for encrypted traffic](recipes-tls.md)

| Goal | Recipe |
|---|---|
| Read encrypted SIP or SRTP | <a id="decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server--key-log-file-sslkeylogfile"></a><a id="decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server-key-log-file-sslkeylogfile"></a>[Decrypt SIP over TLS with a key log file](recipes-tls.md#decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server--key-log-file-sslkeylogfile) |
| Read TLS with **no keys at all** (eBPF) | <a id="read-tls-with-no-keys-at-all"></a>[Read TLS with no keys](recipes-tls.md#read-tls-with-no-keys-at-all) and <a id="read-tls-and-who-the-peer-was"></a>[Read TLS and who the peer was](recipes-tls.md#read-tls-and-who-the-peer-was) |
| Understand what reading TLS without keys costs and requires | [TLS-without-keys walkthrough](uprobe-walkthrough.md) — security implications, and whether your kernel supports it |
| Decrypt TLS from a server private key | <a id="decrypt-tls-with-the-servers-private-key"></a><a id="decrypt-tls-with-the-server-s-private-key"></a>[Decrypt TLS with the server's private key](recipes-tls.md#decrypt-tls-with-the-servers-private-key) |

**Collect from proxies, relays and recorders**, all on the page [Recipes for HEP, relays and metrics](recipes-collect.md)

| Goal | Recipe |
|---|---|
| Collect traffic from proxies I cannot install on | <a id="wire-hep-from-your-sip-stack-to-a-central-sipnab"></a>[Wire HEP from your SIP stack to a central sipnab](recipes-collect.md#wire-hep-from-your-sip-stack-to-a-central-sipnab) |
| Collect HEP *and* forward it upstream | <a id="run-sipnab-as-a-hep-relay"></a>[Run sipnab as a HEP relay](recipes-collect.md#run-sipnab-as-a-hep-relay) |
| Graph traffic over time | <a id="graph-call-rate-response-codes-and-pdd-over-time"></a>[Graph call rate, response codes and PDD over time](recipes-collect.md#graph-call-rate-response-codes-and-pdd-over-time) |
| See who is on a recorded call | <a id="see-who-is-on-a-recorded-call"></a>[See who is on a recorded call](recipes-collect.md#see-who-is-on-a-recorded-call) |
| Ask a media relay whether it is dropping packets | <a id="ask-a-relay-whether-it-is-dropping-packets"></a>[Ask a relay whether it is dropping packets](recipes-collect.md#ask-a-relay-whether-it-is-dropping-packets) |
| See if a relay is holding sessions nobody released | <a id="ask-a-relay-what-it-is-still-holding"></a>[Ask a relay what it is still holding](recipes-collect.md#ask-a-relay-what-it-is-still-holding) |
| Compare a relay's view of a call with mine | <a id="compare-a-relays-per-call-count-with-your-capture"></a><a id="compare-a-relay-s-per-call-count-with-your-capture"></a>[Compare a relay's per-call count with your capture](recipes-collect.md#compare-a-relays-per-call-count-with-your-capture) |
| Tell a relay's reported loss from the loss I measured | <a id="read-a-relays-loss-beside-the-loss-you-measured"></a><a id="read-a-relay-s-loss-beside-the-loss-you-measured"></a>[Read a relay's loss beside the loss you measured](recipes-collect.md#read-a-relays-loss-beside-the-loss-you-measured) |

**Detect abuse and fraud**, all on the page [Recipes for abuse and fraud](recipes-security.md)

| Goal | Recipe |
|---|---|
| Detect and block scanners or fraud | <a id="detect-sip-scanners-and-auto-block-via-fail2ban"></a>[Detect SIP scanners and auto-block via fail2ban](recipes-security.md#detect-sip-scanners-and-auto-block-via-fail2ban) |
| Chase a device flooding REGISTER | <a id="find-the-device-flooding-register"></a>[Find the device flooding REGISTER](recipes-security.md#find-the-device-flooding-register) |
| Catch calls placed at three in the morning | <a id="detect-fraud-placed-outside-business-hours"></a>[Detect fraud placed outside business hours](recipes-security.md#detect-fraud-placed-outside-business-hours) |
| See what a STIR/SHAKEN token actually claims | <a id="check-what-a-stirshaken-identity-header-actually-claims"></a><a id="check-what-a-stir-shaken-identity-header-actually-claims"></a>[Check what a STIR/SHAKEN Identity header actually claims](recipes-security.md#check-what-a-stirshaken-identity-header-actually-claims) |
| Audit how the phones authenticate | <a id="detect-weak-digest-authentication-on-a-registrar"></a>[Detect weak digest authentication on a registrar](recipes-security.md#detect-weak-digest-authentication-on-a-registrar) |
| Add my own detection | <a id="detect-your-own-fault-patterns-with-a-plugin"></a>[Detect your own fault patterns with a plugin](recipes-security.md#detect-your-own-fault-patterns-with-a-plugin) |

**Share the evidence**, all on the page [Recipes for sharing evidence](recipes-share.md)

| Goal | Recipe |
|---|---|
| Hand someone a written summary of a call | <a id="generate-a-call-report-text--markdown--json"></a><a id="generate-a-call-report-text-markdown-json"></a>[Generate a call report (text / Markdown / JSON)](recipes-share.md#generate-a-call-report-text--markdown--json) |
| Check signaling against the RFCs | <a id="check-a-capture-against-the-rfcs"></a>[Check a capture against the RFCs](recipes-share.md#check-a-capture-against-the-rfcs) |
| Prove a finding with the exact bytes | <a id="verify-the-exact-bytes-behind-a-finding"></a>[Verify the exact bytes behind a finding](recipes-share.md#verify-the-exact-bytes-behind-a-finding) |
| Hand the same packets to Wireshark | <a id="open-the-same-evidence-in-wireshark"></a>[Open the same evidence in Wireshark](recipes-share.md#open-the-same-evidence-in-wireshark) |
| Send a carrier the capture with my notes on the frames | <a id="send-a-carrier-the-capture-with-your-notes-on-the-frames"></a>[Send a carrier the capture with your notes on the frames](recipes-share.md#send-a-carrier-the-capture-with-your-notes-on-the-frames) |
| Send a vendor only the calls that concern them | <a id="export-one-customers-calls-as-a-smaller-capture"></a><a id="export-one-customer-s-calls-as-a-smaller-capture"></a>[Export one customer's calls as a smaller capture](recipes-share.md#export-one-customers-calls-as-a-smaller-capture) |
| Prove which command produced a report | <a id="record-which-invocation-produced-a-report"></a>[Record which invocation produced a report](recipes-share.md#record-which-invocation-produced-a-report) |
| Look at a pcap with nothing installed | <a id="analyze-a-pcap-without-installing-anything"></a>[Analyze a pcap without installing anything](recipes-share.md#analyze-a-pcap-without-installing-anything) |
| Export one call to a conversation archive | <a id="export-one-call-to-a-conversation-archive-as-a-vcon"></a>[Export one call to a conversation archive as a vCon](recipes-share.md#export-one-call-to-a-conversation-archive-as-a-vcon) |
| Ship failed calls to an archive without the numbers | <a id="export-every-failed-call-as-a-redacted-vcon-in-one-pass"></a>[Export every failed call as a redacted vCon in one pass](recipes-share.md#export-every-failed-call-as-a-redacted-vcon-in-one-pass) |
| Validate a vCon before a store refuses it | <a id="check-a-vcon-against-the-schema-before-a-store-rejects-it"></a>[Check a vCon against the schema before a store rejects it](recipes-share.md#check-a-vcon-against-the-schema-before-a-store-rejects-it) |
| Analyze calls somebody stored as vCons | <a id="analyze-a-call-from-a-stored-vcon"></a>[Analyze a call from a stored vCon](recipes-share.md#analyze-a-call-from-a-stored-vcon) |

**Let an AI agent do it**, all on the page [Recipes for AI agents](recipes-agents.md)

| Goal | Recipe |
|---|---|
| Drive sipnab from an AI agent | <a id="let-an-ai-agent-ask-sipnab-about-your-calls"></a>[Let an AI agent ask sipnab about your calls](recipes-agents.md#let-an-ai-agent-ask-sipnab-about-your-calls) |
| Expose MCP to an agent I do not host | <a id="set-up-the-mcp-server-for-a-hosted-agent"></a>[Set up the MCP server for a hosted agent](recipes-agents.md#set-up-the-mcp-server-for-a-hosted-agent) |
| Let an agent read TLS with no keys | <a id="read-tls-from-an-agent-with-no-keys-and-no-restart"></a>[Read TLS from an agent, with no keys and no restart](recipes-agents.md#read-tls-from-an-agent-with-no-keys-and-no-restart) |
| Get a count an agent cannot miscount | <a id="ask-the-capture-how-many-calls-failed"></a>[Ask the capture how many calls failed](recipes-agents.md#ask-the-capture-how-many-calls-failed) |
| Get the facts behind a MOS score | <a id="ask-why-the-mos-is-what-it-is"></a>[Ask why the MOS is what it is](recipes-agents.md#ask-why-the-mos-is-what-it-is) |
| Export a whole set of calls in one agent call | <a id="export-a-vcon-per-failed-call-in-one-round-trip"></a>[Export a vCon per failed call in one round trip](recipes-agents.md#export-a-vcon-per-failed-call-in-one-round-trip) |
| Ask who sent the traffic, how groups of calls did, and whether a capture passes | <a id="ask-an-agents-follow-up-questions-over-mcp"></a><a id="ask-an-agent-s-follow-up-questions-over-mcp"></a>[Ask an agent's follow-up questions over MCP](recipes-agents.md#ask-an-agents-follow-up-questions-over-mcp) |

### Where a recipe fits

Most recipes are one of three shapes. Knowing which you are in tells you what
the commands are doing:

```mermaid
flowchart LR
    P[pcap file] --> A[sipnab]
    L[live interface] --> A
    H[HEP from proxies] --> A
    A --> T[TUI: look at it]
    A --> J[JSON / report: pipe it]
    A --> M[metrics / alerts: watch it]
```

- **Look at it** — the TUI, for a human working a ticket.
- **Pipe it** — JSON, reports, WAV, Wireshark filters, for tooling.
- **Watch it** — metrics, scanner detection, alerts, for something long-running.

## Look up a one-liner by task

A recipe walks through a problem from start to end. This section is the other shape.

- It holds dense one-line commands to copy.
- Use it when you already know what you want, and just need the invocation.
- Every flag used here appears in [cli-reference.md](cli-reference.md).

### Triage a capture fast

- `sudo sipnab -d eth0` — watch SIP interactively on an interface (TUI)
- `sipnab -N -I capture.pcap --problems` — show only problem calls from a pcap.
  - The flag expands to the `problems` DSL alias.
  - So it covers the whole diagnostic set: Failed state, one-way audio, loss/jitter, NAT mismatch, retransmits, PDD, asymmetry, late media.
  - `sipnab -N -I capture.pcap --filter problems` returns the same calls.
- `sipnab -N -I capture.pcap --call-report 'abc123@192.0.2.1'` — deep-dive one call: ladder, timing, SDP, RTP quality, diagnosis
- `sipnab -N -I capture.pcap --call-report 'abc123@192.0.2.1' --markdown > call.md` — the same as a Markdown report for a ticket
- `sipnab -N -I capture.pcap --report --no-cli-print` — post-capture aggregate summary only, no per-message noise

### Narrow a capture to the calls you care about

- `sudo sipnab -N -d eth0 --from '^1001@' --to '^18005551212'` — calls from/to specific users, matched as regexes
- `sipnab -N -I capture.pcap --filter "method == 'INVITE' and rtp.mos < 3.5"` — filter DSL: INVITE dialogs that ended with bad audio quality
- `sipnab -N -I capture.pcap --filter codec-asym` — diagnostic aliases go through the same flag (see docs/filter-dsl.md).
  - `sipnab -N -I capture.pcap --filter late-media` is the same flag with the late-media alias.
- `sipnab -N -I capture.pcap --slow-setup` — slow call setup, meaning long post-dial delay

### Feed NDJSON into jq and other tools

NDJSON to jq, counting failures by status code:

```bash
sipnab -N -I capture.pcap --json | jq -s 'map(select(.status_code >= 400)) | group_by(.status_code) | map({code: .[0].status_code, n: length})'
```

Every Call-ID seen on the wire, ready to feed back into `--call-report`:

```bash
sipnab -N -I capture.pcap --json | jq -r '.call_id // empty' | sort -u
```

More in [output-formats.md](./output-formats.md).

### Record traffic to disk, encrypted or not

Capture SIP+RTP to rotating pcapng files, 50 MiB chunks:

```bash
sudo sipnab -N -d eth0 -O /var/capture/sip.pcapng --pcapng --split filesize:50
```

Run that capture forever inside 400 MiB, keeping the newest eight chunks:

```bash
sudo sipnab -N -d eth0 -O /var/capture/sip.pcapng --pcapng \
     --split filesize:50 --split-keep 8
```

`--split-keep` **deletes** capture files: the older chunks, as rotation creates new ones.

- sipnab deletes nothing without the flag.
- It deletes only the files that running process created and named.
- So anything else in `/var/capture` stays.
- Leave it off whenever the capture is evidence you cannot retake.

Decrypt SIPS signaling with a TLS key log, and export a pcapng that holds the keys.
`--keylog` is the SIP/TLS NSS keylog. It covers signaling only, and it does not decrypt media.

```bash
sudo sipnab -N -d eth0 --keylog /tmp/sslkeys.log --keylog-watch \
     -O with-keys.pcapng --pcapng --pcap-export-mode encrypted+dsb
```

- Anyone who has that file can read the calls in it.
- For plain SIP in the file and no keys, use `--pcap-export-mode decrypted`.
- Without `--pcap-export-mode`, the file holds the encrypted packets and no keys.

SRTP needs media keys instead:

- `sipnab -N -I capture.pcap --dtls-keylog /tmp/dtls.keylog` — keys recovered from DTLS-SRTP handshakes
- `sipnab -N -I capture.pcap --srtp-keys /tmp/srtp-keys.txt` — AES-CM master keys.
  - SDES `a=crypto` keys are also learned from SDP.

### Detect scanners and block abuse

- `sudo sipnab -N -d eth0 --kill-scanner --alert syslog` — detect SIP scanners and answer them, rate-limited
- `sudo sipnab -N -d eth0 --kill-scanner --reg-flood --fail2ban` — emit fail2ban-compatible lines for scanner and REGISTER-flood sources (`--fail2ban` alone runs no detector and writes nothing)

### Run a command when a call or its quality changes

- `sudo sipnab -N -d eth0 --on-dialog-exec '/usr/local/bin/call-logger'` — run a command on every dialog state change.
  - Details arrive as `SIPNAB_*` env vars plus a `SIPNAB_JSON` payload.
  - They are never shell-interpolated.
- `sudo sipnab -N -d eth0 --on-quality-exec '/usr/local/bin/page-noc'` — alert when RTP quality drops

### Exchange HEP with Kamailio, OpenSIPS or Homer

- `sipnab -N -L 0.0.0.0:9060 --hep-allow 192.0.2.0/24` — receive HEP from Kamailio/OpenSIPS/Asterisk and analyze live.
  - A routable bind needs the allowlist (or `--hep-auth`). Otherwise sipnab refuses to start.
  - `-L`/`--hep-listen` decodes HEP on its own.
  - `--hep-parse` is only for unwrapping HEP that arrives inside ordinary UDP capture.
- `sudo sipnab -N -d eth0 -H homer.example.net:9060` — mirror captured traffic to Homer
- `sudo sipnab -N -d eth0 -H collector:9060 --hep-send-transport tcp` — mirror over TCP instead of UDP, for a collector that wants a stream
- `sipnab -N -L 0.0.0.0:9060 --hep-listen-transport tls --hep-tls-cert cert.pem --hep-tls-key key.pem --hep-allow 192.0.2.0/24` — receive HEP inside TLS.
  - Each side names its own transport. So a relay can take TCP in and send UDP out.

## Find a part of a longer recipe

Some recipes have several parts. This list leads to each one.

**Recipes for audio and quality**

- <a id="export-a-wav-from-the-command-line"></a>[Export a WAV from the command line](recipes-audio.md#export-a-wav-from-the-command-line)
- <a id="export-a-wav-over-rest"></a>[Export a WAV over REST](recipes-audio.md#export-a-wav-over-rest)
- <a id="export-one-stream-of-a-call"></a>[Export one stream of a call](recipes-audio.md#export-one-stream-of-a-call)
- <a id="export-a-wav-from-the-tui"></a>[Export a WAV from the TUI](recipes-audio.md#export-a-wav-from-the-tui)
- <a id="save-stream-quality-numbers-from-the-tui"></a>[Save stream quality numbers from the TUI](recipes-audio.md#save-stream-quality-numbers-from-the-tui)
- <a id="live-audio-playback-tui"></a>[Live audio playback (TUI)](recipes-audio.md#live-audio-playback-tui)
- <a id="check-whether-the-file-holds-the-whole-call"></a>[Check whether the file holds the whole call](recipes-audio.md#check-whether-the-file-holds-the-whole-call)

**Recipes for live and large captures**

- <a id="record-in-a-script"></a>[Record in a script](recipes-capture.md#record-in-a-script)

**Recipes for encrypted traffic**

- <a id="live-decryption-ua-produces-keys-sipnab-follows"></a>[Live decryption (UA produces keys, sipnab follows)](recipes-tls.md#live-decryption-ua-produces-keys-sipnab-follows)
- <a id="decrypt-a-capture-you-already-recorded"></a>[Decrypt a capture you already recorded](recipes-tls.md#decrypt-a-capture-you-already-recorded)
- <a id="export-encrypted-packets-for-wireshark"></a>[Export encrypted packets for Wireshark](recipes-tls.md#export-encrypted-packets-for-wireshark)
- <a id="decrypt-srtp-from-a-dtls-keylog"></a>[Decrypt SRTP from a DTLS keylog](recipes-tls.md#decrypt-srtp-from-a-dtls-keylog)
- <a id="decrypt-traffic-from-a-daemon-you-cannot-restart"></a>[Decrypt traffic from a daemon you cannot restart](recipes-tls.md#decrypt-traffic-from-a-daemon-you-cannot-restart)
- <a id="decrypt-without-writing-the-keys-to-disk"></a>[Decrypt without writing the keys to disk](recipes-tls.md#decrypt-without-writing-the-keys-to-disk)
- <a id="one-file-taken-off-the-host-that-decrypts-itself"></a>[One file, taken off the host, that decrypts itself](recipes-tls.md#one-file-taken-off-the-host-that-decrypts-itself)

**Recipes for HEP, relays and metrics**

- <a id="set-up-the-listener"></a>[Set up the listener](recipes-collect.md#set-up-the-listener)
- <a id="configure-the-sip-server-to-mirror"></a>[Configure the SIP server to mirror](recipes-collect.md#configure-the-sip-server-to-mirror)
- <a id="verify-packets-are-arriving"></a>[Verify packets are arriving](recipes-collect.md#verify-packets-are-arriving)
- <a id="take-signaling-from-hep-and-media-off-the-wire-in-one-process"></a>[Take signaling from HEP and media off the wire, in one process](recipes-collect.md#take-signaling-from-hep-and-media-off-the-wire-in-one-process)
- <a id="find-who-feeds-the-collector-and-who-it-refuses"></a>[Find who feeds the collector and who it refuses](recipes-collect.md#find-who-feeds-the-collector-and-who-it-refuses)
- <a id="use-the-bundled-stack"></a>[Use the bundled stack](recipes-collect.md#use-the-bundled-stack)
- <a id="run-sipnab-so-prometheus-can-scrape-it"></a>[Run sipnab so Prometheus can scrape it](recipes-collect.md#run-sipnab-so-prometheus-can-scrape-it)
- <a id="verify-the-scrape"></a>[Verify the scrape](recipes-collect.md#verify-the-scrape)
- <a id="query-the-metrics-with-promql"></a>[Query the metrics with PromQL](recipes-collect.md#query-the-metrics-with-promql)
- <a id="carry-the-feed-over-tcp-and-tls"></a>[Carry the feed over TCP and TLS](recipes-collect.md#carry-the-feed-over-tcp-and-tls)

**Recipes for abuse and fraud**

- <a id="detect--log"></a><a id="detect-log"></a>[Detect + log](recipes-security.md#detect--log)
- <a id="detect-scanners-without-answering-them"></a>[Detect scanners without answering them](recipes-security.md#detect-scanners-without-answering-them)
- <a id="wire-to-fail2ban"></a>[Wire to fail2ban](recipes-security.md#wire-to-fail2ban)
- <a id="block-a-scanner-with-a-rule-sipnab-wrote-after-reading-the-evidence"></a>[Block a scanner with a rule sipnab wrote, after reading the evidence](recipes-security.md#block-a-scanner-with-a-rule-sipnab-wrote-after-reading-the-evidence)
- <a id="what-the-behavioral-rules-actually-test"></a>[What the behavioral rules actually test](recipes-security.md#what-the-behavioral-rules-actually-test)
- <a id="detect-toll-fraud-and-wangiri-call-back-bait"></a>[Detect toll fraud and wangiri call-back bait](recipes-security.md#detect-toll-fraud-and-wangiri-call-back-bait)
- <a id="run-your-own-script-when-an-alert-fires"></a>[Run your own script when an alert fires](recipes-security.md#run-your-own-script-when-an-alert-fires)

**Recipes for AI agents**

- <a id="drive-sipnab-from-an-agent-on-the-same-machine"></a>[Drive sipnab from an agent on the same machine](recipes-agents.md#drive-sipnab-from-an-agent-on-the-same-machine)
- <a id="drive-sipnab-from-an-agent-on-another-machine"></a>[Drive sipnab from an agent on another machine](recipes-agents.md#drive-sipnab-from-an-agent-on-another-machine)
- <a id="test-the-json-rpc-handshake-from-a-shell"></a>[Test the JSON-RPC handshake from a shell](recipes-agents.md#test-the-json-rpc-handshake-from-a-shell)

## Next steps

- [keybindings.md](keybindings.md) — the interactive TUI these captures feed
- [filter-dsl.md](filter-dsl.md) — the full filter language behind `--filter`
- [mcp.md](mcp.md) — drive the same analysis from an AI agent
