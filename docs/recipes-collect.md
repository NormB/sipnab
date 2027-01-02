# Recipes for HEP, relays and metrics

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use these recipes when the traffic is on other machines. A SIP server can send
copies of its messages to sipnab (HEP), a media relay can answer questions about
its calls, and Prometheus can collect numbers over time.

## Wire HEP from your SIP stack to a central sipnab

**Problem:** You want one sipnab box collecting traffic mirrors from multiple SIP servers.

### Set up the listener

Build sipnab with HEP support. Skip this if you installed a package that already has it:

```bash
cargo build --release --no-default-features \
    --features native,hep,api,mcp,mcp-http
```

Run it as a daemon.

- UDP :9060 receives HEP.
- TCP :9100 serves REST + Prometheus.
- sipnab refuses a routable bind that nothing guards.
  - So the command carries a HEP source allowlist, an API signing key, and a
    certificate for HTTPS ([Make a certificate](auth.md#make-a-certificate)):

```bash
sipnab -N --hep-listen 0.0.0.0:9060 --hep-allow 192.0.2.0/24 --api 0.0.0.0:9100 --api-signing-key-file /etc/sipnab/signing.key --api-tls-cert /etc/sipnab/api.pem --api-tls-key /etc/sipnab/api.key --no-priv-drop --syslog
```

A ready-to-deploy systemd unit lives at [`contrib/observability/sipnab-hep.service`](https://github.com/NormB/sipnab/blob/main/contrib/observability/sipnab-hep.service).
Put sipnab on the collector host first. [The install guide](install.md) covers every channel.

### Configure the SIP server to mirror

**OpenSIPS 3.6 and 4.0** (the same lines ran on 3.6.9 and 4.0.2):

```cfg
socket=hep_udp:192.0.2.10:6061

loadmodule "dialog.so"
loadmodule "proto_hep.so"
modparam("proto_hep", "hep_id", "[hep_central] capture.example.com:9060; transport=udp; version=3")
modparam("proto_hep", "hep_capture_id", 101)
loadmodule "tracer.so"
modparam("tracer", "trace_id", "[tid]uri=hep:hep_central")

route {
    # The rest of your routing logic, then for each new call:
    create_dialog();
    trace("tid", "d");
}
```

Restart with `sudo systemctl restart opensips`. The `hep_udp` socket is what
OpenSIPS sends HEP from: without one it refuses to start. [Collect and forward
HEP](hep.md#have-your-sip-server-send-hep) shows these lines running, and TCP
and TLS.

**rtpengine:**

```ini
# /etc/rtpengine/rtpengine.conf
homer = capture.example.com:9060
homer-protocol = udp
homer-id = 1
# Without this, rtpengine mirrors RTCP statistics only. They name the call, but
# not its media ports, and sipnab does not read them: they are JSON, not RTCP.
# It is the first thing to check when a relay looks silent.
homer-enable-ng = true
```

Restart with `systemctl restart rtpengine`. See [the rtpengine page](rtpengine.md) for:

- what sipnab does with the result,
- the two ways to read it that do not cost you your collector.

**Kamailio:**

```cfg
loadmodule "siptrace.so"
modparam("siptrace", "duplicate_uri", "sip:capture.example.com:9060")
modparam("siptrace", "hep_mode_on", 1)
modparam("siptrace", "hep_version", 3)
modparam("siptrace", "hep_capture_id", 102)
modparam("siptrace", "trace_to_database", 0)
modparam("siptrace", "trace_on", 1)
modparam("siptrace", "trace_mode", 1)
```

`trace_mode` 1 traces every message, so no route needs a `sip_trace()` call.

**FreeSWITCH (mod_sofia):**

```xml
<!-- conf/autoload_configs/sofia.conf.xml, in <global_settings> -->
<param name="capture-server" value="udp:capture.example.com:9060;hep=3;capture_id=100"/>
<!-- conf/sip_profiles/internal.xml and external.xml -->
<param name="sip-capture" value="yes"/>
```

[Run sipnab beside FreeSWITCH](freeswitch-sipnab.md#receive-freeswitchs-own-copy-of-its-sip-hep)
gives the commands that make both edits.

### Verify packets are arriving

On the sipnab host, tcpdump the HEP socket to see whether anything is arriving at all:

```bash
sudo tcpdump -i eth0 -n udp port 9060
```

Confirm the HEP feed is producing dialogs:

```bash
# Run all of these, in order.
export TOKEN=$(sudo sipnab --mint-token --api-signing-key-file /etc/sipnab/signing.key)
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $TOKEN" https://localhost:9100/v1/stats | jq
```

The listener above takes signed tokens only, so a request without one gets `401`.

Watch dialogs accumulate live, in the same shell:

```bash
watch -n 1 'curl --cacert tls/ca.pem -s -H "Authorization: Bearer $TOKEN" "https://localhost:9100/v1/dialogs?limit=5" | jq ".dialogs[] | {call_id, state}"'
```

### Take signaling from HEP and media off the wire, in one process

**Problem:** the HEP mirror is the robust way to get decrypted SIP.

- It is already plaintext at the source. So there is no TLS key extraction to go wrong.
- But a HEP feed carries no RTP. So a `--hep-listen` run measures no media at all.
- Capturing the interface instead gets you media.
  - But it puts you back on key extraction for the signaling.

Run both in one sipnab.

- HEP supplies the signaling.
- The NIC supplies the RTP for the same calls.
- Streams bind to dialogs by SDP media endpoint:

```bash
sipnab -N -d eth0 --hep-listen 127.0.0.1:9060 "udp portrange 10000-20000"
```

Raised by Dan Jenkins ([@danjenkins](https://github.com/danjenkins)) from
OpenSIPS deployment experience.

The BPF expression narrows the capture to your media ports.

- Without one, the interface gets sipnab's auto-generated filter.
  - On a run like this, that filter admits media only: RTP on any port.
  - The mirror supplies the signaling.
- `--no-rtp` still gives the interface the signaling filter. sipnab warns about that.

**What you get that a single source cannot give you.**
The two accounts are complementary rather than redundant. Their DISAGREEMENT is the finding.

- HEP reports what the proxy *believes* it did.
- The wire reports what actually left the box.
- Sometimes the question is "is the proxy misbehaving, or did I configure it to".
  - A mirror produced by the suspect cannot answer it.
  - It is the same witness twice.

A composite run therefore reports, per call:

| Finding | What it means |
|---|---|
| Seen by both | The proxy did what it says it did |
| Mirror-only | The proxy believes it sent something the wire never carried |
| Wire-only | Traffic left the box that the tracing never reported |
| Differing SDP | Both saw the message and disagree about the media endpoint, so the report carries both accounts side by side |

Neither account carries the label expected or actual.

- sipnab pairs copies by transaction identity ([RFC 3261 section 17.1.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.3) and [RFC 3261 section 17.2.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.2.3)).
- It never pairs them by arrival order, because the mirror usually arrives FIRST.
  - The proxy mirrors as it processes.
  - The wire copy takes a network hop.
  - So any "first one wins" rule would quietly make the suspect authoritative.

A single-source run reports none of this and allocates nothing for it.

**Trace both directions, or this measures nothing.** In OpenSIPS, use transaction scope.
Then the tracer mirrors the message it *sent* as well as the one it received:

```cfg
route {
    $var(tid) = "tid";
    trace($var(tid), "t", "sip");   # "t", not "m"
}
```

At `"m"` (message) scope the tracer mirrors only the received copy.

- That matters the moment rtpengine or any other relay rewrites the SDP.
  - The address OpenSIPS received is not the address the media flows to.
  - So streams come out orphaned: bound to no dialog.
- At `"t"`, each advertised media endpoint is the socket the RTP actually uses.
- `"t"` traces the one transaction it runs in. Called from the INVITE route,
  it mirrored 7 of a call's 13 messages: the INVITE transaction, and not the
  ACK or BYE. `"d"`, after `create_dialog()` as in the block above, mirrored
  all 13. Both ran the same on OpenSIPS 3.6.9 and 4.0.2.

Note also that `proto_hep` refuses to start without a HEP socket.
It refuses even when the config only sends.
Add `socket=hep_udp:127.0.0.1:9061` alongside your `hep_id`.
Otherwise OpenSIPS 4.0 exits with `No binding found for protocol proto_hep`.

**Where this helps, and where it cannot.**

- It helps where media transits the machine running the mirror.
  - A proxy anchoring media through rtpengine on the same box is the case this composition targets.
- Media may flow end-to-end and never cross that machine.
  - Then no capture there can see it.
  - No amount of correlation changes that.
  - Put sipnab's `-d` where the media actually is.

**Pitfalls:**

- Over UDP, HEP drops silently when the listener cannot keep up, and a sender cannot tell.
  - `--hep-rate-limit` (default 50000 packets a second) bounds what the listener takes.
  - [Carry HEP over TCP or TLS](hep.md#carry-hep-over-tcp-or-tls) when a feed must not lose packets.
- A routable HEP listener needs a guard.
  - sipnab refuses a non-loopback `--hep-listen` bind unless you pass one of these:
    - `--hep-allow 192.0.2.0/24` (repeatable),
    - `--hep-auth`/`--hep-auth-file`.
  - A loopback bind needs neither.
- `--hep-allow` guards the **listener** and nothing else.
  - HEP that sipnab merely sniffs off the wire reaches no socket. That includes rtpengine's mirrored control plane.
  - So no allowlist applies to it.
  - See [rtpengine.md](rtpengine.md#how-much-a-media-relay-assertion-is-worth) for what a sniffed assertion is worth.
- Your central host may be reachable by hostname only.
  - Then set `--mcp-allowed-host` for the MCP transport too.
  - See [Let an AI agent ask sipnab about your calls](recipes-agents.md#let-an-ai-agent-ask-sipnab-about-your-calls).
- `-d` with `--hep-listen` takes exactly one interface and one listener.
  - sipnab refuses `-I` with `--hep-listen`.
    - A file's addresses are historical and belong to third parties.
    - sipnab keeps them off its active-response path. It refuses to transmit for a file run at all.
  - It also refuses `--multi-device` with `--hep-listen`.
  - It also refuses `-O` with the pair.
    - The two sources disagree about the link layer. So there is no honest pcap to write.
  - Use `--hep-send` to forward the signaling instead.
- One sipnab, one mirroring node.
  - The SDP endpoint index keys on address and port, with no node dimension.
  - So two nodes advertising the same [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918.html) socket would overwrite each other.
  - A stream would then bind to whichever offer arrived last.

### Find who feeds the collector and who it refuses

A collector fed by twenty proxies needs to answer three questions:

- Which of them are sending?
- Which one stopped?
- Which one sends while the listener refuses it?

The listener keeps a roster that answers all three.

At the end of a bounded headless run:

```bash
sipnab -N -L 0.0.0.0:9060 --hep-auth-file /etc/sipnab/hep.key --duration 600 --hep-senders
```

While a server runs, from the REST API or the MCP `hep_senders` tool:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://localhost:9100/v1/hep/senders \
  | jq '.senders[] | {source, packets, idle_seconds, silent}'
```

In the TUI, press `h` for capture health and then `s`.

Each row is one sender. Two things key a row:

- the capture id the sender claims:
  - `--hep-id` on a sipnab agent,
  - the capture-agent id on OpenSIPS or Kamailio;
- the address it sends from.

Give every sender its own id.

- Two proxies left at the default id 1 are still two rows, because their addresses differ.
- But a sipnab agent and its host's proxy share an address. Only the id tells them apart.

Read `refused_sources` when a sender you configured never shows up. The reason names the fix:

- `auth_mismatch` is the wrong shared secret.
- `auth_missing` is a sender with no key.
- `allowlist` is an address `--hep-allow` does not cover.
- `hmac_timestamp_out_of_window` is a sender whose clock drifted.
- `hmac_unsupported_version` is a sender running an older sipnab. Upgrade it.

The listener also logs lines about silent senders.

- It logs `sender 7@192.0.2.7 silent for 30s` when one sender goes quiet while others keep sending.
- It logs a `resumed` line when that sender comes back.
- `--hep-silence-warn` sets the threshold.
- The roster covers this run only. sipnab persists none of it.

## Run sipnab as a HEP relay

**Problem:** Several edge nodes send HEP.
You want them analyzed locally *and* forwarded to a central Homer, without installing an agent twice.

sipnab both receives and sends HEP, and the two are not the same job:

```bash
sipnab -N \
  --hep-listen 0.0.0.0:9060 --hep-allow 192.0.2.0/24 \
  --hep-send homer.example.com:9060 --hep-id 42
```

Receiving makes sipnab a **collector**.

- Your SBC or proxy already speaks HEP.
- So nothing touches the capture path: no port mirror, no root.

Sending makes it a **capture agent**.

- SIP goes as HEP protocol type 1, and RTCP as type 5.
- RTCP goes as JSON carrying the call's Call-ID, the form HOMER stores.
- So the collector can report media quality, and not only call setup.
- RTP is never forwarded.

Doing both makes it a tap in the middle. You analyze at the edge, and keep the central Homer authoritative.

**Pitfalls:**

- sipnab **refuses** a non-loopback `--hep-listen` unless you pass `--hep-allow` or `--hep-auth`.
  - An open HEP port accepts forged call records from anyone who can reach it.
- `--hep-auth` travels in cleartext inside the datagram.
  - It defeats blind spoofing. But it does not survive an on-path sniffer.
  - Tunnel HEP over WireGuard or IPsec on an untrusted path.
- `--hep-auth-mode hmac` signs the **whole datagram**: every chunk.
  - So the signature covers the source and destination the sender asserts, not only the payload.
  - That is what makes `--hep-allow-kill` safe to pair with it.
  - The kill response targets exactly those fields. An unsigned assertion could aim it at a third party.
  - The listener **refuses** a version-1 HMAC token, which sipnab senders up to 0.5.130 produce.
    - It logs a warning containing `REFUSING version-1 tokens`, and the sender roster lists the source under `hmac_unsupported_version`.
    - There is no compatibility switch. Upgrade the sender to the same release as the listener.
- Give each agent its own `--hep-id`. Otherwise the collector cannot tell your nodes apart.

### Carry the feed over TCP and TLS

Both halves of HEP default to UDP.

- Homer's collectors also accept TCP and TLS.
- Each side of sipnab names its own transport.
- So a relay can take one in and send another out:

```bash
sipnab -N \
  --hep-listen 0.0.0.0:9061 --hep-listen-transport tcp --hep-allow 192.0.2.0/24 \
  --hep-send homer.example.com:9060 --hep-id 42
```

No single flag sets both transports. Set `--hep-listen-transport` for the receiving side and `--hep-send-transport` for the sending side.

Across a path you do not control, wrap the outgoing feed in TLS.
Name the issuer that signs the collector's certificate:

```bash
sipnab -N -d eth0 \
  --hep-send collector.example.com:9063 --hep-send-transport tls \
  --hep-tls-ca /etc/sipnab/collector-ca.pem
```

The receiving side needs a certificate of its own.
It refuses a private key that every user on the host can read (world-readable):

- Restrict the private key to its owner:

  ```bash
  chmod 600 /etc/sipnab/collector.key
  ```

- Start the listener:

  ```bash
  sipnab -N \
    --hep-listen 0.0.0.0:9063 --hep-listen-transport tls \
    --hep-tls-cert /etc/sipnab/collector.pem --hep-tls-key /etc/sipnab/collector.key \
    --hep-auth-file /etc/sipnab/hep.key
  ```

**Pitfalls:**

- **HEP v1 and v2 cannot travel on a stream.**
  - They declare no total length.
  - So nothing can say where one packet ends and the next begins.
  - A `tcp` or `tls` listener reads HEP v3 only.
  - Senders that emit v1 or v2 must stay on `udp`.
- **TLS says the path is private, not who is on it.**
  - sipnab asks connecting agents for no certificate of their own.
  - So the identity of a peer still comes from `--hep-auth-file`.
  - `--hep-allow` still applies too. It means the same thing it means on UDP and TCP: the source address of the connection.
  - Keep both. TLS does not lift the bind refusal for a routable `--hep-listen`, for exactly this reason.
- **A named `--hep-tls-ca` replaces the trust store rather than joining it.**
  - That is what you want for a private collector.
  - It means a public certificate stops verifying the moment you name a private issuer.
  - Omit the flag to use the host's CA bundle instead.
- **`--hep-tls-extra-ca` joins the trust store instead.**
  - It trusts the named CA in addition to the host's CA bundle.
  - That is for a sender that should accept both a private collector's issuer and the public roots.
  - sipnab refuses the two flags together.
  - `[hep] tls_ca` and `[hep] tls_extra_ca` in [`sipnab.toml`](config-reference.md#hep) set the same choice.
  - A flag for either replaces both keys.
- A `tcp` or `tls` sender connects at startup.
  - If the collector refuses that first connection, the run stops with exit 2 and `Failed to create HEP sender`. Start the collector first.
- A `tcp` or `tls` sender rides out a collector restart.
  - Packets queue while the collector is away, up to `--hep-send-queue` MiB (default 64), and replay in capture order when it answers.
  - The sender redials with backoff. Each dial gives up after `--hep-send-timeout` seconds (default 3).
  - [When the collector goes away](hep.md#when-the-collector-goes-away) shows a restart and the counts it left.

**Runnable example:** [See who feeds a HEP collector](client-examples.md#see-who-feeds-a-hep-collector) lists each agent feeding a collector, and what the listener refused.

## Graph call rate, response codes and PDD over time

**Problem:** You want a dashboard tracking call rate, response codes, and PDD over time.

### Use the bundled stack

Clone the repository and take a copy of the sample environment. Do this once per host.

- `cp .env.example .env` overwrites `.env`.
- So on a host where you have already edited it, skip straight to starting the stack.

Steps:

- Clone the repository:

  ```bash
  git clone https://github.com/NormB/sipnab.git
  ```

- Change into the observability directory:

  ```bash
  cd sipnab/contrib/observability
  ```

- Copy the sample environment:

  ```bash
  cp .env.example .env
  ```

sipnab may run on a different host. Then point the stack at it before starting:

- `echo 'SIPNAB_HOST=192.0.2.10' >> .env`,
- or the hostname (`capture.example.com`), if that is how it resolves.

Start the stack from [`contrib/observability`](https://github.com/NormB/sipnab/tree/main/contrib/observability).
`docker compose` reads its compose file out of the working directory. So a fresh shell needs the `cd` above first:

```bash
docker compose up -d
```

This boots:

- Prometheus (`:9090`),
- Grafana (`:3000`, admin/admin),
- an OTel Collector (`:4317`/`:4318`),
- Tempo.

The included Grafana dashboard provisions automatically. Log in and look for the `sipnab` folder.

### Run sipnab so Prometheus can scrape it

Both listeners below bind a routable address. sipnab refuses either one without a credential and a certificate.

- So each command supplies both ([Make a certificate](auth.md#make-a-certificate)).
- The scrape job has to send the matching credential, with `scheme: https` and the CA in `tls_config`
  ([Scrape sipnab from another machine](prometheus-sipnab.md#scrape-sipnab-from-another-machine)).

A standalone metrics endpoint, which takes HTTP Basic:

```bash
sipnab -N -d eth0 --metrics 0.0.0.0:9100 --metrics-auth-file /etc/sipnab/metrics.cred --metrics-tls-cert /etc/sipnab/metrics.pem --metrics-tls-key /etc/sipnab/metrics.key --json
```

When Prometheus scrapes it by name rather than by IP address, add
`--metrics-allowed-host <that name>`. The endpoint refuses names it does not
know, against DNS rebinding.

Or serve the metrics from the REST API, so one port carries both.
That side takes the same Bearer token as every other REST route:

```bash
sipnab -N -d eth0 --api 0.0.0.0:9100 --api-signing-key-file /etc/sipnab/signing.key --api-tls-cert /etc/sipnab/api.pem --api-tls-key /etc/sipnab/api.key
```

### Verify the scrape

From the Prometheus host, confirm the target is up:

```bash
curl -s http://localhost:9090/api/v1/query?query=up{job=\"sipnab\"} | jq
```

Then spot-check a metric value:

```bash
curl -s 'http://localhost:9090/api/v1/query?query=rate(sipnab_messages_total[1m])' | jq
```

### Query the metrics with PromQL

```promql
# SIP message rate (per method)
rate(sipnab_messages_total[5m])

# Active dialogs (in-progress)
sum(sipnab_dialogs{state=~"trying|ringing|incall"})

# Post-dial delay p95
histogram_quantile(0.95, rate(sipnab_pdd_seconds_bucket[5m]))

# RTP MOS p10 (worst 10% of the streams that ended)
histogram_quantile(0.1, rate(sipnab_mos_bucket[5m]))
```

**Pitfalls:**

- The dashboard ships with the metric names sipnab actually emits.
  - Its Active Dialogs panel reads `sipnab_dialogs`, which sipnab has from 0.6.11. A dashboard you imported before that reads `sipnab_dialogs_total` and shows no data now: import it again, or change that one name.
  - If you wrote a custom panel using older docs, double-check against [the Prometheus metrics reference](prometheus-metrics.md).
- `sipnab_security_alerts_total{type}` reports `scanner`, `fraud`, `digest` and `reg_flood` on every scrape, at `0` until one fires.
- `sipnab_responses_total{code}` reports every response class on every scrape.
  - It reports `0` where the capture saw none.
- [The Prometheus metrics reference](prometheus-metrics.md) describes both.

## See who is on a recorded call

**Problem:** Something is recording a call. You need to know what the recorder learned about it:

- which parties,
- which media stream belongs to which one.

A session recording client (an SBC, or OpenSIPS's `siprec` module) sends the recording server an INVITE.
The INVITE's body carries an `application/rs-metadata+xml` part.
sipnab reads that part off the wire like any other body:

```bash
sipnab -N -I recorded.pcap --call-report "4f1c0a2e-siprec@192.0.2.31"
```

```text
SIPREC recording (4f1c0a2e-siprec@192.0.2.31): session 4f1c0a2e, complete
  participant sip:alice@example.com (Alice)
  participant sip:bob@example.com
  stream label 0 -> sip:alice@example.com
  stream label 1 -> sip:alice@example.com
  stream label 2 -> sip:bob@example.com
```

The same facts reach an agent through MCP as `siprec_metadata { "call_id": "4f1c0a2e-siprec@192.0.2.31" }`.
The REST API serves them on `GET /v1/dialogs/{call_id}` as a `siprec` block:

```jsonc
"siprec": {
  "session_id": "4f1c0a2e",
  "mode": "complete",
  "participants": [
    { "participant_id": "9b2d1f00", "aor": "sip:alice@example.com", "name": "Alice" },
    { "participant_id": "c7e40a13", "aor": "sip:bob@example.com" }
  ],
  "streams": [
    { "stream_id": "1a2b3c4d", "label": "0", "participant_id": "9b2d1f00" },
    { "stream_id": "2b3c4d5e", "label": "1", "participant_id": "9b2d1f00" },
    { "stream_id": "3c4d5e6f", "label": "2", "participant_id": "c7e40a13" }
  ]
}
```

In the TUI, the ladder annotates the recording INVITE in place. So you see it without leaving the call flow.

`--export-vcon` on the same Call-ID writes Alice and Bob as parties, and maps each stream to its sender.
[A SIPREC recording session](vcon-read.md#a-siprec-recording-session) describes the container.

**What to look for:**

- **`label` is the `m=` line.**
  - Alice has two streams here, labels 0 and 1: the audio and the video of one call.
  - The label ties a recorded stream back to the media description it came from.
  - On a multi-stream call, nothing else does.
- **`participant_id` is who SENDS the stream.**
  - Bob receives Alice's audio and video, and neither is his.
  - Ownership comes from `<participantstreamassoc>`.
  - Its `<send>` children mean origination. Its `<recv>` children do not.
- **A missing `name` is missing, not empty.**
  - An SRC that has no display name for a party sends the AOR alone.

**Pitfalls:**

- **`recorded: false` does not mean the call went unrecorded.**
  - It means no SIPREC metadata reached the capture point.
  - A recorder signaling on a path sipnab cannot see looks exactly the same from here.
  - The tool says so, rather than implying the stronger claim.
- **sipnab reads SIPREC and does not speak it.**
  - It is not a session recording client, and not a recording server.
  - Putting it in the recording path is not what it is for.
- Recording metadata rides in the INVITE that opens the recording dialog.
  - A capture that starts mid-call has missed it.
  - No later message repeats it, unless the SRC re-sends.

## Ask a relay whether it is dropping packets

**Problem:** Audio is bad, and the media relay (rtpengine) is the prime suspect.
You want the relay's OWN drop and throughput counters. You do not want a guess from the packets your capture happened to see.

A relay statistic is a claim from the relay, not something sipnab measured.

- Ask over the relay's read-only control port. sipnab prints what the relay says.
- The output carries a tag naming it the relay's own count. So you never mistake it for sipnab's:

```bash
sudo sipnab -N -d eth0 --rtpengine-control 127.0.0.1:22222 --relay-stats --duration 1 2>/dev/null \
  | grep -E '^Relay|relayedpacket|packets_lost|uptime'
```

```text
Relay statistics (rtpengine at 127.0.0.1:22222, asked 2026-11-03T16:09:58Z) — relay_reported counts
  statistics.interfaces.0.packets_lost         0
  statistics.totalstatistics.relayedpacketerrors 0
  statistics.totalstatistics.relayedpacketerrors_kernel 0
  statistics.totalstatistics.relayedpacketerrors_user 0
  statistics.totalstatistics.relayedpackets    60451
  statistics.totalstatistics.relayedpackets_kernel 0
  statistics.totalstatistics.relayedpackets_user 60451
  statistics.totalstatistics.uptime            86974
  statistics.voip_metrics.packets_lost         0
```

Every figure names the relay as its source (wire tier `relay_reported`).
Reading it as "sipnab saw this" is the one mistake this whole view exists to stop.
[Ask a media relay about itself](relay-statistics.md#ask-the-relay-for-its-counters) explains the counters to read first.

**Pitfalls:**

- **A relay that restarted a second ago reads as a quiet one.**
  - rtpengine's counters are cumulative, and reset to zero on restart.
  - rtpengine publishes `statistics.totalstatistics.uptime`, in seconds, beside them.
  - So a small number can mean "handled little" or "just restarted". Only the uptime tells them apart.
  - A polled series (`--relay-stats-interval`) can step backwards. sipnab flags that as a probable restart, rather than a drop in traffic.
- Asking transmits to the relay.
  - So this needs a live source (`-d`), never a capture file, and capturing an interface needs `sudo` or `sudo sipnab --setup-caps` once.
  - On `-I file.pcap`, sipnab does not ask. It prints `--relay-stats will not ask a relay on a run that reads a file` on stderr and exits 2 before it reads the file.
  - `--rtpengine-control` on a file run logs a warning and transmits nothing.
- A statistic missing from the reply was not asked for. A zero means the relay counted zero.
  - They are different answers, and never render the same.

## Ask a relay what it is still holding

**Problem:** You suspect leaked sessions. These are calls that ended, but whose media ports the relay never tore down.

Ask the relay which calls it holds now:

```bash
sudo sipnab -N -d eth0 --rtpengine-control 127.0.0.1:22222 --relay-holdings 2>/dev/null
```

```text
Holdings of relay (rtpengine at 127.0.0.1:22222), asked 2026-11-03T15:18:50.189704516+00:00
1 call held.
Call-ID
----------------
1-29@192.0.2.21
```

Compare that list with the calls your SIP proxy still has up. A Call-ID the relay holds and the proxy does not is a candidate.
The relay's own session counters add the totals:

```bash
sudo sipnab -N -d eth0 --rtpengine-control 127.0.0.1:22222 --relay-stats --duration 1 2>/dev/null \
  | grep -E 'sessionsown|managedsessions|terminatedsessions|timeoutsessions'
```

```text
  statistics.currentstatistics.sessionsown     0
  statistics.totalstatistics.finaltimeoutsessions 0
  statistics.totalstatistics.forcedterminatedsessions 0
  statistics.totalstatistics.managedsessions   7
  statistics.totalstatistics.offertimeoutsessions 0
  statistics.totalstatistics.regularterminatedsessions 6
  statistics.totalstatistics.silenttimeoutsessions 0
  statistics.totalstatistics.timeoutsessions   1
```

- `currentstatistics.sessionsown` is the number held now.
- `totalstatistics.managedsessions` counts every session since the relay started.
- `regularterminatedsessions`, `forcedterminatedsessions` and the four timeout counters (`timeoutsessions`, `silenttimeoutsessions`, `finaltimeoutsessions` and `offertimeoutsessions`) say how sessions ended.
  Here six of seven ended normally and one on a timeout, which is a session whose media stopped before anything deleted it.
- [Ask a media relay about itself](relay-statistics.md#list-the-calls-the-relay-holds) covers `--relay-holdings-max` and the JSON form.

**Pitfalls:**

- **"Active" is this instant, not a window.**
  - A session torn down a second ago is already gone from the count.
  - Poll on a timer with `--relay-stats-interval 5` to watch it move, rather than reading one snapshot.
- The counters are the relay's own (`relay_reported`). They are cumulative, and reset on restart.
  - See the uptime caveat in [Ask a relay whether it is dropping packets](#ask-a-relay-whether-it-is-dropping-packets).

## Compare a relay's per-call count with your capture

**Problem:** You have a Call-ID. You want to know whether the relay's view of it matches what your capture saw.
This is "we sent it" / "we never got it", one hop up.

```bash
sudo sipnab -N -d eth0 --rtpengine-control 127.0.0.1:22222 --relay-compare 'abc123@host' --duration 5
```

This shows two figures side by side, each showing which it is:

- the relay's own RTP packet count for the call,
- the count sipnab measured from the media it captured.

It also shows a one-word verdict (match or differ), with a plain-language note.

**Pitfalls:**

- **A difference is not automatically a fault.**
  - The two count different sockets, over different windows, with different start times.
  - Three ordinary causes:
    - A capture off a mirror port under load misses packets.
    - A capture that sees BOTH sides of the relay's hairpin counts each packet twice.
    - A relay that restarted mid-call zeroed its counters.
  - The note names these. Read it before you escalate.
- A side can be absent. Absent is not zero.
  - The relay side is absent when the relay does not hold the call.
  - sipnab's side is absent when your capture saw no RTP for it.
  - An absent side never renders as `0`.
  - sipnab flags a per-call total too large to compare as suspect. It does not read it as a call the relay does not hold.

## Read a relay's loss beside the loss you measured

**Problem:** The relay reports packet loss, and so does sipnab. The two numbers disagree.
You need to know which to believe.

**Neither — because they are not the same measurement.**

- This is the recipe most easily got wrong.
- Getting it wrong is how a real fault gets blamed on the wrong hop.
- There are three different "loss" numbers for one call. Each is a different claim:

| The number | Wire tier | What it actually is |
|---|---|---|
| The relay's own loss counter | the relay's own count (`relay_reported`) | what the relay's box counted, on its sockets, since its last restart |
| sipnab's sequence-gap loss | what sipnab saw on the wire (`sipnab_measured`) | gaps in the RTP sequence numbers that reached the capture point — bounded by what your capture saw |
| the far end's RTCP `fraction lost` | what the far end claims (`endpoint_reported`) | the remote endpoint's own assertion, never checkable |

```bash
sudo sipnab -N -d eth0 --rtpengine-control 127.0.0.1:22222 --relay-stats
```

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host'
```

- The first asks the relay for its own loss counter, live.
- The second reads two things from the capture:
  - what sipnab measured on the wire,
  - the far end's RTCP claim.

None is authoritative over the others.

- The relay's count and sipnab's differ whenever the capture is off the relay's path.
- The far end's claim is about a third socket again.

Cite the tier when you quote the number: "the relay reports 40 lost, our capture measured 3 gaps".
Then the disagreement stops being a contradiction. It becomes three facts about three points on the path.

**Pitfalls:**

- Do not subtract one tier from another.
  - The relay's count minus sipnab's is not "packets sipnab missed".
  - The two count different sockets over different windows. So the difference describes nothing.
- For sipnab's own capture loss versus the network's, see [recipe "Measure whether the loss is yours or the network's"](recipes-audio.md#measure-whether-the-loss-is-yours-or-the-networks).
  - That is a different axis: whether YOUR capture dropped packets.

## Next

- [Collect and forward HEP](hep.md)
- [Recipes for audio and quality](recipes-audio.md)
