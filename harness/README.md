# sipnab MCP diagnostic harness

A self-contained Docker Compose stack that stands up a live SIP environment
and exposes **sipnab as an MCP server** so an external system (e.g. your
laptop) can diagnose the SIP/RTP traffic flowing through **`opensips-1`**
using an AI agent.

```mermaid
flowchart LR
    UAC["sipp-uac<br/>.0.21"]
    UAS["sipp-uas<br/>.0.20"]

    subgraph NS["opensips-1 — owns the network namespace"]
        OS["opensips-1<br/>.0.10<br/>registrar + stateful proxy"]
        RTPE["rtpengine<br/>media anchor"]
        SNB["sipnab<br/>live capture + MCP server"]
        RTPE -.->|"joins netns"| OS
        SNB -.->|"joins netns"| OS
    end

    UAC -->|"INVITE / REGISTER / ..."| OS
    OS -->|"relayed call"| UAS

    LAPTOP["your laptop<br/>Claude agent: list_dialogs,<br/>find_problems, rtp_stats, ..."]
    SNB -->|"MCP HTTPS :8731<br/>Bearer token"| LAPTOP

    NS -.- PORTS["published on the host:<br/>:5060/udp · :8731/tcp · :30000-30050/udp"]
```

Because OpenSIPS anchors **all media through rtpengine**, every SIP message
*and* every RTP packet transits the `opensips-1` network namespace — which
`rtpengine` and `sipnab` share. So `sipnab` has a single capture point that
sees the entire conversation, and serves it over MCP.

## Components

| Service     | Image source                              | Role |
|-------------|-------------------------------------------|------|
| `opensips-1`| built from upstream `OpenSIPS/opensips` @ `3.6.7` | registrar + stateful proxy; owns the shared netns + published ports |
| `rtpengine` | trixie `rtpengine-daemon` (userspace)     | media relay; shares `opensips-1` netns |
| `sipnab`    | built from this repo (`mcp-http` feature) | live capture on the shared netns + MCP HTTP server |
| `sipp-uas`  | trixie `sip-tester`                       | answers relayed calls |
| `sipp-uac`  | trixie `sip-tester`                       | loops public SIPp scenarios through `opensips-1` |
| `hep-sink`  | built from `harness/hep-sink`             | optional: a HEP destination that discards what it receives, so rtpengine has somewhere to mirror to |

### Seeing the relay name a call

By default `rtpengine` mirrors nowhere, so a media stream captured on the relay
is an orphan: the relay carries no SIP, and nothing on the box says which call
a stream belongs to. Set `HOMER` in `.env` (see `.env.example`) and rtpengine
starts with `homer-enable-ng`, mirroring its `ng` control plane — the messages
that carry the Call-ID and the SDP together.

sipnab reads that copy **off the wire** in the shared netns. It needs no
configuration of its own and takes nothing away from a real collector, which
is the difference between this and pointing `--homer` at sipnab directly:
rtpengine has exactly one Homer destination, so anything aimed at sipnab is
taken from whatever it was feeding.

`HOMER` is already set in `.env.example`, so start from it:

```sh
cp .env.example .env
```

```sh
make up
```

No command drives a call: once the stack is up, `sipp-uac` sends calls
through the proxy in a loop (`make scenarios` lists them). Watch them arrive:

```sh
make logs
```

The dialog report then carries a "calls named by a media relay" section for
calls the relay named. `docs/rtpengine.md` covers what each field means and
what the method cannot tell you.

## Prerequisites

- Docker + Compose v2 (`docker compose`), with network egress to build.
- No local OpenSIPS checkout is required at build time — OpenSIPS is cloned
  from GitHub at the pinned ref. To build from your working tree instead, see
  *Build OpenSIPS from a local checkout* below.

  **Why upstream, pinned.** The default is `OpenSIPS/opensips` at `3.6.7`, so a
  contributor who runs this harness gets what everyone else gets and a bug they
  reproduce is a bug in OpenSIPS rather than in a fork's patches. It previously
  defaulted to a personal fork pinned at `d8586fa6`, a commit that does not
  exist upstream.

  Verified before the switch rather than assumed: the image builds from
  upstream, the stack comes up healthy, and `make mcp-test` returns a real
  answer — 70 dialogs, 26 RTP streams and 5 active calls through the proxy with
  rtpengine relaying media. Set `OPENSIPS_GIT_URL` / `OPENSIPS_GIT_REF` to build
  a fork or a branch; both are ordinary environment variables.
- `sudo` for `make host-prep` (a one-line sysctl; see below). `make up` runs it
  automatically.

### Host networking note (important)

These containers talk over a Docker bridge. If the host has
`net.bridge.bridge-nf-call-iptables=1` **and** a default-`DROP` iptables
`FORWARD` policy (common on hardened hosts), bridged SIP/RTP frames get
diverted into the L3/iptables path and silently dropped before reaching the
containers — calls time out with no obvious error. `make host-prep` (invoked by
`make up`) sets `net.bridge.bridge-nf-call-iptables=0` at runtime so
intra-bridge frames stay on the L2 path. To persist across reboots:

```bash
echo 'net.bridge.bridge-nf-call-iptables=0' | sudo tee /etc/sysctl.d/99-sipnab-harness.conf
```

Build images use `network: host` because this environment's Docker daemon
forces container DNS to `8.8.8.8`, which is blocked; host networking lets the
build steps use the host resolver. Runtime is unaffected (containers use
static IPs on the bridge).

## Quick start

```bash
# Run all of these, in order.
cd harness
make up        # generates the MCP token, builds all images, starts the stack
make ps        # check everything is healthy
make logs      # watch SIPp call flow + sipnab capture
```

`make logs` follows the stream and does not return; interrupt it when you have
seen enough.

`make up` ends by printing the connection block for your laptop (also via
`make laptop`). Verify the MCP endpoint locally first:

```bash
make mcp-test  # initialize + tools/list + stats + list_dialogs, using the token
```

## Connect your laptop

`make laptop` prints ready-to-paste config. In short, on the laptop:

```bash
# Run all of these, in order.
export NODE_EXTRA_CA_CERTS=~/sipnab-harness.pem
claude mcp add --transport http sipnab "https://<HOST_IP>:8731/mcp" \
    --header "Authorization: Bearer <TOKEN>"
```

The harness serves HTTPS with a certificate of its own, which the first start
makes in `secrets/tls`. Copy `secrets/tls/ca.pem` to the laptop as
`~/sipnab-harness.pem`. The certificate must name what the laptop puts in the
URL: set `HARNESS_TLS_NAMES=<HOST_IP>` in `.env` before the first `make up`, or
delete `secrets/tls` and restart.

Then ask the agent to diagnose `opensips-1`:

- *"List the active SIP dialogs and flag any with problems."*
- *"Show RTP quality — MOS, jitter, packet loss — for the current streams."*
- *"Any security findings: scanners, malformed messages, digest leaks?"*

The token is in `secrets/mcp.token`. It is **short-lived and rotated**: the
sipnab container mints a fresh bearer from the long-lived HMAC signing key
(`secrets/mcp.signing-key`, generated once by `make signing-key`) every
`SIPNAB_MCP_ROTATE_INTERVAL` seconds with a `SIPNAB_MCP_TOKEN_TTL`-second
lifetime (defaults: re-mint every 300s, 600s TTL). Your laptop client stores a
*static* header, so when it starts returning `401`, re-run `make laptop` to grab
the current token. The signing key never leaves the host. The host must allow
inbound TCP on the MCP port (default 8731) from your laptop.

## Your laptop as a SIP endpoint

`opensips-1` also publishes SIP and the RTP range, so your laptop can
register/call **into** the proxy and have sipnab diagnose that traffic. The
host-side SIP port is `SIP_HOST_PORT` in `.env` (default `5060`; this repo's
`.env` uses `5062` because the host already runs a SIP service on 5060):

- Register a softphone to `<HOST_IP>:<SIP_HOST_PORT>` (any user; no auth).
- Place a call to `sip:service@<HOST_IP>:<SIP_HOST_PORT>` — it is relayed to the
  UAS with media anchored by rtpengine, fully visible to sipnab.

## Traffic / scenarios

`sipp-uac` continuously cycles a curated subset of the public scenarios in
`~/sipp-scenarios` (see `make scenarios`). Happy-path scenarios complete;
fault-injection scenarios (broken SDP, bogus codec, malformed message) are
*expected* to error — they give the diagnosing agent real problems to find.
Add or remove scenarios in `sipp/run-uac-loop.sh` and drop the XML (plus any
media pcap) into `sipp/scenarios/`.

## Encrypted calls (TLS)

The default `opensips-1` image cannot make one. The upstream `make all`
excludes `tls_mgm`, so the stock harness has no `proto_tls` and no TLS
listener. That left only one way to chase a TLS defect: a capture taken from a
production trunk belonging to somebody outside the project, rather than a call
reproduced here.

`harness/opensips-tls/` builds OpenSIPS **4.0.1** with `tls_mgm`, `proto_tls`
and `tls_openssl`, and adds a `tls:5061` socket beside the existing UDP one:

```sh
harness/opensips-tls/make-certs.sh
```

```sh
docker build -t sipnab-harness/opensips-tls:local harness/opensips-tls
```

The script generates the certificates and the repository never stores them: a
scanner cannot tell a throwaway harness key from a real one, and neither can
the next reader.

### A TLS call you can decrypt

`harness/tls/make-tls-call.py` places a complete TLS 1.3 call on loopback and
writes its own keylog, so the keys are correct by construction and the run does
not also test a key-extraction tool:

```sh
sudo python3 harness/tls/make-tls-call.py /tmp/tlsout
```

```sh
sipnab -N -I /tmp/tlsout/tlscall.pcap --keylog /tmp/tlsout/tlscall.keylog --portrange 1-65535
```

Two properties are deliberate, and both were defects before they were
fixtures. The suite is `TLS_AES_256_GCM_SHA384`, matching the trunk in the
field report rather than the AES-128 the unit tests use. And the script splits the INVITE across **two** `send()` calls, so it lands in
two TLS records — headers, then the SDP body. A capture tool that judges each record on "does this look
like SIP" keeps the headers and drops the offer, and then reports a media
mismatch that is not in the capture. Recovering that whole INVITE is what the
script exists to prove.

## Persisting a pcap (second capture method)

`sipnab` live-captures and serves MCP. To *also* write a pcap fixture, set
`CAPTURE_PCAP` for the sipnab service (e.g. in `docker-compose.yml` or via
`environment`) to a path under `/captures`, then re-analyze offline.

Recreate the sipnab service with the capture path set:

```bash
CAPTURE_PCAP=/captures/opensips-1.pcap docker compose up -d sipnab
```

Later — once the SIPp loop has run long enough to put something in the file —
analyze it. Run this too soon and you are reading an empty fixture, not a quiet
network:

```bash
docker compose run --rm --entrypoint sipnab sipnab -N -I /captures/opensips-1.pcap --report
```

### Keeping one, as a committed fixture

Everything in `captures/` is untracked, and that is the design rather than an
oversight. Every capture gets one of three homes, decided when it is taken: a
committed fixture under `tests/pcap-samples/`, the private corpus reached
through `SIPNAB_CORPUS`, or deletion — and **deletion is the default**. A
capture that sits undecided is one `git add -A` away from being the wrong
answer permanently.

Two scripts make the first of those three a deliberate act with a record
attached:

```bash
# Run all of these, in order.
harness/scripts/capture.sh --name direct-media-view \
    --pins "what this capture is meant to pin" --seconds 60
harness/scripts/promote.sh --name direct-media-view
```

`capture.sh` **refuses to run without `--pins`**. Deciding what a capture is
for is cheap while the stack is still up and impossible a fortnight later:
five undocumented captures sat in `captures/` for two weeks and had to be
deleted rather than promoted, because nobody could establish which scenario
produced them or which media anchor was in force. It records the anchor by
reading it off the running container rather than from `.env`, since the two
drift the moment anyone runs `make up ANCHOR=x`.

It captures with `tcpdump` inside the namespace, not with `sipnab -O`. A
fixture written by the program under test cannot contradict it.

`promote.sh` copies the capture into `tests/pcap-samples/` and writes its entry
in `PROVENANCE.md` there. It refuses a capture with no provenance sidecar, and
re-checks the file against the sha256 the record names.

The stack must be placing calls. `UAC_IDLE` defaults to `1`, so a capture taken
against an idle harness is empty — `capture.sh` refuses that too rather than
leaving a file that looks like a capture:

```bash
docker exec sipp-uac sh -c 'cd /harness/scenarios && sipp -sf uac_pcap_g711a.xml     172.28.0.10:5060 -i 172.28.0.21 -mi 172.28.0.21 -nostdin -m 1 -r 1 -l 1'
```

## Configuration

Copy `.env.example` to `.env` and adjust (subnet, IPs, published ports,
`SIPNAB_MCP_ALLOWED_HOST`, OpenSIPS git ref, loop pause). `make up` creates
`.env` from the example on first run.

### Build OpenSIPS from a local checkout

Point the build at your working tree instead of GitHub:

```yaml
# docker-compose.yml -> services.opensips-1.build
build:
  context: ../../opensips      # your local fork
  dockerfile: ../sipnab/harness/opensips/Dockerfile.local
```

(A `COPY . .` Dockerfile variant; not provided by default to avoid shipping
your `.git` into the build context.)

## Security notes

- MCP is **read-only** by design; no tool sends SIP or mutates state.
- The non-loopback MCP bind **requires** auth and a certificate (sipnab refuses
  to start otherwise). The harness uses an HMAC **signing key** (`secrets/mcp.signing-key`)
  and serves rotating short-lived bearer tokens minted from it — see *Token
  rotation* below. Keep `secrets/mcp.signing-key` secret; both it and the rotated
  `secrets/mcp.token` are git-ignored.
- `SIPNAB_MCP_ALLOWED_HOST` defaults to `*` (host-header check disabled) for
  convenience. For a hardened setup, set it to your host's name/IP and front
  sipnab with nginx/TLS, or restrict the port with a firewall.

### Token rotation

This harness dog-foods sipnab's own short-lived-token support instead of a
static shared secret:

- **Signing key** (`secrets/mcp.signing-key`, `make signing-key`, generated
  once) is the long-lived HMAC secret. It stays on the host and is never sent to
  a client. The server runs with `--mcp-signing-key-file`.
- **Bearer token** (`secrets/mcp.token`) is a self-describing `s1.` token with an
  embedded expiry, minted from the signing key by `scripts/rotate-token.sh`. The
  sipnab container mints one at startup and re-mints every
  `SIPNAB_MCP_ROTATE_INTERVAL`s with a `SIPNAB_MCP_TOKEN_TTL`s TTL
  (defaults 300 / 600 — a TTL/2 overlap, so the published token always has
  ≥ 5 min of validity). Writes are atomic (temp file + rename), so readers never
  see a half-written token.
- The server verifies statelessly: signature valid + not expired + id not
  revoked (`--mcp-revoked-file`). Force a rotation by hand with
  `docker compose exec sipnab rotate-token.sh /run/secrets/mcp.signing-key /run/secrets/mcp.token 600 sipnab`.

Because a client stores a *static* `Authorization` header, rotation can't push a
new token to it — the laptop re-pulls via `make laptop` when it starts seeing
`401`s. `make laptop` / `make mcp-test` always read the current published token,
which the rotator keeps valid.

## Recreating opensips-1 strands the containers that share its namespace

`rtpengine`, `sipnab` and anything else with `network_mode: "service:opensips-1"`
join opensips-1's network namespace by container ID. Recreate opensips-1 --
which `docker compose up -d` does whenever its definition changes -- and those
containers keep pointing at the namespace of the container that no longer
exists. They keep running and lose their addressing: `ip addr` inside them
shows `lo` and nothing else, and a capture on `eth0` fails with "No such device
exists" rather than anything that names the cause.

Bring them back with:

```sh
docker compose up -d rtpengine sipnab
```

Verify rather than assume, because the symptom is silent:

```sh
docker exec sipnab ip -4 -o addr show
```

You want to see eth0 on the sipnet address. If you see only `lo`, they are
still attached to the dead namespace.

## Troubleshooting

- **All SIPp calls time out / `make mcp-test` shows `dialog_count: 0`.** The
  bridge isn't delivering frames to the containers — run `make host-prep` (see
  *Host networking note*). Confirm with
  `cat /proc/sys/net/bridge/bridge-nf-call-iptables` (should be `0`).
- **Edited `opensips.cfg.tmpl` / the opensips image and calls broke.** `rtpengine`
  and `sipnab` share `opensips-1`'s network namespace, so recreating `opensips-1`
  invalidates theirs. Use `make recreate` (or
  `docker compose up -d --force-recreate`) rather than restarting `opensips-1`
  alone.
- **`sipnab` keeps restarting with a signing-key permission error.** The key is
  read after sipnab drops to `nobody`; `make signing-key` and the rotator write
  world-readable (644) for this reason. If you created it by hand,
  `chmod 644 secrets/mcp.signing-key`.
- **Laptop client suddenly gets `401`s.** Expected — the bearer token rotates and
  yours expired. Re-run `make laptop` for the current token. To slow rotation,
  raise `SIPNAB_MCP_TOKEN_TTL` / `SIPNAB_MCP_ROTATE_INTERVAL` in `.env`. Watch
  rotations with `make logs-sipnab`.
- **Port already in use on `make up`.** Another service holds 5060/8731/RTP on the
  host. Change `SIP_HOST_PORT` / `MCP_PORT` / `RTP_MIN..RTP_MAX` in `.env`.
- **`stream_count: 0` but dialogs appear.** RTP isn't being captured — confirm the
  media range published by `opensips-1` matches `RTP_PORTRANGE` the sipnab
  entrypoint captures (default `30000-30050`).

## Teardown

Stop and remove the containers, keeping the built images and captured pcaps so
the next `make up` starts quickly:

```bash
make down
```

Or tear down and also remove the built images and captured pcaps. This runs
`make down` first, so it replaces it rather than following it — and the next
`make up` rebuilds OpenSIPS from source:

```bash
make clean
```
