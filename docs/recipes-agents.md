# Recipes for AI agents

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use these recipes to let an AI agent answer questions about your calls. The
agent speaks to sipnab over MCP, the Model Context Protocol. It gets the counts
and facts from sipnab and does not have to guess them.

For an agent on your own computer, take the first one.

## Let an AI agent ask sipnab about your calls

**Problem:** You want an AI agent to query a capture without you typing CLI flags.
The agent can be Claude Code, Claude Desktop, or anything that speaks MCP, the Model Context Protocol.

### Drive sipnab from an agent on the same machine

One-shot: the agent reads a pcap you already have.

```bash
sipnab -N --mcp -I capture.pcap --quiet
```

The same, against a live capture instead of a file:

```bash
sudo sipnab -N --mcp -d eth0 --quiet
```

**Claude Desktop config** (`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS):

```json
{
  "mcpServers": {
    "sipnab": {
      "command": "sipnab",
      "args": ["--mcp", "-N", "-I", "/path/to/capture.pcap", "--quiet"]
    }
  }
}
```

**Claude Code** (in your project directory):

```bash
claude mcp add sipnab -- sipnab -N --mcp -I "$PWD/capture.pcap" --quiet
```

### Drive sipnab from an agent on another machine

Generate the bearer token once, when you first set the host up.

- `openssl rand` overwrites `/etc/sipnab/mcp-token`.
- If you run it against a live server, the server starts serving a secret none of the configured agents hold.
- There is no way to recover the old one.

Steps:

- Create the directory:

  ```bash
  mkdir -p /etc/sipnab && chmod 0755 /etc/sipnab
  ```

- Generate the token:

  ```bash
  openssl rand -hex 32 > /etc/sipnab/mcp-token
  ```

- Make the token readable by its owner only:

  ```bash
  chmod 0600 /etc/sipnab/mcp-token
  ```

Then run sipnab listening on a private network interface.
This is the every-boot command. It reads the token file. It does not create one.

```bash
sipnab -N --mcp --mcp-transport http \
       --mcp-bind 0.0.0.0:8731 \
       --mcp-token-file /etc/sipnab/mcp-token \
       --mcp-tls-cert /etc/sipnab/mcp.pem --mcp-tls-key /etc/sipnab/mcp.key \
       --mcp-allowed-host capture.example.com \
       --hep-listen 0.0.0.0:9060 --hep-allow 192.0.2.0/24 --quiet
```

sipnab does not start on a network address without the certificate. [Make a
certificate](auth.md#make-a-certificate) makes the two files and `ca.pem`,
which each client trusts.

The agent connects to `https://capture.example.com:8731/mcp` with `Authorization: Bearer <token>`.

### Test the JSON-RPC handshake from a shell

Each probe below sends the bearer token, and trusts the CA in `ca.pem`. So read the token into the shell first.
Run `initialize` first. The requests after it need the session id it returns.

```bash
TOKEN=$(cat /etc/sipnab/mcp-token)
```

Initialize, pretending to be an MCP client. Keep the session id the server returns.

- Every later request must carry it in `Mcp-Session-Id`.
- The transport refuses a request without it: HTTP 400 `Bad Request: Session ID is required`:

```bash
SID=$(curl -sS --cacert ca.pem -D - -o /dev/null https://capture.example.com:8731/mcp \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -H "Authorization: Bearer $TOKEN" \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize",
          "params":{"protocolVersion":"2025-06-18",
                    "capabilities":{},
                    "clientInfo":{"name":"curl","version":"0"}}}' \
     | awk 'tolower($1) == "mcp-session-id:" { print $2 }' | tr -d '\r')
```

Send the `initialized` notification the protocol requires before any tool call.
It answers `202 Accepted` with no body:

```bash
curl -sS --cacert ca.pem https://capture.example.com:8731/mcp \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -H "Authorization: Bearer $TOKEN" \
     -H "Mcp-Session-Id: $SID" \
     -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
```

List every registered tool:

```bash
curl -sS --cacert ca.pem https://capture.example.com:8731/mcp \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -H "Authorization: Bearer $TOKEN" \
     -H "Mcp-Session-Id: $SID" \
     -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```

Call `find_problems` and get JSON of the problematic dialogs:

```bash
curl -sS --cacert ca.pem https://capture.example.com:8731/mcp \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -H "Authorization: Bearer $TOKEN" \
     -H "Mcp-Session-Id: $SID" \
     -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
          "params":{"name":"find_problems",
                    "arguments":{"kinds":["one-way","nat-issues"]}}}'
```

The `tools/list` response is a standard JSON-RPC envelope with `"id":2`.
Its `result.tools` array holds one object for each registered tool, with three members:

- `name`, such as `list_dialogs`;
- `description`, the text an agent reads to choose the tool;
- `inputSchema`, the JSON Schema of the tool's arguments.

[The MCP tool reference](mcp-tools.md) has the complete table.
The tools most triage starts with, grouped by what they do:

- **Browse and quote the capture** — `list_dialogs`, `get_dialog`, `get_dialog_report`, `get_message`, `search_messages`, `search_by_time`, `tail_dialogs`, `render_ladder`, `compare_dialogs`, `find_correlated`, `show_evidence`
- **Diagnose** — `find_problems`, `triage_call`, `diagnose_registration`, `check_codec_negotiation`, `explain_response_code`, `get_sdp_timeline`, `rtp_stats`, `security_findings`, `capture_health`
- **Check a message or dialog against the RFCs** — `lint_dialog`, `validate_message`, `explain_rule`
- **Ask about the session itself** — `capture_status`, `server_capabilities`, `list_captures`
- **Write a file or a note, swap the capture, or end the run** — `export_capture`, `export_audio`, `save_findings`, `open_capture`, `shutdown_server`

A tool that writes, changes the run or transmits acts only under a flag you pass at startup. The last group above works this way:

- The two exports write only under `--mcp-file-root`.
- `save_findings` records only under `--mcp-allow-save-findings`.
- `open_capture` acts only under `--mcp-allow-open-capture`.
- `shutdown_server` acts only under `--mcp-allow-shutdown`.

These tools still appear in `tools/list` when you omit those flags.

- sipnab registers the tools unconditionally, and refuses the call instead.
- Seeing `shutdown_server` listed does not mean an agent can stop your capture.

**Pitfalls:**

- Stdout is the JSON-RPC wire in stdio mode.
  - Use `--quiet`.
  - Don't combine with `--json`/`--report`/etc. sipnab refuses to start.
- sipnab refuses every bind without a certificate at startup, and a non-loopback bind without a token.
- Pass `--mcp-allowed-host` when the client connects via the actual hostname.
  - The default Host allowlist is `localhost`, `127.0.0.1`, `::1` and the bound address.
- The agent must trust the CA that issued the certificate: see [MCP TLS](mcp-deploy.md#mcp-tls).

## Set up the MCP server for a hosted agent

**Problem:** The agent driving sipnab is not on your laptop, and not run by you.
So "loopback with no token" stops being the deployment.

Every knob below is a separate decision. The defaults are the conservative half of each:

```bash
sipnab -N --mcp --mcp-transport http --mcp-bind 0.0.0.0:8731 --mcp-tls-cert /etc/sipnab/mcp-tls.pem --mcp-tls-key /etc/sipnab/mcp-tls.key --mcp-signing-key-file /etc/sipnab/mcp.key --mcp-token-ttl 900 --mcp-rate-limit-per-peer 20 --mcp-max-rows 200 --mcp-max-body-bytes 8192 --mcp-audit-file /var/log/sipnab/mcp-audit.jsonl --mcp-tools core --mcp-file-root /var/lib/sipnab/captures --quiet
```

Mint a short-lived token from the same signing key, rather than share a static secret:

```bash
sipnab --mint-token --token-scope read --token-id agent-a --mcp-signing-key-file /etc/sipnab/mcp.key --mcp-token-ttl 900
```

**What to look for:**

- `--mcp-tools core` registers a small set that still answers a whole call.
  - sipnab sends every registered tool's name, description and JSON schema on `tools/list`.
  - The model then carries them in context for the whole session, before the agent has asked anything.
  - On a client with a small context window, that fixed cost is worth cutting.
- `--mcp-rate-limit-per-peer` and `--mcp-max-concurrent` answer different questions.
  - That one bounds calls **in flight**.
  - This one bounds their **arrival rate**.
  - Some agents never exceed the concurrency cap, and simply loop as fast as sipnab answers.
  - Such an agent holds one slot at a time, and asks again the moment it frees up.
  - The concurrency cap alone does not bound that.
- `--mcp-audit-file` is the durable copy of what an agent looked at.
  - The same record already rides the ordinary log. But that is a console view.
  - `SIPNAB_LOG` filters it, and `--quiet` suppresses it.
  - The question comes later, from somebody who did not choose the log level.

**Pitfalls:**

- **sipnab refuses a tool call it cannot write to the audit file.**
  - An audit trail that silently skipped what it could not record would be worse than none.
  - So a full disk stops the answers, rather than the recording.
- `--mcp-file-root` is the whole security model for the file tools. It is not negotiable.
  - They take a **filename**, never a path.
  - sipnab rejects anything containing a separator, a `..` or an absolute prefix, before touching the filesystem.
  - An agent-supplied path is an arbitrary file write wearing a feature's clothes.
- A peer is:
  - the source IP over HTTP. That is the address, not the socket. So reconnecting does not mint a fresh allowance.
  - the pipe itself over stdio.
- The write verbs still appear in `tools/list` when you omit their flags.
  - sipnab registers tools unconditionally, and refuses the **call** instead.
  - Seeing `shutdown_server` listed does not mean an agent can stop your capture.

## Read TLS from an agent, with no keys and no restart

**Problem:** Somebody wants an agent to look at SIP over TLS on a host you cannot restart.
Whether that is even possible is a property of the host. Asking it is a smaller act than doing it.

`list_tls_libraries` stays available whatever else is off.
So an agent can always report what a capture **would** see:

```bash
sudo sipnab -N --mcp -d eth0 --quiet
```

```jsonc
// list_tls_libraries { }
{
  "supported": true,
  "privileged": true,
  "libraries": [
    { "flavor": "OpenSSL", "path": "/usr/lib/libssl.so.3", "inode": 21143,
      "process_count": 12, "symbol": "SSL_write",
      "probe_path": "/proc/954/root/usr/lib/libssl.so.3" },
    { "flavor": "wolfSSL", "path": "/usr/lib/libwolfssl.so.42.2.0", "inode": 17433084,
      "process_count": 1, "symbol": "wolfSSL_write", "probe_path": null }
  ],
  "unreachable_count": 1
}
```

Actually installing the probes is a separate opt-in. It is the most consequential one on this surface:

```bash
sudo sipnab -N --mcp -d eth0 --mcp-allow-tls-capture --quiet
```

```jsonc
// start_tls_capture { "flavors": ["openssl"] }
// stop_tls_capture  { }
{ "running": false, "messages": 412, "lost": 0, "uptime_sec": 96 }
```

**What to look for:**

- **Read `privileged` before believing an empty list.**
  - Unprivileged, `/proc/<pid>/maps` is readable only for the server's own processes.
  - So a short list is evidence about privilege, rather than about the host.
  - The `summary` field says which of the two produced the answer. So a relayed conclusion does not lose it.
- **`probe_path: null` is a finding, not a blank.**
  - That library is carrying traffic sipnab cannot capture.
  - Usually it is a containerized process whose `/proc/<pid>/root` this server cannot read.
  - Reporting it is what keeps a capture from looking complete when it is not.
- `inode` is there because `path` is not unique.
  - The same string names different files in different mount namespaces.
  - On an ordinary host with containers, several distinct `libssl.so.3` files coexist.
- `lost` on the stop is the number the kernel dropped because the reader fell behind.
  - Those are messages that existed and are missing.
  - That is a different fact from a quiet trunk.
  - It is the only one you cannot discover any other way.

**Pitfalls:**

- **Keep calling `stop_tls_capture` until `running` is false.**
  - The stop is a request.
  - The worker owns the probes, and removes them on its way out: a kernel round trip per probe.
  - Probes left installed cost every process that maps the library. They outlive sipnab.
- Three refusals arrive before any kernel state exists. Each names itself:
  - not root. A server started with `--user` has already dropped privileges, and cannot attach probes later.
  - a live source already running. sipnab's stores have one writer.
  - a capture still loading. Poll `capture_status` until `load.done`.
- An attach failure arrives **later**, not from the start call.
  - A background thread installs the probes. The call returns as soon as it starts.
  - Poll to see whether messages actually arrive.
- The uprobe path costs you the addresses.
  - See [Read TLS with no keys at all](recipes-tls.md#read-tls-with-no-keys-at-all) for what a dialog from this source can and cannot say.
  - See [Read TLS *and* who the peer was](recipes-tls.md#read-tls-and-who-the-peer-was) for the backend that pairs the write with its socket.

## Ask the capture how many calls failed

**Problem:** An agent asked "how many calls failed?" fetches rows and tallies them in its head.

- Counting is the operation a language model gets wrong most reliably.
- A truncated page makes a confident wrong total.

`aggregate_dialogs` counts inside the store, and returns the buckets:

```bash
sipnab -N --mcp -I capture.pcap --mcp-max-rows 200 --quiet
```

Against [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap):

```jsonc
// aggregate_dialogs { "group_by": "response_code", "filter": "state == 'Failed'" }
{
  "group_by": "response_code",
  "buckets": [ { "value": "404", "count": 1 }, { "value": "486", "count": 1 },
               { "value": "503", "count": 1 }, { "value": "603", "count": 1 } ],
  "other_count": 0,
  "distinct_values": 4,
  "total_matched": 4
}
```

`get_capture_report` is the whole-capture analysis: the one `--report` prints.
It is for the questions that are about the capture, rather than about one call. Against [`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap):

`get_capture_report { "format": "json" }` returns one finding.
The finding also carries `evidence`, `evidence_omitted` and `unit`.
Selected with the `jq` filter `{findings: [.findings[] | {kind, severity, occurrences}], dialogs_examined, streams_examined, frames_read, complete}`, the answer reads:

```json
{"findings":[{"kind":"one_way_audio","severity":"critical","occurrences":2}],"dialogs_examined":2,"streams_examined":2,"frames_read":852,"complete":true}
```

**What to look for:**

- **The buckets plus `other_count` always equal `total_matched`.**
  - A truncated aggregate that does not say what it left out is a wrong total, rather than a partial one.
  - So nothing is silently dropped. That includes nulls.
  - Nulls become the literal `(none)`, because "how many dialogs carry no User-Agent" is a real question.
- **Read `complete` before the findings.**
  - It is `false` when the capture:
    - lost packets,
    - hit a retention cap,
    - or held frames no decoder could read.
  - A findings list from such a capture is a **floor, not a total**.
  - It also reads `false` in two more cases:
    - while a load is still running,
    - for a source whose read stopped before its end.
- Legal `group_by` values are `state`, `response_code`, `method`, `from.user`, `to.user`, `ua`, `src.ip`, `dst.ip` and `rtp.codec`.
  - Anything else fails, naming the legal set.

**Pitfalls:**

- One dimension, and no time bucketing.
  - Two dimensions is a pivot table, and a pivot table wants a UI.
  - Narrow the window with `filter` instead.
- Grouping by `from.user`, `to.user` or `ua` returns **fenced** values.
  - Those are text the packet's sender wrote.
  - A state name, a status code, an address or a codec is sipnab's own derivation. It comes back verbatim.
- `markdown` and `text` renderings of the report have no envelope to carry the completeness flags.
  - So they state it in the document: an `INCOMPLETE RUN` block, the same one `--report` appends.
  - Ask for `json` when you want the booleans as fields.

## Ask why the MOS is what it is

**Problem:** "The MOS is 3.6." A score is a conclusion.
The argument with a carrier is about the facts underneath it.

`rtp_stats` gives the score. `media_diagnostics` gives the inputs.
Each input carries a label saying what kind of number it is:

```bash
sipnab -N --mcp -I capture.pcap --quiet
```

```jsonc
// media_diagnostics { "call_id": "1-1966@10.0.2.20" }
{
  "applicable": true,
  "streams": [
    { "ssrc": "0x343da99b", "codec": "⟦untrusted-capture-data⟧PCMU⟦/untrusted-capture-data⟧", "packets": 425,
      "qos": { "marking_observed": true, "dscp": 0, "expedited": false, "name": "⟦untrusted-capture-data⟧CS0 / default (best effort)⟦/untrusted-capture-data⟧" },
      "jitter": { "grounded": true, "clock_basis": "rfc3551", "clock_rate_hz": 8000,
                  "measured_ms": 0.0054046519599899685 },
      "delay": { "source": "assumed", "assumed": true, "one_way_ms": 100.0 },
      "silence": { "cn_frames": 0, "periods": 0, "total_ms": 0 } }
  ]
}
```

**What to look for:**

- **Read `applicable` first.**
  - It is `false` when no RTP stream belongs to the dialog. The response then carries almost nothing.
  - An empty `streams` array would read as "sipnab checked the media and it was fine".
  - That is a different claim from "no media reached the capture point".
- Three things in the answer above read together:
  - The media is in the **default queue**. So it competes with bulk traffic.
    - That is the most common cause of jitter that adding bandwidth does not fix.
  - The jitter figure **is** a measurement.
    - Payload type 0 has a clock rate [RFC 3551](https://www.rfc-editor.org/rfc/rfc3551.html) fixes.
  - The delay behind the MOS is a **default**, not anything this capture showed.
    - So the score is only as good as that assumption ([Set the quality thresholds to your own network](recipes-audio.md#set-the-quality-thresholds-to-your-own-network)).
- `jitter.grounded: false` means the stream supplied no clock rate, and sipnab fell back to a default.
  - Jitter is an RTP-timestamp difference divided by that rate.
  - So a wrong divisor gives a **different quantity**, not a rough one.
  - An ungrounded stream reports no `measured_ms` at all.
- `qos.remarked_to` appears only when the stream's last packet carries a different code point from its first.
  - That is an SBC or a policy boundary rewriting the marking in flight.
  - Its presence is the finding.
  - A steady stream omits it, rather than repeating the same number.

**Pitfalls:**

- `endpoint_reported` is what the far end said over RTCP.
  - It sits apart from everything beside it, and feeds nothing.
  - Nobody authenticates RTCP. Anyone can forge it.
  - A report describes the path from the sender to **the reporter**.
  - On a mid-path capture, that is a different segment from the one sipnab watches.
  - The two disagreeing is normal and informative.
- `marking_observed: false` on a HEP-fed stream is not a missing marking.
  - sipnab saw no IP header, because a mirror carries the message and not the frame.

## Export a vCon per failed call in one round trip

**Problem:** An agent asked for "every failed call as a container" lists the dialogs. Then it issues one export per row.
On a real capture, that is hundreds of round trips to do what one invocation does.

`export_vcon` takes a **filter** as well as a `call_id`. It returns the whole matching set inline:

```bash
sipnab -N --mcp -I capture.pcap --retain-audio --mcp-max-rows 200 --quiet
```

Against [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap), which holds four failed calls and no RTP, the answer to `export_vcon { "filter": "state == 'Failed'", "limit": 2 }` has these top-level members:
`capture_identity`, `containers`, `next_cursor`, `returned`, `schema_version`, `source_exhausted`, `source_stopped_early`, `total_matched`, `truncated` and `withheld_by_deny`.
Each entry in `containers` holds the whole vCon in `container`.
The members this section discusses, selected from that answer with the `jq` filter
`{returned, total_matched, truncated, containers: [.containers[] | {call_id, digest, completeness: (.completeness | {media, complete, omissions})}]}`, are:

```json
{
  "returned": 2,
  "total_matched": 4,
  "truncated": true,
  "containers": [
    {
      "call_id": "busy-3a2b1c@192.0.2.30",
      "digest": "833406d1f7661edaa970dde14c2ace323bb0debc6d131be87d29612a613d905b",
      "completeness": {
        "media": "none-decodable",
        "complete": true,
        "omissions": []
      }
    },
    {
      "call_id": "decline-7c6d5e@198.51.100.30",
      "digest": "ae4452f5ecbb97e59d5e5fac1912360f57da7512a751d7bf43c246730426a99b",
      "completeness": {
        "media": "none-decodable",
        "complete": true,
        "omissions": []
      }
    }
  ]
}
```

The digests differ on every run, because each export writes a new `created_at`.

**What to look for:**

- `total_matched` counts the whole store. So it is the number to page against.
  - `returned` is only what this call fitted under `limit`.
- Give `call_id` **or** `filter`, never both.
  - A request naming a dialog and a rule for choosing dialogs has two answers, and names neither.
  - The CLI refuses the same pair.
- A filter matching nothing answers with an empty set.
  - "No call failed" is a finding.
  - A refusal there would make a clean capture look like a broken request.
- Every container comes back with its SHA-256.
  - sipnab computes it exactly as `--vcon-digest` computes it: one function.
  - So a store's ledger entry compares against this value directly.
  - The digest identifies the **document**.
  - Re-exporting one call produces a second document with a new digest and the same `uuid`.
  - So deduplicate on the `uuid`.

**Pitfalls:**

- `--retain-audio` is what puts audio inside the containers. Start the MCP server with it.
  - The CLI export (`--export-vcon`) and the REST API use the same flag.
  - Without it, `capture_completeness.media` reads `none-decodable`.
  - That reports the run, and never claims the call was silent.
- Unlike its file-writing neighbors, this tool writes nothing and needs no `--mcp-file-root`.
  - It returns the container inline. The agent decides what to do with it.
- There is no `format` parameter.
  - A vCon is a JSON container defined by the draft.
  - A Markdown arm would render a document whose whole purpose is to travel between machines.

## Ask an agent's follow-up questions over MCP

**Problem:** An agent found the failing calls. Its next questions are who
sent the traffic, how each group of calls did, whether the capture passes
your rules, and which bytes prove a finding.

Each call below runs the tool once over MCP stdio against a sample capture,
with [`demos/mcp-stdio.sh`](https://github.com/NormB/sipnab/blob/main/demos/mcp-stdio.sh),
and selects a few fields with `jq`. An agent sends the same arguments.

The script needs `jq` and bash 3.2 or later, so it runs with the bash macOS
ships. It names what is missing: `jq`, the capture, or the binary.

Point `SIPNAB_BIN` at the binary you run:

```bash
export SIPNAB_BIN=/usr/bin/sipnab
```

**Who sent the most traffic** ([`top_talkers`](mcp-tools-security.md#top_talkers)):

```bash
demos/mcp-stdio.sh tests/pcap-samples/sip-routing-error.pcapng top_talkers '{"by":"ip","limit":3}' \
  | jq -c '{distinct_talkers, talkers: [.talkers[] | {key, dialogs, answered, failed}]}'
```

```json
{"distinct_talkers":4,"talkers":[{"key":"203.0.113.101","dialogs":13,"answered":0,"failed":2},{"key":"203.0.113.145","dialogs":11,"answered":0,"failed":1},{"key":"203.0.113.1","dialogs":7,"answered":0,"failed":1}]}
```

**Everything one endpoint did** ([`describe_endpoint`](mcp-tools-security.md#describe_endpoint)):

```bash
demos/mcp-stdio.sh tests/pcap-samples/sip-auth-failure.pcapng describe_endpoint '{"ip":"203.0.113.101"}' \
  | jq -c '{endpoint, dialogs, messages_sent, messages_received, registration}'
```

```json
{"endpoint":"203.0.113.101","dialogs":2,"messages_sent":4,"messages_received":4,"registration":{"applicable":true,"auth_loops":0,"dialogs":1,"failed":1,"problem_call_ids":["auth-fail-register-synth@203.0.113.1"],"succeeded":0}}
```

**How each group of calls did** ([`group_dialogs`](mcp-tools-signaling.md#group_dialogs)):

```bash
demos/mcp-stdio.sh tests/pcap-samples/sip-routing-error.pcapng group_dialogs '{"by":"response_code","metrics":["count","asr","ner"]}' \
  | jq -c '{group_by, total_matched, groups: [.groups[] | {value, metrics}]}'
```

```json
{"group_by":"response_code","total_matched":18,"groups":[{"value":"489","metrics":{"asr":null,"count":8.0,"ner":null}},{"value":"480","metrics":{"asr":null,"count":5.0,"ner":null}},{"value":"404","metrics":{"asr":0.0,"count":3.0,"ner":0.0}},{"value":"200","metrics":{"asr":null,"count":2.0,"ner":null}}]}
```

A `null` metric means sipnab refused to compute it, not zero. `not_grounded` in the full answer gives
the reason, here `no INVITE in this group reached a final response, so nothing
in it was a decided call attempt`: the group had no seizure to divide by.

**Check a filter before relying on it** ([`validate_filter`](mcp-tools-signaling.md#validate_filter)):

```bash
demos/mcp-stdio.sh tests/pcap-samples/sip-routing-error.pcapng validate_filter '{"expr":"response_code >= 400 and method == '"'"'INVITE'"'"'"}' \
  | jq -c '{valid, total_matched, total_dialogs}'
```

```json
{"valid":true,"total_matched":2,"total_dialogs":18}
```

A misspelled field answers `valid: false` with the reason, for example
`hint: unknown field 'response_cod' — did you mean 'response_code'?`.

**Wait for a condition** ([`await_condition`](mcp-tools-signaling.md#await_condition)).
On a live capture it waits until the filter matches or the time runs out. On
a capture file that sipnab has read to the end, it answers at once:

```bash
demos/mcp-stdio.sh tests/pcap-samples/sip-routing-error.pcapng await_condition '{"filter":"response_code == 486","timeout_seconds":2}' \
  | jq -c '{matched, stopped_because, source_exhausted}'
```

```json
{"matched":false,"stopped_because":"source_exhausted","source_exhausted":true}
```

**Pass or fail the capture against your rules** ([`evaluate_expectations`](mcp-tools-security.md#evaluate_expectations)):

```bash
demos/mcp-stdio.sh tests/pcap-samples/sip-routing-error.pcapng evaluate_expectations \
  '{"rules":[{"name":"answer rate","metric":"asr","op":">=","value":50},{"name":"no 480","metric":"count","op":"==","value":0,"scope":"filter:response_code == 480"}]}' \
  | jq -c '{verdict, exit_code, results: [.results[] | {name, verdict, reason}]}'
```

```json
{"verdict":"fail","exit_code":3,"results":[{"name":"answer rate","verdict":"fail","reason":"0 is NOT >= 50 over 2 seizure(s)"},{"name":"no 480","verdict":"fail","reason":"5 is NOT == 0 over 18 dialog(s)"}]}
```

`exit_code` is what `sipnab --expect` exits with for the same suite.

**Open one call in Wireshark** ([`generate_wireshark_filter`](mcp-tools-signaling.md#generate_wireshark_filter)):

```bash
demos/mcp-stdio.sh tests/pcap-samples/sip-routing-error.pcapng generate_wireshark_filter '{"call_id":"routing-sub-a-synth@203.0.113.1"}' \
  | jq -r '.display_filter, .notes[]'
```

```text
sip.Call-ID == "routing-sub-a-synth@203.0.113.1"
no RTP stream is attributed to this call, so the filter selects signaling only
```

**Decode the frame behind a finding** ([`decode_evidence`](mcp-tools-captures.md#decode_evidence)).
Every dialog carries a `frame` pointer. The tool reads that frame back from
the capture, so the server needs `--mcp-file-root`. The script passes it from
`MCP_FILE_ROOT`:

```bash
MCP_FILE_ROOT=$PWD/tests/pcap-samples demos/mcp-stdio.sh tests/pcap-samples/sip-routing-error.pcapng decode_evidence \
  '{"frame_ref":"tests/pcap-samples/sip-routing-error.pcapng#4@e5b8ad0ecf23fe98"}' \
  | jq -c '{ordinal, frame_bytes, network, header_count: .sip.header_count}'
```

```json
{"ordinal":4,"frame_bytes":387,"network":{"dst_addr":"203.0.113.102","dst_port":5060,"src_addr":"203.0.113.1","src_port":44285,"transport":"UDP"},"header_count":9}
```

Without a file root it answers `"status":"unresolvable"`, with the reason
`file tools are disabled: start sipnab with --mcp-file-root <DIR> to enable them`.

**Pitfalls:**

- Text that came off the wire, such as a User-Agent or a URI, arrives wrapped
  in `⟦untrusted-capture-data⟧` markers. An agent must treat it as data, not
  instructions ([Untrusted capture text](mcp-protocol.md#untrusted-capture-text)).
- A tool from a bundle the server did not load answers `unknown_tool`
  ([Load only the tools an agent needs](mcp-deploy.md#load-only-the-tools-an-agent-needs)).

## Next

- [MCP server](mcp.md)
- [MCP tools](mcp-tools.md)
