# The surface-capability matrix (PAR2)

The JOIN the four inventories exist to feed. PAR1
([`surface-capability-inventory.md`](surface-capability-inventory.md)) lists
every item on each surface separately. This document is the join across them: one
capability per row, and for each of CLI, TUI, REST and MCP the exact spelling
that reaches it, or a recorded reason it is absent. Parity is measured the way
[`surface-parity-definition.md`](surface-parity-definition.md) defines it, and
the anchor is the MCP tool set, because parity here means "everything an agent
can ask, reachable however each other caller would want to ask it."

[`tests/surface_capability_matrix_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/surface_capability_matrix_test.rs) holds this document to the program:
every `present` spelling must be a real item in the PAR1 inventory, every MCP
tool must be claimed by exactly one capability, every REST route and TUI view
must be claimed or declared operational, and every gap is counted so closing one
is a visible, deliberate edit.

## How to read a row

Each capability has one table. The `Detail` cell is one of three things:

- **A spelling** in backticks — the capability is present on that surface, and
  the spelling is the flag, route, view or tool a caller reaches for. It must be
  a real item in the PAR1 inventory.
- **`decision: <reason>`** — the capability is deliberately absent, because it
  fails that surface's own question (a build gate is not interactive, a prose
  explanation is not something a program polls). The reason is the decision.
- **`gap: <reason>`** — the capability passes that surface's question but is not
  built there yet. This is a real hole, named so PAR3 (REST), PAR4 (TUI) or
  PAR5 (CLI) can close it. MCP is never a gap here, because MCP is the anchor.

## Operational routes and views (not capabilities)

These carry no user capability. They exist so the machinery runs, and they are
declared here so the matrix accounts for every inventory item without pretending
these are features.

### Operational REST routes

- `/health` — liveness for a load balancer, returns `ok`.
- `/metrics` — the Prometheus scrape, counters about sipnab itself.
- `/v1/persistence` — the persistence control plane, an operational toggle
  rather than a capture capability, and it has no agent-facing tool.

### Operational TUI views

- `Help` — the keybinding reference, reachable with `?`.

## Capabilities

### List dialogs

Which dialogs are in the store, filtered and paged?

| Surface | Detail |
|---|---|
| CLI | `--json-dialogs` with `--filter` |
| TUI | `CallList` |
| REST | `/v1/dialogs` |
| MCP | `list_dialogs` |

### Read one dialog

Show me one whole dialog with its SIP messages.

| Surface | Detail |
|---|---|
| CLI | `--json-dialogs` |
| TUI | `CombinedDetail` |
| REST | `/v1/dialogs/{call_id}` |
| MCP | `get_dialog` |

### Read one SIP message

Re-read one SIP message in full, by its index in the dialog.

| Surface | Detail |
|---|---|
| CLI | `--json` |
| TUI | `RawMessage` |
| REST | `/v1/dialogs/{call_id}` |
| MCP | `get_message` |

### Per-call structured report

The structured per-call report — timing, parties, RTP quality, diagnosis.

| Surface | Detail |
|---|---|
| CLI | `--call-report` |
| TUI | `CallFlow` and `CallTimeline` |
| REST | `/v1/dialogs/{call_id}/report` |
| MCP | `get_dialog_report` |

### Call-flow ladder

Draw the SIP call-flow ladder for this Call-ID.

| Surface | Detail |
|---|---|
| CLI | `--call-report` with `--markdown` |
| TUI | `CallFlow` |
| REST | decision: a rendered ladder is a drawing for eyes, and a program integrates the structured flow at `/v1/dialogs/{call_id}` instead |
| MCP | `render_ladder` |

### SDP offer/answer timeline

What were the SDP offer and answer exchanges, in order?

| Surface | Detail |
|---|---|
| CLI | `--json-dialogs` |
| TUI | `SdpTimeline` |
| REST | `/v1/dialogs/{call_id}` |
| MCP | `get_sdp_timeline` |

### B2BUA call tree

Show me every leg of this call as a tree across the B2BUA, SBC and PBX hops.

| Surface | Detail |
|---|---|
| CLI | `--call-tree` |
| TUI | `CallFlow` |
| REST | `/v1/dialogs/{call_id}/tree` |
| MCP | `get_call_tree` |

### Correlate legs

What are the other legs of this call, and by which strategy was each matched?

| Surface | Detail |
|---|---|
| CLI | `--correlate` |
| TUI | `CallFlow` |
| REST | `/v1/dialogs/{call_id}/correlated` |
| MCP | `find_correlated` |

### Search message bodies

Find every SIP message whose full text contains this substring.

| Surface | Detail |
|---|---|
| CLI | `--match` |
| TUI | `CallList` |
| REST | `/v1/dialogs` with a `payload =~` DSL `filter` |
| MCP | `search_messages` |

### Search by time window

Which dialogs fall in this wall-clock window?

| Surface | Detail |
|---|---|
| CLI | `--since`/`--until` (half-open `[since, until)`, the `after`/`before` window under other names because `-A/--after` is taken), and the filter DSL's `time` field |
| TUI | the `CallList` filter dialog's `After`/`Before` time bounds, applied as a half-open `[after, before)` window through the shared `cursor::in_time_window` |
| REST | `/v1/dialogs` with `after`/`before` |
| MCP | `search_by_time` |

### Call-volume histogram

What is the call volume over time, in fixed-width buckets?

| Surface | Detail |
|---|---|
| CLI | `--timeline` |
| TUI | `CallVolume` |
| REST | `/v1/timeline` |
| MCP | `timeline` |

### Group-by counts

Count dialogs grouped by one field — state, response code, source IP, codec.

| Surface | Detail |
|---|---|
| CLI | `--count-by` |
| TUI | `Statistics` |
| REST | `/v1/aggregate` |
| MCP | `aggregate_dialogs` |

### Carrier metrics by group

Per group, the carrier metrics — ASR, NER, ACD, PDD percentiles, MOS, retransmit rate.

| Surface | Detail |
|---|---|
| CLI | `--rates-by` |
| TUI | `CarrierMetrics` |
| REST | `/v1/dialogs/rates` |
| MCP | `group_dialogs` |

### Compare two dialogs

Put two calls side by side and list what differs.

| Surface | Detail |
|---|---|
| CLI | `--compare-dialogs` |
| TUI | `CompareDialogs` |
| REST | `/v1/dialogs/compare` |
| MCP | `compare_dialogs` |

### Diagnostic problem filter

Show me the calls matching diagnostic aliases — problems, one-way, late-media.

| Surface | Detail |
|---|---|
| CLI | `--filter` |
| TUI | `QualityDashboard` |
| REST | `/v1/dialogs` with a DSL `filter` (aliases like `problems`) |
| MCP | `find_problems` |

### RFC conformance findings

What SIP RFC-conformance defects does this call or message trip?

| Surface | Detail |
|---|---|
| CLI | `--lint` with `--lint-fail-on` |
| TUI | `Conformance` |
| REST | `/v1/dialogs/{call_id}/lint` |
| MCP | `lint_dialog` and `validate_message` |

### Tail changes since a cursor

Which dialogs changed since I last polled?

| Surface | Detail |
|---|---|
| CLI | decision: cursor-resume polling is a machine pattern, and the CLI streams live with `--json-dialogs` instead of resuming from a cursor |
| TUI | `CallList` |
| REST | `/v1/dialogs/tail` |
| MCP | `tail_dialogs` |

### Orphaned media reconciliation

For each RTP stream with no dialog, why is it unexplained?

| Surface | Detail |
|---|---|
| CLI | `--analyze` |
| TUI | `StreamList` |
| REST | `/v1/streams` |
| MCP | `reconcile_orphans` |

### Per-stream RTP quality

Each RTP stream's quality — codec, MOS, jitter, loss, packets, SSRC.

| Surface | Detail |
|---|---|
| CLI | `--report` |
| TUI | `StreamList`, `StreamDetail`, `QualityDashboard` and `StreamLossMap` |
| REST | `/v1/streams` |
| MCP | `rtp_stats` |

### Media diagnostics

The media facts beyond raw quality — DSCP, jitter grounding, silence, RTCP.

| Surface | Detail |
|---|---|
| CLI | `--report` |
| TUI | `StreamDetail` |
| REST | `/v1/streams/{id}` |
| MCP | `media_diagnostics` |

### Codec negotiation

What codecs were offered against answered, and do they intersect?

| Surface | Detail |
|---|---|
| CLI | `--call-report` |
| TUI | `CallFlow` |
| REST | `/v1/dialogs/{call_id}/report` |
| MCP | `check_codec_negotiation` |

### Registration diagnosis

Is this phone online — did it register, get rejected, loop on auth?

| Surface | Detail |
|---|---|
| CLI | `--call-report` |
| TUI | `CallFlow` |
| REST | `/v1/dialogs/{call_id}/report` |
| MCP | `diagnose_registration` |

### Top talkers

Who are the busiest participants, largest first?

| Surface | Detail |
|---|---|
| CLI | `--talkers` |
| TUI | `Talkers` |
| REST | `/v1/talkers` |
| MCP | `top_talkers` |

### Per-endpoint rollup

Everything one endpoint did — counts, INVITE outcomes, REGISTER state, streams.

| Surface | Detail |
|---|---|
| CLI | `--endpoint-ip`, `--endpoint-user` |
| TUI | `EndpointRollup` |
| REST | `/v1/endpoints` |
| MCP | `describe_endpoint` |

### Export decoded audio

Give me this call's decoded RTP audio as a file.

| Surface | Detail |
|---|---|
| CLI | `--export-audio` |
| TUI | `StreamDetail` |
| REST | `/v1/dialogs/{call_id}/audio` |
| MCP | `export_audio` |

### Relay statistics

What counters does the live relay keep — global, per-call, and the names it knows?

| Surface | Detail |
|---|---|
| CLI | `--relay-stats`, `--relay-stats-call` and `--relay-stats-list` |
| TUI | `RelayStats` |
| REST | `/v1/relay/stats`, `/v1/relay/stats/call/{call_id}` and `/v1/relay/stats/names` |
| MCP | `relay_stats` |

### Relay against capture

How does the relay's per-call RTP count compare to what sipnab measured?

| Surface | Detail |
|---|---|
| CLI | `--relay-compare` |
| TUI | `RelayStats` |
| REST | `/v1/relay/compare/{call_id}` |
| MCP | `relay_compare` |

### Poll relay statistics on an interval

Keep asking the relay for its counters, every N seconds.

| Surface | Detail |
|---|---|
| CLI | `--relay-stats-interval` |
| TUI | `RelayStats` |
| REST | decision: a poll is a standing instruction to transmit, and a REST caller who starts one does not own the host or see that it keeps transmitting after disconnect |
| MCP | decision: as with REST, the caller who starts a timer is not the operator, and every other agent tool answers from bytes already held rather than installing a standing transmit |

### Read the latest polled relay reading

What did this run's own poll of the relay's counters last obtain, and how old is it?

| Surface | Detail |
|---|---|
| CLI | `--relay-stats-interval` |
| TUI | `RelayStats` |
| REST | `/v1/relay/stats/polled` |
| MCP | `relay_stats_polled` |

### Relay holdings

What Call-IDs is the live relay holding right now, and is each party's media reaching it?

| Surface | Detail |
|---|---|
| CLI | `--relay-holdings`, `--relay-sessions` and `--relay-sessions-call` |
| TUI | `RelayStats` (`H` opens the sessions list) |
| REST | `/v1/relay/holdings`, `/v1/relay/holdings/{call_id}` and `/v1/relay/sessions` |
| MCP | `query_relay` (with `sessions` for the sessions snapshot) |

### Decode a relay control message

Follow a frame pointer to one captured relay control message and its provenance.

| Surface | Detail |
|---|---|
| CLI | decision: the input is a machine-emitted frame pointer, and the CLI already surfaces relay control messages inline, so there is nothing for an operator to type |
| TUI | decision: the TUI shows control messages in its message views, and a frame-pointer step is a machine artifact a person never types |
| REST | decision: no REST response emits frame pointers, so a REST client has nothing to decode |
| MCP | `decode_ng` |

### Capture status

What is this server attached to, how much does it hold, is the source exhausted?

| Surface | Detail |
|---|---|
| CLI | `--report` |
| TUI | `Statistics` |
| REST | `/v1/stats` |
| MCP | `capture_status` |

### Capture health

Is the capture path losing packets — kernel drops, invalid timestamps, undecodable frames?

| Surface | Detail |
|---|---|
| CLI | `--analyze` |
| TUI | `CaptureHealth` |
| REST | `/v1/stats` |
| MCP | `capture_health` |

### HEP senders

Who is feeding this collector's HEP listener, who went silent, and who is it turning away?

| Surface | Detail |
|---|---|
| CLI | `--hep-senders` |
| TUI | `HepSenders` |
| REST | `/v1/hep/senders` |
| MCP | `hep_senders` |

### Topology-hiding mappings

Which OpenSIPS topology-hiding mappings does sipnab hold, and why did one call not join?

| Surface | Detail |
|---|---|
| CLI | `--th-mappings` |
| TUI | gap: the statistics view shows the mapping counts, and no view lists the mappings themselves |
| REST | `/v1/th-mappings` |
| MCP | `th_mappings` |

### Runtime cost

What is sipnab costing the host — its memory, threads, CPU, load-bearing share?

| Surface | Detail |
|---|---|
| CLI | decision: a process's own footprint is a running-server poll, and a batch run exposes none of it while `ps` and `time` answer it |
| TUI | decision: memory and descriptor impact is machine-to-machine monitoring read in a process monitor, not the live capture terminal |
| REST | `/v1/runtime` |
| MCP | `runtime_stats` |

### Whole-capture report

The whole-capture problem report — findings, orphaned media, what retention
shed — in sipnab's own JSON and [RFC 7951](https://www.rfc-editor.org/rfc/rfc7951.html)-encoded against the YANG module
`sipnab-diagnosis`.

| Surface | Detail |
|---|---|
| CLI | `--analyze`, `--json-analyze` and `--yang-analyze` (not --report, which is the per-dialog table) |
| TUI | gap: no TUI view renders the capture analysis — `Statistics` shows totals, dialog states and methods, and no findings (PAR4). The RFC 7951 encoding itself is a decision, not part of the gap: a schema-typed machine encoding is a detail a person at a terminal never reads |
| REST | `/v1/report`, with `format=yang-json` for RFC 7951 |
| MCP | `get_capture_report`, with `format` `json`, `yang-json`, `markdown` or `text` |

### Open or replace the capture

Load a different capture file, replacing what I am looking at now.

| Surface | Detail |
|---|---|
| CLI | `--input` |
| TUI | `CallList` |
| REST | decision: swapping the loaded capture is a destructive control that voids every other client's cursors, and REST here is read-only query over one capture |
| MCP | `open_capture` |

### List captures in the sandbox

Which capture files are in the agent sandbox directory?

| Surface | Detail |
|---|---|
| CLI | decision: the sandbox is an agent affordance, and a CLI user has a shell and passes paths directly |
| TUI | `CallList` |
| REST | decision: REST cannot open a different capture, so a file listing is inert to a REST client |
| MCP | `list_captures` |

### Find a Call-ID across files

Which of these rotated files holds Call-ID X, without disturbing what is loaded?

| Surface | Detail |
|---|---|
| CLI | `--find-in-files` |
| TUI | decision: a cross-file content sweep is a batch affordance, and a human opens one file and searches within it |
| REST | decision: the do-not-touch-the-loaded-capture guarantee is an agent-cursor concern, and REST has no file-root surface |
| MCP | `find_in_captures`, polled with `find_in_captures_status` and stopped with `cancel_find_in_captures` |

### Compare two captures

Is today's capture worse than yesterday's, and in which bucket?

| Surface | Detail |
|---|---|
| CLI | `--compare-captures` |
| TUI | decision: a whole-file cross-capture trend is a batch artifact, not an interactive terminal affordance |
| REST | `/v1/captures/compare` |
| MCP | `compare_captures` |

### Export capture to pcap

Write the SIP I am holding to a pcap before the process exits.

| Surface | Detail |
|---|---|
| CLI | `--output` |
| CLI | `--save-calls` |
| TUI | `CallList` |
| REST | decision: writing a server-side pcap file is a side-effecting control action, not a queryable fact, and REST here is read-only |
| MCP | `export_capture` |

### Export vCon

Hand me these dialogs as vCon conversation containers.

| Surface | Detail |
|---|---|
| CLI | `--export-vcon` |
| TUI | decision: a structured interchange container is a machine handoff, and the save dialog deliberately offers pcap and text formats, not vCon |
| REST | `/v1/dialogs/{call_id}/vcon` |
| MCP | `export_vcon` |

### Validate vCon

Does this vCon container pass sipnab's vendored schema?

| Surface | Detail |
|---|---|
| CLI | `--vcon-validate` |
| TUI | decision: validating JSON against a schema is a CI concern, and a human at a terminal would not reach for a conformance screen |
| REST | `/v1/vcon/validate` (POST) |
| MCP | `validate_vcon` |

### Analyze a stored vCon

What does this stored vCon container say about its calls?

| Surface | Detail |
|---|---|
| CLI | `--input` with a container, then `--analyze`, `--json-dialogs` or any report flag |
| TUI | `CallList` and `CallFlow`, once `--input` or the file browser reads a container; `RawMessage` marks each message `origin=vcon` |
| REST | `/v1/vcon/analyze` (POST) |
| MCP | `analyze_vcon` |

### Fetch a stored vCon

What does the operator's vCon store hold under this uuid?

| Surface | Detail |
|---|---|
| CLI | `--vcon-fetch`, which writes each container to a file |
| TUI | decision: fetching connects to a store, and the TUI reads the capture it was given; a person at a terminal runs `--vcon-fetch` and opens the file |
| REST | `/v1/vcon/fetch/{uuid}`, behind `--api-allow-vcon-fetch` |
| MCP | `fetch_vcon`, behind `--mcp-allow-vcon-fetch` |

### Report a directory of stored vCons

Which containers in this directory were read and which were skipped, and why, what did each hold, and what do they add up to?

| Surface | Detail |
|---|---|
| CLI | `--input` with a directory of containers, then `--report` |
| TUI | decision: the call list shows the calls read from the containers, and which files were read or skipped is an end-of-run summary, which `--report` prints |
| REST | gap: no route reads a directory of `--api-file-root` and answers the report yet |
| MCP | `vcon_directory_report` |

### vCon spool status

How many containers are waiting, delivered and refused in the export spool, and what did the store answer for each refusal?

| Surface | Detail |
|---|---|
| CLI | `--vcon-spool-status` |
| TUI | decision: the spool is the queue a separate forwarder process drains, and the TUI shows the capture it is reading, not another process's files; a person at a terminal runs `--vcon-spool-status` |
| REST | `/v1/vcon/spool` |
| MCP | `vcon_spool_status` |

### Hear a call in progress

Which calls are in progress that I may listen to, tell me when a new one starts, and send me its audio as it is captured.

| Surface | Detail |
|---|---|
| CLI | decision: a stream to a program is a network consumer's need; the CLI writes a call's audio after the call, inside a vCon or with `audio = "url"` |
| TUI | decision: the TUI shows the capture to the person at the terminal, who hears a call with its playback, not a stream for another program |
| REST | `/v1/calls/live`, `/v1/calls/live/events` and `/v1/calls/{call_id}/audio` |
| MCP | decision: MCP answers requests and has no stream to carry audio as it arrives; an agent reads it from the REST WebSocket with an `audio` token |

### SIPREC metadata

Who was recorded on this call, in what mode, and which stream carries whom?

| Surface | Detail |
|---|---|
| CLI | `--call-report` |
| TUI | `CallFlow` |
| REST | `/v1/dialogs/{call_id}/report` |
| MCP | `siprec_metadata` |

### Start TLS capture

Attach kernel uprobes to this host's TLS libraries and read SIP plaintext.

| Surface | Detail |
|---|---|
| CLI | `--uprobe-tls` |
| TUI | decision: installing privileged kernel probes on the host is a launch-time operator decision, not an interactive affordance |
| REST | decision: starting a live writer is a control mutation that would race sipnab's single-writer stores, and REST here is read-only |
| MCP | `start_tls_capture` |

### List TLS libraries

Which TLS libraries is this host mapping, and could sipnab probe them?

| Surface | Detail |
|---|---|
| CLI | `--uprobe-list` |
| TUI | decision: a pre-capture host probe is something you run before deciding to capture, not from a TUI bound to a loaded capture |
| REST | decision: a host-inventory pre-flight for a control action REST cannot invoke has no REST home |
| MCP | `list_tls_libraries` |

### Server capabilities

What did this build compile in, and what did the operator turn on?

| Surface | Detail |
|---|---|
| CLI | decision: `--version` carries the human-readable feature list, and the runtime opt-ins are flags the operator set themselves |
| TUI | decision: the `Help` view's version line shows the feature list, and the structured opt-in contract is machine-only |
| REST | `/v1/capabilities` |
| MCP | `server_capabilities` |

### Fleet inventory

Which build, binary and configuration is this process running, as one record a fleet controller compares across instances?

| Surface | Detail |
|---|---|
| CLI | decision: `sipnab fleet inventory` reads this record from each instance's REST API, and an instance has no reason to print its own when `--version` names its build |
| TUI | decision: a fleet controller is a program that polls many instances, not a human at one instance's screen |
| REST | `/v1/inventory` |
| MCP | `fleet_inventory` |

### Fleet traffic and alerts

How is the whole fleet's traffic doing, from the rollups every member sends its fleet center, and which alert rules fire now?

| Surface | Detail |
|---|---|
| CLI | decision: the subcommands `sipnab fleet traffic` and `sipnab fleet alerts` ask the center; a capture run's flags have nothing to add, because the answer is the center's, not this process's |
| TUI | decision: the TUI is bound to one instance's capture, and the fleet's answer lives at the center |
| REST | decision: the routes are the fleet center's `GET /v1/fleet/traffic` and `GET /v1/fleet/alerts`, served by `sipnab fleet serve`, not this process's API |
| MCP | `fleet_traffic` and `fleet_alerts` |

### Fleet correlation

Which other members hold legs of this call, and by which identifier were they joined?

| Surface | Detail |
|---|---|
| CLI | decision: the subcommand `sipnab fleet correlated` asks the center; a capture run's `--correlate` answers for its own capture |
| TUI | decision: the TUI is bound to one instance's capture, and the fleet's answer lives at the center |
| REST | decision: the route is the fleet center's `GET /v1/fleet/correlated`, served by `sipnab fleet serve`, not this process's API |
| MCP | decision: deferred; the server bundle's description bytes are at their cap, and a tool would need another's text shortened first |

### Fleet drill-down

Which member still holds this call, and what does it say about it?

| Surface | Detail |
|---|---|
| CLI | decision: the subcommand `sipnab fleet dialogs` asks the center; a capture run answers for its own capture through `--filter` |
| TUI | decision: the TUI is bound to one instance's capture, and the fleet's answer lives at the center |
| REST | `/v1/fleet/drill` on each member, to a `fleet-drill` token only; the center's `GET /v1/fleet/dialogs`, served by `sipnab fleet serve`, with `GET /v1/fleet/asks` and `POST /v1/fleet/answers` for a member it cannot reach |
| MCP | decision: deferred; the server bundle's description bytes are at their cap, and a tool would need another's text shortened first |

### Remote lifecycle stop

Stop this process, or remove the uprobes, from a caller with no OS signal.

| Surface | Detail |
|---|---|
| CLI | decision: a CLI run ends on Ctrl-C or an exhausted source, and process lifecycle is the invocation's own concern |
| TUI | decision: the human quits with `q`, and that is the stop, not a distinct capability |
| REST | decision: remote process control is a privileged operational action, not a queryable fact a polling integrator would want |
| MCP | `stop_tls_capture` and `shutdown_server` |

### Evidence bytes behind a pointer

Do the raw bytes behind this pointer still match the digest recorded when the claim was made?

| Surface | Detail |
|---|---|
| CLI | decision: the raw-print path already shows bytes, and the digest re-check exists to let an agent audit its own text answers |
| TUI | `RawMessage` |
| REST | decision: frames are not retained live, so there is nothing for a REST client to resolve a pointer against |
| MCP | `decode_evidence` and `show_evidence` |

### Evidence package bundle

Give me one shareable bundle to attach to a carrier ticket.

| Surface | Detail |
|---|---|
| CLI | decision: the pieces exist as pcap write and report, but a bundled directory with a manifest is a handoff convenience, not a capture flag |
| TUI | decision: the save dialog exports each piece individually, and a single-key bundle is an agent handoff shape |
| REST | decision: the report and vCon already expose the analyzable data, and writing a package directory is a side-effecting file operation |
| MCP | `build_evidence_package` |

### Save an agent finding

Record my one-line conclusion about this capture to the log.

| Surface | Detail |
|---|---|
| CLI | decision: this is an agent's private conclusion log, gated by its own opt-in, and reaches no store or later answer |
| TUI | decision: the action trail logs a human's keystrokes and exports, not a free-text conclusion a person writes outside the tool |
| REST | decision: the only REST writes are enforcement and persistence, and a findings-write is an agent memory affordance |
| MCP | `save_findings` |

### Detector security findings

What did the armed detectors — scanner, fraud, digest, reg-flood — record recently?

| Surface | Detail |
|---|---|
| CLI | `--alert-json` |
| TUI | `SecurityFindings` |
| REST | `/v1/security/findings` |
| MCP | `security_findings` |

### Explain and triage

Explain a code, a rule or an attribution in words, and triage where the fault lies.

| Surface | Detail |
|---|---|
| CLI | decision: a prose explanation is agent reasoning, and a script uses the structured facts and alias filters instead |
| TUI | decision: a human reads the split from the flow and quality views, and reason phrases already appear there, so no prose-verdict panel is needed |
| REST | decision: a classification narrative is not a poll-or-integrate resource, and integrators consume the underlying facts |
| MCP | `triage_call`, `explain_attribution`, `explain_response_code` and `explain_rule` |

### Generate a SIPp repro

Build a SIPp scenario that replays this call to test a hypothesis.

| Surface | Detail |
|---|---|
| CLI | decision: no SIPp-export flag exists, and the pin-and-vary hypothesis encoding is agent reasoning over the plain replay |
| TUI | `CallFlow` |
| REST | decision: producing a test artifact is not a poll-or-integrate operation |
| MCP | `generate_repro` |

### Generate a fail2ban rule

Turn one recorded finding into a fail2ban filter and jail.

| Surface | Detail |
|---|---|
| CLI | `--fail2ban` |
| TUI | decision: generating a ban stanza is not an interactive capture-review action, and enforcement is the peer's job |
| REST | decision: the automation path is the evidence feed into the enforcement peer, and there is no findings route to key a stanza off |
| MCP | `generate_fail2ban_rule` |

### Generate a Wireshark filter

Give me a Wireshark or tshark display filter selecting this call and its RTP.

| Surface | Detail |
|---|---|
| CLI | `--tshark-filter` |
| TUI | decision: the TUI produces no display filter, and a human uses the CLI or copies the Call-ID |
| REST | decision: a filter string is a templating convenience, and the report already carries the Call-ID and SSRCs a client can template |
| MCP | `generate_wireshark_filter` |

### Validate a filter expression

Does this filter expression parse, and how many dialogs does it select?

| Surface | Detail |
|---|---|
| CLI | decision: `--filter` compiles and rejects the same expression, and the count-only dry run is an agent's cheap-iterate affordance |
| TUI | `CallList` |
| REST | `/v1/filters/validate` |
| MCP | `validate_filter` |

### List the named filters

Which named filters did the operator define, and what does each one say?

| Surface | Detail |
|---|---|
| CLI | decision: the operator wrote the table in the file passed with `--config`, and reads it there |
| TUI | `CallList` |
| REST | `/v1/filters` |
| MCP | `list_named_filters` |

### Evaluate expectations

Judge this capture against a rule suite and return a build exit code.

| Surface | Detail |
|---|---|
| CLI | `--expect` |
| TUI | decision: a build gate is not interactive |
| REST | decision: CI gates run through CLI exit codes, and a monitoring poll uses the stats route with its own thresholds |
| MCP | `evaluate_expectations` |

### Await a condition

Block until a filter matches, so I do not poll in a loop.

| Surface | Detail |
|---|---|
| CLI | decision: a script tails the live stream, and the per-poll cost this removes is a model-call cost specific to agents |
| TUI | decision: watching the live-updating `CallList` is the wait, because the TUI is inherently live |
| REST | decision: interval-polling `/v1/dialogs` is idiomatic and cheap for a program, with no model-call cost to eliminate |
| MCP | `await_condition` |

### TFPS observe

Is the enforcement peer condemning sources, and what has it dropped?

| Surface | Detail |
|---|---|
| CLI | decision: the enforcement peer's own control tool is the authoritative status path, and sipnab is a passive observer that proxies it |
| TUI | `TfpsObserve` |
| REST | `/v1/tfps/status`, `/v1/tfps/banned` and `/v1/tfps/dropped` |
| MCP | `tfps_status`, `tfps_banned` and `tfps_dropped` |

### TFPS relay actions

Relay an operator's decision to condemn or release a source, and read the verdict labels.

| Surface | Detail |
|---|---|
| CLI | decision: banning and releasing are done through the peer's own control tool directly, and sipnab is passive |
| TUI | decision: a ban button would put an action verb on a passive observer surface, and enforcement stays in the peer |
| REST | `/v1/tfps/ban`, `/v1/tfps/unban` and `/v1/tfps/labels` |
| MCP | `tfps_ban`, `tfps_unban` and `tfps_labels` |

### Back out sipnab's actions

See what sipnab did to another system, and undo it: one action by id, or every ban it still holds.

| Surface | Detail |
|---|---|
| CLI | `--revert-actions` backs out, `--journal-show` lists what sipnab holds; both work with actions switched off |
| TUI | decision: an undo button would put an action verb on a passive observer surface, and the CLI works with actions switched off, which is when undoing matters |
| REST | `/v1/actions/revert` |
| MCP | `actions_revert` |

### Diff two SIP messages

Put two SIP messages side by side and highlight what differs.

| Surface | Detail |
|---|---|
| CLI | decision: a byte diff of two messages is a visual affordance, and a script diffs the two raw payloads itself |
| TUI | `MessageDiff` |
| REST | decision: a client composes two message fetches and diffs them, with no diff resource to poll |
| MCP | decision: an agent composes two message reads and reasons over the difference, with no dedicated diff tool |

### Operator notes on frames

Put my note on this message into the capture I hand over, where Wireshark shows it.

| Surface | Detail |
|---|---|
| CLI | `--write-annotated` with `--notes` |
| TUI | `CallFlow` and `RawMessage`, key C |
| REST | decision: writing a server-side capture is a side-effecting control action REST here does not take, and a network-writable store of free-text notes read beside the analysis is the store section 2 of deferred-and-declined.md declined to build |
| MCP | decision: an agent may not read an operator's note, which would turn a person's conclusion into evidence it cites, and may not write text into a file that leaves the box; the findings log stays its only write |

### Edit the capture BPF filter

Narrow the live capture with a BPF expression, interactively.

| Surface | Detail |
|---|---|
| CLI | `--bpf-file` |
| TUI | `BpfFilter` |
| REST | decision: changing the capture filter re-scopes what every client sees, a control mutation the read-only REST surface does not expose |
| MCP | decision: re-scoping the live capture is an operator control, not an agent query over what is already captured |
