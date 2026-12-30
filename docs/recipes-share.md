# Recipes for sharing evidence

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use these recipes when somebody else must see what you found: a report for a
ticket, a smaller capture for a vendor, or a call for an archive.

A capture holds names, numbers and often audio. Check what is in a file before
it leaves your hands.

## Generate a call report (text / Markdown / JSON)

**Problem:** A support ticket needs full call details attached.

With `-N`, sipnab prints each captured SIP message, and then the report.

- `--no-cli-print` leaves the messages out. From 0.6.4 on, `--call-report` prints the report alone, and needs `--no-cli-print` only beside `--json` or `-T`.
- `--call-report` implies `-N`, so the TUI never starts. The commands below keep `-N` anyway. `--report` does not imply it, so a `--report` run needs `-N`.

Markdown, to paste into a ticket or a markdown editor:

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --markdown --no-cli-print > ticket.md
```

Plain text, the default report format:

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --no-cli-print > ticket.txt
```

JSON, for a tool on the other end:

```bash
sipnab -N -I capture.pcap --call-report 'abc123@host' --json --no-cli-print > ticket.json
```

The report covers:

- SIP message timeline,
- SDP offers/answers,
- RTP stream stats per direction,
- computed timing (PDD, setup time, retransmits),
- the diagnosis engine's findings.

For a picture of the call in the ticket, draw its ladder as a Mermaid diagram.
`--markdown` puts it in a block that a Markdown viewer draws:

```bash
sipnab -N -I capture.pcap --export-mermaid 'abc123@host' --markdown >> ticket.md
```

[One call's ladder as a Mermaid diagram](cli-examples.md#one-calls-ladder-as-a-mermaid-diagram)
shows one, and how to write a file for every call.

**Tip:** combine with the filter from [Find every failed call, grouped by response code](recipes-calls.md#find-every-failed-call-grouped-by-response-code).
That bulk-generates reports for every failed call.
`--json-dialogs` prints one line per call, so each `call_id` appears once:

- Create the reports directory:

  ```bash
  mkdir -p /tmp/reports
  ```

- Generate one report per failed call:

  ```bash
  # Run all of these, in order.
  # First pass: one line per failed call.
  sipnab -N -I capture.pcap --filter "state == 'Failed'" --json-dialogs --no-cli-print --quiet \
    | jq -r '.call_id' \
    | while read cid; do
        # Second pass per call: --no-cli-print so only the report is written.
        sipnab -N -I capture.pcap --call-report "$cid" --markdown --no-cli-print \
          > "/tmp/reports/$(echo "$cid" | tr '/' '_').md"
      done
  ```

## Check a capture against the RFCs

**Problem:** A call works "most of the time". Nothing in the ladder looks wrong, and both vendors say their side is fine.

`--lint` reads the signaling against the RFC sections it must obey: [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) and the RFCs on session timers ([RFC 4028](https://www.rfc-editor.org/rfc/rfc4028.html)), `Session-ID` ([RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html)) and SDP offer/answer. It reports what violates them, citing the section:

```bash
sipnab -N -I capture.pcap --lint
```

Each finding names what sipnab saw and what the RFC requires:

```text
error: SIP-3261-12.1.1-CONTACT-MISSING-IN-2XX [call-id@host] §12.1.1 makes the
UAS add a Contact to the response. It is the remote target for the dialog the
2xx creates, so without it the caller has nowhere to send the ACK and nowhere
to send the BYE. The call answers and then cannot be hung up cleanly.
(RFC 3261 §12.1.1) observed=2xx to INVITE with no Contact header field
expected=Contact: <sip:user@host>
Lint: 4 finding(s) across 3 dialog(s)
```

That is the whole value:

- `observed=` and `expected=` are what you paste into a vendor ticket.
- The `§` reference is what ends the argument.

Use it as a gate in CI, where a violation should fail the build:

```bash
sipnab -N -I regression.pcap --lint --lint-fail-on error
```

**Pitfalls:**

- `--lint-fail-on error` **exits non-zero when it finds something.**
  - That is the point. But it means a shell with `set -e` stops there.
  - Exit 3 is "lint findings at or above the threshold", not a crash.
- `--lint-fail-on warning` is stricter than most real traffic survives. Start at `error`.
- Findings are per dialog.
  - A capture with one broken proxy repeats the same rule many times.
  - `--lint-max-per-rule` caps the noise.

## Verify the exact bytes behind a finding

**Problem:** You are disputing a finding with a vendor. Paraphrasing the packet is not evidence.

Every `--json`, `--report`, REST and MCP result carries a `frame` pointer:

```text
"frame": "capture.pcap#3@86eadc8a324bb487"
```

Hand it straight back to sipnab:

```bash
sipnab --show-frame 'capture.pcap#3@86eadc8a324bb487'
```

```text
VERIFIED  capture.pcap#3@86eadc8a324bb487
348 bytes, frame 3 of capture.pcap
00000030  30 20 34 30 33 20 46 6f  72 62 69 64 64 65 6e 0d  |0 403 Forbidden.|
```

**`VERIFIED` is the word that matters.**

- With the digest, sipnab checks the frame's bytes against it.
  - It **refuses** a capture that has since rotated, truncated or recompressed.
  - It does not answer with whatever now sits at that position.
- Without a digest (the form a human types), sipnab prints the frame and marks it `UNVERIFIED`.
  - It has nothing to check against.

**Pitfalls:**

- Quote the pointer. `#` starts a comment in most shells, and everything after it disappears.
- `UNVERIFIED` is not a warning about that packet.
  - It means you did not give sipnab a way to prove it is the same file.

## Open the same evidence in Wireshark

**Problem:** The argument has moved to a layer sipnab does not decode.
Or the person you are arguing with only trusts Wireshark.

`--tshark-filter` prints a ready-to-run tshark command for this capture and this display filter:

```bash
sipnab -N -I capture.pcap --tshark-filter 'sip.Method == "INVITE"' --no-cli-print
```

```text
tshark -r 'capture.pcap' -Y 'sip.Method == "INVITE"' -V
```

Narrow it to one call, using a Call-ID you already have:

```bash
sipnab -N -I capture.pcap --tshark-filter 'sip.Call-ID == "abc123@host"' --no-cli-print
```

**What to look for:**

- Pair it with [Verify the exact bytes behind a finding](#verify-the-exact-bytes-behind-a-finding).
  - A frame pointer names one frame.
  - A digest proves it is the same file.
  - The tshark command puts that frame in front of somebody who wants to see the whole stack under it.
- The printed command is text.
  - Read it, edit the filter, and run it yourself.
  - sipnab does not run it for you.
- `sipnab -N -I capture.pcap --wireshark` is the same idea for the GUI.
  - It builds a display filter naming every Call-ID in the capture.
  - It prints the filter for you to paste into Wireshark.

**Pitfalls:**

- `--wireshark` only prints text.
  - So it needs neither Wireshark nor a display on the capture host.
  - Open the capture in Wireshark separately, and paste the printed filter.
- A tshark display filter is not sipnab's filter DSL, and not a BPF expression.
  - All three languages appear in this cookbook.
  - None of them accepts the syntax of the other two.

**Runnable example:** [Export the calls of one customer from rotated captures](client-examples.md#export-the-calls-of-one-customer-from-rotated-captures) ends with the `tshark` command for the export.

## Send a carrier the capture with your notes on the frames

**Problem:** You found the message that went wrong.

- The carrier's engineer opens the capture in Wireshark, not in sipnab.
- A remark in an email comes apart from the file it is about.

Take each frame's pointer from `--json`. Write the notes file, one JSON object per line:

```bash
sipnab -N -I capture.pcap --json | jq -c 'select(.status_code == 183) | {frame, note: "the SDP changed here, after the 180"}' > capture.notes.jsonl
```

Then write the annotated copy:

```bash
sipnab -N -I capture.pcap --notes capture.notes.jsonl --write-annotated capture-for-carrier.pcapng
```

- Wireshark shows each note as the packet comment on its frame.
- `tshark -r capture-for-carrier.pcapng -Y frame.comment` lists the annotated frames.
- The copy carries the original frames byte for byte.
- sipnab checks every note against its frame's digest.
  - It refuses, writing nothing, when the capture changed after you took the pointers.

In the TUI, `C` on a message types the note there. A PCAP-NG save writes it.
[Operator notes](keybindings.md#operator-notes) has the keys.

**Pitfalls:**

- The copy carries none of these:
  - decryption secrets,
  - name resolution blocks,
  - the input's own comments.
  - If the carrier needs to decrypt TLS, send the key log on purpose, separately.
- A note is text you typed. sipnab never reads it back.
  - `--json`, the REST API and MCP never show it.
  - Notes are output only. Keep the notes file as the record of what you wrote.
- sipnab refuses a note holding an SDES key, a TLS key-log line or a digest `response=` value.
  - Describe the message that carried the key, and leave the key out.

## Export one customer's calls as a smaller capture

**Problem:** A vendor wants the packets, and the file is 4 GB of everyone's traffic.
Sending all of it is both slow and a disclosure.

Choose the calls with `--filter` and write them with `--save-calls`:

```bash
sipnab -I capture.pcap --filter "from.user == '1001'" --save-calls one-customer.pcapng --no-cli-print
```

- The file holds the SIP messages, the RTP and the RTCP of those calls, and no other packet.
- sipnab reads the capture to its end first, because a filter can ask about the end of a call. Then it reads the capture once more and copies.
- It says on stderr how many packets of each kind it wrote, and how many RTP streams belong to no call.
- An RTCP packet that reports on another call too stays out, and stderr counts those.
- A message sent over TCP or TLS, in fragments, or with another message in one UDP packet, becomes one UDP packet. Its interface in Wireshark is `rebuilt by sipnab`.
- A TLS call that sipnab decrypted is in the file in clear.
- Every other choice of calls works too, such as `--problems` or `--since`.

Before 0.6.4, or for traffic that belongs to no call, `-O` is the way.

- `-O` writes each packet as it arrives, before any call is complete enough to judge.
- So `--filter` does not reach it, and sipnab says so on stderr.
- The same holds for `--problems` and the other options that choose calls. [Save only some of the packets](output-formats.md#save-only-some-of-the-packets) lists them.

Narrow with the positional BPF expression. It runs before sipnab decodes a packet:

```bash
sipnab -N -I capture.pcap -O one-customer.pcap --no-cli-print "host 192.0.2.10"
```

The same as pcapng. That is the format that can also carry decryption secrets:

```bash
sipnab -N -I capture.pcap -O one-customer.pcapng --pcapng --no-cli-print "host 192.0.2.10"
```

BPF is a network-level language. It selects by address, port and protocol, not by SIP user.

For a store of conversations rather than for Wireshark, export vCon containers.
That export is dialog-filtered too:

```bash
sipnab -N -I capture.pcap --export-vcon-when "from.user == '1001'" --export-vcon-dir ./out
```

Or export those dialogs with the identifiers taken out.
`--redact` rewrites exported containers only. There is no redacted pcap, and `-O` with `--redact` and no vCon export stops with exit 2:

```bash
sipnab -N -I capture.pcap --export-vcon-when "from.user == '1001'" --export-vcon-dir ./out --redact
```

`-N` still prints each message with its real values, and the first line on standard error says so. Add `--no-cli-print` to turn that text off.

**What to look for:**

- Read the output back before you send it.
  - A file that reconstructs the same dialogs is one the far end can work with.
  - One that does not means the filter cut a leg off the call.
- `--pcapng` is worth the extra bytes when the capture carried decryption secrets.
  - pcapng is the format that can carry them ([Export encrypted packets for Wireshark](recipes-tls.md#export-encrypted-packets-for-wireshark)).

**Pitfalls:**

- The vCon filter selects **dialogs**.
  - A call whose INVITE is not in the capture is still a dialog, and a filter on `from.user` or `to.user` still finds it.
  - Its container holds only the messages the capture has.
- sipnab refuses to write its output over its input.
  - Name a different path. Use a different directory if you are working in place.

**Runnable example:** [Export the calls of one customer from rotated captures](client-examples.md#export-the-calls-of-one-customer-from-rotated-captures):

- builds the BPF expression from the customer's calls,
- reads the export back,
- removes it when another customer's call shares an address.

## Record which invocation produced a report

**Problem:** A report from three weeks ago says the capture was clean.
Nobody can say which file, which filter or which port range produced it.

`--run-provenance-file` appends one JSON line per run, at startup.

- It writes before the config takes effect.
- It writes before sipnab opens any capture device.
- sipnab reads the config file first. So `capture.node` is the node `--node-name` or `[capture] node_name` sets:

```bash
sipnab -N -I capture.pcap --node-name capture-01 --run-provenance-file runs.jsonl --report --no-cli-print
```

Under systemd, point it somewhere durable: `--run-provenance-file /var/log/sipnab/runs.jsonl`.
Then every restart appends rather than replaces.

```text
{"argv":["sipnab","-N","-I","capture.pcap","--node-name","capture-01","--run-provenance-file","runs.jsonl","--report","--no-cli-print"],"capture":{"dialog_generation":0,"instance":"7cc8d18dfa996e6d2ffa9-1","node":"capture-01","stream_generation":0},"cwd":"/tmp/captures","features":["native","tui","audio","tls","hep","api","mcp","mcp-http","metrics","plugins","vcon","opus","archive","g729"],"pid":511117,"record":"run","seq":1,"started":"2026-10-18T15:34:02.299482671+00:00","ts":"2026-10-18T15:34:02.299567485+00:00","uid":1000,"user":"operator","version":"0.5.225 (e7f9d549-dirty) features: native,tui,audio,tls,hep,api,mcp,mcp-http,metrics,plugins,vcon,opus,archive,g729"}
```

`uid` and `user` name the account that ran sipnab. This sample shows a placeholder account name.

sipnab records a secret given on the command line as `[redacted]`. That covers:

- the value of `--api-key`, `--api-signing-key`, `--archive-password`, `--hep-auth`, `--mcp-signing-key`, `--mcp-token`, `--metrics-auth` and `--vcon-forward-auth`,
  - whether the value follows the flag after a space or after `=`;
- the user name and password in a URL such as `--vcon-forward-url https://user:pass@store.example.com/`.

**What to look for:**

- `capture.instance` is the identifier every MCP and REST answer about the loaded capture carries, in `capture_identity.instance`.
  - [MCP across an estate](mcp-estate.md#check-what-federation-cannot-prove) and [the REST reference](api-routes-counts.md#which-capture-these-counts-came-from) list the few answers that do not carry it.
  - So it joins an artifact back to the command that made it.
- `features` is the build, not the flags.
  - A report can miss a section because the binary lacked the Cargo feature.
  - That report reads identically to a clean one.
  - This line is where that difference shows up.

**Pitfalls:**

- **A record sipnab cannot write stops the run.**
  - A best-effort line's absence would mean either "not enabled" or "the disk was full".
  - Nobody could tell which.
  - Stopping costs nothing, because sipnab has read no packet yet.
- sipnab opens the file for append, and never truncates it.
  - It creates it mode 0600.
  - argv holds capture paths, and a path holds a customer's name.

## Analyze a pcap without installing anything

**Problem:** You don't want to install anything. The pcap is on your laptop. You want to look at it.

Open <https://sipnab.com/analyze/> in any modern browser. Drag-and-drop a pcap or `.pcapng` file.
Everything runs locally via WebAssembly. The pcap never leaves your machine.

The analyze page supports these files:

- `.pcap`, `.pcapng`, `.cap` (pcap format),
- their gzip-compressed variants (`.pcap.gz`, `.pcapng.gz`).
  - The page decompresses these transparently, with a notice.

It gives you the same tools as the native TUI:

- call list,
- ladder diagram,
- RTP stream view,
- search,
- filter DSL.

Keyboard shortcuts match the TUI (`?` opens the help popup).

**Pitfalls:**

- WASM has no network access. Live capture is native-only.
- Very large pcaps (>200 MB) may strain browser memory. Use the native `sipnab -N` for those.

## Export one call to a conversation archive as a vCon

`--export-vcon` writes one observed dialog as a vCon container.

- vCon is the IETF interchange format.
- A conversation archive, a compliance store or an agent-facing pipeline already reads it.
- Handing one of those a pcap makes the decoding their problem. Handing them a vCon does not.

```sh
sipnab -N -I capture.pcap --export-vcon '1-1966@10.0.2.20' --vcon-out call.vcon
```

Straight into a conserver, without a file in between:

```sh
sipnab -N -I capture.pcap --export-vcon '1-1966@10.0.2.20'   | curl -fsS -X POST "$CONSERVER/vcon"       -H 'Content-Type: application/json'       -H "Authorization: Bearer $CONSERVER_TOKEN" --data-binary @-
```

Read the caveat before you trust the contents.
The analysis `body` is the JSON object itself. So `jq` indexes into it directly:

```sh
sipnab -N -I capture.pcap --export-vcon '1-1966@10.0.2.20'   | jq -r '.analysis[0].body.capture_completeness.note'
```

This needs a build carrying the non-default `vcon` feature.

- `sipnab --version` lists what yours has.
- As a library, [`examples/export_vcon.rs`](../examples/export_vcon.rs) is the same thing as a program you can run.
- The [vCon page](vcon-read.md) covers what a consumer may and may not conclude from a container sipnab wrote.

## Export every failed call as a redacted vCon in one pass

**Problem:** A conversation archive, a compliance store or an agent pipeline wants the calls that failed.

- It wants them as containers, not as a pcap.
- The subscriber numbers may not leave the building in the clear.

`--export-vcon-when` takes a filter. It writes one container per matching dialog into a directory.
`--redact` takes every identity out of the containers and leaves a reference in its place ([Redact a container](vcon.md#redact-a-container)):

```bash
sipnab -N -I capture.pcap --export-vcon-when "state == 'Failed'" --export-vcon-dir ./vcons --redact --vcon-digest
```

This run does three more things:

- writes the reversal table,
- keeps three leading digits of each number,
- caps what a container may inline:

```bash
sipnab -N -I capture.pcap --export-vcon-when "response_code >= 400" --export-vcon-dir ./vcons --redact --redact-map ./redact-map.json --redact-keep-prefix 3 --vcon-max-inline-media 2
```

Only the containers change. `-N` still prints each message with its real values, and the first line on standard error says so. Add `--no-cli-print` to turn that text off. The first command prints no messages, because `--vcon-digest` takes their place.

`--vcon-digest` prints one `sha256sum`-format line per container written to `--export-vcon-dir`.
Against [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap), the first command above prints one line for each of its four failed calls:

```text
880d485ab64666e764db438f9c42be1991aabbb701cadfbfbd2f7b285d4956d0  018bcfe5-73b8-80c5-bf21-4d188cbb2856.vcon.json
a918e31ef2160cda29def13515ea4f27c34acd59f39c21a1373703149fa69214  018bcfe5-7f70-8aa6-89f0-aa18ede8ddf4.vcon.json
c7d684349be61fab286cafaa0823a3d8b544a3a118081ea2a0305abcd185b58c  018bcfe5-8b28-8d8a-9661-031ffb8080fd.vcon.json
267c2726215859bd1f77803c4cade0fa8ae1a1d026a6332c358c5a4dc30ebabc  018bcfe5-96e0-80fc-8820-81f3ba467467.vcon.json
```

The digests and file names change on every run, because each run draws a fresh redaction key.

To check the containers later, save the lines and verify them from inside the export directory. The file names in the lines are relative to it:

- Save the digests:

  ```bash
  sipnab -N -I capture.pcap --export-vcon-when "state == 'Failed'" --export-vcon-dir ./vcons --redact --vcon-digest > SHA256SUMS
  ```

- Verify them:

  ```bash
  cd vcons && sha256sum -c ../SHA256SUMS
  ```

`--vcon-digest` prints nothing for a single container written with `--export-vcon --vcon-out`. Run `sha256sum` on that file instead.

**What to look for:**

- Each identity becomes a reference such as `__REDACTED_REF_3`, numbered from 1 in each container.
  - Within one container, one identity keeps one reference, so the container still shows who called whom.
  - Across containers the references do not join: "these forty failures came from one subscriber" is no longer answerable on the output.
  - `redacted_strings` gives each reference its type: contact, location or unspecified.
  - [`[vcon] syntax = "0.4.0"`](vcon-deliver.md#write-the-previous-syntax-for-a-store-that-needs-it) writes keyed pseudonyms instead, which do join across containers and keep an address's subnet.
- Digest credentials, keys, message bodies and audio go entirely, rather than becoming references.
- What stays is a list: methods, status codes, times, ports, codecs and more ([What redaction keeps](vcon.md#what-redaction-keeps)).
- Redaction affects the **serialized container only**.
  - The TUI, the reports and every in-process analysis keep the real values.
  - So a redacted export and a live triage session read the same capture.
- Every run draws a fresh redaction key, unless you pass `--redact-key-file`.
  - The key names the container files, and makes each `uuid` and the pseudonyms of a `0.4.0` container.
  - That default is the safe one: nothing anywhere can reverse the names or the pseudonyms.
  - Supply a file when the names, or the `0.4.0` pseudonyms, must stay stable across captures or across hosts.
  - The whole file is the secret, trailing newline included.
  - Understand what that buys whoever holds it.

**Pitfalls:**

- `--export-vcon-when` takes the same expressions as `--filter`, aliases included.
  - `--export-vcon-when problems` exports every call `--problems` would select.
- `--redact-map` is the reversal of every reference and pseudonym the run produced.
  - So it is exactly as sensitive as the capture.
  - sipnab creates it mode 0600.
  - It **refuses to overwrite** an existing one. That file may be the map for containers already sent somewhere.
  - The refusal comes after sipnab writes the containers: the run exits 1, and the new containers have no map. Delete them, name a new map path, and run again.
- `--redact-keep-prefix` publishes that many leading digits of a real subscriber number in the clear.
  - Zero is the default for that reason.
  - Three buys you NANP area-code analysis, and costs three digits.
- `--vcon-max-inline-media` bounds inline audio.
  - The default is 5 MiB. A vCon store can answer HTTP 204 for a larger container and still drop its audio.
  - Over the budget, sipnab refuses the media **out loud**.
  - `capture_completeness.media` says so. It does not let an absent recording read as a silent call.

## Check a vCon against the schema before a store rejects it

**Problem:** A conserver refuses a container. It reports the refusal to whoever POSTed it, never to whoever built it.

Check a container file at the shell. The exit status is the verdict: `0` valid, `3` invalid, `1` not checked:

```bash
sipnab --vcon-validate tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json
```

```text
tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json: valid as vCon 0.4.0 (draft-ietf-vcon-vcon-core-04)
```

The line names the version sipnab judged the container by. A container that
names `0.5.0` gets the rules of draft-ietf-vcon-vcon-core-05:

```bash
sipnab --vcon-validate tests/fixtures/vcon-core-05-examples/ab_call_ext_rec.vcon
```

```text
tests/fixtures/vcon-core-05-examples/ab_call_ext_rec.vcon: valid as vCon 0.5.0 (draft-ietf-vcon-vcon-core-05)
```

[Check a container before a store gets it](vcon.md#check-a-container-before-a-store-gets-it) shows an invalid one and what each finding says.

An agent asks the same question over MCP. Run sipnab as an MCP server over the capture, and ask `validate_vcon` before you hand anything to a store:

```bash
sipnab -N --mcp -I capture.pcap --quiet
```

```jsonc
// validate_vcon { "call_id": "1-1966@10.0.2.20" }
{
  "schema_version": 3,
  "verdict": "valid",
  "syntax": "0.5.0",
  "schema_path": "tests/schemas/vcon-0.5.0.schema.json",
  "errors": [],
  "notes": []
}
```

Pass a container somebody else produced as an object, rather than a Call-ID.
For example, one a store already rejected:

```jsonc
// validate_vcon { "container": { "uuid": "018f3a2b-4c5d-8e6f-9012-3456789abcde", "created_at": "2026-09-01T12:00:00Z", "dialog": [ { "type": "transfer", "parties": [0, 1] } ] } }
{
  "schema_version": 3,
  "verdict": "invalid",
  "syntax": "0.4.0",
  "errors": [
    { "instance_path": "/dialog/0", "keyword": "not",
      "detail": "carries `parties`, which the schema forbids here" }
  ]
}
```

**What to look for:**

- **There are two verdicts, `valid` and `invalid`.**
  - This container names no version, and its `transfer` Dialog Object is a type that `0.5.0` removed, so `syntax` is `0.4.0`.
  - The schema for `0.4.0` is the working group's draft-ietf-vcon-vcon-core-04 schema, unchanged.
  - The `transfer` object above breaks a rule of that draft.
  - The rule: `parties` MUST NOT be present on a transfer (its section 4.3.4).
- A container sipnab writes names `0.5.0`, which has no `transfer` Dialog Object.
  - sipnab writes a transfer as an Event Object ([section 4.3.1.3 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.3.1.3)).
  - Each call of the transfer that the capture did not hold is an empty Session Object, `{}`.
- A container that disagrees with the schema is an **answer**, not a tool error.
  - The call fails only when the request is wrong:
    - neither argument,
    - both,
    - an unknown Call-ID,
    - a `container` that is not a JSON object.

**Pitfalls:**

- Needs a build carrying the non-default `vcon` Cargo feature.
  - Without it, the tool refuses by name.
  - `server_capabilities` lists what a given binary has.

**Runnable example:** `validate_vcon` is sipnab checking its own work.
[Check a vCon against the publisher's schema](client-examples.md#check-a-vcon-against-the-publishers-schema) checks an export with `jsonschema` against the working group's file itself.
sipnab's copy matches that file byte for byte.

## Analyze a call from a stored vCon

**Problem:** The call is no longer in any capture you hold. What you have is a vCon:

- the one a store kept,
- one sipnab exported,
- or one another producer wrote.

`-I` reads it the way it reads a pcap:

```bash
sipnab -N -I call.vcon.json --analyze --no-cli-print --quiet
```

[`tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json`](https://github.com/NormB/sipnab/blob/main/tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json) is the container `--export-vcon 1-1966@10.0.2.20 --node-name tap-a` writes from the sample capture.
Against it:

```text
Capture analysis: 1 finding(s) across 1 dialog(s), 0 stream(s), 6 frame(s) read.

THIS ANALYSIS IS INCOMPLETE — sipnab did not read all of this capture. The findings below describe what it UNDERSTOOD, so their counts are floors and the ABSENCE of a finding is not evidence that the problem is absent. The blind finding(s) are listed first.

1. [BLIND] Rebuilt from a stored vCon — 1 container(s)
   These dialogs were rebuilt from stored vCon containers, not read from packets. A vCon holds no RTP, so no media statistic here was computed, and whatever its producer did not store is absent. The evidence names each container, what it lacks, and the producer's own caveat.
   Evidence:
     - tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json, vcon 0158a120-0392-8751-9a04-9decf1485b22 | messages=6 | 6 SIP message(s) rebuilt from this container. Not recomputed or not stored: media: a vCon carries no RTP, so no stream, MOS, jitter or loss was computed from it; the producer's analysis holds 1 media_quality row(s), its own numbers, not recomputed; request-URI: not stored for 3 request(s), which carry sip:request-uri-not-stored.invalid; header order: the trace keys headers by name, so their order across names is the container's, not the wire's, and headers the producer did not store (credential headers, when sipnab produced it) are absent. The producer's caveat: Produced by sipnab 0.5.208 on node tap-a. sipnab OBSERVED this dialog and took no part in it: the parties below are what the From and To headers said, not identities anyone established, and nothing here is signed. No media is in this container because this run decoded none for the dialog; the capture_completeness media_note says what was measured. That is a statement about what this run kept, not a finding that the call was silent. sipnab read 852 frame(s) for this capture. No omissions recorded: every message sipnab held for this dialog is in this container. A capture-level analysis ran and ranked no blind spots.
```

The other report flags read it the same way: `--json-dialogs`, `--report`, `--call-report` and the TUI.

- `-I` also takes a directory of containers.
  - It skips one it cannot read, with the reason.
- The MCP tool `analyze_vcon` and `POST /v1/vcon/analyze` analyze a container handed over inline.

**Pitfalls:**

- A vCon stores no RTP. So no media statistic comes back.
  - The first finding says so, and quotes the producer's own caveat.
- A container that fails the vCon schema still reads.
  - One example is a container vcon.store handed back with `extensions` as an object.
  - sipnab logs the schema finding, and carries it in the analysis.
- sipnab refuses `--cores` and a BPF filter for a container.
  - Both work on captured frames.
  - Select dialogs with `--filter`.

[Analyze a stored vCon](vcon-analyze.md#analyze-a-stored-vcon) walks through it in full.

## Next

- [Export a call as a vCon](vcon.md)
- [Output formats](output-formats.md)
