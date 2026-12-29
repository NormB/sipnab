# Write vCons by rule

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

A rule in the configuration file writes a vCon for each call that matches a
filter, for example every call to a support queue with its audio. Use it when
sipnab runs as a service. For one call from a file, see
[Export a call as a vCon](vcon.md).

Try the example, then look up the keys in [Write calls by rule](#write-calls-by-rule).
The sections after it add one thing each: smaller audio, calls through a PBX, a transcript from a service of yours, and
calls that are still going on.

## Before you start

- **A sipnab binary with the `vcon` feature.** `sipnab --version` lists it. The
  release packages have it, the static musl build does not. See
  [Check that the binary carries the export](vcon.md#check-that-the-binary-carries-the-export).
- **A directory for the containers** that sipnab may write to. sipnab creates it
  if it is missing.
- **No change on any other system.** sipnab writes files on this machine. A rule
  sends something elsewhere only when you add `live_rtp` or an enrichment.

## Try a rule on a sample capture

Save this as `vcon-rules.toml`. The rule takes each call that ended with a
`BYE`, and puts its audio in the file:

```toml
[[vcon.rule]]
name  = "completed"
when  = "state == 'Completed'"
dir   = "completed"
audio = "inline"
```

Then run it over a sample capture with two calls, one of them completed:

```sh
# Run all of these, in order.
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap
sipnab -N -I sip-rtp-g711.pcap --config vcon-rules.toml --no-cli-print --quiet
```

```text
[[vcon.rule]] 'completed': Wrote 1 vCon container(s) to 'completed'.
```

If sipnab warns that the configuration file is group-writable, run
`chmod g-w` on the file. The run still works, but every member of the file's
group could change what sipnab does.

For live traffic, put the rule in the configuration file of your service and
give `dir` as an absolute path. See [Run as a service](run-as-a-service.md).

## Check that it worked

Read the container back:

```sh
sipnab -N -I completed --report --no-cli-print --quiet
```

The first table names the call. The line `Totals` says that sipnab read it:

```text
Totals: 1 container(s): 1 read, 0 skipped
```

## Write calls by rule
A `[[vcon.rule]]` in the config file pairs a filter with two things:

- the directory its containers go to,
- what they carry.

A run can hold several rules. sipnab writes a call that matches several rules once per rule, into each rule's directory.

```toml
[filters]
support = "to.user == '7000' OR header.X-Queue == 'support'"

[[vcon.rule]]
name  = "support-with-audio"
when  = "@support"
dir   = "/var/spool/sipnab-vcon/support"
audio = "inline"

[[vcon.rule]]
name  = "all-calls"
when  = "method == 'INVITE'"
dir   = "/var/spool/sipnab-vcon/all"
```

| Key | Meaning |
|-----|---------|
| `name` | The rule's name, used in the run's report and to pick its spool over REST and MCP. 1 to 64 ASCII letters, digits, `-` or `_` |
| `when` | The filter a call must match. [Named filters](filter-dsl.md#named-filters) work here as `@name` |
| `dir` | The directory the rule writes to. sipnab creates it if it is missing |
| `audio` | `inline`: the audio the run retained travels inside the container, within `--vcon-max-inline-media`. `omit` (the default): no audio, and the container records `media: "not-considered"`. A rule with `inline` turns audio retention on for the run, as `--retain-audio` does |
| `audio` = `url` | sipnab writes the audio to a file beside the container. The file has the container's name with `.wav` in place of `.vcon.json` (`.ogg` with `audio_format = "opus"`): `1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json` gets `1-1966_10.0.2.20-1cc03f180ff8a774.wav`. An encrypting rule names the file by its hash instead (see [Encrypt what a rule writes](vcon-sign-encrypt.md#encrypt-what-a-rule-writes)). The container's recording names `audio_url_base` followed by that file name, with the `content_hash` of the file and no body; the completeness block records `media: "referenced"`. sipnab writes the file and serves nothing: the operator's storage serves the URL. Turns audio retention on, as `inline` does |
| `audio_url_base` | For `audio = "url"`: the HTTPS base URL that serves the audio files. Required with `url`; core-05 section 2.4.1 requires HTTPS for a reference |
| `audio_format` | `wav` (the default): the recording is a WAV, `audio/x-wav`. `opus`: Ogg Opus, `audio/ogg`, about a fifth of the size. Needs `audio = "inline"` or `"url"`. See [Audio as Ogg Opus](#audio-as-ogg-opus) |
| `max_inline_media_mib` | The largest audio this rule's containers inline, in MiB. sipnab writes a call above it without its audio and the container records `media: "refused-over-budget"`. Unset: `--vcon-max-inline-media` |
| `live_audio` | `true`: serve each matching call's audio while it is in progress, over the REST API. See [Hear a call while it is in progress](#hear-a-call-while-it-is-in-progress) |
| `live_rtp` | A UDP `host:port`: send each matching call's audio there as RTP while it is in progress. See [Send a call's audio as RTP](#send-a-calls-audio-as-rtp) |
| `live_rtp_allow_remote` | `true`: let `live_rtp` name an address other than loopback. See [Send a call's audio as RTP](#send-a-calls-audio-as-rtp) |
| `live` | `true`: on a live capture, write each matching call's container as the call starts and rewrite it in place each time the call changes. See [Follow a call while it is in progress](#follow-a-call-while-it-is-in-progress) |
| `encrypt_to` | A PEM certificate, or a list of them. Set, the rule writes only the encrypted form, once, to every certificate's key. Needs `sign_key` and `sign_cert`. See [Encrypt what a rule writes](vcon-sign-encrypt.md#encrypt-what-a-rule-writes) |
| `sign_key`, `sign_cert` | The PEM RSA or EC P-256 private key an encrypting or `sign_only` rule signs with, and its certificate chain, leaf first |
| `sign_only` | `true`: write the signed form alone, with no encryption. See [Sign without encrypting](vcon-sign-encrypt.md#sign-without-encrypting) |
| `compress` | For an encrypting rule: `none` (the default) or `gzip`, which signs the gzip of the vCon instead of the vCon. See [Encrypt what a rule writes](vcon-sign-encrypt.md#encrypt-what-a-rule-writes) |
| `sealed_updates` | What an encrypting rule writes when a call it already wrote changes: `new-uuid` (the default), `same-uuid` or `final-only`. No effect without `encrypt_to`. See [When an encrypted call changes](vcon-sign-encrypt.md#when-an-encrypted-call-changes) |
| `grouping` | `leg` (the default): one container per dialog. `call`: one container per call, holding every leg the rule selects. See [Calls through a PBX or a B2BUA](#calls-through-a-pbx-or-a-b2bua) |

Other options work with rules:

- `--export-vcon-when` with `--export-vcon-dir` still works. It is one more
  rule beside the configured ones.
- `--since` and `--until` narrow every rule.
- `--content-deny-header` applies before every rule.
- Each rule's directory is a spool the forwarder can deliver. Run one `--vcon-forward` per directory.

A rule runs the same way as `--export-vcon-when`.

- It writes only in a run without the terminal UI, as the flags do. A run
  that starts the TUI with a `[[vcon.rule]]` in its config file goes on, and
  says so: it logs a warning that names the rule, opens with the same notice
  on the status line, and status line 1 shows
  `vCon rules: not written here, use -N` for the whole session. Add `-N` to
  write the rule's containers.

- With `-I`, sipnab writes every matching call at the end of the run.
- On a live capture, sipnab writes each call on the timing described under
  [When a container appears](vcon-deliver.md#the-spool-contract-for-a-bridge-that-consumes-it).
  - It uses each rule's own record of what it has written.
- On a live capture, sipnab gives back a call's retained audio only once every `inline` rule that matches
  the call has written it.

sipnab checks every rule when it starts. It refuses to start, with exit code 1, and names the rule, when:

- a name is unusable or used twice,
- a rule has no `dir`,
- `audio` is not `inline`, `url` or `omit`,
- `audio_format` is not `wav` or `opus`,
- a rule whose `audio` is `omit` sets `audio_format`,
- `audio_format` is `opus` and the build has no `opus` feature,
- `grouping` is not `leg` or `call`,
- `when` does not resolve.

sipnab also refuses a rule with any other key. So a misspelled key cannot leave a rule that
writes nowhere.

A live capture with a rule refuses `--redact`, `--redact-map`
and `--content-deny-tombstone`. It does the same with `--export-vcon-when`.

The end of a run reports each rule on its own line, for example
`[[vcon.rule]] 'all-calls': Wrote 2 vCon container(s) to '/var/spool/sipnab-vcon/all'.`

## Audio as Ogg Opus

`audio_format = "opus"` writes a rule's recordings in Ogg Opus instead of WAV:

```toml
[[vcon.rule]]
name         = "support-with-audio"
when         = "@support"
dir          = "/var/spool/sipnab-vcon/support"
audio        = "inline"
audio_format = "opus"
```

What the recording is:

- The Opus codec ([RFC 6716](https://www.rfc-editor.org/rfc/rfc6716.html)) in an Ogg stream ([RFC 7845](https://www.rfc-editor.org/rfc/rfc7845.html)).
- Its `mediatype` is `audio/ogg`.
  - [core-05 section 4.5.5](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.5.5) lists `audio/ogg` among the media types a Dialog Object SHOULD use.
  - It carries no `codecs` parameter. [Section 2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.2) defines a media type as `type "/" subtype` alone.
- Its `content_hash` is over the Ogg bytes.
- It holds the same audio the WAV would. sipnab encodes the PCM it decoded for the WAV.
- The provenance note the WAV carries travels as the stream's `DESCRIPTION` comment.

The bitrate is 24 kbit/s per channel, constant.

- [RFC 7587 section 3.1.1](https://www.rfc-editor.org/rfc/rfc7587.html#section-3.1.1) recommends 8 to 12 kbit/s for narrowband speech and 16 to 20 kbit/s for wideband speech. 24 kbit/s is above both.
- Constant, because [RFC 7587 section 3.1.2](https://www.rfc-editor.org/rfc/rfc7587.html#section-3.1.2) names an encrypted stream as the reason to choose a constant bitrate. A rule with `encrypt_to` encrypts the recording.
- A two-way call is two channels: 6,000 bytes of audio a second.
- Each Opus packet is at most 1275 bytes, the largest [RFC 6716 section 3.4](https://www.rfc-editor.org/rfc/rfc6716.html#section-3.4) allows.

The inline budget applies to the encoded size. For the two-way G.711 call
`12013223@200.57.7.195` in
[`tests/pcap-samples/SIP_CALL_RTP_G711`](https://github.com/NormB/sipnab/blob/main/tests/pcap-samples/SIP_CALL_RTP_G711),
26.45 seconds exported as 8 kHz stereo by an `inline` rule of each format:

| Format | Audio | base64url in the container | Seconds that fit in the 5 MiB default |
|--------|-------|----------------------------|---------------------------------------|
| `wav` | 846,832 bytes | 1,129,110 bytes | 122 |
| `opus` | 161,304 bytes | 215,072 bytes | about 644 |

Which builds carry it:

- `opus` is its own Cargo feature, in `full`. It compiles libopus from source, which needs `cmake` and a C compiler.
- The gnu tarballs and packages, the macOS tarballs and the Docker image carry it.
- The `-noaudio` packages carry the vCon export without `opus`: their recordings are WAV, and they refuse `audio_format = "opus"`.
- The static musl tarballs carry neither. They have no vCon export.
- `sipnab --version` lists `opus` when the binary carries it.
- A build without it refuses `audio_format = "opus"` at startup and names the feature.

## Calls through a PBX or a B2BUA

A call through a PBX or a B2BUA is two dialogs or more. There is one per leg, and each has
its own Call-ID.

sipnab ties the legs with the same correlation strategies that
`get_call_tree` and `GET /v1/dialogs/{call_id}/tree` report:

- an identifier both legs carry. This is one of:
  - [RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html) `Session-ID`,
  - a header listed in [`[sip] xcid_headers`](config-reference.md#sip),
  - the SDP origin,
  - a charging vector,
  - a Via branch.
- when the legs share none, a timing guess from shared
  addresses and close start times.

With `grouping = "leg"`, the default, each leg is its own container.

- Every export adds a `sipnab-related-legs` attachment to a leg that has others. The exports are:
  - a rule,
  - `--export-vcon-when`,
  - `--export-vcon`,
  - REST `/v1/dialogs/{call_id}/vcon`,
  - MCP `export_vcon`.
- Its body lists each other leg, strongest tie first:

```json
{"legs": [{"uuid": "018bcfe5-6800-88c0-b9c0-24e4c93555ff",
           "strategy": "x_call_id", "method": "header",
           "identifier_match": true, "score": 100}]}
```

- `uuid` is the other leg's container uuid. It stays the same under
  `--redact`.
- `identifier_match` is `false` for a timing guess. A busy
  server can get a timing guess wrong.

With `grouping = "call"`, the rule writes one container per call. It holds
every leg the rule selects:

- the parties of each leg in leg order, then the sipnab observer, last;
- each leg's Dialog Objects in leg order;
- each leg's message trace, completeness attachment and analysis. These point at that leg's objects;
- with `audio = "inline"` or `"url"`, each leg's own two-channel recording.
  - Its `parties` maps each channel to a party of that leg. So every party of
    the call has a channel.
  - sipnab does not mix the legs into one file. They
    start at different times and can use different sample rates.
  - Each recording keeps the timing sipnab captured it with;
- a `sipnab-call-legs` attachment. It names:
  - each leg's signaling object,
  - every tie, with its strategy, `identifier_match` and score,
  - `truncated: true` when the call had more than 16 legs and the rest went into further
    containers.

More about the per-call container:

- The container has its own uuid, derived from every leg's Call-ID.
  - So it is the same each time sipnab exports the capture.
  - It differs from every leg container's uuid.
- sipnab names it after the earliest leg.
- A PBX can be the callee on one leg and the caller on the next.
  - It appears once in each leg's parties.
  - Nothing in the signaling proves the two are one party.
- Some legs are not in the container:
  - a leg the rule's `when` does not match,
  - a leg that a `--content-deny-header` withheld.
  - So write `when` to match every leg of the calls you want.
- On a live capture, sipnab writes a call once every leg the rule selects has ended or gone idle.
  - It writes it again when a leg changes.

Before you set `grouping = "call"`, check what ties your PBX's legs together:

- A PBX that copies no identifier between legs leaves one tie, the timing
  guess, and a wrong guess puts two unrelated calls in one container.
- Read the call tree of a sample of calls, with
  `GET /v1/dialogs/{call_id}/tree` or the MCP `get_call_tree` tool. A leg with
  `identifier_match: true` shares an identifier with the other leg.
- A container written with `call` lists every tie in its
  `sipnab-call-legs` attachment, so a reader can see which ones were timing
  guesses.

<!-- The heading keeps its wording because its anchor,
#enrich-a-call-before-it-is-written, is linked from vcon-read.md, config-reference.md
and errors.md. Rewording it would change the anchor. -->
<!-- vale Google.Passive = NO -->

## Enrich a call before it is written

<!-- vale Google.Passive = YES -->

A `[[vcon.enrich]]` names a service of yours, such as a transcriber or a summarizer.

- sipnab sends that service each call of the rules it lists. It does this before it writes the
  call's container.
- sipnab appends the service's answer to the container's `analysis`. The answer is one or more Analysis
  Objects.
- sipnab chooses no model and runs none. The service is
  whatever you run at the URL or program you name.

```toml
[[vcon.rule]]
name  = "support"
when  = "@support"
dir   = "/var/spool/sipnab-vcon/support"
audio = "inline"

[[vcon.enrich]]
name  = "transcribe"
rules = ["support"]
url   = "https://127.0.0.1:9000/transcribe"
ca    = "/etc/sipnab/transcribe-ca.pem"
timeout_secs = 120

[[vcon.enrich]]
name    = "summarize"
rules   = ["support"]
command = "/usr/local/bin/summarize-call"
send    = ["signaling"]
```

The services a rule names run in the order the config file lists them, one call
at a time.

- So sipnab sends a later service what an earlier one added.
- In the example, `summarize` reads the transcript `transcribe` returned.

**The request** is one JSON document, POSTed to `url` or written to the
`command`'s standard input. It has four members:

- `schema`: `"sipnab-enrichment-request/2"`.
  - It was `/1` while the `vcon` member was a `0.4.0` container. A service
    that reads `party_history` or indexes `dialog` by position must read
    `events` and `sessions` instead.
  - Under [`[vcon] syntax = "0.4.0"`](vcon-deliver.md#write-the-previous-syntax-for-a-store-that-needs-it)
    the value is still `/1`, and `vcon` holds a `0.4.0` container.
- `service`: the `[[vcon.enrich]]` name, such as `"transcribe"`.
- `vcon`: the container, with the members `vcon`, `uuid`, `created_at`,
  `subject`, `extensions`, `sessions`, `parties`, `events`, `dialog`,
  `attachments` and `analysis`.
- `audio`: one entry per leg, each with five members. For the call
  `1-1968@10.0.2.20` in
  [`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap)
  they are `"dialog": 0`, `"sip_call_id": "1-1968@10.0.2.20"`,
  `"mediatype": "audio/wav"`, `"encoding": "base64url"`, and `body`, the WAV
  file encoded as base64url. A WAV file starts with `RIFF`, so the body
  starts with `UklGR`.

- `vcon` is the container as sipnab writes it, with one exception. Its `analysis`
  holds only what earlier services added, not sipnab's own report.
  - It is present when `send` includes `signaling`.
- `audio` is present when `send` includes `audio` and the run retained the call's audio.
  - It holds one WAV per leg.
  - `dialog` names the leg's signaling Dialog Object.
  - Audio a key could not decrypt is never sent, because it is never decoded.

**The answer** is a JSON document with an `analysis` list. Each entry is a
core-05 Analysis Object:

```json
{"analysis": [{"type": "transcript", "vendor": "example-stt",
               "product": "stt-2", "encoding": "none",
               "mediatype": "text/plain", "body": "Hello, this is support. How can I help you today?"}]}
```

Each Analysis Object must carry:

- `type`,
- `vendor`,
- `encoding` (`none`, `json` or `base64url`),
- `body`.

The shape of `body` follows its `encoding`.

- With `json` the body is any JSON value, as
  [section 2.3.2 of the core draft](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.3.2)
  defines it. sipnab keeps it as sent, a string included.
- With `none` or `base64url` the body must be a string.

`product`, `schema`, `mediatype` and `dialog` are optional. A missing `dialog` is the first leg's signaling object.

**A WTF transcription.** An Analysis Object of type `wtf_transcription` is a
transcription in the World Transcription Format of
[draft-howe-vcon-wtf-extension-02](https://datatracker.ietf.org/doc/html/draft-howe-vcon-wtf-extension-02).
sipnab checks it before it keeps it:

- `encoding` is `json` and the body is a JSON object, as
  [section 6.1 of the WTF draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-wtf-extension-02#section-6.1)
  requires.
- The body has the three sections
  [section 4.2 of the WTF draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-wtf-extension-02#section-4.2)
  requires, with the members
  [section 6.2.1 of the WTF draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-wtf-extension-02#section-6.2.1)
  lists:
  - `transcript`: `text`, `language`, `duration` of 0 or more, and
    `confidence` from 0 to 1.
  - `segments`: each with a unique integer `id`, `start`, an `end` after
    `start`, `text`, and `confidence` from 0 to 1. A `speaker` is an integer
    or a string, and `words` is an array of integers.
  - `metadata`: `created_at`, `processed_at`, `provider` and `model`.
- The optional sections, `words`, `speakers`, `quality`, `extensions`,
  `alternatives`, `enrichments` and `streaming`, stay as the service sent them.

A container that holds a WTF transcription lists `wtf_transcription` in
`extensions`. It is not in `critical`:
[section 5.1 of the WTF draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-wtf-extension-02#section-5.1)
classifies the extension as Compatible. An answer whose WTF transcription
fails the check is `malformed`, and its `detail` names what is wrong.

A transcriber can listen to a call on the
[live audio WebSocket](#hear-a-call-while-it-is-in-progress) while the call is
in progress:

- sipnab sends the service nothing during the call, and reads nothing from it.
- At the call's end, sipnab sends the service its `[[vcon.enrich]]` request.
- The service answers with its final transcription. A `streaming` section,
  [section 6.2.2.7 of the WTF draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-wtf-extension-02#section-6.2.2.7),
  can carry the session's `session_id` and `is_final: true`.
- Interim results stay with the service: sipnab has no route that receives
  them.

**A lawful basis from a service.** sipnab writes no lawful basis of its
own. A `[[vcon.enrich]]` with `lawful_basis = true` may answer with an
`attachments` list beside `analysis`, each entry a lawful basis attachment of
[draft-howe-vcon-lawful-basis-02](https://datatracker.ietf.org/doc/html/draft-howe-vcon-lawful-basis-02):

```json
{"analysis": [],
 "attachments": [{"purpose": "lawful_basis", "start": "2026-10-13T12:15:30Z",
                  "party": 0, "dialog": 0, "encoding": "json",
                  "body": {"lawful_basis": "consent", "expiration": null,
                           "purpose_grants": [{"purpose": "recording", "granted": true,
                                               "granted_at": "2026-10-13T12:15:30Z"}]}}]}
```

- sipnab checks the shape
  [section 5 of the lawful basis draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-lawful-basis-02#section-5.1)
  gives:
  - `purpose` is `lawful_basis` and `encoding` is `json`.
  - `party` and `dialog` index the container, and `start` is an [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html)
    time, which the core draft's schema requires.
  - `mediatype`, when present, is `application/json`. No other member is
    allowed, because sipnab could not carry it as sent.
  - The body has `lawful_basis`, one of the six values section 5.2.1 names,
    `expiration`, a time or `null`, and `purpose_grants`, each with `purpose`,
    a boolean `granted`, `granted_at`, and `conditions` strings when present.
  - `terms_of_service` and `status_interval` are strings. `content_hash` and
    `registry` hold the strings section 5.2.2 lists, and each
    `proof_mechanisms` entry has `proof_type`, `timestamp` and a
    `proof_data` object.
- sipnab carries the attachment as the service sent it, writing
  `mediatype: "application/json"` when the service left it out. The
  container lists `lawful_basis` in `extensions`, and not in `critical`:
  [section 4.1 of the lawful basis draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-lawful-basis-02#section-4.1)
  classifies the extension as Compatible.
- The service's line in the `sipnab-enrichment` attachment lists the
  attachment's index under `attachments`, so a reader knows which service
  supplied it. sipnab asserts nothing about it.
- sipnab does not verify `content_hash.value`: section 5.2.2 hashes the
  canonical form of the body and does not say whether that body includes the
  `content_hash` member itself. sipnab does not judge `expiration` either,
  because it processes nothing under the lawful basis.
- Without `lawful_basis = true`, an answer that holds any attachment is
  `malformed`, and sipnab keeps none of it.

**Where each analysis came from.** Each Analysis Object a service adds carries
a `provenance` record, as
[draft-howe-vcon-provenance-00](https://datatracker.ietf.org/doc/html/draft-howe-vcon-provenance-00)
defines it, and the container lists `provenance` in `extensions`. It is not
in `critical`:
[section 3 of the provenance draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-provenance-00#section-3)
classifies the extension as Compatible.

This is the Analysis Object that a `[[vcon.enrich]]` with
`send = ["signaling", "audio"]` added to the container of the call
`1-1966@10.0.2.20` in [`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap), when the
service answered with the transcript above. It ran with sipnab 0.5.299 from
the top of a sipnab checkout, so the SIP trace names the capture by that
relative path. Read from another path, that attachment's `content_hash`
differs:

```json
{
  "type": "transcript",
  "dialog": 0,
  "vendor": "example-stt",
  "product": "stt-2",
  "mediatype": "text/plain",
  "encoding": "none",
  "body": "Hello, this is support. How can I help you today?",
  "provenance": {
    "generated_at": "2026-12-18T14:27:40Z",
    "inputs": [
      {
        "content_hash": "sha512-PJmKaJPPN945M1djjbrP7WrAwAWUphPIwIqwWVDrskNy1CstWfqkDpy3ChJbXSkiVYUqLwpJXfBgXlfp97PZIQ",
        "element": "dialog",
        "index": 0
      },
      {
        "content_hash": "sha512-1CPROso8XniX_LzVZpxpRUL8zcLDey3tQ7kv6usqH5LnE5wr2I8qKWMTXtaTQJi2pTxQYy0Kqu0OXoZ5Y9pJZQ",
        "element": "attachment",
        "index": 0
      },
      {
        "content_hash": "sha512-tQiPUv2-m6wkom7TkAbjRI0JRarBtjpZFuKTvzLm7duQE1Qr7Ms6SnwJfBmXOKmda5o7h0oIFMXsQyhyW4xvlA",
        "element": "attachment",
        "index": 1
      },
      {
        "content_hash": "sha512-1pF7RF4_Bf3YELFK6z4BBO1TDahy6W6w17g-Hj8Z_0VXWApji2B62FlROfPN9kOzO-h7LF1t6NS_HMY0BI2Eog",
        "element": "attachment",
        "index": 2
      },
      {
        "content_hash": "sha512-A9l8laGYW77Oble2i-t3fvK8TccTl3DSqo5G_-BLZGYLMZpb_2kKoqWWd-AW8AEaKUCOFbmyMCDDRWrV5MBOig",
        "element": "dialog",
        "index": 0
      }
    ],
    "model": {
      "name": "stt-2",
      "vendor": "example-stt"
    },
    "output_hash": "sha512-ySebqPtY1AxI17BYEQRo1cjERHmBp_IWMy4nhpfKpdqtt9RUXnMMl4NRQ0OMoYHKZZknagqAWCevpTaJPUv77g"
  }
}
```

- `model` and `generated_at` are the members
  [section 4.2.1 of the provenance draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-provenance-00#section-4.2.1)
  requires.
  - An answer entry may carry its own `provenance` with them. sipnab keeps
    its `model`, `generated_at`, `parameters`, `prompt`, `software` and
    `registry`.
  - Without one, `model.vendor` is the entry's `vendor`, and `model.name` its
    `product`. With no `product`, `model.name` is the `[[vcon.enrich]]` name,
    the only name sipnab holds for the service.
  - Without one, `generated_at` is when sipnab read the answer.
  - sipnab refuses an answer whose `provenance` has no `model.vendor`,
    `model.name` or [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) `generated_at`, as `malformed`.
- sipnab always writes `inputs` itself, from what it sent the service, and
  replaces any the service sent. A service's own indices count the
  request's `analysis` list, which starts after sipnab's report.
  - With `signaling`: each Dialog, Attachment and earlier Analysis Object
    sent, by its index in the container. Each `content_hash` is over the
    element's [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) canonical JSON as sent.
  - With `audio`: each leg's signaling Dialog Object. Its `content_hash` is
    over the WAV sent, the value the Dialog Object's own `content_hash`
    takes when the rule inlines the audio.
- sipnab always writes `output_hash` itself, over the body it carries:
  - `json`: the RFC 8785 canonical JSON.
  - `base64url`: the decoded bytes.
  - `none`: the text's UTF-8 bytes.
- Every hash is `sha512-` and the base64url digest, the form
  [section 4.3 of the provenance draft](https://datatracker.ietf.org/doc/html/draft-howe-vcon-provenance-00#section-4.3)
  gives.

The record says what sipnab sent the service and what it received. It does
not say what the service's model read: a service may use part of what
sipnab sent it.

**What the container says.** Every enriched container carries a
`sipnab-enrichment` attachment. It lists each service sipnab sent it to, with:

- the service's name,
- its `target` (the URL or program),
- what was `sent`,
- the `outcome`,
- a `detail` in words, when it did not succeed,
- the indices in `analysis` of what it added,
- the indices in `attachments` of any lawful basis it supplied.

So a reader of the container knows the call's audio left the host, and to which service.
The attachment also records the services that added nothing, which no `provenance` record can.

| `outcome` | Meaning |
|-----------|---------|
| `ok` | The service answered and sipnab appended its analysis |
| `failed` | sipnab could not reach the service, the service answered with an HTTP status other than 2xx, or the program exited non-zero |
| `timeout` | No answer within `timeout_secs` |
| `malformed` | The answer was not an `analysis` list of Analysis Objects; sipnab kept none of it |
| `queue-full` | On a live capture, 64 calls were already waiting for enrichment; sipnab sent nothing |

A service that does not succeed never loses the call:

- sipnab writes the container without that service's analysis.
- The attachment records why.
- The run says so on stderr. It names the service and the Call-ID. It also names the rule when it is a
  `[[vcon.rule]]`.

**When it runs.**

- With `-I`, sipnab enriches each matching call as it writes the
  call's container at the end of the run.
- On a live capture, a call that is due goes to a queue of at most 64 calls.
  - One worker enriches and writes them in turn.
  - So a slow service delays containers and never the capture.
  - sipnab writes a call that finds the queue full at once, unenriched, saying so.
- A live run that ends on its own (`--duration`) waits for the queue before it exits.
- A run that you stop does not wait. sipnab does not write the calls still waiting.

**What sipnab refuses at startup**, naming the enrichment:

- an unusable or repeated name
- no `rules`, or a rule name no `[[vcon.rule]]` defines
- both or neither of `url` and `command`
- an `http://` URL without `allow_http = true`, or with it to anything but
  this machine (sipnab does not send call audio in the clear across a network)
- a `send` value other than `audio` and `signaling`
- a `timeout_secs` outside 1 to 3600
- an `auth_file` or `ca` that does not load

sipnab also refuses a run with `--redact` and any `[[vcon.enrich]]`.

- sipnab sends a service the call as it captured it.
- It cannot redact anything the service answers.

A dialog that `--content-deny-header` withheld is never sent to a service. It
is not exported at all.

## Hear a call while it is in progress

A rule with `live_audio = true` serves the audio of the calls it matches as
sipnab captures them.

- It serves them for a transcriber or any other program of yours.
- It serves them on the REST API (`--api`):

```toml
[[vcon.rule]]
name       = "support"
when       = "@support"
dir        = "/var/spool/sipnab-vcon/support"
audio      = "inline"
live_audio = true
```

- `GET /v1/calls/live` lists the calls in progress the rule matches, and
  `GET /v1/calls/live/events` announces each one as a server-sent event.
- `GET /v1/calls/{call_id}/audio` is a WebSocket that sends the call's audio as
  16-bit PCM, one message per RTP packet, each direction a stream of its own,
  and closes when the call ends.

The `GET /v1/calls/:call_id/audio` section of the
[REST API reference](rest-api.md) gives every message.

- The audio is what sipnab retained, decoded. A `live_audio` rule turns
  retention on.
- Audio a key could not decrypt is never sent.
- A call that `--content-deny-header` withholds is neither listed nor served.

**Who may listen.**

- These routes need a token with the `audio` scope when the
  server authenticates (`sipnab --mint-token --token-scope audio`).
- No other scope reaches them. A `full` token and the static `--api-key` read dialogs
  and not call audio.
- On a loopback address, a server without keys serves them to
  any local process.
- Off loopback, sipnab refuses to start a `live_audio` rule unless the API has both:
  - TLS (`--api-tls-cert` and `--api-tls-key`),
  - a signing key (`--api-signing-key` or `--api-signing-key-file`).
- So the audio never crosses the network in the clear. It never goes to a client that has not proved it may
  hear it.

A [`[[vcon.enrich]]`](#enrich-a-call-before-it-is-written) service on the same
rule can return, at the call's end, what a transcriber produces during the call.
So the transcript is in the call's container.

> **Defect in 0.5.232 and earlier.** In sipnab 0.5.232 and earlier, a run
> that writes through `[[vcon.rule]]` and serves `--api` writes no container
> for its rules: sipnab serves the live audio, and the rule's `dir` stays empty.
> `GET /v1/persistence` on such a run answers
> `{"authorized":false,"enabled":false}`.
> [#630](https://github.com/NormB/sipnab/pull/630) fixes it in the next
> release. On 0.5.232 and earlier, use the workaround the run below shows:
> add `--export-vcon-when` with the rule's filter and a directory of its own.
> On 0.5.232 the rule then writes its containers, and the flag writes a
> second copy into its own directory. On a release before 0.5.232 only the
> flag's directory receives the container (checked on 0.5.203).

**Try it on one machine.** This listens on the loopback interface and replays
a capture onto it, so it needs root for the capture and for `tcpreplay`. The
client needs Python 3 and the `websockets` package (`pip install websockets`).

The server here presents the certificate that `sipnab cert create --dir tls`
makes, and its clients trust `tls/ca.pem`. Make it once:
[Make a certificate](auth.md#make-a-certificate).

Write the rule and the directories. sipnab drops to the `nobody` user after it
opens the capture, so the directories must be writable by that user:

```sh
# Run all of these, in order.
printf '[[vcon.rule]]\nname = "support"\nwhen = "method == %s"\ndir = "support"\naudio = "inline"\nlive_audio = true\n' "'INVITE'" > sipnab.toml
mkdir -m 777 support
sudo sipnab -N --no-cli-print -d lo --config sipnab.toml \
  --api 127.0.0.1:18080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem &
SIPNAB_PID=$!
```

On sipnab 0.5.232 and earlier, start it with the workaround instead:

```sh
# Run all of these, in order.
printf '[[vcon.rule]]\nname = "support"\nwhen = "method == %s"\ndir = "support"\naudio = "inline"\nlive_audio = true\n' "'INVITE'" > sipnab.toml
mkdir -m 777 support extra
sudo sipnab -N --no-cli-print -d lo --config sipnab.toml \
  --export-vcon-when "method == 'INVITE'" --export-vcon-dir extra \
  --api 127.0.0.1:18080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem &
SIPNAB_PID=$!
```

Save this client as `listen.py`. It waits for each call on
`/v1/calls/live/events` and opens that call's audio socket, then prints what
the socket sends and how many samples arrived per stream:

```python
import asyncio, json, urllib.request
import websockets

BASE = "127.0.0.1:18080"

async def hear(call_id, audio_path):
    samples = {}
    async with websockets.connect(f"wss://{BASE}{audio_path}") as ws:
        async for msg in ws:
            if isinstance(msg, bytes):
                samples[msg[0]] = samples.get(msg[0], 0) + (len(msg) - 1) // 2
            else:
                print(call_id, msg, flush=True)
    for stream, n in sorted(samples.items()):
        print(call_id, f"stream {stream}: {n} samples", flush=True)

async def main():
    events = urllib.request.urlopen(f"https://{BASE}/v1/calls/live/events")
    tasks = []
    while True:
        line = (await asyncio.to_thread(events.readline)).decode().strip()
        if line.startswith("data: "):
            call = json.loads(line[6:])
            print("call", call["call_id"], call["state"], flush=True)
            tasks.append(asyncio.create_task(hear(call["call_id"], call["audio"])))

asyncio.run(main())
```

Start it, then replay sipnab's two-call sample capture onto the loopback
interface:

```sh
# Run all of these, in order.
SSL_CERT_FILE=tls/ca.pem python3 listen.py &
LISTEN_PID=$!
sudo tcpreplay -q -i lo tests/pcap-samples/sip-rtp-g711.pcap
```

**Verify.** The client printed, as the replay ran:

```text
call 1-1966@10.0.2.20 InCall
1-1966@10.0.2.20 {"codec":"PCMU","dst":"10.0.2.20:6000","format":"s16le","rate":8000,"src":"10.0.2.15:27942","ssrc":"0x343DA99B","stream":0,"type":"stream"}
1-1966@10.0.2.20 {"reason":"the call ended","type":"end"}
1-1966@10.0.2.20 stream 0: 68000 samples
call 1-1968@10.0.2.20 InCall
1-1968@10.0.2.20 {"codec":"PCMA","dst":"10.0.2.20:6000","format":"s16le","rate":8000,"src":"10.0.2.15:28102","ssrc":"0x343FFA34","stream":0,"type":"stream"}
```

- 68000 samples at 8000 per second is 8.5 seconds of the first call's audio.
- The second call has no `end`: the capture stops before it hangs up.
- About ten seconds after the first call ended, `support` held its
  container, `1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json`. With the
  workaround on 0.5.232, `extra` also held it; on a release before 0.5.232,
  only `extra` did.
- `curl --cacert tls/ca.pem -s https://127.0.0.1:18080/v1/persistence` answers
  `{"authorized":true,"enabled":true}`: the rule may write.

These results are from sipnab 0.5.299 with `tcpreplay` 4.4.4, on 2026-12-18.

Stop both by the process IDs the commands recorded: `kill -INT "$SIPNAB_PID"` and `kill "$LISTEN_PID"`. `sudo` passes the interrupt on to sipnab, which stops the capture and exits.

**When it does not work.**

- `GET /v1/calls/live` answers `404` with `No [[vcon.rule]] has live_audio =
  true, so this server serves no live call audio.`: the config file has no
  such rule, or `--config` is missing.
- `401` on `/v1/calls/live` from a server with a signing key: the token is
  not an `audio` token. A `full` token gets `401` here. Mint one with
  `sipnab --mint-token --token-scope audio`.
- The run stops with this message. Make the directory writable by that user,
  or run with `--user`:

  ```text
  Could not create the vCon directory 'extra': Permission denied (os error 13). sipnab dropped privileges to user 'nobody' before opening output; make the directory writable by that user (e.g. install -d -o nobody <dir>), pass --user <name> for a user that can write there, or --no-priv-drop.
  ```

- The client connects and no call appears: nothing on the capture
  interface matched the rule's `when`, or the capture saw no SIP. Run the
  same capture with `--report` and check the call is there.
- The rule's `dir` stays empty while audio arrives, and
  `GET /v1/persistence` answers `{"authorized":false,"enabled":false}`: the
  run is sipnab 0.5.232 or earlier, which has the defect noted above. Upgrade
  to 0.5.233 or later, or start sipnab with the workaround.

## Send a call's audio as RTP

A rule with `live_rtp` sends the audio of the calls it matches, as sipnab
captures them, to a UDP address as RTP.

- It suits a program that takes audio in on a UDP port, such as a local
  speech-to-text service.
- `live_audio` serves the same audio for a client to fetch; `live_rtp` sends
  it without a client asking.

```toml
[[vcon.rule]]
name     = "support"
when     = "@support"
dir      = "/var/spool/sipnab-vcon/support"
live_rtp = "127.0.0.1:40000"
```

**What arrives at the address.**

- Each leg of the call is one RTP stream ([RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html)).
  - A leg is one direction of the call's audio: one captured RTP stream.
  - Each stream has an SSRC of its own. Every stream goes to the one address,
    so a receiver opens one port and tells the legs apart by SSRC.
- The payload is L16 ([RFC 3551 section 4.5.11](https://www.rfc-editor.org/rfc/rfc3551.html#section-4.5.11)):
  16-bit signed samples in network byte order, 16 kHz, one channel.
  - Payload type 96, a dynamic type. The static L16 types, 10 and 11, are
    44.1 kHz.
  - 320 samples (20 ms) a packet. Only the last packet of a leg can be
    shorter.
  - sipnab interpolates G.711 (8 kHz) up to 16 kHz, and Opus (48 kHz) down.
    G.722 decodes at 16 kHz.
  - sipnab decodes G.729 at 8 kHz and interpolates it up to 16 kHz, on a host where
    `sipnab g729 install` has installed the codebook tables (see
    [G.729 decoding](g729.md)). Without the tables, a G.729 leg is `skipped`
    and sends nothing.
  - The first packet of each leg carries the marker bit. The sequence
    number steps by one and the timestamp by the samples in the packet before.
  - Where the captured RTP timestamps show time passed with no audio, a lost
    packet or the sender pausing, the leg carries silence of that length, as
    the live audio route does.
- Control messages arrive at the same address, one JSON object a datagram.
  - A control message starts with `{`. An RTP packet never does: its first
    byte is 0x80 to 0xBF, the range
    [RFC 7983 section 7](https://www.rfc-editor.org/rfc/rfc7983.html#section-7)
    gives RTP on a shared port.

| `type` | When | Carries |
|--------|------|---------|
| `start` | Once per call, before its first packet | `call_id`, `rule`, and `legs`: each leg sipnab holds so far |
| `leg` | A leg first seen after the `start`, before its first packet | `call_id`, `rule`, and the `leg` |
| `stop` | Once per call, after its last packet | `call_id`, `rule`, `reason`, and `legs` with what each one sent |

Each leg is an object:

| Key | Meaning |
|-----|---------|
| `index` | The leg's place in the call, from 0, in the order sipnab first saw them |
| `status` | `sending`, `withheld` (SRTP that no key decrypted) or `skipped` (a codec sipnab does not decode, or G.729 without the codebook tables) |
| `reason` | Why a `withheld` or `skipped` leg sends nothing |
| `ssrc` | The SSRC of the stream sipnab sends, for a `sending` leg |
| `payload_type`, `encoding`, `rate`, `channels` | `96`, `"L16"`, `16000`, `1`, for a `sending` leg |
| `captured` | The captured stream: its `ssrc`, `src` and `dst` addresses, `codec`, `rate` and `packets` so far |
| `packets`, `samples` | What sipnab has sent of the leg |
| `missed_frames` | Frames sipnab released from retention before it sent them |
| `failed_frames` | Frames the decoder refused |
| `decoded_as` | For a `sending` G.729.1 leg only: that the audio is the G.729.1 core layer decoded as G.729 at 8 kHz, with the bit rates of the frames decoded so far (every frame sent, in the `stop`); see [The core layer of G.729.1](g729.md#the-core-layer-of-g7291) |
| `undecrypted_packets` | Captured SRTP packets that no key decrypted |

The `reason` of a `stop` is one of:

- `the call ended`,
- `the call is no longer held`,
- `the call carries the --content-deny-header header`,
- `the capture ended`: the input ended, or a live capture reached `-c` or its
  duration, with the call still up,
- `sipnab stopped`: sipnab received a stop request, such as SIGTERM. It sends
  each call's stop at once, and none of the audio still queued.

A control message is one UDP datagram, and UDP does not resend a lost one. The
RTP packets still carry their SSRC, and the `stop` repeats every leg.

For example, the G.729 call in
[`tests/pcap-samples/sip-rtp-g729a.pcap`](https://github.com/NormB/sipnab/blob/main/tests/pcap-samples/sip-rtp-g729a.pcap),
read on a host without the G.729 tables by a rule with
`live_rtp = "127.0.0.1:40123"`, delivers these two control messages to the
address and no RTP:

```json
{"call_id":"1-24411@10.0.2.20","legs":[{"captured":{"codec":"G729","dst":"10.0.2.20:6000","packets":425,"rate":8000,"src":"10.0.2.15:28120","ssrc":71653793},"index":0,"reason":"G.729 not decoded: codebook tables not installed; run sipnab g729 install","status":"skipped","undecrypted_packets":0}],"rule":"rtp","type":"start"}
{"call_id":"1-24411@10.0.2.20","legs":[{"captured":{"codec":"G729","dst":"10.0.2.20:6000","packets":425,"rate":8000,"src":"10.0.2.15:28120","ssrc":71653793},"index":0,"reason":"G.729 not decoded: codebook tables not installed; run sipnab g729 install","status":"skipped","undecrypted_packets":0}],"reason":"the call ended","rule":"rtp","type":"stop"}
```

Run `sipnab g729 install` to make that leg send audio.

**When sipnab sends the audio.**

- As sipnab captures it. sipnab looks for new audio every 20 ms.
- Audio that waits, such as a capture file read faster than real time, goes
  at up to 10 packets a leg every 20 ms: ten times real time.
- With `-I`, sipnab sends every queued packet and each call's stop before it
  exits. The calls that had not ended stop with `the capture ended`.
- sipnab tells you at startup when a rule sends the audio of a capture file.

**What sipnab never sends.**

- Audio a key could not decrypt. Such a leg is `withheld`, with the reason,
  and gets no stream.
- A call that `--content-deny-header` withholds. A call that gains the header
  while sipnab sends it stops at once.

**Where it may go.**

- sipnab refuses to start, with exit code 1, when `live_rtp` names an address
  other than loopback, unless the rule also sets `live_rtp_allow_remote = true`.
  - RTP has no encryption and no authentication. Off loopback, anyone on the
    path can hear the call.
  - Set the opt-in only on a network you control.
- It also refuses a `live_rtp` that does not resolve to an address. sipnab
  resolves it once, at startup.
- A `live_rtp` rule turns audio retention on, as `live_audio` does.
- `live_rtp` runs in a headless run (`-N`). A `--cores` run and the terminal
  UI send nothing, and say so at startup.

**Try it.** Nothing else needs to change: no SIP server, relay or firewall
setting takes part while the address is on loopback. The receiver below is a
short Python program, with no package beyond the standard library. It binds
the rule's address, prints each control message, and writes each leg to a WAV
file named by the leg's SSRC. Save it as `receive.py`:

```python
import array, json, socket, struct, wave

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 40000))
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)  # a file read arrives at ten times real time
legs, calls = {}, set()
while True:
    data, _ = sock.recvfrom(65535)
    if data[:1] == b"{":
        msg = json.loads(data)
        print(msg["type"], msg["call_id"], *([msg["reason"]] if "reason" in msg else []), flush=True)
        if msg["type"] == "start":
            calls.add(msg["call_id"])
        elif msg["type"] == "stop":
            calls.discard(msg["call_id"])
            if not calls:
                break
        continue
    ssrc = struct.unpack("!I", data[8:12])[0]
    if ssrc not in legs:
        legs[ssrc] = wave.open(f"leg-{ssrc:08x}.wav", "wb")
        legs[ssrc].setnchannels(1)
        legs[ssrc].setsampwidth(2)
        legs[ssrc].setframerate(16000)
    samples = array.array("h", data[12:])
    samples.byteswap()  # L16 is big-endian on the wire, WAV little-endian
    legs[ssrc].writeframes(samples.tobytes())
for ssrc, w in legs.items():
    print(f"leg {ssrc:08x}: {w.getnframes()} samples", flush=True)
    w.close()
```

Write a rule for the sample capture's calls, start the receiver, and read the
capture. A file read sends at up to ten times real time:

```sh
# Run all of these, in order.
printf '[[vcon.rule]]\nname = "rtp"\nwhen = "method == %s"\ndir = "rtp-out"\nlive_rtp = "127.0.0.1:40000"\n' "'INVITE'" > sipnab.toml
python3 receive.py &
sleep 1
sipnab -N --no-cli-print --quiet --config sipnab.toml -I tests/pcap-samples/sip-rtp-g711.pcap 2>/dev/null
wait
```

The receiver printed:

```text
start 1-1966@10.0.2.20
start 1-1968@10.0.2.20
stop 1-1968@10.0.2.20 the capture ended
stop 1-1966@10.0.2.20 the call ended
leg 2492b185: 136000 samples
leg 9c456a82: 132480 samples
```

- 136000 samples at 16000 a second is the first call's 8.5 seconds.
- The second call is still up when the capture ends, so its `stop` says
  `the capture ended`.
- The SSRCs are new on every run.
- `ffmpeg -i leg-2492b185.wav -af volumedetect -f null -` reported a mean
  volume of -31.7 dB: the file holds the call's audio, not silence.

**When it does not work.**

- The receiver prints nothing: the rule matched no call, or the address in
  `live_rtp` is not the one the receiver binds. A rule's `when` that matches
  nothing writes no container either, so `rtp-out` stays empty too.
- `start` and `stop` arrive and no RTP: each leg in the `start` says
  `skipped` or `withheld`, with its `reason`, as in the G.729 example above.
- `OSError: [Errno 98] Address already in use` from the receiver: another
  program holds the port. Pick another and change `live_rtp` to match.
- Fewer samples than the call's length: the receiver's socket buffer
  overflowed while sipnab read a file at ten times real time. Raise `SO_RCVBUF`
  as the receiver does, or read a live capture.

## Follow a call while it is in progress

By default, a rule writes a call once, after it has ended (or gone quiet for
120 seconds).

A rule with `live = true` works differently:

- It writes the call's container as soon as sipnab sees the call start.
- It writes it again each time the call changes. It uses the same file name and
  the same `uuid`.
- So a program watching the spool sees the call as it goes:

```toml
[[vcon.rule]]
name = "follow"
when = "@support"
dir  = "/var/spool/sipnab-vcon/follow"
live = true
```

- Each write carries `updated_at`, the time of that write. `created_at` stays
  the time of the first write.
- Until the call ends, the completeness block records `call_ended: false`. The
  last write, after the call ends, records `true`.
- Until then the block also has `in_progress: true` (from 0.5.303): the next
  write takes this one's place. The forwarder then replaces the stored version,
  even when a long call has fewer of its messages left than before.
- A container written while the call is in progress carries no audio, whatever
  `audio` says.
  - The write after the call ends carries it.
  - Enrichment (`[[vcon.enrich]]`) runs only on that last write.
- sipnab checks for changes every five seconds. So a write follows a change
  within about five seconds.
  - A sweep in which nothing changed writes nothing.
- `live` has an effect only on a live capture (`-d` or `--hep-listen`).
  - With `-I`, the rule writes each call once, as any rule does, with no `updated_at`.

A forwarder delivers each rewrite as a new copy of the same container.

- A store that refuses a `uuid` it already holds needs the forwarder to replace it.
- See [What it does with each container](vcon-deliver.md#what-it-does-with-each-container).
- A rule with `encrypt_to` does not rewrite in place by default. See
  [When an encrypted call changes](vcon-sign-encrypt.md#when-an-encrypted-call-changes).

## The uuid under a domain

By default sipnab keys a container's uuid on the node, the dialog and the capture
(see [What this does not do](vcon.md#what-this-does-not-do)). That departs from
[draft-ietf-vcon-vcon-core-05 section 4.1.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.2),
which says:

<!-- vale Google.Passive = NO -->
> The value of the string SHOULD be generated using the version 8 UUID
> defined in [UUID] which is generated identically to a version 7 UUID
> with the exception that:
>
> - rand_b/custom_c is generated from the high 62 bits of the SHA-1
>   hash of the FQHN string
> - the variant and version fields are set as described for version 8
>   UUID
>
> The DNS name string used in generating the uuid value SHOULD be the
> same FQHN, or a subdomain to allow for more distributed generation of
> UUIDs, as would used in the signing certificate as they are the same
> domains of uniqueness.
<!-- vale Google.Passive = YES -->

`[vcon] uuid_domain` writes that form:

```toml
[vcon]
uuid_domain = "node1.pbx.example.com"
```

Every container uuid the process writes then has this layout. That covers the
batch export, `GET /v1/dialogs/{id}/vcon`, MCP `export_vcon` and the
related-legs attachment.

| Bits | Field ([RFC 9562 section 5.7](https://www.rfc-editor.org/rfc/rfc9562.html#section-5.7)) | What sipnab puts there |
|------|-------|------------------------|
| 0-47 | `unix_ts_ms` | The call's first observed message, in milliseconds since the Unix epoch. The same as the default |
| 48-51 | `ver` | `8` |
| 52-63 | `rand_a` | 12 bits seeded from SHA-256 over the Call-ID and the capture identity, the same seed as the default. See below for when it is not |
| 64-65 | `var` | `10` |
| 66-127 | `rand_b` | The high 62 bits of SHA-1 over the domain. sipnab hashes the name in lower case, without a trailing dot |

sipnab refuses at startup, with exit code 1 and a message naming
`[vcon] uuid_domain`, a value that is not a host name of two or more labels.
Each label must be 1 to 63 ASCII letters, digits or hyphens, and must not start or end
with a hyphen. The whole name is at most 253 characters. Write an
internationalized name in its `xn--` form. sipnab also refuses an IPv4
address. See [the error reference](errors.md).

**What the layout leaves for uniqueness.** Section 4.1.2 also says "The UUID
value MUST be globally unique". Under one domain, the timestamp and the 62
domain bits are the same for every call that starts in the same millisecond.
Only `rand_a`'s 12 bits separate those calls: 4096 values per millisecond per
domain.

- Seeded from the dialog alone, two calls in one millisecond would share a uuid
  once in 4096 pairs. So sipnab keeps a table of the values it has given out.
  A call whose seed picks a value already given in that millisecond takes the
  next free one.
- The table is per process. A second sipnab process, or a second node, under
  the same domain cannot see it. Give each node its own subdomain, as the
  draft's "or a subdomain to allow for more distributed generation of UUIDs"
  allows.
- The table holds at most 1,048,576 uuids. Past that it drops its oldest
  milliseconds, and sipnab seeds a call from one of them afresh.
- When calls hold all 4096 values of a millisecond, the next call repeats a
  uuid. The layout has no room to prevent that.

**What stays deterministic.** The seed is a function of the dialog and the
capture. So re-exporting one call, or running the same capture again, writes
the same uuid. The exception is a call that met a seed collision in its
millisecond: its value depends on which of the two calls sipnab minted first.

**Later versions.** A `sealed_updates = "new-uuid"` rule's version *n* keeps the
first version's timestamp and the domain's 62 bits. sipnab seeds its `rand_a`
from SHA-256 over `amended`, the first uuid and *n*, through the same table. So
two versions of one call differ in those 12 bits alone.

**Not done: the domain from `sign_cert`.** The draft asks for the name "as
would used in the signing certificate". sipnab does not read it from
`sign_cert`. Set `uuid_domain` to the DNS name in that certificate, or to a
subdomain of it.

## When a rule does not work

| sipnab prints | Cause and fix |
|---|---|
| `Wrote 0 vCon container(s) to 'completed'.` | No call matched `when`. Run the same expression with `--filter` and `--report` to see which calls it takes |
| `config file not found: vcon-rules.toml`, exit 1 | The path after `--config` is relative to the directory you are in |
| `has no dir: say where its containers go`, exit 1 | Add `dir` to the rule |
| ``unknown field `dirr`, expected one of``, exit 1 | The rule has a key that sipnab does not know, here `dirr` for `dir`. The message lists the right ones |
| `'@support' is not a defined filter`, exit 1 | Define `support` under `[filters]`, or write the expression in `when` |
| Nothing, and the terminal view shows `vCon rules: not written here, use -N` | Rules write only in a run with `-N` |

To stop a rule, delete its block from the file and start sipnab again. The
containers it wrote stay where they are.

## Next

- [Sign and encrypt vCons](vcon-sign-encrypt.md)
- [Deliver and fetch vCons](vcon-deliver.md)
- [Read a vCon that sipnab wrote](vcon-read.md)
