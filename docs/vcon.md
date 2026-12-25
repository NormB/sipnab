# Export one observed call as a vCon

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Something downstream wants the call rather than the packets.

- Examples are a conversation archive, a compliance store, or an agent that reasons over calls.
- Hand any of them a pcap, and you have made the decoding their problem.
- vCon is the interchange container those systems already read.
- sipnab writes one per observed dialog.

**The short version.** A vCon is a JSON object about one conversation. It holds:

- the parties,
- what passed between them,
- what some tool concluded about it.

sipnab fills that shape from signaling it watched go past a tap. Each container carries:

- the SIP ladder,
- the parties the `From` and `To` headers named,
- a diagnosis of the call,
- a statement of what the capture missed, in two places.

When the run retained the RTP payload, the container also carries the audio, inline.

- sipnab decodes PCMU, PCMA, G.722 and Opus, and G.729 on a host where `sipnab g729 install` has installed its tables (see [G.729 decoding](g729.md)).
- sipnab leaves a stream in any other codec out, and the container's caveat names its codec. For a G.729 stream without the tables, the caveat says `G.729 not decoded: codebook tables not installed; run sipnab g729 install`.

- It is the whole call, from its first frame, unless a retention limit cut it.
- If a limit cut it, the container says so (see [Audio retention budget](config-reference.md#audio-retention-budget)).
- sipnab writes no claim that somebody consented to anything.
- A lawful basis appears only when an enrichment service you allow supplies one.
  - The container names that service as its source.
- None carries a signature unless you configure a rule to sign:
  - a rule with `encrypt_to` signs each container and then encrypts it (see [Encrypt what a rule writes](#encrypt-what-a-rule-writes));
  - a rule with `sign_only = true` writes the signed form alone, with no encryption (see [Sign without encrypting](#sign-without-encrypting)).

<!-- vale Google.Passive = NO -->

The lawful basis is in
[Enrich a call before it is written](#enrich-a-call-before-it-is-written).

<!-- vale Google.Passive = YES -->

**A sipnab vCon records what an instrument
saw, not what the parties said.** Read [What may you conclude](#someone-handed-you-a-sipnab-vcon-what-may-you-conclude),
below, before you trust a container. It is the one part of this page to read first.

## What a vCon is, and what sipnab is to it

vCon means "Conversation Data Container". It travels between systems as four arrays:

- `parties`: who took part.
- `dialog`: what passed between them, and when.
- `analysis`: what a machine concluded about that.
- `attachments`: documents riding alongside.

The ecosystem around the format assumes a **recorder**.

- A recorder is something inside the conversation.
- It took the media from a party, and it can say what that party agreed to.
- A recorder can write *"I received this audio from the caller."*

sipnab was never inside the conversation. It reads a mirror port.

- So the strongest sentence it can write is *"I saw packets claiming to be this
  call go past this tap."*
- Those two sentences look alike in JSON. They mean entirely different things.

So sipnab emits **observer** vCons.

- The container names sipnab as a passive party.
- That party contributes to a record somebody else owns. The format itself defines this role.
- The container stops there. It never claims to **be** the conversation.
- [The vCon design decision](design/vcon.md) records the reasoning for that position,
  including every refusal summarized further down this page.

## Before you start

- **A capture you have determined is lawful.** The law regulates capturing or
  recording calls: see
  [Laws on capturing and recording calls](recording-law.md).
- **A sipnab binary that carries the `vcon` feature.**
  - The release packages carry it.
  - The `-noaudio` packages carry it from 0.5.253.
    Their recordings are WAV: they have no `opus` feature.
  - The static musl build does not carry it.
  - A default source build does not carry it.
  - [Check that the binary carries the export](#check-that-the-binary-carries-the-export)
    shows how to tell.
- **A capture that holds the call.** Reading a capture file needs no extra
  rights. A live capture needs the rights that
  [Least privilege](least-privilege.md) describes.
- **The Call-ID of the call,** for `--export-vcon`. A run with `--report`
  lists the Call-IDs of the capture: `sipnab -N -I call.pcap --report`.
- **`--retain-audio` on the run,** when the container is to carry the audio.
  Without it the `recording` Dialog Object has no `body`.
- **No change on any other system** to write a container. sipnab reads a copy
  of the traffic and writes a file.
  - Delivery to a store needs a URL and a credential that the store issues:
    see [Deliver the spool to a store](#deliver-the-spool-to-a-store).

## Produce one

### Check that the binary carries the export

The export needs a binary built with the `vcon` Cargo feature. A default build
does not carry it, and the `full` feature includes it. `sipnab --version` lists the
features a binary carries:

```sh
sipnab --version
```

```text
sipnab 0.5.299 (v0.5.299 7e58d7e3) features: native,tui,audio,tls,hep,api,mcp,mcp-http,metrics,plugins,bpf,vcon,opus,archive,g729,fleet-store
libpcap version 1.10.4 (with TPACKET_V3); alternate capture backends named: none
```

A binary without `vcon` refuses the export, with exit code 2:

```text
--export-vcon needs the 'vcon' Cargo feature, which this build does not carry. Rebuild with --features vcon (or --features full); `sipnab --version` lists the features a binary was built with
```

To build one that carries it from a source checkout:

```sh
cargo build --release --features vcon
```

### Choose how to ask for a container

sipnab builds a container from one dialog. Every surface that offers the
export writes the same bytes. Pick the one that suits you:

| You are | Ask this way | Answers with |
|---|---|---|
| At a shell, reading a capture file | `sipnab -N -I call.pcap --export-vcon 'CALL-ID' --vcon-out out.json` | the container in `out.json` |
| At a shell, wanting it on stdout | `sipnab -N -I call.pcap --export-vcon 'CALL-ID'` | the container on stdout |
| An agent holding an MCP session, one call | the `export_vcon` tool, with `call_id` | one container, its SHA-256, and what the capture missed |
| An agent holding an MCP session, a set | the `export_vcon` tool, with `filter` | one entry per matching dialog, bounded by `--mcp-max-rows` |
| At a shell, checking a container file before a store gets it | `sipnab --vcon-validate out.json` | the verdict and every finding, and exit `0` (valid) or `3` (invalid) |
| An agent checking a container before sending it | the `validate_vcon` tool | a verdict by the rules of the vCon version the container names, with every finding named |
| A program checking a container it holds | `POST /v1/vcon/validate` | the same verdict as JSON |
| A program over HTTP | `GET /v1/dialogs/{call_id}/vcon` | `200` and the container, or `404` |
| Rust, in-process | `sipnab::output::vcon::export_dialog` | a `Vcon` value |

Two refusals of the CLI pair, each with exit code 2:

- `--vcon-out` requires `--export-vcon`. Without it, sipnab prints
  `error: the following required arguments were not provided:` and
  `--export-vcon <CALL-ID>`. Add `--export-vcon` with the Call-ID.
- sipnab refuses a `--vcon-out` that names the capture it is reading, and
  writes nothing. Run in `/tmp/captures`, `sipnab -N -I sip-rtp-g711.pcap
  --export-vcon '1-1966@10.0.2.20' --vcon-out sip-rtp-g711.pcap` prints:

  ```text
  --vcon-out 'sip-rtp-g711.pcap' would overwrite the capture being read ('/tmp/captures/sip-rtp-g711.pcap'). They are the same file. Writing it would destroy the input — choose a different output path.
  ```

  Choose another output path.

On a live capture (`-d` or `--hep-listen`), `--export-vcon` writes the call's
container when that call ends.

- It uses the same timing the spool below follows:
  - the call has ended,
  - it has been quiet for five seconds,
  - sipnab keeps capturing meanwhile.
- sipnab writes a call that has not ended once it has carried no SIP
  and no RTP for 120 seconds.
  - It writes it again if it changes later (see
    [When the call had not ended](#when-the-call-had-not-ended)).
- A live capture that you stop writes nothing.
  - So a call that had not ended and settled leaves no
    `--vcon-out` file behind.
- A live run can end on its own (`--duration`, `--autostop`).
  - It then writes the call, if it was not already written.
  - It still fails if that Call-ID never appeared.
- With `-I`, sipnab writes the container at the end of the run, as before.

The TUI has no export key. Its help screen names the REST route and the
feature flag: use one of the ways in the table above.

### Check a container before a store gets it

A store that refuses a container tells whoever sent it, not whoever built it.
Check the file first. `--vcon-validate` reads one container file, checks it
by the rules of the version its `vcon` member names, and exits. It
needs no capture, so give no `-I`:

```sh
sipnab --vcon-validate tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json
```

```text
tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json: valid as vCon 0.4.0 (draft-ietf-vcon-vcon-core-04)
```

The line names the syntax sipnab judged the container by, and the draft that
defines it. [Which draft checks a container](#which-draft-checks-a-container)
has the rule.

- That file is a container an earlier release wrote, so it names `0.4.0`.
- A container this release writes names `0.5.0`, and the line for it ends
  `valid as vCon 0.5.0 (draft-ietf-vcon-vcon-core-05)`.

A container that breaks a rule prints one row per finding, with the JSON
Pointer to the value, the schema keyword that refused it, and why. This one
names `0.4.0` and puts `parties` on a `transfer` Dialog Object, which
section 4.3.4 of draft-ietf-vcon-vcon-core-04 forbids:

```sh
# Run all of these, in order.
printf '{"vcon":"0.4.0","uuid":"018f3a2b-4c5d-8e6f-9012-3456789abcde","created_at":"2026-09-01T12:00:00Z","parties":[{"tel":"+12025550100"},{"tel":"+12025550101"}],"dialog":[{"type":"transfer","parties":[0,1]}]}\n' > rejected.vcon.json
sipnab --vcon-validate rejected.vcon.json
echo "exit $?"
```

```text
rejected.vcon.json: invalid: 1 finding as vCon 0.4.0 (draft-ietf-vcon-vcon-core-04)
Path       Keyword  Detail
--------------------------------------------------------------------
/dialog/0  not      carries `parties`, which the schema forbids here
exit 3
```

The exit status is the verdict, so a script or a CI step can stop on it:

| Exit | Meaning |
|---|---|
| `0` | The container is valid. |
| `3` | The container is invalid. sipnab prints every finding. |
| `1` | sipnab could not check it: the file is missing, is not JSON, is JSON but not an object, or a `critical` extension forbids reading it. The message names the file, for example `--vcon-validate missing.vcon.json: No such file or directory (os error 2)`. |

Add `--json` for the answer `POST /v1/vcon/validate` gives:

```json
{"schema_version":3,"verdict":"invalid","syntax":"0.4.0","draft":"draft-ietf-vcon-vcon-core-04","schema_id":"https://ietf.org/vcon/schemas/unsigned-vcon.json","schema_path":"tests/schemas/vcon.schema.json","errors":[{"instance_path":"/dialog/0","keyword":"not","detail":"carries `parties`, which the schema forbids here"}],"notes":[]}
```

- For a signed, encrypted or gzip container, sipnab checks the unsigned vCon inside.
  Without `--vcon-key`, it checks an encrypted container's layout and notes that it read nothing inside.
  [Which draft checks a container](#which-draft-checks-a-container) gives each note.
- A binary without the `vcon` feature refuses the flag:
  `--vcon-validate requires the 'vcon' feature (not compiled in)`.
  [Before you start](#before-you-start) names the release packages that
  carry the feature.
- To check a whole spool before delivery, loop over it and stop at the first
  container that is not valid:

  ```sh
  for f in spool/*.vcon.json; do sipnab --vcon-validate "$f" >/dev/null || { echo "invalid: $f"; break; }; done
  ```

  With one valid and one invalid container in `spool`, it prints
  `invalid: spool/b.vcon.json`.

#### Which draft checks a container

sipnab ships two schemas, each the working group's file, unchanged. The
container's `vcon` member picks one. vcon-server applies the same rule when it
receives a container.

| `vcon` | Checked by |
|---|---|
| `"0.4.0"` | The schema of draft-ietf-vcon-vcon-core-04, [`tests/schemas/vcon.schema.json`](https://github.com/NormB/sipnab/blob/main/tests/schemas/vcon.schema.json) |
| `"0.5.0"` | The schema of draft-ietf-vcon-vcon-core-05, [`tests/schemas/vcon-0.5.0.schema.json`](https://github.com/NormB/sipnab/blob/main/tests/schemas/vcon-0.5.0.schema.json), and the rules in the next table |
| absent | The rules of the version its members are of. Under `0.5.0`, the missing `vcon` is a finding, `4.1.1-present` |
| any other value | The rules of `0.5.0`. The `vcon` member is then a finding |

- sipnab checks a container with no `vcon` by one version.
  - It uses `0.5.0` when the container has a member only `0.5.0` defines:
    `sessions`, `events`, `redacted_from`, `amended_from` or `redacted_strings`,
    `redacted_segments` in a Dialog Object, `session` in an Attachment Object,
    or `sessions` or `analysis` in an Analysis Object.
  - It uses `0.4.0` when the container has a member or Dialog Object type that
    `0.5.0` removed, such as `redacted` or `party_history`.
  - Otherwise it uses the version whose rules the container keeps, `0.4.0`
    tried first, or `0.4.0` when it keeps neither.
  - Checked as `0.5.0`, the container is invalid: section 4.1.1 says the
    member "MUST have the value" `"0.5.0"` for that syntax, and vcon-server
    0.6.0 refuses a container without it by default (its tenant setting
    `unversioned_vcons`). The examples of
    draft-ietf-vcon-vcon-core-04 have no `vcon`, so a container checked as
    `0.4.0` is not held to it.
- The signed-vCon readers follow the same members: a signed vCon with no
  `vcon` that has `sessions` must have the Signature Object of `0.5.0`.
- sipnab writes `0.5.0` containers, or `0.4.0` ones under
  [`[vcon] syntax = "0.4.0"`](#write-the-previous-syntax-for-a-store-that-needs-it).
  It checks both, so a container an earlier release wrote gets the verdict it
  always got.

The two versions give different answers for the same members. This container
has a Dialog Object and no Session Object. `0.4.0` has no Session Object, and
section 4.1.10 of draft-ietf-vcon-vcon-core-05
requires one beside any Dialog Object:

```sh
# Run all of these, in order.
printf '{"vcon":"0.5.0","uuid":"018f3a2b-4c5d-8e6f-9012-3456789abcde","created_at":"2026-09-01T12:00:00Z","parties":[{"tel":"+12025550100"}],"dialog":[{"type":"recording","start":"2026-09-01T12:00:00Z","parties":[0]}]}\n' > no-session.vcon.json
sipnab --vcon-validate no-session.vcon.json
echo "exit $?"
```

```text
no-session.vcon.json: invalid: 1 finding as vCon 0.5.0 (draft-ietf-vcon-vcon-core-05)
Path  Keyword   Detail
-----------------------------------------------------
      required  missing required properties: sessions
exit 3
```

The path of that finding is empty, because the vCon itself lacks the member.

For a `0.5.0` container, sipnab also checks rules of core-05 that a schema
cannot state. Such a finding carries the id of its rule where a schema keyword
would be. The id is the section of the draft and a word, and vcon-server names
the same rules by the same ids.

| Rule | What it requires |
|---|---|
| `4.1.3-critical-subset` | Each name in `critical` is also in `extensions` |
| `4.1.3-present` | `extensions` names an extension when a Dialog Object's `type` or `disposition`, an event's `type`, a session reference's `type` or an `encoding` has a value core-05 does not define |
| `4.1.3-members` | `extensions` names an extension when the vCon, or an object core-05 defines inside it, has a member core-05 does not define |
| `4.1.8-renamed`, `4.1.9-renamed` | No `redacted` and no `amended`: core-05 renamed them `redacted_from` and `amended_from` |
| `4.5-removed-transfer` | No Dialog Object of type `transfer`, and none of its members |
| `4.5-removed-set` | No Dialog Object of type `recording-set`, and no `recordings` or `recording_set` |
| `4.5-removed-history`, `4.5-removed-originator` | No `party_history` and no `originator` in a Dialog Object |
| `2.2-mediatype` | A `mediatype` is a type, a slash and a subtype. Parameters after a `;` pass |
| `2.2-content-hash` | A `content_hash` is an algorithm in lowercase letters and digits, a hyphen and a base64url digest |
| `2.4.1-https` | A `url` is an HTTPS URL |
| `2.4.2-inline` | A `content_hash` beside inline content, with no `url`, matches it: SHA-512, SHA-384 or SHA-256 of the bytes `body` holds after its `encoding` |
| `4.7.5-no-self` | No Analysis Object lists its own index in `analysis` |
| `4.2.3-range` to `4.7.5-range`, and `4.5.12-range` | Each index in a Session, Dialog, Event, Attachment or Analysis Object, or in a redacted segment, names an element of the array it points into |
| `4.2.8-session` | A session reference names a Session Object |
| `4.3.5-recording`, `4.3.6-range` | A `channel-contributors` event names a `recording` Dialog Object, and each `channel` is below its channel count |
| `4.5.4-channels` | A `recording` of two or more channels has a `parties` array with one entry for each. sipnab counts the channels from the header of an inline WAV, FLAC or Ogg body. In a `0.4.0` container the rule is `4.3.4-channels` |
| `4.4.6-did` | A `did` is a DID: `did:`, a method of lowercase letters and digits, a colon and an identifier |
| `4.8.1-unique` | No two entries of `redacted_strings` have the same `ref` |
| `6.4-no-form` | The vCon has one of the members that mark the unsigned form: `parties`, `dialog`, `analysis`, `attachments`, `sessions` or `events` |
| `3-duplicate-member` | No object of the container's JSON text names one member twice |

- The rules that refuse a removed member are stricter than the draft. core-05 does not
  forbid a member it does not define, and a removed name under `"0.5.0"` marks a
  `0.4.0` container that states the wrong version.
- `4.1.3-present` cannot tell which extension defines a value, so any name in `extensions` meets it.
- core-04 has `2.2-mediatype`, `2.2-content-hash`, `2.4.1-https` and `4.7.5-no-self` too. sipnab does not apply them to a
  `0.4.0` container, so the answer for one is the answer earlier releases gave.
- `3-duplicate-member` holds for every version: section 3 of core-05 and [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.html) both ask for unique member names.
- A signed container names its version inside the payload. A Signature Object with no
  `protected` member breaks section 5.2.1 of draft-ietf-vcon-vcon-core-04 in a `0.4.0` vCon, and sipnab refuses it there, as vcon-server does.
  Core-05 leaves the member out when the protected header is empty, so a `0.5.0` vCon reads the same layout.

The report also carries `notes`. A note does not change the verdict.

| Note | When |
|---|---|
| `4.1.16-validate` | A `__REDACTED_REF_n` in a string of a `0.5.0` container has no entry in `redacted_strings` |
| `6.2-not-verified` | A signature names its certificate chain by `x5u` alone, and sipnab fetched nothing: the report reads and checks the payload, and verifies no signature |
| `6.3-not-decrypted` | sipnab holds no key for an encrypted container: the report judges its layout and not the vCon inside |

- Section 4.1.16 of draft-ietf-vcon-vcon-core-05
  reads a reference with no entry as text a party wrote, not as a redaction, so the container
  is still valid.
- sipnab reads a reference anywhere in a string: `__REDACTED_REF_` and the
  digits after it. One to five digits with no leading zero can name an entry.
- A report fetches no `x5u`: a validator that dials the URL a container names would reach a host
  of the sender's choice. `--vcon-x5u-ca` lets the readers that verify fetch it. Every other reader refuses such a signature
  unless that key or flag allows a fetch.
- For an encrypted container without a key, the report applies section 6.3 of core-05 to the JWE in General JSON Serialization:
  `unprotected` is an object, `iv`, `ciphertext`, `tag` and `aad` are base64url, each recipient has a `header` object,
  no header member is in two places, `enc` is in a shared header and `alg` is in a shared header or in every recipient,
  and `uuid` is a uuid, with or without hyphens. Its finding carries the id `6.3-layout`.
- sipnab refuses a container that names an extension in `critical` that it does not support, as section 4.1.4 asks.
  The file-only key `[vcon_input] supported_critical` lists more names sipnab treats as supported,
  for a deployment whose consumer of the container implements them, as vcon-server's `supported_critical` does.
- The REST API and the MCP tool give the same report. The REST API answers `400` to a body sent as
  `application/vcon+gzip` that is not gzip.

sipnab does not check every rule of core-05. A valid report does not promise
that vcon-server stores the container.

- sipnab gives the same answer as vcon-server 0.5.0 to each of the 151 core-05 conformance vectors of that release. Later releases of vcon-server have more vectors.
  [`tests/fixtures/vcon-conformance/core-05/sipnab.json`](https://github.com/NormB/sipnab/blob/main/tests/fixtures/vcon-conformance/core-05/sipnab.json) would list each vector where sipnab
  gives another answer, with the reason, and lists none.

Read on for what the container means once you hold one.

### Redact a container

`--redact` keeps only what sipnab knows to be free of identity, and takes
everything else out of every container the run writes. It deletes digest
credentials, keys, message bodies and audio. [What redaction keeps](#what-redaction-keeps) is the list.
Only the written container changes: the TUI, the reports, every analysis, the log
and the answers of `--api` and `--mcp` keep the real values.

**Export again what 0.6.0 or an earlier release redacted.** Those releases left
identities in the message trace, the SDP and the report.

In a container of syntax `0.5.0`, the default, sipnab redacts as
[section 4.1.16](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.16)
of draft-ietf-vcon-vcon-core-05 asks. A reference `__REDACTED_REF_n` stands in
place of each substring it takes out, and `redacted_strings` gives each
reference its type and no original. The committed call [`tests/fixtures/sip_call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip_call.pcap), exported with `--redact`,
has this `subject` and `redacted_from`, these first seven of its 20 `redacted_strings`, and these first two parties, the caller and the callee.
The third party, sipnab as observer, holds `__REDACTED_REF_7`, the name of the host that ran it:

```json
{"subject":"SIP call __REDACTED_REF_1@__REDACTED_REF_2","redacted_from":{"type":"UNSPECIFIED"},
 "redacted_strings":[{"ref":1,"type":"UNSPECIFIED"},{"ref":2,"type":"LOC_INFO"},{"ref":3,"type":"CONTACT_INFO"},
                     {"ref":4,"type":"UNSPECIFIED"},{"ref":5,"type":"CONTACT_INFO"},{"ref":6,"type":"LOC_INFO"},{"ref":7,"type":"LOC_INFO"}]}
```

```json
[{"sip":"sip:__REDACTED_REF_3@__REDACTED_REF_2","validation":"none","sip_contact":"<sip:__REDACTED_REF_3@__REDACTED_REF_2:5060>","sip_user_agent":"sipnab __REDACTED_REF_4"},
 {"sip":"sip:__REDACTED_REF_5@__REDACTED_REF_6","validation":"none","sip_contact":"<sip:__REDACTED_REF_5@__REDACTED_REF_6:5060>"}]
```

- A user part, a number and a display name are `CONTACT_INFO`. A host name and an
  IP address are `LOC_INFO`. A Call-ID and everything else sipnab takes out
  are `UNSPECIFIED`.
- One substring has one reference throughout its container: `__REDACTED_REF_2` above
  is the same host in the subject and in the party.
- `--redact-keep-prefix` keeps the leading digits of a number before its reference,
  as in `tel:+1415__REDACTED_REF_4`.
- `redacted_from` has no `uuid`: sipnab wrote no container of the call that keeps the values.
  Its `type` is `UNSPECIFIED`, the value of
  [section 4.8.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.8.2) for a redaction of several types.
- [`--vcon-validate`](#check-a-container-before-a-store-gets-it) reports
  no note for a container sipnab redacted. vcon-server's masked view shows a party
  whose number, address or name holds a reference as `number redacted`, `address redacted` or `name redacted`.
- `-I`, vCon analysis and the TUI show a rebuilt message's references as they are, and say how many the container holds.
  - `-I` logs one line: how many references, and how many have no `redacted_strings` entry. It is a warning when any has none, and shows with `SIPNAB_LOG=info` otherwise.
  - Section 4.1.16 makes a reference with no entry literal text, not a redaction.
  - The `rebuilt_from_vcon` finding carries the same line, and the validator's note for each reference with no entry.

References replace the keyed pseudonyms of earlier releases, which
[section 5.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-5.4)
does not recommend. What that changes:

- Each container numbers its references from 1. One subscriber has a different
  reference in two containers, so containers no longer join on a redacted identity,
  and an address no longer keeps its subnet.
- `--redact-map` writes a reference as the row `<uuid>/__REDACTED_REF_n`, with the
  container's uuid, and the original after a tab. A line break in the original is
  written `\n`.
- sipnab names the file `<uuid>.vcon.json`, after the redacted `uuid`, with `syntax`
  `0.5.0` and `0.4.0`. The name says nothing about the Call-ID or its host.
  `--redact-key-file` keeps the name the same across re-exports.
- [`[vcon] syntax = "0.4.0"`](#write-the-previous-syntax-for-a-store-that-needs-it) writes the
  keyed pseudonyms, since core-04 defines no `redacted_strings`. One key gives a number, a name,
  an address and a Call-ID the pseudonym that earlier releases gave it.

The draft leaves two points open. sipnab settles each as vcon-server 0.5.0 does,
so the store reads what sipnab writes the way sipnab means it:

- **The end of a reference.** The draft writes a reference as the pattern
  `__REDACTED_REF_\d{1,5}$`, and does not say what `$` anchors. sipnab and vcon-server read
  `__REDACTED_REF_` and the whole run of digits after it, anywhere in a string.
  The writer never gives a reference a number that text in the container already shows,
  writes an entry only for a reference the container holds, and gives no `ref` twice.
  Past `__REDACTED_REF_99999`, the bound `MAX_REDACTED_REF` (99999) of section 4.8.1, sipnab removes the substring and writes no reference.
- **The registry of types.** The draft asks IANA for a registry the working group
  has not created. sipnab writes only the ten values of section 4.8.2 and uses three
  of them. vcon-server writes the same ten and reads a value it does not know as `UNSPECIFIED`.

#### What redaction keeps

A value stays only when it is on sipnab's list. sipnab replaces or removes everything
else, so a header, a parameter or an SDP attribute that it has never seen
does not pass through. This holds for `0.5.0` and `0.4.0`.

These parts of the container stay:

| Stays | What sipnab replaces or removes beside it |
|---|---|
| Method, status code, SIP version | A method sipnab does not know |
| `CSeq`, `RSeq`, `RAck` and `sip_cseq` up to six digits | The start of a longer series, which can be a telephone number: sipnab writes another number and keeps the steps |
| A standard reason text, such as `Busy Here` or `Normal call clearing` | Any other reason text |
| Time of each message, start and duration of the call | -- |
| Transport and ports | Addresses and host names |
| The form of a URI: scheme, `transport`, `lr`, `user=phone` | User, password, host, and each parameter and header sipnab does not know |
| `verstat`, and the `result` and `attestation` of the STIR report | The PASSporT, `orig_tn` and `dest_tn` |
| The product a `User-Agent` names, when sipnab knows it | Its version and the text after it |
| Which message came from which party, `disposition`, transfers, holds | Names and numbers of the parties, `campaign`, `skill`, `interaction_id` |
| Numbers of the diagnosis and the media quality | The SSRC of a stream, `hints`, `mos_note` and `media_note`, whose text quotes the call |
| The position of a frame in the capture | The path of the capture file and the hash of the frame |
| The time in the first 48 bits of the `uuid` | The rest of the `uuid`, except the bits of a [`uuid_domain`](config-reference.md#sections) |
| The names of your rules and filters in `tags` | -- |

sipnab removes the following and leaves no reference:

- message bodies (`body`), so the text of a MESSAGE, a location (PIDF-LO), a contact card (`text/vcard`), SIPREC metadata and ISUP,
- key presses (`keydown`, `keyup`),
- audio, and the text of a text dialog,
- the attachments of [`sip_messages`](#the-invite-and-the-final-response),
- every attachment and analysis that is not sipnab's own.

Of an SDP body these lines stay:

| Line | Stays | What sipnab replaces |
|---|---|---|
| `v=`, `b=`, `t=0 0` | A number up to six digits | A longer number, and any other `t=` |
| `m=` | Media, port, protocol, and each format that is static or has an `rtpmap` | A word or a format sipnab does not know |
| `o=` | The form; the version counts from 0 | User, session number and address |
| `c=` | The form, and the hold address `0.0.0.0` | The address |
| `a=` | Direction, `rtpmap`, `fmtp`, `ptime`, `rtcp`, `setup`, `group`, `mid`, T.38, and the ports and types of a candidate | Addresses, SSRCs, candidate priorities, `cname`, `label`, fingerprints, `ice-ufrag` and every attribute sipnab does not know |
| `a=crypto`, `a=ice-pwd`, `a=key-mgmt`, `k=` | The name of the line | `[redacted]` stands for the key |
| `s=`, `i=`, `u=`, `e=`, `p=`, `r=`, `z=` | The letter | The text |

Of a header these parts stay. Where a row says that words stay, sipnab replaces a
word it does not know:

<!-- Generated: header_table() in src/output/redact/allow.rs. A test compares the two. -->

| What stays | Headers |
|---|---|
| Words sipnab knows; parameters: `q`, `charset`, `boundary`, `version`, `base`, `type` | `Accept`, `Content-Type` |
| The form of each address, the port and the parameters sipnab knows | `Accept-Contact`, `Alert-Info`, `Call-Info`, `Contact`, `Diversion`, `Error-Info`, `From`, `History-Info`, `P-Asserted-Identity`, `P-Associated-URI`, `P-Called-Party-ID`, `P-Preferred-Identity`, `P-Served-User`, `Path`, `Record-Route`, `Refer-To`, `Referred-By`, `Reject-Contact`, `Remote-Party-ID`, `Reply-To`, `Route`, `Service-Route`, `To` |
| Words sipnab knows; parameters: `q` | `Accept-Encoding` |
| Which values are equal | `Accept-Language`, `Accept-Resource-Priority`, `Additional-Identity`, `Attestation-Info`, `Cellular-Network-Info`, `Content-ID`, `Content-Language`, `DC-Info`, `Encryption`, `Feature-Caps`, `Geolocation`, `Geolocation-Error`, `Hide`, `Identity`, `Identity-Info`, `Organization`, `Origination-Id`, `P-Access-Network-Info`, `P-Asserted-Service`, `P-DCS-Billing-Info`, `P-DCS-LAES`, `P-DCS-OSPS`, `P-DCS-Redirect`, `P-DCS-Trace-Party-ID`, `P-Preferred-Service`, `P-Private-Network-Indication`, `P-Profile-Key`, `P-Refused-URI-List`, `P-User-Database`, `P-Visited-Network-ID`, `Permission-Missing`, `Policy-Contact`, `Policy-ID`, `Priority-Share`, `Priority-Verstat`, `Reason-Phrase`, `Refer-Events-At`, `Relayed-Charge`, `Resource-Priority`, `Resource-Share`, `Response-Key`, `Response-Source`, `Restoration-Info`, `Security-Client`, `Security-Server`, `Security-Verify`, `Service-Interact-Info`, `SIP-ETag`, `SIP-If-Match`, `Subject`, `Suppress-If-Match`, `Timestamp`, `Trigger-Consent`, `User-to-User` |
| Words sipnab knows | `Allow`, `Content-Encoding`, `Geolocation-Routing`, `Info-Package`, `MIME-Version`, `P-Answer-State`, `P-Early-Media`, `Priority`, `Proxy-Require`, `Recv-Info`, `Refer-Sub`, `Request-Disposition`, `Require`, `Supported`, `Unsupported` |
| Words sipnab knows; parameters: `id`, `call-id`, `to-tag`, `from-tag`, `include-session-description` | `Allow-Events`, `Event` |
| Words sipnab knows; parameters: `require` | `Answer-Mode`, `Priv-Answer-Mode` |
| None: sipnab removes the header | `Authentication-Info`, `Authorization`, `P-Media-Authorization`, `Proxy-Authenticate`, `Proxy-Authentication-Info`, `Proxy-Authorization`, `WWW-Authenticate` |
| The `@` | `Call-ID`, `In-Reply-To` |
| Words sipnab knows; parameters: `handling` | `Content-Disposition` |
| The number, up to six digits | `Content-Length`, `Expires`, `Flow-Timer`, `Max-Breadth`, `Min-Expires`, `Min-SE` |
| Numbers up to six digits, the steps of longer ones, and a method sipnab knows | `CSeq`, `RAck` |
| The date | `Date` |
| The `@`; parameters: `to-tag`, `from-tag`, `local-tag`, `remote-tag`, `early-only` | `Join`, `Replaces`, `Target-Dialog` |
| The number, up to three digits | `Max-Forwards` |
| Parameters: `ccf`, `ecf`, `ccf-2`, `ecf-2` | `P-Charging-Function-Addresses` |
| The parameters sipnab knows, `void` and the hop numbers | `P-Charging-Vector` |
| Parameters: `header`, `session`, `user`, `none`, `critical`, `id`, `history`, `off`, `full` | `Privacy` |
| Words sipnab knows; parameters: `cause`, `text`, `location` | `Reason` |
| The seconds and `duration` | `Retry-After` |
| The number up to six digits, and the steps of a longer one | `RSeq` |
| The product, if sipnab knows it | `Server`, `User-Agent` |
| The number, up to six digits; parameters: `refresher` | `Session-Expires` |
| A nil UUID; parameters: `remote`, `logme` | `Session-ID` |
| Words sipnab knows; parameters: `expires`, `retry-after`, `reason` | `Subscription-State` |
| The protocol and the port; parameters: `branch`, `received`, `rport`, `maddr`, `ttl`, `alias`, `keep`, `comp` | `Via` |
| The code, the port and a standard text | `Warning` |
| Which lines are equal, under the name `X-Redacted` | Every other header |

**What a reader can still learn.** The times, the duration, the ports, the products
and numbers up to six digits stay. Somebody who has another record of the
same call can match the two. `--redact-keep-prefix` leaves digits of each number.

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
| `audio` = `url` | sipnab writes the audio to a file beside the container. The file has the container's name with `.wav` in place of `.vcon.json` (`.ogg` with `audio_format = "opus"`): `1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json` gets `1-1966_10.0.2.20-1cc03f180ff8a774.wav`. An encrypting rule names the file by its hash instead (see [Encrypt what a rule writes](#encrypt-what-a-rule-writes)). The container's recording names `audio_url_base` followed by that file name, with the `content_hash` of the file and no body; the completeness block records `media: "referenced"`. sipnab writes the file and serves nothing: the operator's storage serves the URL. Turns audio retention on, as `inline` does |
| `audio_url_base` | For `audio = "url"`: the HTTPS base URL that serves the audio files. Required with `url`; core-05 section 2.4.1 requires HTTPS for a reference |
| `audio_format` | `wav` (the default): the recording is a WAV, `audio/x-wav`. `opus`: Ogg Opus, `audio/ogg`, about a fifth of the size. Needs `audio = "inline"` or `"url"`. See [Audio as Ogg Opus](#audio-as-ogg-opus) |
| `max_inline_media_mib` | The largest audio this rule's containers inline, in MiB. sipnab writes a call above it without its audio and the container records `media: "refused-over-budget"`. Unset: `--vcon-max-inline-media` |
| `live_audio` | `true`: serve each matching call's audio while it is in progress, over the REST API. See [Hear a call while it is in progress](#hear-a-call-while-it-is-in-progress) |
| `live_rtp` | A UDP `host:port`: send each matching call's audio there as RTP while it is in progress. See [Send a call's audio as RTP](#send-a-calls-audio-as-rtp) |
| `live_rtp_allow_remote` | `true`: let `live_rtp` name an address other than loopback. See [Send a call's audio as RTP](#send-a-calls-audio-as-rtp) |
| `live` | `true`: on a live capture, write each matching call's container as the call starts and rewrite it in place each time the call changes. See [Follow a call while it is in progress](#follow-a-call-while-it-is-in-progress) |
| `encrypt_to` | A PEM certificate, or a list of them. Set, the rule writes only the encrypted form, once, to every certificate's key. Needs `sign_key` and `sign_cert`. See [Encrypt what a rule writes](#encrypt-what-a-rule-writes) |
| `sign_key`, `sign_cert` | The PEM RSA or EC P-256 private key an encrypting or `sign_only` rule signs with, and its certificate chain, leaf first |
| `sign_only` | `true`: write the signed form alone, with no encryption. See [Sign without encrypting](#sign-without-encrypting) |
| `compress` | For an encrypting rule: `none` (the default) or `gzip`, which signs the gzip of the vCon instead of the vCon. See [Encrypt what a rule writes](#encrypt-what-a-rule-writes) |
| `sealed_updates` | What an encrypting rule writes when a call it already wrote changes: `new-uuid` (the default), `same-uuid` or `final-only`. No effect without `encrypt_to`. See [When an encrypted call changes](#when-an-encrypted-call-changes) |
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
  [When a container appears](#the-spool-contract-for-a-bridge-that-consumes-it).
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

### Audio as Ogg Opus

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

### Calls through a PBX or a B2BUA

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
#enrich-a-call-before-it-is-written, is linked from vcon.md, config-reference.md
and errors.md. Rewording it would change the anchor. -->
<!-- vale Google.Passive = NO -->

### Enrich a call before it is written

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
  - Under [`[vcon] syntax = "0.4.0"`](#write-the-previous-syntax-for-a-store-that-needs-it)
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

### Hear a call while it is in progress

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

### Send a call's audio as RTP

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

### Follow a call while it is in progress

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
- See [What it does with each container](#what-it-does-with-each-container).
- A rule with `encrypt_to` does not rewrite in place by default. See
  [When an encrypted call changes](#when-an-encrypted-call-changes).

### Encrypt what a rule writes

A rule with `encrypt_to` writes each container in the encrypted form of
[draft-ietf-vcon-vcon-core-05 section 6.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3).
So the spool, the forwarder's directories and the store hold nothing a reader
without the key can open:

```toml
[[vcon.rule]]
name       = "support"
when       = "@support"
dir        = "/var/spool/sipnab-vcon/support"
audio      = "inline"
encrypt_to = "/etc/sipnab/vcon-recipient.crt"
sign_key   = "/etc/sipnab/vcon-signing.key"
sign_cert  = "/etc/sipnab/vcon-signing.crt"
```

The draft requires the producer to sign a container before it encrypts it. So the
rule does both, in this order:

- sipnab signs the container with `sign_key` (JWS: `RS256` with an RSA key).
  - The signature carries the `sign_cert` chain in `x5c`, in the signature's unprotected `header`.
    - [core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2) requires it there.
  - The protected header holds `alg`.
- sipnab encrypts that signed container to the RSA key in the `encrypt_to`
  certificate.
  - It uses JWE: `RSA-OAEP` for the content key, `A256CBC-HS512` for the
    content.
  - It uses a fresh content key for every write.

**Compress before encrypting.**

- `compress = "gzip"` compresses the vCon with gzip ([RFC 1952](https://www.rfc-editor.org/rfc/rfc1952.html)) before sipnab signs it.
  - The JWS payload is then the gzip of the vCon, and the signature covers those bytes.
  - [core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2) allows this.
  - The encrypted form then names `cty: "application/vcon+gzip"`, the second value [section 6.3.1](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3.1) lists.
- Encrypted data does not compress, so a rule that wants a smaller file compresses before encryption.
- [Section 7.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-7.2) says applications SHOULD accept a gzip vCon and need not send one.
- `compress = "none"`, the default, writes the vCon uncompressed.
- sipnab writes no JWE `zip` header.

The file holds the JWE: `unprotected`, `recipients`, `iv`, `ciphertext` and
`tag`.

- Its `unprotected` header carries:
  - the container's `uuid`;
  - `enc: "A256CBC-HS512"`;
  - `cty: "application/vcon"`, or `application/vcon+gzip` with `compress = "gzip"`.
  - [core-05 section 6.3.1](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3.1) lists these.
  - A store and the forwarder's replace URL can use the uuid without the key.
- Each recipient's `header` carries `alg: "RSA-OAEP"`.
- With nothing left for a protected header to hold, the JWE has no `protected` member.
- sipnab's readers and the fetcher also open a container that carries `alg`
  and `enc` in a JWE `protected` member.
- They open one with `x5c` in the signature's protected header alone when
  the vCon inside names `0.4.0`
  ([The headers of a signed or encrypted `0.5.0` container](#the-headers-of-a-signed-or-encrypted-050-container)).
- sipnab names each file `<uuid>.vcon.json` rather than after the Call-ID.
  - A Call-ID can carry host names and addresses, and the file name is not encrypted.

**Decrypt one.**

- The recipient opens the container with the private key of
  the `encrypt_to` certificate.
- Then the recipient verifies the signature against the
  certificate in `x5c`.
- sipnab reads it back with `-I` and `--vcon-key`
  ([A signed, encrypted or compressed container](#a-signed-encrypted-or-compressed-container)).
- The working group's reference tool is the `vcon`
  command of [vcon-dev/vcon](https://github.com/vcon-dev/vcon).
  - It does this with `vcon decrypt <key> <cert>` and then `vcon verify <ca cert>`.

**Encrypt to several recipients.** `encrypt_to` takes a list of
certificates. sipnab encrypts the container once, with one content key, and
writes one entry per certificate in its `recipients` array
([RFC 7516 section 7.2.1](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1)).
Each recipient opens it with its own private key:

```toml
[[vcon.rule]]
name       = "support"
when       = "@support"
dir        = "/var/spool/sipnab-vcon/support"
encrypt_to = ["/etc/sipnab/vcon-store.crt", "/etc/sipnab/vcon-legal.crt"]
sign_key   = "/etc/sipnab/vcon-signing.key"
sign_cert  = "/etc/sipnab/vcon-signing.crt"
```

**Audio by URL.** With `audio = "url"`, an encrypting rule writes the audio
beside the container as its own JWE:

- sipnab encrypts it to the same `encrypt_to` certificates as the container, with one `recipients` entry for each.
  - Its plaintext is the WAV, or the Ogg Opus stream with `audio_format = "opus"`.
  - Its `unprotected` header carries `cty`, the media type of that plaintext, and no `uuid`.
  - sipnab encrypts it and does not sign it. The signed container names its `content_hash`.
- sipnab names it `<content_hash>.wav.jwe` or `<content_hash>.ogg.jwe`, by the hash of the file as written.
  - The name carries no Call-ID, for the reason the container's does not.
- The container's recording names:
  - `url`: `audio_url_base` followed by that file name;
  - `mediatype`: the media type of the audio inside, `audio/x-wav` or `audio/ogg`;
  - `content_hash`: the hash of the file as written, which is the ciphertext.
- Why the hash covers the ciphertext:
  - [core-05 section 2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.2) defines the hash over the body of the content at the `url`, and the body your storage serves is the JWE.
  - The draft does not say whether `mediatype` describes that body or the media inside it. sipnab names the media inside, which a reader needs after decrypting.
- Each write uses a fresh content key, so each write of a call writes a new file.
  - sipnab deletes none of them.
  - Under `sealed_updates = "new-uuid"`, the earlier instances name the earlier files. Under `same-uuid`, nothing names them.
- To read one, `--vcon-audio-fetch` fetches the file, checks its SHA-512 against the container's `content_hash`, and decrypts it with the private key of the `encrypt_to` certificate. See [Fetch the audio a vCon names](#fetch-the-audio-a-vcon-names).
  - `--vcon-fetch` fetches containers. It does not fetch the URLs inside them.

**What the keys must be.**

- `encrypt_to` and `sign_cert` hold PEM certificates. Each key is RSA, at
  least 2048 bits, or EC on the P-256 curve.
  - An RSA `sign_key` is 2048 to 8192 bits, and its public exponent is at
    least 65537: `MIN_RSA_SIGNING_EXPONENT_BITS` (17) bits.
  - An RSA recipient's entry names `alg: "RSA-OAEP"`, the value core-05
    section 6.3.3 names.
  - An EC recipient's entry names `alg: "ECDH-ES+A256KW"` and carries the
    `epk`, the ephemeral key sipnab agreed the key-encryption key with
    ([RFC 7518 section 4.6](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6)).
    sipnab wraps the content key with AES key wrap
    ([RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.html)).
- `sign_key` is a PEM private key, readable by its owner only:
  - RSA (`PRIVATE KEY` or `RSA PRIVATE KEY`), which signs `RS256`, the value
    core-05 section 6.2.2 names;
  - EC P-256 (`PRIVATE KEY` or `EC PRIVATE KEY`), which signs `ES256`
    ([RFC 7518 section 3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4)).
    Section 6.2.2 says `alg` SHOULD be `RS256`, so a reader that knows only
    `RS256` cannot verify it. See [Which key to choose](#which-key-to-choose).
  - ML-DSA (`PRIVATE KEY`), from 0.6.0 on, the post-quantum signature of
    [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). It signs
    `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, after its parameter set
    ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).
  - The first certificate in `sign_cert` must be that key's certificate.
- A reader verifies a signature with the algorithm of the certificate's key.
  sipnab refuses an `alg` that is not that algorithm.
- `--vcon-key` and `--vcon-fetch-decrypt-key` take an RSA or an EC P-256
  private key, and open the entry for that key. From 0.6.0 on, an RSA key
  has to have 2048 to 8192 bits, as for `encrypt_to`. Earlier releases also
  open a container with a key of 1024 bits or more.
- **On sipnab 0.5.247 or earlier, use an EC P-256 key for `encrypt_to`.** An
  RSA recipient key works, but sipnab opens a container with its private key
  (`--vcon-key`, `--vcon-fetch-decrypt-key`) through the `rsa` crate, in
  [`src/output/vcon_jose.rs`](https://github.com/NormB/sipnab/blob/main/src/output/vcon_jose.rs).
  - Releases through 0.5.247 use `rsa` 0.9, which has the advisory
    RUSTSEC-2023-0071, a timing side channel in RSA decryption. The
    releases after it to 0.5.304 use `rsa` 0.10.0, the release that fixes it,
    and from 0.6.0 on sipnab uses `aws-lc-rs`. The rest of this list does
    not apply to them.
  - The attack needs the attacker to choose the ciphertext of many
    decryption calls and time each one. A file read with `-I` gives nobody that, and a store read by
    `--vcon-fetch` sees only when the next request comes.
  - `POST /v1/vcon/validate`, `POST /v1/vcon/analyze` and the MCP vCon tools
    open a container the caller sends. With an RSA `--vcon-key`, a client
    holding the API key or MCP access can send ciphertext of its choosing and
    time the answers, at the rate limit.
  - The risk is low, not zero. With an RSA key on those releases, give the API key and MCP
    access only to clients you would trust with what the key decrypts, and
    fetch only from a store you trust.
  - An EC P-256 recipient key uses `ECDH-ES+A256KW` and no `rsa` private-key
    operation.
  - Signing is not affected: an RSA `sign_key` signs `RS256` through the
    `aws-lc-rs` crate. An EC P-256 `sign_key` signs `ES256`; see the note on
    section 6.2.2 above.
  - sipnab's only other `rsa` private-key use is `--tls-key`, in
    [`src/analysis_crypto/rsa_key.rs`](https://github.com/NormB/sipnab/blob/main/src/analysis_crypto/rsa_key.rs).
- sipnab does not check who issued either certificate or when it expires.
  - Whoever decrypts a container decides whether to trust the signer's chain.
  - The fetcher checks it with `--vcon-fetch-signer-ca` and
    `--vcon-fetch-signer-sha256` (see [Check who signed it](#check-who-signed-it)).

**What it refuses at startup**, naming the rule:

- `encrypt_to` without `sign_key` and `sign_cert`, or either of those without
  `encrypt_to`
- a key or certificate file that sipnab cannot read, that holds no key or certificate,
  or that holds a key sipnab cannot use there: `sign_key` takes RSA of at least
  2048 bits, EC P-256 or ML-DSA, and `encrypt_to` takes RSA or EC P-256
- an RSA `sign_key` under 2048 bits, which the refusal names with its size;
  one over 8192 bits; or one whose public exponent is under 65537
- an empty `encrypt_to` list
- a `sign_cert` whose first certificate is not the certificate of `sign_key`
- a `sign_key` that other users can read (`chmod 600` it)
- a `compress` other than `none` or `gzip`, or `compress` on a rule without
  `encrypt_to`

Every other rule key works with `encrypt_to`.

- A `live = true` rule writes a new encrypted container each time the call
  changes. [When an encrypted call changes](#when-an-encrypted-call-changes)
  says what that container is.
- Enrichment services receive the call before sipnab encrypts it, as without `encrypt_to`.

**Set the keys once for every rule.** `encrypt_to`, `sign_key`, `sign_cert`
and `compress` in the `[vcon]` section are the values of each rule that does
not set its own. A rule's own value overrides the section's, key by key:

```toml
[vcon]
encrypt_to = "/etc/sipnab/vcon-recipient.crt"
sign_key   = "/etc/sipnab/vcon-signing.key"
sign_cert  = "/etc/sipnab/vcon-signing.crt"
compress   = "gzip"

[[vcon.rule]]
name = "support"
when = "@support"
dir  = "/var/spool/sipnab-vcon/support"

[[vcon.rule]]
name       = "legal"
when       = "@legal"
dir        = "/var/spool/sipnab-vcon/legal"
encrypt_to = "/etc/sipnab/vcon-legal.crt"
compress   = "none"
```

Here both rules sign with the section's key. `support` encrypts to the
section's certificate with gzip, and `legal` to its own certificate without
it. A rule encrypts when it has an `encrypt_to`, its own or the section's, so
with `[vcon] encrypt_to` set every rule encrypts. The section's `sign_key`,
`sign_cert` and `compress` apply only to a rule that encrypts: without
`[vcon] encrypt_to`, a rule with no `encrypt_to` of its own writes the
unsigned form. The rule `--export-vcon-when` with `--export-vcon-dir` makes
takes none of them. sipnab refuses at startup a `[vcon] compress` other than
`none` or `gzip`. `sealed_updates` is not one of the section's keys: each rule
sets its own.

#### Which key to choose

Use RSA keys of at least 2048 bits, for `sign_key` and for every `encrypt_to`
certificate.

- They write the algorithms core-05 recommends:
  - `RS256` for the signature, which
    [section 6.2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.2)
    says `alg` SHOULD be;
  - `RSA-OAEP` for each recipient, with `A256CBC-HS512` for the content, which
    [section 6.3.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3.3)
    says a producer SHOULD use.
- A reader that implements only those algorithms verifies and opens what
  sipnab writes.
  - vcon-server 0.5.0 verifies `RS256` against its `signatures.trusted_keys`
    ([Store sipnab's vCons in vcon-server](vcon-server-store.md#signed-and-encrypted-containers)).
- An EC P-256 key still works, and writes what it wrote before: it signs
  `ES256` and takes `ECDH-ES+A256KW`. Both are outside the draft's SHOULD.
  - sipnab logs one warning at startup for each rule with an EC key. The
    warning names the algorithm the draft recommends and the RSA key that
    writes it.
  - `--vcon-resign-key` with an EC key logs the same warning.
  - Choose EC only for readers you know verify `ES256` and open
    `ECDH-ES+A256KW`, such as sipnab.
- sipnab reads both, whichever key it signs with: `RS256` and `ES256`
  signatures, and `RSA-OAEP`, `ECDH-ES+A256KW` and `ECDH-ES` recipients.
- From 0.6.0 on, choose an ML-DSA key for `sign_key` when a signature has to
  hold against a quantum computer, such as in an archive you keep for
  many years. See [Use a post-quantum signature](#use-a-post-quantum-signature).

#### Use a post-quantum signature

Whoever has a large quantum computer can forge RSA and ECDSA signatures. ML-DSA
([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) resists one. From 0.6.0 on, sipnab signs with it wherever it signs a
vCon or a statement: `sign_key` of a rule, `--vcon-resign-key` and
`--vcon-forward-scitt-sign-key`. It verifies it wherever it reads a signature.

Make a key and a certificate with OpenSSL 3.5 or later:

```sh
openssl req -x509 -newkey ML-DSA-65 -noenc -days 365 -subj "/CN=sipnab signer" -keyout signer.key -out signer.crt
```

- The key decides the algorithm: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, the
  JOSE names of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html). The
  certificate is as [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)
  describes. sipnab reads a key file with the seed, the expanded key or both.
- `ML-DSA-65` is a good first choice. `ML-DSA-87` is stronger and larger.
- The signature is larger: 3309 bytes for `ML-DSA-65`, against 256 bytes for
  RSA with 2048 bits. The certificate in `x5c` grows too.
- core-05 section 6.2.2 says `alg` SHOULD be `RS256`, so sipnab logs the
  warning it logs for an EC key. A reader has to know RFC 9964 to verify the
  signature. Earlier releases of sipnab refuse it, and so does vcon-server
  0.5.0.
- **Encryption stays classical.** There is no final standard that says how to
  encrypt JOSE, and so a vCon, with ML-KEM (FIPS 203). sipnab makes no format
  of its own, and refuses an ML-DSA certificate in `encrypt_to`. Whoever keeps
  an encrypted vCon now can read it once a quantum computer breaks RSA or
  P-256. Keep encrypted containers where only their readers can copy them.

#### Which signature algorithms count

From 0.6.0 on, `--signature-algorithms` or `[signatures] algorithms` names the
signature algorithms that count. Without it, every one that sipnab knows does:
`RS256`, `ES256`, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. To refuse every
signature that a quantum computer can forge:

```toml
[signatures]
algorithms = ["ML-DSA-65", "ML-DSA-87"]
```

The list alone does not say who signed. An unsigned vCon, or one signed with
anyone's ML-DSA key, still passes. Use it with `--vcon-signer-ca` or
`--vcon-signer-sha256`, which refuse both.

- **sipnab refuses a signed vCon** whose signature uses another algorithm, and
  the message names the algorithm and the setting. sipnab never reads it as if
  it had no signature.
  - Where a vCon has several signatures, one allowed signature that verifies is
    enough. The ones by another algorithm count for nothing, also by one that
    sipnab does not know.
  - The list judges the outermost signed layer. sipnab reads an old
    `RS256` vCon inside a layer that ML-DSA signed, because the outer signature
    covers all of its bytes.
  - With `--vcon-signer-ca` or `--vcon-fetch-signer-ca`, an allowed
    algorithm must have signed the certificates of the signer's chain too: `RS256`
    stands for RSA signatures and `ES256` for ECDSA.
- **A signing key** of another algorithm stops the run before anything is
  signed: `sign_key`, `--vcon-resign-key`, `--vcon-forward-scitt-sign-key`.
- To sign old containers again with ML-DSA, allow both for that run:
  `--vcon-resign old.vcon.json --signature-algorithms RS256,ML-DSA-65`.
- sipnab logs the list at startup, and the algorithm of each signature: in the
  `Opened from` sentence of [A signed, encrypted or compressed container](#a-signed-encrypted-or-compressed-container), in the
  answers that carry `signature_algorithm`, and in the `algorithm` of a
  [SCITT statement](#register-lifecycle-statements-with-a-transparency-service).
- The setting is about the signatures on vCons and statements. TLS has its
  own, [`--tls-profile`](post-quantum-tls.md).

#### When an encrypted call changes

A rule rewrites a call's container when the call changes after sipnab wrote it.

- A `live = true` rule rewrites it on every change.
- Any other rule on a live capture rewrites it on a late change. A `BYE` after
  an idle write is one. A retransmitted final response is another.

[Section 4.1.9 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.9)
rules that out for a signed or encrypted container.

- A change invalidates the container.
- So the draft requires a new vCon instance version for each change.
- It says the new version SHOULD name the prior one by its uuid.
- A rule without `encrypt_to` writes the unsigned form. The draft lets a
  producer modify that form, so such a rule rewrites it in place.

`sealed_updates` sets what an encrypting rule does instead. A rule that does
not set it uses `new-uuid`, whether its `encrypt_to` is its own or the
section's.

| Value | What the rule writes |
|-------|----------------------|
| `new-uuid` (the default) | Each later version of the call is a new instance in a new file, `<uuid>.vcon.json`. Its `amended_from` object names the uuid of the version before it. It keeps the first version's `created_at`, and its `updated_at` is when sipnab wrote it. The earlier files stay |
| `same-uuid` | Each later version replaces the file under the same uuid. This departs from section 4.1.9. It also departs from [section 4.1.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.2), which requires every uuid to be globally unique. sipnab logs one warning at startup naming the rule |
| `final-only` | Nothing while the call is in progress. One encrypted container once every leg has ended, and none after it. When the run ends during a call, sipnab writes that call once then, and its completeness block records `call_ended: false` |

sipnab refuses at startup any other `sealed_updates` value, naming the three.

**The uuid of a later version.**

- The first version has the call's uuid.
- The uuid of version *n* (1, 2 and so on) keeps the first uuid's 48-bit timestamp.
- It takes its other 74 bits from SHA-256 over the word `amended`, the first uuid and *n*.
- It depends on nothing else. So two runs over the same capture write the same
  chain of uuids.
- Under `[vcon] uuid_domain`, version *n* keeps the first uuid's timestamp and
  the domain's 62 bits, and takes `rand_a` from the same SHA-256. See
  [The uuid under a domain](#the-uuid-under-a-domain).

To read a call's latest version, follow the chain. The latest version is the
one that no other version names in `amended_from`.

### Sign without encrypting

A rule with `sign_only = true` writes the signed form of
[draft-ietf-vcon-vcon-core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2)
alone: a JWS with no encryption.

```toml
[[vcon.rule]]
name      = "archive"
when      = "@support"
dir       = "/var/spool/sipnab-vcon/archive"
sign_only = true
sign_key  = "/etc/sipnab/vcon-signing.key"
sign_cert = "/etc/sipnab/vcon-signing.crt"
```

- sipnab signs each container as an encrypting rule does: `RS256` with an RSA
  `sign_key` (an EC P-256 key signs `ES256`, and an ML-DSA key the algorithm
  of its name; see [Which key to choose](#which-key-to-choose)), the `sign_cert` chain in
  `x5c`, the uuid in the signature's `header`.
- `compress = "gzip"` signs the gzip of the vCon, as for an encrypting rule.
- sipnab names each file `<uuid>.vcon.json`, and `sealed_updates` applies,
  as for an encrypting rule.
- The rule takes `sign_key`, `sign_cert` and `compress` from `[vcon]`. It
  never takes `[vcon] encrypt_to`: it asked for the signed form alone.
- sipnab refuses at startup:
  - `sign_only` beside the rule's own `encrypt_to`;
  - `sign_only` with no `sign_key` or no `sign_cert`.
- Signing stays opt-in. `sign_key` without `encrypt_to` or `sign_only` is
  still refused.
- Anyone can read the container: the signature protects its integrity, not
  its content.
- With `audio = "url"`, the rule writes the audio file beside the container as
  it is, a WAV or an Ogg stream, not as a JWE: it has no recipient to encrypt to.
  - The signed container's recording names the file's URL and the SHA-512 of the
    file in `content_hash`. The signature covers that hash, so a changed file no
    longer matches it.
- `-I` and the other readers verify it with no key: see
  [A signed, encrypted or compressed container](#a-signed-encrypted-or-compressed-container).

**What the signature says.**

- It says the holder of `sign_key` wrote these bytes, and that nobody changed
  them since.
- It attests sipnab's record of what it observed. It does not attest who took
  part in the call, or that they wrote anything.
- The container names sipnab as its observer party. The parties are what the
  From and To headers said, not identities anyone established.

### Name the chain by URL

[Section 6.2.2 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.2)
has each signature carry its certificate chain in `x5c`, or name it by an
HTTPS URL in `x5u`.

- A rule's `sign_cert_url` writes `x5u` beside the `x5c`:

  ```toml
  [[vcon.rule]]
  name          = "archive"
  when          = "@support"
  dir           = "/var/spool/sipnab-vcon/archive"
  sign_only     = true
  sign_key      = "/etc/sipnab/vcon-signing.key"
  sign_cert     = "/etc/sipnab/vcon-signing.crt"
  sign_cert_url = "https://pki.example.com/vcon-signing.pem"
  ```

  - sipnab keeps the `x5c`, so a reader with no network access still
    verifies the signature.
  - sipnab refuses at startup a URL that is not `https://`, and
    `sign_cert_url` on a rule that does not sign.
  - sipnab serves nothing at the URL: put the PEM chain there yourself.
- A reader verifies a signature that carries `x5c` with it, and fetches
  nothing.
- For a signature with `x5u` and no `x5c`, from another producer:
  - `--vcon-x5u-ca <FILE|system>` (`[vcon_input] x5u_ca`) lets the readers
    fetch the chain over HTTPS, trusting a server that chains to the CA in
    the file, or to the host's CA bundle with `system`.
  - sipnab reads at most 256 KiB of the answer and waits at most 10 seconds,
    and fetches each URL once per run.
  - Without the flag sipnab fetches nothing, and refuses the container naming
    the flag. A container someone hands to the REST reader never makes the
    server connect anywhere unless its operator gave the flag, and one an MCP
    tool reads never does.
  - sipnab refuses an `x5u` that is not `https://` before any fetch.
  - The signature must verify against the first certificate the URL serves.
    `--vcon-signer-ca` and `--vcon-signer-sha256` then check that chain, as
    they check an `x5c`.

**Publish the chain, and check it.** sipnab writes the URL and serves nothing
there. Copy the PEM chain that `sign_cert` names to the HTTPS server, at the
path in `sign_cert_url`, and fetch it back the way a reader does:

```sh
curl -s --cacert ca.pem https://127.0.0.1:18443/pki/vcon-signing.pem | cmp - vcon-signing.crt && echo served
```

On 2026-11-03 this ran against the Python HTTPS server shown under
[Fetch the audio a vCon names](#fetch-the-audio-a-vcon-names), with
`sign_cert_url = "https://127.0.0.1:18443/pki/vcon-signing.pem"` and a private
CA in `ca.pem`. sipnab writes `x5u` and `x5c` in the signature's unprotected
`header`. A container from that rule, with its `x5c` removed to stand for
another producer's, read this way:

| Reader | Result |
|---|---|
| `sipnab -N -I x5u-only.vcon.json --json-dialogs` | Refused, exit `1`: the message says the signature names its certificate by `x5u` and carries no `x5c`, and to give `--vcon-x5u-ca <FILE\|system>` |
| the same with `--vcon-x5u-ca ca.pem` | Read: `{"call_id":"1-1966@10.0.2.20","msg_count":6,"input_origin":"vcon"}`, exit `0` |
| the same with `--vcon-x5u-ca system` | Refused: `x5u "https://127.0.0.1:18443/pki/vcon-signing.pem": sending: invalid peer certificate: UnknownIssuer`, exit `1`, because the host's CA bundle does not hold the private CA |

### Re-sign for a long-term archive

A signing certificate expires in a few years, and an archive may keep a vCon
for ten or more.
[Section 6.2.3 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.3)
keeps its integrity by nesting: before the signing certificate of JWS1
expires, the archive verifies the vCon and signs JWS1 whole as the payload of
a new JWS2, and so on for the life of the archive.

`--vcon-resign` does one step:

```sh
sipnab --vcon-resign signed/0158a120-0392-8337-ae55-829bc914b643.vcon.json --vcon-resign-key archive.key --vcon-resign-cert archive.crt --vcon-resign-out archived.vcon.json
```

```text
INFO sipnab::app::bootstrap: --vcon-resign: wrote 'archived.vcon.json'
```

- sipnab verifies every signed layer of the input. With `--vcon-signer-ca` or
  `--vcon-signer-sha256`, it also checks the outermost signer.
- The outermost signing certificate must be within its validity period now.
  Section 6.2.3 re-signs before it expires, so sipnab refuses an expired one.
- The new JWS carries the input byte for byte as its payload. Its signature
  `header` carries the new signer's `x5c` and the vCon's uuid.
- The new key signs `RS256` (RSA), `ES256` (EC P-256) or, from 0.6.0 on,
  `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`. Any but an RSA key logs a
  warning: core-05 section 6.2.2 recommends `RS256`
  ([Which key to choose](#which-key-to-choose)).
- **Sign an archive again with ML-DSA** and its old signatures hold against a
  quantum computer that comes later: the new signature covers the old
  container whole. Do it before that computer exists. See
  [Use a post-quantum signature](#use-a-post-quantum-signature).
- sipnab writes the result mode `0600`, and never replaces a file that exists.
- It refuses an unsigned or encrypted input: section 6.2.3 re-signs the signed
  form.

Every reader walks the nesting, `-I` among them, up to 16 signed layers, and
refuses a container with more.
To read one:

```sh
sipnab -N -I archived.vcon.json --json-dialogs --no-cli-print --quiet | jq -c '{call_id, msg_count}'
```

```text
{"call_id":"1-1966@10.0.2.20","msg_count":6}
```

- Each layer's signature must verify.
- `--vcon-signer-ca` and `--vcon-signer-sha256` check the outermost signer.
  The section says the inner layers are then "assumed to have valid
  integrity", so an inner certificate that has expired since does not stop
  the read.

### Fetch the audio a vCon names

A rule with `audio = "url"` writes each recording beside its container, and
the container names it by `url`, `mediatype` and `content_hash`. An
encrypting rule writes the file as its own JWE.
`--vcon-audio-fetch` gets the audio back from a container and its key:

```sh
sipnab --vcon-audio-fetch fetched/0158a120-0392-891a-9455-bc2e6fad94df.vcon.json --vcon-audio-fetch-out audio --vcon-key recipient.key
```

```text
INFO sipnab::app::bootstrap: --vcon-audio-fetch: wrote 'audio/0158a120-0392-891a-9455-bc2e6fad94df-dialog0.wav'
```

The `INFO` line shows with `SIPNAB_LOG=info`. For each recording Dialog
Object with a `url`, sipnab:

1. Opens the container the way `-I` does: unsigned, signed, encrypted or gzip, with `--vcon-key`, `--vcon-signer-ca` and `--vcon-signer-sha256`, or their `[vcon_input]` keys.
2. Fetches the file over `https://`, trusting the host's CA bundle, `--vcon-audio-fetch-ca` alone, or `--vcon-audio-fetch-extra-ca` as well.
   - sipnab refuses a `url` that is not `https://` without connecting. [Section 2.4.1 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.4.1) requires HTTPS for retrieval, to protect the privacy of the file's contents.
   - With `--vcon-audio-fetch-local`, sipnab reads the file from the directory that holds the container instead, by the last segment of the `url`: for a spool whose files your storage does not serve yet.
3. Checks the file against the `content_hash`, the hash of the file as written ([section 2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.2)), before anything else reads it. sipnab refuses a file that does not match, names the dialog, and writes nothing for it.
   - A `content_hash` is one token or an array of tokens. sipnab checks every `sha512-` token, skips tokens of other algorithms, and refuses a recording whose `content_hash` has no `sha512-` token.
4. Decrypts a JWE with the key that opens the container, through the same code. Its `cty` must be the recording's `mediatype`.
5. Writes the audio to `<uuid>-dialog<N>.wav`, or `.ogg` for `audio/ogg`, in `--vcon-audio-fetch-out`, mode `0600`. `<N>` is the recording's index in `dialog`. sipnab never replaces a file that exists.

sipnab carries on to the next recording after a refusal. Exit `0` when sipnab
wrote every recording, `1` when the container does not open, names no
recording by `url`, or sipnab refused any recording, and `2` when sipnab
cannot use a key, CA or output directory.

To read the spool on the host that wrote it:

```sh
sipnab --vcon-audio-fetch spool/0158a120-0392-891a-9455-bc2e6fad94df.vcon.json --vcon-audio-fetch-out audio --vcon-audio-fetch-local --vcon-key recipient.key
```

An unencrypted rule's WAV goes through the same steps, without the
decryption.

**Publish the audio where the `url` points.** sipnab writes the audio file
and serves nothing. Whatever serves `audio_url_base` over HTTPS must hold
each file under its own name. Copying the `.wav` files from the rule's `dir`
into the web server's directory for that path is enough. Any HTTPS server
does. On 2026-11-03 this ran with a rule whose `audio_url_base` was
`https://127.0.0.1:18443/audio/`, a private CA in `ca.pem`, and this Python
standard-library server, saved as `serve.py`, which serves the `www` directory:

```python
import functools, http.server
from ssl import PROTOCOL_TLS_SERVER, SSLContext
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory="www")
httpd = http.server.HTTPServer(("127.0.0.1", 18443), handler)
ctx = SSLContext(PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("srv.pem", "srv.key")
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
```

```sh
# Run all of these, in order.
mkdir -p www/audio
cp spool/*.wav www/audio/
python3 serve.py &
sipnab --vcon-audio-fetch spool/1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json --vcon-audio-fetch-out audio --vcon-audio-fetch-ca ca.pem
```

It wrote `audio/<uuid>-dialog0.wav`, 136516 bytes, and exited `0`. The
certificate must name the host in the `url`, here `IP:127.0.0.1` in its
subject alternative names.

When a fetch fails, sipnab names the dialog and the URL, writes nothing for
that recording, and exits `1`:

| sipnab prints | Cause and fix |
|---|---|
| `sending: invalid peer certificate: UnknownIssuer` | The server's certificate does not chain to the host's CA bundle. Give the issuing CA with `--vcon-audio-fetch-ca` (only that CA) or `--vcon-audio-fetch-extra-ca` (that CA and the bundle). |
| `answered 404` | The server does not hold the file under that name. Copy it from the rule's `dir`. |
| `content_hash does not match the file: the file is not the one the vCon names; nothing was written` | The server holds a different file under that name, for example one replaced or re-encoded after sipnab wrote it. Serve the file sipnab wrote. |

## The spool contract, for a bridge that consumes it

`--export-vcon-dir` is a queue, and it never runs alone.

- It pairs with `--export-vcon-when`. That flag names the dialogs to emit, in the same expression
  language `--filter` speaks.
- Each flag requires the other.
- `--export-vcon-when` conflicts with the single-call `--export-vcon`.
  - One writes a container per matching dialog.
  - The other writes exactly one.

```bash
sipnab -N -d eth0 --export-vcon-when "state == 'Failed'" --export-vcon-dir /var/spool/vcon
```

The capture process never sends a container anywhere.

- The export path writes files and makes no outbound connection.
- Delivering them to a store is the job of a separate process that watches the directory.
- sipnab includes one, `sipnab --vcon-forward`.
  [Deliver the spool to a store](#deliver-the-spool-to-a-store) describes it.
- Any other program can do the same job.

These are the guarantees a forwarder may rely on.

**When a container appears depends on where the calls come from.**

- On a live capture (`-d` or `--hep-listen`), sipnab writes a matching call's
  container while it keeps capturing.
  - It checks every five seconds.
  - It writes a call once the call has ended and has been quiet for five seconds.
    Ended means Completed, Canceled, Failed, Redirected, Expired or Terminated.
  - Expect the container about ten seconds after the call's last message, at the latest.
  - The call can change after that. [When a call changes after sipnab wrote it](#when-a-call-changes-after-sipnab-wrote-it)
    says when sipnab writes it again.
- sipnab writes a call that has not ended once it has carried no SIP message
  and no RTP packet for 120 seconds.
  - This covers a call whose BYE sipnab never saw. For example, a phone lost power, or the capture point missed the
    packet.
  - Without it, sipnab would never write that call.
  - The container's `call_ended` field is `false`. Its completeness note says the call had not
    ended when sipnab wrote it (see
    [When the call had not ended](#when-the-call-had-not-ended)).
  - If the BYE, or any other new message, arrives later, sipnab writes the call again.
  - sipnab writes a call on hold with no media for 120 seconds early, in the same way.
  - Idle compaction keeps a quiet call's opening request and outcome. It drops the messages between them.
    - It runs after `[limits] idle_compact_after_secs` (600 seconds by default).
    - So it does not reach a call before the live export writes it.
    - A live export run with that setting below 120 seconds warns at startup. Compaction could then
      drop a call's middle messages before sipnab writes its container.
- A live capture that you stop writes nothing more. Stop means `systemctl stop`, SIGTERM, Ctrl-C, or an MCP
  client that goes away.
  - sipnab does not write calls it had not yet written on the way out. Stopping sipnab must leave
    no call data behind.
- A live run can end on its own (`--duration`, `--autostop`).
  - It writes the matching calls the checks had not reached yet.
  - It does not write a second copy of any container already written.
  - Its last line counts both, for example `Wrote no further vCon containers to 'spool'
    at the end of the run; 1 container(s) were written there as their calls
    ended.`
- With `-I`, sipnab reads the whole capture and writes every container at the
  end, as before.

sipnab refuses some flags on a live capture:

- `--redact`, `--redact-map` and `--content-deny-tombstone` with `--export-vcon-when`,
- `--redact` and `--redact-map` with `--export-vcon`.

These flags write their files at the end of the run. A stopped live run never gets there. Use them with `-I`.

### When a call changes after sipnab wrote it

A message can arrive after a live export wrote the call: the BYE of a call
whose media stopped long before, or a late answer. sipnab compares what the
call holds now with what its container holds:

| The call now has | sipnab |
|---|---|
| Nothing the container lacks, such as a retransmission only | writes nothing, and counts it in `sipnab_vcon_versions_unchanged_total` |
| More, and everything the container holds | writes the call again, under the same name and `uuid` |
| More, but no longer part of what the container holds, such as audio that `[limits] max_audio_bytes` released | keeps the container, writes the new version beside it as `<container>.withheld`, and logs one warning that names the call |

A `.withheld` file is a vCon with the late messages, for a person to read. No
forwarder sends it, because its name does not end in `.json`, and nothing
deletes it but you. sipnab writes it when the call ends or goes quiet, and
again only when the call has more to say after that. Its audio file, for
`audio = "url"`, has `-withheld` in its name. `--export-vcon` writes the file
beside `--vcon-out`. On stdout there is only the warning.

A new version says that it replaces the first:

- It keeps the `uuid` and the `created_at`, and carries `updated_at`, the time of this write.
  The first version has no `updated_at`, unless the rule is `live = true`.
- Its `sipnab-capture-completeness` attachment has a `replaces` member. For example:

  ```json
  "replaces": {
    "written_at": "2026-01-05T12:02:10+00:00",
    "because": "the call ended"
  }
  ```

- A rule with `live = true` writes versions all through a call, and adds no `replaces`.
  The table applies to it from the version of the ended call on, which it always writes.
- A rule that seals its containers also gives the new version a `uuid` of its own and `amended_from`. See
  [Encrypt what a rule writes](#encrypt-what-a-rule-writes).

So that a later version has the audio of the first, sipnab keeps the audio of
a written call:

- for 32 seconds after the last message and the last RTP packet of a call that
  ended, the longest a sender repeats a SIP message;
- for `--active-idle-window` (3600 seconds by default) after the last message
  or RTP packet of a call that did not end.

`[limits] max_audio_bytes` bounds all of it.

### When two calls use one Call-ID

[RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) asks for a Call-ID no other call uses. Load generators, replayed
captures and some systems that count Call-IDs from a process number use one
again. sipnab takes the later call as a call of its
own, with its own container:

- Its `uuid` comes from its own first message, so it is the same whichever
  call sipnab saw first.
- `sip_call_id` is the Call-ID on the wire.
- The file name has `_call_2`, `_call_3` and so on after the Call-ID. When the
  spool still holds another call's container under a name, the new file has
  the `uuid` in its name.
- Everywhere sipnab names a call by its Call-ID, the later call is
  `<Call-ID>;call=2`. Give that to `--export-vcon`, to the REST API or to an
  MCP tool. The Call-ID alone names the oldest of them that sipnab still holds.

In doubt, sipnab keeps one call. An INVITE without a `To` tag starts a later
call only 32 seconds or more after the last message of the first one, and only
when one of these holds:

- The first call ended with a BYE.
- The INVITE is the first call's own again, with the same CSeq and Via branch,
  more than 64 seconds after that message.
- The first call ended without an answer, and the INVITE comes from another
  caller (`From` tag).

So these stay one call:

- a proxy that tries one target after another, whatever the time between them;
- two calls that use one Call-ID at the same time, or within 32 seconds. The
  vCon then holds what the second one adds to the first. When the second only
  repeats the messages of the first, as a replayed capture does, sipnab writes
  nothing for it and counts it in `sipnab_vcon_versions_unchanged_total`.

`--dialog-track branch` groups by transaction, so these rules do not apply to it.

**A name resolves to a whole container, or to nothing.** Every write:

- stages the bytes under a dot-prefixed sibling,
- flushes them to the filesystem,
- renames into place.

So a reader polling the directory never sees a truncated
container. A write that fails leaves the previous one intact. The staging
file is in the destination directory itself, so the rename stays within one
filesystem.

**Delete a staging file left behind.**

- sipnab writes it as `.<container>.partial`. So an ordinary listing and a `*.json` glob both skip
  it.
- A failed write removes it.
- One left behind means sipnab stopped mid-write. Deleting it is safe.

**Names are stable, and sipnab reuses them.** A container's file name comes
from its Call-ID:

- An underscore replaces every character outside `[A-Za-z0-9._-]`.
- An underscore also replaces a leading dot. So no container name starts with one.
- The name ends in a hyphen, 16 hexadecimal characters of the SHA-256 of the Call-ID,
  and `.vcon.json`. An example is `1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json`.
- Re-exporting the same dialog to the same directory overwrites its file.
  - It does not accumulate a second one.
  - That is what makes the directory a queue and not a log.

Two dialogs can have Call-IDs that differ only outside that character set, or only
beyond the first 180 characters. They still get two names:

- The readable part of the name can match.
- The SHA-256 suffix differs.

**With `--redact`, the name is `<uuid>.vcon.json`, with the redacted `uuid`.**

- So the original Call-ID and the host address inside it appear in none of these:
  - the spool,
  - the `--vcon-digest` lines,
  - the forwarder's `delivered/` and `failed/` directories and log lines.
- The name matches the `uuid` inside the container. Releases before 0.6.1 made
  the name from a pseudonym of the Call-ID, which joined the calls of one host.
- With the same `--redact-key-file`, a re-export produces the same
  name and overwrites the file.
- An encrypted or signed container has its `uuid` as its name with or without `--redact`.

**A container is complete when it appears.** There is no partial state, no
lock file and no sentinel to wait for. Read it, forward it, delete it.

**Deleting is the consumer's job.** sipnab never removes a container it wrote.
So a spool nobody drains grows without bound.

**Reconcile the spool with `--vcon-digest`.** The flag prints a SHA-256 of
every container written on standard output, in `sha256sum` format. Each line
names the file relative to the spool directory, so run the check from inside
it:

```sh
sipnab -N -I sip-rtp-g711.pcap --export-vcon-when 'method == "INVITE"' --export-vcon-dir spool --vcon-digest --no-cli-print --quiet > SHA256SUMS
```

```text
Wrote 2 vCon container(s) to 'spool'.
```

```sh
cd spool && sha256sum -c ../SHA256SUMS
```

```text
1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json: OK
1-1968_10.0.2.20-cdd887baa4507e9a.vcon.json: OK
```

The digest is not a signature, and it is outside the container. It matches
the file sipnab wrote, not the object a store holds after it adds fields on
ingest. To sign the container itself, use a rule with `sign_only` or
`encrypt_to` (see [Sign without encrypting](#sign-without-encrypting)).

### Stop writing call content partway through a run

You can tell a running capture to stop writing call content, and to start
again, without a restart. Use it when someone asks you to stop recording calls
while the capture itself must go on. It stops every writer of call content:

- vCon containers (`--export-vcon-when`, `--export-vcon`, `[[vcon.rule]]`),
- the `-O` pcap,
- `--export-audio`,
- the MCP tools that write into `--mcp-file-root`.

[What the gate covers](rest-api.md#get-v1persistence) lists what it does not
stop, such as what leaves the host over the network.

**Before you start.**

- The run writes call content with one of those writers, and serves the REST
  API (`--api`). The `api` feature is in every release package, and the
  `vcon` feature is in the ones [Before you start](#before-you-start) names.
- The control is `GET` and `POST /v1/persistence`. Any token the API accepts
  can use it.
- It only narrows. A run started without any of those writers reports
  `"authorized": false`, and no request makes it write.
- In sipnab 0.5.232 and earlier the control stops vCon containers only:
  `-O`, `--export-audio` and the MCP file tools go on writing, and a run whose
  only writer is `-O` reports `"authorized": false`. From 0.5.233 the
  control stops them all.
- In sipnab 0.5.232 and earlier, a run that writes through `[[vcon.rule]]`
  and serves `--api` reports `"authorized": false` from the start, and its
  rules write no container.
  [#630](https://github.com/NormB/sipnab/pull/630) fixes it in 0.5.233.
  On 0.5.232 and earlier, use `--export-vcon-when` on a run that
  serves the API.

**Steps.** This run takes its calls from a HEP listener, so it keeps
running while calls come and go. [Collect and forward
HEP](hep.md#have-your-sip-server-send-hep) has the lines a SIP server needs to
send it:

```sh
# Run all of these, in order.
export SIPNAB_API_KEY="$(openssl rand -hex 32)"
sipnab -N --no-cli-print -L 127.0.0.1:19060 \
  --export-vcon-when "state == 'Completed'" --export-vcon-dir live-spool \
  -O live.pcap --api 127.0.0.1:18080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem &
sleep 2
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" -H 'Content-Type: application/json' \
  -d '{"enabled":false}' https://127.0.0.1:18080/v1/persistence
```

```json
{"authorized":true,"enabled":false}
```

Send it a call. Here a second sipnab replays sipnab's test call,
[`tests/fixtures/sip_call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip_call.pcap), to the listener as HEP:

```sh
sipnab -N --no-cli-print --quiet -I tests/fixtures/sip_call.pcap -H 127.0.0.1:19060
```

**Verify.** Fifteen seconds after the call ended, `live-spool` was still
empty, and `GET /v1/persistence` answered
`{"authorized":true,"enabled":false}`.

To start writing again:

```sh
curl --cacert tls/ca.pem -s -X POST -H "Authorization: Bearer $SIPNAB_API_KEY" -H 'Content-Type: application/json' \
  -d '{"enabled":true}' https://127.0.0.1:18080/v1/persistence
```

What happened to the call that ended while writing was off:

- **The run still held it.** sipnab wrote it on the next sweep after
  `{"enabled":true}`, within about ten seconds. Its `capture_completeness`
  says `"gate_closed_during_run": true`
  ([When a container is missing on purpose](#when-a-container-is-missing-on-purpose)).
- **The run ended first.** A run with `--duration 20` that ended with writing
  off wrote no container for the call. Turning writing back on after the end
  wrote nothing either.

So turning writing off holds containers back while the run keeps the calls.
A run that ends before you turn writing back on writes none of them.

The `-O` pcap is different: a packet captured while writing is off is never
written, even after writing is back on. Stop the run, the job the first
block started:

```sh
kill -INT %1
```

As it stops, it says how many packets the file left out:

```text
-O/--output holds a gap: 7 packet(s) were not written while persistence is off: an operator closed it with POST /v1/persistence {"enabled": false}
```

`sipnab -N -I live.pcap --report` lists no dialog: the call's seven SIP
messages arrived while writing was off.

Every result above is from a run of sipnab 0.5.299 on 2026-12-18.

**When it does not work.**

- `{"authorized":false,"enabled":false}`, and `{"enabled":true}` changes
  nothing: the run started without any writer of call content. Restart it
  with one. On sipnab 0.5.232 and earlier only the vCon writers count, and a
  `[[vcon.rule]]` does not; see the notes above.
- `400`: the body is not exactly `{"enabled": true}` or `{"enabled": false}`.
- `401`: the token is missing, wrong or expired.
  [POST /v1/persistence](rest-api.md#post-v1persistence) lists every answer.

## Deliver the spool to a store

`sipnab --vcon-forward` is a second sipnab process, started on its own.

- It delivers the containers in an `--export-vcon-dir` spool to a vCon store over
  HTTP or HTTPS.
- It needs the `vcon` feature, like the export. The glibc and macOS release
  builds and the `-noaudio` packages carry it. The static musl tarballs do not.
- It captures nothing. sipnab refuses `--vcon-forward` beside any of these:
  - `-d`, `-I`, `--hep-listen`,
  - a capture filter,
  - a listener,
  - an export flag.
- So the capture process keeps making no outbound connection.

Captures carry personal data, and a store belongs to another party. Decide
what may leave the machine before you forward anything:

- `--redact` on the export replaces identities and addresses with references, as [Redact a container](#redact-a-container) says.
- [What may you conclude](#someone-handed-you-a-sipnab-vcon-what-may-you-conclude)
  lists what a container carries.

### Run it

The forwarder needs two things:

- where the store is,
- the credential that authenticates you.

Give the store's URL once, in a shell variable. Put the
one header that authenticates you in a file that only you can read.

- The forwarder refuses the file when your group or other users can read it.
  This is the same rule sipnab applies to its other secret files.
- The file holds one line, `Header-Name: value`:

```sh
# Run all of these, in order.
STORE_URL='http://127.0.0.1:8000/vcon/external-ingress?ingress_list=sipnab'
umask 077
printf 'x-conserver-api-token: %s\n' "$KEY" > vcon-forward.auth
sipnab --vcon-forward ./spool --vcon-forward-url "$STORE_URL" \
  --vcon-forward-auth-file vcon-forward.auth --vcon-forward-once
echo "exit $?"
```

`$KEY` is the key the store gave you.

- For a store that takes a bearer token, the line is `Authorization: Bearer <token>` instead.
- The value never appears in a log line, an error message or a failure record.
- The forwarder removes it from any store answer it keeps, even one that echoes the request back.

The credential can come from the environment instead of a file.

- `SIPNAB_VCON_FORWARD_AUTH` holds exactly what the file would hold.
- The `--vcon-forward-auth` flag takes the same value.
  - But a flag's value is visible in the process list to other users of the host.
  - So prefer the variable or the file.
- The credential has one source.
  - sipnab refuses the variable or the flag beside `--vcon-forward-auth-file` or `[vcon_forward] auth_file`.
  - It refuses an empty one.
- A capture run ignores the variable.

```sh
# Run all of these, in order.
export SIPNAB_VCON_FORWARD_AUTH="x-conserver-api-token: $KEY"
sipnab --vcon-forward ./spool --vcon-forward-url "$STORE_URL" --vcon-forward-once
```

`--vcon-forward-once` makes one pass and exits. The exit codes are:

- `0` when the store accepted every container, or the spool held none,
- `1` when the store refused one, or one is still waiting,
- `2` when sipnab refuses a setting given on the command line,
- `3` when the store refused the credentials or the client.

Some configuration errors exit differently:

- A config file sipnab refuses exits `1`, as on any run.
- So does an `[vcon_forward]
  auth_file` that sipnab cannot read or that holds no credential.
- The same file named by `--vcon-forward-auth-file` exits `2`.

Without `--vcon-forward-once`, the forwarder makes a pass every
`--vcon-forward-interval` seconds (default 5) until SIGTERM or SIGINT.

- Stopping it means stopping. It sends nothing more after the signal.
- A container it had not reached stays in the spool for the next run.

### Choose the store kind

Stores differ in three ways:

- where they take a container,
- how they authenticate,
- what they answer for a uuid they hold.

`--vcon-forward-kind` (or `[vcon_forward] kind`) names the kind of store.

- The kind supplies those values.
- So you give the store's base URL and the bare key:

| Kind | Ingest path added to a base URL | The header a bare key goes in | A uuid it holds |
|---|---|---|---|
| `generic` (default) | none: the URL is the endpoint | not accepted: give `Header-Name: value` | not measured |
| `vcon-store` | `/v1/vcons` | `Authorization: Bearer <key>` | `409`: see [When the store already holds the uuid](#when-the-store-already-holds-the-uuid) |
| `conserver` | `/vcon/external-ingress?ingress_list=sipnab` | `x-conserver-api-token: <key>` | `204`, and the store replaces its copy |

No kind changes the container sent. The last column is what each store
answered in a measurement. For vcon.store, see
[Replace a container the store already holds](vcon-store.md#replace-a-container-the-store-already-holds). A
conserver also answers `422` for a body that is not JSON or has no `uuid`, and
`403` for a missing or wrong key.

Every kind counts any `2xx` as delivered. The
`sipnab` ingress list is the one that
[Run sipnab with a vCon server](vcon-sipnab.md) creates.

An explicit setting overrides each value the kind supplies:

- A URL that names a path is the endpoint as written.
  - The kind adds its path only to a URL with none (`https://api.vcon.store`, not
    `https://api.vcon.store/v1/vcons`).
- The forwarder sends a credential that is a full `Header-Name: value` line as
  written.
  - The kind forms the header only from a bare key.
  - So give a key that itself holds a colon as the full line.
- `--vcon-forward-replace-url` applies to any kind. No kind sets one.

```sh
# Run all of these, in order.
STORE_URL=http://127.0.0.1:8000
umask 077
printf '%s\n' "$KEY" > conserver.key
sipnab --vcon-forward ./spool --vcon-forward-kind conserver \
  --vcon-forward-url "$STORE_URL" --vcon-forward-auth-file conserver.key \
  --vcon-forward-once
```

### Write the previous syntax for a store that needs it

sipnab writes vCon `0.5.0`, the syntax of draft-ietf-vcon-vcon-core-05. A
store that accepts only `0.4.0` refuses those containers. For such a store,
set `syntax` in the `[vcon]` section of the configuration file:

```toml
[vcon]
syntax = "0.4.0"
```

- Every container the process writes then names `0.4.0` and follows
  draft-ietf-vcon-vcon-core-04.
  - That holds for every door: `--export-vcon`, `--export-vcon-when`, each
    `[[vcon.rule]]`, `GET /v1/dialogs/{call_id}/vcon`, the MCP `export_vcon`
    tool and the `vcon` member of an enrichment request.
  - A signed or encrypted container holds a `0.4.0` vCon inside.
- The containers are the ones sipnab 0.5.295 wrote, the last release that
  wrote `0.4.0`.
  - [`tests/vcon_syntax_0_4_0_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/vcon_syntax_0_4_0_test.rs)
    compares them byte for byte with what the released 0.5.295 binary wrote
    from every capture in the repository.
  - Three things differ: the sipnab version a container carries, the time
    of the run, and the `parties` of a recording of two channels. 0.5.295 left
    `parties` out when it could not attribute a channel, against section 4.3.4
    of the draft.
  - A `--redact` export differs on purpose: 0.5.295 left identities in it
    ([Redact a container](#redact-a-container)).
- **This is a deprecated setting.** sipnab logs one warning at startup when
  it finds the key, and a later release removes it. Delete the key once your
  store accepts `0.5.0`.
- The key has no flag and no environment variable. sipnab refuses any value
  other than `"0.5.0"` and `"0.4.0"` at startup, with exit 1, and names both.
- The setting changes what sipnab writes. It reads both versions either way:
  `-I`, `--vcon-validate`, `--vcon-fetch` and the other readers.

What each store answered to each syntax:

| Store | Checked | The default, `0.5.0` | `syntax = "0.4.0"` |
|---|---|---|---|
| vcon.store, the hosted service | 2026-12-16 | `400`, `vcon must be "0.4.0" when present` | Needed. It is the syntax the service accepts |
| vcon-server 0.5.0 | 2026-12-16 | `201`, checked against the rules of draft-ietf-vcon-vcon-core-05 | `201`, checked against the rules of draft-ietf-vcon-vcon-core-04. Not needed |
| vcon-server 0.4.27 and earlier | 2026-12-16, with 0.4.27 | `201`. It checks the rules of neither draft | `201`. Not needed |
| A self-hosted conserver, vcon library 0.9.2 | 2026-12-16 | `201`, and it returned `sessions` and `events` as sent | Not needed |

- The vcon-server rows are runs of
  [`tests/vcon_server_peer_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/vcon_server_peer_test.rs)
  against the two release binaries, with every container sipnab writes from
  the captures in its repository, in each syntax.
- The vcon.store and conserver rows are one `0.5.0` container, exported from
  [`tests/fixtures/sip_call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip_call.pcap).

A `0.4.0` container says the same call with other members:

| `0.5.0` | `0.4.0` |
|---|---|
| `sessions[]`: one Session Object per SIP dialog, with `start`, `duration`, `parties`, `originator` and `session_id` | No `sessions`. `session_id` and `originator` are on the Dialog Object |
| `events[]`, each with `type` and `sessions` | `party_history` on the signaling Dialog Object, each entry with `event` |
| A `blind-transfer` or `consultative-transfer` event for each REFER the capture shows accepted | A `transfer` Dialog Object for the first REFER, accepted or not, and a placeholder `recording` beside an attended one |
| A recording that lost its first frames is `dialog[0]`; the Session Object has the call's `start` and `duration` | A `recording-set` at `dialog[0]` with the call's `start` and `duration`, and the recording after it |
| A `text` object's `parties` is its sender; an `incomplete` object's, the caller | The sender then the receiver; both parties |
| `redacted_from`, `amended_from` | `redacted`, `amended` |

The other sections of this page describe `0.5.0`.

### Keep the settings in sipnab.toml

Every forwarder flag has a key in the `[vcon_forward]` section of the
[config file](config-reference.md#vcon_forward). The exceptions are `--vcon-forward`, `--vcon-forward-once` and
`--vcon-forward-auth`.

- A flag overrides its key.
- So a file holds the standing settings, and a command line changes one for one run:

```toml
[vcon_forward]
kind = "conserver"
allow_http = true
url = "http://127.0.0.1:8000"
auth_file = "/etc/sipnab/conserver.key"
done = "/var/spool/sipnab-vcon-sent"
failed = "/var/spool/sipnab-vcon-held"
interval = 5
```

```sh
sipnab --vcon-forward /var/spool/sipnab-vcon --config /etc/sipnab/vcon-forward.toml
```

sipnab checks each key by the rule its flag follows.

- Some errors stop any run that loads the file:
  - a number out of range,
  - an unknown kind,
  - a first back-off longer than the cap.
- A URL or a credential the forwarder cannot use stops the
  forwarder at startup. The message names the key.

### Deliver to two stores

One forwarder delivers to one store.

- It moves each container out of the spool once the store accepts it.
- So two forwarders cannot share one spool. The
  first would take every container from the second.

To deliver to two stores, chain them:

- The second forwarder's spool is the first one's delivered directory.
- Each has its own delivered directory.
- Run each as a process of its own, in two terminals or as two services.

The first delivers to a conserver:

```sh
sipnab --vcon-forward ./spool --vcon-forward-kind conserver \
  --allow-http --vcon-forward-url http://127.0.0.1:8000 --vcon-forward-auth-file conserver.key \
  --vcon-forward-done ./spool/delivered
```

The second delivers what the first delivered to vcon.store:

```sh
sipnab --vcon-forward ./spool/delivered --vcon-forward-kind vcon-store \
  --vcon-forward-url https://api.vcon.store --vcon-forward-auth-file vcon-store.key \
  --vcon-forward-done ./spool/delivered/vcon-store
```

A container reaches the second store only after the first accepted it.

- A container the first refused stays in the first one's failed directory.
- It never reaches the second.

### What it does with each container

The forwarder POSTs the file's bytes unchanged. It sends these headers:

- `Content-Type`:
  - `application/json` for a JSON container, or the type
    `--vcon-forward-content-type` (`[vcon_forward] content_type`) names:
    `application/vcon+json` or `application/vcon`;
  - `application/vcon+gzip` for a gzip format container, known by its first
    two bytes `1f 8b`, whatever that setting says.
    [draft-ietf-vcon-vcon-core-05 section 6.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.4)
    says a gzip vCon should carry the media type `application/vcon+gzip`
    wherever a media type travels, such as an HTTPS `Content-Type` header.
- `User-Agent: sipnab/<version>`,
- the header from the file.

Choose the content type for your store:

- Keep the default, `application/json`, for a conserver: a conserver answers
  `422` to a container sent as `application/vcon`, and accepts it as
  `application/json` or `application/vcon+json`.
- Set `application/vcon`, the type section 7.1 registers, for a store that
  asks for it.
- The forwarder reads the uuid a `409` replace needs from inside a gzip
  format container too.

**Keep gzip format files out of a conserver's spool.** A conserver answers
`500 Internal Server Error` to a gzip format body sent as
`Content-Type: application/vcon+gzip`, the type the forwarder sends. The
forwarder never sends `Content-Encoding`.

- sipnab's own rules never write the gzip format.
  - `compress = "gzip"` compresses the vCon inside the signed or encrypted
    form. That file is JSON, so the forwarder sends it as JSON.
  - Whether a conserver accepts a signed or encrypted container depends on
    its version: check with one container before you forward a spool.
- The forwarder retries a `5xx` the way it retries any `5xx`:
  - It leaves the file in the spool, and the back-off doubles up to
    `--vcon-forward-backoff-cap` (default 300 seconds).
  - It sets no limit on the number of tries. While the forwarder runs, the
    file draws a `500` at most once per back-off, and it never moves to
    `failed/`.
  - With `--vcon-forward-once`, the file stays in the spool and the run
    exits `1`.
  - The forwarder keeps the back-off in memory, so after a restart it starts
    again at `--vcon-forward-backoff-first`.

Before it sends a container, the forwarder runs sipnab's own check on it, the
one `--vcon-validate` runs. The forwarder does not send a container that
breaks a rule, and moves it to the failed directory.

Then it moves the file by the answer:

| The store answers | The forwarder |
|---|---|
| `2xx` | moves the file to `--vcon-forward-done`, `delivered/` in the spool by default, under its own name, and logs a `delivered` line |
| `401` or `403` | stops. The answer refuses the credentials or the client, so every container would draw it: the forwarder sends nothing more, moves no file, logs one error line naming the status and the first 200 bytes of the answer, and exits `3`, with or without `--vcon-forward-once` |
| `409`: the store holds another container with this `uuid` | compares the two. See [When the store already holds the uuid](#when-the-store-already-holds-the-uuid) |
| any other `4xx` | moves the file to `--vcon-forward-failed`, `failed/` in the spool by default, beside `<name>.error.json`, and logs one line naming the file, the status and the reason |
| `5xx`, a timeout, or no connection | leaves the file in the spool and tries it again after `--vcon-forward-backoff-first` seconds (default 2), then twice that, and so on up to `--vcon-forward-backoff-cap` seconds (default 300). The other containers are not held up |

`<name>.error.json` holds:

- the status,
- the method and URL,
- the first `--vcon-forward-max-error-body` bytes (default 8192) of the store's answer,
- `reason`: why, in words. The log line ends with the same words. It quotes at
  most 500 bytes of the store's answer (`MAX_WORDS`), or names at most 3
  faults of sipnab's own check (`MAX_NAMED_FAULTS`).

A file never takes the place of another call's in either directory: the
second gets a number, as in `<name>.2.vcon.json`.

Some answers count as no answer:

- An answer whose status line and headers exceed `--vcon-forward-max-response-head`
  bytes (default 65536) counts as no answer.
- The container then waits for a retry.

The delivered and failed directories must be on the
spool's file system. That way, every move is a rename.

To see the spool's state, use any of these:

- run `sipnab --vcon-spool-status <SPOOL_DIR>`,
- call [`vcon_spool_status`](mcp-tools-vcon.md#vcon_spool_status) on the capture's MCP
  server,
- read [`GET /v1/vcon/spool`](rest-api.md#get-v1vconspool) from its
  REST server.

All three give one answer.

- It counts the containers pending in the spool and in the default
  `delivered/` and `failed/` directories.
- It returns each failed container's `<name>.error.json` record.
- It reads files and nothing else.
- The answer is a snapshot dated by its `as_of` field. The forwarder may move a file a moment
  later.

For example, after a forwarder run in which vcon-server stored one container
and refused another with `422`:

```sh
sipnab --vcon-spool-status spool
```

```json
{
  "schema_version": 1,
  "as_of": "2026-11-03T14:37:33.956Z",
  "note": "A snapshot of files on disk at as_of. The vCon forwarder (sipnab --vcon-forward) is a separate process that moves files out of the spool; whatever produced this answer sends, fetches, moves and deletes nothing. The delivered and failed directories are the forwarder's defaults beside the spool; a forwarder started with --vcon-forward-done or --vcon-forward-failed moves files elsewhere, and those are not counted.",
  "spool": {"path": "spool", "exists": true},
  "delivered_dir": {"path": "spool/delivered", "exists": true},
  "failed_dir": {"path": "spool/failed", "exists": true},
  "pending": 0,
  "delivered": 1,
  "failed": 1,
  "failures": [
    {
      "file": "junk.vcon.json",
      "record": {
        "at": "2026-11-03T14:37:31Z",
        "body": "{\"detail\":[{\"type\":\"missing\",\"loc\":[\"body\",\"vcon\"],\"msg\":\"Field required\",\"input\":{\"x\":1}},{\"type\":\"missing\",\"loc\":[\"body\",\"uuid\"],\"msg\":\"Field required\",\"input\":{\"x\":1}},{\"type\":\"missing\",\"loc\":[\"body\",\"created_at\"],\"msg\":\"Field required\",\"input\":{\"x\":1}}]}",
        "body_truncated": false,
        "file": "junk.vcon.json",
        "method": "POST",
        "reason": null,
        "status": 422,
        "url": "http://127.0.0.1:18000/vcon/external-ingress?ingress_list=sipnab"
      }
    }
  ],
  "returned": 1,
  "truncated": false,
  "next_cursor": null
}
```

Read it this way:

- `pending` counts containers the forwarder has not yet sent, or is still
  retrying. A count that keeps rising means the forwarder has stopped or cannot
  reach the store: read its log.
- `delivered` counts containers the store accepted. A `2xx` means the store
  took the request, not that it stored the container. Check the store.
- `failed` counts containers the store refused. Each entry in `failures`
  carries the store's status and body. Fix the cause, move the file back into
  the spool, and the forwarder sends it again.
- `"exists": false` on `spool` means the path is wrong, or nothing has written
  to it yet. The command still exits `0`.

The forwarder reads the spool by the contract above.

- It skips dot-prefixed names and names that do not end in `.json`. So it never reads a staging file.
- sipnab can rewrite a container under the same name because the call changed.
  - The rewritten file is a new container to the forwarder, and it goes out again.
  - That holds when the rewrite lands after delivery.
  - It also holds when the rewrite lands while the send is in flight.
  - The forwarder checks that the file it moves is the file it
    sent. It leaves a newer one in the spool for the next pass.

### When the store already holds the uuid

sipnab writes a call again when it has more to say of it, under the same
`uuid` ([When a call changes after sipnab wrote it](#when-a-call-changes-after-sipnab-wrote-it)).
The forwarder replaces the stored container with a later version only when
that version holds everything the stored one does. It compares the SIP
messages, the recordings, and the number of attachments, analyses, dialogs and
events:

| The stored container | The forwarder |
|---|---|
| holds everything this one does | sends nothing more, and moves the file to `delivered/` |
| holds less, and nothing this one lacks | replaces it with a `PUT` whose `If-Match` names the stored version |
| holds something this one lacks, such as a transcript another program added | moves the file to `failed/`, and the reason says what each holds |
| does not open to the forwarder's key (`401` or `403`), or the store serves none there (`405` or `501`) | moves the file to `failed/`, and the reason says so. With `--vcon-forward-replace-url`, it replaces the stored one |
| does not arrive: the store does not answer, or answers `408`, `429` or `5xx` | tries again after its back-off, 12 times (`MAX_LOOKS`), counted from the forwarder's start. Then it moves the file to `failed/` |
| does not come back for another reason, such as `404` or a redirect, with or without `--vcon-forward-replace-url` | moves the file to `failed/`, and the reason names the status |

The forwarder learns what the store holds in one of two ways:

- **From the first delivery.** A store such as vcon-server answers an accepted
  container with `Location` and `ETag`. The forwarder keeps both in the
  delivered directory, as `<uuid>.etag`, with a list of what the container
  held. The key needs no scope but the one to write.
- **From the store.** With no `.etag` file, the forwarder reads the stored
  container after the `409`: at the replace URL, at the read path of the
  store's kind, or at the ingest URL with `/<uuid>` after it. The key then
  needs the scope to read.

A store that gives no `ETag` needs `--vcon-forward-replace-url` for a replace.
A `409` never counts as delivered on its own.

### Find and resend refused containers

A refusal needs a person: the forwarder does not send the container again.

**How you learn of one.**

- Each refusal logs one warning. It starts with `refused <name>`, and ends
  with `Why:` and the reason.
- The forwarder logs how many refused containers are in the failed directory
  when it starts and when it stops. As it stops, it also logs how many it
  delivered and refused, and how many still wait.
- With `--vcon-forward-once`, a refusal makes the exit code `1`.
- The capture process publishes
  `sipnab_vcon_spool_failed_containers{rule="<name>"}` on its metrics endpoint.
  See [vCon export spools](prometheus-metrics.md#vcon-export-spools).

**Look at them.** This prints the reason for each:

```sh
sipnab --vcon-spool-status ./spool | jq -r '.failures[] | "\(.file): \(.record.reason)"'
```

**Resend one.** Correct the cause, such as the key's scope or a rule of the
store. Then move the container back into the spool, without its record:

```sh
# Run all of these, in order.
NAME=1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json
rm "./spool/failed/$NAME.error.json"
mv "./spool/failed/$NAME" ./spool/
```

A running forwarder sends it on its next pass. **Verify** with
`--vcon-spool-status`: `failed` is one lower, and `delivered` one higher.

**When the store refuses it again:**

- `sipnab's own check refuses it`: write the container again from the capture
  with this version of sipnab. Sending a file again does not change it.
- `neither holds all of the other`: compare the two. Fetch the stored one with
  [`--vcon-fetch`](#fetch-a-stored-vcon) and keep both. The refused file is
  the only copy of what the stored one lacks.
- `Give the key the scope to read`: the forwarder has no `.etag` file for this
  `uuid`, because an earlier release delivered it, or somebody deleted the file.

### Trust a store's certificate

Over `https://`, the forwarder and the fetcher verify the store's
certificate against the host's CA bundle. Two settings change that, the same
pair the HEP sender has (`--hep-tls-ca` and `--hep-tls-extra-ca`):

| Forwarder | Fetcher | What the client trusts |
|-----------|---------|------------------------|
| -- | -- | the host's CA bundle |
| `--vcon-forward-ca <FILE>` | `--vcon-fetch-ca <FILE>` | only the CA certificates in the file |
| `--vcon-forward-extra-ca <FILE>` | `--vcon-fetch-extra-ca <FILE>` | the host's CA bundle and the CA certificates in the file |

Use the second form for a store whose certificate a private CA issued, on a
host whose public roots should still count. sipnab refuses the two together,
and refuses the second form on a host with no CA bundle to add to. In the
config file the keys are `ca` and `extra_ca` in `[vcon_forward]` and
`[vcon_fetch]`. A flag of either form replaces both keys of its section.

### Key exchange with the store

Over `https://`, under the default TLS profile, `hybrid`, the forwarder and
the fetcher offer the hybrid post-quantum group X25519MLKEM768 first, as
every sipnab TLS client does
(see [SECURITY.md](../SECURITY.md#post-quantum-key-exchange)).

- **To [vcon-server](https://github.com/NormB/vcon-server):** its listener has the same groups. It takes X25519MLKEM768 wherever the client
  lists it ([its page on post-quantum TLS](https://vcon-server.com/docs/post-quantum-tls/)). So the
  link agrees on X25519MLKEM768 over TLS 1.3. A classical group there means
  one end lacks the hybrid group: sipnab 0.5.282 and earlier, for example,
  used rustls's ring provider, which has none.
- **To a store without the hybrid group** (an OpenSSL before 3.5, for
  example): the link agrees on a classical group the store chooses. With
  X25519 there is no extra round trip, because the first ClientHello carries
  an X25519 key share too; with secp256r1 or secp384r1 the store asks for
  one more (a HelloRetryRequest).
- **To check it:** read the vcon-server log (releases after 0.4.20). It logs, once per group since
  it started, `the first TLS connection since the start to agree on this
  key-exchange group` with `group=X25519MLKEM768` or the classical group.

### What it guarantees, and what it does not

- **A `2xx` means the store accepted the container, not that it kept it.**
  - The forwarder logs `delivered`, never `stored`.
  - A store can answer `204` for a container it then fails to write.
  - To know the store kept a container, fetch it back
    (see [Fetch a stored vCon](#fetch-a-stored-vcon)).
- **It never makes a stored container poorer.**
  - It replaces one only with a version that holds everything the stored one does, unless
    you name a replace URL for a store it cannot read.
- **The bytes are sipnab's.** The forwarder never changes a container. It
  sends the file's bytes, whatever the kind.
- **It does not retry a refusal.**
  - This covers a `4xx` other than a `401`, a `403` or a `409` it can settle.
  - That container stays in the failed directory until a person reads the
    record and decides.
- **A refused credential stops it, and moves nothing.**
  - A wrong key draws a `401` or `403` for every container.
  - So the forwarder stops at the first one and leaves the whole spool where it is.
  - The log line quotes the start of the answer. For example, a Cloudflare front that refuses the client answers `403` with
    `error code: 1010`.
  - Fix the credential or the client, and start the forwarder again.
- **It does not delete anything.**
  - The delivered directory keeps a copy of every container. Every copy is call data.
  - Delete them on a schedule that suits you.
- **It adds no signature and no consent.**
  - It sends each container as the rule wrote it.
  - A store may sign what it receives. That signature is the
    store's, over an observation.
  - sipnab records no consent.
- **It sends one container at a time**, in name order, one connection each.

### Register lifecycle statements with a transparency service

With `--vcon-forward-scitt-url` (or `[vcon_forward] scitt_url`), the
forwarder registers SCITT lifecycle statements for each container it delivers.
[Section 5 of draft-howe-vcon-lifecycle-01](https://datatracker.ietf.org/doc/html/draft-howe-vcon-lifecycle-01#section-5)
names the events:

- `vcon_created`, for a container sipnab wrote once: it has no `updated_at`,
  or one equal to `created_at`. The capture process makes no outbound
  connection, so the forwarder registers the creation when it delivers the
  container. For a signed container the dates are those of the vCon inside. For
  an encrypted one the forwarder sees no date, and registers `vcon_sent` alone.
- `vcon_sent`, for every delivery: what the forwarder sent, to which store, and when.

```toml
[vcon_forward]
url = "https://vcon.example.com/v1/vcons"
auth_file = "/etc/sipnab/vcon.auth"
scitt_url = "https://ts.example.com"
scitt_auth_file = "/etc/sipnab/scitt.auth"
scitt_sign_key = "/etc/sipnab/scitt.key"
scitt_issuer = "https://pbx.example.com/sipnab"
```

Give the public key to the operator of the service, who has to admit it.
`openssl pkey -in scitt.key -pubout` prints it.

**What the tests cover, and what they do not.**

- [`tests/vcon_scitt_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/vcon_scitt_test.rs)
  checks the statements against a mock service, and reads them with the
  [`scitt`](https://crates.io/crates/scitt) crate 0.2.0, which shares no code
  with sipnab.
- With `SIPNAB_SCITT_SERVER` set to a scitt-server 0.2.0 program, it runs that
  service with the policy it makes by default. The service registers what
  sipnab signs with an `ML-DSA-65` key, and the test verifies each receipt. It
  refuses a statement signed `ES256`.
- On 2026-11-03 the forwarder ran against the SCITT API emulator
  ([scitt-community/scitt-api-emulator](https://github.com/scitt-community/scitt-api-emulator),
  commit `6e677607` of 2024-11-22, an archived repository). The emulator
  refused both statements with `400`, and `<name>.scitt` recorded:

  ```text
  "detail": "Claim does not have a CWTClaims header parameter"
  ```

  The refusal is the emulator's defect, not sipnab's. The emulator looks for
  the CWT Claims under COSE header label 14, a value from before
  registration. [RFC 9597 section 2](https://www.rfc-editor.org/rfc/rfc9597.html#section-2)
  registers label 15 for the CWT Claims header parameter, and sipnab writes
  them there.
- Before you depend on this, register one statement with the service you
  plan to use, and read `<name>.scitt` as described below.

**The statement.** The lifecycle draft names the events and defines no
statement format. sipnab follows the SCITT drafts that define one:

- Each statement is a COSE_Sign1 Signed Statement, POSTed to
  `<scitt_url>/entries` as `application/cose`, as
  [section 2.3 of draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.3)
  defines.
- The protected header carries what
  [section 6 of draft-ietf-scitt-architecture-22](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-architecture-22#section-6)
  requires:
  - `alg` (1), after the key:
    - ML-DSA, from 0.6.0 on: `ML-DSA-44` is `-48`, `ML-DSA-65` is `-49` and
      `ML-DSA-87` is `-50`
      ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).
    - EC P-256: ES256, `-7`
      ([RFC 9053 section 2.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1)).
    - RSA: RS256, `-257`
      ([RFC 8812 section 2](https://www.rfc-editor.org/rfc/rfc8812.html#section-2)).
  - CWT Claims (15): `iss` (1) is `scitt_issuer`, a URI of at most
    8192 characters, `sub` (2) is
    `urn:uuid:<uuid>`, and `iat` (6) is the time of signing.
  - `kid` (4), without `scitt_sign_cert`: the thumbprint of the key
    ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html), SHA-256), by
    which the service finds the key it admitted.
  - `x5chain` (33), with `scitt_sign_cert`: its certificate chain, leaf first.
    A service that knows the key alone can refuse it.
  - `payload-hash-alg` (258): SHA-512, `-44`, and `preimage-content-type`
    (259): `application/json`.
- **The payload is a hash**, from 0.6.0 on: the SHA-512 of a JSON object, as a
  hash envelope ([RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html)). A
  log keeps what it gets for ever, so it gets no text. scitt-server refuses
  any other payload by default. Earlier releases sent the JSON itself.
- The JSON object has `event`, `vcon_uuid`, `vcon_hash` (the
  `sha512-` hash of the container's bytes as delivered), `at`, and for
  `vcon_sent` the store's URL in `to`. It carries no party data. It is in
  `<name>.scitt`: whoever is to check the statement needs it.
- The key is a PEM ML-DSA, RSA or EC P-256 key, the same kinds an encrypting
  `[[vcon.rule]]` names in `sign_key`, readable by its owner only. The first
  certificate in `scitt_sign_cert`, if you give one, must be the key's own. sipnab refuses a
  pair that does not match before it sends anything, naming both settings:
  exit 2 when `--vcon-forward-scitt-sign-key` named the key, 1 when
  `scitt_sign_key` did.

**What the service answered** goes into `<name>.scitt` beside the delivered
container, one entry per statement. This file has the shape sipnab writes. The
`location` values are the service's own. `<statement>` and `<receipt>` stand
for the statement and the receipt, base64url-encoded, and `<JSON>` for the
JSON object whose hash the statement holds, as a string:

```json
{"statements": [
  {"event": "vcon_created", "algorithm": "ML-DSA-65",
   "statement": "<statement>", "content": "<JSON>", "status": 201,
   "location": "https://ts.example.com/entries/1", "receipt": "<receipt>"},
  {"event": "vcon_sent", "algorithm": "ML-DSA-65",
   "statement": "<statement>", "content": "<JSON>",
   "status": 202, "poll_status": 204, "pending": true,
   "location": "https://ts.example.com/entries/2"}]}
```

- `algorithm`, `statement` and `content`, from 0.6.0 on, are there whatever
  the service answered. Keep the file: a receipt proves nothing without them.
- `201`: the receipt, base64url, as the service returned it, and its
  `Location`.
- `202`: the `Location` of the receipt. sipnab polls it for the receipt, as
  [section 2.4 of the SCRAPI draft](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.4)
  describes. `poll_status` is the status of the last poll.
  - Each poll is a `GET` with `Accept: application/cose` and the
    `scitt_auth_file` header.
  - `200`: the answer is the receipt, kept in `receipt` as a `201`'s is.
  - `204`, or `202`: the registration is still running; sipnab polls again.
  - `429` or a `5xx`: sipnab polls again; `poll_error` holds the answer
    until a later poll replaces it.
  - Any other `4xx`, such as the `404` of a registration that failed
    ([section 2.4.3](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.4.3)):
    `error` holds its problem, and polling ends.
- Before each poll sipnab waits for the last answer's `Retry-After`, as a
  minimum ([section 5.1](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-5.1)).
  Without one, it waits 125 to 250 milliseconds, then twice as long after
  each poll ("exponential backoff with jitter"), for at most 16
  polls.
- **The polling stays within `timeout`** (`--vcon-forward-timeout`), which
  counts from the statement's `POST`. sipnab starts no poll whose wait would
  reach it. When the time runs out, `pending` is `true` and `location` is
  kept: the registration is running, and you can fetch the receipt from
  that URL later. A stop does the same, and sipnab sends no further
  statement.
- **sipnab polls a `Location` only on the service's own origin**: the
  scheme, host and port of `scitt_url`. A path alone, such as
  `/entries/2`, is on it. Any other `Location` is not fetched, so
  the `scitt_auth_file` header goes to no other host; `poll_error` says so.
- A receipt longer than 65536 bytes: `error` says so, and
  sipnab keeps no part of it.
- Any other status: `error` holds the `title` and `detail` of the service's
  Concise Problem Details, or the start of its answer.
- No answer: `error` says why, and there is no `status`.

The file name does not end in `.json`, so the delivered directory still counts
containers only. sipnab logs and records a statement that does not register,
and does not retry it. The store already holds the container, so the
delivery stands.

**What sipnab does not register.**

- `vcon_deleted`: sipnab deletes no container. The delivered directory keeps
  each one until you remove it.
- The other events of section 5, such as `vcon_received` and
  `vcon_consent_revoked`, describe acts sipnab does not perform.

**What the drafts leave open, and sipnab chose.**

- The lifecycle draft defines no payload, no subject and no content type.
  sipnab's choices are the ones listed under the statement.
- The architecture draft lets a transparency service's registration policy
  refuse an algorithm. The service then answers with `400`, and
  `<name>.scitt` records it. scitt-server admits `ML-DSA-65` and `ML-DSA-87`
  by default, and neither RS256 nor `ML-DSA-44`.
- Authentication is out of the SCRAPI draft's scope
  ([section 4.3](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-4.3)).
  `scitt_auth_file` sends one header line, as the store's `auth_file` does.

## Fetch a stored vCon

`sipnab --vcon-fetch` is the forwarder's counterpart.

- It is a separate sipnab process.
- It reads containers back from a store by uuid, and writes each to a file.
- It needs the `vcon` feature.
- Like the forwarder, it captures nothing.
  - sipnab refuses it beside any capture source, listener or export flag.
  - So the capture process keeps making no outbound connection, unless the
    operator opts a server in as
    [Fetch from an agent or a REST client](#fetch-from-an-agent-or-a-rest-client)
    describes.

### Fetch one

Give the store's base URL, its kind, and a file holding the key. The file is readable only
by you. The fetcher writes each container to `<uuid>.vcon.json` in
`--vcon-fetch-out`:

```sh
# Run all of these, in order.
umask 077
printf '%s\n' "$KEY" > conserver.key
sipnab --vcon-fetch 018bcfe5-6800-8a6b-a667-78f1c5213800 \
  --vcon-fetch-kind conserver --allow-http --vcon-fetch-url http://127.0.0.1:8000 \
  --vcon-fetch-auth-file conserver.key --vcon-fetch-out fetched
echo "exit $?"
```

`$KEY` is the key the store gave you. Give several uuids after `--vcon-fetch`.
Or give `-` to read them from standard input, one per line:

```sh
sipnab --vcon-fetch - --vcon-fetch-kind conserver --allow-http --vcon-fetch-url http://127.0.0.1:8000 --vcon-fetch-auth-file conserver.key --vcon-fetch-out fetched < uuids.txt
```

`SIGTERM`, `SIGINT` and `SIGHUP` stop a fetch. While sipnab waits for the
list on standard input, it stops reading and fetches nothing, not even the
uuids given on the command line. While it fetches, it finishes the uuid it is
on and asks for no more. The run exits 0, or 129 after `SIGHUP`, unless a
uuid fetched before the stop failed. 0.5.234 and earlier waited for the end of
standard input and ignored the signal.

Each fetcher flag has a key in the `[vcon_fetch]` section of the
[config file](config-reference.md#vcon_fetch). The flag overrides the key. The exceptions are `--vcon-fetch`, `--vcon-fetch-out` and
`--vcon-fetch-overwrite`. The
[CLI reference](cli-reference.md#vcon-fetcher) lists every flag.

### The store kinds

| Kind | Read path added after the path in the URL | The header a bare key goes in | What the store wraps around the container |
|---|---|---|---|
| `generic` (default) | none: the URL is a template holding `{uuid}` | not accepted: give `Header-Name: value` | nothing |
| `vcon-store` | `/v1/vcons/{uuid}` | `Authorization: Bearer <key>` | a top-level `_meta` member, which the fetcher removes |
| `conserver` | `/vcon/{uuid}` | `x-conserver-api-token: <key>` | nothing |
| `vcon-mcp` | `/api/v1/vcons/{uuid}` | `Authorization: Bearer <key>` | a `success` member set to `true`, beside the container in a `vcon` member; the fetcher keeps the `vcon` member |

A URL that names a path keeps it. The kind's read path follows it.

- For example, for a conserver served under `/api`, give `--allow-http --vcon-fetch-url http://127.0.0.1:8000/api`.
- The fetcher takes a URL holding `{uuid}` as written, for any kind.

### What it does with each answer

| The store answers | The fetcher |
|---|---|
| `2xx` with the container | writes it to `<uuid>.vcon.json`, mode `0600`, without the kind's envelope, every other byte as the store sent it. With `--vcon-fetch-decrypt-key`, it writes an encrypted container decrypted: see [Fetch an encrypted vCon](#fetch-an-encrypted-vcon). It verifies a signed container first: see [A signed container](#a-signed-container) |
| `2xx` with a body larger than `--vcon-fetch-max-size`, not JSON, without the kind's envelope, or holding another uuid | writes nothing for that uuid |
| `404` | writes nothing for that uuid, and logs that the store holds none |
| `401` or `403` | stops: asks for no further uuid, and exits `3` |
| another status, a timeout or no connection | writes nothing for that uuid, logs the status and the start of the answer with the credential removed, and goes on to the next uuid. It does not retry |

The fetcher checks each container it writes against the vendored vCon schema.

- A container the schema refuses is still written, as the store holds it.
  - It is the store's record. You need it to see what is wrong.
- The log line lists each finding, and the run exits `1`.

For example, vcon-server `d441470b` returns a container it stored with `null`
in place of each optional member the sender left out. Fetching a container
sipnab sent to it on 2026-11-03 wrote the file, exited `1`, and logged findings
such as:

```text
WARN sipnab::app::vcon_fetch: 018bcfe5-6800-85e2-9169-dfa7890bbb52: written to fetched/018bcfe5-6800-85e2-9169-dfa7890bbb52.vcon.json, but the schema refuses it (9 finding(s)): /amended (type): expected type "object", found null; /attachments/2 (required): missing required properties: mediatype; /attachments/2 (required): missing required properties: start, party, dialog; /dialog/0/mediatype (type): expected type "string", found null; /dialog/0/url (type): expected type "string", found null; /dialog/0 (dependencies): `url` is present, which requires: content_hash; /parties/0/tel (type): expected type "string", found null; /parties/1/tel (type): expected type "string", found null; /parties/2/tel (type): expected type "string", found null
```

The container sipnab sent passed the schema. The findings describe what the
store gives back, so compare the fetched file with the delivered one before
you report the container as wrong.

A file that already exists is not replaced.

- The fetcher does not ask the store for that uuid, and the run exits `1`.
- `--vcon-fetch-overwrite` replaces it.
- Neither form writes through a symbolic link.

Exit codes:

- `0` when the fetcher wrote every container and the schema accepts
  each,
- `1` when it wrote none for some uuid, or the schema refuses one,
- `2` when sipnab refuses a setting given on the command line,
- `3` when the store refused the credential or the client.

A config file sipnab refuses exits `1`, as on any
run.

### Fetch an encrypted vCon

A container that an [encrypting rule](#encrypt-what-a-rule-writes) wrote is in
the encrypted form, and a store hands it back as the forwarder sent it. Give the
fetcher the private key of the `encrypt_to` certificate, readable by its owner
only, and it writes the vCon inside:

```sh
sipnab --vcon-fetch 0158a120-0392-81a5-a0a3-98c35ae1193c \
  --vcon-fetch-kind conserver --allow-http --vcon-fetch-url http://127.0.0.1:8000 \
  --vcon-fetch-auth-file conserver.key --vcon-fetch-out fetched \
  --vcon-fetch-decrypt-key /etc/sipnab/vcon-recipient.key
```

For each encrypted container the fetcher:

- finds the uuid in the container's `unprotected` header;
- decrypts it with the key;
- verifies the signature of the signed form inside against the first
  certificate in its `x5c`;
- inflates the payload when it is gzip (it starts with the gzip magic bytes
  `1f 8b`), stopping at `--vcon-fetch-max-size` bytes;
- checks that the vCon inside holds the uuid asked for;
- checks it against the vendored schema;
- writes it to `<uuid>.vcon.json`, mode `0600`.

The log line gives the SHA-256 fingerprint of the certificate the signature
verified against. Compare it with your signing certificate:
`openssl x509 -noout -fingerprint -sha256 -in vcon-signing.crt`.

If the key does not decrypt the container, the signature does not verify,
a header carries a JWE `zip`, or a gzip payload inflates past
`--vcon-fetch-max-size`, the fetcher writes nothing for that uuid and the run exits `1`. Without
`--vcon-fetch-decrypt-key`, it writes an encrypted container as the store
holds it, and says so in its log line.

#### Check who signed it

A valid signature shows that the holder of the key in `x5c` signed the
container. It does not show who that is. Two settings make the fetcher check
the signer before it writes anything. Neither needs a key for a signed container.
An encrypted container needs `--vcon-fetch-decrypt-key` as well: without it, the
signer is out of reach, and the fetcher writes nothing for it and names the flag.

- `--vcon-fetch-signer-ca <FILE>` (`[vcon_fetch] signer_ca`): the signing
  certificate must chain, through the intermediate certificates the
  container carries in `x5c`, to a CA certificate in this PEM file, and every
  certificate in that chain must be within its validity period now. The value
  `system` uses the host's CA bundle, the one the fetcher trusts for HTTPS;
  write `./system` for a file of that name. The fetcher does not check the
  signing certificate's extended key usage.
- `--vcon-fetch-signer-sha256 <HEX>` (`[vcon_fetch] signer_sha256`): the
  signing certificate's SHA-256 fingerprint must be this one. Write it as
  `openssl x509 -noout -fingerprint -sha256` prints it, or as 64 hex digits
  without colons, in either case.

```sh
sipnab --vcon-fetch 0158a120-0392-81a5-a0a3-98c35ae1193c \
  --vcon-fetch-kind conserver --allow-http --vcon-fetch-url http://127.0.0.1:8000 \
  --vcon-fetch-auth-file conserver.key --vcon-fetch-out fetched \
  --vcon-fetch-decrypt-key /etc/sipnab/vcon-recipient.key \
  --vcon-fetch-signer-ca /etc/sipnab/vcon-signing-ca.pem
```

With both, the fetcher applies both, to an encrypted container and to a
signed one alike. With either, it writes nothing for a container whose signer
fails the check, nor for a container that is not signed, which has no signer
to check. The log line says why and the run
exits `1`. When a container carries more than one signature, the checks
apply to the first, the one the log line names.

### A signed container

A container in the signed form that is not encrypted
([draft-ietf-vcon-vcon-core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2))
needs no key. The fetcher verifies it as `-I`, `analyze_vcon` and
`validate_vcon` do, by the same function:

- it verifies the signature of every signed layer against the first
  certificate in that layer's `x5c`;
- it refuses a layer whose signature header names a `uuid` other than the
  uuid of the vCon inside
  ([The uuid a signature names](#the-uuid-a-signature-names));
- it checks the outermost signer against `--vcon-fetch-signer-ca` and
  `--vcon-fetch-signer-sha256` when the operator sets them;
- it checks that the vCon inside holds the uuid asked for, and checks that
  vCon against the vendored schema;
- it writes the container as the store holds it, signature included, to
  `<uuid>.vcon.json`, mode `0600`, and the log line gives the signer's SHA-256
  fingerprint.

The fetcher writes nothing for a signed container whose signature does not
verify, or whose signer fails a check, and the run exits `1`, as `-I` refuses
to read it.

### Read what came back

Each file is one vCon, as JSON.

- `-I` reads it the way it reads a capture.
  For example: `sipnab -N -I fetched/<uuid>.vcon.json --analyze` (see
  [Analyze a stored vCon](#analyze-a-stored-vcon)).
- Any JSON tool reads it too.
  For example: `jq '.parties, .dialog[].type' fetched/<uuid>.vcon.json`.

### Fetch from an agent or a REST client

A running sipnab server can read one container from the same store by uuid
and hand it back in the answer:

- the MCP tool [`fetch_vcon`](mcp-tools-vcon.md#fetch_vcon), with
  `--mcp-allow-vcon-fetch`;
- [`GET /v1/vcon/fetch/{uuid}`](rest-api.md#get-v1vconfetchuuid), with
  `--api-allow-vcon-fetch`.

Each door is off unless the run has its flag, because this is the one way a
server process connects to a vCon store. The store comes from the
`[vcon_fetch]` keys in the config file and from nowhere else:

- `url`, `kind` and `auth_file` say where and with which credential;
- `decrypt_key`, `signer_ca` and `signer_sha256` decrypt an encrypted container
  and check who signed it, as they do for the fetcher;
- `timeout`, `max_size`, `max_response_head`, `ca` and `extra_ca` apply as
  they do for the fetcher.

The caller gives a uuid and nothing else. It never names a URL, a kind or a
key, and the answer never holds a key or the credential. Each request makes
the checks the fetcher makes, by the same function, and writes no file. With a
door's flag and no `[vcon_fetch] url`, that door refuses each request and names
the keys. A `[vcon_fetch]` store whose credential or key file sipnab cannot
read stops the run at startup, naming the flag.

```toml
[vcon_fetch]
kind = "conserver"
allow_http = true
url = "http://127.0.0.1:8765"
auth_file = "store.key"
```

```sh
sipnab -N -I sip-rtp-g711.pcap --config sipnab.toml --api 127.0.0.1:18080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem \
  --api-key "$SIPNAB_API_KEY" --api-allow-vcon-fetch
```

```sh
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:18080/v1/vcon/fetch/0158a120-0392-8751-9a04-9decf1485b22 \
  | jq -c 'del(.container)'
```

```json
{"decrypted":false,"schema_findings":[],"schema_version":1,"signature_algorithm":null,"signature_verified":false,"signer_sha256":null,"stored_form":"unsigned","uuid":"0158a120-0392-8751-9a04-9decf1485b22"}
```

`container` holds the vCon: decrypted when the store held it encrypted and
the config sets `decrypt_key`, else as the store holds it. `decrypted`,
`signature_verified`, `signature_algorithm` (from 0.6.0 on) and
`signer_sha256` say which checks it passed. A signed
container that is not encrypted comes back as stored, signature included,
with `signature_verified: true` once its signature verifies, as
[A signed container](#a-signed-container) describes.

### Hand calls to a store from an agent

An agent connected to sipnab's MCP server can export calls for a store
itself. Two parts of the server help it do that in a checked order:

- the prompt `vcon-handoff`, which a client lists under `prompts/list` and
  fetches with `prompts/get`;
- the resource template `sipnab://vcon/{call_id}`, which reads one call's
  container through `resources/read`.

Neither needs a flag beyond `--mcp`, and neither sends anything to a store.
The agent, or you, hands the containers over afterwards. The run needs the
`vcon` feature for the export, and `mcp`. Every release package carries `mcp`,
and [Before you start](#before-you-start) names the ones that carry `vcon`.

A client that shows MCP prompts offers `vcon-handoff` by name. Over the stdio
wire, these lines ask for it and then read one container:

```sh
# Run all of these, in order.
{ printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"doc","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"vcon-handoff","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"sipnab://vcon/1-1966@10.0.2.20"}}'
  sleep 3; } | sipnab -N --mcp -I tests/pcap-samples/sip-rtp-g711.pcap --quiet > mcp.out
```

The answer to `id` 2 is the procedure the agent follows, in five steps:

```text
You are exporting vCon containers with sipnab for another system to store.

1. `capture_status` -- a container built from a partly-parsed capture is missing messages, and the store cannot tell.
2. `validate_filter` on the filter that selects the calls. Read `valid` and `total_matched` against `total_dialogs`: a filter that does not parse, or that matches nothing on a full capture, is the finding, not an empty export.
3. `export_vcon` with that `filter`, never one `call_id` at a time. If `truncated` is true, `total_matched` says how many were left out; narrow the filter rather than reporting the page as the set. Read each container's `completeness` block: audio refused for size looks, to a reader, like a call with no audio.
4. `validate_vcon` on each exported container, passed as `container`. Passing `call_id` instead exports a second document with a different creation time, so its result describes a container you did not send.
5. Record each container's `digest` (SHA-256 of the container) and its `call_id`. The store's ledger entry is compared against that digest; a digest you did not record cannot be matched later.

Hand over only containers that came back `valid`. For any that did not, report the `instance_path` and `keyword` of each finding rather than editing the container to pass.
```

The answer to `id` 3 holds the container as text, under
`contents[0].text`, with `mimeType` `text/plain`. Parse that text as JSON.

What to check before anything leaves:

- Every `validate_vcon` verdict is `valid`. The prompt tells the agent to hand
  over nothing else, and to report each finding rather than edit the container.
- `truncated` on `export_vcon` is `false`, or `total_matched` says how many
  calls the page left out.
- The `digest` the agent recorded for each container matches the SHA-256 of
  the bytes the store received.

When it does not work:

- `prompts/get` answers `prompt 'vcon-handoff' is not served: it calls
  validate_filter, export_vcon, validate_vcon, which this server does not
  load. Add the bundle(s) signaling, vcon with --mcp-tools or [mcp] tools.`
  The server started with `--mcp-tools` naming too few bundles, here
  `core` alone, and `prompts/list` comes back empty. Add the bundles the
  message names ([Choosing which tools load](mcp-tools.md#choosing-which-tools-load)).
- `resources/read` answers `call_id 'nosuch@192.0.2.1' not found`, with
  `reason` `not_found`: the capture holds no call with that Call-ID. List the
  calls with `list_dialogs`.

## Walk through one, end to end

The capture is [`tests/fixtures/sip_call.pcap`](../tests/fixtures/sip_call.pcap),
a committed file in this repository.

- It holds one INVITE, a 100, a 180, a 200, the ACK, a BYE
  and its 200.
- That is seven messages, one Call-ID, two parties.

### Check the build carries the feature

Run `sipnab --version` and look for `vcon` in the features list, as
[Check that the binary carries the export](#check-that-the-binary-carries-the-export)
shows.

### Build the container

Run this from the repository root:

```sh
sipnab -N -I tests/fixtures/sip_call.pcap --export-vcon 'test-call-1@192.0.2.1' --vcon-out call.json --node-name capture-01 --no-cli-print --quiet
```

It prints nothing, exits 0 and writes `call.json`. `--node-name` sets the
node name the container records. Without it, sipnab records the host name.

To build the same container from a Rust program, read
[`examples/export_vcon.rs`](../examples/export_vcon.rs). It reads a capture
into a `DialogStore` and passes one dialog to
`sipnab::output::vcon::export_dialog`. Run it with:

```sh
cargo run --features vcon --example export_vcon -- tests/fixtures/sip_call.pcap
```

The [library page](library.md) covers reading a capture into a `DialogStore`.

### Read what came out

```sh
jq . call.json
```

The output below is that file in full, from the 0.5.299 release. The
`created_at` differs on every run. The `uuid` is the same on every run of one
capture: it derives from the node name, the Call-ID and the capture file's
absolute path, so yours matches the one below only when all three do. The
version is your build's.

**Reading `body`.** Every attachment and analysis `body`
below declares `"encoding": "json"`.

- [Section 2.3.2 of the core draft](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.3.2)
  defines that encoding as "The value of the body parameter is a JSON value
  (object, array, number, string, or one of the literals true, false, or null)".
- sipnab writes each of these bodies as the JSON object itself. A consumer
  indexes into it directly.
- A recording's body is `base64url` text, which is a string.
- A store can return a `json` body as a string holding the JSON text. sipnab's
  own readers accept both shapes.

```json
{
  "vcon": "0.5.0",
  "uuid": "018bcfe5-6800-80e8-a4cf-3f4a3333c813",
  "created_at": "2026-12-18T14:28:20.931356410+00:00",
  "subject": "SIP call test-call-1@192.0.2.1",
  "extensions": [
    "sip-signaling",
    "CC"
  ],
  "sessions": [
    {
      "start": "2023-11-14T22:13:20+00:00",
      "duration": 60.0,
      "parties": [
        0,
        1
      ],
      "dialog": [
        0
      ]
    }
  ],
  "parties": [
    {
      "sip": "sip:1001@192.0.2.1",
      "validation": "none",
      "sip_contact": "<sip:1001@192.0.2.1:5060>",
      "sip_user_agent": "sipnab-test/1.0"
    },
    {
      "sip": "sip:1002@192.0.2.2",
      "validation": "none",
      "sip_contact": "<sip:1002@192.0.2.2:5060>"
    },
    {
      "validation": "none",
      "role": "observer",
      "sip_user_agent": "sipnab/0.5.299 (observer; node capture-01)"
    }
  ],
  "events": [
    {
      "type": "join",
      "time": "2023-11-14T22:13:22+00:00",
      "sessions": 0,
      "party": 0
    },
    {
      "type": "join",
      "time": "2023-11-14T22:13:22+00:00",
      "sessions": 0,
      "party": 1
    },
    {
      "type": "drop",
      "time": "2023-11-14T22:14:20+00:00",
      "sessions": 0,
      "party": 0
    },
    {
      "type": "drop",
      "time": "2023-11-14T22:14:20.100+00:00",
      "sessions": 0,
      "party": 1
    }
  ],
  "dialog": [
    {
      "type": "recording",
      "sip_call_id": "test-call-1@192.0.2.1",
      "sip_from_tag": "1928301774",
      "sip_to_tag": "a6c85cf",
      "sip_cseq": 1,
      "start": "2023-11-14T22:13:20+00:00",
      "duration": 58.0,
      "parties": [
        0,
        1
      ]
    }
  ],
  "attachments": [
    {
      "purpose": "sip-message-trace",
      "party": 2,
      "dialog": 0,
      "start": "2023-11-14T22:13:20+00:00",
      "mediatype": "application/json",
      "encoding": "json",
      "body": {
        "call_id": "test-call-1@192.0.2.1",
        "messages": [
          {
            "call_id": "test-call-1@192.0.2.1",
            "contact": "<sip:1001@192.0.2.1:5060>",
            "cseq": {
              "method": "INVITE",
              "number": 1
            },
            "direction": "received",
            "dscp": 0,
            "dst": "192.0.2.2",
            "dst_port": 5060,
            "frame": "tests/fixtures/sip_call.pcap#0@4ed7f4560fa79e74",
            "from": "<sip:1001@192.0.2.1>;tag=1928301774",
            "has_sdp": false,
            "headers": {
              "CSeq": [
                "1 INVITE"
              ],
              "Call-ID": [
                "test-call-1@192.0.2.1"
              ],
              "Contact": [
                "<sip:1001@192.0.2.1:5060>"
              ],
              "Content-Length": [
                "0"
              ],
              "Content-Type": [
                "application/sdp"
              ],
              "From": [
                "<sip:1001@192.0.2.1>;tag=1928301774"
              ],
              "Max-Forwards": [
                "70"
              ],
              "To": [
                "<sip:1002@192.0.2.2>"
              ],
              "User-Agent": [
                "sipnab-test/1.0"
              ],
              "Via": [
                "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776asdhds"
              ]
            },
            "input_origin": "wire",
            "is_request": true,
            "method": "INVITE",
            "party": 0,
            "schema_version": 1,
            "sdp": "",
            "src": "192.0.2.1",
            "src_port": 5060,
            "timestamp": "2023-11-14T22:13:20+00:00",
            "to": "<sip:1002@192.0.2.2>",
            "transport": "UDP",
            "ua": "sipnab-test/1.0"
          },
          {
            "call_id": "test-call-1@192.0.2.1",
            "cseq": {
              "method": "INVITE",
              "number": 1
            },
            "direction": "received",
            "dscp": 0,
            "dst": "192.0.2.1",
            "dst_port": 5060,
            "frame": "tests/fixtures/sip_call.pcap#1@d391158030fec0ed",
            "from": "<sip:1001@192.0.2.1>;tag=1928301774",
            "has_sdp": false,
            "headers": {
              "CSeq": [
                "1 INVITE"
              ],
              "Call-ID": [
                "test-call-1@192.0.2.1"
              ],
              "Content-Length": [
                "0"
              ],
              "From": [
                "<sip:1001@192.0.2.1>;tag=1928301774"
              ],
              "To": [
                "<sip:1002@192.0.2.2>"
              ],
              "Via": [
                "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776asdhds"
              ]
            },
            "input_origin": "wire",
            "is_request": false,
            "reason": "Trying",
            "response_context": "1 INVITE",
            "schema_version": 1,
            "src": "192.0.2.2",
            "src_port": 5060,
            "status_code": 100,
            "status_text": "Trying",
            "timestamp": "2023-11-14T22:13:20.100+00:00",
            "to": "<sip:1002@192.0.2.2>",
            "transport": "UDP"
          },
          {
            "call_id": "test-call-1@192.0.2.1",
            "cseq": {
              "method": "INVITE",
              "number": 1
            },
            "direction": "received",
            "dscp": 0,
            "dst": "192.0.2.1",
            "dst_port": 5060,
            "frame": "tests/fixtures/sip_call.pcap#2@6223651e1d41c203",
            "from": "<sip:1001@192.0.2.1>;tag=1928301774",
            "has_sdp": false,
            "headers": {
              "CSeq": [
                "1 INVITE"
              ],
              "Call-ID": [
                "test-call-1@192.0.2.1"
              ],
              "Content-Length": [
                "0"
              ],
              "From": [
                "<sip:1001@192.0.2.1>;tag=1928301774"
              ],
              "To": [
                "<sip:1002@192.0.2.2>;tag=a6c85cf"
              ],
              "Via": [
                "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776asdhds"
              ]
            },
            "input_origin": "wire",
            "is_request": false,
            "party": 1,
            "reason": "Ringing",
            "response_context": "1 INVITE",
            "schema_version": 1,
            "src": "192.0.2.2",
            "src_port": 5060,
            "status_code": 180,
            "status_text": "Ringing",
            "timestamp": "2023-11-14T22:13:20.500+00:00",
            "to": "<sip:1002@192.0.2.2>;tag=a6c85cf",
            "transport": "UDP"
          },
          {
            "call_id": "test-call-1@192.0.2.1",
            "contact": "<sip:1002@192.0.2.2:5060>",
            "cseq": {
              "method": "INVITE",
              "number": 1
            },
            "direction": "received",
            "dscp": 0,
            "dst": "192.0.2.1",
            "dst_port": 5060,
            "frame": "tests/fixtures/sip_call.pcap#3@b8cb1b0c6d1dcb06",
            "from": "<sip:1001@192.0.2.1>;tag=1928301774",
            "has_sdp": false,
            "headers": {
              "CSeq": [
                "1 INVITE"
              ],
              "Call-ID": [
                "test-call-1@192.0.2.1"
              ],
              "Contact": [
                "<sip:1002@192.0.2.2:5060>"
              ],
              "Content-Length": [
                "0"
              ],
              "From": [
                "<sip:1001@192.0.2.1>;tag=1928301774"
              ],
              "To": [
                "<sip:1002@192.0.2.2>;tag=a6c85cf"
              ],
              "Via": [
                "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776asdhds"
              ]
            },
            "input_origin": "wire",
            "is_request": false,
            "party": 1,
            "reason": "OK",
            "response_context": "1 INVITE",
            "schema_version": 1,
            "src": "192.0.2.2",
            "src_port": 5060,
            "status_code": 200,
            "status_text": "OK",
            "timestamp": "2023-11-14T22:13:22+00:00",
            "to": "<sip:1002@192.0.2.2>;tag=a6c85cf",
            "transport": "UDP"
          },
          {
            "call_id": "test-call-1@192.0.2.1",
            "cseq": {
              "method": "ACK",
              "number": 1
            },
            "direction": "received",
            "dscp": 0,
            "dst": "192.0.2.2",
            "dst_port": 5060,
            "frame": "tests/fixtures/sip_call.pcap#4@79f3b0a0fb7668dc",
            "from": "<sip:1001@192.0.2.1>;tag=1928301774",
            "has_sdp": false,
            "headers": {
              "CSeq": [
                "1 ACK"
              ],
              "Call-ID": [
                "test-call-1@192.0.2.1"
              ],
              "Content-Length": [
                "0"
              ],
              "From": [
                "<sip:1001@192.0.2.1>;tag=1928301774"
              ],
              "Max-Forwards": [
                "70"
              ],
              "To": [
                "<sip:1002@192.0.2.2>;tag=a6c85cf"
              ],
              "Via": [
                "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776asdack"
              ]
            },
            "input_origin": "wire",
            "is_request": true,
            "method": "ACK",
            "party": 0,
            "schema_version": 1,
            "src": "192.0.2.1",
            "src_port": 5060,
            "timestamp": "2023-11-14T22:13:22.050+00:00",
            "to": "<sip:1002@192.0.2.2>;tag=a6c85cf",
            "transport": "UDP"
          },
          {
            "call_id": "test-call-1@192.0.2.1",
            "cseq": {
              "method": "BYE",
              "number": 2
            },
            "direction": "received",
            "dscp": 0,
            "dst": "192.0.2.2",
            "dst_port": 5060,
            "frame": "tests/fixtures/sip_call.pcap#5@72aa4e7a6836c5a4",
            "from": "<sip:1001@192.0.2.1>;tag=1928301774",
            "has_sdp": false,
            "headers": {
              "CSeq": [
                "2 BYE"
              ],
              "Call-ID": [
                "test-call-1@192.0.2.1"
              ],
              "Content-Length": [
                "0"
              ],
              "From": [
                "<sip:1001@192.0.2.1>;tag=1928301774"
              ],
              "Max-Forwards": [
                "70"
              ],
              "To": [
                "<sip:1002@192.0.2.2>;tag=a6c85cf"
              ],
              "Via": [
                "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776asdbye"
              ]
            },
            "input_origin": "wire",
            "is_request": true,
            "method": "BYE",
            "party": 0,
            "schema_version": 1,
            "src": "192.0.2.1",
            "src_port": 5060,
            "timestamp": "2023-11-14T22:14:20+00:00",
            "to": "<sip:1002@192.0.2.2>;tag=a6c85cf",
            "transport": "UDP"
          },
          {
            "call_id": "test-call-1@192.0.2.1",
            "cseq": {
              "method": "BYE",
              "number": 2
            },
            "direction": "received",
            "dscp": 0,
            "dst": "192.0.2.1",
            "dst_port": 5060,
            "frame": "tests/fixtures/sip_call.pcap#6@81da8415cc56003a",
            "from": "<sip:1001@192.0.2.1>;tag=1928301774",
            "has_sdp": false,
            "headers": {
              "CSeq": [
                "2 BYE"
              ],
              "Call-ID": [
                "test-call-1@192.0.2.1"
              ],
              "Content-Length": [
                "0"
              ],
              "From": [
                "<sip:1001@192.0.2.1>;tag=1928301774"
              ],
              "To": [
                "<sip:1002@192.0.2.2>;tag=a6c85cf"
              ],
              "Via": [
                "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776asdbye"
              ]
            },
            "input_origin": "wire",
            "is_request": false,
            "party": 1,
            "reason": "OK",
            "response_context": "2 BYE",
            "schema_version": 1,
            "src": "192.0.2.2",
            "src_port": 5060,
            "status_code": 200,
            "status_text": "OK",
            "timestamp": "2023-11-14T22:14:20.100+00:00",
            "to": "<sip:1002@192.0.2.2>;tag=a6c85cf",
            "transport": "UDP"
          }
        ],
        "schema_version": 1,
        "sip_call_id": "test-call-1@192.0.2.1",
        "version": "1.0"
      }
    },
    {
      "purpose": "sipnab-capture-completeness",
      "party": 2,
      "dialog": 0,
      "start": "2023-11-14T22:13:20+00:00",
      "mediatype": "application/json",
      "encoding": "json",
      "body": {
        "blind_spots": [],
        "call_ended": true,
        "dialogs_refused": 0,
        "dialogs_rotated": 0,
        "dialogs_suppressed_by_deny": 0,
        "frames_read": 7,
        "gate_closed_during_run": false,
        "headers_dropped_oversize": 0,
        "media": "none-decodable",
        "media_note": "No RTP streams to export",
        "messages_evicted": 0,
        "node": "capture-01",
        "note": "Produced by sipnab 0.5.299 on node capture-01. sipnab OBSERVED this dialog and took no part in it: the parties below are what the From and To headers said, not identities anyone established. No media is in this container because this run decoded none for the dialog; the capture_completeness media_note says what was measured. That is a statement about what this run kept, not a finding that the call was silent. sipnab read 7 frame(s) for this capture. No omissions recorded: every message sipnab held for this dialog is in this container. A capture-level analysis ran and ranked no blind spots.",
        "sip_discarded_by_port_gate": 0,
        "sip_discarded_by_websocket_gate": 0,
        "sipnab_version": "0.5.299",
        "streams_rotated": 0,
        "undecodable_frames": 0
      }
    }
  ],
  "analysis": [
    {
      "type": "report",
      "dialog": 0,
      "vendor": "sipnab",
      "product": "sipnab 0.5.299 (passive observer; not a recording system)",
      "schema": "sipnab-dialog-diagnosis/1",
      "mediatype": "application/json",
      "encoding": "json",
      "body": {
        "capture_completeness": {
          "blind_spots": [],
          "call_ended": true,
          "dialogs_refused": 0,
          "dialogs_rotated": 0,
          "dialogs_suppressed_by_deny": 0,
          "frames_read": 7,
          "gate_closed_during_run": false,
          "headers_dropped_oversize": 0,
          "media": "none-decodable",
          "media_note": "No RTP streams to export",
          "messages_evicted": 0,
          "node": "capture-01",
          "note": "Produced by sipnab 0.5.299 on node capture-01. sipnab OBSERVED this dialog and took no part in it: the parties below are what the From and To headers said, not identities anyone established. No media is in this container because this run decoded none for the dialog; the capture_completeness media_note says what was measured. That is a statement about what this run kept, not a finding that the call was silent. sipnab read 7 frame(s) for this capture. No omissions recorded: every message sipnab held for this dialog is in this container. A capture-level analysis ran and ranked no blind spots.",
          "sip_discarded_by_port_gate": 0,
          "sip_discarded_by_websocket_gate": 0,
          "sipnab_version": "0.5.299",
          "streams_rotated": 0,
          "undecodable_frames": 0
        },
        "final_status_code": 200,
        "schema_version": 1,
        "sip_call_id": "test-call-1@192.0.2.1"
      }
    }
  ]
}
```

What the output shows:

**Three parties for a two-party call.** The last entry is sipnab.

- It carries no `sip` URI, because sipnab sent no SIP.
- Its `role` is `observer`.
- Both attachments point their `party` index at it (index 2), so every
  document in the container names its origin.

**The callee has no `sip_user_agent`.** sipnab reads a party's `Contact` and
`User-Agent` or `Server` header off a message that party sent. In this
capture, the callee's `200 OK` carries a `Contact` and neither of the other
two. An absent field means the capture never saw one. It does not mean the
endpoint has none.

**The Dialog Object describes no media.**

- This run retained no RTP payload, so `media` is `none-decodable` and
  `media_note` says why.
- The object's type is `recording` with no content: the placeholder
  described in
  [Read what a container says the capture missed](#read-what-a-container-says-the-capture-missed).
- It has no `disposition`. The call in this fixture completed.

**The completeness body appears twice.** It appears once as an attachment,
and once inside the report, with the same value.

## What the Dialog Object says about the call

draft-ietf-vcon-vcon-core-05 spreads what core-04 put on one Dialog Object over three arrays.
sipnab fills each from what the capture shows, and leaves a member out when the capture does not show it.

| Array | What sipnab writes in it |
|---|---|
| `sessions` | One Session Object per SIP dialog: when the leg ran, who was on it and who placed it |
| `dialog` | The signaling object first, then one `text` object per SIP MESSAGE |
| `events` | What a party did and when: `join`, `drop`, `hold`, `unhold`, key presses and transfers |

### `sessions`: one per SIP dialog

[Section 4.1.10 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.10) requires a Session Object beside any Dialog Object, and [section 4.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.2) defines it.
sipnab writes one for each SIP dialog.
A container for one leg has one, at index 0.
A [`grouping = "call"`](#calls-through-a-pbx-or-a-b2bua) container has one per leg, in leg order.

- `start` is the first message of the dialog that sipnab saw.
- `duration` is the seconds from `start` to the first BYE.
  - It is absent when the capture holds no BYE, because the end is then not known.
  - When the container carries a recording that lost frames from its start, `duration` runs to the last media packet if that is later.
    The recording's own `start` and `duration` are then the file's, and the Session Object's are the call's.
    [`[limits] max_audio_bytes`](config-reference.md#limits) says when sipnab releases frames.
- `parties` is `[0, 1]`: the `From` party, then the `To` party.
  - [Section 4.2.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.2.3) makes these the receivers of the session's dialog.
  - The observer is never in it: sipnab took no part in the call.
- `originator` is absent when party 0 is the caller.
  - [Section 4.2.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.2.4) writes it only when the first listed party is not the originator.
  - Party 0 is the caller when the capture holds the request that created the dialog, which carries no `To` tag.
  - When the capture joined the call later, the caller is not known.
    sipnab then adds an empty party, which carries only `validation`, before the observer, and `originator` names it.
    Section 4.2.4 gives that form for an originator that is not known.
- `session_id` is the [RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html) `Session-ID` of the first message that carried the header.
  - [Section 4.2.5](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.2.5) puts it on the Session Object when it applies to the whole session, which a SIP dialog's does.
  - It always has both members, `local` and `remote`, each 32 hexadecimal digits in lower case.
  - A half the header does not carry, or carries as the nil UUID, is the nil UUID, 32 zeros.
    [Section 4.5.9](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.5.9) says the nil UUID SHOULD stand for the end that has none.
    A first INVITE carries only its sender's half, so its `remote` is the nil UUID.
  - It is absent when the capture holds no `Session-ID`, when either half is not a UUID, and when both halves are the nil UUID.
  - `--redact` replaces each UUID with a reference, or with its pseudonym in a `0.4.0` container, and leaves a nil UUID as it is.
- `dialog` lists the index of every Dialog Object of the leg.
  Each Dialog Object is in exactly one Session Object.

A transfer adds Session Objects with no member, `{}`.
[A transfer the capture shows accepted](#a-transfer-the-capture-shows-accepted) says which and why.

### The signaling object in `dialog`

The first Dialog Object of a leg describes its signaling.

- `parties` names who contributed to the dialog, per [section 4.5.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.5.4).
  - On a `recording` with no content it is `[0, 1]`, the `From` party and the `To` party.
  - On an `incomplete` object it is the caller alone, because the call it tried to place never carried the other party.
  - A container that carries audio lists the party of each channel instead.
  - On a recording of two channels, a channel sipnab cannot attribute names a Party Object of its own that holds only `validation: "none"`. sipnab does not guess that it is the other party.
  - On a recording of one channel that sipnab cannot attribute, `parties` is absent.
- `duration` is the conversation in seconds, from the 200 to the initial INVITE to the BYE.
  - [Section 4.5.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.5.3) defines `duration` in seconds.
  - It is absent when the capture lacks the initial INVITE, its 200 or the BYE.
  - `start` stays the first message sipnab saw, so `start` plus `duration` is not the end of the call.
    The Session Object's `start` and `duration` give that.
  - On an object with no `body` or `url`, `duration` is not the length of any recording.
    A consumer that reads `duration` to size media must check for content first.
- `sip_cseq` is the CSeq number of the request that created the dialog.
  - [Section 5.4 of draft-howe-vcon-sip-signaling-00](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-5.4) defines it as "the sequence number from the CSeq header field of the INVITE or other dialog-creating request".
  - It is absent when the capture joined after that request.

### What each party did

`events` lists what the capture shows each party doing, in time order, per [section 4.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.3).
It is a member of the container, not of a Dialog Object, and it is absent when the capture shows no event.

- Each entry has `type`, `time`, `party` and `sessions`.
  - `sessions` is one index: the Session Object of the leg the event happened on.
- `join`: both parties, at the 200 to the initial INVITE, when the capture holds that INVITE and its 200.
- `drop`: the sender of the first BYE, at the BYE, and the other party at the 2xx that answers it.
- `hold`: a re-INVITE or UPDATE whose audio is `sendonly` or `inactive` puts the other party on hold, at the request.
- `unhold`: a later `sendrecv` offer from the same sender takes that party off hold.
  A `recvonly` offer changes nothing.
- `keydown` and `keyup` carry the digit in `button`, and appear only from a rule with `dtmf_events = true`.
  - An INFO with `application/dtmf-relay` is a `keydown` at the INFO and a `keyup` after its stated `Duration`.
  - An [RFC 4733](https://www.rfc-editor.org/rfc/rfc4733.html) telephone event is a `keyup` at its end packet and a `keydown` its duration before.
    The event belongs to the party whose own SDP advertised the sending socket.
    When no SDP advertised the sending socket, the party whose SDP advertised the destination socket received the event, and the other party of the two sent it.
    This is the same SDP endpoint that links the stream to its dialog.
  - The rule turns telephone-event decoding on for the run.
  - sipnab keeps at most 256 telephone events per RTP stream. It drops later ones.
- sipnab writes no `mute` or `unmute`, because SIP carries no signal for either.
- A message whose tags match neither party adds nothing.
  An event adds nothing when neither party advertised its sending socket and no single party advertised its destination socket, because then sipnab cannot name a party as the receiver.
- `--redact` removes `keydown` and `keyup`, because a digit can be a PIN, and keeps the rest.
- A container that holds several legs moves each entry's `party` and `sessions` with the rest of the indices.

### A transfer the capture shows accepted

A REFER ([RFC 3515](https://www.rfc-editor.org/rfc/rfc3515.html)) that the capture shows answered with a 2xx becomes one Event Object, per [section 4.3.1.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.3.1.3).

| Member | Value |
|---|---|
| `type` | `consultative-transfer` when `Refer-To` carries a `Replaces`, which names a call the transferor already has with the target. `blind-transfer` otherwise |
| `time` | When sipnab captured the REFER |
| `sessions` | The leg that carried the REFER |
| `party` | The party that sent the REFER, the transferor |
| `transferee` | The other party of the leg |
| `transfer_target` | A Party Object sipnab adds for the `Refer-To` URI: `sip` for a SIP URI, `tel` for a tel URI, and no member but `validation` when sipnab cannot read the URI ([section 4.3.10](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.3.10)) |
| `target_session` | A Session Object for the call between the transferee and the target |
| `consultation` | On `consultative-transfer` only: a Session Object for the call the transferor has with the target |

- The target and consultation calls are other SIP dialogs.
  This container does not hold them, so each is a Session Object with no member, `{}`.
  Section 4.3.1.3 asks for a Session Object of its own for each role, so two transfers on one leg add separate ones.
- One REFER is one event: a retransmission has the same sender tag and CSeq.
- A REFER makes no event in two cases, and the completeness note counts each.
  - The capture holds no 2xx answer to it. A refused REFER transferred nothing, and an unanswered one may not have.
  - Its tag matches neither party, so the transferor would be a guess.
- sipnab writes no `consultation-start`, `transfer-abandoned`, `transfer-recall` or `conference-add`.
  A REFER and its answer do not show which of them happened.

### Text a party sent

Each SIP MESSAGE ([RFC 3428](https://www.rfc-editor.org/rfc/rfc3428.html)) that carries content becomes a Dialog Object of type `text`, per [section 4.5.1.2 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.5.1.2).
These objects come after every other Dialog Object, so they move no index.

- There is one per message, and a retransmission with the same sender and CSeq is the same message.
- `start` is when sipnab captured the message.
  Section 4.5.2 uses the send time when the typing time is not known.
- `parties` is the sender alone, the one contributor.
  The receiver is in the Session Object's `parties`.
  - It is absent when the message's tag names neither party.
- `mediatype` is the message's `Content-Type`, and the body is inline.
  - sipnab keeps the parameters: `text/plain;charset=UTF-8` stays `text/plain;charset=UTF-8`.
    A reader needs the `charset` to decode the body.
  - A message without a `Content-Type` is `text/plain`.
  - A `Content-Type` that does not begin with a type, a slash and a subtype becomes `application/octet-stream`.
    [Section 2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.2) defines the value as a type, a slash and a subtype.
  - A UTF-8 body uses `encoding: "none"`; any other body is base64url.
- A MESSAGE with no body is not a text dialog, and neither is an `application/im-iscomposing+xml` typing indication ([RFC 3994](https://www.rfc-editor.org/rfc/rfc3994.html)).
- `--redact` removes the body, `encoding` and `mediatype`, and keeps `start` and `parties`, as it does for a recording.
- sipnab does not parse MSRP, so text sent over an MSRP session has no text dialog.

### Contact-center labels

A rule can copy three SIP headers into the `campaign`, `skill` and `interaction_id` parameters of [draft-ietf-vcon-cc-extension-02 section 3.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-cc-extension-02#section-3.2).
sipnab declares the `CC` extension in `extensions` already.

```toml
[[vcon.rule]]
name                  = "queues"
when                  = "method == 'INVITE'"
dir                   = "/var/spool/sipnab-vcon/queues"
campaign_header       = "X-Campaign"
skill_header          = "X-Queue"
interaction_id_header = "X-Interaction-ID"
```

- Each value comes from the first message in the call that carries the header, matched without regard to case.
- A header the call never carried, or one with no value, leaves its parameter absent.
- The values go on the first Dialog Object, the signaling one.
- A key that is not a SIP header name, such as one holding a space or a colon, refuses the run.
- `--redact` turns each of the three into a reference of type `UNSPECIFIED`.
  In a `0.4.0` container each is a keyed token instead, so two containers of one interaction still match.
- The parameter is `interaction_id`, as section 3.2.3 spells it.
  vcon-lib's list of Dialog parameters spells it `interaction`, so a vcon-lib reader that filters on that list drops it.

## A SIPREC recording session

On a tap beside a session recording server (SRS), sipnab sees the recording session that a session recording client (SRC) opens, not the recorded call itself.
[RFC 7866 section 6.1.1](https://www.rfc-editor.org/rfc/rfc7866.html#section-6.1.1) puts the SRC in the `From` header and the SRS in the `To` header.
The people on the recorded call appear only in the [RFC 7865](https://www.rfc-editor.org/rfc/rfc7865.html) metadata, the `application/rs-metadata+xml` part that the SRC sends beside its SDP.

When the recording session's INVITE, or a later request from the SRC, carries metadata that names at least one participant, the container shows the recorded call.

- Parties 0 and 1 stay the `From` and `To` of the recording session.
  - The party that sent the metadata has `role: "recording-client"`, and the other one has `role: "recording-server"`.
  - The `role` parameter comes from the `CC` extension, which sipnab already uses for `"observer"`.
    The extension allows values other than the ones it lists.
- Each `<participant>` becomes one party, in metadata order, after parties 0 and 1 and before the observer.
  - `sip` is the `aor` of the participant's `<nameID>` when it is a `sip:` or `sips:` URI.
    `tel` is the `aor` when it is a `tel:` URI, or a global number in the user part of a SIP AOR, by the rule in [`tel`](#one-thing-sipnab-does-supply-narrowly-tel).
  - `name` is the `<name>` inside the `<nameID>`.
    [RFC 7865 section 6.5.1](https://www.rfc-editor.org/rfc/rfc7865.html#section-6.5.1) defines the pair: "nameID - This attribute is a list of (Name, AoR) tuples."
    sipnab reads the first `aor` and the first `<name>`.
  - An AOR that is a host name or an IP address gives no `sip` or `tel`. RFC 7865 allows both forms.
  - `validation` is `"none"` and `role` is absent.
    The SRC asserted these identities, and sipnab cannot check them.
- The `sipnab-siprec-streams` attachment maps each recorded stream to the party that sends it:

  ```json
  { "streams": [
      { "label": "0", "stream_id": "1a2b3c4d", "party": 2 },
      { "label": "1", "stream_id": "2b3c4d5e", "party": 2 },
      { "label": "2", "stream_id": "3c4d5e6f", "party": 3 } ] }
  ```

  - The sender is the participant whose `<participantstreamassoc>` lists the stream under `<send>`.
    [RFC 7865 section 6.8.1](https://www.rfc-editor.org/rfc/rfc7865.html#section-6.8.1): "The presence of this attribute indicates that a participant is contributing to a stream."
    A `<recv>` entry does not make a participant the sender.
  - `party` is absent on a stream that no `<send>` names.
  - A container that holds several legs moves each `party` with the rest of the party indices.
- When the container carries audio, the recording's `parties` names the participant on each channel.
  - Each stream has an `a=label` on the m-line of the SRC's SDP that carries it.
    [RFC 7866 section 7.1.1](https://www.rfc-editor.org/rfc/rfc7866.html#section-7.1.1) requires the SRC to put an `a=label` ([RFC 4574](https://www.rfc-editor.org/rfc/rfc4574.html)) on each media stream, to tie the recorded stream to the metadata.
  - The `<label>` in the metadata names that m-line.
    [RFC 7865 section 6.7.1](https://www.rfc-editor.org/rfc/rfc7865.html#section-6.7.1): "The 'label' attribute within the 'stream' XML element references an SDP "a=label" attribute that identifies an m-line within the RS SDP."
  - sipnab matches the address and port that sent the RTP to the m-line that names them, then follows the label to the stream and the stream to its sender.
  - The labels come from the SDP in the same message as the metadata.
    [RFC 7866 section 7.1.1](https://www.rfc-editor.org/rfc/rfc7866.html#section-7.1.1) limits a label's scope to "the SDP and metadata conveyed in the bodies of the SIP request or response that the label appeared in."
  - When a channel's address and port match no labeled m-line, [the rule for an ordinary call](#the-signaling-object-in-dialog) applies to every channel.
- The completeness note says that the dialog is a SIPREC recording session, and where the participants came from.

A recording session whose metadata names no participant keeps the container of an ordinary call: three parties, no roles and no stream map.
The completeness note then says the dialog is a SIPREC recording session and why the participants are missing.
sipnab treats a dialog as a recording session in this case when its opening INVITE has `Require: siprec` or a `Contact` with `+sip.src`.
The note names one of two causes:

- no message in the dialog carried an `rs-metadata` part that sipnab could read, or
- the metadata named no participant, which is what a malformed or truncated XML body gives.

`--redact` rewrites a participant's `sip`, `tel` and `name` as it rewrites every other party's.
The metadata XML itself leaves the container with the other message bodies (see [The message trace](#the-message-trace)).

A container whose content a deny header withheld carries no participants.
Its parties are the SRC, the SRS and the observer.

## The SIP signaling attachments

The `sip-signaling` extension of [draft-howe-vcon-sip-signaling-00](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00) stores SIP in attachments.
sipnab declares the extension in `extensions`.

### The message trace

The `sip-message-trace` attachment holds every message sipnab kept for the dialog.
Its body follows the trace format of [section 6.2.1](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-6.2.1), and keeps sipnab's own fields beside it.

- `version` is the string `"1.0"`, the trace format version the draft defines.
  - `schema_version` is the number `1`, for readers of sipnab's own shape.
- `call_id` and `sip_call_id` both hold the Call-ID.
- Each message carries the draft's fields.
  - `timestamp` is when sipnab captured it.
  - `direction` is `"received"` on every message.
    The draft defines it from the producer's side, and sipnab sent nothing.
  - `party` is the index of the party whose tag the message carries.
    It is absent when the tags match neither party, such as a `100 Trying` from a proxy.
  - A request carries `method`.
    A response carries `status_code` and `status_text` instead.
  - `headers` maps each header name to a list of its values, without the credential headers.
  - `body` is the message body when there is one.
    A body that is not UTF-8 is base64url text, with `body_encoding: "base64url"`.
- Under `--redact`, no message keeps `body` or `body_encoding`.
  - A body can be the conversation itself, such as the text of a SIP MESSAGE.
  - The SDP is still in `sdp`, [redacted](#what-redaction-keeps).
- A container that holds several legs moves each message's `party` with the rest of the party indices.

### The INVITE and the final response

A rule with `sip_messages = true` attaches the two messages [section 8.1](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-8.1) asks of a minimal producer.

```toml
[[vcon.rule]]
name         = "with-wire-messages"
when         = "method == 'INVITE'"
dir          = "/var/spool/sipnab-vcon/wire"
sip_messages = true
```

- `sip-invite` is the initial INVITE, and `sip-response` is its final response.
  - Both use `mediatype: "message/sip"` and hold the message as captured, per [section 6.1.2](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-6.1.2).
  - The final response is the last 200 to 699 response to an INVITE without a `To` tag.
    After a `407` challenge, that is the answer to the INVITE sent again with credentials.
  - The INVITE is the one with that response's CSeq number.
  - With no final response in the capture, sipnab attaches the last initial INVITE alone.
- `sip-sdp` holds the SDP body of each of the two, with `mediatype: "application/sdp"`, per [section 6.3](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-6.3).
- Each attachment's `party` is the party whose tag the message carries.
  - It is the observer when the tag matches neither party, such as a proxy's own response.
  - `start` is when sipnab captured the message, and `dialog` is 0.
- The bytes lose every credential header line, such as `Proxy-Authorization`, as the trace does.
  - sipnab keeps the body byte for byte, so `Content-Length` still matches it.
- UTF-8 messages use `encoding: "none"`; others use `base64url`.
- The rule's inline budget, `max_inline_media_mib` or `--vcon-max-inline-media`, covers the attachments together.
  - An attachment that does not fit stays out.
    The `sipnab-capture-completeness` attachment names it, with its size, in `sip_messages_refused`.
- `--redact` removes all three kinds of attachment.
  - The bytes hold every identifier the trace holds, and redaction cannot rewrite them without changing the message they copy.
- sipnab's own `-I` reader takes the messages from the trace, and reads `message/sip` attachments only from a container without a trace.

### The network's STIR verdict

sipnab checks no PASSporT signature and fetches no certificate.
When the network has verified a call, it says so in a `verstat` parameter (ATIS-1000074) on `P-Asserted-Identity` or `From`.
sipnab copies that verdict into a `stir-verification-report` attachment, the report of [section 7.3](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-7.3).

- The report comes from the first INVITE without a `To` tag that carries `verstat`.
  - sipnab reads `P-Asserted-Identity` first, then `From`.
  - With no `verstat`, there is no report, even when the INVITE carries a PASSporT.
- `result` maps the `verstat` value onto the draft's values.
  - `TN-Validation-Passed` is `verified`.
  - `TN-Validation-Failed` is `failed`.
  - `No-TN-Validation` is `no-signature` when the INVITE carried no `Identity` header.
    When it carried one, `result` is absent, because the draft has no value for "not verified".
- `attestation`, `orig_tn` and `dest_tn` are the claims of the PASSporT in the same INVITE, when there is one.
- `timestamp` is when sipnab captured the INVITE, which is after the network verified it.
- `verifier` is absent, because the header does not name who verified.
- `reason` states that sipnab transcribed the value and verified nothing.
- `verstat` and `verstat_header` keep the value as written and the header it came from.
- `party` is 0, the caller, and `dialog` is 0.
- `--redact` removes `orig_tn` and `dest_tn`, as it removes the PASSporT from the party.

### Tags

Every container a `[[vcon.rule]]` writes carries a `tags` attachment.
Its body is a list of `"name:value"` strings, the shape vcon-lib's `Vcon.add_tag` writes and `Vcon.get_tag` reads.

- `rule:<name>` names the rule that wrote the container.
- `filter:<name>` names each [named filter](filter-dsl.md#named-filters) the rule's `when` references by `@name` and the call matched on its own.
  - The names follow the order of their first appearance in `when`.
  - A call matches a filter when at least one of its legs does.
- `finding:<name>` names each detection of the signaling diagnosis the analysis reports, at most five.
  - The names are the field names of `signaling_diagnosis` in the analysis body, such as `final_failure` or `retransmissions`, in that object's order.
  - A container that holds several legs names each finding once.
- No value contains a colon.
  vcon-lib takes the text between the first colon and the next one as the value.
- `party` is the observer and `dialog` is 0.
- A container from `--export-vcon-when`, the REST API or MCP has no rule name and carries no `tags` attachment.
- A withheld container carries none.

## Read what a container says the capture missed

A vCon has no field that marks a record as incomplete. sipnab types each
Dialog Object by what it carries, and states what the capture missed in two
places in the container. This section says how to read both.

### How sipnab types the Dialog Object

The core draft's `type` takes three values: `recording`, `text` and
`incomplete`. sipnab chooses by what the object
carries, and by the one outcome it can observe, a final failure:

| The object holds | `type` | `disposition` |
|---|---|---|
| audio | `recording` | absent: it is a field of `incomplete` |
| no content, no observed failure | `recording`, with no content | absent |
| no content, an observed final failure | `incomplete` | the reason, always |

The middle row is the placeholder of
[section 4.5 of the core draft](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.5).

- It is for a dialog the producer knows occurred but holds little or nothing from.
- Such a Dialog Object "contains only
  the type parameter". For a call that reached setup, its type is `recording`.
- [Section 4.5.5](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.5.5) waives `mediatype` when the content is
  absent.
- "No observed failure" covers:
  - an answered call,
  - a call whose final response the capture never saw,
  - a redirect.
- sipnab cannot tell from the wire whether the second reached setup, and it
  does not report a failure it did not see.

A consumer that selects `type == "recording"` and then reads the content must
first check that `body` or `url` is there. Some transcription links of the
vCon server read `dialog["url"]` or `dialog["duration"]` without that check,
and raise on the placeholder.

`disposition` names a failure **only** when sipnab saw the final response that
caused it.

- [Section 4.5.8 of the core draft](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.5.8) makes `disposition` a MUST
  on an incomplete object, and no value in its closed set means "not observed".
- So its absence never means "the call succeeded".

sipnab maps the final response to a value of that closed set:

| Final response | `disposition` | What section 4.5.8 defines the value as |
|---|---|---|
| `486`, `600` | `busy` | the party was busy with another conversation |
| `503` | `congestion` | system load stopped the attempt from completing |
| `408`, `480`, and `487` after a CANCEL sipnab saw | `no-answer` | nobody answered or accepted the attempt |
| any other `4xx`, `5xx` or `6xx`, a `487` with no CANCEL in the capture included | `failed` | the attempt failed, the value for a reason sipnab does not know |

A caller who gives up while the call rings sends CANCEL.

- The call ends with `487 Request Terminated`.
- Nobody answered, so that call is `no-answer`.
- sipnab never writes `hung-up`. The section defines it for a call that
  connected and then ended before any conversation.
- An answered call is not an `incomplete` object. The section says
  `disposition` "SHOULD NOT be present for other dialog types".

### Where the caveat is

A vCon extension is either ignorable or fatal to a reader that does not
support it. So sipnab puts the caveat in two places every consumer reads, not
in an extension. Both hold the same value:

| Surface | Where it sits | Who reads it |
|---|---|---|
| `capture_completeness`, inside `analysis[0].body` | inside the report, beside the diagnosis | anything that reads what sipnab concluded |
| the `sipnab-capture-completeness` attachment | a document in `attachments`, attributed to the observer | anything that walks the attachments |

### Read the caveat of a run that lost something

[`tests/pcap-samples/SIP_CALL_RTP_G711`](https://github.com/NormB/sipnab/blob/main/tests/pcap-samples/SIP_CALL_RTP_G711)
holds 164 frames that are not IP. Export one of its calls:

```sh
sipnab -N -I tests/pcap-samples/SIP_CALL_RTP_G711 --export-vcon '12015624@200.57.7.195' --vcon-out lost.json --node-name capture-01 --no-cli-print --quiet
```

Then print its completeness attachment:

```sh
jq '.attachments[] | select(.purpose == "sipnab-capture-completeness")' lost.json
```

```json
{
  "purpose": "sipnab-capture-completeness",
  "party": 2,
  "dialog": 0,
  "start": "2005-01-14T17:58:27.631897+00:00",
  "mediatype": "application/json",
  "encoding": "json",
  "body": {
    "blind_spots": [
      {
        "kind": "undecodable_frames",
        "occurrences": 164,
        "title": "Frames not decoded",
        "unit": "frame"
      }
    ],
    "call_ended": false,
    "dialogs_refused": 0,
    "dialogs_rotated": 0,
    "dialogs_suppressed_by_deny": 0,
    "frames_read": 4269,
    "gate_closed_during_run": false,
    "headers_dropped_oversize": 0,
    "media": "none-decodable",
    "media_note": "No RTP streams to export",
    "messages_evicted": 0,
    "node": "capture-01",
    "note": "Produced by sipnab 0.5.299 on node capture-01. sipnab OBSERVED this dialog and took no part in it: the parties below are what the From and To headers said, not identities anyone established. No media is in this container because this run decoded none for the dialog; the capture_completeness media_note says what was measured. That is a statement about what this run kept, not a finding that the call was silent. sipnab read 4269 frame(s) for this capture. The call had not ended when this container was written: sipnab had seen no BYE, CANCEL or final failure for it, so the trace and any media end where this container was written, not where the call ended. — INCOMPLETE: 164 frame(s) reached the parser and produced nothing (not IP (EtherType not recorded) (164)), so any count in this container is a floor. — INCOMPLETE: the capture analysis ranked 1 blind spot(s): undecodable_frames (164 frame).",
    "sip_discarded_by_port_gate": 0,
    "sip_discarded_by_websocket_gate": 0,
    "sipnab_version": "0.5.299",
    "streams_rotated": 0,
    "undecodable_frames": 164
  }
}
```

How to read it:

- Each `INCOMPLETE` clause in `note` reports a measurement of this run, and a
  field states the same number: `undecodable_frames: 164`.
- `blind_spots` lists what the capture analysis ranked. It is `[]` when an
  analysis ran and ranked nothing, and absent when no analysis reached the
  export.
- None of the clauses says the call was short, silent or broken. They say what
  this run did not see.
- `call_ended: false` is not an `INCOMPLETE` clause: the next section
  describes it.

### When the call had not ended

`call_ended` is `true` when sipnab had seen the call's closing message before it wrote the container.
That message is the BYE, CANCEL or final failure response that closes the call.

It is `false` for:

- a call still running at the end of a `-I` capture,
- a call a live export wrote after 120 seconds with no SIP and no RTP.

When it is `false`, the note adds this sentence:

```text
The call had not ended when this container was written: sipnab had seen no BYE, CANCEL or final failure for it, so the trace and any media end where this container was written, not where the call ended.
```

This is a statement about the call, not about the capture.

- So it is not an `INCOMPLETE` clause. It adds no entry to the omission rows.
- Every message sipnab held can be in the container while the call continued after sipnab
  wrote it.
- The field is always present, including as `true`.

### When a container is missing on purpose

Two fields of the completeness block report an operator's decision, not
something the run failed to see. The note says so in words. When you compare
a set of containers against a switch's call records, check these two before
you look for a capture fault:

| Field | What it means |
|---|---|
| `gate_closed_during_run` | An operator stopped this run writing content partway through, over `POST /v1/persistence`. A container written after writing resumed may be late, and calls that ended while it was off are absent when the run ended first. The capture does not otherwise record it. See [Stop writing containers partway through a run](#stop-writing-call-content-partway-through-a-run). |
| `dialogs_suppressed_by_deny` | How many dialogs carried the `--content-deny-header` name and produced no container. |

Both are always present, including as `false` and `0`.

`--content-deny-header` suppresses the whole dialog, not only its content.

- By default a denied dialog leaves the process in no form.
  - The REST route `GET /v1/dialogs/{call_id}/vcon` answers `403` for it.
  - MCP `export_vcon` refuses it by `call_id`.
    It leaves it out of a filtered export, counting it in `withheld_by_deny`.
- `--content-deny-tombstone` writes an identity-only container for it instead,
  carrying a `redacted_from` object
  ([section 4.1.8 of the core draft](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.8))
  whose `type` is `UNSPECIFIED`, a value of section 4.8.2
  (`content-withheld` under `[vcon] syntax = "0.4.0"`).
  - It has no message trace, no media and no bodies.
  - One case carries `amended_from` and no `redacted_from`: an encrypting or signing rule
    wrote the call, and a later message then carried the header.
    - The identity-only container is then a later version of the call. See
      [When an encrypted call changes](#when-an-encrypted-call-changes).
    - Section 4.1.8 allows only one of `redacted_from` and `amended_from`.
    - The container's note still says that sipnab withheld the content.
  - A tombstone shows that the call existed. Leave the flag off when the
    header means "this call must leave no trace".

A header can only suppress. sipnab has no header, flag or REST call that turns
on persistence the command line and config file did not authorize. See
[`POST /v1/persistence`](rest-api.md#post-v1persistence) for the runtime gate.

## Someone handed you a sipnab vCon — what may you conclude?

Read the container as evidence from an instrument. Do not read it as a record from a
participant.

| What you see | What it licenses you to say | What it does not |
|---|---|---|
| `parties[].sip` | the `From` or `To` header carried this URI | that anyone with that URI took part |
| `parties[].sip_display_name` | the sender wrote this string in its header | that this names a person |
| `parties[].sip_user_agent` and `parties[].sip_contact` | a message this party sent carried the `User-Agent` or `Server` and `Contact` header: for the caller, the opening request; for the callee, a response from 101 to 699 carrying the dialog's remote `To` tag, or a request carrying it as the `From` tag. A proxy's `100 Trying` and any response without that tag are never read for the callee | that the software named is what the party runs |
| `validation: "none"` on every party | nobody checked anything about this party | that a check failed — the field never carries another value |
| a `role: "observer"` party | this container came from a tap | that the tap was in the media path |
| `attachments[].party` | the observer contributed this document | that a participant did |
| the message trace | these messages reached sipnab's parser | that they are all the messages |
| `analysis[0].body` | sipnab's diagnosis of what it held | a diagnosis of the call |
| `analysis[0].body.media_quality` | each RTP stream's MOS and R-factor, computed from the packets sipnab read, with `mos_grounded` saying whether the MOS rests on a published impairment value | that a listener heard that quality |
| an absent field | the capture did not carry it | that the call lacked it |
| a `dialog[]` object with no media fields | this export carries no media | that the call had none |
| `parties` on a `recording` with a `body` | the stream on each channel came from the address and port the named party advertised in its own SDP | that the party spoke, or that the channel holds only that party's audio |
| a channel of a `recording` whose party holds only `validation: "none"`, or a one-channel `recording` with no `parties` | the channel came from an address and port no party advertised in its SDP, such as a media relay's | that nobody was on that channel |

Three rules follow from that table.

**A missing thing is a missing observation.**

- Every absence in a sipnab vCon describes the capture. It never describes the conversation.
- That distinction is the whole reason the completeness caveat exists.
- A consumer that collapses it turns a configuration choice on a capture host into a claim about somebody's
  call.

**An unsigned container attributes nothing.** Trust it exactly as much as you
trust whoever handed it to you.

- sipnab signs only when its operator configures a rule to, with the key and
  certificate the operator gives it: an encrypting rule signs and then
  encrypts, and a `sign_only` rule writes the signed form alone.
- The signature says which operator's sipnab wrote those bytes, and that
  nobody changed them since.
- The container inside still says that sipnab observed the call and recorded nothing.
- To check the signer, read the container with `--vcon-signer-ca` or
  `--vcon-signer-sha256` (see
  [A signed, encrypted or compressed container](#a-signed-encrypted-or-compressed-container)).

**Two containers about one call do not merge themselves.**

- sipnab writes the parties of the dialog it observed. It infers none.
- One tap on a proxied call sees two legs of one conversation, or one leg of three.
- A second tap that saw the other leg writes its own container.
- Reconciling them belongs to the consumer. The consumer is the only one holding both.

## What sipnab refuses to put in a container

Each refusal has an argument behind it in
[the design decision](design/vcon.md). The one-line version:

| Refused | Why |
|---|---|
| a JWS signature you did not configure | a signature over an observation verifies as a signature over a recording, so sipnab signs only for a rule you configure, with your key: an encrypting rule ([Encrypt what a rule writes](#encrypt-what-a-rule-writes)) or a `sign_only` rule ([Sign without encrypting](#sign-without-encrypting)) |
| consent attachments | sipnab obtained no consent, and an empty consent field reads as "none recorded" |
| lawful-basis attachments of its own | the same, with a named regulatory reader on the other end. sipnab carries one only from an enrichment service with `lawful_basis = true`, and records that service as its source |
| a party `name` **that sipnab vouches for** | `From` and `To` are the caller's claim about the caller, trivially spoofed |
| hosted artefacts by `url`, other than audio the operator serves | sipnab hosts nothing, so it cannot promise where a file lives. The one `url` it writes is a rule's `audio = "url"` recording, under the `audio_url_base` the operator's storage serves |

**sipnab writes a party `name` when the wire carried one.**

- `name` carries the display name from `From` or `To`.
- It sits alongside `sip_display_name`, never instead of it.
- A generic vCon reader shows it as the party's name.

What sipnab refuses is not the field but the *claim*.

- `validation` is unconditionally `"none"`.
- That says a header asserted this name and nobody checked it.

**Treat it as personal data.**

- A display name is the caller's own words about who they are.
- If you write a redaction step for containers you forward, redact both
  `name` and `sip_display_name`.

### The message trace carries the headers, and strips the credentials

Each message in the `sip-message-trace` attachment carries a `headers` object.

- It holds the header name, and an array of its values.
- So a repeated `Via` or `Record-Route` keeps the path the message actually took.

Four headers never travel:

- `Authorization`,
- `Proxy-Authorization`,
- `WWW-Authenticate`,
- `Proxy-Authenticate`.

A digest challenge and its response are credential material, and a container
leaves the machine.

Everything else on the wire is in the container.

- Decide whether that is acceptable for your traffic before you hand one to anybody.
- `P-Asserted-Identity`, `Diversion`, `Remote-Party-ID` and any custom header your platform sets all
  travel, exactly as the endpoint wrote them.

### One thing sipnab does supply, narrowly: `tel`

A conserver indexes parties by `tel`, `mailto` and `name`, and by nothing else.

- So a consumer can retrieve a container carrying none of the three by its UUID
  and by nothing else.
- A party search never surfaces it.
- An operator who knows only the phone number cannot find the capture.

`tel` is the only one of the three sipnab can supply from evidence.

- It supplies it only when the SIP user part is unambiguously a telephone number.
  That means `+` followed by digits, an [RFC 3966](https://www.rfc-editor.org/rfc/rfc3966.html) global number.
- Everything else gets nothing, including bare digit runs.
  - `1001` is an extension.
  - Indexing it as a telephone number would put a wrong answer in a search index rather than no
    answer.
- The observer party never carries one at all.

### The tags that tell forked legs apart

The dialog object carries `sip_from_tag` and `sip_to_tag` when the capture
observed them.

- A Call-ID alone cannot distinguish one leg of a forked INVITE
  from another. Every fork shares it.
- So a consumer correlating legs across nodes needs the tags.

`sip_to_tag` is the `To` tag of the response that established the dialog. That is:

- a 2xx answer to the opening request,
- or, when the capture holds none, a 101-199 response to it.

sipnab falls back to a tag from a response that establishes no dialog, such as a `401` or `407` challenge.

- It does this only when the capture holds neither.
- An answer under another tag replaces it.
- [RFC 3261 section 12.1](https://datatracker.ietf.org/doc/html/rfc3261#section-12.1)
  is the rule.

`sip_to_tag` is absent when no message carried a `To` tag. That
is itself a signal: nothing established a dialog.

## Analyze a stored vCon

`-I` reads a vCon container the way it reads a capture.

- It reads a file, a directory of them, or a glob.
- It reads them alone or beside pcap files.
- Each SIP message the container stores is rebuilt and analyzed by the same code that analyzes
  packets.
- So all of these work on it:
  - the dialog list,
  - the ladder,
  - `--report`, `--analyze`, `--json`, `--json-dialogs`,
  - the TUI.
- The MCP tool [`analyze_vcon`](mcp-tools-vcon.md#analyze_vcon) and
  [`POST /v1/vcon/analyze`](rest-api.md#post-v1vconanalyze) do the same for a
  container handed over inline.

### Have a container

Any container with SIP in it works. This writes one from the committed sample
capture:

```sh
sipnab -N -I sip-rtp-g711.pcap --export-vcon 1-1966@10.0.2.20 --vcon-out call.vcon.json --node-name tap-a --no-cli-print --quiet
```

It prints nothing and exits 0. It leaves `call.vcon.json` beside the capture.
The output below is from the 0.5.299 release. The container's `uuid` depends
on the capture file's absolute path, so the one in your evidence line differs.

### Analyze it

```sh
sipnab -N -I call.vcon.json --analyze --no-cli-print --quiet
```

```text
Capture analysis: 1 finding(s) across 1 dialog(s), 0 stream(s), 6 frame(s) read.

THIS ANALYSIS IS INCOMPLETE — sipnab did not read all of this capture. The findings below describe what it UNDERSTOOD, so their counts are floors and the ABSENCE of a finding is not evidence that the problem is absent. The blind finding(s) are listed first.

1. [BLIND] Rebuilt from a stored vCon — 1 container(s)
   These dialogs were rebuilt from stored vCon containers, not read from packets. A vCon holds no RTP, so no media statistic here was computed, and whatever its producer did not store is absent. The evidence names each container, what it lacks, and the producer's own caveat.
   Evidence:
     - call.vcon.json, vcon 0158a120-0392-8c60-bfe6-a29cb6f5faf8 | messages=6 | 6 SIP message(s) rebuilt from this container. Not recomputed or not stored: media: a vCon carries no RTP, so no stream, MOS, jitter or loss was computed from it; the producer's analysis holds 1 media_quality row(s), its own numbers, not recomputed; request-URI: not stored for 3 request(s), which carry sip:request-uri-not-stored.invalid; header order: the trace keys headers by name, so their order across names is the container's, not the wire's, and headers the producer did not store (credential headers, when sipnab produced it) are absent. The producer's caveat: Produced by sipnab 0.5.299 on node tap-a. sipnab OBSERVED this dialog and took no part in it: the parties below are what the From and To headers said, not identities anyone established. No media is in this container because this run decoded none for the dialog; the capture_completeness media_note says what was measured. That is a statement about what this run kept, not a finding that the call was silent. sipnab read 852 frame(s) for this capture. No omissions recorded: every message sipnab held for this dialog is in this container. A capture-level analysis ran and ranked no blind spots.
```

The first finding is `rebuilt_from_vcon`. It is a `blind` finding.

- The analysis is of what the container stored.
- The finding names what that leaves out.
- Then it quotes the producer's own caveat.

Every message says where it came from:

```sh
sipnab -N -I call.vcon.json --json --quiet | head -1 | jq '{timestamp, src, dst, transport, method, input_origin}'
```

```json
{
  "timestamp": "2016-11-26T14:52:59.666393+00:00",
  "src": "10.0.2.20",
  "dst": "10.0.2.15",
  "transport": "UDP",
  "method": "INVITE",
  "input_origin": "vcon"
}
```

The `-N` summary line and the TUI's raw message view mark the same messages
`origin=vcon`.

### A directory of them

Write one container per INVITE dialog into `stored`. It prints
`Wrote 2 vCon container(s) to 'stored'.`

```sh
sipnab -N -I sip-rtp-g711.pcap --export-vcon-when 'method == "INVITE"' --export-vcon-dir stored --node-name tap-a --no-cli-print --quiet
```

Add a container that stores no SIP at all:

```sh
printf '{"vcon": "0.4.0", "parties": []}\n' > stored/broken.vcon.json
```

Read the directory. sipnab names the container it cannot read, with the reason.
It reads the rest:

```sh
sipnab -N -I stored --json-dialogs --no-cli-print --quiet | jq -c '{call_id, msg_count, final_status_code, input_origin}'
```

```text
2026-10-09T15:22:57.015657Z  WARN sipnab::capture::input_set: Skipping 'stored/broken.vcon.json': not a readable capture (a vCon container with no SIP signaling sipnab can read: it has no sip-message-trace or message/sip attachment)
2026-10-09T15:22:57.017252Z  WARN sipnab::capture::input_set: -I resolved to 2 capture file(s), 1 file(s) that are not readable captures
{"call_id":"1-1966@10.0.2.20","msg_count":6,"final_status_code":200,"input_origin":"vcon"}
{"call_id":"1-1968@10.0.2.20","msg_count":4,"final_status_code":200,"input_origin":"vcon"}
```

A container named directly with `-I` that sipnab cannot read stops the run
instead, with the same reason. A file you named is one you expected
sipnab to read.

### Read many containers at once

`--report` over a directory of containers prints one row per container after
the dialog table. Each row says whether sipnab read the container or skipped
it, and then the totals:

```sh
sipnab -N -I stored --report --no-cli-print --quiet
```

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
1-1966@10.0.2.20                 sipp           test           Completed    200    8s         6      -        -
1-1968@10.0.2.20                 sipp           test           InCall       200    0s         4      -        -

vCon containers:
Status                     Form       Findings  Calls  Duration  Disposition              UUID                                  File
----------------------------------------------------------------------------------------------------------------------------------
read                       unsigned   0         1      8s        Completed 1              0158a120-0392-8c69-93aa-0ad4f722aed4  stored/1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json
read                       unsigned   0         1      0s        InCall 1                 0158a120-253e-8510-9689-d3a2b59a5978  stored/1-1968_10.0.2.20-cdd887baa4507e9a.vcon.json
skipped: no_sip_signaling  unsigned   1         0      0s        -                        -                                     stored/broken.vcon.json

Totals: 3 container(s): 2 read, 1 skipped
Skipped by reason: no_sip_signaling 1
Failed validation: 1 container(s)
Calls: 2 (Completed 1, InCall 1)
Total duration: 8s

Skipped:
  stored/broken.vcon.json: a vCon container with no SIP signaling sipnab can read: it has no sip-message-trace or message/sip attachment
```

The two `WARN` lines still print on standard error: `--quiet` hides
informational lines, not warnings. Add `2>/dev/null` to drop them. The report
keeps each reason.

The columns:

- **Status.** `read`, or `skipped:` and the reason in one word:
  - `no_key`: the container is in the encrypted form and the run has no `--vcon-key`.
    Give the flag to read it.
  - `no_sip_signaling`: the container stores no SIP message sipnab can
    rebuild.
  - `not_json`: the file starts with `{` and is not JSON.
  - `not_a_vcon`: the JSON is not a vCon.
  - `not_opened`: a signed or encrypted layer did not open, for a reason
    other than a missing key.
  - `unsupported_critical`: `critical` lists an extension sipnab does not
    support.
  - `unreadable`: sipnab cannot read the file, or the file is over 64 MiB.
- **Form.** The outermost form the file arrived in: `unsigned`, `signed`,
  `encrypted` or `gzip`, or `unknown` for bytes that are not a JSON object.
- **Findings.** How many places the container disagrees with the rules of the
  version it names: the vendored draft-ietf-vcon-vcon-core-04 schema for
  `0.4.0`. `-` means the schema check did not
  run, because the file did not open or is not JSON.
- **Calls.** The calls rebuilt from the container, by Call-ID.
- **Duration.** Those calls' durations added up, each as the dialog table's
  Duration column computes it.
- **Disposition.** Those calls counted by state, the word the dialog table's
  State column prints.
- **UUID** and **File.** The container's `uuid`, and the file.

The totals add up the rows. A call that two containers both hold counts once
in the totals and once in each of their rows. `Failed validation` counts the
containers with at least one schema finding, read or skipped.

The section prints only when the run met a container. A report over a
capture prints what it printed before. `--filter` does not narrow it: a container is an input,
like a capture file.

When sipnab skips every file in the directory, for example a directory that
holds only encrypted containers and the run has no `--vcon-key`, the run
still fails. It prints `no readable capture files` on standard error and
exits 1, as it does without `--report`. Before it exits, `--report` prints
the `vCon containers:` section, with no dialog table, so each container
still has its row, the totals and the reason in full. With `--json` or
`--json-pretty`, it prints the `sipnab_vcon_containers` object in place of
the section. Without `--report`, or when the directory holds no vCon
container, the run prints nothing on standard output.

With `--json` or `--json-pretty`, the same rows and totals come as one JSON
object under the key `sipnab_vcon_containers`, in place of the text section.
The dialog table stays text:

```sh
sipnab -N -I stored --report --json --no-cli-print --quiet | grep sipnab_vcon_containers | jq '.sipnab_vcon_containers.totals'
```

```json
{
  "calls": 2,
  "containers": 3,
  "dispositions": {
    "Completed": 1,
    "InCall": 1
  },
  "duration_secs": 8,
  "failed_validation": 1,
  "read": 2,
  "skipped": 1,
  "skipped_by_reason": {
    "no_sip_signaling": 1
  }
}
```

Each row of `containers` carries `status`, `file`, `uuid`, `form`,
`validation_findings` (null where the text prints `-`), `calls_rebuilt`,
`call_ids`, `dispositions` and `duration_secs`. A skipped row also carries
`skip_reason` and `skip_detail`, the reason in full.

The MCP tool [`vcon_directory_report`](mcp-tools-vcon.md#vcon_directory_report)
answers the same report for a directory of `--mcp-file-root`, with the rows
paged.

### A signed, encrypted or compressed container

A vCon arrives in one of three JSON forms, and a producer may compress any of them
([draft-ietf-vcon-vcon-core-05 section 6.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.4)).
Every reader opens each one with the same step: `-I`, `analyze_vcon`,
`validate_vcon`, `POST /v1/vcon/analyze` and `POST /v1/vcon/validate`.

- The unsigned form:
  - sipnab knows it by any one of `parties`, `dialog`, `analysis`, `attachments`, `sessions` or
    `events` at the top level.
  - `sessions` and `events` are the two markers that section 6.4 of
    draft-ietf-vcon-vcon-core-05 adds to the four of core-04. sipnab writes
    `sessions` in every `0.5.0` container, and `events` when the capture
    shows one; it writes neither under `[vcon] syntax = "0.4.0"`.
- The gzip format ([section 7.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-7.2)):
  - sipnab knows it by the gzip magic bytes `1f 8b`, under any file name.
  - It inflates it, up to 64 MiB, and reads the form inside.
  - A gzip-compressed capture inflates to a capture and stays a capture.
- The signed form ([section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2)):
  - sipnab verifies the signature against the first certificate in `x5c`.
  - It refuses a container whose signature does not verify.
  - It refuses a container whose signature names another `uuid` than the vCon
    it signs ([The uuid a signature names](#the-uuid-a-signature-names)).
  - It needs no key.
- The encrypted form ([section 6.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3)):
  - sipnab decrypts it with the private key `--vcon-key` names, or
    `[vcon_input] key`. The key file must be readable by its owner only.
  - It opens an `RSA-OAEP` recipient with an RSA key, and an
    `ECDH-ES+A256KW` or `ECDH-ES` recipient with an EC P-256 key.
  - sipnab inflates a plaintext that is gzip, as vcon-server's writer makes
    under `cty: "application/vcon+gzip"`, up to the same limit.
  - It then verifies the signed form inside: `RS256`, `ES256` or, from 0.6.0
    on, ML-DSA ([Which signature algorithms count](#which-signature-algorithms-count)).
    It refuses an encrypted container that does not hold the signed form.
  - Without a key it refuses the container and names the flag. It never
    analyzes the encrypted JSON as a container with no SIP.

So sipnab reads its own encrypted output back. This `sipnab.toml` writes the
two INVITE dialogs of the sample capture encrypted and gzip compressed, as
[Encrypt what a rule writes](#encrypt-what-a-rule-writes) describes.
`recipient.key` is the private key of `recipient.crt`, mode `0600`:

```toml
[[vcon.rule]]
name = "sealed"
when = "method == \"INVITE\""
dir = "sealed"
encrypt_to = "recipient.crt"
sign_key = "signer.key"
sign_cert = "signer-chain.pem"
compress = "gzip"
```

```sh
# Run all of these, in order.
sipnab -N -I sip-rtp-g711.pcap --config sipnab.toml --no-cli-print --quiet
sipnab -N -I sealed --vcon-key recipient.key --json-dialogs --no-cli-print --quiet | jq -c '{call_id, msg_count, input_origin}'
```

```text
[[vcon.rule]] 'sealed': Wrote 2 vCon container(s) to 'sealed'.
{"call_id":"1-1966@10.0.2.20","msg_count":6,"input_origin":"vcon"}
{"call_id":"1-1968@10.0.2.20","msg_count":4,"input_origin":"vcon"}
```

Without `--vcon-key`, a container named with `-I` stops the run with exit 1:

```text
cannot open the vCon container: the container is encrypted (draft-ietf-vcon-vcon-core-05 section 6.3), and no decryption key was given: give --vcon-key, or [vcon_input] key in the config file
```

A gzip format vCon reads like any other:

```sh
# Run all of these, in order.
gzip -k call.vcon.json
sipnab -N -I call.vcon.json.gz --json-dialogs --no-cli-print --quiet | jq -c '{call_id, msg_count}'
```

```text
{"call_id":"1-1966@10.0.2.20","msg_count":6}
```

The `rebuilt_from_vcon` finding names each layer sipnab opened, and who signed it.
Its note carries one sentence for this, which for the containers above read:

```text
Opened from: encrypted form, decrypted; signed form, verified, RS256, signer SHA-256 95:07:6A:A9:9D:D9:63:65:D1:C0:0F:6C:26:37:FF:AB:E6:BE:40:02:40:0B:B4:34:93:75:CD:E6:EB:74:EF:E1.
```

The fingerprint is the SHA-256 of the signing certificate, so it differs for
every signer.

Two settings check who signed it, as the fetcher's do
([Check who signed it](#check-who-signed-it)):

- `--vcon-signer-ca <FILE|system>` (`[vcon_input] signer_ca`): the signing
  certificate must chain to a CA in the file, every certificate within its
  validity period.
- `--vcon-signer-sha256 <HEX>` (`[vcon_input] signer_sha256`): the signing
  certificate must have this fingerprint. Get it from the certificate with
  `openssl x509 -in signer.pem -noout -fingerprint -sha256` and pass the part
  after `=`.
- With either set, sipnab refuses an unsigned container: it has no signer to
  check.

The MCP and REST readers:

- `analyze_vcon` takes a signed or encrypted container as `container`, and
  any form, the gzip format included, as `container_base64`.
- `POST /v1/vcon/analyze` and `POST /v1/vcon/validate` take a JSON body with
  `Content-Type: application/json`, `application/vcon` or
  `application/vcon+json`, and a gzip format body with
  `Content-Type: application/vcon+gzip`.
- `validate_vcon` and `POST /v1/vcon/validate` validate the unsigned vCon
  inside.
- A container that does not open is a `verdict: unreadable` answer from the
  analyze tool and route. The validate tool and route refuse it; the route
  answers `422`.
- They read with the server's `--vcon-key`, `--vcon-signer-ca` and
  `--vcon-signer-sha256`.

#### The uuid a signature names

A signature's `header` may carry the `uuid` of the vCon in the payload, so
that a store can file the container without verifying it. The signature does
not cover that header.
[draft-ietf-vcon-vcon-core-05 section 6.2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.2)
says a reader should compare the two once the signature verifies. sipnab
compares them:

- Each signature's `uuid`, when it has one, must be the `uuid` of the vCon in
  the payload. The case of the hex digits does not count.
- For a vCon signed again for an archive
  ([Re-sign for a long-term archive](#re-sign-for-a-long-term-archive)),
  each layer's `uuid` must be that of the innermost vCon.
- A signature with no `uuid` passes. The draft recommends the parameter and
  does not require it.
- A `uuid` over a vCon that has none is a mismatch.

A mismatch refuses the container, and the reason names both values:

```text
a signature's header names uuid "019a0000-0000-8000-8000-000000000002" and the vCon in the payload has uuid "019a0000-0000-8000-8000-000000000001"
```

Every reader applies the check: `-I`, the TUI, `analyze_vcon`,
`validate_vcon`, `POST /v1/vcon/analyze`, `POST /v1/vcon/validate`,
`--vcon-fetch`, `fetch_vcon`, `--vcon-audio-fetch` and `--vcon-resign`.
Every container sipnab signs passes: it writes the uuid of the vCon it signs.
vcon-server makes the same check when it stores a signed vCon, and answers
`422` with the problem type `uuid-mismatch`.

#### The headers of a signed or encrypted `0.5.0` container

draft-ietf-vcon-vcon-core-05 says where a signed and an encrypted vCon carry
their headers. sipnab holds a container to those rules when the vCon inside
every layer names `"vcon": "0.5.0"`. It refuses such a container that has any
of these:

| What the container has | Section |
|---|---|
| A signature with no `header` object | [6.2.1](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.1) |
| A signature with a `protected` member for a protected header that holds no parameter | [6.2.1](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.1) |
| A signature with one parameter in both its headers, whatever the two values | [6.2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.2) |
| A signature whose `header` has no `x5c` and no `x5u` | [6.2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.2) |
| An encrypted form with no `unprotected` object | [6.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3) |
| An encrypted form with a `protected` member for a protected header that holds no parameter | [6.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3) |
| An encrypted form with one parameter in more than one of the protected header, `unprotected` and a recipient's `header` | [6.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3) |

The reason names what sipnab found and the section:

```text
header `alg` is in the protected header and in `header`, which draft-ietf-vcon-vcon-core-05 section 6.2.2 refuses in a vCon that names 0.5.0
```

- sipnab reads each of those in a container that names `0.4.0`, another
  version or none, as it did before.
  - Appendix A.1 of the draft lets a reader accept what writers of `0.4.0` wrote.
  - sipnab 0.5.217 and 0.5.218 wrote `x5c` in the signature's protected
    header alone. Those containers name `0.4.0` and still open.
- sipnab refuses a parameter in two headers with two values in every version.
- The version is inside the signature and inside the encryption. So sipnab
  verifies and decrypts first, and then applies these rules.
- Every container sipnab writes passes, in both values of `[vcon] syntax`.
- Every reader applies the check: `-I`, the TUI, `analyze_vcon`,
  `validate_vcon`, `POST /v1/vcon/analyze`, `POST /v1/vcon/validate`,
  `--vcon-fetch`, `fetch_vcon`, `--vcon-audio-fetch` and `--vcon-resign`.

vcon-server 0.5.0 makes these checks when it stores a container, without a
key. It cannot read the version of an encrypted vCon, so it holds every
encrypted one to section 6.3.

### A container listing an extension sipnab does not support is not read

A container's `critical` parameter lists the extensions a reader must support
to interpret it.

- [Section 4.1.4 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.4)
  says a reader that does not support one "MUST NOT attempt to process or
  operate on the vCon, except to reject it or report unsupported content".
- sipnab supports `sip-signaling` and `CC` there, the extensions its exports declare. An [enriched](#enrich-a-call-before-it-is-written) container also declares `provenance`. sipnab reads such a container, but refuses one that lists `provenance` in `critical`.
- sipnab skips a container whose `critical` lists anything else, as it skips a
  container without readable SIP. The reason names each unsupported extension.
- `analyze_vcon` and `POST /v1/vcon/analyze` answer `verdict: unreadable` with
  that reason. They run no schema check.
- `validate_vcon` and `POST /v1/vcon/validate` refuse the container.

### A container the schema refuses is still read

What sipnab skips is a container whose SIP it cannot read.

- Some containers disagree with the schema of the version they name but store
  readable SIP. Such a container still reads.
  [Which draft checks a container](#which-draft-checks-a-container)
  has the rule that picks the schema.
- sipnab reports the finding with it.
- The common case is a container that went through vcon.store. vcon.store hands `extensions` back as an
  object rather than the array the schema requires:

```sh
jq '.extensions = {"sip-signaling": true, "CC": true}' call.vcon.json > store-shape.vcon.json
```

```sh
sipnab -N -I store-shape.vcon.json --json-dialogs --no-cli-print --quiet | jq -c '{call_id, msg_count, input_origin}'
```

```text
2026-12-23T08:24:15.665747Z  WARN sipnab::capture::file: 'store-shape.vcon.json' fails the draft-ietf-vcon-vcon-core-05 schema (/extensions (type): expected type "array", found object; /dialog/0/sip_call_id (4.1.3-members): `sip_call_id` is not a member core-05 defines here, and `extensions` names no extension that could define it; /dialog/0/sip_cseq (4.1.3-members): `sip_cseq` is not a member core-05 defines here, and `extensions` names no extension that could define it; /dialog/0/sip_from_tag (4.1.3-members): `sip_from_tag` is not a member core-05 defines here, and `extensions` names no extension that could define it; /dialog/0/sip_to_tag (4.1.3-members): `sip_to_tag` is not a member core-05 defines here, and `extensions` names no extension that could define it; /parties/0/sip_contact (4.1.3-members): `sip_contact` is not a member core-05 defines here, and `extensions` names no extension that could define it; /parties/0/sip_display_name (4.1.3-members): `sip_display_name` is not a member core-05 defines here, and `extensions` names no extension that could define it; /parties/1/sip_contact (4.1.3-members): `sip_contact` is not a member core-05 defines here, and `extensions` names no extension that could define it; /parties/1/sip_display_name (4.1.3-members): `sip_display_name` is not a member core-05 defines here, and `extensions` names no extension that could define it; /parties/1/sip_user_agent (4.1.3-members): `sip_user_agent` is not a member core-05 defines here, and `extensions` names no extension that could define it; /parties/2/role (4.1.3-members): `role` is not a member core-05 defines here, and `extensions` names no extension that could define it; /parties/2/sip_user_agent (4.1.3-members): `sip_user_agent` is not a member core-05 defines here, and `extensions` names no extension that could define it); its SIP is read regardless, and the analysis carries the finding(s)
{"call_id":"1-1966@10.0.2.20","msg_count":6,"input_origin":"vcon"}
```

The other findings follow from the first: core-05 knows the SIP members only when
`extensions` names them, so it lists each one.

The `rebuilt_from_vcon` finding in `--analyze` carries the same schema finding
for that container. The MCP tool and the REST route list it in
`schema_findings`.

### What sipnab reads, and what cannot come back

- **Two stored forms.**
  - The first is the `sip-message-trace` attachment sipnab writes, and
    the trace form of draft-howe-vcon-sip-signaling-00 it extends.
    These give each message its time, addresses, ports and transport.
  - The second is `message/sip` attachments, the draft's other form.
    - They carry each message whole, timed by the attachment's `start`.
    - That form stores no addressing. So those messages carry
      `0.0.0.0:0`, and the finding says so.
  - A container with neither form holds nothing to analyze.
    An example is the recording-only example in core-05 Appendix B.
    sipnab skips it with that reason.
- **Detection is by content.**
  - sipnab reads a file whose first character other
    than whitespace is `{` as a container, whatever its name.
  - Some JSON objects have none of the members a vCon has (`vcon`, `uuid`, `created_at`, `parties`,
    `dialog`, `analysis`, `attachments`, `sessions`, `events`). Such an object is not one. sipnab
    skips it with that reason.
  - `extensions` counts in either form, the core-04 array or the
    vcon.store object.
- **sipnab skips unreadable SIP, not a schema finding.**
  - It skips a container with no `sip-message-trace` or `message/sip` attachment, naming the reason.
  - It also skips a container whose attachments
    hold no message it can rebuild, naming the reason.
  - It reads a container that fails the schema and stores readable SIP. It reports the finding.
- **One container is at most 64 MiB.**
  - sipnab reads a container whole to validate it.
  - So it refuses a file larger than 64 MiB (67,108,864 bytes) without
    reading it. It names the size and the limit.
  - As with any container it cannot read, sipnab skips it in a directory or a glob.
    It stops the run when you name it directly.
  - A container carrying inline audio within
    the 5 MiB default budget is far below the limit.
- **No media.**
  - A vCon stores no RTP. So sipnab computes no stream, MOS,
    jitter or loss from it.
  - It reports no media fault for a call that had none
    to measure.
  - `analyze_vcon` and `POST /v1/vcon/analyze` return the producer's
    own `media_quality` numbers verbatim, as its numbers.
- **No request-URI.** The trace stores the method, not the request line.
  - So a rebuilt request carries `sip:request-uri-not-stored.invalid`.
  - That is a name in the reserved `.invalid` domain.
- **Some things do not come back:**
  - header order across names,
  - bodies other than SDP,
  - headers the producer did not store (sipnab removes credential headers).
  - `Content-Length` states the body the container holds.
- **No frame pointers.** A rebuilt message was never a frame anyone can read
  again. So it carries none.
- **`--redact`ed containers** read back with their references or pseudonyms. Nothing can
  recover the originals from them.
- **Not with `--cores` or a BPF filter.**
  - `--cores` shards captured frames. A BPF filter selects them.
  - A container holds neither. So sipnab refuses both, with the reason.
  - Select dialogs with `--filter` instead.
- **sipnab sends nothing anywhere.** The addresses in a container are a record
  of a finished call. So sipnab never transmits a response to them.

## The uuid under a domain

By default sipnab keys a container's uuid on the node, the dialog and the capture
(see [What this does not do](#what-this-does-not-do)). That departs from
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

## When an export does not work

| Symptom | Likely cause |
|---|---|
| `--export-vcon needs the 'vcon' Cargo feature, which this build does not carry.`, exit 2 | The binary has no `vcon` feature. A `-noaudio` package older than 0.5.253 and the static musl tarball do not have it. Install a current release package, or build from source with the `vcon` feature |
| `Call-ID 'nope@example.com' not found in tracked dialogs, so there is no dialog to export.`, exit 1 | The capture holds no call with that Call-ID. Run with `--report` to list the Call-IDs it holds |
| `error: the following required arguments were not provided:` and `--export-vcon <CALL-ID>`, exit 2 | `--vcon-out` needs `--export-vcon` with the Call-ID |
| `error: the following required arguments were not provided:` and `--export-vcon-dir <DIR>`, exit 2 | `--export-vcon-when` needs `--export-vcon-dir` with the directory to write to |
| `--export-vcon-when is not a valid filter expression`, exit 2 | The expression does not parse. The message marks the position. [Filter language](filter-dsl.md) lists the fields and operators |
| `Wrote 0 vCon container(s) to 'spool'.` | No call of the capture matched the expression. `state == 'Completed'` matches a call that ended with a `BYE` |
| The `recording` Dialog Object has no `body` | The run had no `--retain-audio`, or the capture holds no RTP of the call |
| `--vcon-validate` exits 3 | The container breaks the schema. [Check a container before a store gets it](#check-a-container-before-a-store-gets-it) reads the findings |

For a container that a store refused, see
[What it does with each container](#what-it-does-with-each-container).

## What this does not do

- **It does not host audio.**
  - When the run retained the RTP payload, the container carries the audio INLINE.
    It is a `recording` Dialog Object with a `sha512-` content hash.
  - A rule with `audio = "url"` instead writes the audio file beside the container.
    It names the file by a `url` under the rule's `audio_url_base`, with the
    `content_hash` of the file and no body.
  - The operator's storage serves that URL. sipnab does not check that it does.
  - A `--redact` export never names a `url`.
  - When the run retained no audio, the container says so in words and carries none.

  Audio over the inline budget draws an out-loud refusal rather than a silent truncation.

  - `--vcon-max-inline-media` sets that budget in MiB. It defaults to 5.
  - A store can accept a larger container and lose its audio without saying
    so. Before you raise the budget, send one large container and fetch it
    back.
  - `0` refuses every inline body without turning the exporter off.

  sipnab retains whole calls. So a call's audio grows with its length.

  - A two-way 20 ms G.711 call exports as 8 kHz stereo. That is 32,000 bytes of WAV a
    second.
  - It fits the 5 MiB default for up to 122 seconds.
  - At 123 seconds, the container carries the refusal instead.
  - As Ogg Opus (`audio_format = "opus"`) the same call fits for about 644 seconds. See [Audio as Ogg Opus](#audio-as-ogg-opus).
  - Raise `--vcon-max-inline-media` to what the store you send to accepts.
    Or write the WAV beside the container with the `export_audio` MCP tool.

  A `--redact` export carries no audio at all.

  - Redaction deletes audio rather than replacing it with a token.
  - Its Dialog Object is the signaling one, typed by the rule above.
  - `capture_completeness.media` says `withheld-by-redaction`.

  Every door (batch export, REST and MCP) reads the one value.
  So the same call cannot come back carrying
  audio through one and a refusal through another.
- **It ties the legs of a B2BUA call together only by its correlation.**
  - With `grouping = "leg"`, the default, two Call-IDs produce two containers.
    Each names the other in its `sipnab-related-legs` attachment, with the
    strategy that tied them.
  - With `grouping = "call"` one container holds every leg the rule selects.
  - A tie that is a timing guess carries `identifier_match: false`. A busy
    server can get it wrong.
  - See [Calls through a PBX or a B2BUA](#calls-through-a-pbx-or-a-b2bua).
- **It does not write a `.vconz` bundle.**
  - draft-miller-vcon-zip-bundle-00 names each external file by its `content_hash`, with an extension from the `mediatype`.
  - For an encrypted recording that rule gives the ciphertext an `.ogg` or `.wav` extension.
  - For an encrypted vCon the draft says both that a bundle creator MUST NOT decrypt and that it SHOULD decrypt when it holds the keys.
  - The draft expired on May 10, 2026.
- **It does not assemble a call across hops.** One container describes one
  observed dialog from one capture.
- **It does not deduplicate across taps.**
  - Two sipnab boxes that saw the same dialog mint different uuids.
  - The uuid mixes in the node and the capture identity along with the Call-ID.
- **Its uuid is a function of the dialog, the node and the capture, not a
  random value.**
  - The 48-bit timestamp is the dialog's first observed message.
  - The other 74 bits are digests. `rand_a` (12 bits) digests the Call-ID and
    the capture identity. `rand_b` (62 bits) digests the node name, the Call-ID
    and the capture identity.
  - Two dialogs that opened in the same millisecond on one node differ in those 74 bits.
  - Re-exporting one dialog from one capture yields the same uuid. So
    deduplication on `uuid` is safe for re-exports. That is what it exists for.
  - `[vcon] uuid_domain` replaces `rand_b` with the high 62 bits of SHA-1 over
    a host name, the form section 4.1.2 asks for. See
    [The uuid under a domain](#the-uuid-under-a-domain).
- **It does not store anything.** sipnab writes a container and forgets it.
  There is no vCon store, no index, no retention.

## See also

- [The vCon design decision](design/vcon.md) — what sipnab may put in a vCon, what
  it refuses to, and the structural gap in the format that decides both
- [vCon internals](internals/vcon.md) — for anyone changing the exporter
- [Output formats](output-formats.md) — the NDJSON and report surfaces the
  message trace shares its projection with
- [Library API](library.md) — filling a `DialogStore` from a capture
