# Export one observed call as a vCon

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

A **vCon** is one conversation in one JSON file: who took part, when, what they
said, and what somebody made of it afterwards. Export a call as a vCon when
another system must keep the call, search it or check it, and that system does
not read packet captures.

This writes one call of a sample capture, with its audio. The capture holds
test calls only:

```sh
# Run all of these, in order.
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap
sipnab -N -q -I sip-rtp-g711.pcap --export-vcon 1-1966@10.0.2.20 --retain-audio --vcon-out call.vcon.json --no-cli-print
sipnab --vcon-validate call.vcon.json
```

The second command prints nothing. The third one checks the file:

```text
call.vcon.json: valid as vCon 0.5.0 (draft-ietf-vcon-vcon-core-05)
```

With [jq](https://jqlang.org/), a program that reads JSON, look at the recording
in it:

```sh
jq -c '.dialog[] | {type, start, duration, mediatype}' call.vcon.json
```

```json
{"type":"recording","start":"2016-11-26T14:52:59.689060+00:00","duration":8.5,"mediatype":"audio/x-wav"}
```

`1-1966@10.0.2.20` is the **Call-ID**, the name that SIP gives to one call.
`--report` in place of the export lists the Call-IDs of a capture.

This page is about one call and one file. The other tasks have their own pages:

| You want to | Read |
|---|---|
| Know what each part of the file means, and what it proves | [Read a vCon that sipnab wrote](vcon-read.md) |
| Write a vCon for every call that matches a filter | [Write vCons by rule](vcon-rules.md) |
| Sign the files, or encrypt them | [Sign and encrypt vCons](vcon-sign-encrypt.md) |
| Send them to a store, or fetch them back | [Deliver and fetch vCons](vcon-deliver.md) |
| Open a stored vCon in sipnab | [Analyze stored vCons](vcon-analyze.md) |
| Take names and numbers out before you share one | [Redact a container](#redact-a-container) |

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
    see [Deliver the spool to a store](vcon-deliver.md#deliver-the-spool-to-a-store).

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

- It uses the same timing as [the spool](vcon-deliver.md#the-spool-contract-for-a-bridge-that-consumes-it):
  - the call has ended,
  - it has been quiet for five seconds,
  - sipnab keeps capturing meanwhile.
- sipnab writes a call that has not ended once it has carried no SIP
  and no RTP for 120 seconds.
  - It writes it again if it changes later (see
    [When the call had not ended](vcon-read.md#when-the-call-had-not-ended)).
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
  [`[vcon] syntax = "0.4.0"`](vcon-deliver.md#write-the-previous-syntax-for-a-store-that-needs-it).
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

**Export again what 0.6.0 or an earlier release redacted**, and share the new
container in place of the old one. Delete the older files, and ask whoever has
one to do the same.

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
- [`[vcon] syntax = "0.4.0"`](vcon-deliver.md#write-the-previous-syntax-for-a-store-that-needs-it) writes the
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
- the attachments of [`sip_messages`](vcon-read.md#the-invite-and-the-final-response),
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
[What it does with each container](vcon-deliver.md#what-it-does-with-each-container).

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
  - As Ogg Opus (`audio_format = "opus"`) the same call fits for about 644 seconds. See [Audio as Ogg Opus](vcon-rules.md#audio-as-ogg-opus).
  - Raise `--vcon-max-inline-media` to what the store you send to accepts.
    Or write the WAV beside the container with the `export_audio` MCP tool.

  A `--redact` export carries no audio at all.

  - Redaction deletes audio rather than replacing it with a token.
  - Its Dialog Object is the signaling one. See
    [How sipnab types the Dialog Object](vcon-read.md#how-sipnab-types-the-dialog-object).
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
  - See [Calls through a PBX or a B2BUA](vcon-rules.md#calls-through-a-pbx-or-a-b2bua).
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
    [The uuid under a domain](vcon-rules.md#the-uuid-under-a-domain).
- **It does not store anything.** sipnab writes a container and forgets it.
  There is no vCon store, no index, no retention.

## Sections that moved

These sections were on this page. Each now stands on the page of its group, and
an old link to one arrives here.

<!-- The links repeat the headings they lead to. -->
<!-- vale Google.Passive = NO -->

### On the page: Write vCons by rule

- <a id="write-calls-by-rule"></a>[Write calls by rule](vcon-rules.md#write-calls-by-rule)
- <a id="audio-as-ogg-opus"></a>[Audio as Ogg Opus](vcon-rules.md#audio-as-ogg-opus)
- <a id="calls-through-a-pbx-or-a-b2bua"></a>[Calls through a PBX or a B2BUA](vcon-rules.md#calls-through-a-pbx-or-a-b2bua)
- <a id="enrich-a-call-before-it-is-written"></a>[Enrich a call before it is written](vcon-rules.md#enrich-a-call-before-it-is-written)
- <a id="hear-a-call-while-it-is-in-progress"></a>[Hear a call while it is in progress](vcon-rules.md#hear-a-call-while-it-is-in-progress)
- <a id="send-a-calls-audio-as-rtp"></a><a id="send-a-call-s-audio-as-rtp"></a>[Send a call's audio as RTP](vcon-rules.md#send-a-calls-audio-as-rtp)
- <a id="follow-a-call-while-it-is-in-progress"></a>[Follow a call while it is in progress](vcon-rules.md#follow-a-call-while-it-is-in-progress)
- <a id="the-uuid-under-a-domain"></a>[The uuid under a domain](vcon-rules.md#the-uuid-under-a-domain)

### On the page: Sign and encrypt vCons

- <a id="encrypt-what-a-rule-writes"></a>[Encrypt what a rule writes](vcon-sign-encrypt.md#encrypt-what-a-rule-writes)
- <a id="which-key-to-choose"></a>[Which key to choose](vcon-sign-encrypt.md#which-key-to-choose)
- <a id="use-a-post-quantum-signature"></a>[Use a post-quantum signature](vcon-sign-encrypt.md#use-a-post-quantum-signature)
- <a id="which-signature-algorithms-count"></a>[Which signature algorithms count](vcon-sign-encrypt.md#which-signature-algorithms-count)
- <a id="when-an-encrypted-call-changes"></a>[When an encrypted call changes](vcon-sign-encrypt.md#when-an-encrypted-call-changes)
- <a id="sign-without-encrypting"></a>[Sign without encrypting](vcon-sign-encrypt.md#sign-without-encrypting)
- <a id="name-the-chain-by-url"></a>[Name the chain by URL](vcon-sign-encrypt.md#name-the-chain-by-url)
- <a id="re-sign-for-a-long-term-archive"></a>[Re-sign for a long-term archive](vcon-sign-encrypt.md#re-sign-for-a-long-term-archive)

### On the page: Deliver and fetch vCons

- <a id="fetch-the-audio-a-vcon-names"></a>[Fetch the audio a vCon names](vcon-deliver.md#fetch-the-audio-a-vcon-names)
- <a id="the-spool-contract-for-a-bridge-that-consumes-it"></a>[The spool contract, for a bridge that consumes it](vcon-deliver.md#the-spool-contract-for-a-bridge-that-consumes-it)
- <a id="when-a-call-changes-after-sipnab-wrote-it"></a>[When a call changes after sipnab wrote it](vcon-deliver.md#when-a-call-changes-after-sipnab-wrote-it)
- <a id="when-two-calls-use-one-call-id"></a>[When two calls use one Call-ID](vcon-deliver.md#when-two-calls-use-one-call-id)
- <a id="stop-writing-call-content-partway-through-a-run"></a>[Stop writing call content partway through a run](vcon-deliver.md#stop-writing-call-content-partway-through-a-run)
- <a id="deliver-the-spool-to-a-store"></a>[Deliver the spool to a store](vcon-deliver.md#deliver-the-spool-to-a-store)
- <a id="run-it"></a>[Run it](vcon-deliver.md#run-it)
- <a id="choose-the-store-kind"></a>[Choose the store kind](vcon-deliver.md#choose-the-store-kind)
- <a id="write-the-previous-syntax-for-a-store-that-needs-it"></a>[Write the previous syntax for a store that needs it](vcon-deliver.md#write-the-previous-syntax-for-a-store-that-needs-it)
- <a id="keep-the-settings-in-sipnabtoml"></a><a id="keep-the-settings-in-sipnab-toml"></a>[Keep the settings in sipnab.toml](vcon-deliver.md#keep-the-settings-in-sipnabtoml)
- <a id="deliver-to-two-stores"></a>[Deliver to two stores](vcon-deliver.md#deliver-to-two-stores)
- <a id="what-it-does-with-each-container"></a>[What it does with each container](vcon-deliver.md#what-it-does-with-each-container)
- <a id="when-the-store-already-holds-the-uuid"></a>[When the store already holds the uuid](vcon-deliver.md#when-the-store-already-holds-the-uuid)
- <a id="find-and-resend-refused-containers"></a>[Find and resend refused containers](vcon-deliver.md#find-and-resend-refused-containers)
- <a id="trust-a-stores-certificate"></a><a id="trust-a-store-s-certificate"></a>[Trust a store's certificate](vcon-deliver.md#trust-a-stores-certificate)
- <a id="key-exchange-with-the-store"></a>[Key exchange with the store](vcon-deliver.md#key-exchange-with-the-store)
- <a id="what-it-guarantees-and-what-it-does-not"></a>[What it guarantees, and what it does not](vcon-deliver.md#what-it-guarantees-and-what-it-does-not)
- <a id="register-lifecycle-statements-with-a-transparency-service"></a>[Register lifecycle statements with a transparency service](vcon-deliver.md#register-lifecycle-statements-with-a-transparency-service)
- <a id="fetch-a-stored-vcon"></a>[Fetch a stored vCon](vcon-deliver.md#fetch-a-stored-vcon)
- <a id="fetch-one"></a>[Fetch one](vcon-deliver.md#fetch-one)
- <a id="the-store-kinds"></a>[The store kinds](vcon-deliver.md#the-store-kinds)
- <a id="what-it-does-with-each-answer"></a>[What it does with each answer](vcon-deliver.md#what-it-does-with-each-answer)
- <a id="fetch-an-encrypted-vcon"></a>[Fetch an encrypted vCon](vcon-deliver.md#fetch-an-encrypted-vcon)
- <a id="check-who-signed-it"></a>[Check who signed it](vcon-deliver.md#check-who-signed-it)
- <a id="a-signed-container"></a>[A signed container](vcon-deliver.md#a-signed-container)
- <a id="read-what-came-back"></a>[Read what came back](vcon-deliver.md#read-what-came-back)
- <a id="fetch-from-an-agent-or-a-rest-client"></a>[Fetch from an agent or a REST client](vcon-deliver.md#fetch-from-an-agent-or-a-rest-client)
- <a id="hand-calls-to-a-store-from-an-agent"></a>[Hand calls to a store from an agent](vcon-deliver.md#hand-calls-to-a-store-from-an-agent)

### On the page: Read a vCon that sipnab wrote

- <a id="what-a-vcon-is-and-what-sipnab-is-to-it"></a>[What a vCon is, and what sipnab is to it](vcon-read.md#what-a-vcon-is-and-what-sipnab-is-to-it)
- <a id="walk-through-one-end-to-end"></a>[Walk through one, end to end](vcon-read.md#walk-through-one-end-to-end)
- <a id="check-the-build-carries-the-feature"></a>[Check the build carries the feature](vcon-read.md#check-the-build-carries-the-feature)
- <a id="build-the-container"></a>[Build the container](vcon-read.md#build-the-container)
- <a id="read-what-came-out"></a>[Read what came out](vcon-read.md#read-what-came-out)
- <a id="what-the-dialog-object-says-about-the-call"></a>[What the Dialog Object says about the call](vcon-read.md#what-the-dialog-object-says-about-the-call)
- <a id="sessions-one-per-sip-dialog"></a>[`sessions`: one per SIP dialog](vcon-read.md#sessions-one-per-sip-dialog)
- <a id="the-signaling-object-in-dialog"></a>[The signaling object in `dialog`](vcon-read.md#the-signaling-object-in-dialog)
- <a id="what-each-party-did"></a>[What each party did](vcon-read.md#what-each-party-did)
- <a id="a-transfer-the-capture-shows-accepted"></a>[A transfer the capture shows accepted](vcon-read.md#a-transfer-the-capture-shows-accepted)
- <a id="text-a-party-sent"></a>[Text a party sent](vcon-read.md#text-a-party-sent)
- <a id="contact-center-labels"></a>[Contact-center labels](vcon-read.md#contact-center-labels)
- <a id="a-siprec-recording-session"></a>[A SIPREC recording session](vcon-read.md#a-siprec-recording-session)
- <a id="the-sip-signaling-attachments"></a>[The SIP signaling attachments](vcon-read.md#the-sip-signaling-attachments)
- <a id="the-message-trace"></a>[The message trace](vcon-read.md#the-message-trace)
- <a id="the-invite-and-the-final-response"></a>[The INVITE and the final response](vcon-read.md#the-invite-and-the-final-response)
- <a id="the-networks-stir-verdict"></a><a id="the-network-s-stir-verdict"></a>[The network's STIR verdict](vcon-read.md#the-networks-stir-verdict)
- <a id="tags"></a>[Tags](vcon-read.md#tags)
- <a id="read-what-a-container-says-the-capture-missed"></a>[Read what a container says the capture missed](vcon-read.md#read-what-a-container-says-the-capture-missed)
- <a id="how-sipnab-types-the-dialog-object"></a>[How sipnab types the Dialog Object](vcon-read.md#how-sipnab-types-the-dialog-object)
- <a id="where-the-caveat-is"></a>[Where the caveat is](vcon-read.md#where-the-caveat-is)
- <a id="read-the-caveat-of-a-run-that-lost-something"></a>[Read the caveat of a run that lost something](vcon-read.md#read-the-caveat-of-a-run-that-lost-something)
- <a id="when-the-call-had-not-ended"></a>[When the call had not ended](vcon-read.md#when-the-call-had-not-ended)
- <a id="when-a-container-is-missing-on-purpose"></a>[When a container is missing on purpose](vcon-read.md#when-a-container-is-missing-on-purpose)
- <a id="someone-handed-you-a-sipnab-vcon--what-may-you-conclude"></a><a id="someone-handed-you-a-sipnab-vcon-what-may-you-conclude"></a>[Someone handed you a sipnab vCon — what may you conclude?](vcon-read.md#someone-handed-you-a-sipnab-vcon--what-may-you-conclude)
- <a id="what-sipnab-refuses-to-put-in-a-container"></a>[What sipnab refuses to put in a container](vcon-read.md#what-sipnab-refuses-to-put-in-a-container)
- <a id="the-message-trace-carries-the-headers-and-strips-the-credentials"></a>[The message trace carries the headers, and strips the credentials](vcon-read.md#the-message-trace-carries-the-headers-and-strips-the-credentials)
- <a id="one-thing-sipnab-does-supply-narrowly-tel"></a>[One thing sipnab does supply, narrowly: `tel`](vcon-read.md#one-thing-sipnab-does-supply-narrowly-tel)
- <a id="the-tags-that-tell-forked-legs-apart"></a>[The tags that tell forked legs apart](vcon-read.md#the-tags-that-tell-forked-legs-apart)

### On the page: Analyze stored vCons

- <a id="analyze-a-stored-vcon"></a>[Analyze a stored vCon](vcon-analyze.md#analyze-a-stored-vcon)
- <a id="have-a-container"></a>[Have a container](vcon-analyze.md#have-a-container)
- <a id="analyze-it"></a>[Analyze it](vcon-analyze.md#analyze-it)
- <a id="a-directory-of-them"></a>[A directory of them](vcon-analyze.md#a-directory-of-them)
- <a id="read-many-containers-at-once"></a>[Read many containers at once](vcon-analyze.md#read-many-containers-at-once)
- <a id="a-signed-encrypted-or-compressed-container"></a>[A signed, encrypted or compressed container](vcon-analyze.md#a-signed-encrypted-or-compressed-container)
- <a id="the-uuid-a-signature-names"></a>[The uuid a signature names](vcon-analyze.md#the-uuid-a-signature-names)
- <a id="the-headers-of-a-signed-or-encrypted-050-container"></a><a id="the-headers-of-a-signed-or-encrypted-0-5-0-container"></a>[The headers of a signed or encrypted `0.5.0` container](vcon-analyze.md#the-headers-of-a-signed-or-encrypted-050-container)
- <a id="a-container-listing-an-extension-sipnab-does-not-support-is-not-read"></a>[A container listing an extension sipnab does not support is not read](vcon-analyze.md#a-container-listing-an-extension-sipnab-does-not-support-is-not-read)
- <a id="a-container-the-schema-refuses-is-still-read"></a>[A container the schema refuses is still read](vcon-analyze.md#a-container-the-schema-refuses-is-still-read)
- <a id="what-sipnab-reads-and-what-cannot-come-back"></a>[What sipnab reads, and what cannot come back](vcon-analyze.md#what-sipnab-reads-and-what-cannot-come-back)

<!-- vale Google.Passive = YES -->

## See also

- [The vCon design decision](design/vcon.md) — what sipnab may put in a vCon, what
  it refuses to, and the structural gap in the format that decides both
- [vCon internals](internals/vcon.md) — for anyone changing the exporter
- [Output formats](output-formats.md) — the NDJSON and report surfaces the
  message trace shares its projection with
- [Library API](library.md) — filling a `DialogStore` from a capture
