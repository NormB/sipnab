# Analyze stored vCons

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

sipnab reads a vCon as it reads a capture. So you can see the ladder and the
reason of a failed call long after you deleted the packets. A vCon holds no audio
packets, so sipnab computes no packet loss and no MOS from it.

## Before you start

- **A sipnab binary with the `vcon` feature.** `sipnab --version` lists it. The
  release packages have it, the static musl build does not. See
  [Check that the binary carries the export](vcon.md#check-that-the-binary-carries-the-export).
- **A container with SIP in it.** Any vCon that sipnab wrote has it. The first
  step below makes one.
- **The private key,** for an encrypted container.
- **No change on any other system.** sipnab reads the file and sends nothing.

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
  [`POST /v1/vcon/analyze`](api-routes-server.md#post-v1vconanalyze) do the same for a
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

### Check that it worked

`--report` lists each container and says whether sipnab read it:

```sh
sipnab -N -I call.vcon.json --report --no-cli-print --quiet
```

```text
Totals: 1 container(s): 1 read, 0 skipped
```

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
    on, ML-DSA ([Which signature algorithms count](vcon-sign-encrypt.md#which-signature-algorithms-count)).
    It refuses an encrypted container that does not hold the signed form.
  - Without a key it refuses the container and names the flag. It never
    analyzes the encrypted JSON as a container with no SIP.

So sipnab reads its own encrypted output back. This `sipnab.toml` writes the
two INVITE dialogs of the sample capture encrypted and gzip compressed, as
[Encrypt what a rule writes](vcon-sign-encrypt.md#encrypt-what-a-rule-writes) describes.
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
([Check who signed it](vcon-deliver.md#check-who-signed-it)):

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
  ([Re-sign for a long-term archive](vcon-sign-encrypt.md#re-sign-for-a-long-term-archive)),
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
- sipnab supports `sip-signaling` and `CC` there, the extensions its exports declare. An [enriched](vcon-rules.md#enrich-a-call-before-it-is-written) container also declares `provenance`. sipnab reads such a container, but refuses one that lists `provenance` in `critical`.
- sipnab skips a container whose `critical` lists anything else, as it skips a
  container without readable SIP. The reason names each unsupported extension.
- `analyze_vcon` and `POST /v1/vcon/analyze` answer `verdict: unreadable` with
  that reason. They run no schema check.
- `validate_vcon` and `POST /v1/vcon/validate` refuse the container.

### A container the schema refuses is still read

What sipnab skips is a container whose SIP it cannot read.

- Some containers disagree with the schema of the version they name but store
  readable SIP. Such a container still reads.
  [Which draft checks a container](vcon.md#which-draft-checks-a-container)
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

## When a container does not open

| sipnab prints | Cause and fix |
|---|---|
| `a vCon container with no SIP signaling sipnab can read`, exit 1 | Another program wrote the vCon, or its messages are not in it. sipnab has nothing to rebuild a call from |
| `not a vCon container: not JSON`, exit 1 | The file is incomplete, or another kind of file. Fetch or copy it again |
| `the container is encrypted` and `no decryption key was given`, exit 1 | Add `--vcon-key` with your private key |
| `no recipient's content key opens with this private key`, exit 1 | Somebody encrypted the container for another key. Ask the sender which certificate they used |
| `Skipping`, then the name of a file, and the run goes on | The file is in a directory you named. [Read many containers at once](#read-many-containers-at-once) has the reasons |

## Next

- [Read a vCon that sipnab wrote](vcon-read.md)
- [Fetch a stored vCon](vcon-deliver.md#fetch-a-stored-vcon)
