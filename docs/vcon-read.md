# Read a vCon that sipnab wrote

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

This page explains each part of a container, on one example from start to end. It
also says what you may conclude from one, and what sipnab never writes into it.

If somebody handed you a container and you want to know what it proves, begin
with [what you may conclude](#someone-handed-you-a-sipnab-vcon--what-may-you-conclude).
To write one yourself, see [Export a call as a vCon](vcon.md).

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
  including every refusal that
  [What sipnab refuses to put in a container](#what-sipnab-refuses-to-put-in-a-container) summarizes.

## What a container carries

sipnab fills the container from signaling that it watched on a tap:

- the SIP messages of the call, in order,
- the parties that the `From` and `To` headers named,
- a diagnosis of the call,
- a statement of what the capture missed, in two places.

When the run kept the audio packets (`--retain-audio`), the container also
carries the audio, inline.

- sipnab decodes PCMU, PCMA, G.722 and Opus, and G.729 on a host where `sipnab g729 install` has installed its tables (see [G.729 decoding](g729.md)).
- sipnab leaves a stream in any other codec out, and the container names its codec. For a G.729 stream without the tables, the container says `G.729 not decoded: codebook tables not installed; run sipnab g729 install`.
- The audio is the whole call, from its first frame, unless a retention limit cut it.
  If a limit cut it, the container says so (see [Audio retention budget](config-reference.md#audio-retention-budget)).

Two things are absent unless you configure them:

- **A statement that somebody consented.** sipnab writes none. A lawful basis
  appears only when an enrichment service that you allow supplies one, and the
  container names that service as its source. See
  [Enrich a call](vcon-rules.md#enrich-a-call-before-it-is-written).
- **A signature.** A rule with `encrypt_to` signs each container and then
  encrypts it. A rule with `sign_only = true` writes the signed form alone. See
  [Sign and encrypt vCons](vcon-sign-encrypt.md).

## Walk through one, end to end

The capture is [`tests/fixtures/sip_call.pcap`](../tests/fixtures/sip_call.pcap),
a committed file in this repository.

- It holds one INVITE, a 100, a 180, a 200, the ACK, a BYE
  and its 200.
- That is seven messages, one Call-ID, two parties.

### Check the build carries the feature

Run `sipnab --version` and look for `vcon` in the features list, as
[Check that the binary carries the export](vcon.md#check-that-the-binary-carries-the-export)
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
A [`grouping = "call"`](vcon-rules.md#calls-through-a-pbx-or-a-b2bua) container has one per leg, in leg order.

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
  - The SDP is still in `sdp`, [redacted](vcon.md#what-redaction-keeps).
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
| `gate_closed_during_run` | An operator stopped this run writing content partway through, over `POST /v1/persistence`. A container written after writing resumed may be late, and calls that ended while it was off are absent when the run ended first. The capture does not otherwise record it. See [Stop writing containers partway through a run](vcon-deliver.md#stop-writing-call-content-partway-through-a-run). |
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
      [When an encrypted call changes](vcon-sign-encrypt.md#when-an-encrypted-call-changes).
    - Section 4.1.8 allows only one of `redacted_from` and `amended_from`.
    - The container's note still says that sipnab withheld the content.
  - A tombstone shows that the call existed. Leave the flag off when the
    header means "this call must leave no trace".

A header can only suppress. sipnab has no header, flag or REST call that turns
on persistence the command line and config file did not authorize. See
[`POST /v1/persistence`](api-routes-server.md#post-v1persistence) for the runtime gate.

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
  [A signed, encrypted or compressed container](vcon-analyze.md#a-signed-encrypted-or-compressed-container)).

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
| a JWS signature you did not configure | a signature over an observation verifies as a signature over a recording, so sipnab signs only for a rule you configure, with your key: an encrypting rule ([Encrypt what a rule writes](vcon-sign-encrypt.md#encrypt-what-a-rule-writes)) or a `sign_only` rule ([Sign without encrypting](vcon-sign-encrypt.md#sign-without-encrypting)) |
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

## Next

- [Analyze stored vCons](vcon-analyze.md)
- [Export a call as a vCon](vcon.md)
