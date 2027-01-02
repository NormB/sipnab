# Where the other committed captures came from

Every capture committed outside `tests/pcap-samples/` has an entry here: the
fuzz seeds, the fixtures under `tests/fixtures/`, the harness media and the
sample the website loads. `tests/pcap-samples/` keeps its own record in
[`pcap-samples/PROVENANCE.md`](pcap-samples/PROVENANCE.md), checked by its own
gate, and nothing from that directory belongs here.

**The rule.** The local corpus of real captures is never pushed. A committed
capture is one of two things:

- **public**: published by someone else, at a source anyone can check, under
  terms that allow redistributing it;
- **synthetic**: written by a generator tracked in this repository, so the
  capture's whole content is a reviewable diff.

A capture from a live network is neither. It belongs in the private corpus
that `SIPNAB_CORPUS` points at, where the corpus gates read it and nothing
publishes it.

`every_committed_capture_is_public_or_synthetic` in
[`committed_capture_provenance_test.rs`](committed_capture_provenance_test.rs)
enforces this. It reads the index, so a capture fails the moment it is staged,
and it recognizes captures by their leading bytes rather than their names:
classic pcap in either byte order and either timestamp precision, pcapng,
NetMon 2.x, and gzip wrapped around any of them. It fails when a capture has
no entry, when an entry names a file the index no longer holds, when a
generator is not tracked, and when a file's SHA-256 differs from its entry.
The hash is the point of that last check: replacing a fixture's bytes means
saying again where the new ones came from.

## Adding a capture

Prefer a generator. A builder in
[`support/synthetic_captures.rs`](support/synthetic_captures.rs), listed in its
`OWNED` table, is rebuilt and compared byte for byte by
[`synthetic_captures_test.rs`](synthetic_captures_test.rs), and
`cargo run --features native --bin gen_fixture` writes the file. Use [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737.html)
addresses, [RFC 7042](https://www.rfc-editor.org/rfc/rfc7042.html) documentation MAC addresses and `example.*` host names.

Then add an entry below, headed by the capture's path from the repository
root, with these labels:

- **Category:** `synthetic` or `public`.
- **Generator:** for a synthetic capture, the tracked file that writes it, in
  backquotes.
- **Source:** for a public capture, the URL it was downloaded from.
- **License:** for a public capture, the terms it was published under.
- **SHA-256:** the hash of the committed bytes, in backquotes.
- **Holds:** what is in it and what the tests use it for.

A capture that is neither provably public nor synthetic today is listed in
`UNRESOLVED` in the test, with the reason. That list only shrinks: an entry
leaves it by gaining a real entry here, or by the file being deleted.

## Entries

### tests/fixtures/sip_call.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`sip_call`)
- **SHA-256:** `113597350ef13c41d40023c855c22cd06b3c6341e46c1f3e7722698e2409595b`
- **Holds:** one complete call between 192.0.2.1 and 192.0.2.2, INVITE
  through BYE, seven messages and no media. The default capture for CLI,
  REST, MCP and TUI tests. Until September 2026 it used private [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918.html)
  addresses; the frames are otherwise the ones `gen_fixture` wrote in April.

### tests/fixtures/udp_5060.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`udp_5060`)
- **SHA-256:** `3e1c5ead0e8fdc174c8fae387c85a47b018e6778207ca3d17e357f18a27db797`
- **Holds:** ten bare `200 OK` datagrams from 192.0.2.1 to ten different
  addresses, one second apart. Packet counting, BPF filtering and file-reader
  tests.

### tests/fixtures/rtpengine-ng-hep.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`rtpengine_ng_hep`)
- **SHA-256:** `c6d0baef8aa4ff5fe4ad72c9c8b42bd5f563b9529eabcfb32322dc820ca573ae`
- **Holds:** a standalone rtpengine relay's view with its `ng` control plane
  mirrored over HEP: offer, answer and delete with their replies, and forty
  relayed RTP packets on four sockets. No SIP. It proves relay media is
  attributed from the control plane alone. Rebuilt in September 2026 from a
  live rtpengine 12.5.1 capture, keeping its wire shapes and timing and
  replacing every address, MAC address and cookie; the generator's comments
  list what was kept.

### tests/fixtures/rtpengine-media-only.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`rtpengine_media_only`)
- **SHA-256:** `e1d2bab40c1edfa26860fbd35fd7f2bc4a1d9ed74386a7c55183be3bd80b7a3c`
- **Holds:** `rtpengine-ng-hep.pcap` without its six HEP datagrams and
  nothing else changed. The control case: every stream is an orphan again.

### fuzz/corpus/pcap_reader/truncated-sip

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`truncated_sip`)
- **SHA-256:** `06e533089c121d96a23a04ea1831aa15b0e0ff1aa67150cc8791734e30625092`
- **Holds:** a fuzz seed: a whole INVITE, a 180 snapped below its wire
  length, and a 200 OK the file ends inside. Until September 2026 this seed
  was a byte-for-byte copy of `tests/pcap-samples/metasploit-sip-invite-spoof.pcap`,
  a third-party capture.

### fuzz/corpus/pcap_reader/empty-classic

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`empty_classic`)
- **SHA-256:** `08c3d02499871c6447d6cdbd4c6f96dce479a0070fb0707e4a1e30a93a594133`
- **Holds:** a fuzz seed: a classic pcap header with snaplen zero and no
  records.

### fuzz/corpus/pcap_reader/sip-register.pcap

- **Category:** synthetic
- **Generator:** `tests/gen-pcap-samples.py`
- **SHA-256:** `c625d04b63ff5504171c4c5001e01a9f7bba5cb577c7418c2ddb48f97328e337`
- **Holds:** a fuzz seed, the generator's copy of
  `tests/pcap-samples/sip-register.pcap`.
  `python3 tests/gen-pcap-samples.py --check` confirms both match it, and
  `the_fuzz_seed_matches_the_sample_it_copies` keeps the two identical.

### tests/fixtures/tls_unread/tls12_rsa_cbc.pcap

- **Category:** synthetic
- **Generator:** `tests/fixtures/tls_unread/generate.py`
- **SHA-256:** `ad09bbac5616b61ffb485e6ef50ca943c98e0ebb0f5f627929c62ceb031670eb`
- **Holds:** one INVITE and its 180 over TLS between `openssl s_client` and
  `openssl s_server`, on RFC 5737 addresses: a TLS 1.2 connection on `TLS_RSA_WITH_AES_128_CBC_SHA`, which sipnab does not decrypt.
  The key log beside it opens it. A new run writes other random values, so
  other bytes.

### tests/fixtures/tls_unread/tls12_rsa_ems.pcap

- **Category:** synthetic
- **Generator:** `tests/fixtures/tls_unread/generate.py`
- **SHA-256:** `e544647376216ce9af837ca124724d3f791d95016ee4385623aa2148828a38ab`
- **Holds:** one INVITE and its 180 over TLS between `openssl s_client` and
  `openssl s_server`, on RFC 5737 addresses: a TLS 1.2 connection with RSA key exchange, Extended Master Secret and AES-128-GCM.
  The key log beside it opens it. A new run writes other random values, so
  other bytes.

### tests/fixtures/tls_unread/tls12_rsa_ems_sha384.pcap

- **Category:** synthetic
- **Generator:** `tests/fixtures/tls_unread/generate.py`
- **SHA-256:** `36f38e81582203842482cc073180af0411f9e46da479e82cb881b2071c116640`
- **Holds:** one INVITE and its 180 over TLS between `openssl s_client` and
  `openssl s_server`, on RFC 5737 addresses: the same with AES-256-GCM and the SHA-384 PRF.
  The key log beside it opens it. A new run writes other random values, so
  other bytes.

### tests/fixtures/tls_unread/tls13_chacha20.pcap

- **Category:** synthetic
- **Generator:** `tests/fixtures/tls_unread/generate.py`
- **SHA-256:** `4713db0debe70e950b5b242ce31f5e589d4a96603fae4a8375d6ed9a81b4a1df`
- **Holds:** one INVITE and its 180 over TLS between `openssl s_client` and
  `openssl s_server`, on RFC 5737 addresses: a TLS 1.3 connection on `TLS_CHACHA20_POLY1305_SHA256`, which sipnab does not decrypt.
  The key log beside it opens it. A new run writes other random values, so
  other bytes.

### tests/fixtures/tls_unread/tls13_gcm.pcap

- **Category:** synthetic
- **Generator:** `tests/fixtures/tls_unread/generate.py`
- **SHA-256:** `3504e27925a57474da8dd40b506ecae2cf5829e90213eff55a8c0e9b878f56fa`
- **Holds:** one INVITE and its 180 over TLS between `openssl s_client` and
  `openssl s_server`, on RFC 5737 addresses: a TLS 1.3 connection on `TLS_AES_128_GCM_SHA256`.
  The key log beside it opens it. A new run writes other random values, so
  other bytes.

### website/static/demos/sample-call.pcap

- **Category:** synthetic
- **Generator:** `demos/gen-sample-call.py`
- **SHA-256:** `f06fefa653d20a502876ab61f1977947e7de7896eb439842ff84166cf7869be8`
- **Holds:** the capture the browser analyzer and the demo recordings load:
  registrations, an answered call with media, and three subscriptions, all on
  RFC 5737 addresses. `python3 demos/gen-sample-call.py <out>` writes the same
  bytes.

### harness/sipp/scenarios/g711a.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`g711a_media`)
- **SHA-256:** `f90e397973accbaddf0b1f102afc8d76cbb7d0471cf4ec6c5a5a72097177b37c`
- **Holds:** the audio `uac_hold.xml` hands SIPp's `play_pcap_audio`: 5,535
  G.711 A-law RTP packets, 20 ms apart, carrying a 500 Hz and a 1.5 kHz tone
  from `tests/support/codecs.rs`. SIPp sends only the RTP, so the addresses
  around it (192.0.2.10 to 192.0.2.20) never leave the file. Until September
  2026 this was a copy of a third-party capture that stated no license. The
  packet count, payload type and framing are the old file's.

### harness/sipp/scenarios/g722.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`g722_media`)
- **SHA-256:** `776e6d8b224a380717111b56f63a186e6c787326e22c3bda745588e8573c54e4`
- **Holds:** the audio `uac_pcap_g722.xml` plays: 5,413 G.722 RTP packets, 20
  ms apart, carrying a 1 kHz and a 5 kHz tone. The G.722 encoder in
  `tests/support/codecs.rs` agrees byte for byte with spandsp and FFmpeg,
  which the suite checks on two vectors. Until September 2026 this was a copy
  of a third-party capture that stated no license. The packet count, payload
  type and framing are the old file's.

### tests/fixtures/rtpengine-opensips-ng.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`rtpengine_opensips_ng`)
- **SHA-256:** `57bf2dbac100704d0701de611124d26fbc22015d844c2c3bd21d2ac3097aac40`
- **Holds:** a separate rtpengine relay's view of a call OpenSIPS set up: four
  HEP datagrams mirroring `offer` and `answer` with their replies, 21 G.722
  packets from the caller and 19 PCMU packets the relay transcoded from them,
  and no SIP. The caller's packets are the first 21 of `g722.pcap`, as SIPp
  replays them. It proves that the Call-ID `1-4062@198.51.100.21` reaches a
  host that captured no signaling. Rebuilt in September 2026 from a harness
  capture whose audio came from the third-party `g722.pcap`. The rebuild keeps
  that capture's control-plane shapes and timing and moves its addresses into
  198.51.100.0/24.

### tests/fixtures/rtpengine-opensips-media-only.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`rtpengine_opensips_media_only`)
- **SHA-256:** `d72375dbf3660a5162f0d61b9d72267041125ee4d9a5aff356345f478f5433a4`
- **Holds:** `rtpengine-opensips-ng.pcap` without its four HEP datagrams and
  nothing else changed: the control case, in which nothing names the streams.

### tests/fixtures/opensips-proxy-signaling.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`opensips_proxy_signaling`)
- **SHA-256:** `485d5e4649774231514e9e663be1377cc4143831e74a686230e803ac1fe21c91`
- **Holds:** the OpenSIPS proxy's view of the call in
  `rtpengine-opensips-ng.pcap`: thirteen SIP messages from INVITE to the 200
  OK for BYE, on both of the proxy's legs, and no media. The Call-ID, the tags
  and all four SDP bodies are the ones the relay's control plane carries, so
  the two files are one call seen from its two capture points. The
  leg-correlation example in `scripts/smoke-clients.sh` replays both on
  loopback and joins them.

### tests/fixtures/ice_checks.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`ice_checks`)
- **SHA-256:** `988ddf78642b76f11e18f711a39dd4cecaf1427ac1db991b1162476468bcd4e8`
- **Holds:** two ICE connectivity-check exchanges: one pair that succeeds, with
  a nominating check, and one that fails both ways with 487 Role Conflict. It
  was built by hand before any generator existed, and the generator
  reproduces it byte for byte, so the hash did not change.

### tests/fixtures/turn_relay.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`turn_relay`)
- **SHA-256:** `09919edc9aaf3dd95aab2c72a6767f7ab8d0830b5f8b4db08194d6055b687da0`
- **Holds:** a TURN allocation, a permission, a channel binding, one Send
  indication and 152 ChannelData frames of RTP and RTCP between 192.0.2.10
  and a peer at 203.0.113.9. It was built by hand before any generator
  existed, and the generator reproduces it byte for byte, so the hash did not
  change.

### tests/fixtures/stun_nat_probe.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`stun_nat_probe`)
- **SHA-256:** `24e5128c1063d6d5f457342f10308bbab02e0def33fd63552696ff3350a175b6`
- **Holds:** a STUN Binding request that goes unanswered and is retransmitted,
  and a second one answered with a reflexive address. Built by hand until
  September 2026. The generator reproduces the old frames except for the MAC
  addresses, which moved into the RFC 7042 documentation block.

### tests/fixtures/stun_sdp_mismatch.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`stun_sdp_mismatch`)
- **SHA-256:** `33606c69d97fe2d79660a626815c87699ea8e58426490dd911f958aed524e6b9`
- **Holds:** a phone behind NAT that gets no STUN answer, then calls with its
  private address, 192.168.10.50, in its SDP, and receives media from
  203.0.113.7. The RFC 1918 address is deliberate: it is the mismatch the
  fixture exists to show, and the only address outside RFC 5737 in the file.
  Built by hand until September 2026. The generator reproduces the old frames
  except for the MAC addresses, now in the RFC 7042 block, and the two SDP
  bodies' `Content-Length`, which the original gave as 126 for a 134-byte
  body.

### tests/fixtures/sip-answered-never-acked.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`answered_never_acked`)
- **SHA-256:** `88aa4f509ca720909c2c3c6012642967d6b36644d0db9ba123701f16680799b7`
- **Holds:** one INVITE from 192.0.2.70 to 192.0.2.80, answered `200 OK`
  and retransmitted on [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) Timer G, eleven times over 31.5 seconds, with
  no `ACK` and no `BYE` after it. The operator-task program
  `clients/python/failed_calls.py` reads it in `scripts/smoke-clients.sh`
  (cookbook recipe "Find calls that answered and were never acknowledged"), against a sipnab started with `--ack-timeout 5`.

### tests/fixtures/sip-scanner-and-register-flood.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`scanner_and_register_flood`)
- **SHA-256:** `60d2b1bcbd7fee110205d3b8d33b22ef31be7e3cfeed4f7941668e9ce49d0632`
- **Holds:** a registrar at 192.0.2.20. A PBX at 192.0.2.10 registers and is
  accepted. A `friendly-scanner` at 203.0.113.42 sends OPTIONS to six
  extensions. A device at 198.51.100.77 sends twelve credentialed REGISTERs
  in one second, each challenged `401`. Then the PBX does the same. The
  operator-task program `clients/python/scanner_ban.py` reads it in
  `scripts/smoke-clients.sh` (cookbook recipes "Detect SIP scanners and auto-block via fail2ban" and "Find the device flooding REGISTER"): sipnab accuses all
  three sources, and the PBX's earlier registration is the counter-evidence
  that keeps it from being banned.

### tests/fixtures/th-callid/opensips-3.6-secret.pcap

- **Category:** synthetic
- **Generator:** `harness/th-callid/capture.sh` (mode `secret`)
- **SHA-256:** `5908934c4d072c9069b2ad403f5002bd38c16e3357ecfe45e4a23732b25c39c9`
- **Holds:** three calls placed by SIPp through OpenSIPS 3.6.9 running
  `topology_hiding("C")`, with `th_callid_passwd` set to `th-lab-secret-0100`. SIPp, OpenSIPS and the capture ran
  on a private Docker network with RFC 5737 addresses only (192.0.2.1 and
  192.0.2.10), and every Call-ID and URI host is `example.com` or one of
  those addresses. The hidden Call-IDs are the bytes OpenSIPS wrote, which
  is what the tests decode. Running the generator again writes the same
  messages with other timestamps and From tags (SIPp puts its process ID
  in the tag), so the hash changes with each run.

### tests/fixtures/th-callid/opensips-4.0-default.pcap

- **Category:** synthetic
- **Generator:** `harness/th-callid/capture.sh` (mode `default`)
- **SHA-256:** `6841125f59b334605ef88a400b24481daef717ab8a1c96994f5bcdbf205120d7`
- **Holds:** three calls placed by SIPp through OpenSIPS 4.0.2 running
  `topology_hiding("C")`, with OpenSIPS's default `th_callid_passwd`. SIPp, OpenSIPS and the capture ran
  on a private Docker network with RFC 5737 addresses only (192.0.2.1 and
  192.0.2.10), and every Call-ID and URI host is `example.com` or one of
  those addresses. The hidden Call-IDs are the bytes OpenSIPS wrote, which
  is what the tests decode. Running the generator again writes the same
  messages with other timestamps and From tags (SIPp puts its process ID
  in the tag), so the hash changes with each run.

### tests/fixtures/th-callid/opensips-4.0-secret-loop.pcap

- **Category:** synthetic
- **Generator:** `harness/th-callid/capture.sh` (mode `secret-loop`)
- **SHA-256:** `93165dc015022e321d8dde0ff6777df96af234c310f2b147d9b02aa9429e5dd4`
- **Holds:** three calls placed by SIPp through OpenSIPS 4.0.2 running
  `topology_hiding("C")`, with the same secret, with `th_callid_loop_protection = 1`, so each hidden Call-ID also carries the caller's From tag. SIPp, OpenSIPS and the capture ran
  on a private Docker network with RFC 5737 addresses only (192.0.2.1 and
  192.0.2.10), and every Call-ID and URI host is `example.com` or one of
  those addresses. The hidden Call-IDs are the bytes OpenSIPS wrote, which
  is what the tests decode. Running the generator again writes the same
  messages with other timestamps and From tags (SIPp puts its process ID
  in the tag), so the hash changes with each run.

### tests/fixtures/th-callid/opensips-4.0-secret.pcap

- **Category:** synthetic
- **Generator:** `harness/th-callid/capture.sh` (mode `secret`)
- **SHA-256:** `ab06c4bcb883569c8ab854e65454796e66a3ab73b97375216f357629be860a85`
- **Holds:** three calls placed by SIPp through OpenSIPS 4.0.2 running
  `topology_hiding("C")`, with `th_callid_passwd` set to `th-lab-secret-0100`, the value `tests/th_callid_test.rs` writes into its secret file. SIPp, OpenSIPS and the capture ran
  on a private Docker network with RFC 5737 addresses only (192.0.2.1 and
  192.0.2.10), and every Call-ID and URI host is `example.com` or one of
  those addresses. The hidden Call-IDs are the bytes OpenSIPS wrote, which
  is what the tests decode. Running the generator again writes the same
  messages with other timestamps and From tags (SIPp puts its process ID
  in the tag), so the hash changes with each run.

### tests/fixtures/th-callid/opensips-4.0-xcid.pcap

- **Category:** synthetic
- **Generator:** `harness/th-callid/capture.sh` (mode `xcid`)
- **SHA-256:** `7ec6e2d23bedcb862fc137a8134f76c45f54a7891d89f071442d4100b6b29183`
- **Holds:** three calls placed by SIPp through OpenSIPS 4.0.2 running
  `topology_hiding("C")`, with the default secret, and the documented `append_hf("X-CID: $ci\r\n")` on the callee leg. SIPp, OpenSIPS and the capture ran
  on a private Docker network with RFC 5737 addresses only (192.0.2.1 and
  192.0.2.10), and every Call-ID and URI host is `example.com` or one of
  those addresses. The hidden Call-IDs are the bytes OpenSIPS wrote, which
  is what the tests decode. Running the generator again writes the same
  messages with other timestamps and From tags (SIPp puts its process ID
  in the tag), so the hash changes with each run.

### tests/fixtures/th-mapping/opensips-4.0-events.pcap

- **Category:** synthetic
- **Generator:** `harness/th-mapping/capture.sh`
- **SHA-256:** `267660f7fb2d3b8cbc5bb02c21a2732812eaa7bfdb33bcb095bf4ce34ec83ca8`
- **Holds:** three calls placed by SIPp through OpenSIPS 4.0.2 running
  `topology_hiding("C")`, and the `E_SIPNAB_TH_MAP` event OpenSIPS's
  `event_datagram` sent for each to 192.0.2.1:9060. SIPp, OpenSIPS and the
  capture ran on a private Docker network with RFC 5737 addresses only
  (192.0.2.1 and 192.0.2.10), and every Call-ID and URI host is
  `example.com` or one of those addresses. `tests/th_mapping_test.rs`
  replays it into a live listener. Running the generator again writes the
  same messages with other timestamps and From tags (SIPp puts its process
  ID in the tag), so the hash changes with each run.

### tests/fixtures/rtcp-xr-call.pcap

- **Category:** synthetic
- **Generator:** `tests/support/synthetic_captures.rs` (`rtcp_xr_call`)
- **SHA-256:** `10aa38e45dbba2efa2d71f2feea3278a8e9278366402246ee08e110a83255e88`
- **Holds:** a ten-second PCMU call from 192.0.2.30 to 198.51.100.40 with
  500 RTP packets each way, the caller's stream missing every twentieth
  packet. At five and ten seconds the callee sends a compound RTCP packet to
  the caller's RTCP port: a sender report about the caller's stream and an
  RTCP XR VoIP Metrics block ([RFC 3611](https://www.rfc-editor.org/rfc/rfc3611.html) section 4.7) about the same
  stream. `media_diagnostics_reports_the_far_ends_rtcp_xr_apart` and the RTCP section
  of `docs/call-quality.md` read it.

### tests/fixtures/session-id/opensips-4.0-th-session-id.pcap

- **Category:** synthetic
- **Generator:** `harness/session-id/capture.sh`
- **SHA-256:** `013536c00171a048b2416f1c1fcd43cf2e14708241817eb1379ae63eabded62e`
- **Holds:** three calls placed by SIPp through OpenSIPS 4.0.2 running
  `topology_hiding("C")` with its default `th_callid_passwd`. The caller
  sends an [RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html) `Session-ID` and the callee answers with one, and
  OpenSIPS passes both through unchanged while it gives the callee's leg a
  new Call-ID. So the two legs of each call share a `Session-ID`, and
  sipnab joins them with the `session_id` strategy and no configuration.
  The calls start three seconds apart, outside each other's timing window.
  SIPp, OpenSIPS and the capture ran on a private Docker network with RFC
  5737 addresses only (203.0.113.1 and 203.0.113.10), and every Call-ID and
  URI host is `example.com` or one of those addresses. `docs/follow-a-call.md`
  uses it. Running the generator again writes the same messages with other
  timestamps and From tags, so the hash changes with each run.

### tests/fixtures/xcid/asterisk-22-xcid.pcap

- **Category:** synthetic
- **Generator:** `harness/asterisk-xcid/capture.sh`
- **SHA-256:** `6e43618794c9e5d1b908831abe658c1b4f2494a886431edce9cf1ffc2a3b74cd`
- **Holds:** three calls placed by SIPp through Asterisk 22.11.0 (the
  `andrius/asterisk:22` image), a back-to-back user agent that gives the
  callee's leg a Call-ID of its own. A pre-dial handler in the dialplan adds
  `X-CID`, carrying the caller's Call-ID, to the callee's INVITE, so sipnab
  joins the legs with the `x_call_id` strategy once `[sip] xcid_headers`
  names `X-CID`. The calls start three seconds apart, outside each other's
  timing window. SIPp, Asterisk and the capture ran on a private Docker
  network with RFC 5737 addresses only (203.0.113.1 and 203.0.113.10), and
  every caller Call-ID and URI host is `example.com` or one of those
  addresses. `docs/follow-a-call.md` uses it. Running the generator again
  writes the same messages with other timestamps, tags, branches and
  Asterisk Call-IDs, so the hash changes with each run.

### tests/fixtures/refer/refer-transfer.pcap

- **Category:** synthetic
- **Generator:** `harness/refer/capture.sh`
- **SHA-256:** `d98fb2f4be3ce43dac3b6decb8b059c47f92114dfa3a3432e6618cd1e93cc6a2`
- **Holds:** two calls placed by SIPp through an OpenSIPS 4.0.2 proxy that
  record-routes, each with a blind transfer ([RFC 3515](https://www.rfc-editor.org/rfc/rfc3515.html)): alice calls bob
  and sends a REFER naming carol. In `refer-done-1@example.com` bob answers
  202, sends a NOTIFY with `100 Trying` and a second with `200 OK` that
  terminates the subscription, and alice hangs up. In
  `refer-pending-1@example.com` bob sends only the first NOTIFY and the
  capture ends with the transfer and the call open, so sipnab reports the
  call as `Transferring`. SIPp, OpenSIPS and the capture ran on a private
  Docker network with RFC 5737 addresses only (198.51.100.1 and
  198.51.100.10), and every URI host is `example.com` or one of those
  addresses. `docs/recipes-calls.md` uses it to find transferred calls. Running
  the generator again writes the same messages with other timestamps, tags
  and branches, so the hash changes with each run.

### tests/fixtures/pcap-writer-golden/classic-ethernet.pcap

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `2986f6ecbf90e6b351fad38555d4045a1cf19998f36a49af838b12e617db7331`
- **Holds:** classic pcap, Ethernet, five frames of filler bytes. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/classic-linux-sll.pcap

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `68815a06285bc53839ad361c2683f399722dbf88b6d5fbec3d75ef7a85a13a34`
- **Holds:** classic pcap, Linux cooked capture, the same five frames. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/classic-rotated-first.pcap

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `1d5dcdbaf83c0c22bf2830124cdcea2cdd3e12d7a11fc5897e9d2c5785ddd862`
- **Holds:** the first file of a classic pcap split by `rotate`, one frame. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/classic-rotated-second.pcap

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `16e79eb003ff9f520c92240ec34d42885cb5cad5c5312b01f6650d76e07ddf3d`
- **Holds:** the second file of that split, one frame. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-decryption-secrets.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `96bacd22069aaf17ebac788a6fe28936d380bf780d392275b91906865e99126d`
- **Holds:** pcapng with two Decryption Secrets Blocks holding made-up key log lines. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-interfaces-interleaved.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `f0a76ff81948cc90d815165b3157803771672b25ba7d54032d8260fa810b0fda`
- **Holds:** pcapng with an interface per source and link type, written where each first appears. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-name-resolution.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `3ecde1ef4a6e8325921dfc48e7c8d076b02c631ed425147d81f8d558a9209fb3`
- **Holds:** pcapng with a Name Resolution Block of IPv4 and IPv6 records (RFC 5737 and [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849.html) addresses). A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-named-interface.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `60d6c4d18f1f3570565266ad3d07f01f8c62102064902fc3d50cf782b0673d56`
- **Holds:** pcapng with one named interface and five frames. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-packet-comments.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `06732df701645c22a68c4fa0e4043ee60a61b587c2bb88486edbd60397061c55`
- **Holds:** pcapng packets with one, two and no comments. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-provenance.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `030fdee3268cc0bd57841eb7986946ccf170c27e819cd0dcc2fb7b2c9de91da8`
- **Holds:** pcapng whose section header carries the provenance comment. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-rotated-first.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `92a28369c670db408e938c23315f1e3d535e5efca26d272c659378fc8a2c61bc`
- **Holds:** the first file of a pcapng split by `rotate`. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-rotated-second.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `4ecf58ae085dae974cc5223b19d81bf3149ac87d6943d39283f9cae95acf2a0c`
- **Holds:** the second file of that split, which repeats the section header and both interfaces. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-unnamed-interface.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `b45b512e866baa3a18e34a6875747b407adfdda53cde088a23a8d8fce2125c18`
- **Holds:** pcapng with one interface without a name and five frames. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/pcap-writer-golden/pcapng-without-frames.pcapng

- **Category:** synthetic
- **Generator:** `src/capture/writer.rs` (`tests::golden`, run with `SIPNAB_GOLDEN_APPLY=1`)
- **SHA-256:** `da9dc5e659b59dab54e5cd094231a1a0299885089451024b2359e6de1af1ac04`
- **Holds:** pcapng with a section header and one interface, no frames. A byte-for-byte golden of what the capture
  writer writes, first written with the pcap-file 2.0 encoder.

### tests/fixtures/call-lab/05-hold-and-resume.pcap.gz

- **Category:** synthetic
- **Generator:** `scripts/call-lab/lab.sh`
- **SHA-256:** `dc79adb2e6e8b5ccb703c95fecec71872987298a22e5bdc4da8fd1803ce1812c`
- **Holds:** a call through Asterisk with a hold of ten seconds and a resume.
  Scripted phones at documentation addresses, and every sound is a tone.
  `tests/loss_after_hold_test.rs` knows from the phones' own record that
  nothing was lost.
