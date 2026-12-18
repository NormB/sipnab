# Encapsulation decoding

The design behind sipnab's link-layer and tunnel decoding: the rule every
decapsulator follows, where the EtherType values came from, how the generated
capture filter reaches encapsulated SIP, and what tests back each decoder.

The operator page, [Encapsulations](../encapsulations.md), says what sipnab
reads and how to check that it decoded a capture. The decoders are in
[`src/capture/parse.rs`](../../src/capture/parse.rs) and
[`src/capture/tunnel/`](../../src/capture/tunnel/).

## The rule that governs decapsulation

Over-eager decapsulation is worse than the silence it replaces.

- A silent drop loses a call.
- A false decapsulation **invents** one: inner addresses, inner ports, an inner dialog.
  - It builds them from bytes that never described any of it.
  - Nothing marks the flow fictional.

This bites hardest on port-keyed tunnels.

- A UDP port is not a protocol identity.
  2152, 4789 and 6081 all occur as the *ephemeral source* port of
  ordinary RTP media.
- So every decapsulator validates structurally:
  - reserved bits,
  - version fields,
  - length self-consistency,
  - the shape of the first inner header.
- It declines the moment anything disagrees.
- Each port-keyed decoder has a test proving it rejects a realistic RTP packet
  arriving on its own port
  (`a_realistic_rtp_packet_is_rejected_on_every_decapsulating_port` in
  [`src/capture/tunnel/udp.rs`](../../src/capture/tunnel/udp.rs)).

When the choice is between missing a tunnel and fabricating a flow, sipnab
misses the tunnel. A miss stays visible. A fabrication does not.

## Link types are a closed set

- The parser dispatches on a closed set of link types rather than on the raw number.
- The `--cores` shard key dispatches on the same one.
- Adding a link type is a compile error in both until each has an arm.
  So the two walks cannot come to know different sets.

## Where the EtherType values come from

The **IEEE Registration Authority** assigns EtherTypes, not IANA.
[RFC 9542](https://www.rfc-editor.org/rfc/rfc9542.html) states it plainly:

<!-- vale off -->
> Neither EtherTypes nor LSAPs are assigned by IANA; they are assigned by the
> IEEE Registration Authority.
<!-- vale on -->

The EtherType values on the operator page come from:

- the IEEE RA public
  listing at <https://standards-oui.ieee.org/ethertype/eth.txt>, retrieved
  2026-08-04,
- cross-checked against IANA's *informational* mirror at
  <https://www.iana.org/assignments/ieee-802-numbers/ieee-802-numbers.xhtml>.
  That mirror's own header reads *"Not assigned by IANA."*

This is the one place the project's "when in doubt, use the RFC" rule does not
resolve on its own.

- For EtherTypes the RFC hands the question to a different standards body.
- Use the IEEE RA listing for the *value*.
- Use the current RFC for the *semantics*.

### No registry lists `0x9100`

`0x9100` is absent from the IEEE RA listing.

- It has no assignee and no protocol text. Every neighbor has both.
- No standards body ever registered it. It is legacy vendor usage, still common on older carrier gear.
- Supporting it concedes to deployed equipment rather than to any specification.
- Do not "correct" it away after checking a registry and finding nothing.

### Two errors in the IEEE listing

Registries are no more infallible than RFCs, and both of these would mislead
someone implementing from the listing alone.

- **`0x8848` carries the wrong protocol text.**
  - The listing gives it
    `"8847: MPLS (multiprotocol label switching) label stack - unicast"`.
  - That is the `0x8847` entry duplicated, wrong identifier and wrong cast.
  - [RFC 5332](https://www.rfc-editor.org/rfc/rfc5332.html) assigns `0x8848` to
    MPLS with an **upstream-assigned** label.
- **`0x894F` cites a superseded draft**, `draft-ietf-sfc-nsh-18`.
  - That draft became
    [RFC 8300](https://www.rfc-editor.org/rfc/rfc8300.html) in January 2018.
  - That one is *stale rather than wrong*. The draft and the RFC define the same header.
  - The two cases do not belong in the same bucket.

### MACsec bit positions

The SecTAG's `E` and `C` bits distinguish confidentiality from integrity.
Treating all of `0x88E5` as opaque would write off recoverable calls, so
sipnab reads them.

IEEE 802.1AE's own Annex C conformance vectors settled those bit positions.
Figure 9-4 of the 2018 standard is defective.
[IEEE Std 802.1AE-2018/Cor 1-2020](https://1.ieee802.org/security/802-1ae-2018-cor1)
replaces it with the 2006 edition's figure, because the 2018 edition
inadvertently used a figure from an early draft.

## Why L2TPv3 over UDP is not decoded

[RFC 3931 section 4.1](https://www.rfc-editor.org/rfc/rfc3931.html#section-4.1) says:

<!-- vale off -->
> The Session ID alone provides the necessary context for all further packet
> processing, including the presence, size, and value of the Cookie.
<!-- vale on -->

- The cookie runs to 0, 4 or 8 octets.
- Only the control channel carries that length, along with the pseudowire type.
- Guessing between those is how a decapsulator invents a flow.

## How the generated filter reaches encapsulated SIP

The generated live-capture filter adds an encapsulated arm to the plain
`portrange`. The arm asks "does this frame carry an encapsulation?" through
libpcap's `ether proto`. That resolves to the right byte offset for whatever
link type the filter compiles against:

- offset 12 on Ethernet,
- 14 on Linux cooked v1,
- 0 on Linux cooked v2,
- a constant false on raw IP and the two loopback link types, which carry no protocol field at all.

The offsets come from measuring a capture of each type with `tcpdump -d`.

Asking the same question with a fixed `ether[12:2]` is the trap this avoids.

- That offset holds the EtherType on Ethernet.
- It holds part of the link-layer address on a cooked capture.
- So an arm written that way compiles, runs and misses almost everything
  there. When
  that shape ran on 2026-08-04 (sipnab 0.5.80), it caught 1 of 11
  encapsulated SIP frames on cooked v1 and cooked v2, against 11 of 11 on
  Ethernet.
- Cooked is what Linux gives you when you name no interface.
  So that shape would have left the default invocation blind.

The IPv4-options limit comes from BPF itself.

- A BPF byte offset has to be a constant.
- So the arm cannot multiply the IHL nibble into the port offset the way libpcap's own
  `portrange` does.

One filter string serving three link types has to carry all three sets of
inner offsets.

- BPF offers no way to ask which link type it compiled against.
- Seven offsets get probed on every link type. Four of them belong to
  a different link header.

Those four can fire only when both of these hold:

- the frame already carries one of the six encapsulating protocols,
- its bytes at the wrong offset spell a complete IPv4-or-IPv6 header with a signaling port.

So the worst case is a stray tagged packet reaching userspace, where the
parser rejects it. Ordinary traffic never reaches those probes, because the
outer `ether proto` test is exact.

## The tests behind each decoder

An end-to-end test backs every "decoded" row for a tunnel, in
[`tests/tunnel_integration_test.rs`](../../tests/tunnel_integration_test.rs).

- Each test carries a real INVITE through `parse_packet` into the SIP parser.
- It asserts the method and Call-ID.
- MPLS, MPLS-in-IP, NSH, PBB, MACsec (integrity-only), VXLAN, GTP-U, GRE-TEB and
  AH each have one.
- PPPoE and the loopback link types have their own suites.

GENEVE, Teredo and L2TP rely on unit tests over crafted frames rather than an
end-to-end INVITE. That is a weaker proof.

No measurement here comes from a live NIC.

## Why sipnab counts undecodable frames

sipnab used to answer a question it had not understood. Given a capture whose
frames it could not decode, it reported:

```text
sipnab: 49 packets captured, 0 SIP messages, 0 RTP packets across 0 streams
No SIP traffic found. Check that the capture contains SIP packets (typically UDP port 5060-5061).
```

That output was identical in two cases:

- sipnab had read every frame and found no SIP,
- or sipnab had failed to read a single frame of a capture full of INVITEs.

Two such captures were in this repository's own test corpus. A missed
encapsulation is now counted and named, with the number that identifies it.

## STUN attributes sipnab does not read

`MESSAGE-INTEGRITY` and `MESSAGE-INTEGRITY-SHA256` decide whether a message is
**authentic**.

- A passive observer has no credentials to check them with.
- Reading them and reporting anything about them would be claiming a verification
  that did not happen.

sipnab reads `USERNAME`, `REALM` and `NONCE` for what they say, never as
evidence that authentication succeeded.
