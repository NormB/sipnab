# SIP header fields

Every header field in the IANA registry, its compact form where one exists, and
the RFC that defines it.

**Source.** <https://www.iana.org/assignments/sip-parameters/sip-parameters-2.csv>
— the IANA *Header Fields* registry, retrieved 2026-07-30, 134 fields.

- The arrangement is the same as in [SIP request methods](sip-methods.md) and
  [SIP response codes](sip-response-codes.md).
- [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) defines 47.
- Later RFCs register the rest.

## Compact forms

Nineteen fields have a single-letter alias.
[RFC 3261 section 7.3.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.3) makes them exactly
equivalent to the long form.

- A parser that misses one misreads the message.
- An attacker who knows which ones a tool ignores can hide a header in plain sight.

`COMPACT_HEADERS` in [`src/sip/parser.rs`](../src/sip/parser.rs) carries
all nineteen. `compact_headers_match_the_iana_registry` holds it to this
table.

| Compact | Header field | Defined in |
|---|---|---|
| `a` | Accept-Contact | [RFC 3841](https://www.rfc-editor.org/rfc/rfc3841.html) |
| `b` | Referred-By | [RFC 3892](https://www.rfc-editor.org/rfc/rfc3892.html) |
| `c` | Content-Type | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `d` | Request-Disposition | [RFC 3841](https://www.rfc-editor.org/rfc/rfc3841.html) |
| `e` | Content-Encoding | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `f` | From | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `i` | Call-ID | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `j` | Reject-Contact | [RFC 3841](https://www.rfc-editor.org/rfc/rfc3841.html) |
| `k` | Supported | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `l` | Content-Length | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `m` | Contact | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `o` | Event | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html), [RFC 6446](https://www.rfc-editor.org/rfc/rfc6446.html) |
| `r` | Refer-To | [RFC 3515](https://www.rfc-editor.org/rfc/rfc3515.html) |
| `s` | Subject | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `t` | To | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |
| `u` | Allow-Events | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html) |
| `v` | Via | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 7118](https://www.rfc-editor.org/rfc/rfc7118.html) |
| `x` | Session-Expires | [RFC 4028](https://www.rfc-editor.org/rfc/rfc4028.html) |
| `y` | Identity | [RFC 8224](https://www.rfc-editor.org/rfc/rfc8224.html) |

## All header fields

The Description column quotes [RFC 3261 section 20](https://www.rfc-editor.org/rfc/rfc3261.html#section-20) for the fields it defines.

- A field registered by a later RFC carries its reference without a description.
- The reason is that no single section defines them all. Follow the link.

<!-- vale off -->

<!-- Descriptions quote normative text. -->

| Header field | Compact | Defined in | Description |
|---|---|---|---|
| Accept |  | [RFC 3261 section 20.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.1) | The Accept header field follows the syntax defined in [H14.1]. |
| Accept-Contact | `a` | [RFC 3841](https://www.rfc-editor.org/rfc/rfc3841.html) |  |
| Accept-Encoding |  | [RFC 3261 section 20.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.2) | The Accept-Encoding header field is similar to Accept, but restricts the content-codings [H3.5] that are acceptable in the response. |
| Accept-Language |  | [RFC 3261 section 20.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.3) | The Accept-Language header field is used in requests to indicate the preferred languages for reason phrases, session descriptions, or status responses carried as message bodies in the response. |
| Accept-Resource-Priority |  | [RFC 4412](https://www.rfc-editor.org/rfc/rfc4412.html) |  |
| Additional-Identity |  | [3GPP TS 24.229 v16.7.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Alert-Info |  | [RFC 3261 section 20.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.4) | When present in an INVITE request, the Alert-Info header field specifies an alternative ring tone to the UAS. |
| AlertMsg-Error |  | [RFC 8876](https://www.rfc-editor.org/rfc/rfc8876.html) |  |
| Allow |  | [RFC 3261 section 20.5](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.5) | The Allow header field lists the set of methods supported by the UA generating the message. |
| Allow-Events | `u` | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html) |  |
| Answer-Mode |  | [RFC 5373](https://www.rfc-editor.org/rfc/rfc5373.html) |  |
| Attestation-Info |  | [3GPP TS 24.229 v15.11.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Authentication-Info |  | [RFC 3261 section 20.6](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.6) | The Authentication-Info header field provides for mutual authentication with HTTP Digest. |
| Authorization |  | [RFC 3261 section 20.7](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.7) | The Authorization header field contains authentication credentials of a UA. |
| Call-ID | `i` | [RFC 3261 section 20.8](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.8) | The Call-ID header field uniquely identifies a particular invitation or all registrations of a particular client. |
| Call-Info |  | [RFC 3261 section 20.9](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.9) | The Call-Info header field provides additional information about the caller or callee, depending on whether it is found in a request or response. |
| Cellular-Network-Info |  | [3GPP TS 24.229 v13.9.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Contact | `m` | [RFC 3261 section 20.10](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.10) | A Contact header field value provides a URI whose meaning depends on the type of request or response it is in. |
| Content-Disposition |  | [RFC 3261 section 20.11](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.11) | The Content-Disposition header field describes how the message body or, for multipart messages, a message body part is to be interpreted by the UAC or UAS. |
| Content-Encoding | `e` | [RFC 3261 section 20.12](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.12) | The Content-Encoding header field is used as a modifier to the "media-type". |
| Content-ID |  | [RFC 8262](https://www.rfc-editor.org/rfc/rfc8262.html) |  |
| Content-Language |  | [RFC 3261 section 20.13](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.13) | See [H14.12]. |
| Content-Length | `l` | [RFC 3261 section 20.14](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.14) | The Content-Length header field indicates the size of the message- body, in decimal number of octets, sent to the recipient. |
| Content-Type | `c` | [RFC 3261 section 20.15](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.15) | The Content-Type header field indicates the media type of the message-body sent to the recipient. |
| CSeq |  | [RFC 3261 section 20.16](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.16) | A CSeq header field in a request contains a single decimal sequence number and the request method. |
| Date |  | [RFC 3261 section 20.17](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.17) | The Date header field contains the date and time. |
| DC-Info |  | [3GPP TS 24.229 v19.4.1](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Encryption (Deprecated) |  | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |  |
| Error-Info |  | [RFC 3261 section 20.18](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.18) | The Error-Info header field provides a pointer to additional information about the error status response. |
| Event | `o` | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html), [RFC 6446](https://www.rfc-editor.org/rfc/rfc6446.html) |  |
| Expires |  | [RFC 3261 section 20.19](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.19) | The Expires header field gives the relative time after which the message (or content) expires. |
| Feature-Caps |  | [RFC 6809](https://www.rfc-editor.org/rfc/rfc6809.html) |  |
| Flow-Timer |  | [RFC 5626](https://www.rfc-editor.org/rfc/rfc5626.html) |  |
| From | `f` | [RFC 3261 section 20.20](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.20) | The From header field indicates the initiator of the request. |
| Geolocation |  | [RFC 6442](https://www.rfc-editor.org/rfc/rfc6442.html) |  |
| Geolocation-Error |  | [RFC 6442](https://www.rfc-editor.org/rfc/rfc6442.html) |  |
| Geolocation-Routing |  | [RFC 6442](https://www.rfc-editor.org/rfc/rfc6442.html) |  |
| Hide (Deprecated) |  | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |  |
| History-Info |  | [RFC 7044](https://www.rfc-editor.org/rfc/rfc7044.html) |  |
| Identity | `y` | [RFC 8224](https://www.rfc-editor.org/rfc/rfc8224.html) |  |
| Identity-Info (deprecated by [RFC8224]) |  | [RFC 8224](https://www.rfc-editor.org/rfc/rfc8224.html) |  |
| In-Reply-To |  | [RFC 3261 section 20.21](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.21) | The In-Reply-To header field enumerates the Call-IDs that this call references or returns. |
| Info-Package |  | [RFC 6086](https://www.rfc-editor.org/rfc/rfc6086.html) |  |
| Join |  | [RFC 3911](https://www.rfc-editor.org/rfc/rfc3911.html) |  |
| Max-Breadth |  | [RFC 5393](https://www.rfc-editor.org/rfc/rfc5393.html) |  |
| Max-Forwards |  | [RFC 3261 section 20.22](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.22) | The Max-Forwards header field must be used with any SIP method to limit the number of proxies or gateways that can forward the request to the next downstream server. |
| MIME-Version |  | [RFC 3261 section 20.24](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.24) | See [H19.4.1]. |
| Min-Expires |  | [RFC 3261 section 20.23](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.23) | The Min-Expires header field conveys the minimum refresh interval supported for soft-state elements managed by that server. |
| Min-SE |  | [RFC 4028](https://www.rfc-editor.org/rfc/rfc4028.html) |  |
| Organization |  | [RFC 3261 section 20.25](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.25) | The Organization header field conveys the name of the organization to which the SIP element issuing the request or response belongs. |
| Origination-Id |  | [3GPP TS 24.229 v15.11.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| P-Access-Network-Info |  | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) |  |
| P-Answer-State |  | [RFC 4964](https://www.rfc-editor.org/rfc/rfc4964.html) |  |
| P-Asserted-Identity |  | [RFC 3325](https://www.rfc-editor.org/rfc/rfc3325.html) |  |
| P-Asserted-Service |  | [RFC 6050](https://www.rfc-editor.org/rfc/rfc6050.html) |  |
| P-Associated-URI |  | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) |  |
| P-Called-Party-ID |  | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) |  |
| P-Charge-Info |  | [RFC 8496](https://www.rfc-editor.org/rfc/rfc8496.html) |  |
| P-Charging-Function-Addresses |  | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) |  |
| P-Charging-Vector |  | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) |  |
| P-DCS-Billing-Info |  | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) |  |
| P-DCS-LAES |  | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) |  |
| P-DCS-OSPS |  | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) |  |
| P-DCS-Redirect |  | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) |  |
| P-DCS-Trace-Party-ID |  | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) |  |
| P-Early-Media |  | [RFC 5009](https://www.rfc-editor.org/rfc/rfc5009.html) |  |
| P-Media-Authorization |  | [RFC 3313](https://www.rfc-editor.org/rfc/rfc3313.html) |  |
| P-Preferred-Identity |  | [RFC 3325](https://www.rfc-editor.org/rfc/rfc3325.html) |  |
| P-Preferred-Service |  | [RFC 6050](https://www.rfc-editor.org/rfc/rfc6050.html) |  |
| P-Private-Network-Indication |  | [RFC 7316](https://www.rfc-editor.org/rfc/rfc7316.html) |  |
| P-Profile-Key |  | [RFC 5002](https://www.rfc-editor.org/rfc/rfc5002.html) |  |
| P-Refused-URI-List |  | [RFC 5318](https://www.rfc-editor.org/rfc/rfc5318.html) |  |
| P-Served-User |  | [RFC 5502](https://www.rfc-editor.org/rfc/rfc5502.html), [RFC 8498](https://www.rfc-editor.org/rfc/rfc8498.html) |  |
| P-User-Database |  | [RFC 4457](https://www.rfc-editor.org/rfc/rfc4457.html) |  |
| P-Visited-Network-ID |  | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) |  |
| Path |  | [RFC 3327](https://www.rfc-editor.org/rfc/rfc3327.html) |  |
| Permission-Missing |  | [RFC 5360](https://www.rfc-editor.org/rfc/rfc5360.html) |  |
| Policy-Contact |  | [RFC 6794](https://www.rfc-editor.org/rfc/rfc6794.html) |  |
| Policy-ID |  | [RFC 6794](https://www.rfc-editor.org/rfc/rfc6794.html) |  |
| Priority |  | [RFC 3261 section 20.26](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.26) | The Priority header field indicates the urgency of the request as perceived by the client. |
| Priority-Share |  | [3GPP TS 24.229 v13.16.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Priority-Verstat |  | [3GPP TS 24.229](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Priv-Answer-Mode |  | [RFC 5373](https://www.rfc-editor.org/rfc/rfc5373.html) |  |
| Privacy |  | [RFC 3323](https://www.rfc-editor.org/rfc/rfc3323.html) |  |
| Proxy-Authenticate |  | [RFC 3261 section 20.27](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.27) | A Proxy-Authenticate header field value contains an authentication challenge. |
| Proxy-Authorization |  | [RFC 3261 section 20.28](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.28) | The Proxy-Authorization header field allows the client to identify itself (or its user) to a proxy that requires authentication. |
| Proxy-Require |  | [RFC 3261 section 20.29](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.29) | The Proxy-Require header field is used to indicate proxy-sensitive features that must be supported by the proxy. |
| RAck |  | [RFC 3262](https://www.rfc-editor.org/rfc/rfc3262.html) |  |
| Reason |  | [RFC 3326](https://www.rfc-editor.org/rfc/rfc3326.html) |  |
| Reason-Phrase |  | [RFC 6873](https://www.rfc-editor.org/rfc/rfc6873.html) |  |
| Record-Route |  | [RFC 3261 section 20.30](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.30) | The Record-Route header field is inserted by proxies in a request to force future requests in the dialog to be routed through the proxy. |
| Recv-Info |  | [RFC 6086](https://www.rfc-editor.org/rfc/rfc6086.html) |  |
| Refer-Events-At |  | [RFC 7614](https://www.rfc-editor.org/rfc/rfc7614.html) |  |
| Refer-Sub |  | [RFC 4488](https://www.rfc-editor.org/rfc/rfc4488.html) |  |
| Refer-To | `r` | [RFC 3515](https://www.rfc-editor.org/rfc/rfc3515.html) |  |
| Referred-By | `b` | [RFC 3892](https://www.rfc-editor.org/rfc/rfc3892.html) |  |
| Reject-Contact | `j` | [RFC 3841](https://www.rfc-editor.org/rfc/rfc3841.html) |  |
| Relayed-Charge |  | [3GPP TS 24.229 v12.14.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Replaces |  | [RFC 3891](https://www.rfc-editor.org/rfc/rfc3891.html) |  |
| Reply-To |  | [RFC 3261 section 20.31](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.31) | The Reply-To header field contains a logical return URI that may be different from the From header field. |
| Request-Disposition | `d` | [RFC 3841](https://www.rfc-editor.org/rfc/rfc3841.html) |  |
| Require |  | [RFC 3261 section 20.32](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.32) | The Require header field is used by UACs to tell UASs about options that the UAC expects the UAS to support in order to process the request. |
| Resource-Priority |  | [RFC 4412](https://www.rfc-editor.org/rfc/rfc4412.html) |  |
| Resource-Share |  | [3GPP TS 24.229 v13.7.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Response-Key (Deprecated) |  | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) |  |
| Response-Source |  | [3GPP TS 24.229 v15.11.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Restoration-Info |  | [3GPP TS 24.229 v12.14.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Retry-After |  | [RFC 3261 section 20.33](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.33) | The Retry-After header field can be used with a 500 (Server Internal Error) or 503 (Service Unavailable) response to indicate how long the service is expected to be unavailable to the requesting client and with a 404 (Not Found), 413 (Request Entity Too Large), 480 (Temporarily Unavailable), 486 (Busy Here), 600 (Busy), or 603 (Decline) response to indicate when the called party anticipates being available again. |
| Route |  | [RFC 3261 section 20.34](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.34) | The Route header field is used to force routing for a request through the listed set of proxies. |
| RSeq |  | [RFC 3262](https://www.rfc-editor.org/rfc/rfc3262.html) |  |
| Security-Client |  | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) |  |
| Security-Server |  | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) |  |
| Security-Verify |  | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) |  |
| Server |  | [RFC 3261 section 20.35](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.35) | The Server header field contains information about the software used by the UAS to handle the request. |
| Service-Interact-Info |  | [3GPP TS 24.229 v13.18.0](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1055) |  |
| Service-Route |  | [RFC 3608](https://www.rfc-editor.org/rfc/rfc3608.html) |  |
| Session-Expires | `x` | [RFC 4028](https://www.rfc-editor.org/rfc/rfc4028.html) |  |
| Session-ID |  | [RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html) |  |
| SIP-ETag |  | [RFC 3903](https://www.rfc-editor.org/rfc/rfc3903.html) |  |
| SIP-If-Match |  | [RFC 3903](https://www.rfc-editor.org/rfc/rfc3903.html) |  |
| Subject | `s` | [RFC 3261 section 20.36](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.36) | The Subject header field provides a summary or indicates the nature of the call, allowing call filtering without having to parse the session description. |
| Subscription-State |  | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html) |  |
| Supported | `k` | [RFC 3261 section 20.37](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.37) | The Supported header field enumerates all the extensions supported by the UAC or UAS. |
| Suppress-If-Match |  | [RFC 5839](https://www.rfc-editor.org/rfc/rfc5839.html) |  |
| Target-Dialog |  | [RFC 4538](https://www.rfc-editor.org/rfc/rfc4538.html) |  |
| Timestamp |  | [RFC 3261 section 20.38](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.38) | The Timestamp header field describes when the UAC sent the request to the UAS. |
| To | `t` | [RFC 3261 section 20.39](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.39) | The To header field specifies the logical recipient of the request. |
| Trigger-Consent |  | [RFC 5360](https://www.rfc-editor.org/rfc/rfc5360.html) |  |
| Unsupported |  | [RFC 3261 section 20.40](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.40) | The Unsupported header field lists the features not supported by the UAS. |
| User-Agent |  | [RFC 3261 section 20.41](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.41) | The User-Agent header field contains information about the UAC originating the request. |
| User-to-User |  | [RFC 7433](https://www.rfc-editor.org/rfc/rfc7433.html) |  |
| Via | `v` | [RFC 3261 section 20.42](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.42), [RFC 7118](https://www.rfc-editor.org/rfc/rfc7118.html) | The Via header field indicates the path taken by the request so far and indicates the path that should be followed in routing responses. |
| Warning |  | [RFC 3261 section 20.43](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.43) | The Warning header field is used to carry additional information about the status of a response. |
| WWW-Authenticate |  | [RFC 3261 section 20.44](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.44) | A WWW-Authenticate header field value contains an authentication challenge. |

<!-- vale on -->
