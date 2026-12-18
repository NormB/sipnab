# SIP request methods

Every method in the IANA registry, the RFC section that defines it, and which
dialog state machine sipnab runs it through.

**Source.** <https://www.iana.org/assignments/sip-parameters/sip-parameters-6.csv>
— the IANA *Methods* registry, retrieved 2026-07-30.

- [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) defines six of these.
- Later RFCs register the rest.
- The response codes in [SIP response codes](sip-response-codes.md) follow the same arrangement.

`SipMethod` in [`src/sip/method.rs`](../src/sip/method.rs) names all fourteen.
`covers_the_iana_methods_registry` holds it to this list.

- A method outside the registry parses as `Custom`. It takes the generic dialog handler.
  - That is right for a private extension.
  - It is wrong for a registered method that nobody noticed.

## Dialog state machines

sipnab dispatches on the method that opened the dialog. It corrects this for the four
methods that cannot open one.

- `ACK`, `BYE`, `CANCEL` and `PRACK` each presuppose an INVITE:
  - [RFC 3261 section 13.2.2.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-13.2.2.4)
  - [RFC 3261 section 15.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-15.1)
  - [RFC 3261 section 9.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.1)
  - [RFC 3262 section 4](https://www.rfc-editor.org/rfc/rfc3262.html#section-4)
- A capture that opens on one of them is an INVITE dialog seen from its middle.
  It runs through the INVITE machine.
- Two more methods get their own machine.
- The rest share a generic one.

Which machine handles a message is one question. Which *transaction* the
message belongs to is another.

- A response answers the transaction that its `CSeq` method names
  ([RFC 3261 section 8.1.1.5](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.5)).
- So a `200 OK` in an INVITE dialog means the callee picked up only when that
  `CSeq` says `INVITE`.
- The same code answering a `CANCEL` means the cancellation arrived, and nothing more.

Every dialog opens in `Trying`, except a dialog that a `SUBSCRIBE` opens, which
opens in `Pending`. From there each machine reaches only its own states. A state
that no machine reaches is a state that no filter can select:

| Machine | Methods | States it reaches |
|---|---|---|
| INVITE | `INVITE`, `ACK`, `BYE`, `CANCEL`, `PRACK` | `Ringing`, `InCall`, `Transferring`, `Completed`, `Canceled`, `Redirected`, `Failed` |
| REGISTER | `REGISTER` | `Registered`, `Expired`, `Redirected`, `Failed` |
| SUBSCRIBE | `SUBSCRIBE` | `Pending`, `Active`, `Terminated`, `Redirected` |
| generic | the other seven | `Completed`, `Redirected`, `Failed` |

- `Expired` is a de-registration: a 2xx to a `REGISTER` whose `Contact` granted
  zero seconds. A view that shows the state at a time, such as the TUI call list,
  also shows a registration as `Expired` once the expiry the registrar granted has passed.
- `Redirected` is a 3xx. Every machine can draw it.
- `Canceled` means the cancel took effect: the callee's 487 came back, or no final response followed the `CANCEL` within 32 s.
  - A `CANCEL` alone changes nothing; the call keeps its label until then
    ([RFC 3261 section 9.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.1)).
  - A 2xx, 486 or 302 that crossed the `CANCEL` decides the call: `InCall`, `Failed` or `Redirected`.
  - One captured after the 2xx, 486 or 302 changes nothing
    ([RFC 3261 section 9.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.2)).
  - The 32 s run on the capture clock: they show once a later message of the call arrives, or in a view that shows the state at a time, such as the TUI call list.
- A `BYE` makes a call `Completed` only after the callee answered it.
  - A caller's `BYE` while it rings leaves it `Ringing`; the callee's 487 then makes it `Canceled`
    ([RFC 3261 section 15.1.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-15.1.2)).
- A re-INVITE's answer changes the session, not the call's state.

<!-- vale off -->

<!-- The Description column quotes the RFC that defines each method. Normative
     text is not ours to reword for a house style guide. -->

| Method | Machine | Defined in | Description |
|---|---|---|---|
| `ACK` | INVITE | [RFC 3261 section 17.1.1.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.1.3) | This section specifies the construction of ACK requests sent within the client transaction. A UAC core that generates an ACK for 2xx MUST instead follow the rules described in Section 13. |
| `BYE` | INVITE | [RFC 3261 section 15.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-15.1) | A BYE request is constructed as would any other request within a dialog, as described in Section 12. Once the BYE is constructed, the UAC core creates a new non-INVITE client transaction, and passes it the BYE request. |
| `CANCEL` | INVITE | [RFC 3261 section 9](https://www.rfc-editor.org/rfc/rfc3261.html#section-9) | The previous section has discussed general UA behavior for generating requests and processing responses for requests of all methods. In this section, we discuss a general purpose method, called CANCEL. |
| `INFO` | generic | [RFC 6086 section 4](https://www.rfc-editor.org/rfc/rfc6086.html#section-4) | The INFO method provides a mechanism for transporting application level information that can further enhance a SIP application. Section 8 gives more details on the types of applications for which the use of INFO is appropriate. |
| `INVITE` | INVITE | [RFC 3261 section 13](https://www.rfc-editor.org/rfc/rfc3261.html#section-13) | When a user agent client desires to initiate a session (for example, audio, video, or a game), it formulates an INVITE request. The INVITE request asks a server to establish a session. |
| `MESSAGE` | generic | [RFC 3428 section 3](https://www.rfc-editor.org/rfc/rfc3428.html#section-3) | When one user wishes to send an instant message to another, the sender formulates and issues a SIP request using the new MESSAGE method defined by this document. |
| `NOTIFY` | generic | [RFC 6665 section 3.2](https://www.rfc-editor.org/rfc/rfc6665.html#section-3.2) | NOTIFY requests are sent to inform subscribers of changes in state to which the subscriber has a subscription. Subscriptions are created using the SUBSCRIBE method. |
| `OPTIONS` | generic | [RFC 3261 section 11](https://www.rfc-editor.org/rfc/rfc3261.html#section-11) | The SIP method OPTIONS allows a UA to query another UA or a proxy server as to its capabilities. This allows a client to discover information about the supported methods, content types, extensions, codecs, etc. |
| `PRACK` | INVITE | [RFC 3262 section 6](https://www.rfc-editor.org/rfc/rfc3262.html#section-6) | This specification defines a new SIP method, PRACK. The semantics of this method are described above. |
| `PUBLISH` | generic | [RFC 3903 section 3](https://www.rfc-editor.org/rfc/rfc3903.html#section-3) | This document defines a new SIP method, PUBLISH, for publishing event state. PUBLISH is similar to REGISTER in that it allows a user to create, modify, and remove state in another entity which manages this state on behalf of the user. |
| `REFER` | generic | [RFC 3515 section 2](https://www.rfc-editor.org/rfc/rfc3515.html#section-2) | REFER is a SIP method as defined by RFC 3261 [1]. The REFER method indicates that the recipient (identified by the Request-URI) should contact a third party using the contact information provided in the request. |
| `REGISTER` | REGISTER | [RFC 3261 section 10](https://www.rfc-editor.org/rfc/rfc3261.html#section-10) | SIP offers a discovery capability. If a user wants to initiate a session with another user, SIP must discover the current host(s) at which the destination user is reachable. |
| `SUBSCRIBE` | SUBSCRIBE | [RFC 6665 section 3.1](https://www.rfc-editor.org/rfc/rfc6665.html#section-3.1) | The SUBSCRIBE method is used to request current state and state updates from a remote node. SUBSCRIBE requests are target refresh requests, as that term is defined in [RFC3261]. |
| `UPDATE` | generic | [RFC 3311 section 3](https://www.rfc-editor.org/rfc/rfc3311.html#section-3) | Operation of this extension is straightforward. The caller begins with an INVITE transaction, which proceeds normally. |

<!-- vale on -->

Registry references beyond the defining RFC, where a later document updates the
method: `INVITE` [RFC3261][[RFC 6026](https://www.rfc-editor.org/rfc/rfc6026.html)].
