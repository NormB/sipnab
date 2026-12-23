# SIP parameters

This page lists every SIP URI parameter, header-field parameter and option tag in the IANA
registry. For each entry it gives:

- the RFC that defines it,
- whether sipnab parses it today.

This page comes from the IANA registries directly.
[sip-response-codes.md](sip-response-codes.md) and [sip-methods.md](sip-methods.md)
come from them the same way.
So the tables move when IANA does, not when someone remembers.

## What sipnab parses

**Eight parameters, deliberately stated conservatively:**

- `branch` (top `Via`)
- `tag` (`From`/`To`)
- `expires` (`Contact` parameter, falling back to the `Expires` header)
- `cause` and `text` (`Reason`), reported as `termination.cause_code` and
  `cause_text`
- `icid-value` and `related-icid` (`P-Charging-Vector`), used to find the
  other leg of a call and never shown
- `remote` (`Session-ID`), used to find the other leg of a call

The `expires` parameter on `Subscription-State` is a different registration.
sipnab does not read it.

- A `NOTIFY` contributes its `Subscription-State` **value token**: `active`, `pending`, `terminated`.
- The parameters after the `;` go unread.

An earlier draft of this page computed the column by grepping the source for
each parameter name. That reported 41 of 204.

- That number was wrong and flattering.
  - `m`, `code`, `alg` and `count` all appear in unrelated code.
  - A substring match is not evidence of parsing.
- The list below names only what traces to an actual extraction site.
  So it understates rather than overstates.

sipnab carries everything else in these tables **verbatim**.

- sipnab preserves the full header.
- So an unparsed parameter is visible in `get_message`, the TUI
  detail pane and any export.
- Unparsed means "not given a named accessor or a filter field". It does not mean "discarded".

## SIP/SIPS URI parameters (35)

Parameters after a `;` in a SIP URI, e.g. `sip:alice@example.com;transport=tcp`.

<!-- vale off -->

| Parameter | Predefined values | Defined by | sipnab parses |
|---|---|---|---|
| `aai` | No | [RFC 5552](https://www.rfc-editor.org/rfc/rfc5552.html) | — |
| `bnc` | No | [RFC 6140](https://www.rfc-editor.org/rfc/rfc6140.html) | — |
| `cause` | Yes | [RFC 4458](https://www.rfc-editor.org/rfc/rfc4458.html), [RFC 8119](https://www.rfc-editor.org/rfc/rfc8119.html) | — |
| `ccxml` | No | [RFC 5552](https://www.rfc-editor.org/rfc/rfc5552.html) | — |
| `comp` | Yes | [RFC 3486](https://www.rfc-editor.org/rfc/rfc3486.html) | — |
| `content-type` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |
| `delay` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |
| `duration` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |
| `extension` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |
| `gr` | No | [RFC 5627](https://www.rfc-editor.org/rfc/rfc5627.html) | — |
| `iotl` | Yes | [RFC 7549](https://www.rfc-editor.org/rfc/rfc7549.html) | — |
| `locale` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |
| `lr` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `m` | Yes | [RFC 6910](https://www.rfc-editor.org/rfc/rfc6910.html) | — |
| `maddr` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `maxage` | No | [RFC 5552](https://www.rfc-editor.org/rfc/rfc5552.html) | — |
| `maxstale` | No | [RFC 5552](https://www.rfc-editor.org/rfc/rfc5552.html) | — |
| `method` | "get" / "post" | [RFC 5552](https://www.rfc-editor.org/rfc/rfc5552.html) | — |
| `method` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `ob` | No | [RFC 5626](https://www.rfc-editor.org/rfc/rfc5626.html) | — |
| `param[n]` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |
| `play` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |
| `pn-param` | No | [RFC 8599](https://www.rfc-editor.org/rfc/rfc8599.html) | — |
| `pn-prid` | No | [RFC 8599](https://www.rfc-editor.org/rfc/rfc8599.html) | — |
| `pn-provider` | No | [RFC 8599](https://www.rfc-editor.org/rfc/rfc8599.html) | — |
| `pn-purr` | No | [RFC 8599](https://www.rfc-editor.org/rfc/rfc8599.html) | — |
| `postbody` | No | [RFC 5552](https://www.rfc-editor.org/rfc/rfc5552.html) | — |
| `repeat` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |
| `sg` | No | [RFC 6140](https://www.rfc-editor.org/rfc/rfc6140.html) | — |
| `sigcomp-id` | No | [RFC 5049](https://www.rfc-editor.org/rfc/rfc5049.html) | — |
| `target` | No | [RFC 4458](https://www.rfc-editor.org/rfc/rfc4458.html) | — |
| `transport` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 7118](https://www.rfc-editor.org/rfc/rfc7118.html) | — |
| `ttl` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `user` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 4967](https://www.rfc-editor.org/rfc/rfc4967.html) | — |
| `voicexml` | No | [RFC 4240](https://www.rfc-editor.org/rfc/rfc4240.html) | — |

<!-- vale on -->

## Header field parameters (201)

Parameters attached to a specific header field.

- The same name can mean different things on different headers.
- That is why the header is part of the registration.

<!-- vale off -->

| Header field | Parameter | Predefined values | Defined by | sipnab parses |
|---|---|---|---|---|
| `Accept` | `q` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Accept-Encoding` | `q` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Accept-Language` | `q` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Alert-Info` | `appearance` | No | [RFC 7463](https://www.rfc-editor.org/rfc/rfc7463.html) | — |
| `AlertMsg-Error` | `code` | no | [RFC 8876](https://www.rfc-editor.org/rfc/rfc8876.html) | — |
| `Answer-Mode` | `require` | No | [RFC 5373](https://www.rfc-editor.org/rfc/rfc5373.html) | — |
| `Authentication-Info` | `cnonce` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authentication-Info` | `nc` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authentication-Info` | `nextnonce` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authentication-Info` | `qop` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authentication-Info` | `rspauth` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `algorithm` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 3310](https://www.rfc-editor.org/rfc/rfc3310.html) | — |
| `Authorization` | `auts` | No | [RFC 3310](https://www.rfc-editor.org/rfc/rfc3310.html) | — |
| `Authorization` | `cnonce` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `nc` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `nonce` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `opaque` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `qop` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `realm` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `response` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `uri` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Authorization` | `username` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Call-Info` | `call-reason` | No | [RFC 9796](https://www.rfc-editor.org/rfc/rfc9796.html) | — |
| `Call-Info` | `integrity` | No | [RFC 9796](https://www.rfc-editor.org/rfc/rfc9796.html) | — |
| `Call-Info` | `m` | Yes | [RFC 6910](https://www.rfc-editor.org/rfc/rfc6910.html) | — |
| `Call-Info` | `purpose` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 5367](https://www.rfc-editor.org/rfc/rfc5367.html), [RFC 6910](https://www.rfc-editor.org/rfc/rfc6910.html), [RFC 6993](https://www.rfc-editor.org/rfc/rfc6993.html), [RFC 7082](https://www.rfc-editor.org/rfc/rfc7082.html), [RFC 7852](https://www.rfc-editor.org/rfc/rfc7852.html), [RFC 8688](https://www.rfc-editor.org/rfc/rfc8688.html), [RFC 9248](https://www.rfc-editor.org/rfc/rfc9248.html), [RFC 9796](https://www.rfc-editor.org/rfc/rfc9796.html) | — |
| `Call-Info` | `verified` | Yes | [RFC 9796](https://www.rfc-editor.org/rfc/rfc9796.html) | — |
| `Contact` | `expires` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | **yes** |
| `Contact` | `mp` | No | [RFC 7044](https://www.rfc-editor.org/rfc/rfc7044.html) | — |
| `Contact` | `np` | No | [RFC 7044](https://www.rfc-editor.org/rfc/rfc7044.html) | — |
| `Contact` | `pub-gruu` | No | [RFC 5627](https://www.rfc-editor.org/rfc/rfc5627.html) | — |
| `Contact` | `q` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Contact` | `rc` | No | [RFC 7044](https://www.rfc-editor.org/rfc/rfc7044.html) | — |
| `Contact` | `reg-id` | No | [RFC 5626](https://www.rfc-editor.org/rfc/rfc5626.html) | — |
| `Contact` | `temp-gruu` | No | [RFC 5627](https://www.rfc-editor.org/rfc/rfc5627.html) | — |
| `Contact` | `temp-gruu-cookie` | No | [RFC 6140](https://www.rfc-editor.org/rfc/rfc6140.html) | — |
| `Content-Disposition` | `handling` | Yes | [RFC 3204](https://www.rfc-editor.org/rfc/rfc3204.html), [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 3459](https://www.rfc-editor.org/rfc/rfc3459.html), [RFC 5621](https://www.rfc-editor.org/rfc/rfc5621.html) | — |
| `Event` | `adaptive-min-rate` | No | [RFC 6446](https://www.rfc-editor.org/rfc/rfc6446.html) | — |
| `Event` | `body` | Yes | [RFC 5989](https://www.rfc-editor.org/rfc/rfc5989.html) | — |
| `Event` | `call-id` | No | [RFC 4235](https://www.rfc-editor.org/rfc/rfc4235.html) | — |
| `Event` | `effective-by` | No | [RFC 6080](https://www.rfc-editor.org/rfc/rfc6080.html) | — |
| `Event` | `from-tag` | No | [RFC 4235](https://www.rfc-editor.org/rfc/rfc4235.html) | — |
| `Event` | `id` | No | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html) | — |
| `Event` | `include-session-description` | No | [RFC 4235](https://www.rfc-editor.org/rfc/rfc4235.html) | — |
| `Event` | `max-rate` | No | [RFC 6446](https://www.rfc-editor.org/rfc/rfc6446.html) | — |
| `Event` | `min-rate` | No | [RFC 6446](https://www.rfc-editor.org/rfc/rfc6446.html) | — |
| `Event` | `model` | No | [RFC 6080](https://www.rfc-editor.org/rfc/rfc6080.html) | — |
| `Event` | `profile-type` | Yes | [RFC 6080](https://www.rfc-editor.org/rfc/rfc6080.html) | — |
| `Event` | `shared` | No | [RFC 7463](https://www.rfc-editor.org/rfc/rfc7463.html) | — |
| `Event` | `to-tag` | No | [RFC 4235](https://www.rfc-editor.org/rfc/rfc4235.html) | — |
| `Event` | `vendor` | No | [RFC 6080](https://www.rfc-editor.org/rfc/rfc6080.html) | — |
| `Event` | `version` | No | [RFC 6080](https://www.rfc-editor.org/rfc/rfc6080.html) | — |
| `Feature-Caps` | `fcap-name` | No | [RFC 6809](https://www.rfc-editor.org/rfc/rfc6809.html) | — |
| `From` | `tag` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | **yes** |
| `Geolocation` | `loc-src` | No | [RFC 8787](https://www.rfc-editor.org/rfc/rfc8787.html) | — |
| `Geolocation-Error` | `code` | Yes | [RFC 6442](https://www.rfc-editor.org/rfc/rfc6442.html) | — |
| `History-Info` | `mp` | No | [RFC 7044](https://www.rfc-editor.org/rfc/rfc7044.html) | — |
| `History-Info` | `np` | No | [RFC 7044](https://www.rfc-editor.org/rfc/rfc7044.html) | — |
| `History-Info` | `rc` | No | [RFC 7044](https://www.rfc-editor.org/rfc/rfc7044.html) | — |
| `P-Access-Network-Info` | `cgi-3gpp` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `ci-3gpp2` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `ci-3gpp2-femto` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `dsl-location` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `dvb-rcs2-node-id` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `eth-location` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `fiber-location` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `gstn-location` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `i-wlan-node-id` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `local-time-zone` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `operator-specific-GI` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `utran-cell-id-3gpp` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Access-Network-Info` | `utran-sai-3gpp` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Function-Addresses` | `ccf` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Function-Addresses` | `ccf-2` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Function-Addresses` | `ecf` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Function-Addresses` | `ecf-2` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Vector` | `icid-generated-at` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Vector` | `icid-value` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | **yes** |
| `P-Charging-Vector` | `orig-ioi` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Vector` | `related-icid` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | **yes** |
| `P-Charging-Vector` | `related-icid-generated-at` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Vector` | `term-ioi` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-Charging-Vector` | `transit-ioi` | No | [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) | — |
| `P-DCS-Billing-Info` | `called` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Billing-Info` | `calling` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Billing-Info` | `charge` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Billing-Info` | `jip` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Billing-Info` | `locroute` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Billing-Info` | `rksgroup` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Billing-Info` | `routing` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-LAES` | `bcid` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-LAES` | `cccid` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-LAES` | `content` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-LAES` | `key (OBSOLETED)` | No | [RFC 3603](https://www.rfc-editor.org/rfc/rfc3603.html), [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Redirect` | `count` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Redirect` | `redirector-uri` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-DCS-Trace-Party-ID` | `timestamp` | No | [RFC 5503](https://www.rfc-editor.org/rfc/rfc5503.html) | — |
| `P-Refused-URI-List` | `members` | No | [RFC 5318](https://www.rfc-editor.org/rfc/rfc5318.html) | — |
| `P-Served-User` | `orig-cdiv` | No | [RFC 8498](https://www.rfc-editor.org/rfc/rfc8498.html) | — |
| `P-Served-User` | `regstate` | Yes | [RFC 5502](https://www.rfc-editor.org/rfc/rfc5502.html) | — |
| `P-Served-User` | `sescase` | Yes | [RFC 5502](https://www.rfc-editor.org/rfc/rfc5502.html) | — |
| `Policy-Contact` | `non-cacheable` | Yes | [RFC 6794](https://www.rfc-editor.org/rfc/rfc6794.html) | — |
| `Priv-Answer-Mode` | `require` | No | [RFC 5373](https://www.rfc-editor.org/rfc/rfc5373.html) | — |
| `Proxy-Authenticate` | `algorithm` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 3310](https://www.rfc-editor.org/rfc/rfc3310.html) | — |
| `Proxy-Authenticate` | `authz_server` | No | [RFC 8898](https://www.rfc-editor.org/rfc/rfc8898.html) | — |
| `Proxy-Authenticate` | `domain` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authenticate` | `error` | No | [RFC 8898](https://www.rfc-editor.org/rfc/rfc8898.html) | — |
| `Proxy-Authenticate` | `nonce` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authenticate` | `opaque` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authenticate` | `qop` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authenticate` | `realm` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authenticate` | `scope` | No | [RFC 8898](https://www.rfc-editor.org/rfc/rfc8898.html) | — |
| `Proxy-Authenticate` | `stale` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `algorithm` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 3310](https://www.rfc-editor.org/rfc/rfc3310.html) | — |
| `Proxy-Authorization` | `auts` | No | [RFC 3310](https://www.rfc-editor.org/rfc/rfc3310.html) | — |
| `Proxy-Authorization` | `cnonce` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `nc` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `nonce` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `opaque` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `qop` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `realm` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `response` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `uri` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Proxy-Authorization` | `username` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Reason` | `cause` | Yes | [RFC 3326](https://www.rfc-editor.org/rfc/rfc3326.html) | **yes** |
| `Reason` | `location` | Yes | [RFC 8606](https://www.rfc-editor.org/rfc/rfc8606.html) | — |
| `Reason` | `ppi` | No | [RFC 9410](https://www.rfc-editor.org/rfc/rfc9410.html) | — |
| `Reason` | `text` | No | [RFC 3326](https://www.rfc-editor.org/rfc/rfc3326.html) | **yes** |
| `Retry-After` | `duration` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Security-Client` | `alg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `d-alg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `d-qop` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `d-ver` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `ealg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `mod` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `port1` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `port2` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `prot` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `q` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Client` | `spi` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `alg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `d-alg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `d-qop` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `d-ver` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `ealg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `mod` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `port1` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `port2` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `prot` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `q` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Server` | `spi` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `alg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `d-alg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `d-qop` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `d-ver` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `ealg` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `mod` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `port1` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `port2` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `prot` | Yes | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `q` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Security-Verify` | `spi` | No | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) | — |
| `Session-ID` | `logme` | No (no values are allowed) | [RFC 8497](https://www.rfc-editor.org/rfc/rfc8497.html) | — |
| `Session-ID` | `remote` | No | [RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html) | **yes** |
| `Subscription-State` | `adaptive-min-rate` | No | [RFC 6446](https://www.rfc-editor.org/rfc/rfc6446.html) | — |
| `Subscription-State` | `expires` | No | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html) | — |
| `Subscription-State` | `max-rate` | No | [RFC 6446](https://www.rfc-editor.org/rfc/rfc6446.html) | — |
| `Subscription-State` | `min-rate` | No | [RFC 6446](https://www.rfc-editor.org/rfc/rfc6446.html) | — |
| `Subscription-State` | `reason` | Yes | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html) | — |
| `Subscription-State` | `retry-after` | No | [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665.html) | — |
| `Target-Dialog` | `local-tag` | No | [RFC 4538](https://www.rfc-editor.org/rfc/rfc4538.html) | — |
| `Target-Dialog` | `remote-tag` | No | [RFC 4538](https://www.rfc-editor.org/rfc/rfc4538.html) | — |
| `To` | `tag` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | **yes** |
| `Trigger-Consent` | `target-uri` | No | [RFC 5360](https://www.rfc-editor.org/rfc/rfc5360.html) | — |
| `User-to-User` | `content` | No | [RFC 7433](https://www.rfc-editor.org/rfc/rfc7433.html) | — |
| `User-to-User` | `encoding` | Yes | [RFC 7433](https://www.rfc-editor.org/rfc/rfc7433.html) | — |
| `User-to-User` | `purpose` | No | [RFC 7433](https://www.rfc-editor.org/rfc/rfc7433.html) | — |
| `Via` | `alias` | No | [RFC 5923](https://www.rfc-editor.org/rfc/rfc5923.html) | — |
| `Via` | `branch` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | **yes** |
| `Via` | `comp` | Yes | [RFC 3486](https://www.rfc-editor.org/rfc/rfc3486.html) | — |
| `Via` | `keep` | No | [RFC 6223](https://www.rfc-editor.org/rfc/rfc6223.html) | — |
| `Via` | `maddr` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `Via` | `oc` | Yes | [RFC 7339](https://www.rfc-editor.org/rfc/rfc7339.html) | — |
| `Via` | `oc-algo` | Yes | [RFC 7339](https://www.rfc-editor.org/rfc/rfc7339.html), [RFC 7415](https://www.rfc-editor.org/rfc/rfc7415.html) | — |
| `Via` | `oc-seq` | Yes | [RFC 7339](https://www.rfc-editor.org/rfc/rfc7339.html) | — |
| `Via` | `oc-validity` | Yes | [RFC 7339](https://www.rfc-editor.org/rfc/rfc7339.html) | — |
| `Via` | `received` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 7118](https://www.rfc-editor.org/rfc/rfc7118.html) | — |
| `Via` | `received-realm` | No | [RFC 8055](https://www.rfc-editor.org/rfc/rfc8055.html) | — |
| `Via` | `rport` | No | [RFC 3581](https://www.rfc-editor.org/rfc/rfc3581.html) | — |
| `Via` | `sigcomp-id` | No | [RFC 5049](https://www.rfc-editor.org/rfc/rfc5049.html) | — |
| `Via` | `ttl` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `WWW-Authenticate` | `algorithm` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html), [RFC 3310](https://www.rfc-editor.org/rfc/rfc3310.html) | — |
| `WWW-Authenticate` | `authz_server` | No | [RFC 8898](https://www.rfc-editor.org/rfc/rfc8898.html) | — |
| `WWW-Authenticate` | `domain` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `WWW-Authenticate` | `error` | No | [RFC 8898](https://www.rfc-editor.org/rfc/rfc8898.html) | — |
| `WWW-Authenticate` | `nonce` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `WWW-Authenticate` | `opaque` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `WWW-Authenticate` | `qop` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `WWW-Authenticate` | `realm` | No | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |
| `WWW-Authenticate` | `scope` | No | [RFC 8898](https://www.rfc-editor.org/rfc/rfc8898.html) | — |
| `WWW-Authenticate` | `stale` | Yes | [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) | — |

<!-- vale on -->

## Option tags (36)

Values for `Require`, `Supported`, `Proxy-Require` and `Unsupported`.

- They negotiate extensions.
- So a `420 Bad Extension` is usually an option tag that one end
  required and the other did not support.
- Compare the two lists.

<!-- vale off -->

| Option tag | Defined by |
|---|---|
| `100rel` | [RFC 3262](https://www.rfc-editor.org/rfc/rfc3262.html) |
| `199` | [RFC 6228](https://www.rfc-editor.org/rfc/rfc6228.html) |
| `answermode` | [RFC 5373](https://www.rfc-editor.org/rfc/rfc5373.html) |
| `early-session` | [RFC 3959](https://www.rfc-editor.org/rfc/rfc3959.html) |
| `eventlist` | [RFC 4662](https://www.rfc-editor.org/rfc/rfc4662.html) |
| `explicitsub` | [RFC 7614](https://www.rfc-editor.org/rfc/rfc7614.html) |
| `from-change` | [RFC 4916](https://www.rfc-editor.org/rfc/rfc4916.html) |
| `geolocation-http` | [RFC 6442](https://www.rfc-editor.org/rfc/rfc6442.html) |
| `geolocation-sip` | [RFC 6442](https://www.rfc-editor.org/rfc/rfc6442.html) |
| `gin` | [RFC 6140](https://www.rfc-editor.org/rfc/rfc6140.html) |
| `gruu` | [RFC 5627](https://www.rfc-editor.org/rfc/rfc5627.html) |
| `histinfo` | [RFC 7044](https://www.rfc-editor.org/rfc/rfc7044.html) |
| `ice` | [RFC 5768](https://www.rfc-editor.org/rfc/rfc5768.html) |
| `join` | [RFC 3911](https://www.rfc-editor.org/rfc/rfc3911.html) |
| `multiple-refer` | [RFC 5368](https://www.rfc-editor.org/rfc/rfc5368.html) |
| `norefersub` | [RFC 4488](https://www.rfc-editor.org/rfc/rfc4488.html) |
| `nosub` | [RFC 7614](https://www.rfc-editor.org/rfc/rfc7614.html) |
| `outbound` | [RFC 5626](https://www.rfc-editor.org/rfc/rfc5626.html) |
| `path` | [RFC 3327](https://www.rfc-editor.org/rfc/rfc3327.html) |
| `policy` | [RFC 6794](https://www.rfc-editor.org/rfc/rfc6794.html) |
| `precondition` | [RFC 3312](https://www.rfc-editor.org/rfc/rfc3312.html) |
| `pref` | [RFC 3840](https://www.rfc-editor.org/rfc/rfc3840.html) |
| `privacy` | [RFC 3323](https://www.rfc-editor.org/rfc/rfc3323.html) |
| `recipient-list-invite` | [RFC 5366](https://www.rfc-editor.org/rfc/rfc5366.html) |
| `recipient-list-message` | [RFC 5365](https://www.rfc-editor.org/rfc/rfc5365.html) |
| `recipient-list-subscribe` | [RFC 5367](https://www.rfc-editor.org/rfc/rfc5367.html) |
| `record-aware` | [RFC 7866](https://www.rfc-editor.org/rfc/rfc7866.html) |
| `replaces` | [RFC 3891](https://www.rfc-editor.org/rfc/rfc3891.html) |
| `resource-priority` | [RFC 4412](https://www.rfc-editor.org/rfc/rfc4412.html) |
| `sdp-anat` | [RFC 4092](https://www.rfc-editor.org/rfc/rfc4092.html) |
| `sec-agree` | [RFC 3329](https://www.rfc-editor.org/rfc/rfc3329.html) |
| `siprec` | [RFC 7866](https://www.rfc-editor.org/rfc/rfc7866.html) |
| `tdialog` | [RFC 4538](https://www.rfc-editor.org/rfc/rfc4538.html) |
| `timer` | [RFC 4028](https://www.rfc-editor.org/rfc/rfc4028.html) |
| `trickle-ice` | [RFC 8840](https://www.rfc-editor.org/rfc/rfc8840.html) |
| `uui` | [RFC 7433](https://www.rfc-editor.org/rfc/rfc7433.html) |

<!-- vale on -->

