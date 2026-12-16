# The unsigned examples of vCon core-05

Appendix B of draft-ietf-vcon-vcon-core-05 prints these vCons. The files come
from `examples/` of
[ietf-wg-vcon/draft-ietf-vcon-vcon-core](https://github.com/ietf-wg-vcon/draft-ietf-vcon-vcon-core)
at commit `61edfa1de595b62ca73d8f55f595f18f7fe1de80`, the commit the
`draft-ietf-vcon-vcon-core-05` tag names.

- The four call examples are byte-for-byte copies.
- The two email examples differ from the publisher's files in one way. Their
  `message_id` values and the mail headers in their bodies name
  `yahoo.com`. This repository holds no address at a domain somebody owns, so
  each `yahoo.com` here reads `example.com`. Nothing else differs.

License: IETF Trust Legal Provisions, with code components under the
Simplified BSD License, as that repository's `CONTRIBUTING.md` states.

| File | Appendix | SHA-256 |
|------|----------|---------|
| `ab_call_int_rec.vcon` | B.1, a call with an inline recording | `8e157ab3aa3175e8d4dbe3b130146c3db15fe693c15d874f7b2864ab67fc8580` |
| `ab_email_acct_prob_thread.vcon` | B.2, an email thread in multipart form, domain changed | `89f864b748e900498e0932c7a235a57742149e8bbcc001a1bae9f6c00685c375` |
| `ab_email_prob_followup_text_thread.vcon` | B.3, an email thread as text, domain changed | `8da1905c350e81bcdd3dfd3562026bd8d1bd66db211601ea3e36380487e67e1c` |
| `ab_call_ext_rec.vcon` | B.4, a call with a recording named by URL | `0aad18336c7cedce4b6b9fa60d63b328e375670128b789068821f6b5c290d68b` |
| `ab_call_ext_rec_analysis.vcon` | B.5, a call with analysis | `145e62d25b81b4875e0537481f3e177afc489d60942d039d5c6d2e8aa6a2d412` |
| `ab_call_ext_rec_redacted.vcon` | B.8, a redacted vCon | `980df33a6f4d21e540a135501129c7378a4710d26fe6bf45850d57c43fdab84f` |

The SHA-256 of each file is of the file here. The publisher's two email files
have `7e0f1a8f18b1aa97374d102ab6813bdd713206c159fb00fa51e6c5b645a09699` and
`c99fcba851752a435daaa70d7c43578782afd9e9c0c28d3672ef1ea4ced9eeb7`.

The unit tests of `src/output/vcon_schema.rs` hold each file to its SHA-256
and require sipnab's validator to report it valid as vCon 0.5.0.
