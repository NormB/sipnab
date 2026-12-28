# Security Policy

## Reporting a Vulnerability

**Do not open a public issue for security vulnerabilities.**

Report it privately, by either of two channels:

- Email **security@sipnab.com**. Use the subject line:
  `[SECURITY] <brief description>`
- Open a report through GitHub's private vulnerability reporting, at
  <https://github.com/NormB/sipnab/security/advisories/new>. The report goes
  to the maintainers, and GitHub adds you as a collaborator on its draft
  advisory.

Include in either one:

- Description of the vulnerability
- Steps to reproduce or proof of concept
- Impact assessment (what an attacker could achieve)
- Your name/handle for credit (optional)

The site publishes the same address at
<https://sipnab.com/.well-known/security.txt>, in the form
[RFC 9116](https://www.rfc-editor.org/rfc/rfc9116.html) defines.
[Report a security problem](docs/install.md#report-a-security-problem) shows
how to read it.

Maintainers: the file is `website/static/.well-known/security.txt`.
`scripts/check-security-txt.py` fails 30 days before its `Expires`, in the
commit hook and in the daily `Certificate expiry` workflow. To renew it, set
`Expires` to a date at most 366 days out and merge the change. The site deploy
publishes it.

## Response Timeline

| Stage | Target |
|-------|--------|
| Acknowledgment | 48 hours |
| Initial assessment | 7 days |
| Fix for critical issues | 30 days |
| Public disclosure | After fix is released |

## Scope

This list says what to report. It is not a threat model. The assets, trust
boundaries, mitigations and known gaps are in the security assessment,
[docs/threat-model.md](docs/threat-model.md).

The following are in scope for security reports:

- **Parser crashes** -- malformed SIP/SDP/RTP input causing panics or undefined behavior
- **Key material leakage** -- TLS private keys, SRTP master keys, or credentials
  written to any of these:
  - logs,
  - pcap exports,
  - API responses.
- **Privilege escalation** -- bypassing `--user` privilege drop or `--chroot` isolation
- **Scanner kill amplification** -- `--kill-scanner` logic exploitable for denial of service
- **API authentication bypass** -- accessing `--api`, `--metrics`, `--mcp`
  (HTTP transport) or fleet center (`sipnab fleet serve`) endpoints without
  valid credentials. This includes bypass of:
  - the bearer-token check,
  - the constant-time comparison,
  - the rate limiter.
- **MCP DNS-rebind / host-header bypass** -- either of these:
  - accepting requests with `Host` headers outside the configured allowlist,
  - any path that lets a client reach the HTTP MCP transport without the
    `--mcp-token` / `--mcp-token-file` guard on a non-loopback bind.
- **HEP ingest** -- any of these:
  - forged or replayed HEP packets accepted by the listener,
  - a `--hep-allow-kill` control accepted from an unauthenticated sender,
  - any path where the HMAC does not cover the field it authorizes.
- **MCP read-only invariant violation** -- any MCP tool that does one of these:
  - sends SIP,
  - mutates dialog/stream/alert state **while not in the capture-control group**,
  - is reachable while its opt-in is off.
  - `open_capture` clears the dialog and stream stores by design. It is in
    scope only if a client can call it when the server has not enabled it.
- **Command injection** -- `--alert-exec`, `--on-dialog-exec`, or `--on-quality-exec` command injection via crafted SIP fields

## Out of Scope

- Denial of service via high packet volume (expected operational concern, not a vulnerability)
- Issues requiring local root access on the capture host
- Bugs in dependencies without a demonstrated exploit path in sipnab

## Supported Versions

Only the latest release is supported with security fixes. There are no LTS branches.

## Legacy Cryptography in Captured Traffic

sipnab parses and decrypts traffic that other systems produced. So it must read
whatever algorithms those systems used:

- MD5 in SIP digest authentication
  ([RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html)),
- TLS 1.2 CBC suites and RSA key exchange (`--tls-key`),
- HMAC-SHA1 in SRTP `AES_CM_128_HMAC_SHA1_*` suites.

sipnab never selects these for its own protection. The code that computes them
is one module, [`src/analysis_crypto.rs`](src/analysis_crypto.rs), which only
reads captured traffic and protects nothing. What protects sipnab's own data
(API tokens, HEP authentication, redaction, signed and encrypted vCons, hashes
and random numbers) is in [`src/crypto.rs`](src/crypto.rs), on one library,
aws-lc-rs. [`tests/crypto_seam_test.rs`](tests/crypto_seam_test.rs) fails when
another file names a cryptographic crate. Its own endpoints use
rustls (TLS 1.2/1.3, AEAD only), with the key exchange described in
[Post-quantum key exchange](#post-quantum-key-exchange).

Captures that rely on these algorithms are weaker than modern alternatives.
Seeing them in a capture is itself a finding worth reporting to the system
operator.

## Post-quantum key exchange

Every TLS connection sipnab makes or accepts uses one rustls crypto provider,
aws-lc-rs. Under the default TLS profile, `hybrid`, its key-exchange groups,
in order, are:

1. X25519MLKEM768 (the hybrid of X25519 and ML-KEM-768),
2. SecP256r1MLKEM768 (the hybrid of secp256r1 and ML-KEM-768),
3. X25519,
4. secp256r1,
5. secp384r1.

That covers every listener (HEP over TLS, the REST API and its WebSocket
routes, MCP over HTTP, the metrics endpoint, the fleet center) and every
client (the HEP sender, the vCon forwarder, SCITT, vCon fetch, audio fetch,
enrich and `x5u` fetch, fleet members and `sipnab fleet inventory`, and
`sipnab g729 install`).

- **As a client**, sipnab offers X25519MLKEM768 first and sends its key share,
  plus an X25519 share, in the first ClientHello. A server with that
  group agrees on it. A server with SecP256r1MLKEM768 instead agrees on that,
  after one more round trip. A server with neither agrees on a classical group,
  with no extra round trip when that group is X25519.
- **As a server**, sipnab takes the first group in the client's list that it
  supports. A client that lists X25519MLKEM768 first gets it. A client that
  ranks a classical group first, or has no hybrid group, gets that classical
  group.
- **TLS 1.2** has no hybrid group, so a TLS 1.2 connection uses a classical
  group.
- **`--no-classical-tls`**, or `[tls] allow_classical_tls = false`, refuses
  every peer without a post-quantum key exchange, on listeners and on sipnab's
  own connections. It leaves TLS 1.3 with X25519MLKEM768 or
  SecP256r1MLKEM768, and no fallback. The tests are in
  `src/tls_files/post_quantum_tests.rs` and `tests/tls_profile_test.rs`
  ([Refuse a classical key exchange](docs/post-quantum-tls.md#refuse-a-classical-key-exchange)).

The cipher suites under `hybrid` are AES-GCM and ChaCha20-Poly1305.
`--tls-profile approved` leaves out X25519 alone and ChaCha20-Poly1305, which
no NIST standard approves. It becomes the default in a later release
([The coming default](docs/post-quantum-tls.md#the-coming-default)).

The hybrid group protects the confidentiality of a connection that agrees on
it, recorded today, against a future quantum computer ("harvest now, decrypt
later"). Tests in
`src/tls_files.rs`, `src/tls_listener.rs`, `src/capture/hep.rs`,
`tests/listener_tls_test.rs` and `tests/fleet_center_test.rs` assert the
agreed group for each kind of endpoint and for the classical fallbacks.

### CNSA 2.0 profile

`--tls-profile cnsa2` (or `[tls] profile = "cnsa2"`) replaces the `hybrid`
profile on every endpoint above with the algorithms of
draft-becker-cnsa2-tls-profile-06: TLS 1.3 only, TLS_AES_256_GCM_SHA384
only, ML-KEM-1024 only, and ML-DSA-87 only for certificates and handshake
signatures, sipnab's own included. sipnab refuses a peer without them,
with a message naming the requirement, and a listener whose certificate or
key is not ML-DSA-87 stops sipnab at startup. Failing closed is a sipnab
design choice: section 5 of the draft requires it only when
interoperability with peers that are not CNSA-compliant is not intended,
the case this profile serves. It has no classical fallback and no X25519
hedge. In exchange it uses ML-KEM-1024, the highest ML-KEM security level. [Use the CNSA 2.0 TLS profile](docs/tls-cnsa2.md) says when
to use it and how to make the certificates with a private CA. The tests are
in `src/tls_files/cnsa2_tests.rs` and `src/tls_files/cnsa2_tests/fixtures.rs`.

These parts stay classical under the `hybrid` profile:

| Item | Why it stays classical |
|---|---|
| Server and client certificates (RSA, ECDSA, Ed25519) | With an ML-DSA key (FIPS 204) a certificate is post-quantum: `sipnab cert create` makes one, a listener serves it beside a classical one, and sipnab takes one from a peer ([A post-quantum certificate](docs/post-quantum-tls.md#a-post-quantum-certificate)). The classical ones stay for peers without ML-DSA. Let's Encrypt does not issue ML-DSA certificates yet ([Cryptographic Algorithm Plans and Recommendations](https://letsencrypt.org/2026/12/03/crypto-algorithms), December 3, 2026), and aims to make ML-DSA Merkle Tree Certificates generally available in early February 2027 ([Post-quantum TLS](docs/post-quantum-tls.md#certificates-and-compatible-peers)). A signature authenticates the handshake as it happens. Breaking the signature algorithm later does not decrypt recorded traffic: every key exchange sipnab's TLS does is ephemeral, and a TLS 1.3 session resumes only with a new key exchange (`psk_dhe_ke`, [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.9), sections 1.2 and 4.2.9). A TLS 1.2 session resumes on the secret of its first handshake, which a signature break does not reveal either. A broken signature algorithm would let an attacker impersonate the certificate's holder in new connections. The `cnsa2` profile uses ML-DSA-87 certificates from a private CA. |
| Decrypting captured TLS from a keylog (`--keylog`) | It decrypts traffic other systems produced. A TLS 1.3 keylog holds the traffic secrets, so it works whatever group the peers agreed, X25519MLKEM768 included. |
| TLS 1.2 RSA key-exchange decryption (`--tls-key`) | It reads legacy captures, and never applies to ECDHE or hybrid sessions. |
| eBPF plaintext capture | It reads plaintext before encryption, so the key exchange does not matter. |
| SRTP (SDES keys from SDP, DTLS-SRTP keys from a keylog) | Symmetric decryption of other systems' media. Those keys are as safe as the SIP-TLS or DTLS hop that carried them, which sipnab does not control. |
| vCon encryption: JWE RSA-OAEP and ECDH-ES | The vCon draft names these algorithms, and no final standard says how JOSE uses ML-KEM (FIPS 203). An encrypted vCon wraps its content key with RSA-OAEP or ECDH-ES, so it is exposed to "harvest now, decrypt later". sipnab makes no format of its own: a change waits for that standard. |
| vCon and SCITT signatures with an RSA or EC key: RS256 and ES256 | The vCon draft recommends RS256. With an ML-DSA key (FIPS 204) sipnab signs and verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 instead, and `[signatures] algorithms` refuses the classical ones ([Which signature algorithms count](docs/vcon.md#which-signature-algorithms-count)). |
| HEP authentication and API tokens: HMAC-SHA256 | Symmetric. No known quantum attack makes a key of 256 bits too short. |

## Secrets and credentials

The workflows use three stored secrets. Each is a GitHub Actions repository
secret. Each one is:

- encrypted by GitHub,
- readable only by the jobs that name it,
- never passed to workflows triggered from a fork,
- visible or changeable only by a repository admin (today, the maintainer
  listed in [MAINTAINERS.md](MAINTAINERS.md)).

| Secret | Used by | What it can do |
|---|---|---|
| `CODECOV_TOKEN` | `quality.yml`, the coverage upload | Upload coverage reports to Codecov |
| `CLOUDFLARE_API_TOKEN` | `pages.yml`, the `csp` job | Update the site's Content-Security-Policy hashes at Cloudflare |
| `SCORECARD_TOKEN` | `scorecard.yml`, the Scorecard analysis step | Read this repository's settings, including branch protection: a fine-grained token with Administration: Read-only on `NormB/sipnab` only, which expires after one year ([Scorecard token](docs/internals/build-ci-release.md#scorecard-token) gives its renewal). Without it the step uses the default token |

Each token reaches only the one job and the one service it serves.

The maintainer rotates a token in these cases:

- when anyone who could read it loses access,
- after any suspected exposure,
- at least once a year.

crates.io publishing stores no token at all.

- The `crates-io` job in `release.yml` uses crates.io trusted publishing.
- It exchanges the job's short-lived OpenID Connect identity for an upload
  token.
- crates.io revokes that token when the job ends.

Some accounts must have two-factor authentication turned on:

- every account that can change these secrets,
- every account that can sign in to the services they unlock.

The second factor is an authenticator app or a hardware security key, not
SMS. [MAINTAINERS.md](MAINTAINERS.md#getting-commit-access) states the rule
and how the maintainer checks it.

## Code scanning

`main` carries no open code-scanning alerts.

- CodeQL analyzes every pull request and push.
- The `Code scanning has no open alerts` job in `ci.yml` fails while any alert
  is open.
- The required `CI success` check depends on it. So a change that introduces
  an alert does not merge.
- The maintainer may dismiss an alert that is a false positive or does not
  apply.
- Every dismissal records a reason in GitHub's code-scanning history.

## Published advisories

The project publishes each vulnerability it fixes as a security advisory of
this repository, after the fixed release is out. GitHub lists them all at
<https://github.com/NormB/sipnab/security/advisories>.

- [GHSA-vjqw-738j-4chx](https://github.com/NormB/sipnab/security/advisories/GHSA-vjqw-738j-4chx),
  published 2026-11-25: RSA-OAEP decryption of vCon containers, reachable
  over the network, used a non-constant-time RSA implementation (the Marvin
  attack, CVE-2023-49092). Affects 0.5.218 to 0.5.247; fixed in 0.5.248.
- [GHSA-qr23-rwf2-p458](https://github.com/NormB/sipnab/security/advisories/GHSA-qr23-rwf2-p458),
  published 2026-12-22: a revocation file that was missing, or held a byte
  that is not UTF-8, revoked nothing, so revoked REST API and MCP tokens
  stayed valid until they expired. Affects 0.4.3 to 0.5.300; fixed in
  0.5.301.

Maintainers: when you publish an advisory, add its line to
`.config/published-advisories.txt` and its entry here in the same change. A
test in `tests/security_policy_doc_test.rs` fails while the two disagree.

## Accepted advisories in VEX form

[`vex/sipnab.openvex.json`](vex/sipnab.openvex.json) publishes advisories in
OpenVEX form.

- It lists each advisory the dependency scanners report and the project
  accepts, with the reason: `not_affected`, or `affected` with what to do.
- RUSTSEC-2023-0071 (the `rsa` crate) affects releases through 0.5.247, at
  low risk; [the vCon guide](docs/vcon.md) says what to do on those. Later
  releases use `rsa` 0.10.0 or later, which fixes it, so the document no longer lists
  it.
- [`deny.toml`](deny.toml) and [`osv-scanner.toml`](osv-scanner.toml)
  configure the same exceptions with the same reasons.
- A test holds all three to one list.
- Each statement names the affected package by its package URL. A second
  test fails when no tracked lock file holds that package, because the
  exception then matches nothing.

## Verifying a release

Releases after v0.5.231 attach two files that prove where the release came
from. The `release` job in `release.yml` makes both from its own short-lived
OpenID Connect identity. No signing key is stored anywhere.

| File | What it is |
|---|---|
| `SHA256SUMS.txt.sigstore.json` | A Sigstore signature over `SHA256SUMS.txt`, made without a stored key |
| `sipnab-<version>.intoto.jsonl` | The SLSA build provenance for every artifact, as a Sigstore bundle |

Check the signature with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/),
then check your download against the signed list:

```bash
# Run all of these, in order.
cosign verify-blob SHA256SUMS.txt \
    --bundle SHA256SUMS.txt.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/NormB/sipnab/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Check the provenance of one artifact against the attached file:

```bash
gh attestation verify "sipnab-$VERSION-x86_64-unknown-linux-gnu.tar.gz" \
    --bundle "sipnab-$VERSION.intoto.jsonl" --repo NormB/sipnab
```

The release job runs both checks before it creates the release, so a release
whose files do not verify is never published.

The provenance names the workflow run of the tag. That run publishes the files
and does not always compile them: the release pull request built them before the
merge, from the same commit, in a run of the same workflow. The tag's run checks
each file against the sha256, the commit and the source tree that the build
wrote down, and only then signs. The commit in `sipnab --version` is the
tagged one, and the binary was compiled from it.

The macOS files follow the Linux files. The job that adds them replaces
`SHA256SUMS.txt`, its signature and the provenance file with ones that name them
too, so a copy of the list you took before that is shorter and still valid.
[docs/install.md](docs/install.md#verify-a-download-is-genuine) has the full
procedure.

## Credit

Reporters who follow responsible disclosure will be credited in the release notes unless they request otherwise.
