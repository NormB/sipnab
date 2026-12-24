# Post-quantum TLS

Under the default TLS profile, `hybrid`, every TLS connection sipnab makes
offers one hybrid key exchange first, X25519MLKEM768, and its listeners
agree on it with a client that lists it first. From 0.6.0 on, a second one,
SecP256r1MLKEM768, follows it. A peer without either gets a
classical group. This page says what that protects, which connections it
covers, and how to check which group a connection agreed. It applies from
release 0.5.283. Earlier releases built their TLS on rustls's ring
provider, which has no ML-KEM. Measured with 0.5.282: its listener refuses
a client that offers only X25519MLKEM768 and agrees on X25519 with OpenSSL
3.5's defaults, and as a client it offers only X25519, secp256r1 and
secp384r1. `--tls-profile cnsa2` replaces this with ML-KEM-1024 alone and
refuses any other group ([Use the CNSA 2.0 TLS profile](tls-cnsa2.md)).

On this page:

- [What the hybrid group protects](#what-the-hybrid-group-protects)
- [Why it is first now](#why-it-is-first-now)
- [Certificates and compatible peers](#certificates-and-compatible-peers)
- [CNSA 2.0](#cnsa-2-0)
- [What each connection uses](#what-each-connection-uses)
- [Refuse a classical key exchange](#refuse-a-classical-key-exchange)
- [A post-quantum certificate](#a-post-quantum-certificate)
- [The coming default](#the-coming-default)
- [Before you start](#before-you-start)
- [Check a listener](#check-a-listener)
- [Check that a connection agreed on the hybrid group](#check-that-a-connection-agreed-on-the-hybrid-group)
- [When a connection does not agree on the hybrid group](#when-a-connection-does-not-agree-on-the-hybrid-group)

## What the hybrid group protects

- **The hybrid group.** X25519MLKEM768 runs X25519 and ML-KEM-768 in the
  same handshake and derives the connection's keys from both secrets. An
  attacker has to break both to learn the keys. ML-KEM-768 is the key
  encapsulation that NIST standardized in FIPS 203, the middle of its three
  parameter sets (ML-KEM-512, ML-KEM-768, ML-KEM-1024).
  [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) defines the
  hybrid for TLS 1.3, with the code point 4588 (`0x11EC`).
- **What it protects.** Traffic recorded today, against decryption later
  with a quantum computer ("harvest now, decrypt later"). A quantum computer
  that breaks X25519 or another elliptic curve learns a key agreed by that
  curve alone. To learn a key agreed by the hybrid group, an attacker also
  has to break ML-KEM-768.
  It protects the confidentiality of what the connection carries: SIP
  messages over HEP, vCons on their way to a store, API and MCP answers,
  tokens.
- **What stays classical.** Under `hybrid`, the certificates (RSA, ECDSA or
  Ed25519) and their signatures, unless you use one with an ML-DSA key
  ([A post-quantum certificate](#a-post-quantum-certificate)). Certificates and signatures authenticate the
  handshake as it happens. Breaking the signature algorithm later does not
  decrypt recorded traffic: every key exchange sipnab's TLS does is
  ephemeral, the hybrid or
  ECDHE in TLS 1.3 and ECDHE cipher suites only in TLS 1.2, and a TLS 1.3 session
  resumes only with a new key exchange (`psk_dhe_ke`)
  ([RFC 8446, sections 1.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-1.2)
  and [4.2.9](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.9)).
  A TLS 1.2 session resumes on the secret of its first handshake, which a
  signature break does not reveal either. A broken signature algorithm
  would let an attacker impersonate the certificate's holder, a server or a
  client that authenticates with a certificate, in new connections.
  TLS 1.2 has no hybrid group, so a TLS 1.2 connection uses a classical
  group.
- **The fallback.** Under `hybrid`, a peer without a hybrid group, such as
  one built on OpenSSL before 3.5, agrees on a classical group (X25519,
  secp256r1 or secp384r1), and the connection goes ahead. From 0.6.0 on,
  `--no-classical-tls` refuses such a peer
  ([Refuse a classical key exchange](#refuse-a-classical-key-exchange)).
- **The implementation.** The ML-KEM and X25519 code is AWS-LC's, through
  rustls and its aws-lc-rs provider ([`src/tls_files.rs`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs), `provider`).
  sipnab does not build AWS-LC in its FIPS mode, and is not a FIPS 140-3
  validated module.

These are outside this page, and [SECURITY.md](../SECURITY.md#post-quantum-key-exchange)
says why each stays as it is: decrypting captured TLS from a keylog
(`--keylog`, which works whatever group the peers agreed, for AES-GCM suites) or with an RSA key
(`--tls-key`, TLS 1.2 only), SRTP, eBPF plaintext capture, and vCon JOSE
(JWS and JWE with RSA-OAEP or ECDH-ES).

## Why it is first now

- NIST published ML-KEM as
  [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) on 2024-08-13. In
  its abstract, NIST says that at present it believes ML-KEM secure "even
  against adversaries who possess a quantum computer."
- The IETF published
  [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), the hybrid key
  agreements for TLS 1.3 that include X25519MLKEM768, as a Proposed
  Standard in August 2026.
- NIST published the final
  [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), "Transition to
  Post-Quantum Cryptography Standards", on 2026-10-27. It names the
  quantum-vulnerable algorithms, among them elliptic-curve Diffie-Hellman,
  the kind of key agreement X25519 is, and the standards that replace them.
- The Cryptography Incident Review Group's
  [initial assessment](https://cirg.org/statements/1/) of 2026-11-30, of
  newly reported quantum attacks on module-lattice problems, found that
  "the reported attack falls far short of compromising the current NIST
  standards". It recommended "continuing the transition to post-quantum
  cryptography" and that those adopting the standards "choose the highest
  security level each application can support", and encouraged "hybrids
  that combine schemes based on different mathematical foundations".
  X25519MLKEM768 is such a hybrid: it keeps the connection as strong as
  X25519 even if an attacker finds a way to break ML-KEM. It uses
  ML-KEM-768, the middle level, not the highest.

None of this shows that anyone can break classical TLS today. The hybrid group is about
traffic recorded now and kept until a quantum computer that can break
X25519 exists.

## Certificates and compatible peers

The key exchange does not depend on the certificate's type: the check below
agrees on X25519MLKEM768 with an ECDSA certificate.

- **Let's Encrypt.** Its
  [plans of 2026-12-03](https://letsencrypt.org/2026/12/03/crypto-algorithms)
  say it issues ECDSA (P-256, P-384) and RSA certificates, and recommend
  that ACME clients ask for P-384 when they ask for ECDSA. Those
  certificates work with the hybrid group. It aims to make ML-DSA Merkle
  Tree Certificates generally available in early February 2027.
- **OpenSSL.** OpenSSL 3.5.0 (2025-04-08) added ML-KEM, ML-DSA and
  SLH-DSA. Its [release notes](https://www.openssl-library.org/news/openssl-3.5-notes/)
  say its default TLS groups "include and prefer hybrid PQC KEM groups" and
  its default key shares are X25519MLKEM768 and X25519. So a peer on
  OpenSSL 3.5 or later with its defaults, such as a HEP collector or a
  proxy, agrees on X25519MLKEM768 with sipnab. OpenSSL 3.4 and earlier have
  no ML-KEM, so a peer on one agrees on a classical group: OpenSSL 3.0.13
  with its defaults agreed on X25519.
- **wolfSSL.** wolfSSL 5.9.4 (2026-09-25) names the TLS groups
  X25519MLKEM768 (4588), SecP384r1MLKEM1024 (4589) and ML-KEM-1024 (514) in
  its `wolfssl/ssl.h`. Its `configure` builds ML-KEM by default unless a
  build turns off SHA-3 or SHAKE, or is a FIPS build below version 7.
  ML-KEM alone as a TLS key exchange, without the hybrid, is off by default
  (the `tls-mlkem-standalone` option of its `configure`). wolfCLU 0.2.0 (2026-05-28) makes
  certificates that carry a conventional and a post-quantum signature, and
  signs and verifies with ML-DSA. wolfSSL's license is GPL-3.0, with a
  GPL-2.0 exception for the software its LICENSING file lists, or a
  commercial license. sipnab does not link it, and talks to a wolfSSL peer over
  TLS only. The uprobe
  capture reads plaintext inside a wolfSSL process on the same host, and
  does not link wolfSSL either.
- **vcon-server.** Release 0.4.21 offers X25519MLKEM768 first too,
  so `--vcon-forward` to it agrees on X25519MLKEM768.

## CNSA 2.0

The Commercial National Security Algorithm (CNSA) Suite 2.0 is the US
Government's quantum-resistant algorithm policy for national security
systems. A profile of TLS 1.3 for it,
[draft-becker-cnsa2-tls-profile-06](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.txt)
(an Informational Internet-Draft of 2026-10-30, not an IETF standard, with
one of its two authors at the NSA), requires for a CNSA-compliant
connection:

- TLS 1.3 only.
- The cipher suite TLS_AES_256_GCM_SHA384 only.
- ML-KEM-1024 (code point `0x0202`) alone as the key exchange, first in the
  client's list. A server must not accept any other group.
- ML-DSA-87 certificates and signatures.
- That the connection fail when a peer does not meet any one of these,
  where interoperability with peers that are not CNSA compliant is not
  intended. Otherwise the draft does not require it to fail, and it is not
  CNSA compliant.

**Status today:** sipnab's default, X25519MLKEM768 with a classical
fallback, is not CNSA 2.0 compliant. Its listeners also accept TLS 1.2.

**The trade-off.** CNSA 2.0's ML-KEM-1024 alone drops the X25519 half that a
hybrid group keeps, so the connection rests on ML-KEM alone. The
[CIRG assessment](https://cirg.org/statements/1/) of 2026-11-30 recommends
the highest security level each application can support, which ML-KEM-1024
is, and encourages hybrids, which X25519MLKEM768 is, at the middle level.

**From release 0.5.284:** the opt-in `cnsa2` TLS profile, `--tls-profile
cnsa2` ([Use the CNSA 2.0 TLS profile](tls-cnsa2.md)). A `cnsa2`
deployment needs ML-DSA-87 certificates from a private CA: OpenSSL 3.5 and
later make them (`openssl req -x509 -newkey ML-DSA-87`). Let's Encrypt aims
to make ML-DSA Merkle Tree Certificates generally available in early
February 2027. Its post does not say which ML-DSA parameter set they use
(see [certificates and compatible peers](#certificates-and-compatible-peers)).
rustls 0.23.48, which sipnab uses, already has ML-KEM-1024 alone as a key
exchange, the TLS_AES_256_GCM_SHA384 suite, and ML-DSA-87 signing and
verification.

The project records two more options and has built neither:

- **A FIPS build.** A separate build with aws-lc-rs's `fips` feature, so that
  TLS runs in AWS-LC's FIPS module, in its approved mode. The project has to
  check first which validated module that is. On Linux x86_64 and aarch64
  that feature links the module statically, and `aws-lc-fips-sys` 0.14.5
  builds AWS-LC 4.3.0 (its README still names AWS-LC-FIPS 3.0.x). The NIST
  CMVP
  [certificate #5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596),
  "AWS-LC 4 Cryptographic Module (static)" (FIPS 140-3, validated
  2026-11-19, "When operated in approved mode"), lists ML-KEM. The project
  has to check whether a certificate covers the version a FIPS build uses. The
  project's
  recommendation is to build it only if regulated deployments need it. It
  would add build tooling, build time and binary size. Today's releases do
  not use FIPS mode.
- **SecP384r1MLKEM1024.** RFC 10024 also defines this hybrid of P-384 and
  ML-KEM-1024. rustls 0.23.48 does not have it; 0.23.49 does. sipnab stays
  on 0.23.48 for now, because a 0.23.49 server prefers secp384r1 to the
  client's order. When sipnab moves past 0.23.48, the project measures the
  hybrid and then decides whether to offer it by default. Until then
  `--no-classical-tls` has two groups and not this one.

## What each connection uses

The table is for the default `hybrid` profile. Under `--tls-profile cnsa2`
every row offers and accepts ML-KEM-1024 alone. Under `--tls-profile
approved` every row takes [that profile's algorithms](#the-coming-default).

| Connection | Side | Built in | Key exchange |
|---|---|---|---|
| HEP over TLS: the listener (`--hep-listen-transport tls`) and the sender (`--hep-send-transport tls`) | server and client | [`src/capture/hep.rs`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs) | `tls_files::provider()`: the sender offers X25519MLKEM768 first; the listener takes the first group in the agent's list that it has |
| The REST API and its WebSocket routes, MCP over HTTP, and the fleet center (`sipnab fleet serve`) | server | [`src/tls_listener.rs`](https://github.com/NormB/sipnab/blob/main/src/tls_listener.rs) | `tls_files::provider()`: takes the first group in the client's list that it has |
| The metrics endpoint (`--metrics-tls-cert`) | server | [`src/output/prometheus_server.rs`](https://github.com/NormB/sipnab/blob/main/src/output/prometheus_server.rs) | `tls_files::provider()`: takes the first group in the client's list that it has |
| The HTTPS clients: the vCon forwarder (`--vcon-forward`), SCITT, vCon fetch, audio fetch, enrich and `x5u` fetch, fleet members, `sipnab fleet inventory`, `sipnab g729 install` | client | [`src/app/https_client.rs`](https://github.com/NormB/sipnab/blob/main/src/app/https_client.rs) | `tls_files::provider()` for the run's profile, called as `tls_files::provider_for(profile)`: under `hybrid` it offers X25519MLKEM768 first, with key shares for it and for X25519 |

A test ([`tests/post_quantum_docs_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/post_quantum_docs_test.rs)) fails when a file of sipnab builds
a TLS configuration on the provider and this table does not name it, or
when a row names the provider for a file that does not.

A listener takes the client's order: a client that lists X25519MLKEM768
first gets it, and one that ranks a classical group first gets that group.
sipnab as a client sends its hybrid share and an X25519 share in the first
ClientHello. A server without the hybrid group agrees on a classical
group, with no extra round trip when that group is X25519.

## Refuse a classical key exchange

Under `hybrid` and `approved`, a peer without a post-quantum key exchange
still connects, and whoever records that connection now can read it once a
quantum computer breaks elliptic curves. From 0.6.0 on, one setting refuses
such peers:

```toml
[tls]
allow_classical_tls = false
```

`--no-classical-tls` does the same for one run. `--allow-classical-tls`
overrides the file. The commands `sipnab fleet serve`, `inventory`, `members`
and the other queries take `--no-classical-tls` too. scitt-server has the same
word for it.

- It holds for every listener and every connection sipnab makes.
- sipnab then speaks TLS 1.3 alone, with X25519MLKEM768 or SecP256r1MLKEM768
  ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). Both need
  ML-KEM-768 of FIPS 203. There is no fallback: TLS 1.2 has no such group, so
  it is off.
- The cipher suites and certificates stay those of the profile. Under `cnsa2`
  the setting changes nothing: that profile has no classical group.
- The default is `true`: most clients and servers in use have no ML-KEM yet.
  Before you set `false`, check each peer
  ([Check that a connection agreed on the hybrid group](#check-that-a-connection-agreed-on-the-hybrid-group)).

A refused connection ends in the handshake, before any data. A connection that
sipnab makes fails with the reason in its error. A listener logs the reason at
debug, since anyone who reaches it can fail a handshake: run it with
`SIPNAB_LOG=debug` to see which clients it refuses:

```text
--no-classical-tls ([tls] allow_classical_tls = false) requires TLS 1.3 and a post-quantum key exchange with ML-KEM (FIPS 203): X25519MLKEM768 or SecP256r1MLKEM768
```

When the other end refuses, sipnab sees only its alert:

```text
the peer refused the handshake; --no-classical-tls ([tls] allow_classical_tls = false) offers only TLS 1.3 and a post-quantum key exchange with ML-KEM (FIPS 203), so the peer may have none
```

## A post-quantum certificate

The certificate proves who the server is, and its signature is classical when
its key is RSA, ECDSA or Ed25519. A key for ML-DSA
([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) makes that signature
post-quantum too. sipnab takes such a certificate from a peer, and presents
one that you give it. No public certificate authority issues them yet, as far
as we know, so this is for a private network.

From 0.6.0 on, `sipnab cert create` makes two certificates
([Make a certificate](auth.md#make-a-certificate)): one with ML-DSA-65 and one
with ECDSA for clients that have no ML-DSA in TLS. One listener serves both:

- `cert.pem` holds the two certificates and `key.pem` the two keys. Every
  flag and config key that names a listener's certificate or key, such as
  `--api-tls-cert` and `--api-tls-key`, takes such files. Put one pair after the other, each certificate before those
  between it and its authority. The order of the pairs does not matter.
- A client that says it checks ML-DSA gets that certificate. Every other
  client gets the classical one, and so does one that offers cipher suites of
  TLS 1.2 alone, which has none for ML-DSA.
- So a client with ML-DSA has to trust the authority of that certificate.
  `ca.pem` has both authorities. If yours are two, give the clients both
  before you start the listener with two certificates.
- Two keys of one kind, or a key without its certificate, stop sipnab at
  startup.

A client that trusts both authorities still trusts the classical one: whoever
breaks ECDSA can pretend to be the server. To close that, make the ML-DSA
certificate alone, `sipnab cert create --algorithm ml-dsa-65 --dir tls`, once
every client can check it.

## The coming default

`hybrid` offers two algorithms that no NIST standard approves: X25519 on
its own, and the cipher ChaCha20-Poly1305. X25519 inside X25519MLKEM768
stays, since NIST approves that hybrid for its ML-KEM half. From 0.6.0 on, the
profile `--tls-profile approved` (or `[tls] profile = "approved"`) leaves the
two out, and it becomes the default in a release after 0.6.0. Until then
nothing changes unless you set it.

| What | `hybrid`, the default today | `approved`, the coming default |
|---|---|---|
| Key exchange | X25519MLKEM768, SecP256r1MLKEM768, X25519, secp256r1, secp384r1 | X25519MLKEM768, SecP256r1MLKEM768, secp256r1, secp384r1 |
| Cipher suites | AES-GCM and ChaCha20-Poly1305 | AES-GCM |
| Versions, certificates | TLS 1.3 and 1.2; any certificate sipnab took before | the same |

**Who has to act.** A peer keeps its connection when it has secp256r1 or
secp384r1 and AES-GCM as well. It then uses those. Every complete TLS 1.3
implementation has both: AES-128-GCM and secp256r1 are the two it must have
([RFC 9846, section 9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1)).
A peer configured for X25519 alone or ChaCha20 alone, as some small devices
are, gets no connection any more. A server with X25519 and secp256r1 and no
hybrid group costs each new connection from sipnab one more round trip.

**Which peers used one of the two.** From 0.6.0 on, sipnab logs one warning for
each peer and algorithm, with the peer's address or name:

```text
WARN sipnab::tls_files::unapproved: a TLS connection used an algorithm that --tls-profile approved, the default of a coming release, does not offer: see https://sipnab.com/docs/post-quantum-tls/#the-coming-default peer=192.0.2.7 direction="inbound" algorithm="X25519"
```

`GET /metrics` says when each algorithm was last used, and names no peer: a
token with the `metrics` scope must not read the addresses of your systems.

```text
sipnab_tls_unapproved_last_use_timestamp_seconds{direction="inbound",algorithm="X25519"} 1798012800
```

- `inbound` is a client of a listener. `outbound` is a server sipnab
  connects to: a HEP collector, a vCon store, a fleet center.
- The log names the first 100 pairs of peer and algorithm. One more line,
  with `peer=other`, stands for the rest.
- A named peer used one of the two. It may have others too, and then it
  changes over by itself.
- The vCon forwarder is a process of its own. What it used is in the log,
  not in the scrape.

**Try it.** Set `profile = "approved"` in `[tls]`, restart, and watch the log
for a day with `SIPNAB_LOG=debug`. A handshake a listener refuses for it ends
with one of these texts, and a client's error holds the same text:

```text
--tls-profile approved requires the key-exchange group X25519MLKEM768, SecP256r1MLKEM768, secp256r1 or secp384r1
--tls-profile approved requires a cipher suite with AES-GCM
--tls-profile approved requires AES-GCM and one of X25519MLKEM768, SecP256r1MLKEM768, secp256r1 and secp384r1, and the peer refused the handshake
```

To go back, set `profile = "hybrid"`. That value keeps its meaning after the
default changes, so a run that needs the two algorithms can set it today and
is not touched by the change.

## Before you start

- **sipnab 0.5.283 or later** (`sipnab --version`).
- **OpenSSL 3.5 or later** on the machine you check from, for the
  `openssl s_client` steps. Debian 13 and Fedora 44 have it. OpenSSL 3.0
  refuses the hybrid group's name.
- **Changes on other systems:**
  - The other end gets the hybrid group only if its TLS library has it. A
    HEP collector, a vCon store, a fleet center or a Prometheus server on
    OpenSSL 3.4 or earlier, or on a library without ML-KEM hybrids, agrees
    on a classical group. Update it to get the hybrid group. Nothing changes
    on the sipnab side.
  - A reverse proxy that ends TLS in front of a sipnab listener, or in front
    of a store sipnab sends to, agrees its own key exchange on each side.
    The hybrid group protects a hop only if both ends of that hop have it.
  - vcon-server 0.4.21 and later log, for each group, the first connection
    their listeners accept that agrees on it. sipnab does not log the group
    it agreed.

## Check a listener

The REST API on the loopback address, with a certificate made for the
check. The same check works against any sipnab TLS listener's address.

1. Make a certificate and key for `localhost`:

   ```bash
   # Run all of these, in order.
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
     -subj /CN=localhost -addext subjectAltName=DNS:localhost \
     -keyout api.key -out api.pem
   chmod 600 api.key
   ```

2. Start sipnab with the REST API over HTTPS. A HEP listener on the loopback
   address is the input, so sipnab needs no capture privileges:

   ```bash
   sipnab -N -L 127.0.0.1:9060 --api 127.0.0.1:8443 --api-key secret \
     --api-tls-cert api.pem --api-tls-key api.key &
   ```

3. Connect with the hybrid group alone, checking the certificate and its
   name, and read the group sipnab agreed:

   ```bash
   openssl s_client -connect localhost:8443 -CAfile api.pem -verify_return_error \
     -verify_hostname localhost -groups X25519MLKEM768 </dev/null 2>&1 \
     | grep -E '^(Negotiated TLS1.3 group|Peer Temp Key|Protocol|Verify return code):'
   ```

   ```text
   Negotiated TLS1.3 group: X25519MLKEM768
   Protocol: TLSv1.3
   Verify return code: 0 (ok)
   ```

4. Connect as a client without the hybrid group would, with X25519 alone.
   sipnab falls back to it:

   ```bash
   openssl s_client -connect localhost:8443 -CAfile api.pem -verify_return_error \
     -verify_hostname localhost -groups X25519 </dev/null 2>&1 \
     | grep -E '^(Negotiated TLS1.3 group|Peer Temp Key|Protocol|Verify return code):'
   ```

   ```text
   Peer Temp Key: X25519, 253 bits
   Protocol: TLSv1.3
   Verify return code: 0 (ok)
   ```

   Steps 3 and 4 have passed only when each prints all three lines shown. `openssl`
   prints the group line even when the certificate check fails, and
   `Verify return code: 0 (ok)` even when the handshake failed before a
   certificate arrived. The pipe hides its exit status of 1.

5. Stop sipnab and remove the files:

   ```bash
   # Run all of these, in order.
   kill %1
   rm api.key api.pem
   ```

Steps 3 and 4 printed these lines against sipnab 0.5.283 with OpenSSL
3.5.10 on 2026-12-04.

## Check that a connection agreed on the hybrid group

sipnab does not log the group a connection agreed. Read it on the other end,
or on the wire.

**The vCon forwarder to vcon-server.** vcon-server 0.4.21 and later log the
first connection their listeners accept that agrees on each group since the
server started. Under systemd, with the unit named `vcon-server` as in
vcon-server's getting-started guide (use your unit's name):

```bash
sudo journalctl -u vcon-server -o cat | grep 'agree on this key-exchange group'
```

A forwarder on sipnab 0.5.283 or later agrees on X25519MLKEM768 with it. The
line holds no client address, so `group=X25519MLKEM768` shows that some
client agreed on the hybrid group, not which one. When the forwarder is the
only client, it is the forwarder. vcon-server's
[SECURITY.md](https://github.com/NormB/vcon-server/blob/main/SECURITY.md#post-quantum-key-exchange)
has the details.

**Any connection, on the wire.** Capture the handshakes on either host for a
minute and read the group of each ServerHello with Wireshark's `tshark`. For
a HEP sender to a collector on port 9061:

```bash
sudo tshark -i any -f 'tcp port 9061' -a duration:60 \
  -Y 'tls.handshake.type == 2 && !tls.handshake.extensions_key_share_selected_group' \
  -T fields -e tls.handshake.extensions_key_share_group
```

It prints `4588` for X25519MLKEM768, `4587` for SecP256r1MLKEM768, `29` for
X25519 and `23` for secp256r1, one line for each TLS 1.3 connection captured in that time. A
TLS 1.2 connection prints an empty line: TLS 1.2 has no key share. The
filter leaves out a HelloRetryRequest, which names the group the server
asks for, not the one agreed.

## When a connection does not agree on the hybrid group

| What you see | Why | What to do |
|---|---|---|
| Step 3 prints nothing; without the `\| grep` the command prints `Call to SSL_CONF_cmd(-groups, X25519MLKEM768) failed` | The `openssl` command is older than 3.5 and does not have the hybrid group | Run the check from a machine with OpenSSL 3.5 or later |
| Step 3 prints `Negotiated TLS1.3 group: <NULL>`, still followed by `Verify return code: 0 (ok)`; without the `\| grep` it also shows `alert handshake failure` | The handshake failed: with only the hybrid group offered, a server without it has no group in common and ends the handshake. sipnab is 0.5.282 or older, or a proxy or another TLS server on that address does not have the hybrid group | Check `sipnab --version`; connect to sipnab's own address, not the proxy's |
| A step prints `Verify return code` with a number other than 0, such as `18 (self-signed certificate)` or `62 (hostname mismatch)`, even with a group line above it | `openssl` could not check the certificate, and `-verify_return_error` makes it exit with 1: the CA file is not the one that issued the certificate, or the name is not the certificate's | Pass the CA that issued the listener's certificate, and connect by a name the certificate holds |
| tshark shows `29` (X25519), `23` (secp256r1) or `24` (secp384r1) for a connection you expected to be hybrid | The other end has no hybrid group, or lists a classical group first | Update the other end's TLS library (OpenSSL 3.5 or later, or another with ML-KEM hybrids), or put X25519MLKEM768 first in its list of groups |
| tshark shows an empty line | The connection is TLS 1.2, which has no hybrid group | Allow TLS 1.3 on the other end |
| vcon-server logs `group=X25519` and no `group=X25519MLKEM768` while the forwarder is its only client | sipnab is older than 0.5.283, or a proxy between them has no hybrid group | Update sipnab; check each proxy on the path |
