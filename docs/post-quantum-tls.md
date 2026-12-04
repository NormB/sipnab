# Post-quantum TLS

Every TLS connection sipnab makes or accepts offers one hybrid key exchange
first, X25519MLKEM768, and falls back to a classical group for a peer that
does not have it. This page says what that protects, which connections it
covers, and how to check which group a connection agreed. It applies from
release 0.5.283.

On this page:

- [What the hybrid group protects](#what-the-hybrid-group-protects)
- [Why it is first now](#why-it-is-first-now)
- [Certificates and compatible peers](#certificates-and-compatible-peers)
- [CNSA 2.0](#cnsa-2-0)
- [What each connection uses](#what-each-connection-uses)
- [Before you start](#before-you-start)
- [Check a listener](#check-a-listener)
- [Check that a connection agreed on the hybrid group](#check-that-a-connection-agreed-on-the-hybrid-group)
- [When a connection does not agree on the hybrid group](#when-a-connection-does-not-agree-on-the-hybrid-group)

## What the hybrid group protects

- **The hybrid group.** X25519MLKEM768 runs X25519 and ML-KEM-768 in the
  same handshake and derives the connection's keys from both secrets. An
  attacker has to break both to learn the keys. ML-KEM-768 is the key
  encapsulation that NIST standardized in FIPS 203. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) defines the
  hybrid for TLS 1.3, with the code point 4588 (`0x11EC`).
- **What it protects.** Traffic recorded today, against decryption later
  with a quantum computer ("harvest now, decrypt later"). A quantum computer
  that breaks X25519 or another elliptic curve learns a key agreed by that
  curve alone. To learn a key agreed by the hybrid group, an attacker also
  has to break ML-KEM-768.
  It protects the confidentiality of what the connection carries: SIP
  messages over HEP, vCons on their way to a store, API and MCP answers,
  tokens.
- **What stays classical.** The certificates (RSA or ECDSA) and their
  signatures. Certificates and signatures authenticate the handshake as it
  happens. Breaking the signature algorithm later does not decrypt recorded
  traffic ([RFC 8446, section 4.4.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3)).
  TLS 1.2 has no hybrid group, so
  a TLS 1.2 connection uses a classical group.
- **The fallback.** A peer without the hybrid group, such as one built on
  OpenSSL before 3.5, agrees on X25519, secp256r1 or secp384r1, and the
  connection goes ahead as it did before 0.5.283.
- **The implementation.** The ML-KEM and X25519 code is AWS-LC's, through
  rustls and its aws-lc-rs provider ([`src/tls_files.rs`](https://github.com/NormB/sipnab/blob/main/src/tls_files.rs), `provider`).
  sipnab does not build AWS-LC in its FIPS mode, and is not a FIPS 140-3
  validated module.

These are outside this page, and [SECURITY.md](../SECURITY.md#post-quantum-key-exchange)
says why each stays as it is: decrypting captured TLS from a keylog
(`--keylog`, which works whatever group the peers agreed) or with an RSA key
(`--tls-key`, TLS 1.2 only), SRTP, eBPF plaintext capture, and vCon JOSE
(JWS and JWE with RSA-OAEP or ECDH-ES).

## Why it is first now

- NIST published ML-KEM as
  [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) on 2024-08-13. Its
  abstract states that NIST believes ML-KEM secure "even against adversaries
  who possess a quantum computer."
- The IETF published
  [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), the hybrid key
  agreements for TLS 1.3 that include X25519MLKEM768, as a Proposed
  Standard in August 2026.
- NIST published the final
  [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), "Transition to
  Post-Quantum Cryptography Standards", on 2026-10-27. It names the
  quantum-vulnerable algorithms, among them the elliptic-curve key
  agreement that X25519 is, and the standards that replace them.
- After the publication of new findings on lattice cryptography on
  2026-11-30, the Cryptography Incident Review Group's
  [initial assessment](https://cirg.org/statements/1/) of the same day
  found that "the reported attack falls far short of compromising the
  current NIST standards", recommended "continuing the transition to
  post-quantum cryptography", and encouraged "hybrids that combine schemes
  based on different mathematical foundations". A hybrid group keeps the
  connection as strong as X25519 even if an attacker finds a way to break
  ML-KEM.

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
  certificates work with the hybrid group. It does not issue ML-DSA
  certificates yet, and aims to make ML-DSA Merkle Tree Certificates
  generally available in early February 2027.
- **OpenSSL.** OpenSSL 3.5.0 (2025-04-08) added ML-KEM, ML-DSA and
  SLH-DSA. Its [release notes](https://www.openssl-library.org/news/openssl-3.5-notes/)
  say its default TLS groups "include and prefer hybrid PQC KEM groups" and
  its default key shares are X25519MLKEM768 and X25519. So a peer on
  OpenSSL 3.5 or later with its defaults, such as a HEP collector or a
  proxy, agrees on X25519MLKEM768 with sipnab. One on OpenSSL 3.4 or
  earlier agrees on X25519.
- **wolfSSL.** wolfSSL 5.9.4 (2026-09-27) names the TLS groups
  X25519MLKEM768 (4588), SecP384r1MLKEM1024 (4589) and ML-KEM-1024 (514) in
  its `wolfssl/ssl.h`, and its `configure` builds ML-KEM by default unless a
  build turns off SHA-3 or SHAKE. wolfCLU 0.2.0 (2026-05-28) makes
  certificates that carry a conventional and a post-quantum signature, and
  signs and verifies with ML-DSA. wolfSSL's license is GPL-3.0. sipnab does
  not link it, and talks to a wolfSSL peer over TLS only. The uprobe
  capture reads plaintext inside a wolfSSL process on the same host, and
  does not link wolfSSL either.
- **vcon-server.** Release 0.4.21 offers the same groups in the same order,
  so `--vcon-forward` to it agrees on X25519MLKEM768.

## CNSA 2.0

The Commercial National Security Algorithm (CNSA) Suite 2.0 is the US
Government's algorithm policy for national security systems. A profile of
TLS 1.3 for it,
[draft-becker-cnsa2-tls-profile-06](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.txt)
(an Informational Internet-Draft of 2026-10-30, not an IETF standard, with
one of its two authors at the NSA), requires:

- TLS 1.3 only.
- The cipher suite TLS_AES_256_GCM_SHA384 only.
- ML-KEM-1024 (code point `0x0202`) alone as the key exchange, first in the
  client's list. A server must not accept any other group.
- ML-DSA-87 certificates and signatures.
- That the connection fail when a peer does not meet any one of these.

**Status today:** sipnab's default, X25519MLKEM768 with a classical
fallback, is not CNSA 2.0 compliant. Its listeners also accept TLS 1.2.

**The trade-off.** CNSA 2.0's ML-KEM-1024 alone drops the X25519 half that a
hybrid group keeps, so the connection rests on ML-KEM alone. The
[CIRG assessment](https://cirg.org/statements/1/) of 2026-11-30 encourages
"hybrids that combine schemes based on different mathematical foundations".

**Planned:** an opt-in `cnsa2` TLS profile. No release has it yet. A `cnsa2`
deployment needs ML-DSA-87 certificates from a private CA: OpenSSL 3.5 and
later make them (`openssl req -x509 -newkey ML-DSA-87`). Let's Encrypt does
not issue ML-DSA certificates yet (see
[certificates and compatible peers](#certificates-and-compatible-peers)).

The project records two more options. The owner has not approved building
either:

- **A FIPS build.** A separate build with aws-lc-rs's `fips` feature, so that
  TLS runs in AWS-LC's FIPS module. The NIST CMVP
  [certificate #5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595),
  "AWS-LC 4 Cryptographic Module (dynamic)" (FIPS 140-3, validated
  2026-11-19), lists ML-KEM among its approved algorithms. The project's
  recommendation is to build it only if regulated deployments need it. It
  would add build tooling, build time and binary size. Today's releases do
  not use FIPS mode.
- **SecP384r1MLKEM1024.** RFC 10024 also defines this hybrid of P-384 and
  ML-KEM-1024. rustls 0.23.46, which sipnab uses, does not have it. When
  rustls has it, the project measures it and then decides whether to offer
  it by default.

## What each connection uses

| Connection | Side | Built in | Key exchange |
|---|---|---|---|
| HEP over TLS: the listener (`--hep-listen-transport tls`) and the sender (`--hep-send-transport tls`) | server and client | [`src/capture/hep.rs`](https://github.com/NormB/sipnab/blob/main/src/capture/hep.rs) | `tls_files::provider()`: the sender offers X25519MLKEM768 first; the listener takes the first group in the agent's list that it has |
| The REST API and its WebSocket routes, MCP over HTTP, and the fleet center (`sipnab fleet serve`) | server | [`src/tls_listener.rs`](https://github.com/NormB/sipnab/blob/main/src/tls_listener.rs) | `tls_files::provider()`: takes the first group in the client's list that it has |
| The metrics endpoint (`--metrics-tls-cert`) | server | [`src/output/prometheus_server.rs`](https://github.com/NormB/sipnab/blob/main/src/output/prometheus_server.rs) | `tls_files::provider()`: takes the first group in the client's list that it has |
| The HTTPS clients: the vCon forwarder (`--vcon-forward`), SCITT, vCon fetch, audio fetch, enrich and `x5u` fetch, fleet members, `sipnab fleet hosts`, `sipnab g729 install` | client | [`src/app/https_client.rs`](https://github.com/NormB/sipnab/blob/main/src/app/https_client.rs) | `tls_files::provider()`: offers X25519MLKEM768 first, with key shares for it and for X25519 |

A test ([`tests/post_quantum_docs_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/post_quantum_docs_test.rs)) fails when a file of sipnab builds
a TLS configuration on the provider and this table does not name it, or
when a row names the provider for a file that does not.

A listener takes the client's order: a client that lists X25519MLKEM768
first gets it, and one that ranks a classical group first gets that group.
sipnab as a client sends its hybrid share and an X25519 share in the first
ClientHello, so a server without the hybrid group agrees on X25519 with no
extra round trip.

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
  - vcon-server 0.4.21 and later log the group each first connection
    agreed. sipnab does not log the group it agreed.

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

3. Connect with the hybrid group alone, and read the group sipnab agreed:

   ```bash
   openssl s_client -connect localhost:8443 -CAfile api.pem -verify_return_error \
     -groups X25519MLKEM768 </dev/null 2>/dev/null \
     | grep -E '^(Negotiated TLS1.3 group|Peer Temp Key|Protocol):'
   ```

   ```text
   Negotiated TLS1.3 group: X25519MLKEM768
   Protocol: TLSv1.3
   ```

4. Connect as a client without the hybrid group would, with X25519 alone.
   sipnab falls back to it:

   ```bash
   openssl s_client -connect localhost:8443 -CAfile api.pem -verify_return_error \
     -groups X25519 </dev/null 2>/dev/null \
     | grep -E '^(Negotiated TLS1.3 group|Peer Temp Key|Protocol):'
   ```

   ```text
   Peer Temp Key: X25519, 253 bits
   Protocol: TLSv1.3
   ```

5. Stop sipnab and remove the files:

   ```bash
   # Run all of these, in order.
   kill %1
   rm api.key api.pem
   ```

Steps 3 and 4 printed these lines against sipnab 0.5.283 with OpenSSL
3.5.7 and with OpenSSL 3.5.10, on 2026-12-04.

## Check that a connection agreed on the hybrid group

sipnab does not log the group a connection agreed. Read it on the other end,
or on the wire.

**The vCon forwarder to vcon-server.** vcon-server 0.4.21 and later log the
first connection that agrees on each group since the server started. Under
systemd:

```bash
sudo journalctl -u vcon-server -o cat | grep 'agree on this key-exchange group'
```

A forwarder on sipnab 0.5.283 or later shows as `group=X25519MLKEM768`.
vcon-server's
[SECURITY.md](https://github.com/NormB/vcon-server/blob/main/SECURITY.md#post-quantum-key-exchange)
has the details.

**Any connection, on the wire.** Capture the handshake on either host and
read the group of the ServerHello with Wireshark's `tshark`. For a HEP sender
to a collector on port 9061:

```bash
sudo tshark -i any -f 'tcp port 9061' -c 20 -Y 'tls.handshake.type == 2' \
  -T fields -e tls.handshake.extensions_key_share_group
```

It prints `4588` for X25519MLKEM768 and `29` for X25519, one line for each
connection.

## When a connection does not agree on the hybrid group

| What you see | Why | What to do |
|---|---|---|
| `Call to SSL_CONF_cmd(-groups, X25519MLKEM768) failed` | The `openssl` command is older than 3.5 and does not have the hybrid group | Run the check from a machine with OpenSSL 3.5 or later |
| Step 3 prints `Negotiated TLS1.3 group: <NULL>` | The handshake failed: with only the hybrid group offered, a server without it has no group in common and ends the handshake (`handshake failure`, without the `2>/dev/null`). sipnab is older than 0.5.283, or a proxy in front of it does not have the hybrid group | Check `sipnab --version`; connect to sipnab's own address, not the proxy's |
| `openssl s_client` exits with 1, and without the `2>/dev/null` it shows `verify error` | `openssl` could not check the certificate, and `-verify_return_error` ends the handshake: the CA file is not the one that issued the certificate, or the name is not the certificate's | Pass the CA that issued the listener's certificate, and connect by a name the certificate holds |
| tshark shows `29` (X25519), `23` (secp256r1) or `24` (secp384r1) for a connection you expected to be hybrid | The other end has no hybrid group, or lists a classical group first; or the connection is TLS 1.2 | Update the other end's TLS library (OpenSSL 3.5 or later, or another with ML-KEM hybrids), or put X25519MLKEM768 first in its list of groups |
| vcon-server logs `group=X25519` for the forwarder | sipnab is older than 0.5.283, or a proxy between them has no hybrid group | Update sipnab; check each proxy on the path |
