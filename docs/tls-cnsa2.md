# Use the CNSA 2.0 TLS profile

`--tls-profile cnsa2` (or `[tls] profile = "cnsa2"`) limits every TLS
listener and client in sipnab to the algorithms of the CNSA 2.0 profile for
TLS 1.3: TLS 1.3, the cipher suite TLS_AES_256_GCM_SHA384, ML-KEM-1024 key
exchange and ML-DSA-87 certificates and signatures. sipnab refuses a peer
that offers anything else and names the requirement the peer did not
meet. Use it where a policy requires CNSA 2.0 algorithms on every link and
every peer can meet them.

The profile follows the algorithm requirements of
[draft-becker-cnsa2-tls-profile-06](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/06/)
(October 30, 2026, an Internet-Draft, not a standard).

On this page:

- [What the profile changes](#what-the-profile-changes)
- [When not to use it](#when-not-to-use-it)
- [Before you start](#before-you-start)
- [Make the certificates with OpenSSL 3.5](#make-the-certificates-with-openssl-35)
- [Make the certificates with wolfCLU 0.2.0](#make-the-certificates-with-wolfclu-020)
- [Configure sipnab](#configure-sipnab)
- [Check that it works](#check-that-it-works)
- [Troubleshooting](#troubleshooting)

## What the profile changes

| What | `hybrid` (the default) | `cnsa2` |
|---|---|---|
| TLS versions | 1.3 and 1.2 | 1.3 only |
| Cipher suites | the rustls aws-lc-rs defaults | TLS_AES_256_GCM_SHA384 (`0x1302`) only |
| Key exchange | X25519MLKEM768, SecP256r1MLKEM768 (from 0.6.0 on), X25519, secp256r1, secp384r1, in that order | ML-KEM-1024 (`0x0202`) only |
| Certificates and handshake signatures | RSA, ECDSA, Ed25519 and the ML-DSA levels | ML-DSA-87 (`0x0906`) only, for the peer's and for sipnab's own |
| sipnab's own certificate and key | any type rustls loads | ML-DSA-87 only; anything else stops sipnab at startup |

The profile applies to every TLS endpoint sipnab has:

- the listeners: HEP over TLS, the REST API and its WebSocket routes, MCP
  over HTTP, the metrics endpoint and the fleet center
  (`sipnab fleet serve`);
- the clients: the HEP sender, the vCon forwarder, SCITT, vCon fetch, audio
  fetch, enrich and `x5u` fetch, fleet members, `sipnab fleet inventory` and
  `sipnab g729 install`.

From 0.6.0 on there is a third profile, `approved`: `hybrid` without X25519
alone and ChaCha20-Poly1305. It has no CNSA 2.0 requirement of its own. See
[The coming default](post-quantum-tls.md#the-coming-default).

A run has one profile. sipnab sets it once at startup, before it builds any
endpoint.

What the profile does not do:

- **No revocation checks.** Section 11 of the draft asks a server, and a
  client that a server asks for a certificate, to provide certificate status
  through CRL distribution points or OCSP. sipnab does not read certificate
  revocation lists, does not ask OCSP responders and does not staple OCSP
  responses, under either profile.
- **No DTLS.** sipnab has no DTLS endpoint; section 13 of the draft does not
  apply.

## When not to use it

- **A peer without ML-KEM-1024 cannot connect.** There is no classical
  fallback: sipnab refuses a client that offers only X25519, or only the
  hybrid X25519MLKEM768. Every peer must offer TLS 1.3, ML-KEM-1024,
  TLS_AES_256_GCM_SHA384 and ML-DSA-87. Keep the `hybrid` default when one
  of them cannot. Failing closed is a choice sipnab makes for this
  profile. Section 5 of the draft requires a session to fail when CNSA
  compliance is not achieved only "if interoperability with
  non-CNSA-compliant clients or servers is not intended". `cnsa2` serves
  that case and has no mode that accepts other peers.
- **The key exchange rests on ML-KEM alone.** The default `hybrid` profile
  combines X25519 with ML-KEM-768 so that, by design, its shared secret
  stays secure while either algorithm is unbroken
  ([draft-ietf-tls-hybrid-design](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/)).
  `cnsa2` has no X25519 part. The Cryptography Incident
  Review Group's
  [statement of November 30, 2026](https://cirg.org/statements/1/) says "At
  present, the reported attack falls far short of compromising the current
  NIST standards", recommends that adopters "choose the highest security
  level each application can support", and says "We also encourage hybrids
  that combine schemes based on different mathematical foundations". The
  `cnsa2` profile uses the highest ML-KEM level and no hybrid.
- **A public CA certificate does not work.** Let's Encrypt does not issue
  ML-DSA certificates yet: its post of December 3, 2026,
  [Cryptographic Algorithm Plans and Recommendations](https://letsencrypt.org/2026/12/03/crypto-algorithms),
  lists ECDSA P-256 and P-384 and RSA end-entity certificates. The same post
  says Let's Encrypt is "aiming to make MTCs generally available in early
  February 2027". A Merkle Tree Certificate is an X.509 certificate whose
  signature is a Merkle tree proof (`id-alg-mtcProof`), not an ML-DSA-87
  signature, and `cnsa2` accepts only certificates whose key and signature
  are ML-DSA-87. So `cnsa2` needs a private CA, made as below.
  The `hybrid` default works with Let's Encrypt ECDSA and RSA certificates
  as before;
  [Reach sipnab from outside your network](mcp-estate.md#reach-sipnab-from-outside-your-network)
  shows one issued with certbot.

## Before you start

On this host:

- sipnab built with the features of the endpoints you use (`hep`, `api`,
  `mcp-http`, `metrics`, `vcon`, `g729`); the `full` feature set has them
  all.
- OpenSSL 3.5 or later, or wolfCLU 0.2.0 with OpenSSL 3.5, to make the
  certificates. OpenSSL 3.0 has no ML-DSA. The commands below ran as shown
  with OpenSSL 3.5.10 and wolfCLU 0.2.0 on wolfSSL 5.9.4, on 2026-12-04. To
  run them without installing anything, [`scripts/cnsa2-fixtures.sh`](https://github.com/NormB/sipnab/blob/main/scripts/cnsa2-fixtures.sh) runs
  the same commands in a Debian 13 container pinned by digest.

On every other system that connects to sipnab, or that sipnab connects to:

- TLS 1.3 with ML-KEM-1024, TLS_AES_256_GCM_SHA384 and ML-DSA-87, offered
  together. Check each peer's TLS library before you switch: a HEP
  collector or sender, vcon-server, API and MCP clients, the Prometheus
  server that scrapes the metrics endpoint, and fleet members or the center.
- The private CA certificate, which each peer must trust in place of the
  public CA bundle.

## Make the certificates with OpenSSL 3.5

Check the version first:

```bash
openssl version
```

It must print 3.5 or later.

1. Make the ML-DSA-87 key of the CA:

   ```bash
   openssl genpkey -algorithm ML-DSA-87 -out ca.key
   ```

   Then its self-signed certificate:

   ```bash
   openssl req -x509 -new -key ca.key -days 3650 \
       -subj "/O=Example/CN=Example CNSA 2.0 CA" \
       -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
       -addext "keyUsage=critical,keyCertSign,cRLSign" \
       -out ca.pem
   ```

2. Write the leaf extensions into a file named `leaf.ext`:

   ```text
   [leaf]
   basicConstraints = critical,CA:FALSE
   keyUsage = critical,digitalSignature
   ```

3. Make the server's key:

   ```bash
   openssl genpkey -algorithm ML-DSA-87 -out server.key
   ```

   Its certificate request, with its names and `serverAuth`:

   ```bash
   openssl req -new -key server.key -subj "/O=Example/CN=sipnab.example.com" \
       -addext "subjectAltName=DNS:sipnab.example.com,IP:192.0.2.10" \
       -addext "extendedKeyUsage=serverAuth" \
       -out server.csr
   ```

   And sign it with the CA:

   ```bash
   openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days 825 \
       -set_serial 2 -copy_extensions copyall \
       -extfile leaf.ext -extensions leaf -out server.pem
   ```

4. For mutual TLS, make a client certificate the same way, with
   `clientAuth`. The key:

   ```bash
   openssl genpkey -algorithm ML-DSA-87 -out client.key
   ```

   The request:

   ```bash
   openssl req -new -key client.key -subj "/O=Example/CN=client.example.com" \
       -addext "subjectAltName=DNS:client.example.com" \
       -addext "extendedKeyUsage=clientAuth" \
       -out client.csr
   ```

   The certificate:

   ```bash
   openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -days 825 \
       -set_serial 3 -copy_extensions copyall \
       -extfile leaf.ext -extensions leaf -out client.pem
   ```

5. Check the chain:

   ```bash
   openssl verify -CAfile ca.pem server.pem client.pem
   ```

   It prints `server.pem: OK` and `client.pem: OK`.

6. Make the keys readable by their owner only:

   ```bash
   chmod 600 ca.key server.key client.key
   ```

   Keep `ca.key` off the hosts that run sipnab.

Use a new serial number for each certificate the CA signs.

## Make the certificates with wolfCLU 0.2.0

wolfCLU 0.2.0 (on wolfSSL 5.9.4, checked 2026-12-04) can make the CA
certificate and the certificate requests, from keys OpenSSL 3.5 made. It
cannot do the rest:

- **It cannot use its own ML-DSA keys.** A key from
  `wolfssl genkey ml-dsa -level 5` makes `wolfssl req` exit with
  `Error returned: -1.` and no other message. wolfCLU writes the key without
  the seed that OpenSSL writes, and wolfSSL then has no public key for it.
  sipnab itself loads such a key and signs with it. Only the wolfCLU
  commands cannot use it.
- **It cannot sign a leaf with an ML-DSA CA.** `wolfssl ca` with an ML-DSA
  CA key prints `keytype needs added to wolfCLU_CertSignSetCA`, exits 0 and
  writes a file that is not a certificate. OpenSSL signs the leaves instead.
- **It cannot compute a subject key identifier for an ML-DSA key**, and it
  writes `CA:FALSE` when `basicConstraints` holds a `pathlen`. Leave both
  out of its configuration.

The steps:

1. Make the three keys with OpenSSL 3.5, one command each:

   ```bash
   openssl genpkey -algorithm ML-DSA-87 -out ca.key
   ```

   ```bash
   openssl genpkey -algorithm ML-DSA-87 -out server.key
   ```

   ```bash
   openssl genpkey -algorithm ML-DSA-87 -out client.key
   ```

2. Write the extensions of the CA into a file named `wolfclu-ca.conf`:

   ```text
   [ req ]
   distinguished_name = req_distinguished_name
   prompt = no

   [ req_distinguished_name ]
   O = Example

   [ v3_ca ]
   basicConstraints = critical,CA:TRUE
   keyUsage = critical,keyCertSign,cRLSign
   ```

3. Make the CA certificate with wolfCLU:

   ```bash
   wolfssl req -new -x509 -key ca.key -days 3650 \
       -subj "O=Example/CN=Example CNSA 2.0 CA" \
       -config wolfclu-ca.conf -extensions v3_ca -out ca.pem
   ```

   Then the server's request:

   ```bash
   wolfssl req -new -key server.key -subj "O=Example/CN=sipnab.example.com" -out server.csr
   ```

   And the client's:

   ```bash
   wolfssl req -new -key client.key -subj "O=Example/CN=client.example.com" -out client.csr
   ```

4. Write the leaf extensions into `leaf.ext`. The requests carry no names,
   so the file sets them:

   ```text
   [server]
   basicConstraints = critical,CA:FALSE
   keyUsage = critical,digitalSignature
   extendedKeyUsage = serverAuth
   subjectAltName = DNS:sipnab.example.com,IP:192.0.2.10

   [client]
   basicConstraints = critical,CA:FALSE
   keyUsage = critical,digitalSignature
   extendedKeyUsage = clientAuth
   subjectAltName = DNS:client.example.com
   ```

5. Sign the requests with OpenSSL 3.5, using the wolfCLU CA certificate.
   The server's:

   ```bash
   openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days 825 \
       -set_serial 2 -extfile leaf.ext -extensions server -out server.pem
   ```

   The client's:

   ```bash
   openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -days 825 \
       -set_serial 3 -extfile leaf.ext -extensions client -out client.pem
   ```

6. Check the chain with wolfCLU:

   ```bash
   wolfssl verify -CAfile ca.pem server.pem
   ```

   And with OpenSSL, which prints `server.pem: OK` and `client.pem: OK`:

   ```bash
   openssl verify -CAfile ca.pem server.pem client.pem
   ```

7. Make the keys readable by their owner only:

   ```bash
   chmod 600 ca.key server.key client.key
   ```

## Configure sipnab

Give each listener the ML-DSA-87 chain (the leaf, then the CA) and key, and
each client the CA file, as without the profile. Then set the profile, in
the configuration file:

```toml
[tls]
profile = "cnsa2"
```

or for one run, which overrides the file. Put the leaf and the CA in one
chain file:

```bash
cat server.pem ca.pem > chain.pem
```

Then start the listener:

```bash
sipnab -N -L 192.0.2.10:9063 --hep-listen-transport tls \
  --hep-tls-cert chain.pem --hep-tls-key server.key \
  --hep-allow 192.0.2.20 --tls-profile cnsa2
```

A HEP sender trusting the private CA:

```bash
sipnab -N -I sample-call.pcap --hep-send 192.0.2.10:9063 --hep-send-transport tls \
  --hep-tls-ca ca.pem --tls-profile cnsa2 --no-cli-print
```

`sipnab fleet serve` and `sipnab fleet inventory` read no configuration
file, so give them `--tls-profile cnsa2`. `sipnab g729 install` reads
`[tls] profile` from the configuration file.

sipnab refuses to start under `cnsa2` when a listener's certificate or key
is not ML-DSA-87, naming the file and the algorithm it found.

## Check that it works

1. Connect with OpenSSL 3.5 offering the profile, checking the certificate
   against the CA and the name sipnab's certificate carries:

   ```bash
   openssl s_client -connect 192.0.2.10:9063 -CAfile ca.pem \
       -verify_hostname sipnab.example.com -verify_return_error -tls1_3 \
       -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384 -sigalgs mldsa87 </dev/null
   ```

   With OpenSSL 3.5.10 its output includes these lines:

   ```text
   Peer signature type: mldsa87
   Negotiated TLS1.3 group: MLKEM1024
   New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
   Verify return code: 0 (ok)
   ```

   Then print its exit status, which must be `0`:

   ```bash
   echo $?
   ```

   Read `Verify return code` and the exit status, not the group line alone.
   OpenSSL prints the group line even when verification fails: with a name
   the certificate does not carry, it still prints
   `Negotiated TLS1.3 group: MLKEM1024`, then
   `Verify return code: 62 (hostname mismatch)`, and exits 1. Do not pipe
   the command into another one before reading its exit status.

2. Connect with a client that offers only the hybrid group:

   ```bash
   openssl s_client -connect 192.0.2.10:9063 -CAfile ca.pem -brief -tls1_3 \
       -groups X25519MLKEM768 </dev/null
   ```

   It fails with `ssl/tls alert handshake failure` (alert 40), and
   sipnab's debug log (`SIPNAB_LOG=debug`) says why:

   ```text
   HEP TLS handshake with 192.0.2.20 failed: peer is incompatible: NoKxGroupsInCommon: the CNSA 2.0 TLS profile (cnsa2) allows only ML-KEM-1024 key exchange (group 0x0202), and the two ends have none in common
   ```

3. Capture 30 seconds of handshakes:

   ```bash
   tshark -i any -f "tcp port 9063" -w cnsa2.pcapng -a duration:30
   ```

   Then read what the server chose:

   ```bash
   tshark -r cnsa2.pcapng -Y "tls.handshake.type == 2" -T fields \
       -e tls.handshake.extensions_key_share_group -e tls.handshake.ciphersuite
   ```

   Each ServerHello prints `514` (`0x0202`, ML-KEM-1024) and `0x1302`
   (TLS_AES_256_GCM_SHA384).

4. From a source checkout, [`scripts/cnsa2-interop.sh`](https://github.com/NormB/sipnab/blob/main/scripts/cnsa2-interop.sh) runs these checks
   against a local sipnab, with OpenSSL 3.5.10 and the wolfSSL 5.9.4 example
   client and server in containers, in both directions, and prints `PASS` or
   `FAIL` for each. It needs Docker and tshark; CI does not run it.

## Connect a wolfSSL 5.9.4 peer

wolfSSL is a separate program here: sipnab does not link it. Its
`LICENSING` file offers it under GPL-3.0, under GPL-2.0 when combined with
the software that file lists, or under a commercial license. Checked with wolfSSL 5.9.4 on 2026-12-04, its example client and
server need these build options beyond ML-DSA and ML-KEM:

- `--enable-tls-mlkem-standalone`: without it, wolfSSL 5.9.4 offers ML-KEM
  in TLS only inside hybrid groups, and the examples refuse
  `--pqc ML_KEM_1024` with `invalid post-quantum KEM specified`.
- `--enable-ticket-nonce-malloc`, when session tickets are on
  (`--enable-session-ticket`, or `--enable-opensslall`, which
  `--enable-wolfclu` turns on): without it, wolfSSL 5.9.4 accepts a TLS 1.3
  session ticket nonce of at most 8 bytes. sipnab sends 32 (rustls, its TLS
  library, makes every ticket nonce 32 bytes), so the client's
  first read after the handshake fails with `-425` (`The security parameter
  is invalid`).

1. Configure wolfSSL 5.9.4 in its source directory:

   ```bash
   ./configure --enable-dilithium --enable-mlkem --enable-tls13 \
       --enable-tls-mlkem-standalone --enable-session-ticket \
       --enable-ticket-nonce-malloc
   ```

   Then build it:

   ```bash
   make
   ```

2. Connect the example client to a sipnab listener, from the wolfSSL source
   directory:

   ```bash
   ./examples/client/client -h 192.0.2.10 -p 9063 -v 4 \
       -l TLS13-AES256-GCM-SHA384 --pqc ML_KEM_1024 -A ca.pem
   ```

   It prints `SSL version is TLSv1.3`, `SSL cipher suite is
   TLS_AES_256_GCM_SHA384`, `SSL curve name is ML_KEM_1024`, and a
   `Session Ticket CB` line for each ticket sipnab sends. The client then
   sends a test line and waits for a reply. sipnab's HEP listener never
   replies and closes a stream that is not HEP, so after a good handshake
   the client ends with `SSL_read reply error -397, Peer closed underlying
   transport` and exits 1.

3. Send HEP from sipnab to the example server:

   ```bash
   ./examples/server/server -p 9063 -v 4 -l TLS13-AES256-GCM-SHA384 \
       --pqc ML_KEM_1024 -c server.pem -k server.key -d -b -e
   ```

   ```bash
   sipnab -N -I sample-call.pcap --hep-send 192.0.2.30:9063 --hep-send-transport tls \
       --hep-tls-ca ca.pem --tls-profile cnsa2 --no-cli-print
   ```

   The server prints the same three lines. `-d` turns off its client
   certificate check. `-b` makes it listen on every interface, not on
   127.0.0.1 alone. `-e` keeps the connection open and echoes what it
   receives: without it the server answers the first record and closes,
   so the HEP packets sipnab sends after that fail.

## Troubleshooting

sipnab puts the setting and the file before each startup message, for
example `--hep-tls-cert: server.pem: ` before the first row's text. The
algorithm names in these rows are examples. sipnab names the one it found.

| Message | Cause | What to do |
|---|---|---|
| `the CNSA 2.0 TLS profile (cnsa2) needs an ML-DSA-87 certificate: the certificate has an ECDSA P-256 public key` | The listener's certificate is not ML-DSA-87. sipnab does not start. | Issue an ML-DSA-87 certificate from the private CA, or keep `hybrid`. |
| `the CNSA 2.0 TLS profile (cnsa2) needs an ML-DSA-87 certificate: certificate 2 of the chain is signed with ECDSA with SHA-256` | Another algorithm signed a CA certificate in the chain. sipnab does not start. | Make every certificate in the chain ML-DSA-87, signed with ML-DSA-87. |
| `the CNSA 2.0 TLS profile (cnsa2) accepts only an ML-DSA-87 private key; this key is ML-DSA-65` | The key file holds another key type, or another ML-DSA level. sipnab does not start. | Use the ML-DSA-87 key that matches the certificate. |
| `the CNSA 2.0 TLS profile (cnsa2) allows only ML-KEM-1024 key exchange (group 0x0202), and the two ends have none in common` | The peer does not offer ML-KEM-1024: for example a client with only X25519 or X25519MLKEM768. | Enable ML-KEM-1024 on the peer, or keep `hybrid`. |
| `the CNSA 2.0 TLS profile (cnsa2) allows only the cipher suite TLS_AES_256_GCM_SHA384 (0x1302), and the two ends have none in common` | The peer has disabled TLS_AES_256_GCM_SHA384. | Enable it on the peer. |
| `the CNSA 2.0 TLS profile (cnsa2) allows only TLS 1.3, and the peer does not offer it` | The peer offers TLS 1.2 or older only. | Enable TLS 1.3 on the peer. |
| `the CNSA 2.0 TLS profile (cnsa2) allows only ML-DSA-87 certificates and handshake signatures (0x0906), and the peer's certificate or signature uses another algorithm` | The peer's certificate, or a client certificate, is not ML-DSA-87. | Issue the peer an ML-DSA-87 certificate. |
| `the peer refused the handshake; under the CNSA 2.0 TLS profile (cnsa2) sipnab offers only TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024 and ML-DSA-87, so the peer may not support the profile` | The peer sent an alert without a reason sipnab can name. | Check the peer's log; it usually lacks one of the four algorithms. |
| `wolfssl req` prints `Error returned: -1.` | The key came from `wolfssl genkey ml-dsa`. | Make the key with OpenSSL 3.5 ([wolfCLU 0.2.0](#make-the-certificates-with-wolfclu-020)). |

sipnab logs a handshake it refuses as a server at debug, with the reason.
Run with `SIPNAB_LOG=debug` in the environment to see it. A client refusal is in the error the client
reports, such as the HEP export summary.
