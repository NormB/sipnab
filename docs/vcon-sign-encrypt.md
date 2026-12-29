# Sign and encrypt vCons

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

A signature lets a receiver see that nobody changed a container, and who wrote
it. Encryption lets only the holder of a key read it. sipnab does both for the
containers that a [rule](vcon-rules.md) writes.

Encrypt when the containers hold audio or personal data. When a receiver must check them but may read them, go to
[Sign without encrypting](#sign-without-encrypting).

## Before you start

- **A sipnab binary with the `vcon` feature.** `sipnab --version` lists it. The
  release packages have it, the static musl build does not. See
  [Check that the binary carries the export](vcon.md#check-that-the-binary-carries-the-export).
- **A signing key and its certificate.** The receiver needs the certificate.
- **The receiver's certificate,** to encrypt. Only the holder of its private key
  can read the containers. You cannot, unless you add a certificate of your own.
- **`openssl`,** to make test keys for the example.
- **No change on any other system.** You give the receiver your certificate, and
  the receiver gives you theirs.

## Encrypt one call, and read it back

This makes two test keys, one that signs and one that reads. Use them for this
example only:

```sh
# Run all of these, in order.
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=vcon signer" -keyout signing.key -out signing.crt
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=vcon reader" -keyout reader.key -out reader.crt
```

Save this as `seal.toml`:

```toml
[[vcon.rule]]
name       = "sealed"
when       = "state == 'Completed'"
dir        = "sealed"
encrypt_to = "reader.crt"
sign_key   = "signing.key"
sign_cert  = "signing.crt"
```

```sh
sipnab -N -I sip-rtp-g711.pcap --config seal.toml --no-cli-print --quiet
```

```text
[[vcon.rule]] 'sealed': Wrote 1 vCon container(s) to 'sealed'.
```

If sipnab warns that the configuration file is group-writable, run
`chmod g-w` on the file. The run still works, but every member of the file's
group could change what sipnab does.

## Check that it worked

Read the directory with the reader's key:

```sh
sipnab -N -I sealed --vcon-key reader.key --report --no-cli-print --quiet
```

The row of the container says `read` and `encrypted`, and the totals say:

```text
Totals: 1 container(s): 1 read, 0 skipped
```

## Encrypt what a rule writes

A rule with `encrypt_to` writes each container in the encrypted form of
[draft-ietf-vcon-vcon-core-05 section 6.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3).
So the spool, the forwarder's directories and the store hold nothing a reader
without the key can open:

```toml
[[vcon.rule]]
name       = "support"
when       = "@support"
dir        = "/var/spool/sipnab-vcon/support"
audio      = "inline"
encrypt_to = "/etc/sipnab/vcon-recipient.crt"
sign_key   = "/etc/sipnab/vcon-signing.key"
sign_cert  = "/etc/sipnab/vcon-signing.crt"
```

The draft requires the producer to sign a container before it encrypts it. So the
rule does both, in this order:

- sipnab signs the container with `sign_key` (JWS: `RS256` with an RSA key).
  - The signature carries the `sign_cert` chain in `x5c`, in the signature's unprotected `header`.
    - [core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2) requires it there.
  - The protected header holds `alg`.
- sipnab encrypts that signed container to the RSA key in the `encrypt_to`
  certificate.
  - It uses JWE: `RSA-OAEP` for the content key, `A256CBC-HS512` for the
    content.
  - It uses a fresh content key for every write.

**Compress before encrypting.**

- `compress = "gzip"` compresses the vCon with gzip ([RFC 1952](https://www.rfc-editor.org/rfc/rfc1952.html)) before sipnab signs it.
  - The JWS payload is then the gzip of the vCon, and the signature covers those bytes.
  - [core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2) allows this.
  - The encrypted form then names `cty: "application/vcon+gzip"`, the second value [section 6.3.1](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3.1) lists.
- Encrypted data does not compress, so a rule that wants a smaller file compresses before encryption.
- [Section 7.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-7.2) says applications SHOULD accept a gzip vCon and need not send one.
- `compress = "none"`, the default, writes the vCon uncompressed.
- sipnab writes no JWE `zip` header.

The file holds the JWE: `unprotected`, `recipients`, `iv`, `ciphertext` and
`tag`.

- Its `unprotected` header carries:
  - the container's `uuid`;
  - `enc: "A256CBC-HS512"`;
  - `cty: "application/vcon"`, or `application/vcon+gzip` with `compress = "gzip"`.
  - [core-05 section 6.3.1](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3.1) lists these.
  - A store and the forwarder's replace URL can use the uuid without the key.
- Each recipient's `header` carries `alg: "RSA-OAEP"`.
- With nothing left for a protected header to hold, the JWE has no `protected` member.
- sipnab's readers and the fetcher also open a container that carries `alg`
  and `enc` in a JWE `protected` member.
- They open one with `x5c` in the signature's protected header alone when
  the vCon inside names `0.4.0`
  ([The headers of a signed or encrypted `0.5.0` container](vcon-analyze.md#the-headers-of-a-signed-or-encrypted-050-container)).
- sipnab names each file `<uuid>.vcon.json` rather than after the Call-ID.
  - A Call-ID can carry host names and addresses, and the file name is not encrypted.

**Decrypt one.**

- The recipient opens the container with the private key of
  the `encrypt_to` certificate.
- Then the recipient verifies the signature against the
  certificate in `x5c`.
- sipnab reads it back with `-I` and `--vcon-key`
  ([A signed, encrypted or compressed container](vcon-analyze.md#a-signed-encrypted-or-compressed-container)).
- The working group's reference tool is the `vcon`
  command of [vcon-dev/vcon](https://github.com/vcon-dev/vcon).
  - It does this with `vcon decrypt <key> <cert>` and then `vcon verify <ca cert>`.

**Encrypt to several recipients.** `encrypt_to` takes a list of
certificates. sipnab encrypts the container once, with one content key, and
writes one entry per certificate in its `recipients` array
([RFC 7516 section 7.2.1](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1)).
Each recipient opens it with its own private key:

```toml
[[vcon.rule]]
name       = "support"
when       = "@support"
dir        = "/var/spool/sipnab-vcon/support"
encrypt_to = ["/etc/sipnab/vcon-store.crt", "/etc/sipnab/vcon-legal.crt"]
sign_key   = "/etc/sipnab/vcon-signing.key"
sign_cert  = "/etc/sipnab/vcon-signing.crt"
```

**Audio by URL.** With `audio = "url"`, an encrypting rule writes the audio
beside the container as its own JWE:

- sipnab encrypts it to the same `encrypt_to` certificates as the container, with one `recipients` entry for each.
  - Its plaintext is the WAV, or the Ogg Opus stream with `audio_format = "opus"`.
  - Its `unprotected` header carries `cty`, the media type of that plaintext, and no `uuid`.
  - sipnab encrypts it and does not sign it. The signed container names its `content_hash`.
- sipnab names it `<content_hash>.wav.jwe` or `<content_hash>.ogg.jwe`, by the hash of the file as written.
  - The name carries no Call-ID, for the reason the container's does not.
- The container's recording names:
  - `url`: `audio_url_base` followed by that file name;
  - `mediatype`: the media type of the audio inside, `audio/x-wav` or `audio/ogg`;
  - `content_hash`: the hash of the file as written, which is the ciphertext.
- Why the hash covers the ciphertext:
  - [core-05 section 2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-2.2) defines the hash over the body of the content at the `url`, and the body your storage serves is the JWE.
  - The draft does not say whether `mediatype` describes that body or the media inside it. sipnab names the media inside, which a reader needs after decrypting.
- Each write uses a fresh content key, so each write of a call writes a new file.
  - sipnab deletes none of them.
  - Under `sealed_updates = "new-uuid"`, the earlier instances name the earlier files. Under `same-uuid`, nothing names them.
- To read one, `--vcon-audio-fetch` fetches the file, checks its SHA-512 against the container's `content_hash`, and decrypts it with the private key of the `encrypt_to` certificate. See [Fetch the audio a vCon names](vcon-deliver.md#fetch-the-audio-a-vcon-names).
  - `--vcon-fetch` fetches containers. It does not fetch the URLs inside them.

**What the keys must be.**

- `encrypt_to` and `sign_cert` hold PEM certificates. Each key is RSA, at
  least 2048 bits, or EC on the P-256 curve.
  - An RSA `sign_key` is 2048 to 8192 bits, and its public exponent is at
    least 65537: `MIN_RSA_SIGNING_EXPONENT_BITS` (17) bits.
  - An RSA recipient's entry names `alg: "RSA-OAEP"`, the value core-05
    section 6.3.3 names.
  - An EC recipient's entry names `alg: "ECDH-ES+A256KW"` and carries the
    `epk`, the ephemeral key sipnab agreed the key-encryption key with
    ([RFC 7518 section 4.6](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6)).
    sipnab wraps the content key with AES key wrap
    ([RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.html)).
- `sign_key` is a PEM private key, readable by its owner only:
  - RSA (`PRIVATE KEY` or `RSA PRIVATE KEY`), which signs `RS256`, the value
    core-05 section 6.2.2 names;
  - EC P-256 (`PRIVATE KEY` or `EC PRIVATE KEY`), which signs `ES256`
    ([RFC 7518 section 3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4)).
    Section 6.2.2 says `alg` SHOULD be `RS256`, so a reader that knows only
    `RS256` cannot verify it. See [Which key to choose](#which-key-to-choose).
  - ML-DSA (`PRIVATE KEY`), from 0.6.0 on, the post-quantum signature of
    [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). It signs
    `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, after its parameter set
    ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).
  - The first certificate in `sign_cert` must be that key's certificate.
- A reader verifies a signature with the algorithm of the certificate's key.
  sipnab refuses an `alg` that is not that algorithm.
- `--vcon-key` and `--vcon-fetch-decrypt-key` take an RSA or an EC P-256
  private key, and open the entry for that key. From 0.6.0 on, an RSA key
  has to have 2048 to 8192 bits, as for `encrypt_to`.
- **Install the latest release. It contains the current security fixes.**
  [Get the latest release](https://github.com/NormB/sipnab/releases/latest).
- sipnab does not check who issued either certificate or when it expires.
  - Whoever decrypts a container decides whether to trust the signer's chain.
  - The fetcher checks it with `--vcon-fetch-signer-ca` and
    `--vcon-fetch-signer-sha256` (see [Check who signed it](vcon-deliver.md#check-who-signed-it)).

**What it refuses at startup**, naming the rule:

- `encrypt_to` without `sign_key` and `sign_cert`, or either of those without
  `encrypt_to`
- a key or certificate file that sipnab cannot read, that holds no key or certificate,
  or that holds a key sipnab cannot use there: `sign_key` takes RSA of at least
  2048 bits, EC P-256 or ML-DSA, and `encrypt_to` takes RSA or EC P-256
- an RSA `sign_key` under 2048 bits, which the refusal names with its size;
  one over 8192 bits; or one whose public exponent is under 65537
- an empty `encrypt_to` list
- a `sign_cert` whose first certificate is not the certificate of `sign_key`
- a `sign_key` that other users can read (`chmod 600` it)
- a `compress` other than `none` or `gzip`, or `compress` on a rule without
  `encrypt_to`

Every other rule key works with `encrypt_to`.

- A `live = true` rule writes a new encrypted container each time the call
  changes. [When an encrypted call changes](#when-an-encrypted-call-changes)
  says what that container is.
- Enrichment services receive the call before sipnab encrypts it, as without `encrypt_to`.

**Set the keys once for every rule.** `encrypt_to`, `sign_key`, `sign_cert`
and `compress` in the `[vcon]` section are the values of each rule that does
not set its own. A rule's own value overrides the section's, key by key:

```toml
[vcon]
encrypt_to = "/etc/sipnab/vcon-recipient.crt"
sign_key   = "/etc/sipnab/vcon-signing.key"
sign_cert  = "/etc/sipnab/vcon-signing.crt"
compress   = "gzip"

[[vcon.rule]]
name = "support"
when = "@support"
dir  = "/var/spool/sipnab-vcon/support"

[[vcon.rule]]
name       = "legal"
when       = "@legal"
dir        = "/var/spool/sipnab-vcon/legal"
encrypt_to = "/etc/sipnab/vcon-legal.crt"
compress   = "none"
```

Here both rules sign with the section's key. `support` encrypts to the
section's certificate with gzip, and `legal` to its own certificate without
it. A rule encrypts when it has an `encrypt_to`, its own or the section's, so
with `[vcon] encrypt_to` set every rule encrypts. The section's `sign_key`,
`sign_cert` and `compress` apply only to a rule that encrypts: without
`[vcon] encrypt_to`, a rule with no `encrypt_to` of its own writes the
unsigned form. The rule `--export-vcon-when` with `--export-vcon-dir` makes
takes none of them. sipnab refuses at startup a `[vcon] compress` other than
`none` or `gzip`. `sealed_updates` is not one of the section's keys: each rule
sets its own.

### Which key to choose

Use RSA keys of at least 2048 bits, for `sign_key` and for every `encrypt_to`
certificate.

- They write the algorithms core-05 recommends:
  - `RS256` for the signature, which
    [section 6.2.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.2)
    says `alg` SHOULD be;
  - `RSA-OAEP` for each recipient, with `A256CBC-HS512` for the content, which
    [section 6.3.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.3.3)
    says a producer SHOULD use.
- A reader that implements only those algorithms verifies and opens what
  sipnab writes.
  - vcon-server 0.5.0 verifies `RS256` against its `signatures.trusted_keys`
    ([Store sipnab's vCons in vcon-server](vcon-server-store.md#signed-and-encrypted-containers)).
- An EC P-256 key still works, and writes what it wrote before: it signs
  `ES256` and takes `ECDH-ES+A256KW`. Both are outside the draft's SHOULD.
  - sipnab logs one warning at startup for each rule with an EC key. The
    warning names the algorithm the draft recommends and the RSA key that
    writes it.
  - `--vcon-resign-key` with an EC key logs the same warning.
  - Choose EC only for readers you know verify `ES256` and open
    `ECDH-ES+A256KW`, such as sipnab.
- sipnab reads both, whichever key it signs with: `RS256` and `ES256`
  signatures, and `RSA-OAEP`, `ECDH-ES+A256KW` and `ECDH-ES` recipients.
- From 0.6.0 on, choose an ML-DSA key for `sign_key` when a signature has to
  hold against a quantum computer, such as in an archive you keep for
  many years. See [Use a post-quantum signature](#use-a-post-quantum-signature).

### Use a post-quantum signature

Whoever has a large quantum computer can forge RSA and ECDSA signatures. ML-DSA
([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) resists one. From 0.6.0 on, sipnab signs with it wherever it signs a
vCon or a statement: `sign_key` of a rule, `--vcon-resign-key` and
`--vcon-forward-scitt-sign-key`. It verifies it wherever it reads a signature.

Make a key and a certificate with OpenSSL 3.5 or later:

```sh
openssl req -x509 -newkey ML-DSA-65 -noenc -days 365 -subj "/CN=sipnab signer" -keyout signer.key -out signer.crt
```

- The key decides the algorithm: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, the
  JOSE names of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html). The
  certificate is as [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)
  describes. sipnab reads a key file with the seed, the expanded key or both.
- `ML-DSA-65` is a good first choice. `ML-DSA-87` is stronger and larger.
- The signature is larger: 3309 bytes for `ML-DSA-65`, against 256 bytes for
  RSA with 2048 bits. The certificate in `x5c` grows too.
- core-05 section 6.2.2 says `alg` SHOULD be `RS256`, so sipnab logs the
  warning it logs for an EC key. A reader has to know RFC 9964 to verify the
  signature. Earlier releases of sipnab refuse it, and so does vcon-server
  0.5.0.
- **Encryption stays classical.** There is no final standard that says how to
  encrypt JOSE, and so a vCon, with ML-KEM (FIPS 203). sipnab makes no format
  of its own, and refuses an ML-DSA certificate in `encrypt_to`. Whoever keeps
  an encrypted vCon now can read it once a quantum computer breaks RSA or
  P-256. Keep encrypted containers where only their readers can copy them.

### Which signature algorithms count

From 0.6.0 on, `--signature-algorithms` or `[signatures] algorithms` names the
signature algorithms that count. Without it, every one that sipnab knows does:
`RS256`, `ES256`, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. To refuse every
signature that a quantum computer can forge:

```toml
[signatures]
algorithms = ["ML-DSA-65", "ML-DSA-87"]
```

The list alone does not say who signed. An unsigned vCon, or one signed with
anyone's ML-DSA key, still passes. Use it with `--vcon-signer-ca` or
`--vcon-signer-sha256`, which refuse both.

- **sipnab refuses a signed vCon** whose signature uses another algorithm, and
  the message names the algorithm and the setting. sipnab never reads it as if
  it had no signature.
  - Where a vCon has several signatures, one allowed signature that verifies is
    enough. The ones by another algorithm count for nothing, also by one that
    sipnab does not know.
  - The list judges the outermost signed layer. sipnab reads an old
    `RS256` vCon inside a layer that ML-DSA signed, because the outer signature
    covers all of its bytes.
  - With `--vcon-signer-ca` or `--vcon-fetch-signer-ca`, an allowed
    algorithm must have signed the certificates of the signer's chain too: `RS256`
    stands for RSA signatures and `ES256` for ECDSA.
- **A signing key** of another algorithm stops the run before anything is
  signed: `sign_key`, `--vcon-resign-key`, `--vcon-forward-scitt-sign-key`.
- To sign old containers again with ML-DSA, allow both for that run:
  `--vcon-resign old.vcon.json --signature-algorithms RS256,ML-DSA-65`.
- sipnab logs the list at startup, and the algorithm of each signature: in the
  `Opened from` sentence of [A signed, encrypted or compressed container](vcon-analyze.md#a-signed-encrypted-or-compressed-container), in the
  answers that carry `signature_algorithm`, and in the `algorithm` of a
  [SCITT statement](vcon-deliver.md#register-lifecycle-statements-with-a-transparency-service).
- The setting is about the signatures on vCons and statements. TLS has its
  own, [`--tls-profile`](post-quantum-tls.md).

### When an encrypted call changes

A rule rewrites a call's container when the call changes after sipnab wrote it.

- A `live = true` rule rewrites it on every change.
- Any other rule on a live capture rewrites it on a late change. A `BYE` after
  an idle write is one. A retransmitted final response is another.

[Section 4.1.9 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.9)
rules that out for a signed or encrypted container.

- A change invalidates the container.
- So the draft requires a new vCon instance version for each change.
- It says the new version SHOULD name the prior one by its uuid.
- A rule without `encrypt_to` writes the unsigned form. The draft lets a
  producer modify that form, so such a rule rewrites it in place.

`sealed_updates` sets what an encrypting rule does instead. A rule that does
not set it uses `new-uuid`, whether its `encrypt_to` is its own or the
section's.

| Value | What the rule writes |
|-------|----------------------|
| `new-uuid` (the default) | Each later version of the call is a new instance in a new file, `<uuid>.vcon.json`. Its `amended_from` object names the uuid of the version before it. It keeps the first version's `created_at`, and its `updated_at` is when sipnab wrote it. The earlier files stay |
| `same-uuid` | Each later version replaces the file under the same uuid. This departs from section 4.1.9. It also departs from [section 4.1.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.2), which requires every uuid to be globally unique. sipnab logs one warning at startup naming the rule |
| `final-only` | Nothing while the call is in progress. One encrypted container once every leg has ended, and none after it. When the run ends during a call, sipnab writes that call once then, and its completeness block records `call_ended: false` |

sipnab refuses at startup any other `sealed_updates` value, naming the three.

**The uuid of a later version.**

- The first version has the call's uuid.
- The uuid of version *n* (1, 2 and so on) keeps the first uuid's 48-bit timestamp.
- It takes its other 74 bits from SHA-256 over the word `amended`, the first uuid and *n*.
- It depends on nothing else. So two runs over the same capture write the same
  chain of uuids.
- Under `[vcon] uuid_domain`, version *n* keeps the first uuid's timestamp and
  the domain's 62 bits, and takes `rand_a` from the same SHA-256. See
  [The uuid under a domain](vcon-rules.md#the-uuid-under-a-domain).

To read a call's latest version, follow the chain. The latest version is the
one that no other version names in `amended_from`.

## Sign without encrypting

A rule with `sign_only = true` writes the signed form of
[draft-ietf-vcon-vcon-core-05 section 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2)
alone: a JWS with no encryption.

```toml
[[vcon.rule]]
name      = "archive"
when      = "@support"
dir       = "/var/spool/sipnab-vcon/archive"
sign_only = true
sign_key  = "/etc/sipnab/vcon-signing.key"
sign_cert = "/etc/sipnab/vcon-signing.crt"
```

- sipnab signs each container as an encrypting rule does: `RS256` with an RSA
  `sign_key` (an EC P-256 key signs `ES256`, and an ML-DSA key the algorithm
  of its name; see [Which key to choose](#which-key-to-choose)), the `sign_cert` chain in
  `x5c`, the uuid in the signature's `header`.
- `compress = "gzip"` signs the gzip of the vCon, as for an encrypting rule.
- sipnab names each file `<uuid>.vcon.json`, and `sealed_updates` applies,
  as for an encrypting rule.
- The rule takes `sign_key`, `sign_cert` and `compress` from `[vcon]`. It
  never takes `[vcon] encrypt_to`: it asked for the signed form alone.
- sipnab refuses at startup:
  - `sign_only` beside the rule's own `encrypt_to`;
  - `sign_only` with no `sign_key` or no `sign_cert`.
- Signing stays opt-in. `sign_key` without `encrypt_to` or `sign_only` is
  still refused.
- Anyone can read the container: the signature protects its integrity, not
  its content.
- With `audio = "url"`, the rule writes the audio file beside the container as
  it is, a WAV or an Ogg stream, not as a JWE: it has no recipient to encrypt to.
  - The signed container's recording names the file's URL and the SHA-512 of the
    file in `content_hash`. The signature covers that hash, so a changed file no
    longer matches it.
- `-I` and the other readers verify it with no key: see
  [A signed, encrypted or compressed container](vcon-analyze.md#a-signed-encrypted-or-compressed-container).

**What the signature says.**

- It says the holder of `sign_key` wrote these bytes, and that nobody changed
  them since.
- It attests sipnab's record of what it observed. It does not attest who took
  part in the call, or that they wrote anything.
- The container names sipnab as its observer party. The parties are what the
  From and To headers said, not identities anyone established.

## Name the chain by URL

[Section 6.2.2 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.2)
has each signature carry its certificate chain in `x5c`, or name it by an
HTTPS URL in `x5u`.

- A rule's `sign_cert_url` writes `x5u` beside the `x5c`:

  ```toml
  [[vcon.rule]]
  name          = "archive"
  when          = "@support"
  dir           = "/var/spool/sipnab-vcon/archive"
  sign_only     = true
  sign_key      = "/etc/sipnab/vcon-signing.key"
  sign_cert     = "/etc/sipnab/vcon-signing.crt"
  sign_cert_url = "https://pki.example.com/vcon-signing.pem"
  ```

  - sipnab keeps the `x5c`, so a reader with no network access still
    verifies the signature.
  - sipnab refuses at startup a URL that is not `https://`, and
    `sign_cert_url` on a rule that does not sign.
  - sipnab serves nothing at the URL: put the PEM chain there yourself.
- A reader verifies a signature that carries `x5c` with it, and fetches
  nothing.
- For a signature with `x5u` and no `x5c`, from another producer:
  - `--vcon-x5u-ca <FILE|system>` (`[vcon_input] x5u_ca`) lets the readers
    fetch the chain over HTTPS, trusting a server that chains to the CA in
    the file, or to the host's CA bundle with `system`.
  - sipnab reads at most 256 KiB of the answer and waits at most 10 seconds,
    and fetches each URL once per run.
  - Without the flag sipnab fetches nothing, and refuses the container naming
    the flag. A container someone hands to the REST reader never makes the
    server connect anywhere unless its operator gave the flag, and one an MCP
    tool reads never does.
  - sipnab refuses an `x5u` that is not `https://` before any fetch.
  - The signature must verify against the first certificate the URL serves.
    `--vcon-signer-ca` and `--vcon-signer-sha256` then check that chain, as
    they check an `x5c`.

**Publish the chain, and check it.** sipnab writes the URL and serves nothing
there. Copy the PEM chain that `sign_cert` names to the HTTPS server, at the
path in `sign_cert_url`, and fetch it back the way a reader does:

```sh
curl -s --cacert ca.pem https://127.0.0.1:18443/pki/vcon-signing.pem | cmp - vcon-signing.crt && echo served
```

On 2026-11-03 this ran against the Python HTTPS server shown under
[Fetch the audio a vCon names](vcon-deliver.md#fetch-the-audio-a-vcon-names), with
`sign_cert_url = "https://127.0.0.1:18443/pki/vcon-signing.pem"` and a private
CA in `ca.pem`. sipnab writes `x5u` and `x5c` in the signature's unprotected
`header`. A container from that rule, with its `x5c` removed to stand for
another producer's, read this way:

| Reader | Result |
|---|---|
| `sipnab -N -I x5u-only.vcon.json --json-dialogs` | Refused, exit `1`: the message says the signature names its certificate by `x5u` and carries no `x5c`, and to give `--vcon-x5u-ca <FILE\|system>` |
| the same with `--vcon-x5u-ca ca.pem` | Read: `{"call_id":"1-1966@10.0.2.20","msg_count":6,"input_origin":"vcon"}`, exit `0` |
| the same with `--vcon-x5u-ca system` | Refused: `x5u "https://127.0.0.1:18443/pki/vcon-signing.pem": sending: invalid peer certificate: UnknownIssuer`, exit `1`, because the host's CA bundle does not hold the private CA |

## Re-sign for a long-term archive

A signing certificate expires in a few years, and an archive may keep a vCon
for ten or more.
[Section 6.2.3 of draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-6.2.3)
keeps its integrity by nesting: before the signing certificate of JWS1
expires, the archive verifies the vCon and signs JWS1 whole as the payload of
a new JWS2, and so on for the life of the archive.

`--vcon-resign` does one step:

```sh
sipnab --vcon-resign signed/0158a120-0392-8337-ae55-829bc914b643.vcon.json --vcon-resign-key archive.key --vcon-resign-cert archive.crt --vcon-resign-out archived.vcon.json
```

```text
INFO sipnab::app::bootstrap: --vcon-resign: wrote 'archived.vcon.json'
```

- sipnab verifies every signed layer of the input. With `--vcon-signer-ca` or
  `--vcon-signer-sha256`, it also checks the outermost signer.
- The outermost signing certificate must be within its validity period now.
  Section 6.2.3 re-signs before it expires, so sipnab refuses an expired one.
- The new JWS carries the input byte for byte as its payload. Its signature
  `header` carries the new signer's `x5c` and the vCon's uuid.
- The new key signs `RS256` (RSA), `ES256` (EC P-256) or, from 0.6.0 on,
  `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`. Any but an RSA key logs a
  warning: core-05 section 6.2.2 recommends `RS256`
  ([Which key to choose](#which-key-to-choose)).
- **Sign an archive again with ML-DSA** and its old signatures hold against a
  quantum computer that comes later: the new signature covers the old
  container whole. Do it before that computer exists. See
  [Use a post-quantum signature](#use-a-post-quantum-signature).
- sipnab writes the result mode `0600`, and never replaces a file that exists.
- It refuses an unsigned or encrypted input: section 6.2.3 re-signs the signed
  form.

Every reader walks the nesting, `-I` among them, up to 16 signed layers, and
refuses a container with more.
To read one:

```sh
sipnab -N -I archived.vcon.json --json-dialogs --no-cli-print --quiet | jq -c '{call_id, msg_count}'
```

```text
{"call_id":"1-1966@10.0.2.20","msg_count":6}
```

- Each layer's signature must verify.
- `--vcon-signer-ca` and `--vcon-signer-sha256` check the outermost signer.
  The section says the inner layers are then "assumed to have valid
  integrity", so an inner certificate that has expired since does not stop
  the read.

## When signing or encryption does not work

| sipnab prints | Cause and fix |
|---|---|
| `has encrypt_to and needs sign_key and sign_cert`, exit 1 | sipnab signs a container before it encrypts it. Add both keys to the rule |
| `can be read by other users (mode 644): chmod 600 it`, exit 1 | Run `chmod 600` on the key file |
| `the signing certificate (the first in its file) does not match the signing key`, exit 1 | `sign_cert` belongs to another key, or its file has the chain in the wrong order. Put the signer's own certificate first |
| `the container is encrypted` and `no decryption key was given`, exit 1 | Add `--vcon-key` with the private key of an `encrypt_to` certificate |
| `no recipient's content key opens with this private key`, exit 1 | The key belongs to none of the `encrypt_to` certificates |

There is no way to open an encrypted container without a recipient's private
key. Keep a copy of the key before you delete the capture.

## Next

- [Deliver and fetch vCons](vcon-deliver.md)
- [Read a signed or encrypted container](vcon-analyze.md#a-signed-encrypted-or-compressed-container)
