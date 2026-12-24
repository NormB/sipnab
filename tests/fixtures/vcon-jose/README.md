# Encrypted vCon fixtures

`tests/vcon_encrypt_test.rs` reads these files. Every private key here is a
published test key. None of them protects anything.

| File | Source | SHA-256 |
|------|--------|---------|
| `ab_call_ext_rec_encrypted.vcon` | `examples/ab_call_ext_rec_encrypted.vcon` in [ietf-wg-vcon/draft-ietf-vcon-vcon-core](https://github.com/ietf-wg-vcon/draft-ietf-vcon-vcon-core), commit `c9ee897319ce8d9cc85beab1ca217b557d25da19`. Appendix A.7 of draft-ietf-vcon-vcon-core-04 prints it | `9e0a85404e7cfad359e811f7af4b841774c5143871d77e54202fdadecf92ffcb` |
| `fake_grp.key` | `certs/fake_grp.key` in [vcon-dev/vcon](https://github.com/vcon-dev/vcon), commit `e7f5d6d8721b44b641e40255f92462328705313c`, the key Appendix A.7 names for decrypting the example. Later commits removed the file | `e29acf9ae3490a8054875b7107c8f05ff5455d091c8f735e7f25fdc9bb38ee91` |
| `fake_grp.crt` | `certs/fake_grp.crt`, same commit. The certificate the example's signature carries first in `x5c`, and the one it was encrypted to | `409743610cc747bd4082e2281c53a6548874ebe7a72be4a3c8cb1bcac897bcd6` |
| `fake_div.crt` | `certs/fake_div.crt`, same commit. The issuer of `fake_grp.crt` | `f1f38d89b741a1576ecc8f78e15fef30bfc7ddaf1e9ca7703ca4d5da85f659db` |
| `fake_ca_root.crt` | `certs/fake_ca_root.crt`, same commit. The issuer of `fake_div.crt` | `e9d37cf9fe7ef5e723089bb2814ec388348f244923b70099f77d100112f6bd23` |
| `LICENSE-vcon-dev` | `LICENSE` of vcon-dev/vcon (MIT) | `bfcb60659598a8dbd104db0f284cd9462f2f4004d97c492f09693479b6f13a94` |
| `other.key`, `other.crt` | Generated for these tests with `openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj "/CN=other.invalid"`: a key the example was not encrypted to | `8181fa5e63512bed1835f650fd92bcf1e02507dbd8fbedb1662e45f8875997eb`, `70d574a83891502beb060d04a44811a242ddf013429f6d04a73331b6d536acf3` |
| `small-exponent.key`, `small-exponent.crt` | Generated for these tests with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_pubexp:3` and `openssl req -x509 -days 36500 -subj "/CN=small-exponent.invalid"`: a signing key whose public exponent is under 65537 | `ea834b31c9ef2645e5fb73ffade3f2271f95d269e645332471f6a6b4f4f1e35a`, `7c5a17c761ec08c4f85079eaf5081dc13f8d4cd871980edccb6e0d4ea0e2d042` |
| `rsa-4608.key`, `rsa-4608.crt` | Generated for these tests with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4608` and `openssl req -x509 -days 36500 -subj "/CN=rsa-4608.invalid"`: a signing key over 4096 bits | `0622d6b944cc91f012f13db9a70d0b2092fad1eddf9a18d118ac121990da935d`, `94715ff9c4cea3b0bc11060501444bebdacd58f5ce8e1b0287ef75ac2646e50d` |
| `rfc9964-ml-dsa-65.jws` | The ML-DSA-65 example of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), appendix A, as a JWS Compact Serialization on one line. Its key is the one of the seed of 32 zero bytes | `6092393f55196efb4d59994c78cb3b619a1082632f452cc56b66dcbee0dec86d` |

The example was produced by the working group's reference tool, py-vcon, with
`vcon sign` and then `vcon encrypt` (the `Makefile` in the draft's `examples`
directory). It is the one encrypted vCon in the draft, so sipnab decrypting
it and verifying its signature, and producing the same RS256 signature over
the same bytes with the same key, is the interoperability check.

## Signed and encrypted containers

`vcon-server/` holds containers that vcon-server's writer made, which
`src/output/vcon_jose.rs` opens and verifies
(`vcon_server_written_rs256_and_rsa_oaep_containers_open`,
`vcon_servers_rs256_vectors_verify`). vcon-server is
[NormB/vcon-server](https://github.com/NormB/vcon-server), license
`MIT OR Apache-2.0` ([`../vcon-conformance/core-05/LICENSE-vcon-server`](../vcon-conformance/core-05/LICENSE-vcon-server)).

| File | Source | SHA-256 |
|------|--------|---------|
| `signed.json`, `signed-gzip.json`, `encrypted.json`, `encrypted-gzip.json` | Written on 2026-12-17 by `crates/vcon/examples/jose_interop.rs` of vcon-server at commit `96a43a44da7185ce8e7004ab0e2c61da2ed18143`, the 0.5.0 release, built with `--features aws-lc`: `RS256` signatures, and `RSA-OAEP` recipients with `A256CBC-HS512` content, the plaintext gzipped in `encrypted-gzip.json`. Its keys come from `openssl req -x509 -newkey rsa:2048 -nodes -days 36500` | `a0b86f40b9b3913dd9cb5d3397a314bbe327a6093644ad43e21a292fca55bbd8`, `0af8c952b70a09c73b6af1bc380207861d0e413aaf721c3b339e0b29be3ec128`, `0935ca90e580a0c6f3fb910586191788b59d7f6188527d82375e1c14491506b3`, `f0efa7d2c045a8817cd9c2054daabb33be2e2dcffa50618efd6d61dcd928b40f` |
| `signer.crt` | The certificate of the key that signed them (subject `CN=vcon-server-signer.invalid`) | `b2f8dbd4ed42766cddca804a5e32ce49b37a5eba6ae1728408048351bbba8666` |
| `alice.key` | The private key of the first recipient (subject `CN=vcon-server-alice.invalid`) | `a691a29a08c7f83f63eead93bb5c58a1eddb931e4b7ebd4a60b43a19a58efeef` |
| `conformance-recipient.key` | `conformance/core-05/keys/recipient.jwk` of vcon-server at the same commit (SHA-256 `b75b6c1c18c06e8f8ef6863970273d334efd4338e80851c117dd8363ce63cfb4`), the recipient key of `valid/encrypted.vcon` in [`../vcon-conformance/core-05`](../vcon-conformance/core-05/README.md), written as PKCS #8 PEM with Python's `cryptography` | `d7f26e5caae85c0f4af629a89afd1c0b328fdc23d5feb75522149357b5c4b648` |
