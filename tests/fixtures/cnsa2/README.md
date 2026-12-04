# CNSA 2.0 certificate fixtures

ML-DSA-87 certificate chains made by external tools, for the tests of
`--tls-profile cnsa2` in `src/tls_files/cnsa2_tests/fixtures.rs`. The keys
are test keys, made for these tests and used nowhere else.

| Directory | Made by |
|---|---|
| `openssl/` | OpenSSL 3.5.10 (Debian 13 package `3.5.10-1~deb13u1`): every key and certificate, plus `mldsa65.pem`/`mldsa65.key`, an ML-DSA-65 server certificate from the same CA, which the profile must refuse. |
| `wolfclu/` | wolfCLU 0.2.0 on wolfSSL 5.9.4: the self-signed CA certificate and the certificate requests. OpenSSL 3.5.10 made the keys and signed the leaves, because wolfCLU 0.2.0 cannot; each regeneration run writes both limits to `wolfclu.log`, which is not committed. `expanded-only.key` is a key from `wolfssl genkey ml-dsa -level 5`. |

Each set holds `ca.pem`, `ca.key`, `server.pem` (`localhost`,
`127.0.0.1`, serverAuth), `server.key`, `client.pem`
(`client.example.com`, clientAuth) and `client.key`. The certificates are
valid for 36500 days.

Regenerate both sets with:

```bash
scripts/cnsa2-fixtures.sh
```

or one set, `openssl` or `wolfclu`:

```bash
scripts/cnsa2-fixtures.sh openssl
```

The script runs each tool in a container from the Debian image pinned by
digest on the `FROM` line of `scripts/cnsa2/wolfssl.Dockerfile`, and builds wolfSSL and wolfCLU from
release tarballs checked by SHA-256. wolfSSL is GPL-3.0 (GPL-2.0
with the software its `LICENSING` file lists) or commercially licensed. It
runs as a separate program and is never linked into sipnab. A git checkout leaves the
keys at mode 0644, so the tests copy them to a temporary directory at 0600
first.
