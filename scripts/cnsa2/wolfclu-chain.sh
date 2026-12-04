#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Make an ML-DSA-87 chain with wolfCLU wherever wolfCLU 0.2.0 can, for the
# CNSA 2.0 profile (`--tls-profile cnsa2`).
#
# Runs INSIDE the container scripts/cnsa2-fixtures.sh starts; it is never run
# on the host. wolfSSL is GPL-3.0 (GPL-2.0 with the software its LICENSING
# file lists) or commercially licensed: it is an external program here and
# is never linked into sipnab.
#
# What wolfCLU 0.2.0 (on wolfSSL 5.9.4) makes here: the self-signed CA
# certificate and the server's and client's certificate requests. What it
# cannot make, so OpenSSL 3.5 does it:
#
# * The keys. `wolfssl genkey ml-dsa` writes the expanded private key alone
#   (no seed). wolfSSL imports that form without its public key
#   (wolfcrypt/src/wc_mldsa.c, wc_MlDsaKey_PrivateKeyDecode), so
#   wolfSSL_X509_set_pubkey fails (src/x509.c; wc_MlDsaKey_PublicKeyToDer
#   refuses a key whose public key is not set) and `wolfssl req` exits -1
#   with no message (wolfCLU src/x509/clu_request_setup.c). OpenSSL writes
#   the seed too, from which wolfSSL derives the public key.
# * The leaf certificates. `wolfssl ca` keeps a CA key only when it is RSA
#   or ECDSA (wolfCLU src/x509/clu_x509_sign.c, wolfCLU_CertSignSetCA); with
#   an ML-DSA key it logs "keytype needs added to wolfCLU_CertSignSetCA",
#   exits 0 and writes the request it was given, unchanged and with no CA
#   signature, under a CERTIFICATE label.
#
# Steps 0a and 0b record both limits in wolfclu.log on every run, so a
# wolfCLU release that lifts them shows here.
#
#   UID_GID      owner to give the files, uid:gid of the caller
#   /out         where the files go; wolfclu.log records every command
#   /in          this directory (wolfclu-req.conf: the CA's extensions;
#                leaf.ext: the leaves')
#
# The container is the image scripts/cnsa2/wolfssl.Dockerfile builds, which
# holds wolfSSL, wolfCLU and OpenSSL (scripts/cnsa2/build-wolfssl.sh).
set -eu

cd /out
trap 'chown -R "$UID_GID" /out' EXIT
rm -f ./*.pem ./*.key ./*.csr wolfclu.log expanded-only.key
exec 3>wolfclu.log
log() { echo "+ $*" >&3; "$@" >&3 2>&1 </dev/null; }

wolfssl -v >&3 2>&1 || true
openssl version >&3
days=36500
ext=/in/leaf.ext

# 0a. Limit: a wolfCLU-made ML-DSA-87 key cannot sign a request.
mkdir -p /tmp/limits && cd /tmp/limits
log wolfssl genkey ml-dsa -level 5 -out k -output keypair -outform PEM
if wolfssl req -new -key k.priv -subj O=t/CN=t -out k.csr >&3 2>&1 </dev/null; then
    echo "LIMIT 0a GONE: wolfCLU genkey key signed a request" >&3
else
    echo "LIMIT 0a: wolfCLU genkey key: req failed" >&3
fi
echo "wolfCLU key, PKCS#8 privateKey (expanded key only, no seed):" >&3
openssl asn1parse -in k.priv | sed -n '5p' | cut -c1-80 >&3
# Kept: the tests record what sipnab does with a key in this form.
cp k.priv /out/expanded-only.key
# 0b. Limit: `wolfssl ca` does not sign with an ML-DSA CA key.
openssl genpkey -algorithm ML-DSA-87 -out c.key
openssl genpkey -algorithm ML-DSA-87 -out l.key
wolfssl req -new -x509 -key c.key -subj O=t/CN=c -out c.pem >/dev/null 2>&1 </dev/null
wolfssl req -new -key l.key -subj O=t/CN=l -out l.csr >/dev/null 2>&1 </dev/null
log wolfssl ca -in l.csr -keyfile c.key -cert c.pem -days 1 -out l.pem || true
if openssl x509 -in l.pem -noout 2>/dev/null; then
    echo "LIMIT 0b GONE: wolfssl ca wrote a certificate" >&3
else
    echo "LIMIT 0b: wolfssl ca output is not a certificate:" >&3
    openssl asn1parse -in l.pem 2>&1 | sed -n '1,3p' >&3
fi
cd /out

# 1. The CA: an OpenSSL key, a self-signed certificate by wolfCLU.
log openssl genpkey -algorithm ML-DSA-87 -out ca.key
log wolfssl req -new -x509 -key ca.key -days "$days" \
    -subj "O=sipnab test/CN=sipnab cnsa2 wolfCLU test CA" \
    -config /in/wolfclu-req.conf -extensions v3_ca -out ca.pem

# 2. The server: an OpenSSL key, a request by wolfCLU, the certificate
#    issued by OpenSSL with the wolfCLU CA.
log openssl genpkey -algorithm ML-DSA-87 -out server.key
log wolfssl req -new -key server.key -subj "O=sipnab test/CN=localhost" -out server.csr
log openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days "$days" \
    -set_serial 2 -extfile "$ext" -extensions server -out server.pem

# 3. The client, the same way.
log openssl genpkey -algorithm ML-DSA-87 -out client.key
log wolfssl req -new -key client.key -subj "O=sipnab test/CN=client.example.com" \
    -out client.csr
log openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -days "$days" \
    -set_serial 3 -extfile "$ext" -extensions client -out client.pem

log wolfssl verify -CAfile ca.pem server.pem
log wolfssl verify -CAfile ca.pem client.pem
log openssl verify -CAfile ca.pem server.pem client.pem
openssl x509 -in ca.pem -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm|CA:' >&3
chmod 600 ca.key server.key client.key expanded-only.key
chmod 644 ca.pem server.pem client.pem
rm -f server.csr client.csr
