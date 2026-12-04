#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Make an ML-DSA-87 CA, server certificate and client certificate with
# OpenSSL 3.5+, for the CNSA 2.0 profile (`--tls-profile cnsa2`).
#
# Runs INSIDE the pinned container scripts/cnsa2-fixtures.sh starts; it is
# never run on the host. These are the commands docs/tls-cnsa2.md gives
# operators, so the committed fixtures prove the documented commands work.
#
#   OPENSSL_PKG  the Debian openssl package version to install (pinned)
#   UID_GID      owner to give the files, uid:gid of the caller
#   /out         where the files go
#   /in          this directory (leaf.ext: the leaf certificates' extensions)
set -eu
ext=/in/leaf.ext

apt-get update -qq >/dev/null
apt-get install -qq -y --no-install-recommends "openssl=${OPENSSL_PKG}" >/dev/null
openssl version

cd /out
rm -f ca.key ca.pem server.key server.csr server.pem client.key client.csr client.pem \
    mldsa65.key mldsa65.pem

# 36500 days: the fixtures must not expire under the tests.
days=36500

# 1. The CA: an ML-DSA-87 key and a self-signed certificate.
openssl genpkey -algorithm ML-DSA-87 -out ca.key
openssl req -x509 -new -key ca.key -days "$days" \
    -subj "/O=sipnab test/CN=sipnab cnsa2 OpenSSL test CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out ca.pem

# 2. The server: key, CSR with its SAN and EKU, certificate signed by the CA.
openssl genpkey -algorithm ML-DSA-87 -out server.key
openssl req -new -key server.key \
    -subj "/O=sipnab test/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "extendedKeyUsage=serverAuth" \
    -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days "$days" \
    -set_serial 2 -copy_extensions copyall \
    -extfile "$ext" -extensions leaf -out server.pem

# 3. The client: the same, for clientAuth.
openssl genpkey -algorithm ML-DSA-87 -out client.key
openssl req -new -key client.key \
    -subj "/O=sipnab test/CN=client.example.com" \
    -addext "subjectAltName=DNS:client.example.com" \
    -addext "extendedKeyUsage=clientAuth" \
    -out client.csr
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -days "$days" \
    -set_serial 3 -copy_extensions copyall \
    -extfile "$ext" -extensions leaf -out client.pem

# 4. A refusal case: an ML-DSA-65 server certificate from the same CA.
openssl genpkey -algorithm ML-DSA-65 -out mldsa65.key
openssl req -new -key mldsa65.key -subj "/O=sipnab test/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "extendedKeyUsage=serverAuth" -out mldsa65.csr
openssl x509 -req -in mldsa65.csr -CA ca.pem -CAkey ca.key -days "$days" \
    -set_serial 4 -copy_extensions copyall \
    -extfile "$ext" -extensions leaf -out mldsa65.pem

rm -f server.csr client.csr mldsa65.csr
openssl verify -CAfile ca.pem server.pem client.pem
openssl x509 -in server.pem -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm' | sort -u
chmod 600 ca.key server.key client.key mldsa65.key
chmod 644 ca.pem server.pem client.pem mldsa65.pem
chown "$UID_GID" ./*
