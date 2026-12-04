#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Build wolfSSL (with its example client and server) and wolfCLU from their
# release tarballs, checked by SHA-256, and install them; plus the pinned
# Debian OpenSSL. The one build both scripts/cnsa2/wolfclu-chain.sh (the
# fixtures) and scripts/cnsa2/wolfssl.Dockerfile (the interop peer) use.
#
# Runs INSIDE a container from the pinned Debian image; never on the host.
# wolfSSL is GPL-3.0 (GPL-2.0 with the software its LICENSING file lists)
# or commercially licensed: it is built and run as a separate program here
# and is never linked into sipnab.
#
#   WOLFSSL_TAG, WOLFSSL_SHA256, WOLFCLU_TAG, WOLFCLU_SHA256   pinned sources
#   OPENSSL_PKG  the Debian openssl package version
set -eu

apt-get update -qq >/dev/null
apt-get install -qq -y --no-install-recommends \
    ca-certificates curl build-essential autoconf automake libtool pkg-config \
    "openssl=${OPENSSL_PKG}" >/dev/null

mkdir -p /build && cd /build
curl -sSL -o wolfssl.tgz "https://github.com/wolfSSL/wolfssl/archive/refs/tags/${WOLFSSL_TAG}.tar.gz"
curl -sSL -o wolfclu.tgz "https://github.com/wolfSSL/wolfCLU/archive/refs/tags/${WOLFCLU_TAG}.tar.gz"
echo "${WOLFSSL_SHA256}  wolfssl.tgz" | sha256sum -c -
echo "${WOLFCLU_SHA256}  wolfclu.tgz" | sha256sum -c -
tar xzf wolfssl.tgz && tar xzf wolfclu.tgz && rm wolfssl.tgz wolfclu.tgz
mv wolfssl-* wolfssl && mv wolfCLU-* wolfclu

cd /build/wolfssl
./autogen.sh >/dev/null 2>&1
# --enable-tls-mlkem-standalone: wolfSSL 5.9.4 offers ML-KEM in TLS only
# inside hybrids unless this is given (configure.ac defines
# WOLFSSL_TLS_NO_MLKEM_STANDALONE otherwise), and its example client and
# server then refuse `--pqc ML_KEM_1024`. The CNSA 2.0 profile needs
# ML-KEM-1024 alone.
# --enable-ticket-nonce-malloc: --enable-wolfclu turns on OPENSSL_ALL, and
# with it session tickets (wolfssl/wolfcrypt/settings.h). wolfSSL 5.9.4
# then takes a TLS 1.3 session ticket nonce of at most 8 bytes unless this
# is given, and rustls (sipnab) sends 32, so the wolfSSL client's first
# read after the handshake fails with -425 (INVALID_PARAMETER).
./configure --quiet --enable-wolfclu --enable-dilithium --enable-mlkem \
    --enable-tls-mlkem-standalone --enable-ticket-nonce-malloc \
    --enable-experimental --enable-dual-alg-certs --enable-tls13 \
    --enable-certgen --enable-certreq --enable-certext >/dev/null
# Four jobs: the host this runs on is shared.
make -s -j4 >/dev/null 2>&1
make -s install >/dev/null
ldconfig

cd /build/wolfclu
./autogen.sh >/dev/null 2>&1
./configure --quiet >/dev/null
make -s -j4 >/dev/null 2>&1
make -s install >/dev/null
