# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# wolfSSL (library, example client and server), wolfCLU and OpenSSL 3.5 on
# Debian 13 (trixie) slim, pinned by digest. Built by scripts/cnsa2/lib.sh
# build_wolfssl_image with the other pins as build arguments; lib.sh reads
# the FROM line below as the image for the OpenSSL runs too. wolfSSL is
# GPL-3.0 (GPL-2.0 with the software its LICENSING file lists) or
# commercially licensed. This image is a separate program sipnab talks to
# and is never linked into sipnab.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
ARG OPENSSL_PKG
ARG WOLFSSL_TAG
ARG WOLFSSL_SHA256
ARG WOLFCLU_TAG
ARG WOLFCLU_SHA256
COPY build-wolfssl.sh /usr/local/share/build-wolfssl.sh
RUN OPENSSL_PKG="$OPENSSL_PKG" WOLFSSL_TAG="$WOLFSSL_TAG" WOLFSSL_SHA256="$WOLFSSL_SHA256" \
    WOLFCLU_TAG="$WOLFCLU_TAG" WOLFCLU_SHA256="$WOLFCLU_SHA256" \
    sh /usr/local/share/build-wolfssl.sh
