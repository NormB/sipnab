# shellcheck shell=sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Sourced by scripts/cnsa2-fixtures.sh and scripts/cnsa2-interop.sh: the
# pinned external tools both use, in one place.

# Debian 13 (trixie) slim, pinned by digest, and its OpenSSL 3.5 package.
# The pin is the FROM line of wolfssl.Dockerfile, read here, so the OpenSSL
# runs and the wolfSSL image use one base. The caller sets $here to the
# scripts directory before sourcing this file.
OPENSSL_IMAGE=$(sed -n 's/^FROM //p' "${here:?the caller sets here}/cnsa2/wolfssl.Dockerfile")
case $OPENSSL_IMAGE in
*@sha256:????????????????????????????????????????????????????????????????) ;;
*)
    echo "scripts/cnsa2/wolfssl.Dockerfile: FROM is not pinned by digest: '$OPENSSL_IMAGE'" >&2
    exit 2
    ;;
esac
OPENSSL_PKG=3.5.10-1~deb13u1

# wolfSSL and wolfCLU source releases, checked by SHA-256, built in that
# image (scripts/cnsa2/build-wolfssl.sh).
WOLFSSL_TAG=v5.9.4-stable
WOLFSSL_SHA256=7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57
WOLFCLU_TAG=v0.2.0-stable
WOLFCLU_SHA256=15c6a80e33113519a71568b73d4d3b915d77fb2119e71a80c2ef45cf1c164988

# Build the wolfSSL image unless it exists, and set WOLFSSL_IMAGE to its
# local tag. $1: the scripts/cnsa2 directory. The tag names the pinned
# versions and a digest of the build script and Dockerfile, so a change to
# either builds a new image rather than reusing an old one.
build_wolfssl_image() {
    inputs=$(cat "$1/build-wolfssl.sh" "$1/wolfssl.Dockerfile" | sha256sum | cut -c1-12)
    WOLFSSL_IMAGE="sipnab-cnsa2-wolfssl:${WOLFSSL_TAG}-${WOLFCLU_TAG}-${inputs}"
    if docker image inspect "$WOLFSSL_IMAGE" >/dev/null 2>&1; then
        return 0
    fi
    timeout 1800 docker build --network host -q -t "$WOLFSSL_IMAGE" \
        --build-arg OPENSSL_PKG="$OPENSSL_PKG" \
        --build-arg WOLFSSL_TAG="$WOLFSSL_TAG" --build-arg WOLFSSL_SHA256="$WOLFSSL_SHA256" \
        --build-arg WOLFCLU_TAG="$WOLFCLU_TAG" --build-arg WOLFCLU_SHA256="$WOLFCLU_SHA256" \
        -f "$1/wolfssl.Dockerfile" "$1" >/dev/null
}
