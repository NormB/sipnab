#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Regenerate the CNSA 2.0 certificate fixtures in tests/fixtures/cnsa2/:
# an ML-DSA-87 CA, server and client chain made by each external tool an
# operator may use, which src/tls_files/cnsa2_tests/fixtures.rs runs
# through the `cnsa2` profile.
#
#   scripts/cnsa2-fixtures.sh [openssl|wolfclu]...   (default: both)
#
# Each tool runs in a container from an image pinned by digest, with a
# pinned package or source version (scripts/cnsa2/lib.sh); nothing is
# installed on the host. The tools are never linked into sipnab: wolfSSL is
# GPL-3.0 (GPL-2.0 with the software its LICENSING file lists) or
# commercially licensed, and is used only as an external program here.
#
# Why committed fixtures rather than in-test generation: neither tool is a
# Rust crate, and the host's OpenSSL (3.0) has no ML-DSA. rcgen makes the
# in-test certificates (src/tls_files/cnsa2_tests.rs); these fixtures add
# the certificates operators will actually make.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
out="$root/tests/fixtures/cnsa2"
# shellcheck source=scripts/cnsa2/lib.sh
. "$here/cnsa2/lib.sh"

run_openssl() {
    mkdir -p "$out/openssl"
    timeout 600 docker run --rm --network bridge \
        -e OPENSSL_PKG="$OPENSSL_PKG" -e UID_GID="$(id -u):$(id -g)" \
        -v "$here/cnsa2:/in:ro" -v "$out/openssl:/out" \
        "$OPENSSL_IMAGE" sh /in/openssl-chain.sh
}

run_wolfclu() {
    mkdir -p "$out/wolfclu"
    build_wolfssl_image "$here/cnsa2"
    timeout 600 docker run --rm --network none \
        -e UID_GID="$(id -u):$(id -g)" \
        -v "$here/cnsa2:/in:ro" -v "$out/wolfclu:/out" \
        "$WOLFSSL_IMAGE" sh /in/wolfclu-chain.sh
}

[ $# -gt 0 ] || set -- openssl wolfclu
for tool in "$@"; do
    case "$tool" in
        openssl) run_openssl ;;
        wolfclu) run_wolfclu ;;
        *) echo "cnsa2-fixtures: unknown tool '$tool' (openssl, wolfclu)" >&2; exit 2 ;;
    esac
done
