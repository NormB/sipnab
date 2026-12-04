#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Interoperability check of `--tls-profile cnsa2` against OpenSSL 3.5 and
# wolfSSL 5.9.4, each in a container (scripts/cnsa2/lib.sh pins them),
# with a packet capture showing what was agreed on the wire.
#
#   scripts/cnsa2-interop.sh [path/to/sipnab]    (default: target/release/sipnab)
#
# sipnab as a server: its HEP-over-TLS listener under cnsa2, met by
#   openssl s_client and the wolfSSL example client offering ML-KEM-1024,
#   TLS_AES_256_GCM_SHA384 and ML-DSA-87 (each must agree), and by
#   s_client offering X25519MLKEM768 only, X25519 only, TLS_AES_128_GCM_SHA256
#   only, or TLS 1.2 (each must be refused).
# sipnab as a client: its HEP-over-TLS sender under cnsa2 against
#   openssl s_server and the wolfSSL example server (each must agree), and
#   against s_server offering X25519MLKEM768 only (must be refused, naming
#   ML-KEM-1024).
# The capture: every ServerHello of an agreed handshake carries key_share
#   group 514 (0x0202, ML-KEM-1024) and cipher suite 0x1302.
#
# Needs Docker, network access for the first image build, tshark with
# capture rights on the loopback interface, and a sipnab built with the hep
# feature. Not run by CI for those reasons; the in-process handshake tests
# (src/tls_files/cnsa2_tests.rs) run there. wolfSSL is GPL-3.0 (GPL-2.0 with
# the software its LICENSING file lists) or commercially licensed: it runs as
# a separate program in a container and is never linked into sipnab.
#
# Exit 0 when every check passes, 1 when one fails, 2 when it cannot run.
set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
# shellcheck source=scripts/cnsa2/lib.sh
. "$here/cnsa2/lib.sh"

bin=${1:-$root/target/release/sipnab}
if [ ! -x "$bin" ]; then
    echo "cnsa2-interop: no sipnab binary at $bin" >&2
    exit 2
fi
for tool in docker tshark; do
    command -v "$tool" >/dev/null || { echo "cnsa2-interop: $tool is needed" >&2; exit 2; }
done

# Loopback ports, one per leg, so the capture tells the legs apart.
P_LISTEN=39461
P_SSERVER=39462
P_SSERVER_HYBRID=39463
P_WOLF_SERVER=39464

work=$(mktemp -d)
pids=""
containers=""
# shellcheck disable=SC2329 # called by the trap
cleanup() {
    for pid in $pids; do kill "$pid" 2>/dev/null; done
    for c in $containers; do docker rm -f "$c" >/dev/null 2>&1; done
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

build_wolfssl_image "$here/cnsa2" || { echo "cnsa2-interop: image build failed" >&2; exit 2; }

fx="$root/tests/fixtures/cnsa2/openssl"
cp "$fx/ca.pem" "$fx/server.pem" "$fx/server.key" "$work/"
cat "$fx/server.pem" "$fx/ca.pem" >"$work/chain.pem"
chmod 600 "$work/server.key"
chmod 755 "$work"

fails=0
pass() { echo "PASS  $1"; }
fail() {
    echo "FAIL  $1"
    fails=$((fails + 1))
    [ -f "$2" ] && sed 's/^/      /' "$2" | head -25
}
# expect NAME FILE PATTERN...: every PATTERN (grep -E) is in FILE.
expect() {
    name=$1 file=$2
    shift 2
    for pattern in "$@"; do
        if ! grep -E -- "$pattern" "$file" >/dev/null; then
            fail "$name (no match for: $pattern)" "$file"
            return
        fi
    done
    pass "$name"
}
# peer ARGS...: run one command in the tool image on the host network. The
# wolfSSL examples look for their own certs/ directory, so every command
# runs in the wolfSSL source root; the commands name their files under /f.
peer() {
    timeout 30 docker run --rm --network host -w /build/wolfssl -v "$work:/f:ro" \
        "$WOLFSSL_IMAGE" "$@"
}
# wait_for FILE PATTERN: up to 20 s for PATTERN to appear in FILE.
wait_for() {
    n=0
    while [ $n -lt 40 ]; do
        grep -E -- "$2" "$1" >/dev/null 2>&1 && return 0
        sleep 0.5
        n=$((n + 1))
    done
    return 1
}

echo "sipnab:  $("$bin" --version 2>/dev/null | head -1)"
echo "openssl: $(peer openssl version)"
echo "wolfSSL: $(peer wolfssl -v 2>&1 | tail -1)"
echo

tshark -i lo -f "tcp portrange $P_LISTEN-$P_WOLF_SERVER" -w "$work/cnsa2.pcapng" -q \
    >"$work/tshark.log" 2>&1 &
pids="$pids $!"
sleep 2
# A tshark that cannot capture on lo (no capture rights) prints "Capturing
# on" and exits without writing the file; without this check every wire
# check below would fail for that reason alone.
if [ ! -s "$work/cnsa2.pcapng" ]; then
    echo "cnsa2-interop: tshark is not capturing on lo:" >&2
    sed 's/^/      /' "$work/tshark.log" | head -5 >&2
    exit 2
fi

# ---- sipnab as a server ----
SIPNAB_LOG=debug "$bin" -N -L "127.0.0.1:$P_LISTEN" --hep-listen-transport tls \
    --hep-tls-cert "$work/chain.pem" --hep-tls-key "$work/server.key" \
    --tls-profile cnsa2 --duration 300 --no-cli-print >"$work/listener.log" 2>&1 &
pids="$pids $!"
if ! wait_for "$work/listener.log" "HEP listener started on"; then
    fail "sipnab cnsa2 HEP-over-TLS listener starts" "$work/listener.log"
    exit 1
fi

# Not -brief: it hides "Verify return code". The group line prints even when
# verification fails, so each leg checks the verify code and the exit status
# (written to the file, never through a pipe, which would hide it).
s_client() {
    peer openssl s_client -connect "127.0.0.1:$P_LISTEN" -CAfile /f/ca.pem \
        -verify_return_error "$@" </dev/null
}
s_client -verify_hostname localhost -tls1_3 -groups MLKEM1024 \
    -ciphersuites TLS_AES_256_GCM_SHA384 -sigalgs mldsa87 >"$work/c1" 2>&1
echo "exit $?" >>"$work/c1"
expect "openssl s_client -> sipnab: ML-KEM-1024, AES-256-GCM, ML-DSA-87" "$work/c1" \
    "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384" \
    "Peer signature type: mldsa87" "Negotiated TLS1.3 group: MLKEM1024" \
    "^Verify return code: 0 \(ok\)$" "^exit 0$"

# The same handshake with a name the certificate does not carry must fail
# verification: this proves the leg above checked the name, not only the group.
s_client -verify_hostname wrong.example.com -tls1_3 -groups MLKEM1024 \
    -ciphersuites TLS_AES_256_GCM_SHA384 -sigalgs mldsa87 >"$work/c1b" 2>&1
echo "exit $?" >>"$work/c1b"
expect "openssl s_client -> sipnab, wrong host name: verification fails" "$work/c1b" \
    "Verify return code: 62 \(hostname mismatch\)" "^exit 1$"

for refused in "X25519MLKEM768 only:-tls1_3 -groups X25519MLKEM768" \
    "X25519 only:-tls1_3 -groups X25519" \
    "TLS_AES_128_GCM_SHA256 only:-tls1_3 -groups MLKEM1024 -ciphersuites TLS_AES_128_GCM_SHA256" \
    "TLS 1.2:-tls1_2"; do
    what=${refused%%:*}
    # shellcheck disable=SC2086 # the options are meant to split
    if s_client ${refused#*:} >"$work/c2" 2>&1; then
        fail "openssl s_client -> sipnab, $what: must be refused" "$work/c2"
    else
        expect "openssl s_client -> sipnab, $what: refused" "$work/c2" "alert|error"
    fi
done
expect "sipnab's listener log names each requirement a refused peer failed" \
    "$work/listener.log" "allows only ML-KEM-1024 key exchange" \
    "allows only the cipher suite TLS_AES_256_GCM_SHA384" "allows only TLS 1.3"

peer /build/wolfssl/examples/client/client -h 127.0.0.1 -p "$P_LISTEN" -v 4 \
    -l TLS13-AES256-GCM-SHA384 --pqc ML_KEM_1024 -A /f/ca.pem >"$work/c3" 2>&1
# The example client then sends "hello wolfssl!" and waits for a reply.
# sipnab's HEP listener never replies, and closes a stream that is not HEP,
# so the client's read ends in error 5 (the peer closed) and it exits 1.
# Required: it took sipnab's session tickets (a wolfSSL built without
# --enable-ticket-nonce-malloc fails that read with -425 instead), and
# sipnab logged the session and why it closed the stream.
expect "wolfSSL client -> sipnab: ML-KEM-1024, AES-256-GCM, ML-DSA-87" "$work/c3" \
    "SSL version is TLSv1.3" "SSL cipher suite is TLS_AES_256_GCM_SHA384" \
    "SSL curve name is ML_KEM_1024" "Session Ticket CB" "SSL_read reply error 5,"
expect "sipnab's listener took the wolfSSL session, then closed the non-HEP stream" \
    "$work/listener.log" "HEP TLS session established with 127.0.0.1" \
    "does not start with the HEP3 magic"

# ---- sipnab as a client ----
# send_hep PORT LOG: sipnab's HEP-over-TLS sender under cnsa2 to PORT.
send_hep() {
    timeout 60 "$bin" -N -I "$root/tests/fixtures/sip_call.pcap" --hep-send "127.0.0.1:$1" \
        --hep-send-transport tls --hep-tls-ca "$work/ca.pem" --tls-profile cnsa2 \
        --hep-send-timeout 5 --no-cli-print >"$2" 2>&1
}
# serve NAME ARGS...: a detached peer server container. `-t`: openssl
# s_server buffers its report when its output is not a terminal, and an
# exit after `-naccept 1` drops it; on a terminal it writes each line.
serve() {
    name=$1
    shift
    docker run -d -t --name "$name" --network host -w /build/wolfssl -v "$work:/f:ro" \
        "$WOLFSSL_IMAGE" "$@" >/dev/null
    containers="$containers $name"
    sleep 2
}

serve sipnab-cnsa2-sserver openssl s_server -accept "127.0.0.1:$P_SSERVER" \
    -cert /f/server.pem -key /f/server.key -tls1_3 -groups MLKEM1024 \
    -ciphersuites TLS_AES_256_GCM_SHA384 -naccept 1 -brief
send_hep "$P_SSERVER" "$work/s1"
expect "sipnab -> openssl s_server: HEP sent" "$work/s1" \
    "over tls: [1-9][0-9]* packet\\(s\\) sent" "none failed"
docker logs sipnab-cnsa2-sserver 2>&1 | tr -d '\r' >"$work/s1-peer"
expect "openssl s_server saw sipnab offer only the profile, and agree it" "$work/s1-peer" \
    "Protocol version: TLSv1.3" "Client cipher list: TLS_AES_256_GCM_SHA384$" \
    "Ciphersuite: TLS_AES_256_GCM_SHA384" "Signature Algorithms: id-ml-dsa-87$" \
    "Supported groups: MLKEM1024$" "Peer Temp Key: ML-KEM-1024"

serve sipnab-cnsa2-sserver-hybrid openssl s_server -accept "127.0.0.1:$P_SSERVER_HYBRID" \
    -cert /f/server.pem -key /f/server.key -tls1_3 -groups X25519MLKEM768 -brief
send_hep "$P_SSERVER_HYBRID" "$work/s2"
expect "sipnab -> s_server offering X25519MLKEM768 only: refused, naming ML-KEM-1024" \
    "$work/s2" "ML-KEM-1024"

# -e: echo mode. Without it the example server answers the first record
# and closes, so each HEP packet sipnab writes after that fails, and how
# many go out first depends on timing.
serve sipnab-cnsa2-wolfserver /build/wolfssl/examples/server/server -p "$P_WOLF_SERVER" \
    -v 4 -l TLS13-AES256-GCM-SHA384 --pqc ML_KEM_1024 -c /f/server.pem -k /f/server.key -d -e
send_hep "$P_WOLF_SERVER" "$work/s3"
expect "sipnab -> wolfSSL server: HEP sent" "$work/s3" \
    "over tls: [1-9][0-9]* packet\\(s\\) sent" "none failed"
docker logs sipnab-cnsa2-wolfserver 2>&1 | tr -d '\r' >"$work/s3-peer"
expect "wolfSSL server saw ML-KEM-1024, AES-256-GCM" "$work/s3-peer" \
    "SSL version is TLSv1.3" "SSL cipher suite is TLS_AES_256_GCM_SHA384" \
    "SSL curve name is ML_KEM_1024"

# ---- On the wire ----
sleep 1
for pid in $pids; do kill "$pid" 2>/dev/null; done
pids=""
sleep 1
tshark -r "$work/cnsa2.pcapng" -Y "tls.handshake.type == 2" -T fields \
    -e tcp.srcport -e tls.handshake.extensions_key_share_group -e tls.handshake.ciphersuite \
    >"$work/wire" 2>&1
echo
echo "ServerHello (server port, key_share group, cipher suite):"
sed 's/^/      /' "$work/wire"
for port in $P_LISTEN $P_SSERVER $P_WOLF_SERVER; do
    expect "on the wire, port $port: group 514 (0x0202), suite 0x1302" "$work/wire" \
        "^$port	514	0x1302$"
done
if awk -F'\t' 'NF && ($2 != "514" || $3 != "0x1302") { bad = 1 } END { exit !bad }' \
    "$work/wire"; then
    fail "on the wire: no ServerHello agreed anything else" "$work/wire"
else
    pass "on the wire: no ServerHello agreed anything else"
fi

echo
if [ "$fails" -eq 0 ]; then
    echo "cnsa2-interop: every check passed"
    exit 0
fi
echo "cnsa2-interop: $fails check(s) failed"
exit 1
