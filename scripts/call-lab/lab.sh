#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Make the calls, one capture each, and write what was done beside it.
[ "$(uname -s)" = "Linux" ] || { echo "the call lab needs Linux: network namespaces and nftables" >&2; exit 2; }
set -u
HERE=$PWD; OUT=$HERE/out; mkdir -p "$OUT"; cd "$OUT"
sudo ip link add br0 type bridge; sudo ip addr add 192.0.2.10/24 dev br0; sudo ip link set br0 up
for x in a:11 b:12 c:13; do n=${x%:*}
  sudo ip netns add $n; sudo ip link add v$n type veth peer name eth0 netns $n
  sudo ip link set v$n master br0 up
  sudo ip netns exec $n sh -c "ip addr add 192.0.2.${x#*:}/24 dev eth0; ip link set eth0 up; ip link set lo up; ip route add default via 192.0.2.10"
done
sudo sysctl -qw net.ipv4.ip_forward=0
# What goes to a private address leaves here and is lost on the way.
sudo ip route add 10.0.0.0/24 dev br0; sudo ip neigh add 10.0.0.5 lladdr 02:00:00:00:00:05 dev br0
sudo bash "$HERE/conf/asterisk.sh"; sudo asterisk; sleep 4; sudo asterisk -rx 'core waitfullybooted'; sudo asterisk -rx 'pjsip show endpoints' | grep -c Endpoint:
sudo sed -i '0,/^table = 0/s//table = -1/' /etc/rtpengine/rtpengine.conf
sudo sed -i -E '/^\[interface-default\]/,/^\[/ s/^address = .*/address = 192.0.2.10/' /etc/rtpengine/rtpengine.conf
grep -q '^address = 192.0.2.10' /etc/rtpengine/rtpengine.conf || { grep -n 'interface' /etc/rtpengine/rtpengine.conf; }
sudo systemctl restart ngcp-rtpengine-daemon; systemctl is-active ngcp-rtpengine-daemon || sudo journalctl -u ngcp-rtpengine-daemon | tail
M=$(dirname "$(ls /usr/local/lib*/opensips/modules/tm.so | head -1)"); sed "s|MODULES|$M|" "$HERE/conf/opensips.cfg" | sudo tee /tmp/opensips.cfg >/dev/null
sudo opensips -C -f /tmp/opensips.cfg 2>&1 | tail -3; sudo mkdir -p /run/opensips; sudo opensips -f /tmp/opensips.cfg -P /run/opensips.pid -m 64 -M 8; sleep 2

AST=sip:b@192.0.2.10:5060 RELAY=sip:relay-b@192.0.2.10:5062 DIRECT=sip:b@192.0.2.10:5062
ph() { local n=$1; shift; local ip; case $n in a) ip=11;; b) ip=12;; c) ip=13;; esac
  sudo ip netns exec $n python3 "$HERE/phone.py" --ip 192.0.2.$ip --user $n --log "$OUT/$CASE.$n.json" "$@"; }
# -p: only what this machine receives or sends. Audio between two phones is not for it.
start() { CASE=$1; echo "### $CASE"; sudo tcpdump -p -q -U -i br0 -w "$OUT/$CASE.pcap" udp >/dev/null 2>&1 & sleep 1; }
both() { # both "callee options" "caller options"
  ( eval "ph b $1" ) & B=$!; sleep 0.5; eval "ph a $2"; sleep 1; sudo pkill -f 'phone.py --ip 192.0.2.1[23]' ; wait $B 2>/dev/null; sleep 1; sudo pkill -INT tcpdump; sleep 1; }

start 01-good-two-legs;        both "answer" "call:$AST wait:12 bye"
start 02-callee-blocked-before
sudo ip netns exec b nft 'add table ip t; add chain ip t o { type filter hook output priority 0; }; add rule ip t o udp sport 7000 drop'
both "answer" "call:$AST wait:12 bye"; sudo ip netns exec b nft delete table ip t
start 03-lost-in-this-machine
sudo nft 'add table ip t; add chain ip t o { type filter hook output priority 0; }; add rule ip t o ip daddr 192.0.2.11 udp dport 7000 drop'
both "answer" "call:$AST wait:12 bye"; sudo nft delete table ip t
start 04-private-address;      both "--sdp-ip 10.0.0.5 answer" "call:$AST wait:12 bye"
start 05-hold-and-resume;      both "answer" "call:$AST wait:8 hold wait:10 resume wait:8 bye"
start 06-silent-after-resume;  both "answer wait:17 mute" "call:$AST wait:8 hold wait:10 resume wait:12 bye"
start 07-announcement;         both "--direction sendonly answer" "call:$RELAY wait:12 bye"
start 08-early-media-only;     both "--early --ring 30 answer" "--no-answer-wait call:$RELAY wait:9 cancel"
start 09-audio-goes-direct;    both "answer" "call:$DIRECT wait:12 bye"
start 10-comfort-noise-only;   both "--cn answer" "call:$RELAY wait:12 bye"
start 11-webrtc-like
( python3 "$HERE/phone.py" --ip 192.0.2.10 --sip 5070 --rtp 7100 --user pbx --log "$OUT/$CASE.pbx.json" answer ) & B=$!; sleep 0.5
ph a --ice call:sip:pbx@192.0.2.10:5070 wait:12 bye; sleep 1; pkill -f 'phone.py --ip 192.0.2.10'; wait $B 2>/dev/null; sudo pkill -INT tcpdump; sleep 1
start 12-late-offer;           both "answer" "--late call:$RELAY wait:12 bye"
start 13-audio-stops;          both "--stop-after 8 answer" "call:$AST wait:40 bye"
start 14-fork
( ph c --ring 20 answer ) & C=$!; both "answer" "call:sip:both@192.0.2.10:5060 wait:12 bye"; wait $C 2>/dev/null
start 15-blind-transfer
( ph c answer ) & C=$!
( ph b answer ) & B=$!; sleep 0.5; ph a call:$AST wait:8 refer:sip:c@192.0.2.10 wait:3 bye; sleep 10; sudo asterisk -rx 'channel request hangup all'; sleep 2
sudo pkill -f 'phone.py --ip 192.0.2.1[23]'; wait $B $C 2>/dev/null; sudo pkill -INT tcpdump; sleep 1
start 16-two-phones-one-address
( ph a --sip 5064 --rtp 7004 --log "$OUT/$CASE.near.json" answer ) & B=$!; sleep 0.5
ph a "call:sip:relay-near@192.0.2.10:5062" wait:12 bye; sleep 1; sudo pkill -f 'phone.py --ip 192.0.2.11'; wait $B 2>/dev/null; sudo pkill -INT tcpdump; sleep 1
# The PBX takes itself out of the audio; the capture sees the two phones, as a mirror port would.
sudo sed -i 's/^direct_media = no/direct_media = yes/' /etc/asterisk/pjsip.conf; sudo asterisk -rx 'core restart now'; sleep 6; sudo asterisk -rx 'core waitfullybooted'
CASE=17-direct-media; echo "### $CASE"; sudo tcpdump -q -U -i br0 -w "$OUT/$CASE.pcap" udp >/dev/null 2>&1 & sleep 1
both "answer" "call:$AST wait:14 bye"
sudo chown -R "$USER" "$OUT"; ls -la "$OUT"
sudo tail -20 /var/log/asterisk/messages.log
