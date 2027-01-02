# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Asterisk as a PBX between two legs; it listens on 5060.
set -e
printf '[options]\n' > /etc/asterisk/asterisk.conf
printf '[modules]\nautoload = yes\n' > /etc/asterisk/modules.conf
printf '[logfiles]\nmessages.log => notice,warning,error\n' > /etc/asterisk/logger.conf
printf '[general]\nrtpstart = 10000\nrtpend = 11000\n' > /etc/asterisk/rtp.conf
# The music on hold is a tone made here, so no recording of anyone is in a capture.
mkdir -p /var/lib/asterisk/moh-lab
python3 - <<'X'
import math, struct, wave
w = wave.open("/var/lib/asterisk/moh-lab/tone.wav", "wb")
w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000)
w.writeframes(b"".join(struct.pack("<h", int(6000 * math.sin(2 * math.pi * 400 * i / 8000))) for i in range(40000)))
X
printf '[default]\nmode = files\ndirectory = /var/lib/asterisk/moh-lab\n' > /etc/asterisk/musiconhold.conf
phone() { # name address
  cat <<X
[$1]
type = endpoint
context = phones
disallow = all
allow = ulaw
direct_media = no
aors = $1
rtp_symmetric = no
force_rport = yes
[$1]
type = aor
contact = sip:$1@$2:5060
[$1-ip]
type = identify
endpoint = $1
match = $2
X
}
{ printf '[transport-udp]\ntype = transport\nprotocol = udp\nbind = 192.0.2.10:5060\n'
  phone a 192.0.2.11; phone b 192.0.2.12; phone c 192.0.2.13; } > /etc/asterisk/pjsip.conf
cat > /etc/asterisk/extensions.conf <<'X'
[phones]
exten => b,1,Dial(PJSIP/b,30)
exten => c,1,Dial(PJSIP/c,30)
exten => both,1,Dial(PJSIP/b&PJSIP/c,30)
X
