#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Build Asterisk, OpenSIPS and rtpengine from their masters into ~/built.
[ "$(uname -s)" = "Linux" ] || { echo "the call lab needs Linux: network namespaces and nftables" >&2; exit 2; }
set -ex
mkdir -p ~/built && cd ~/built
sudo apt-get update -q
sudo apt-get install -yq --no-install-recommends git build-essential devscripts equivs fakeroot curl pkg-config bzip2 patch \
  libedit-dev libjansson-dev libxml2-dev uuid-dev libsqlite3-dev libssl-dev bison flex libncurses-dev tcpdump tshark nftables >/dev/null
[ -d asterisk ] || { git clone -q --depth 1 https://github.com/asterisk/asterisk.git
  (cd asterisk && ./configure >/dev/null && make -j4 >/dev/null 2>make.err || { tail -30 make.err; exit 1; }); }
[ -d opensips ] || { git clone -q --depth 1 https://github.com/OpenSIPS/opensips.git
  (cd opensips && make Makefile.conf && sed -i 's/^DEFS+= -DCC_O0/#DEFS+= -DCC_O0/' Makefile.conf && make -j4 all >/dev/null); }
if [ ! -d debs ]; then git clone -q --depth 1 https://github.com/sipwise/rtpengine.git
  (cd rtpengine && sudo mk-build-deps -i -r -t "apt-get -yq --no-install-recommends" debian/control >/dev/null && dpkg-buildpackage -us -uc -b -j4 >/dev/null 2>../rtpe.err || { tail -40 ../rtpe.err; exit 1; })
  git -C rtpengine rev-parse HEAD > rtpengine.commit; mkdir debs; mv ngcp-rtpengine-daemon_*.deb ngcp-rtpengine-utils_*.deb debs/; rm -rf rtpengine ./*.deb; fi
(cd asterisk && sudo make install >/dev/null 2>&1)
(cd opensips && sudo make install >/dev/null 2>&1)
sudo apt-get install -yq ./debs/*.deb >/dev/null
echo "asterisk $(git -C asterisk rev-parse HEAD)"; echo "opensips $(git -C opensips rev-parse HEAD)"; echo "rtpengine $(cat rtpengine.commit)"
