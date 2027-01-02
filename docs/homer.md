# Add Homer to your voice stack

[Homer](https://github.com/sipcapture/homer) keeps a searchable history of
your SIP traffic.

- Your SIP servers send it a copy of every message they handle.
- HEP (the Homer Encapsulation Protocol) wraps each copy.
- Homer stores each one.
- Homer shows you any past call as a ladder of messages.

It answers "what happened to that call yesterday" without anyone having run a
capture at the time.

This guide stands up Homer beside an OpenSIPS proxy and has OpenSIPS send it
every call. With Kamailio instead, [one section](#with-kamailio) replaces
the OpenSIPS steps.

This guide installs Homer 11. Homer 7, which earlier versions of this page
installed, was three programs: heplify-server, PostgreSQL and homer-app.
[If you run Homer 7](#if-you-run-homer-7) says what changes.

This guide does not use sipnab. When you have this working,
[Connect sipnab to Homer](homer-sipnab.md) adds sipnab:

- as a second receiver,
- as another source.

The parts, and what each one does:

| Part | Role |
|---|---|
| **Homer** | One program in one container. It receives HEP on UDP port 9060, stores each message in files of its own, and serves the web interface and its API on port 8080. |
| **OpenSIPS** | Your SIP proxy. Its `tracer` module copies every message of a call to Homer over HEP. |

Everything below runs on one machine, which keeps the example short. The
[last section](#put-the-parts-on-different-machines) says what changes when
they are apart.

## Tested on

Every block on this page ran as written, in order, on 2027-01-01, with Homer
11.0.394. The machines were clean x86_64 runners of GitHub Actions with Ubuntu
24.04:

- one with OpenSIPS built from source,
- one with the OpenSIPS 4.0 packages,
- one with Kamailio.

On each, the test call gave the 13 rows that the page shows, before and after a
restart of Homer. Homer used less than 100 MB of memory.

- In [Put the parts on different machines](#put-the-parts-on-different-machines),
  a second network namespace took the place of the second machine. It had its
  own address, and passed the HEP on to the one Homer.
- A wrong password gave the `401` under
  [When something does not work](#when-something-does-not-work). The other
  faults listed there were caused on 2026-10-01, with Homer 7.

Nobody has run these for this page:

- Homer 11 on Debian 13 or on an arm64 machine. The image exists for arm64.
- The web interface, beyond that it answers.
- OpenSIPS and Kamailio side by side on one machine, with Homer 11.

| Software | Version or commit |
|---|---|
| Homer | [11.0.394](https://github.com/sipcapture/homer/releases/tag/11.0.394), the release current on 2027-01-01 |
| OpenSIPS, from packages | 4.0.4, from the OpenSIPS project's own package repository |
| OpenSIPS, from source | [`f46ef9337b`](https://github.com/OpenSIPS/opensips/commit/f46ef9337b), master, 4.1.0-dev |
| Kamailio | 6.1.6, from the Kamailio project's own package repository |
| SIPp (for the test call) | the distribution's `sip-tester` |

The examples use `192.0.2.10` as the machine's address. Replace it with yours
everywhere it appears.

## Before you start: your SIP server

Find your case, and follow the steps it names:

- **No SIP server yet.**
  - Follow every step.
  - The Build OpenSIPS step builds OpenSIPS for you.
  - You may rather run the OpenSIPS 4.0 packages. Then install them with
    [the Install OpenSIPS step of the OpenSIPS guide](opensips.md#install-opensips),
    and skip the Build OpenSIPS step here.
- **OpenSIPS already runs, from the packages or built from source.**
  - Skip the Build OpenSIPS step.
  - The `proto_hep`, `tracer` and `dialog` modules come with the `opensips`
    package and with the default build. So there is nothing to add.
  - The Configure OpenSIPS to send every call to Homer step finds your
    configuration file and replaces it.
  - On a machine whose script you want to keep, add the lines that step marks
    to your own script instead.
- **Kamailio already runs, or you want Kamailio.** Follow these, in order:
  - the Install Docker and Start Homer steps,
  - [With Kamailio](#with-kamailio), in place of the Build OpenSIPS and
    Configure OpenSIPS to send every call to Homer steps,
  - the steps from Place a test call to Operate it.
- **Both OpenSIPS and Kamailio on one machine.** Set up OpenSIPS as above, then
  see [With Kamailio](#with-kamailio), which covers both.

What changes on other systems:

- **Your SIP proxy** gets a configuration that sends a HEP copy of every
  message to Homer, on UDP port 9060.
- **The phones and carriers** see no change.
- **With Homer on a machine of its own,** the proxy sends to that machine's
  address. [Put the parts on different machines](#put-the-parts-on-different-machines)
  has the steps.

## Install Docker

Homer runs as containers. Install Docker Engine and the Compose plugin from
the Docker repository:

```bash
# Run all of these, in order.
sudo apt-get update
sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
. /etc/os-release
sudo curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"
```

Log out and back in so that your account's new `docker` group takes effect.
Then check:

```bash
docker compose version
```

## Start Homer

Homer is one container, from the
[sipcapture project's own image](https://github.com/sipcapture/homer/pkgs/container/homer).
Everything it stores goes into one Docker volume:

```bash
# Run all of these, in order.
sudo mkdir -p /opt/homer && sudo chown "$USER": /opt/homer
cd /opt/homer
cat > docker-compose.yml <<'EOF'
services:
  homer:
    image: ghcr.io/sipcapture/homer:11.0.394
    ports:
      - "9060:9060/udp"
      - "8080:8080"
    environment:
      # Receive HEP over UDP, and nothing else.
      HOMER_INGEST_UDP_PORT: "9060"
      HOMER_INGEST_HTTP_ENABLE: "false"
      # Write what arrives to disk every 5 seconds, and keep it for 7 days.
      HOMER_STORAGE_DUCKLAKE_CATALOG_PATH: /data/homer/homer_catalog.sqlite
      HOMER_STORAGE_DUCKLAKE_DATA_PATH: /data/homer/parquet
      HOMER_STORAGE_DUCKLAKE_FLUSH_INTERVAL_SEC: "5"
      HOMER_STORAGE_DUCKLAKE_COMPACTION_RETENTION_DAYS: "7"
      HOMER_STORAGE_DUCKLAKE_TUNING_MEMORY_LIMIT: "1GB"
      # Read it back.
      HOMER_NODE_ENABLE: "true"
      HOMER_NODE_DUCKLAKE_VOLUMES_0_NAME: default
      HOMER_NODE_DUCKLAKE_VOLUMES_0_TYPE: local
      HOMER_NODE_DUCKLAKE_VOLUMES_0_CATALOG_TYPE: sqlite
      HOMER_NODE_DUCKLAKE_VOLUMES_0_CATALOG_PATH: /data/homer/homer_catalog.sqlite
      HOMER_NODE_DUCKLAKE_VOLUMES_0_PATH: /data/homer/parquet
      # The web interface and its API.
      HOMER_COORDINATOR_ENABLE: "true"
      HOMER_COORDINATOR_HTTP_SERVER_PORT: "8080"
      HOMER_COORDINATOR_HTTP_SERVER_STATIC_PATH: /usr/local/homer-core/dist
      HOMER_COORDINATOR_NODES_0_NAME: local
      HOMER_COORDINATOR_NODES_0_HOST: 127.0.0.1
      HOMER_COORDINATOR_NODES_0_PORT: "50051"
      HOMER_COORDINATOR_SETTINGS_DB_PATH: /data/homer/homer_settings.sqlite
    volumes:
      - homer-data:/data/homer
    restart: unless-stopped

volumes:
  homer-data:
EOF
docker compose up -d
until curl -fs -o /dev/null localhost:8080; do sleep 2; done; echo ready
```

- `HOMER_STORAGE_DUCKLAKE_COMPACTION_RETENTION_DAYS` is how long Homer keeps
  messages. Here, it deletes them after 7 days.
- `HOMER_STORAGE_DUCKLAKE_FLUSH_INTERVAL_SEC` is how long a message can wait
  before a search finds it.
- `HOMER_STORAGE_DUCKLAKE_TUNING_MEMORY_LIMIT` bounds what its database may
  use. Homer itself took 60 MB with a few calls stored.

On its first start, Homer makes the account `admin` with a random password,
and writes the password to its log once. Keep it in a file that only you can
read:

```bash
# Run all of these, in order.
cd /opt/homer
(umask 077; docker compose logs --no-color homer \
  | sed -n 's/.*bootstrap_password=\([A-Za-z0-9_-]*\).*/\1/p' > admin-password)
cat admin-password
```

Open `http://192.0.2.10:8080` and log in as `admin` with that password. When
you change it in the web interface, write the new one to
`/opt/homer/admin-password` too: the searches below read it from there.

## Build OpenSIPS

Skip this step if OpenSIPS is already installed, from the packages or from
source.

OpenSIPS master builds with compiler optimizations turned off. That is right
for OpenSIPS's own developers and wrong for a proxy carrying calls.

- Turn them back on before you build.
- The `proto_hep` and `tracer` modules are part of the default build:

```bash
# Run all of these, in order.
sudo apt-get install -y --no-install-recommends build-essential bison flex uuid-dev pkg-config libncurses-dev libssl-dev
sudo mkdir -p /usr/local/src/voice && sudo chown "$USER": /usr/local/src/voice
cd /usr/local/src/voice
git clone https://github.com/OpenSIPS/opensips.git
cd opensips
git checkout f46ef9337b
make Makefile.conf
sed -i 's/^DEFS+= -DCC_O0/#DEFS+= -DCC_O0/' Makefile.conf
make -j2 all
sudo make install
/usr/local/sbin/opensips -V | head -2
```

Leave `DBG_MALLOC` as it is. With both it and `CC_O0` switched off, this commit
of master does not compile:

- `net/tcp_conn_defs.h` calls `get_ticks()` without including the header that
  declares it.
- Only `DBG_MALLOC`'s headers happen to supply it.

## Configure OpenSIPS to send every call to Homer

This configuration is a minimal proxy with tracing added. Your own script does
much more. The tracing part is:

- the block marked below,
- the `loadmodule` lines it needs.

### Write the configuration

The packages and the source build keep their configuration and their modules in
different places. The first two lines find them:

- `C` is your configuration file.
- `M` is the directory your install loads modules from. The script's `mpath`
  names it.

```bash
# Run all of these, in order.
for f in /etc/opensips/opensips.cfg /usr/local/etc/opensips/opensips.cfg; do sudo test -f "$f" && C=$f && break; done
for d in /usr/lib/*/opensips/modules /usr/local/lib64/opensips/modules; do [ -f "$d/tm.so" ] && M=$d && break; done
echo "configuration: $C   modules: $M"
sudo tee "$C" >/dev/null <<'EOF'
# OpenSIPS as a SIP proxy that sends every call to Homer over HEP.
log_level=3
stderror_enabled=no
syslog_enabled=yes
syslog_facility=LOG_LOCAL0
udp_workers=2
open_files_limit=4096

socket=udp:192.0.2.10:5060   # the address your phones and carriers reach
socket=hep_udp:127.0.0.1:6061   # HEP to Homer leaves through this socket

mpath="MODULES/"

loadmodule "proto_udp.so"   # built into the core, but still loaded by name
loadmodule "signaling.so"
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "rr.so"
loadmodule "maxfwd.so"
loadmodule "sipmsgops.so"
loadmodule "dialog.so"

loadmodule "mi_fifo.so"
modparam("mi_fifo", "fifo_name", "/run/opensips/opensips_fifo")

# Tracing: where HEP goes, and a name for it that trace() uses.
loadmodule "proto_hep.so"
modparam("proto_hep", "hep_id", "[homer] 127.0.0.1:9060; transport=udp; version=3")
modparam("proto_hep", "hep_capture_id", 101)
loadmodule "tracer.so"
modparam("tracer", "trace_id", "[tid]uri=hep:homer")

route {
	if (!mf_process_maxfwd_header(10)) {
		send_reply(483, "Too Many Hops");
		exit;
	}

	if (has_totag()) {
		if (is_method("ACK") && t_check_trans()) {
			t_relay();
			exit;
		}
		if (!loose_route()) {
			send_reply(404, "Not here");
			exit;
		}
		t_relay();
		exit;
	}

	if (is_method("CANCEL")) {
		if (t_check_trans())
			t_relay();
		exit;
	}
	t_check_trans();

	if (!is_method("INVITE")) {
		send_reply(405, "Method Not Allowed");
		exit;
	}

	record_route();

	# --- tracing starts here ---
	create_dialog();
	trace("tid", "d");
	# --- tracing ends here ---

	# Where the call goes. Here, a test callee on this machine; in your
	# stack, lookup("location"), dispatcher or a carrier.
	$du = "sip:127.0.0.1:5070";
	t_relay();
}
EOF
sudo sed -i "s|^mpath=\"MODULES/\"|mpath=\"$M/\"|" "$C"
sudo grep '^mpath=' "$C"
```

What the tracing lines do:

- `socket=hep_udp:127.0.0.1:6061` gives OpenSIPS a socket to send HEP from. Without it,
  OpenSIPS refuses to start: `No binding found for protocol proto_hep`.
- `hep_id` names a HEP destination, `homer`.
  - It is Homer on this machine, HEP version 3 over UDP.
  - Without `transport=udp`, OpenSIPS picks HEP over TCP, has no `hep_tcp`
    socket to send it from, and sends nothing.
- `hep_capture_id` is the number Homer shows as the source of these messages.
  Give each SIP server its own.
- `trace_id` defines `tid` as "send to `homer`".
- `create_dialog()` makes OpenSIPS track the call. `trace("tid", "d")` sends
  every message of that dialog, both legs, until it ends.

### If you built OpenSIPS from source: give it a user and a unit

The packages come with an `opensips` user and a systemd unit.

- If you installed them, or if your source build already runs as a service,
  skip to
  [Check the configuration and start OpenSIPS](#check-the-configuration-and-start-opensips).
- A fresh build has neither. Run OpenSIPS as its own user, under systemd:

```bash
# Run all of these, in order.
sudo useradd --system --home-dir /run/opensips --shell /usr/sbin/nologin opensips
sudo chown root:opensips /usr/local/etc/opensips
sudo chmod 750 /usr/local/etc/opensips
sudo tee /etc/systemd/system/opensips.service >/dev/null <<'EOF'
[Unit]
Description=OpenSIPS SIP server
After=network.target docker.service

[Service]
Type=forking
User=opensips
Group=opensips
RuntimeDirectory=opensips
RuntimeDirectoryMode=775
PIDFile=/run/opensips/opensips.pid
ExecStart=/usr/local/sbin/opensips -P /run/opensips/opensips.pid -f /usr/local/etc/opensips/opensips.cfg -m 64 -M 8
Restart=always
TimeoutStopSec=30s
LimitNOFILE=262144

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
```

### Check the configuration and start OpenSIPS

```bash
# Run all of these, in order.
for f in /etc/opensips/opensips.cfg /usr/local/etc/opensips/opensips.cfg; do sudo test -f "$f" && C=$f && break; done
sudo chown root:opensips "$C"
sudo chmod 640 "$C"
sudo opensips -C -f "$C"
sudo systemctl enable opensips
sudo systemctl restart opensips
systemctl is-active opensips
```

`opensips -C` checks the configuration and prints `config file ok` before you
start anything.

## Place a test call

SIPp plays both ends:

- a callee on this machine that echoes audio back,
- a caller that dials through OpenSIPS and plays a recorded G.711 sample.

So the call carries real audio both ways. SIPp's built-in caller ignores the
`Record-Route` header OpenSIPS adds. So its `BYE` would miss the proxy and draw
`404 Not here`. The two route `sed` lines make it honor the route set, the way
a real phone does:

```bash
# Run all of these, in order.
sudo apt-get install -y sip-tester
mkdir -p ~/sipp/pcap && cd ~/sipp
ln -sf /usr/share/sip-tester/*.pcap pcap/
sipp -sd uac_pcap > uac_rr.xml
sed -i 's|<recv response="200" rtd="true" crlf="true">|<recv response="200" rtd="true" crlf="true" rrs="true">|' uac_rr.xml
sed -i -E 's#^( *)(ACK|BYE) sip:\[service\]@\[remote_ip\]:\[remote_port\] SIP/2.0#\1\2 [next_url] SIP/2.0\n\1[routes]#' uac_rr.xml
sipp -sn uas -i 127.0.0.1 -p 5070 -rtp_echo -m 1 -bg
sudo sipp -sf uac_rr.xml 192.0.2.10:5060 -i 192.0.2.10 -p 5080 -s echo -m 1 -timeout 90s \
  -trace_msg -message_file uac.msg
grep -m1 -i '^Call-ID:' uac.msg
```

The caller needs `sudo` because it plays the audio sample through a raw socket.

- It sends about 7 seconds of audio, then a short DTMF clip, and hangs up.
- At the end, SIPp's statistics screen shows `Successful call` at 1.
- The last line prints the call's Call-ID.

OpenSIPS carries the signaling only. The audio goes straight between the two
ends, at the addresses and ports their SDP names.

## Find the call in Homer

The web interface at `http://192.0.2.10:8080` searches what Homer stored. To
check from the command line, use the search that comes in the same container.

### Check that Homer stored the call

- Homer writes what it received every 5 seconds. So the first line waits for
  that.
- Each row is one message.
- OpenSIPS sent each message twice, as it arrived and as it left, except the
  `100` it answers the caller with itself. So the test call gives 13 rows:

```bash
# Run all of these, in order.
sleep 10
cd ~/sipp
CALL=$(grep -m1 -i '^Call-ID:' uac.msg | awk '{print $2}' | tr -d '\r')
cd /opt/homer
docker compose exec -T -e HOME=/none homer /homer search --host 127.0.0.1:8080 \
  --user admin --pass "$(cat admin-password)" \
  --call-id "$CALL" --order-by timestamp --format csv --fields timestamp,method
```

The search covers the last hour. `--from 1d` looks back further.

`HOME=/none` leaves the command no place to save its login. With one, it would
use the saved login from then on, and fail when that ends after a day.

In the web interface, search for that Call-ID and open the call. Its call flow
draws the same 13 messages as a ladder between the caller, OpenSIPS and the
callee.

## Operate it

**Check health and read the logs.**

```bash
# Run all of these, in order.
cd /opt/homer && docker compose ps
docker compose logs --tail 20 homer
systemctl is-active opensips
```

**Keep more or fewer days.** Change
`HOMER_STORAGE_DUCKLAKE_COMPACTION_RETENTION_DAYS` in
`/opt/homer/docker-compose.yml` and start Homer again:

```bash
# Run all of these, in order.
cd /opt/homer
sed -i 's/RETENTION_DAYS: "7"/RETENTION_DAYS: "14"/' docker-compose.yml
docker compose up -d
```

**Restart.** A restart of Homer loses the HEP packets sent while it is down.
HEP over UDP is not retried.

```bash
# Run all of these, in order.
cd /opt/homer && docker compose restart
sudo systemctl restart opensips
```

**Uninstall.** `docker compose down -v` removes the container *and* its
volume. That volume is every stored message:

```bash
# Run all of these, in order.
cd /opt/homer && docker compose down -v
sudo systemctl disable --now opensips
```

## With Kamailio

Kamailio sends HEP with its own `siptrace` module. It comes with the
`kamailio` package.

- Set Kamailio up as [the Kamailio guide](kamailio.md) does, through its
  Configure Kamailio as a proxy step.
- Then follow the Install Docker and Start Homer steps here for Homer.
- In place of the Build OpenSIPS and Configure OpenSIPS to send every call to
  Homer steps, add tracing to Kamailio's configuration.
- The lines marked `tracing` are the ones to add to your own script:

```bash
# Run all of these, in order.
sudo tee /etc/kamailio/kamailio.cfg >/dev/null <<'EOF'
#!KAMAILIO
# Kamailio as a SIP proxy that sends every call to Homer over HEP.
debug=2
log_stderror=no
log_facility=LOG_LOCAL0
children=2

listen=udp:192.0.2.10:5060   # the address your phones and carriers reach

loadmodule "tm.so"
loadmodule "sl.so"
loadmodule "rr.so"
loadmodule "maxfwd.so"
loadmodule "siputils.so"
loadmodule "textops.so"
loadmodule "pv.so"
loadmodule "kex.so"
loadmodule "corex.so"
loadmodule "ctl.so"

# tracing: HEP version 3 to Homer, for every message
loadmodule "siptrace.so"
modparam("siptrace", "duplicate_uri", "sip:127.0.0.1:9060")
modparam("siptrace", "hep_mode_on", 1)
modparam("siptrace", "hep_version", 3)
modparam("siptrace", "hep_capture_id", 101)
modparam("siptrace", "trace_to_database", 0)
modparam("siptrace", "trace_on", 1)
modparam("siptrace", "trace_mode", 1)

request_route {
	if (!mf_process_maxfwd_header("10")) {
		sl_send_reply("483", "Too Many Hops");
		exit;
	}

	if (has_totag()) {
		if (loose_route()) {
			t_relay();
			exit;
		}
		if (is_method("ACK") && t_check_trans()) {
			t_relay();
		}
		exit;
	}

	if (is_method("CANCEL")) {
		if (t_check_trans()) {
			t_relay();
		}
		exit;
	}
	t_check_trans();

	if (!is_method("INVITE")) {
		sl_send_reply("405", "Method Not Allowed");
		exit;
	}

	record_route();

	# Where the call goes. Here, a test callee on this machine; in your
	# stack, lookup("location"), dispatcher or a carrier.
	$du = "sip:127.0.0.1:5070";
	t_relay();
}
EOF
sudo kamailio -c -f /etc/kamailio/kamailio.cfg
sudo systemctl enable kamailio
sudo systemctl restart kamailio
systemctl is-active kamailio
```

What the tracing lines do:

- `duplicate_uri` is where the copies go: Homer on this machine.
- `hep_mode_on` and `hep_version` wrap each copy in HEP version 3, over UDP.
- `hep_capture_id` is the number Homer shows as the source of these messages.
  Give each SIP server its own.
- `trace_to_database 0` sends the copies to Homer only. It sends none to a
  database of Kamailio's own.
- `trace_on 1` and `trace_mode 1` copy every message Kamailio receives and
  sends. The script needs no call to `sip_trace()`.

The steps from Place a test call to Operate it then work unchanged. Use
`kamailio` in place of `opensips` in the `systemctl` commands.

Kamailio, too, sends each message twice, as it arrived and as it left, except
its own `100`. The test call's search in the Find the call in Homer step returns
13 rows.

**With OpenSIPS on the same machine,** Kamailio listens on 5062, as
[OpenSIPS and Kamailio on one machine](kamailio.md#opensips-and-kamailio-on-one-machine)
sets it up.

- Change `5060` to `5062` in the `listen` line above.
- Give it its own `hep_capture_id`, such as `102`. Then Homer shows which proxy
  saw each message.
- Both send to the same Homer.

## Put the parts on different machines

**Homer on its own machine.** Set Homer up with the Install Docker and Start
Homer steps on that machine, here `192.0.2.20`. Point the SIP proxy at it.

- The first line finds the proxy's configuration: the OpenSIPS packages', a
  source build's, or Kamailio's.
- OpenSIPS also sends HEP from an address that reaches the other machine,
  rather than from the loopback one:

```bash
# Run all of these, in order.
for f in /etc/opensips/opensips.cfg /usr/local/etc/opensips/opensips.cfg /etc/kamailio/kamailio.cfg; do sudo test -f "$f" && C=$f && break; done
sudo sed -i -e 's|\[homer\] 127.0.0.1:9060|[homer] 192.0.2.20:9060|' \
  -e 's|^socket=hep_udp:127.0.0.1:6061|socket=hep_udp:192.0.2.10:6061|' \
  -e 's|"sip:127.0.0.1:9060"|"sip:192.0.2.20:9060"|' "$C"
sudo grep -nE 'hep_id|hep_udp|duplicate_uri' "$C"
case "$C" in */kamailio/*) sudo systemctl restart kamailio;; *) sudo systemctl restart opensips;; esac
```

Open UDP 9060 on the Homer machine to your SIP servers only. Open port 8080 to
the people who use the interface.

- Place the Place a test call step's test call on the proxy's machine.
- Its last line prints the call's Call-ID.
- Find the call on the Homer machine, with that Call-ID in place of the
  example's.
- As in the Find the call in Homer step, the first line waits until Homer has
  written it:

```bash
# Run all of these, in order.
sleep 10
CALL=1-1234@192.0.2.10
cd /opt/homer
docker compose exec -T -e HOME=/none homer /homer search --host 127.0.0.1:8080 \
  --user admin --pass "$(cat admin-password)" \
  --call-id "$CALL" --order-by timestamp --format csv --fields timestamp,method
```

**Several SIP servers.** Give each one the same destination and its own
capture id. Then Homer shows which server saw each message. OpenSIPS and
Kamailio on one machine is that case, and
[With Kamailio](#with-kamailio) sets it up.

## If you run Homer 7

Homer 7 and Homer 11 receive the same HEP on the same port, so nothing changes
on your SIP servers. What changes on the Homer machine:

- The web interface moves from port 9080 to 8080.
- heplify-server, homer-app and PostgreSQL go. So queries that you run against
  PostgreSQL have to become Homer searches.
- Homer 11 does not read the stored messages of Homer 7. Its `homer migrate`
  command copies settings and messages from the PostgreSQL database. Nobody has
  run that for this page.

Stop the old stack before you start the new one, because both need UDP port
9060.

## When something does not work

- **OpenSIPS does not start: `No binding found for protocol proto_hep`.** The
  configuration loads `proto_hep` but has no `socket=hep_udp:` line, such as
  `socket=hep_udp:127.0.0.1:6061`.
- **The search finds nothing.**
  - Look for the HEP on its way in: `sudo tcpdump -ni any udp port 9060`.
  - If nothing passes, check the `hep_id` address and `transport=udp`.
- **The search answers `401`.** `/opt/homer/admin-password` does not hold the
  password of `admin`. Homer writes the first one to its log once, when it makes
  the account.
- **`hep_id` without `transport=udp`.** OpenSIPS then sends nothing at all to
  Homer, by TCP or by UDP, and logs
  `trying to using proto hep_tcp/11 which is not initialized!`.
  Keep `transport=udp` in `hep_id`.
- **The test call's `BYE` gets `404 Not here`.** The caller ignored the route
  set. Use the edited `uac_rr.xml`, not SIPp's built-in `uac_pcap`.
