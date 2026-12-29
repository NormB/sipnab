# Run a fleet center

Run a fleet center when several sipnab instances must report to one place. It lists them
all, says which one went silent, and can hold their calls and traffic numbers. The
members connect to it, so it also works for a member behind a firewall or NAT.

**Words on this page.** A *member* is one running sipnab. The *center* is the sipnab
that the members report to. A *heartbeat* is a short message that a member sends
every 30 seconds: which version it runs, with which settings, and since when.

## Try it on one machine

This takes one sample file and three terminals. In the first one, make the keys and
start the center:

```bash
# Run all of these, in order.
mkdir -m 700 center-try && cd center-try
sipnab cert create --dir tls
sipnab fleet keygen --out store.key
(umask 077; openssl rand -hex 32 > center.signing)
sipnab fleet serve --listen 127.0.0.1:8444 --store center.store --store-key-file store.key \
  --signing-key-file center.signing --tls-cert tls/cert.pem --tls-key tls/key.pem
```

It is ready when it prints `fleet center serving HTTPS on 127.0.0.1:8444`, and it keeps
running. `store.key` encrypts what the center writes to its disk. `center.signing` makes
the tokens.

In the second terminal, go to the directory `center-try`. Make one token that lets
`edge-a` report, and one that lets you read:

```bash
# Run all of these, in order.
umask 077
openssl rand -hex 32 > edge-a.signing
sipnab --mint-token --token-scope fleet-report --token-id edge-a \
  --api-signing-key-file center.signing --api-token-ttl 2592000 > edge-a.token
sipnab --mint-token --token-scope inventory --token-audience fleet --token-id reader \
  --api-signing-key-file center.signing --api-token-ttl 2592000 > reader.token
```

Write this to the file `member.toml`. It tells a sipnab where to report:

```toml
[fleet]
report_url = "https://127.0.0.1:8444"
report_token_file = "edge-a.token"
report_ca_file = "tls/ca.pem"
spool_dir = "spool"
```

Start the member, still in the second terminal. The first command keeps other users from
changing the file, which sipnab warns about:

```bash
# Run all of these, in order.
chmod 600 member.toml
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap
sipnab -N -I sip-problem-call.pcap --no-cli-print --config member.toml --node-name edge-a \
  --api 127.0.0.1:8080 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem \
  --api-signing-key-file edge-a.signing
```

In the third terminal, go to the directory `center-try` and write the file
`center.toml`. It tells the commands where the center is:

```toml
[[host]]
name = "center"
url = "https://127.0.0.1:8444"
token_file = "reader.token"
ca_file = "tls/ca.pem"
```

Then ask the center for its members:

```bash
sipnab fleet members --center center.toml
```

```text
member  silent  last_heard_s  build             peer       streams  clock_offset_s
edge-a  false   3             0.6.2 (dcc4f20f)  127.0.0.1  1        0
1 member(s), 0 silent, at 2026-12-28T14:33:18Z
```

Stop the member with Ctrl-C, wait two minutes, and ask again. `silent` is now `true`,
and `sipnab fleet alerts --center center.toml` names the member and ends with exit
status `1`:

```text
Alerts at 2026-12-28T14:36:57Z: 1
rule           member  detail
member_silent  edge-a  edge-a has missed its heartbeats
```

Keep the directory: the first tries on the other fleet pages use it. To clean up, stop
the programs with Ctrl-C and delete `center-try`.

The rest of this page does the same for a real setup, where the center has its own
machine. The words in brackets, such as **[center]**, say where to do a step.

## Before you start

- **sipnab on the center.** A build with the `api` feature. It opens no
  capture and needs no capture privilege.
- **A TLS certificate for the center**, whose subject alternative name is the
  address or name members use, its key readable by the center's user only, and
  the certificate of the issuing CA on each member. The center does not start without one,
  because members send their token and their inventory.
  [Make a certificate](auth.md#make-a-certificate) makes one, and
  [Secure every listener](auth.md#secure-every-listener) has the options for a
  TLS proxy.
- **A signing key for the center**, in a file only the center's user can read.
  The center mints and verifies member tokens with it. It is not any member's
  REST API key.
- **A store key for the center**, in a file only the center's user can read.
  The center encrypts its store under it, and does not start without it.
  Step 1 creates it. [Encrypt the center's store](fleet-store.md#encrypt-the-centers-store)
  covers backup and rotation.
- **Network.** Each member reaches the center's port over TCP, 8444 in this
  section. The center needs no route to the members.
- **Disk.** The store file holds the newest heartbeat of each member: 1,884
  and 1,883 bytes of JSON for the two members of this run. Encryption adds 21
  bytes to each record and 120 bytes to the file.
- **Limits.** The center limits how much one member and one address may send, and
  runs in a sandbox. The defaults fit a first setup:
  [Limits and hardening](#limits-and-hardening).
- **One center per trust domain, or scoped readers.** A reader token reaches
  every member unless, from 0.5.303 on, you mint it with `--token-members`
  patterns ([Scope a reader to some members](fleet-members.md#scope-a-reader-to-some-members)).
- **Other systems.** No change. OpenSIPS, Kamailio, Homer and any HEP collector
  keep their configuration.

## Step 1: start the center

- **[center]** Create the signing key, readable by the center's user only:

  ```bash
  # Run all of these, in order.
  install -m 600 /dev/null /etc/sipnab/center.signing
  head -c 32 /dev/urandom | base64 > /etc/sipnab/center.signing
  ```

- **[center]** Create the store key, and copy it to your backup. The
  command writes the file with mode `0600` and prints the key's id:

  ```bash
  sipnab fleet keygen --out /etc/sipnab/center.storekey
  ```

  ```text
  store.key: key id ac7b02adecf75d31
  ```

  It prints the `--out` path as given, `store.key` in that run, then the id.

- **[center]** Create the directory the store lives in, private to the
  center's user. [Run the center as a service](#run-the-center-as-a-service)
  uses the same one:

  ```bash
  install -d -m 700 /var/lib/sipnab-fleet
  ```

- **[center]** Start it:

  ```bash
  sipnab fleet serve --listen 127.0.0.1:8444 --store /var/lib/sipnab-fleet/center.store \
    --store-key-file /etc/sipnab/center.storekey \
    --signing-key-file /etc/sipnab/center.signing \
    --tls-cert /etc/sipnab/center.crt --tls-key /etc/sipnab/center.key
  ```

  A development build after 0.5.300 logged these lines, in this order, on
  2026-12-22. That run listened on `127.0.0.1:19820`, under a key of its own:

  ```text
  INFO sipnab::app::fleet_center: fleet center store encryption sealed, key id 6236b355b3b8319b, 0 old key(s)
  INFO sipnab::app::fleet_center: fleet center answering 503 on 127.0.0.1:19820 until it serves: the center is rebuilding its member list from the history store
  INFO sipnab::output::api: REST API serves HTTPS only (TLS 1.2/1.3, ALPN http/1.1)
  INFO sipnab::output::api: REST API listening on 127.0.0.1:19820
  INFO sipnab::app::fleet_center: fleet center history store 'center.store.parquet': call records are kept 90 day(s), rollups 15 day(s), heartbeats 72 hour(s)
  INFO sipnab::app::fleet_center: fleet center store 'center.store': 0 member(s), 0 not heard for --forget-after-days 30 forgotten; 0 call record(s) in its intake
  INFO sipnab::app::fleet_center: fleet center serving HTTPS on 127.0.0.1:19820
  ```

  The first line names the key the center encrypts the store under (0.5.244
  and later). Until the last line the center answers `503`, as
  [What the center answers while it starts](fleet-history.md#what-the-center-answers-while-it-starts)
  describes.

  It creates the store with mode `0600`, encrypted. A member it has not heard
  from stays listed, silent, for `--forget-after-days` (default 30,
  `DEFAULT_FORGET_AFTER_DAYS`). Then the center forgets it, at start or
  within a minute. It logs the ids it
  forgot, and `member_expired` fires for 15 minutes.
  `--silent-after-missed` (default 3) sets how many of a member's heartbeat
  intervals may pass before it is silent. Members reaching the center by a name
  need that name in `--allowed-host`. [The CLI reference](cli-commands.md#fleet-inventory-sipnab-fleet)
  lists every flag.

- **[center]** Start it as the user that owns `/var/lib/sipnab-fleet`, not as
  root. Since 0.5.256 a center that root starts reads its key files and
  binds, then serves as `--user`, else `nobody`.
  [Run the center as a service](#run-the-center-as-a-service) has the unit
  and what a root start needs.

- **[center]** To refuse any member without a certificate from your own CA,
  as well as its token, add `--tls-client-ca /etc/sipnab/members-ca.pem`.
  [Require member certificates on a fleet center](mtls.md#require-member-certificates-on-a-fleet-center)
  makes the CA and the member certificates, and says how a member presents
  one.

- **[center]** The center and its members use sipnab's TLS key exchange.
  Under the default TLS profile, `hybrid`, a member offers the hybrid
  post-quantum group X25519MLKEM768 first, and the center agrees on it with a client that lists it first, so a member and a
  center of sipnab 0.5.283 or later agree on it
  ([Post-quantum key exchange](../SECURITY.md#post-quantum-key-exchange)).
  Under `--tls-profile cnsa2` it is ML-KEM-1024 alone; give both sides the
  profile ([Use the CNSA 2.0 TLS profile](tls-cnsa2.md)).

## Step 2: mint a token for each member and for each reader

- **[center]** A member's token has scope `fleet-report`, and its id is the
  member's name. Its audience is `fleet`, so no instance's REST API takes it.
  The center vouches for that name, and for nothing else the member says:

  ```bash
  sipnab --mint-token --token-scope fleet-report --token-id edge-a \
    --api-signing-key-file /etc/sipnab/center.signing --api-token-ttl 7776000
  ```

  It prints one token, starting `s2.`. A `fleet-report` token reaches the
  center's ingest and nothing else, on the center and on every other sipnab.
  Give each member its own token, so revoking one leaves the others working.

  A `fleet-report` token needs `--api-token-ttl`: sipnab refuses to mint one
  without it, because a member whose token expires stops reporting. 7776000
  seconds is 90 days. Plan to renew the token before then
  ([Renew a member's token](fleet-members.md#renew-a-members-token)). The member warns once
  a day during the last 7 days.

- **[center]** A token that reads the members list has scope `inventory`, as
  for `sipnab fleet inventory`, and the audience `fleet`:

  ```bash
  sipnab --mint-token --token-scope inventory --token-audience fleet \
    --token-id fleet-reader \
    --api-signing-key-file /etc/sipnab/center.signing --api-token-ttl 2592000
  ```

  The center refuses an instance's REST API token, and no instance takes a
  center's token, even when both come from the same key. A center
  token minted by an earlier release has the audience `api`. This release
  still takes it, and logs `was minted for the audience 'api'` once for each
  token id. Mint it again with `--token-audience fleet` before you upgrade
  to the next release, which refuses it.

## Step 3: make an instance a fleet member

A member writes its inventory as a heartbeat every `[fleet] heartbeat_secs`
(default 30) into its spool directory, and sends the spool to the center,
oldest first. While the center is away the heartbeats wait, and the capture
goes on: the member runs on threads of its own and the capture never waits
on them. The spool keeps at most `[fleet] spool_max_files` (default 2880, a day
at 30 s). Past that it drops the oldest heartbeats first,
then rollups, and call records only when the spool holds nothing else. A file
the center refuses for good (`400`, `413`) moves to `failed/` in the spool,
which keeps the newest 1000. A `408` or `429`, often from a proxy before the
center, waits and tries again, as a `503` does. When the center cannot take
call records now, the member sends the heartbeats that waited with them again
alone, so the center does not see the member go silent.

How the member sends its spool:

- **Many files in one request.** One request carries up to 1000 records or
  4 MiB, the most the center's ingest takes. A spool that waited out a day
  of outage drains in a few requests, not one request per file.
- **One connection.** The member keeps its connection to the center open
  between requests while the center keeps it, so a draining spool costs the
  center one TLS handshake.
- **Its own thread.** Delivery runs beside the heartbeat, so a slow center
  never delays the next heartbeat.
- **Spread retries.** The member spreads each wait between tries by up to a
  fifth either way, so members that lost the center together do not all come
  back in the same second.

The member creates its spool directory mode `0700` and its files `0600`,
whatever the process `umask`. When the member starts, it narrows to `0700` a
spool directory that an earlier release created with more. Heartbeats carry
the member's inventory.

The output below comes from a second run on 2026-11-07 on one host: the
center on `127.0.0.1:8444` over HTTPS, and `edge-a` reading a capture file
with its REST API on `127.0.0.1:18080`, reporting every 5 seconds.

- **Other systems.** The member opens TCP connections to the center's port:
  open it outbound from each member. Nothing else changes.

- **[member]** Put the token minted in step 2 in a file only the sipnab user
  can read, then add a `[fleet]` section to the member's configuration:

  ```toml
  [fleet]
  report_url = "https://127.0.0.1:8444"
  report_token_file = "/etc/sipnab/fleet/edge-a.report.token"
  report_ca_file = "/etc/sipnab/fleet/internal-ca.pem"
  spool_dir = "/var/lib/sipnab/fleet-spool"
  heartbeat_secs = 5
  ```

  A center that requires client certificates also needs
  `report_client_cert_file` and `report_client_key_file`
  ([Give sipnab's own clients a certificate](mtls.md#give-sipnabs-own-clients-a-certificate)).

  The flags `--fleet-report-url`, `--fleet-report-token-file`,
  `--fleet-report-ca-file`, `--fleet-report-client-cert-file`,
  `--fleet-report-client-key-file` and `--fleet-spool-dir` set the same and
  override the keys. `report_url` is `https://`. sipnab does not start with
  `http://` (exit `2` for a flag, `1` for a key), unless you set `--allow-http`
  (or `[fleet] allow_http = true`) and the center is on this machine.

- **[member]** Start the run as usual. It logs where it reports, what it
  pushes and when its token expires. This line comes from a run on
  2026-12-19 with its spool under `/tmp/FleetRun/run/var`:

  ```text
  INFO sipnab::app::fleet_member: fleet member reporting to https://127.0.0.1:19970/ every 5 s, spool '/tmp/FleetRun/run/var/spool-r', call records: none, rollups: every 60 s, token expires at 2027-03-19T14:18:45Z
  ```

- **[controller]** The center lists the member, with the member's own
  inventory under `self_reported`:

  ```text
  {"member":"edge-a","silent":false,"seconds_since_heartbeat":3,"verified":{"heartbeats":2,"peer":"127.0.0.1","received_at":"2026-11-07T18:31:28Z"},"node":"edge-a","interval":5,"seq":2}
  ```

  That line comes from the members list through
  `jq -c '.members[] | {member, silent, seconds_since_heartbeat, verified, node: .self_reported.inventory.node_name, interval: .self_reported.heartbeat_secs, seq: .self_reported.seq}'`.

**Verify the member:**

- **The center goes away.** This run stopped the center for 12 seconds. The
  member logged it once, its REST API still answered `200`, and two
  heartbeats waited in the spool (`00000000000000000005.json` and
  `00000000000000000006.json`):

  ```text
  WARN sipnab::app::fleet_member: fleet member: heartbeats wait in the spool: the center did not answer: 127.0.0.1:8444: Connection refused (os error 111)
  ```

- **The center returns.** The spool drained, and the center counted every
  heartbeat once: `heartbeats` 8 for `seq` 8.

  ```text
  INFO sipnab::app::fleet_member: fleet member: the center takes heartbeats again (was: the center did not answer: 127.0.0.1:8444: Connection refused (os error 111))
  ```

  The returned center first reported `edge-a` silent, from the time of its last
  heartbeat before the outage, then `heard again` once the spool drained.

- **The member stops.** This run killed `edge-a`. The center reported it
  silent three 5 s intervals later:

  ```text
  WARN sipnab::app::fleet_center: fleet member 'edge-a' is silent: no heartbeat for 15 s, more than 3 of its 5 s intervals
  ```

**Troubleshoot the member:**

- **`the center refused this member's token (HTTP 401)`.** The token was not
  minted with this center's key, it expired, or the center revoked its id.
  The message says `the token expired at <time>` when it has expired. The
  heartbeats wait in the spool. Mint a new token on the center (step 2) and
  write it over the token file. The member reads the file again when it
  changes, with no restart
  ([Renew a member's token](fleet-members.md#renew-a-members-token)).
- **`the center did not answer`.** The center is down, or a firewall drops
  the member's connections. The heartbeats wait; nothing needs doing on the
  member once the center is back. `no answer within 10 s` names a center
  that took the connection and did not answer.
- **`the center answered HTTP 503`.** The center is starting and rebuilds
  its member list, or its rate limit refused the member. The heartbeats
  wait, and the member tries again after 1 s, 2 s, 4 s and so on, at most
  one `heartbeat_secs` apart. When the answer has a `Retry-After`, the
  member waits at least that long, up to 300 s
  ([What the center answers while it starts](fleet-history.md#what-the-center-answers-while-it-starts)).
- **`the center did not answer: sending: invalid peer certificate: UnknownIssuer`.**
  The member does not trust the center's certificate. Set `report_ca_file` to
  the certificate of the issuing CA.
- **`the server requires a client certificate`, or `the server refused the client certificate`.**
  The center asks for a member certificate. The rest of the line says what is
  wrong with the one it got
  ([When a server refuses the certificate](mtls.md#when-a-server-refuses-the-certificate)).
- **`the spool holds [fleet] spool_max_files`.** The center was away long
  enough to fill the spool, and the member dropped the oldest heartbeats. A newer
  heartbeat says everything an older one did. The ERROR that names sealed
  deliveries means the member lost call records too.
- **`as duplicates it held already`.** The center held records the member
  sent. After a lost answer that is the resend. Otherwise another host sends
  under this member's token: give each host its own.

## Verify the center

`sipnab fleet members` shows the short list, as in the try. The API shows everything
that the center knows about a member:

- **[controller]** Read the members:

  ```bash
  curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $FLEET_READER_TOKEN" \
    https://127.0.0.1:8444/v1/fleet/members | jq 'del(.members[].self_reported.inventory)'
  ```

  ```json
  {
    "members": [
      {
        "identity_conflict": false,
        "member": "edge-a",
        "seconds_since_heartbeat": 0,
        "self_reported": {
          "heartbeat_secs": 30,
          "sent_at": "2026-11-07T15:41:36Z",
          "seq": 1,
          "stream": "edge-a-manual"
        },
        "silent": false,
        "streams_active": 1,
        "verified": {
          "heartbeats": 1,
          "peer": "127.0.0.1",
          "received_at": "2026-11-07T15:41:36Z"
        }
      }
    ],
    "now": "2026-11-07T15:41:36Z",
    "retention_hours": 72,
    "schema_version": 1,
    "silent_after_missed": 3
  }
  ```

  - `member` is the id of the token the heartbeat came with. The center
    verified it.
  - `verified` is what the center saw: when the newest heartbeat arrived, on
    the center's clock, from which address, how many heartbeats it
    accepted from this member, and, from 0.5.303 on, in `duplicates` how many
    of its records it took as duplicates since it started.
  - `self_reported` is what the member says about itself: its stream, place,
    send time, interval and `inventory`, the record in
    [GET /v1/inventory](api-routes-server.md#get-v1inventory). A member that is not
    honest can put anything there.
  - `silent` is `true` once more than `silent_after_missed` of the member's
    intervals passed with no heartbeat, measured on the center's clock. A
    center counts that time from its own start when it started after the
    member's last heartbeat. It also counts from the end of a time it could
    not write its store. A center that was down does not report every
    member silent as it returns.
  - `streams_active` counts the member's streams the center accepted a
    record of within 3 of its intervals, and `identity_conflict` is `true`
    while its records change stream back and forth: see [Step 3: send a
    heartbeat by hand](fleet-members.md#send-a-heartbeat-by-hand).
  - `clock_offset_secs` is how far the member's clock is ahead of the
    center's (negative: behind), read from the last 8 heartbeats the center
    heard since it started.
  - The answer also holds `forget_after_days`, and `center`: whether the
    center can write its store (`store_writable`), since when it cannot
    (`degraded_since`), the error (`last_error`), and the batches it refused
    meanwhile (`refused`).
  - `?member=<id>` asks for one member and `?silent=true` (or `false`) for
    the silent members (or the others). `?limit=<n>` (at most 1000, `MAX_MEMBERS_PAGE`) cuts the
    answer into pages by id: `more` says more members follow, and `next` is the
    `cursor` of the next page, passed as `?cursor=<next>`. Without `limit`
    the answer holds every member, about 2 KB each.

- **[controller]** Or read them with `sipnab fleet members`, which takes
  the same center file as `sipnab fleet traffic`, with an `inventory`
  token. `--silent` keeps the silent members, and `--limit` and `--cursor`
  page as above. `sipnab fleet history --member edge-a` reads a member's
  heartbeats, and `sipnab fleet calls` the call records with a `full`
  token; both page by `--cursor` too
  ([the CLI reference](cli-commands.md#fleet-inventory-sipnab-fleet)).

- **[center]** The center logs a member going silent, and coming back. In this run
  `edge-b` sent one heartbeat with a 1 s interval:

  ```text
  WARN sipnab::app::fleet_center: fleet member 'edge-b' is silent: no heartbeat for 3 s, more than 3 of its 1 s intervals
  INFO sipnab::app::fleet_center: fleet member 'edge-b' is heard again
  ```

## Run the center as a service

The purpose is a center that starts at boot and never serves as root.

**Before you start**

- The steps above work: the center starts by hand with your key files.
- The package created the `sipnab` user. Check with `id sipnab`.
- Nothing changes on a member.

**Steps**

- **[center]** Give the key files to the service's user, and to nobody
  else:

  ```bash
  # Run all of these, in order.
  chown sipnab:sipnab /etc/sipnab/center.signing /etc/sipnab/center.storekey /etc/sipnab/center.key
  chmod 600 /etc/sipnab/center.signing /etc/sipnab/center.storekey /etc/sipnab/center.key
  ```

- **[center]** Write `/etc/systemd/system/sipnab-fleet-center.service`. No
  package ships this unit:

  ```ini
  [Unit]
  Description=sipnab fleet center
  Documentation=https://sipnab.com
  After=network-online.target
  Wants=network-online.target

  [Service]
  Type=simple
  ExecStart=/usr/bin/sipnab fleet serve --listen 127.0.0.1:8444 \
    --store /var/lib/sipnab-fleet/center.store \
    --store-key-file /etc/sipnab/center.storekey \
    --signing-key-file /etc/sipnab/center.signing \
    --revoked-file /etc/sipnab/center.revoked \
    --tls-cert /etc/sipnab/center.crt --tls-key /etc/sipnab/center.key
  User=sipnab
  Group=sipnab
  NoNewPrivileges=true
  ProtectSystem=strict
  ProtectHome=true
  PrivateTmp=true
  # /var/lib/sipnab-fleet, private to the sipnab user: the store, its
  # intake and the history store live there.
  StateDirectory=sipnab-fleet
  StateDirectoryMode=0700
  Restart=on-failure
  RestartSec=5

  [Install]
  WantedBy=multi-user.target
  ```

  - The store path is the one of [Step 1](#step-1-start-the-center): a
    center started by hand first keeps its members.
  - `--revoked-file` is what [Revoke a member](fleet-members.md#revoke-a-member) writes.
    Create it before the first start, readable by `sipnab`:
    `install -m 640 -g sipnab /dev/null /etc/sipnab/center.revoked`.
  - `127.0.0.1:8444` serves members on this host only. Members on other
    hosts need a routable address in `--listen`, and the name they use for
    the center in `--allowed-host`, such as
    `--listen 0.0.0.0:8444 --allowed-host center.example.net`.

- **[center]** Start it:

  ```bash
  # Run all of these, in order.
  systemctl daemon-reload
  systemctl enable sipnab-fleet-center
  systemctl start sipnab-fleet-center
  ```

**Verify**

- **[center]** The service runs as `sipnab`:

  ```bash
  systemctl show sipnab-fleet-center -p User -p ActiveState
  ```

  ```text
  User=sipnab
  ActiveState=active
  ```

**A center that root starts**

A unit without `User=`, or `sudo sipnab fleet serve`, starts the center as
root. Since 0.5.256 it does not stay root.

- It reads the signing key, the store key and the TLS key, and binds
  `--listen`, as root. So the key files can stay `root` mode 0600, and the
  center can bind a port below 1024.
- Then it serves as `--user`, else `nobody`, and says so:

  ```text
  INFO sipnab::privilege: Dropped privileges to user 'nobody' (uid=65534, gid=65534)
  ```

- The store, its intake, the history store beside it and their directory
  must be that user's. A center that ran as root before 0.5.256 left them
  root's, so its first start after the upgrade refuses. It exits 2 and
  creates nothing:

  ```text
  sipnab fleet serve: started as root, this command runs as user 'nobody', and 'nobody' cannot write in '/var/lib/sipnab' (the directory of --store). Nothing was created. Choose one: chown nobody '/var/lib/sipnab'; run it with --user USER, naming a user who can; or pass --no-priv-drop to keep root
  ```

- Fix it once, for the user the center serves as, on the directory that
  holds your store:

  ```bash
  chown -R sipnab /var/lib/sipnab
  ```

  Then start the center with `--user sipnab`, or with `User=sipnab` in the
  unit.
- `--no-priv-drop` keeps root, as before 0.5.256, and logs one warning line.
- The center reads a `--revoked-file` again each time it changes, so the
  user the center serves as must be able to read it.

## Watch the center

The center answers four routes about itself beside the fleet's:

| Route | Token | Answers |
|---|---|---|
| `GET /healthz` | none | `200` `{"status":"alive"}` while the process answers, while it opens too |
| `GET /readyz` | none | `200` `{"status":"ready"}` when it serves and can write its store; `503` with the reason and `Retry-After` while it opens or cannot write |
| `GET /metrics` | `metrics` | Its series in the Prometheus text format. Mint the token with `--token-audience fleet`. Up to 0.5.303 sipnab refuses to mint that one: use a `full` token there |
| `GET /v1/inventory` | `inventory` | Its build (`build`, as an instance's inventory has it), process, settings, and what it holds |

Name the center in a `sipnab fleet inventory` hosts file with an
`inventory` token to see its build beside the members'.

`/metrics` carries these series, each counted since the center started:

| Series | Type | What it counts |
|---|---|---|
| `sipnab_fleet_center_requests_total{route,status}` | counter | Requests answered, by route and status |
| `sipnab_fleet_center_records_accepted_total` | counter | Records the ingest took as new |
| `sipnab_fleet_center_records_duplicate_total` | counter | Records it already held |
| `sipnab_fleet_center_call_records_stored_total` | counter | Call records stored |
| `sipnab_fleet_center_rollups_stored_total` | counter | Rollups stored |
| `sipnab_fleet_center_members` | gauge | Members the center knows |
| `sipnab_fleet_center_members_silent` | gauge | Members it counts silent |
| `sipnab_fleet_center_store_writable` | gauge | `1` while it can write its store, `0` while it refuses batches |
| `sipnab_fleet_center_store_refused_batches_total` | counter | Batches the center refused as it could not write its store |
| `sipnab_fleet_center_intake_records` | gauge | Call records and rollups waiting in the intake |
| `sipnab_fleet_center_intake_bytes` | gauge | Bytes of the intake |
| `sipnab_fleet_center_heartbeats_waiting` | gauge | Heartbeat rows waiting for a filing |
| `sipnab_fleet_center_history_files_written_total` | counter | Files written into the history store |
| `sipnab_fleet_center_filings_failed_total` | counter | Filings into the history store that failed |
| `sipnab_fleet_center_alerts_firing{rule}` | gauge | Alerts that fire, by rule, at the last evaluation; one series per rule |
| `sipnab_fleet_center_alert_exec_dropped_total` | counter | Alert changes `--alert-exec` was not run for |
| `sipnab_fleet_center_connections_dropped_total{reason}` | counter | From 0.6.2 on: connections the center closed. `reason` is `full` (it, or one address, had as many open as it keeps), `slow` (the TLS handshake or the headers took too long) or `stalled` (the peer took none of the answer) |
| `sipnab_fleet_center_start_time_seconds` | gauge | When the center started serving, as Unix time |

The center evaluates its [alert rules](fleet-traffic.md#steps-to-send-rollups) every
minute over the default windows. The center logs an alert that starts at WARN,
one that ends at INFO, one line per rule naming up to 10 members (`MAX_NAMED`).
`--alert-exec CMD` runs `sh -c CMD` for each alert that starts or ends,
with the alert in its environment, never in the command line:

| Variable | Value |
|---|---|
| `SIPNAB_FLEET_ALERT_STATE` | `firing` or `resolved` |
| `SIPNAB_FLEET_ALERT_RULE` | The rule, such as `member_silent` |
| `SIPNAB_FLEET_ALERT_MEMBER` | The member, empty for a rule about the fleet |
| `SIPNAB_FLEET_ALERT_DETAIL` | What the alert says |
| `SIPNAB_FLEET_ALERT_SINCE` | When it started firing, [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) |

The command starts with the same few variables as a capture's hooks. At
most 100 run at once (`MAX_HOOK_CHILDREN`). Past that, the center logs
and counts the change, and its command does not run.

Once a minute the center also logs the requests it refused (`400`, `401`,
`403`, `408`, `413`) in one line. The line names the token ids the requests
claimed and the addresses they came from.

## Troubleshoot the center

Each output below comes from the same run.

- **The center exits 2 with `started as root, this command runs as user`.**
  Root started it and the user it serves as cannot use the path the message
  names. [A center that root starts](#run-the-center-as-a-service) has the
  three ways out.

- **`401` on the ingest.** The token is not a `fleet-report` token this
  center's key signed, it expired, or its id is in the revocation file. A `full`, `admin` or
  `inventory` token gets `401` there too: only a member's token reports.
  Mint one as in step 2.

  ```text
  401 {"status":401,"title":"Unauthorized","type":"https://sipnab.com/problems/unauthorized"}
  ```

- **`401` on the members list.** The token is a member's token, which reads
  nothing. Use an `inventory` token.

- **`403` and `the token's id names no member`.** The token's `--token-id` has
  characters a member name cannot have. This run minted one with the id
  `edge a`:

  ```text
  403 {"detail":"the token's id names no member: mint it with --token-id of 1 to 64 letters, digits, '.', '_' or '-'","status":403,"title":"Forbidden","type":"https://sipnab.com/problems/forbidden"}
  ```

- **`400` and a line number.** A record in the batch is not one the center
  reads, and the center accepted none of the batch. The detail names the line
  and the field:

  ```text
  400 {"detail":"line 2: not a record: expected ident at line 1 column 2","status":400,"title":"Bad Request","type":"https://sipnab.com/problems/bad-request"}
  ```

- **`has no certificate`.** The command line names no `--tls-cert` and
  `--tls-key`. It exits `2` before it creates the store:

  ```text
  sipnab fleet serve: fleet center refuses to start: --listen 192.0.2.10:8444 is not a loopback address and has no certificate, so tokens and call data would cross the network in plain HTTP. To serve HTTPS, make a certificate once with: sipnab cert create --dir tls --name NAME (the host name or address that clients use); then use: --listen 192.0.2.10:8444 --tls-cert tls/cert.pem --tls-key tls/key.pem. To serve plain HTTP behind a TLS proxy, as in a container, use: --listen 192.0.2.10:8444 --insecure-plain-http-on-network
  ```

- **`can be read or written by other users`.** Other users can read the store
  file. Run `chmod 600` on it. It exits `2`:

  ```text
  sipnab fleet serve: --store 'center.store' can be read or written by other users (mode 0644); chmod 600 it
  ```

- **`503` and `the center is rebuilding its member list from the history
  store`.** The center has bound its port and not yet opened its store. Ask
  again after the `Retry-After` seconds
  ([What the center answers while it starts](fleet-history.md#what-the-center-answers-while-it-starts)).

- **A member stays `silent`.** The center has had no heartbeat from it for
  more than `silent_after_missed` of its intervals: the member is down, cannot
  reach the center, or the center refuses its token. `seconds_since_heartbeat` says
  how long ago the last one arrived. A member gone for good stays listed for
  `--forget-after-days`.

- **`503` and `the center could not write its store`.** The disk under the
  store is full or failing. The center keeps nothing of the batch, and the
  member sends it again after `Retry-After` (30 s). The center logs the
  first failure at ERROR, then one line a minute with the count.
  `center_degraded` fires, `/readyz` answers `503`, and no member is
  reported silent meanwhile. Free the space: the next write ends it, and
  the log says how many batches the center refused.

- **`identity_conflict` fires.** Two processes send under one member's
  token, for example a host cloned with its configuration. Give the clone
  its own token id. A member restarted with a new spool is not a conflict:
  its old stream ended before the new one began.

- **`clock_skew` fires.** The member's clock is off. The center measures
  silence on its own clock, which the skew leaves alone. Rollups fall in
  windows on the member's clock, so its traffic falls in other windows;
  `GET /v1/fleet/traffic` names such members in `clock_skew`. Fix the
  member's time source.

- **The center logs `request(s) refused in the last minute`.** Requests
  with no valid token, a bad record or too large a body, summed once a
  minute by status. The line names the token ids they claimed and the
  addresses they came from. The center reads a claimed id without checking
  the token, so it says who the request said it was, not who it was.

[docs/errors.md](errors.md#fleet-center-sipnab-fleet-serve) lists every message
the center prints.

## Limits and hardening

- **Limits.** Each request passes these checks before the center reads its
  body:
  - The center handles at most 256 requests at once (`MAX_IN_FLIGHT`); past that
    the answer is `503` with `Retry-After: 1`. A member's check-in for asks,
    from 0.5.303, stops counting once its token passes, since it waits up to
    a minute.
  - `--rate-limit-per-peer` counts requests per address for IPv4 and per
    `/64` for IPv6. The count holds 4096 networks (`MAX_TRACKED`) and drops
    the one heard from longest ago to take a new one, so a flood from many
    addresses cannot lock a member out.
  - A request without a token the center accepts gets `401`. The ingest
    and, from 0.5.303, the check-in for asks take a `fleet-report` token only.
  - `--rate-limit-per-peer` counts requests per token id too, however many
    addresses use the token.
  - A member that sent more than 4 MiB (`MEMBER_BYTES_PER_SEC`) or 2000
    records (`MEMBER_RECORDS_PER_SEC`) a second, counted over 10 seconds
    (`MEMBER_WINDOW`), gets `503` with `Retry-After` until the 10 seconds
    end.

  The center keeps at most 4096 connections open (`MAX_FLEET_CONNECTIONS`),
  and at most three quarters of the files the process may open. One address,
  loopback excepted, holds at most half of them. The center closes a
  connection past either limit. A request's line and headers must arrive within 30
  seconds (`HEADER_READ_TIMEOUT`), and an ingest body within 30 seconds
  (`BODY_READ_TIMEOUT`, `408` past it). The center closes a connection whose
  peer takes no byte of an answer for 30 seconds (`WRITE_STALL_TIMEOUT`).

  The center reads at most 4 MiB of
  one request (`MAX_INGEST_BYTES`) and answers `413` past it. It refuses a
  heartbeat whose `inventory` is over 64 KiB of JSON (`MAX_INVENTORY_BYTES`),
  and a call record whose `call` is over 256 KiB (`MAX_CALL_BYTES`), with
  `400`. A center reachable from outside your
  network should also require member certificates
  ([Require client certificates](mtls.md#require-member-certificates-on-a-fleet-center)).
- **Hardening, from 0.5.303 on.** Every `sipnab fleet` command sets
  no-new-privs, so no program it runs gains privileges. Release 0.5.302 does
  neither this nor the sandbox below. `fleet serve` installs a Landlock path sandbox
  after it drops privileges: it reaches the directory of `--store` (the store,
  its intake and its history) and the directory of `--revoked-file`, and no
  other file. With `--drill-token-dir` it also reads that directory, the
  directory of the CA for the members' certificates, and the files name lookups read
  (`/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/host.conf`,
  `/etc/gai.conf`). When a program replaces one of those files in `/etc`,
  restart the center, which still sees the old one. `--sandbox best-effort`, the default, serves without the sandbox
  on a kernel without Landlock and logs a warning; `--sandbox required`
  refuses to start there; `--sandbox off` installs none. With `--alert-exec`
  the center installs none either, because the command would run inside it and
  reach neither its shell nor its own files: `best-effort` logs a warning, and
  `required` refuses to start.

## Where the output comes from

The output of "Try it on one machine" comes from the released 0.6.2. The other output
on this page comes from development builds: of 0.5.236 on 2026-11-07, and later where
the text gives a date. They ran on one host, with the center on `127.0.0.1:8444` and the
instance `edge-a` on `127.0.0.1:18080`. The commands name files as a deployment would,
under `/etc/sipnab` and `/var/lib/sipnab-fleet`. The log lines show the names that the
run used.

## Next

- [Watch the traffic of a fleet](fleet-traffic.md)
- [Find a call across a fleet](fleet-calls.md)
- [Manage the members of a fleet](fleet-members.md)
