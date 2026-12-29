# Commands: fleet, cert and g729

sipnab has three commands of their own beside its options. Use this page to look
up what they take. `sipnab fleet` works with many sipnab instances, `sipnab cert`
makes a certificate, and `sipnab g729` installs the tables for G.729 audio. None
of them captures traffic.

| To do this | Command |
|---|---|
| Ask every instance for its version and state | [`sipnab fleet inventory`](#sipnab-fleet-inventory) |
| Run a center that instances report to | [`sipnab fleet serve`](#sipnab-fleet-serve) |
| Make the key for the center's store | [`sipnab fleet keygen`](#sipnab-fleet-keygen) |
| Check the center's stored history | [`sipnab fleet verify`](#sipnab-fleet-verify) |
| See the traffic of all instances | [`sipnab fleet traffic`](#sipnab-fleet-traffic) |
| See what is wrong in the fleet now | [`sipnab fleet alerts`](#sipnab-fleet-alerts) |
| List instances, their past reports, or their calls | [`sipnab fleet members`, `history`, `calls`](#sipnab-fleet-members-history-and-calls) |
| Find the other legs of one call | [`sipnab fleet correlated`](#sipnab-fleet-correlated) |
| Search the instances for calls | [`sipnab fleet dialogs`](#sipnab-fleet-dialogs) |
| Make a certificate for HTTPS | [`sipnab cert create`](#certificates-sipnab-cert) |
| Install or check the G.729 tables | [`sipnab g729`](#g729-tables-sipnab-g729) |

Exit code `0` means that the command did what you asked. The text of each command
says what `1` and `2` mean for it.

## Fleet inventory (`sipnab fleet`)

A fleet is a group of sipnab instances on different machines. In a fleet, a
member is one instance, and the center is the program that they report to.
[Manage many sipnab instances](fleet.md) explains how to set one up.

### `sipnab fleet inventory`

`sipnab fleet inventory` asks every sipnab instance in a hosts file for its inventory (`GET /v1/inventory`) and prints one row per instance and the findings across them. It opens no capture. [Manage many sipnab instances](fleet.md) is the full how-to.

- `--hosts <FILE>`: the hosts file, one `[[host]]` table per instance with `name`, `url`, `token_file`, an optional `ca_file`, and an optional `client_cert_file` with its `client_key_file` for an instance that asks for a client certificate.
- `--json`: print the report as JSON instead of a table.
- `--timeout <SECS>`: seconds to wait for each instance to connect and answer, 1 to 300. Default `10`.
- `--tls-profile <hybrid|approved|cnsa2>`: the TLS profile of the connections to the instances. Default `hybrid`. `approved`, from 0.6.0 on, leaves out X25519 alone and ChaCha20-Poly1305. `cnsa2` offers only TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024 and ML-DSA-87, and refuses an instance that does not agree them. The command reads no configuration file, so `[tls] profile` does not apply. How-to: [Use the CNSA 2.0 TLS profile](tls-cnsa2.md). Since 0.5.284.
- `--no-classical-tls`: refuse a peer without a post-quantum key exchange (ML-KEM, FIPS 203): only TLS 1.3 with X25519MLKEM768 or SecP256r1MLKEM768. From 0.6.0 on. See [Refuse a classical key exchange](post-quantum-tls.md#refuse-a-classical-key-exchange).
- `--user <USER>`: started as root, read the hosts file and the token files, then ask the instances as this user. Default `nobody`. Since 0.5.256.
- `--no-priv-drop`: started as root, stay root. One warning line says so. Since 0.5.256.

It exits `0` when every instance answered and there is no finding, `1` when an instance did not answer or there is a finding, and `2` when it cannot use the hosts file.

### `sipnab fleet keygen`

`sipnab fleet keygen --out <FILE>` creates the key a fleet center encrypts its store under: a new file with mode 0600 that holds 32 random bytes in base64. It prints the key's id, which is not secret, and exits `2` without writing when the file exists.

### `sipnab fleet serve`

`sipnab fleet serve` runs a fleet center: fleet members push heartbeats to its `POST /v1/fleet/ingest`, and it serves every member, with the ones gone silent, on `GET /v1/fleet/members`. It opens no capture, and runs until SIGINT or SIGTERM. [Run a fleet center](fleet-center.md) is the how-to.

- `--listen <ADDR>`: the address to serve on, `HOST:PORT`. It needs `--tls-cert` and `--tls-key` ([`sipnab cert create`](auth.md#make-a-certificate) makes both): the center refuses plain HTTP.
- `--plain-http`: serve plain HTTP on a loopback address, without `--tls-cert`, as for a TLS proxy on this machine. The center logs a warning at each start. Off by default.
- `--allow-http`: pull a member's calls at an `http://` URL, to this machine only: every address its host has must be loopback. For `--drill-allow-loopback`. Off by default.
- `--insecure-plain-http-on-network`: serve plain HTTP on an address that is not loopback, without `--tls-cert`: only for a TLS proxy in front, as in a container. Members' tokens and call data then cross that network in clear text, and the center logs a warning at each start. Off by default.
- `--store <FILE>`: the store file, the newest heartbeat of each member, encrypted. The center creates it with mode 0600, and refuses a store other users can read.
- `--store-key-file <FILE>`: the key the center encrypts the store under, readable by this user only. Required: the center stores nothing in clear, and does not start without it. `sipnab fleet keygen --out <FILE>` creates one. Back the file up: without it nobody can read the store. How-to: [Encrypt the center's store](fleet-store.md#encrypt-the-centers-store).
- `--store-old-key-file <FILE>`: an earlier `--store-key-file` the store may still be under (repeatable). The center rewrites the store under the current key when it starts, so it needs the old key for one start.
- `--store-encryption <sealed>`: how the center encrypts the store. Default `sealed`: the center seals the file as one object with AES-256-GCM. No value turns encryption off. The help lists no other value: the center refuses `modular` and `both` at start, as no build reads or writes them yet.
- `--signing-key-file <FILE>`: the key that signs member and reader tokens, readable by this user only. Mint tokens with it: `--token-scope fleet-report --token-id <member>` for a member, `--token-scope inventory --token-audience fleet` for a reader. The center takes tokens of the audience `fleet`; it still takes an `api` token minted by an earlier release, with a warning once per token id.
- `--revoked-file <FILE>`: tokens no longer accepted, one entry per line: a token id, `jti:<jti>`, or `<id> not-before=<RFC 3339 time>`, which refuses the id's tokens minted before that time. sipnab re-reads the file when it changes. When it cannot read the file, it keeps the last list; until it has read one, it refuses every token.
- `--tls-bind-token-to-cert <san-uri|san-dns|cn>`: take a member's report only when its verified client certificate names its token's id: the last `/` part of a URI SAN, a DNS SAN, or the subject's CN. Needs `--tls-client-ca` with `--tls-client-auth required`. A member on another member's certificate gets `403`. A `fleet-admin` token needs it always. Off by default; a later release turns it on with `--tls-client-auth required`.
- `--tls-cert <FILE>` and `--tls-key <FILE>`: serve HTTPS with this certificate chain and key. sipnab refuses a key that every user on the host can read (`chmod 600` it, or `640` with the service account's group).
- `--tls-client-ca <FILE>`: require each member to present a TLS client certificate from a CA in this PEM file, as well as its token (mutual TLS). Needs `--tls-cert` and `--tls-key`. Alone it means `--tls-client-auth required`. The rules are those of `--api-tls-client-ca`. How-to: [Require client certificates](mtls.md#require-member-certificates-on-a-fleet-center).
- `--tls-client-auth <off|optional|required>`: when the center asks for a client certificate. Default `required` with `--tls-client-ca`, else `off`. sipnab refuses `optional` or `required` without `--tls-client-ca`. `off` wins over `--tls-client-ca`.
- `--tls-profile <hybrid|approved|cnsa2>`: the TLS profile of the listener. Default `hybrid`. `approved`, from 0.6.0 on, leaves out X25519 alone and ChaCha20-Poly1305. Under `cnsa2` the certificate and key must be ML-DSA-87, or the center does not start, and the center refuses a member that does not offer TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024 and ML-DSA-87. The command reads no configuration file, so `[tls] profile` does not apply. How-to: [Use the CNSA 2.0 TLS profile](tls-cnsa2.md). Since 0.5.284.
- `--no-classical-tls`: refuse a peer without a post-quantum key exchange (ML-KEM, FIPS 203): only TLS 1.3 with X25519MLKEM768 or SecP256r1MLKEM768. From 0.6.0 on. See [Refuse a classical key exchange](post-quantum-tls.md#refuse-a-classical-key-exchange).
- `--retention-hours <HOURS>`: hours call records wait in the intake for a filing, 1 to 87600. Default `72`. A build with the history store keeps heartbeats that long too, by whole UTC days.
- `--forget-after-days <DAYS>`: days a member stays listed after its last heartbeat, silent, with `member_silent` firing, 1 to 3650. Default `30`. Then the center forgets it, logs its id, and `member_expired` fires for 15 minutes.
- `--silent-after-missed <N>`: a member is silent once more than this many of its heartbeat intervals pass without one, 1 to 1000. Default `3`. A center counts that time from its own start, and from the end of a time it could not write its store, when those are later than the member's last heartbeat.
- `--alert-exec <CMD>`: run `sh -c CMD` each time an alert starts or ends, with `SIPNAB_FLEET_ALERT_STATE` (`firing` or `resolved`), `SIPNAB_FLEET_ALERT_RULE`, `SIPNAB_FLEET_ALERT_MEMBER`, `SIPNAB_FLEET_ALERT_DETAIL` and `SIPNAB_FLEET_ALERT_SINCE`. The center evaluates its alert rules every minute. At most 100 commands run at once. How-to: [Watch the center](fleet-center.md#watch-the-center).
- `--allowed-host <HOST>`: a `Host` value to serve beyond the loopback names and the bound address, such as the name members use for the center (repeatable). `*` turns the check off.
- `--rate-limit-per-peer <N>`: requests per second one network (an IPv4 address, or an IPv6 `/64`) and one token id may each make before they get `503`. `0` turns the limit off. Default `100`. The count holds 4096 networks and forgets the one heard from longest ago, so it never refuses a new one for room.
- `--calls-retention-days <DAYS>`: days of call records the history store keeps, 1 to 548. Default `90`. The center removes the days past it at start and every minute. A build without the history store does not use it.
- `--rollups-retention-days <DAYS>`: days of rollups the history store keeps, 1 to 400. Default `15`. The center removes the days past it at start and every minute, apart from the call records' `--calls-retention-days`. A build without the history store does not use it.
- `--calls-flush-secs <SECS>`: seconds between two filings of the acknowledged call records and heartbeats into the history store, 1 to 3600. Default `60`. Each filing writes one file for each class and day, whatever the number of members, so `60` is at most 1,440 files a day in each class. One question opens at most 4,096 files: about 2.8 days at `60`, 28 days at `600`. A build without the history store does not use it.
- `--sandbox <off|best-effort|required>`: bound the files the center can reach with Landlock, after it drops privileges: the directory of `--store` (the store, its intake and its history) and the directory of `--revoked-file`. Default `best-effort`: install what the kernel supports and serve either way, with a warning when nothing is in force. `required` refuses to start without the sandbox; `off` installs none. With `--alert-exec` the center installs none, because its command would run inside it: `best-effort` warns and `required` refuses to start. Every `sipnab fleet` command also sets no-new-privs. Since 0.5.303.
- `--history-max-gib <GIB>`: the most GiB the history store holds, 0 to 1048576. Default `0`, no bound. Past it the center removes the oldest day of call records, rollups and heartbeats, then the next, logging each; it never removes today's files, and when they alone are over the bound it files nothing more until they are within it, so members wait. A build without the history store does not use it.
- `--intake-high-water-mib <MIB>`: the most MiB of acknowledged call records and rollups the intake holds while they wait for a filing, 1 to 65536. Default `64`. Past it the center answers a batch that holds any with `503` and `Retry-After` and keeps taking heartbeats; one member holds at most a quarter of it. The center removes no record it acknowledged for room. Since 0.5.301.
- `--drill-token-dir <DIR>`: the members' drill tokens, `<member>.token`, each the `fleet-drill` token that member's own key minted, readable by this user only. The center pulls a drill-down only from a member with a file here. Default: none, and the center pulls no member. From 0.5.303.
- `--drill-ca-file <FILE>`: a PEM CA file to trust for the members' REST API certificates instead of the host's bundle. The center refuses to start when it does not load. From 0.5.303.
- `--drill-timeout-secs <SECS>`: seconds one drill-down waits for each member to connect and answer, 1 to 120. Default `20`. From 0.5.303.
- `--drill-max-members <N>`: the most members one drill-down asks, 1 to 1000. Default `50`. The center refuses a question that would ask more with `400`. From 0.5.303.
- `--drill-allow-loopback`: pull members whose `<member>.url` resolves to loopback, as when the center and its members share one host. Link-local, unspecified and multicast addresses stay refused. From 0.5.303.
- `--ask-ttl-secs <SECS>`: seconds a relayed ask waits for its member's answer, 10 to 600. Default `120`. A member not answered by then is `timed_out`. From 0.5.303.
- `--audit-retention-days <DAYS>`: days of drill-down audit records the center keeps in `<store>.audit`, sealed under the store key, 1 to 3650. Default `365`. From 0.5.303.
- `--user <USER>`: started as root, read the key files and bind the listener, then serve as this user. Default `nobody`. The store, its directory and the history beside it must be this user's, or the center refuses to start ([Run the center as a service](fleet-center.md#run-the-center-as-a-service)). Since 0.5.256.
- `--no-priv-drop`: started as root, stay root. One warning line says so. Since 0.5.256.

A build whose `--version` lists `fleet-store` has the history store: it keeps the call records members push and every heartbeat in sealed Parquet files under `<store>.parquet`, answers `GET /v1/fleet/calls` to a `full` token and `GET /v1/fleet/members/{id}/history`, `GET /v1/fleet/traffic` and `GET /v1/fleet/alerts` to an `inventory` token, and rebuilds its member list from the heartbeats when it starts without its store file. A build without it logs `this build has no history store` at start, and those routes answer `501`. [Keep call history at the center](fleet-history.md#keep-call-history-at-the-center) and [Keep heartbeat history at the center](fleet-history.md#keep-heartbeat-history-at-the-center) are the how-tos.

It exits `0` once stopped, and `2` when it refuses an argument, the signing key, the store or the listener.

### `sipnab fleet verify`

`sipnab fleet verify` reads every row of every file of a center's history store and reports each file it refuses: one `refused:` line for a file, with the first reason, then one line for each class. It creates and changes nothing, so it runs beside a running center and on a backup copy. [Verify the history store](fleet-store.md#verify-the-history-store) is the how-to.

- `--store <FILE>`: the center's store file. The command reads the history directory beside it, `<store>.parquet`, and does not read the store file.
- `--store-key-file <FILE>`: the key the center encrypts the store under, readable by this user only. Required.
- `--store-old-key-file <FILE>`: an earlier `--store-key-file` that some history files are still under (repeatable).
- `--class <calls|members|rollups>`: read one class only: call records, heartbeats or rollups. Default: all three.
- `--from <DATE>` and `--to <DATE>`: the first and the last UTC day to read, `YYYY-MM-DD`. Both days belong to the window. Default: every day.
- `--json`: print the report as one JSON document, with `started_at`, `version`, `result`, the counts of each class and the refused files.
- `--user <USER>`: started as root, read the key files, then list and read the history files as this user. Default `nobody`. This user must read `<store>.parquet` and everything in it, or the command refuses before it reads a history file.
- `--no-priv-drop`: started as root, stay root. One warning line says so.

It exits `0` when it refuses no file, `1` when it refuses at least one, and `2` when the pass cannot run: it refuses an argument or a key file, it cannot read a directory of the store, the user a run started as root drops to cannot read the store, there is no `<store>.parquet` directory beside `--store`, or the build has no history store.

### `sipnab fleet traffic`

`sipnab fleet traffic` asks a fleet center for its members' traffic over a window, summed from the rollups they send (`GET /v1/fleet/traffic`): calls, ASR, NER, ACD, setup time, MOS and loss, in one total or grouped. It opens no capture. [Send rollups and watch the fleet's traffic](fleet-traffic.md) is the how-to.

- `--center <FILE>`: the center file, a hosts file with one `[[host]]`, the center, whose `token_file` holds a token of scope `inventory`. Required.
- `--from <TIME>` and `--to <TIME>`: the window, [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html); a rollup is in it by the start of its interval. Default: the hour before now. At most 31 days.
- `--member <ID>`: one member's rollups only.
- `--group-by <DIMS>`: group by these, comma-separated: `member`, `time`, `next_hop`, `to_domain`, `response_class`, `codec`. Default: one total.
- `--step-secs <SECS>`: the width of a `time` group, 60 to 86400. Default `3600`.
- `--limit <N>`: the most groups shown, the most calls first, 1 to 1000; one `(other)` line sums the rest. Default `100`.
- `--json`: print the center's answer as it came instead of a table.
- `--timeout <SECS>`: seconds to wait for the center to connect and answer, 1 to 300. Default `30`.
- `--tls-profile <hybrid|approved|cnsa2>`: the TLS profile of the connection to the center, as for `sipnab fleet inventory`. Default `hybrid`.
- `--no-classical-tls`: refuse a peer without a post-quantum key exchange (ML-KEM, FIPS 203): only TLS 1.3 with X25519MLKEM768 or SecP256r1MLKEM768. From 0.6.0 on. See [Refuse a classical key exchange](post-quantum-tls.md#refuse-a-classical-key-exchange).
- `--user <USER>`: started as root, read the center file and its token file, then ask the center as this user. Default `nobody`.
- `--no-priv-drop`: started as root, stay root. One warning line says so.

It exits `0` when the center answered whole, `1` when it left a file of rollups unread, refused the question or did not answer, and `2` when it cannot use the center file.

### `sipnab fleet alerts`

`sipnab fleet alerts` asks a fleet center what its alert rules find now (`GET /v1/fleet/alerts`): `member_silent`, `identity_conflict`, `clock_skew`, `token_expiring`, `asr_drop`, `mos_drop`, `drops_rising`, `member_expired`, `version_split` and `center_degraded`. It takes `--center`, `--json`, `--timeout`, `--tls-profile`, `--user` and `--no-priv-drop` as `sipnab fleet traffic` does, and:

- `--recent-mins <MINS>`: the recent window, ending now, 1 to 1440 minutes. Default `15`.
- `--baseline-hours <HOURS>`: the baseline window before it, 1 to 168 hours. Default `6`.

It exits `0` when no rule fired, `1` when one fired or the center left a file unread, refused the question or did not answer, and `2` when it cannot use the center file.

### `sipnab fleet members`, `history` and `calls`

`sipnab fleet members`, `sipnab fleet history` and `sipnab fleet calls` ask a fleet center for its members (`GET /v1/fleet/members`), one member's heartbeats (`GET /v1/fleet/members/{id}/history`) and its call records (`GET /v1/fleet/calls`). They take `--center`, `--json`, `--timeout`, `--tls-profile`, `--user` and `--no-priv-drop` as `sipnab fleet traffic` does, and `calls` needs a center file whose token is of scope `full`. Each prints one page, and, when more rows follow, a line naming the cursor of the next one (`next` in `--json`):

- `--limit <N>`: the most rows of the page, 1 to 1000. Default: every member for `members`, 100 for `history` and `calls`.
- `--cursor <CURSOR>`: start after this cursor, the `next` of the page before.
- `members`: `--member <ID>` for one member, `--silent` for the silent members only, `--reporting` for those that report.
- `history`: `--member <ID>` (required), `--from <TIME>` and `--to <TIME>`, RFC 3339 receive times.
- `calls`: `--member <ID>`, `--call-id <CALL_ID>`, `--from <TIME>` and `--to <TIME>`. From 0.5.303 on, a center answers each member's call once, with its newest record; a 0.5.302 center prints every record it holds of the call.

They exit `0` when the center answered whole, `1` when it left a file unread, refused the question or did not answer, and `2` when they cannot use the center file.

### `sipnab fleet correlated`

`sipnab fleet correlated` asks a fleet center for the other legs of one call (`GET /v1/fleet/correlated`): the call records it holds, of any member, that the `keys` they carry tie to the call, each with the strategy that joined it. It takes `--center`, `--json`, `--timeout`, `--tls-profile`, `--user` and `--no-priv-drop` as `sipnab fleet traffic` does, with a center file whose token is of scope `full`, and:

- `--member <ID>`: the member that pushed the call. Required.
- `--call-id <CALL_ID>`: the call's Call-ID on that member. Required.
- `--window-secs <SECS>`: how long after the call ended the center still searches for a leg's record, 60 to 604800 seconds. Default `86400`. The center searches by the call's own time, so it finds a record delivered late. From 0.5.302 on: a 0.5.301 center reads it as the receive time searched on each side of the call's record, 60 to 86400 seconds, default `3600`.

It exits `0` when the center answered whole, `1` when it holds no such record, left a file unread, refused the question or did not answer, and `2` when it cannot use the center file. [Follow a call to its other legs on other members](fleet-calls.md#follow-a-call-to-its-other-legs-on-other-members) is the how-to.

### `sipnab fleet dialogs`

`sipnab fleet dialogs` asks a fleet center to drill into its members for the calls of a window (`GET /v1/fleet/dialogs`): each member answers from its memory and, with `[fleet] drill_history`, from its capture files, and the answer lists every member asked as `answered`, `aged_out`, `unreachable`, `pending` or `timed_out`. It takes `--center`, `--json`, `--timeout`, `--tls-profile`, `--user` and `--no-priv-drop` as `sipnab fleet traffic` does, with a center file whose token is of scope `full`, and:

- `--from <TIME>` and `--to <TIME>`: the window, RFC 3339, of at most a day. Required without `--drill-id`.
- `--call-id <CALL_ID>`: the Call-ID asked for.
- `--filter <EXPR>`: a filter expression the dialogs must match. `--call-id`, `--filter` or both.
- `--member <MEMBER>`: ask this member only (repeatable). Default: every member, at most the center's `--drill-max-members`.
- `--limit <N>`: the most dialogs each member lists, 1 to 100. Default `20`.
- `--drill-id <ID>`: collect the answers of a drill-down asked before, by the `drill_id` its answer printed, in place of the window and the question. Only the token that asked collects.
- `--wait-secs <SECS>`: seconds the center waits for the members it asks through the relay, 0 to its `--ask-ttl-secs`. Default: its `--drill-timeout-secs`.

It exits `0` when every member asked answered whole or aged out, `1` when the answer is `partial` (a member unreachable, pending or timed out, or its answer incomplete), the center refused the question or did not answer, and `2` when it cannot use the center file. From 0.5.303. [Drill into a call the center does not hold](fleet-calls.md#drill-into-a-call-the-center-does-not-hold) is the how-to.

## Certificates (`sipnab cert`)

`sipnab cert create` makes a certificate and its key for sipnab's HTTPS listeners, for a first try or a private network. [Make a certificate](auth.md#make-a-certificate) is the how-to.

- `--dir <DIR>`: the directory for `cert.pem`, `key.pem` (mode 0600) and `ca.pem`, the file clients trust, created when absent. Required. The command overwrites nothing: it exits `2` when one of the files exists.
- `--name <NAME>`: a host name or IP address that clients connect to (repeatable). Default: `localhost`, `127.0.0.1` and `::1`.
- `--days <N>`: days until the certificate expires, 1 to 3650. Default `365`. The command prints the date.
- `--algorithm <both|ml-dsa-65|es256>`: which certificates to make. Default `both`: a post-quantum one with ML-DSA-65 (FIPS 204), and a classical one with ECDSA and P-256 for clients that have no ML-DSA in TLS. `cert.pem` and `key.pem` then hold both, and a listener gives each client the one it can check ([A post-quantum certificate](post-quantum-tls.md#a-post-quantum-certificate)).

It exits `0` when it made the three files, and `2` when it made none. Since 0.6.0.

**Examples**
- `sipnab cert create --dir tls` — a certificate for clients on this machine
- `sipnab cert create --name capture01.example.net --name 192.0.2.10 --days 90 --dir tls` — one for clients that connect by that name or address
- `sipnab cert create --algorithm ml-dsa-65 --dir tls-pq` — a post-quantum certificate alone, for clients that all have ML-DSA

## G.729 tables (`sipnab g729`)

`sipnab g729` installs and checks the G.729 codebook tables that `--g729-tables` reads. A codebook table is the set of numeric values the G.729 decoder needs. sipnab does not ship them. [G.729 audio](g729.md) is the full how-to.

- `sipnab g729 install` downloads the ITU-T G.729 software package, checks its sha256, builds the table file from it and writes the file. It asks before it installs.
- `sipnab g729 status` prints whether the table file holds the tables, the path it read and the hash of the values. It exits `0` when the file holds the tables and `1` when it does not.

Both commands take these options:

- `--g729-tables <PATH>`: the table file, as for a capture run. Without it, `[g729] tables`, else `g729-tables.bin` in the directory of the user config file.
- `-f, --config <FILE>`: the config file to read `[g729] tables` from, as `-f` for a run.
- `-F, --no-config`: read no config file.

`sipnab g729 install` also takes:

- `--yes`: answer yes to the question before installing, for scripts and Dockerfiles.
- `--from <PATH>`: install from the package zip, a directory extracted from it, or the table file of another host, without opening a connection.
- `--user <USER>`: started as root, download and unpack the package as this user; without it, `[privilege] user`, else `nobody`. Root only checks the table file and installs it ([Install as root](g729.md#install-as-root)).
- `--no-priv-drop`: started as root, download and unpack the package as root, as before 0.5.261; one warning line says so.

**Examples**
- `sipnab g729 status --g729-tables ./g729-tables.bin` — check one table file. With no tables there it prints `G.729 tables: not installed` and `Table file: ./g729-tables.bin`, and exits `1`
- `sipnab g729 status --no-config` — check the default path, `g729-tables.bin` in the directory of the user config file, whatever the config file sets

## Next

- [Manage many sipnab instances](fleet.md)
- [CLI reference](cli-reference.md) for the options of a capture
