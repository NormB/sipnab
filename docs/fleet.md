# Manage many sipnab instances

Use this page when sipnab runs on more than one machine, and you want to know which
version and which configuration each one runs, and which ones are down. One command
asks them all and prints one table: `sipnab fleet inventory`.

It only reports. It changes nothing on any instance. Use it before and after an
upgrade, or to check that a new key is in use everywhere. Some upgrades need the same
version on both ends of a HEP connection, such as
[the one for HMAC authentication](config-reference.md#upgrade-a-fleet-that-uses-hmac-authentication).
The table shows who still runs the old one.

**Two ways to watch a fleet**

| Way | How it works | Use it when |
|---|---|---|
| Inventory, on this page | You run a command, and it asks each instance | You can reach every instance, and you ask now and then |
| [Fleet center](#run-a-fleet-center) | Each instance reports to one server, all the time | You want calls, traffic and alerts in one place, or you cannot reach some instances |

## Try it on one machine

This takes one sample file and two terminals. In the first one, start a sipnab
that you can ask:

```bash
# Run all of these, in order.
mkdir fleet-try && cd fleet-try
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap
sipnab cert create --dir tls
(umask 077; openssl rand -hex 32 > edge-a.signing)
sipnab -N -I sip-problem-call.pcap --no-cli-print --node-name edge-a --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem --api-signing-key-file edge-a.signing
```

It is ready when it prints `REST API listening on 127.0.0.1:8080`, and it keeps
running. In the second terminal, go to the directory `fleet-try` and make a token.
A token is a password that works for one purpose and for a limited time. This one
may read the inventory, for one hour:

```bash
(umask 077; sipnab --mint-token --token-scope inventory --token-id try --api-signing-key-file edge-a.signing > edge-a.token)
```

Write this list of instances to the file `hosts.toml`:

```toml
[[host]]
name = "edge-a"
url = "https://127.0.0.1:8080"
token_file = "edge-a.token"
ca_file = "tls/ca.pem"
```

Then ask:

```bash
sipnab fleet inventory --hosts hosts.toml
```

```text
NAME             STATE        VERSION      COMMIT       BINARY       CONFIG          UID   UPTIME_S
edge-a           ok           0.6.2        dcc4f20f     8b3a32bacafb 61fff3ebad57   1000          0
```

`BINARY` and `CONFIG` are short fingerprints of the program and of its settings. Two
instances with the same value run the same thing. Your values differ from these.

Now stop the first sipnab with Ctrl-C, and ask again:

```text
NAME             STATE        VERSION      COMMIT       BINARY       CONFIG          UID   UPTIME_S
edge-a           unreachable  127.0.0.1:8080: Connection refused (os error 111)
```

The command now ends with exit status `1`, so a script can tell. The rest of the page
does the same with several machines. To clean up, delete the directory `fleet-try`.

## How it works

- Each instance serves `GET /v1/inventory` on its REST API (`--api`). See
  [GET /v1/inventory](api-routes-server.md#get-v1inventory) for every field.
- `sipnab fleet inventory` runs on one machine, called the controller on this
  page. It reads a hosts file and asks every instance in it at once. The
  instances never connect to the controller.
- Each request carries a bearer token with scope `inventory`. That token reads
  the inventory and nothing else: no dialogs, no messages, no audio.
- The answer holds no configuration value and no command-line argument, only
  their SHA-256 digests.
- The command reads at most 16 KiB of each answer's status line and headers
  (`MAX_HEAD_BYTES`) and at most 4 MiB of its body (`MAX_ANSWER_BYTES`). The
  inventories in this page's run were under 2 KB each.

## Before you start

- **sipnab on each instance.** A build whose `sipnab --version` lists the
  `api` feature, and that serves `GET /v1/inventory`. An older build answers
  `404` there, and the report marks it `refused`.
- **sipnab on the controller.** Any build with the `api` feature. It needs no
  capture privilege: it opens no capture.
- **TLS for each instance's API.** A certificate whose subject alternative
  name is the address or name in the instance's URL, its key readable by the
  sipnab user only, and the certificate of the issuing CA on the controller.
  Plain `http://` needs `allow_http = true` in the `[[host]]`, and goes to this
  machine only.
- **A signing key on each instance**, in a file only the sipnab user can read.
  [Set up authentication](auth.md) shows how to create one.
- **Network.** The controller reaches each instance's API port over TCP, 8443
  in this page's examples. Open that port to the controller's address only.
  The instances need no route to the controller.
- **Other systems.** No change. OpenSIPS, Kamailio, Homer and a HEP collector
  keep their configuration. A collector that runs sipnab joins the list like
  any other instance.

## Step 1: run each instance with the REST API over TLS

The words in brackets say on which machine to do a step.

- **[each instance]** Add `--api`, the TLS certificate and key, the signing key
  and a node name to the instance's command line. This is the instance
  `edge-a` from the run, which reads a capture file and sends HEP to the
  collector `hub`:

  ```bash
  sipnab -N -I /var/lib/sipnab/sample.pcap --config /etc/sipnab/edge-a.toml \
    --hep-send 192.0.2.10:9060 --hep-auth-mode hmac --hep-auth-file /etc/sipnab/hep.key \
    --api 192.0.2.11:8443 --api-tls-cert /etc/sipnab/edge-a.crt --api-tls-key /etc/sipnab/edge-a.key \
    --api-signing-key-file /etc/sipnab/edge-a.signing --node-name edge-a
  ```

  The collector ran with the same API flags and its HEP listener:

  ```bash
  sipnab -N --config /etc/sipnab/hub.toml \
    --hep-listen 192.0.2.10:9060 --hep-auth-mode hmac --hep-auth-file /etc/sipnab/hep.key \
    --api 192.0.2.10:8443 --api-tls-cert /etc/sipnab/hub.crt --api-tls-key /etc/sipnab/hub.key \
    --api-signing-key-file /etc/sipnab/hub.signing --node-name hub
  ```

  Each instance logs `REST API listening on <address>` when its API is up.

## Step 2: mint an inventory token on each instance

- **[each instance]** Mint a token with that instance's signing key:

  ```bash
  sipnab --mint-token --token-scope inventory --token-id fleet-controller \
    --api-signing-key-file /etc/sipnab/edge-a.signing --api-token-ttl 2592000
  ```

  It prints one token, starting `s2.`, and exits. `--api-token-ttl 2592000`
  makes it valid for 30 days.

- **[controller]** Save each token in its own file, readable by the
  controller's user only:

  ```bash
  install -m 600 /dev/null /etc/sipnab/fleet/edge-a.token
  ```

  Then paste the token into it. sipnab refuses a token file that other users
  can read.

## Step 3: write the hosts file

- **[controller]** Write `/etc/sipnab/fleet/fleet.toml`, one `[[host]]` table
  per instance. This is the file from the run:

  ```toml
  [[host]]
  name = "hub"
  url = "https://192.0.2.10:8443"
  token_file = "/etc/sipnab/fleet/hub.token"
  ca_file = "/etc/sipnab/fleet/internal-ca.pem"

  [[host]]
  name = "edge-a"
  url = "https://192.0.2.11:8443"
  token_file = "/etc/sipnab/fleet/edge-a.token"
  ca_file = "/etc/sipnab/fleet/internal-ca.pem"

  [[host]]
  name = "edge-b"
  url = "https://192.0.2.12:8443"
  token_file = "/etc/sipnab/fleet/edge-b.token"
  ca_file = "/etc/sipnab/fleet/internal-ca.pem"
  ```

  - `name` is the name the report shows. Each name appears once.
  - `url` is the instance's REST API, `https://`.
  - `token_file` holds the instance's `inventory` token on one line.
  - `ca_file` is optional: a PEM CA file to trust instead of the host's CA
    bundle.
  - `client_cert_file` and `client_key_file` are optional: the client
    certificate for an instance or a center that asks for one, and its key
    ([Give sipnab's own clients a certificate](mtls.md#give-sipnabs-own-clients-a-certificate)).

  sipnab refuses an unknown key, an empty name, an empty URL and a name used
  twice, with exit `2`.

## Step 4: read the fleet

- **[controller]** Run:

  ```bash
  sipnab fleet inventory --hosts /etc/sipnab/fleet/fleet.toml
  ```

  Output from the run:

  ```text
  NAME             STATE        VERSION      COMMIT       BINARY       CONFIG          UID   UPTIME_S
  hub              ok           0.5.232      29204db7     6bba53867ecd ec09522b49b4   1000         54
  edge-a           ok           0.5.232      29204db7     6bba53867ecd 6a434df0c5e2   1000         40
  edge-b           ok           0.5.232      29204db7     6bba53867ecd f63dfdce2c9d   1000         39
  ```

  It exited `0`.

  - `BINARY` and `CONFIG` are the first 12 hex digits of `binary.sha256` and
    `config.effective_sha256`. The three instances run one binary and three
    configurations: each has its own config file and node name.
  - `--json` prints the whole report, with every instance's full inventory.
  - `--timeout <SECS>` sets how long each instance has to answer. Default `10`.
  - It asks at most 64 instances at once (`MAX_ASKING`).

## Verify

- **Every instance is `ok`, and there is no `finding` line.** That is exit
  `0`.
- **Two instances you expect to match show one `CONFIG`.** Two instances with
  the same `CONFIG` loaded the same configuration values and run the same
  command line. A different `--node-name` alone gives a different `CONFIG`.
- **The exit status** says the same for a script:

  | Code | Meaning |
  |---|---|
  | `0` | Every instance answered and there is no finding. |
  | `1` | An instance did not answer, refused the token, or sent an inventory this build cannot read; or there is a finding. |
  | `2` | sipnab cannot read or use the hosts file. |

## Troubleshoot

Each output below comes from the same run, with one thing changed.

- **``error: `fleet` is a subcommand, and `-F` before it is not one of its options``.**
  `fleet` takes no option before its name: sipnab refuses the run with exit
  status 2, before it opens a capture, and the message ends with the command
  to type, such as ``run `sipnab fleet inventory --hosts hosts.toml` ``. Type
  `fleet` first and its options after it.

- **`unreachable` and `connection timed out`.** Nothing answered at that
  address within `--timeout`: the instance is down, the URL names the wrong
  address or port, or a firewall drops the controller's packets. The other
  instances are still listed:

  ```text
  edge-c           unreachable  192.0.2.14:8443: connection timed out
  ```

  `Connection refused` instead means the host answered and nothing listens on
  that port: check `--api` on the instance.

- **`unreachable` and `invalid peer certificate: UnknownIssuer`.** The
  controller does not trust the CA that issued the instance's certificate. Set
  `ca_file` for that host:

  ```text
  hub              unreachable  sending: invalid peer certificate: UnknownIssuer
  ```

- **`refused` with HTTP `401`.** The instance did not accept the token: it was
  minted with another instance's signing key, it expired, someone revoked it, or
  its scope is not `inventory`, `full`, `actions` or `admin`. Mint a new one
  on that instance (step 2). This run gave `edge-b` the hub's token:

  ```text
  edge-b           refused      the instance answered HTTP 401
  ```

- **`refused` with HTTP `404`.** The instance runs a build without
  `GET /v1/inventory`. Upgrade it. Release 0.5.130 answered:

  ```text
  edge-old         refused      the instance answered HTTP 404
  ```

  Release 0.5.130 also refuses `--token-scope inventory` at mint time, with
  `invalid value 'inventory' for '--token-scope <SCOPE>'`.

- **`unreachable` and `can be read or written by other users`.** The token
  file's mode lets other users read it. Run `chmod 600` on it:

  ```text
  edge-a           unreachable  token_file '/etc/sipnab/fleet/open.token' can be read or written by other users (mode 0644); chmod 600 it
  ```

- **`finding hep_sender_refused`.** A collector in the list refuses the HEP of
  an instance in the list for authentication. See
  [A listed sender the collector refuses](#a-listed-sender-the-collector-refuses).

- **`finding unlisted_hep_sender`.** A collector in the list receives HEP
  from an address that no listed instance's URL resolves to. Add that sender
  to the hosts file, or find out why it sends. With `edge-b` left out of the
  file:

  ```text
  finding unlisted_hep_sender: hub receives HEP from 192.0.2.12, which is no instance in the hosts file
  ```

  The check compares addresses only. A sender whose packets leave from a
  different address than its API URL names shows up as unlisted.

- **`incompatible` and a `schema_version`.** The instance answered an
  inventory format newer than the controller reads. Upgrade the controller's
  sipnab. No release answers a newer format yet, so this output comes from a
  test server that answered `schema_version` 2:

  ```text
  edge-next        incompatible the instance answered inventory schema_version 2; this sipnab reads up to 1
  ```

## A listed sender the collector refuses

A collector that refuses a sender's HEP drops every packet it refuses. The
sender counts them as sent, because UDP reports no delivery, so neither end
fails. The report names that sender, and exits `1`, while the collector
refused the latest packet it received from it.

- **[controller]** Run the report. In this run `edge-a` sent with a key the
  collector `hub` does not hold:

  ```bash
  sipnab fleet inventory --hosts /etc/sipnab/fleet/fleet.toml
  ```

  ```text
  NAME             STATE        VERSION      COMMIT       BINARY       CONFIG          UID   UPTIME_S
  hub              ok           0.5.236      fd7d466e     d7cd2b7e5769 a5dc546e4913   1000          5
  edge-a           ok           0.5.236      fd7d466e     d7cd2b7e5769 79480fa13223   1000          3
  finding hep_sender_refused: hub refused 7 HEP packets from edge-a (127.0.0.1): refused: authentication (wrong key or HMAC version); the collector's reasons: hmac_bad_mac 7
  ```

  It exited `1`.

  - The finding names the collector, every listed instance whose URL resolves
    to the refused address, the address, and the authentication refusals only.
  - `refused: authentication (wrong key or HMAC version)` names both causes and
    claims neither. A sender with the wrong key, and a sender on a different
    HEP HMAC version, can both arrive as a MAC that does not verify, depending
    on which build each end runs.
  - `the collector's reasons` are the collector's own refusal reasons, with
    the names `GET /v1/hep/senders` uses: `hmac_bad_mac` for a MAC that does
    not verify, `hmac_unsupported_version` for a version-1 token on a collector
    on 0.5.131 or later, `auth_mismatch` for a wrong `plain` key, and
    `auth_missing`, `hmac_bad_format`, `hmac_timestamp_out_of_window` and
    `hmac_replay`. Refusals for other reasons, such as the rate limit or the
    allowlist, are not this finding.

- **[controller]** See the collector's refusals, from the same report:

  ```bash
  sipnab fleet inventory --hosts /etc/sipnab/fleet/fleet.toml --json \
    | jq -c '.hosts[] | {name, refused: .inventory.hep_listener.refused_sources}'
  ```

  ```text
  {"name":"hub","refused":[{"by_reason":{"hmac_bad_mac":7},"last_seen":"2026-11-07T12:52:30.675Z","packets":7,"peer":"127.0.0.1"}]}
  {"name":"edge-a","refused":[]}
  ```

- **[sender]** Fix the sender. Give it the collector's key, or upgrade it to
  the collector's build when the reason is `hmac_unsupported_version`, as
  [Upgrade a fleet that uses HMAC authentication](config-reference.md#upgrade-a-fleet-that-uses-hmac-authentication)
  describes. Restart it.

- **[controller]** Verify. The collector keeps counting the old refusals for as
  long as it runs, but it has admitted the sender since its last refusal, so
  the report has no finding and exits `0`:

  ```bash
  sipnab fleet inventory --hosts /etc/sipnab/fleet/fleet.toml --json \
    | jq -c '.hosts[0].inventory.hep_listener | {senders: [.senders[] | {peer, last_seen}], refused: [.refused_sources[] | {peer, packets, last_seen}]}'
  ```

  ```text
  {"senders":[{"peer":"127.0.0.1","last_seen":"2026-11-07T12:52:43.016Z"}],"refused":[{"peer":"127.0.0.1","packets":7,"last_seen":"2026-11-07T12:52:30.675Z"}]}
  ```

**Troubleshoot:**

- **The collector refuses the sender, and there is no finding.** The refused address is no
  listed instance's: the check compares addresses, as `unlisted_hep_sender`
  does. A sender whose packets leave from another address than its API URL
  names is not matched. Read the collector's `refused_sources` as above.
- **No `refused_sources` at all.** A collector on a build before this check
  does not report them. Its `packets_refused` still counts every refusal.
- **The finding stays after the fix.** The collector has not admitted a packet
  from that address since its last refusal: the sender is not sending yet, or
  is still refused. Its `last_seen` in `senders` must be later than in
  `refused_sources`.

## Check that a key rotation took effect

The configuration digests cover a key file's path only, so replacing the key
in it changes no digest. Each instance therefore reports, for every secret or
credential file it named, the file's inode and modification time when it
started, under the setting that named it. The answer holds nothing derived
from the key. See [GET /v1/inventory](api-routes-server.md#get-v1inventory) for the
fields.

- **[each instance]** Rotate the key the usual way: write the new key to a new
  file, rename it over the old one, and restart sipnab. This run fixed
  `edge-a`'s HEP key:

  ```bash
  install -m 600 hep.key edge-hep.key.new && mv edge-hep.key.new edge-hep.key
  ```

- **[controller]** Before and after the restart, read each instance's stamps:

  ```bash
  sipnab fleet inventory --hosts /etc/sipnab/fleet/fleet.toml --json \
    | jq -c '.hosts[] | {name, secrets: [.inventory.config.secret_files[] | {setting, inode, mtime}]}'
  ```

  Before:

  ```text
  {"name":"hub","secrets":[{"setting":"--api-signing-key-file","inode":6849703,"mtime":"2026-11-07T12:41:19.472148552Z"},{"setting":"--hep-auth-file","inode":6849697,"mtime":"2026-11-07T12:41:19.472148552Z"}]}
  {"name":"edge-a","secrets":[{"setting":"--api-signing-key-file","inode":6849705,"mtime":"2026-11-07T12:41:19.476148542Z"},{"setting":"--hep-auth-file","inode":6852341,"mtime":"2026-11-07T12:52:28.642390890Z"}]}
  ```

  After:

  ```text
  {"name":"hub","secrets":[{"setting":"--api-signing-key-file","inode":6849703,"mtime":"2026-11-07T12:41:19.472148552Z"},{"setting":"--hep-auth-file","inode":6849697,"mtime":"2026-11-07T12:41:19.472148552Z"}]}
  {"name":"edge-a","secrets":[{"setting":"--api-signing-key-file","inode":6849705,"mtime":"2026-11-07T12:41:19.476148542Z"},{"setting":"--hep-auth-file","inode":6817841,"mtime":"2026-11-07T12:52:41.958355975Z"}]}
  ```

**Verify:** the rotated file's `inode` or `mtime` changed on the instance you
rotated, and on no other. `CONFIG` did not change: the path is the same.

**Troubleshoot:**

- **Nothing changed.** The instance has not restarted: sipnab takes the stamp
  at start, and it describes the file the run read. Restart it.
- **Only `mtime` changed.** The key was rewritten in place rather than
  replaced. That is a rotation too.
- **`error` holds a reason.** The instance could not stat the file at start, for
  example `No such file or directory (os error 2)`. The reason never names the
  path.
## Run a fleet center

A fleet center is one sipnab that the others report to. It lists them, says which ones
went silent, and can hold their calls and traffic numbers. The members connect to
the center, so it also works for members that you cannot reach. Start with
[Run a fleet center](fleet-center.md), which has a first try on one machine.

**[Run a fleet center](fleet-center.md)**

The center: set it up, run it, watch it.

| Section | What it is for |
|---|---|
| <a id="before-you-start-a-center"></a>[Before you start a center](fleet-center.md#before-you-start) | What a center needs |
| <a id="step-1-start-the-center"></a>[Start the center](fleet-center.md#step-1-start-the-center) | Make the keys and start it |
| <a id="step-2-mint-a-token-for-each-member-and-for-each-reader"></a>[Mint a token for each member and for each reader](fleet-center.md#step-2-mint-a-token-for-each-member-and-for-each-reader) | Who may report, and who may read |
| <a id="make-an-instance-a-fleet-member"></a>[Make an instance a fleet member](fleet-center.md#step-3-make-an-instance-a-fleet-member) | Let a running sipnab report |
| <a id="verify-the-center"></a>[Verify the center](fleet-center.md#verify-the-center) | Read the list of members |
| <a id="run-the-center-as-a-service"></a>[Run the center as a service](fleet-center.md#run-the-center-as-a-service) | Start it at boot, with systemd |
| <a id="watch-the-center"></a>[Watch the center](fleet-center.md#watch-the-center) | Health, metrics, and a command for each alert |
| <a id="troubleshoot-the-center"></a>[Troubleshoot the center](fleet-center.md#troubleshoot-the-center) | What each refusal means |

**[Manage the members of a fleet](fleet-members.md)**

The members: tokens, and who may see what.

| Section | What it is for |
|---|---|
| <a id="what-a-member-shows-about-its-reporting"></a>[What a member shows about its reporting](fleet-members.md#what-a-member-shows-about-its-reporting) | Whether its reports arrive |
| <a id="renew-a-members-token"></a><a id="renew-a-member-s-token"></a>[Renew a member's token](fleet-members.md#renew-a-members-token) | Before the token expires |
| <a id="scope-a-reader-to-some-members"></a>[Scope a reader to some members](fleet-members.md#scope-a-reader-to-some-members) | A reader who may see only some members |
| <a id="revoke-a-member"></a>[Revoke a member](fleet-members.md#revoke-a-member) | Refuse a member, or take it back |
| <a id="step-3-send-a-heartbeat-by-hand"></a>[Send a heartbeat by hand](fleet-members.md#send-a-heartbeat-by-hand) | Test the center without a member |

**[Find a call across a fleet](fleet-calls.md)**

One call: find it on any member.

| Section | What it is for |
|---|---|
| <a id="push-call-records-to-the-center"></a>[Push call records to the center](fleet-calls.md#push-call-records-to-the-center) | Send failed calls, or all calls, to the center |
| <a id="follow-a-call-to-its-other-legs-on-other-members"></a><a id="before-you-start-following-a-call"></a><a id="steps-to-follow-a-call"></a><a id="verify-the-legs"></a><a id="what-following-a-call-covers-and-what-it-does-not"></a><a id="troubleshoot-following-a-call"></a>[Follow a call to its other legs on other members](fleet-calls.md#follow-a-call-to-its-other-legs-on-other-members) | One call through an SBC and a PBX |
| <a id="drill-into-a-call-the-center-does-not-hold"></a><a id="before-you-start-a-drill-down"></a><a id="steps-to-drill-into-a-call"></a><a id="ask-a-member-the-center-cannot-reach"></a><a id="answer-from-capture-files-too"></a><a id="verify-a-drill-down"></a><a id="what-a-drill-down-covers-and-what-it-does-not"></a><a id="troubleshoot-a-drill-down"></a>[Drill into a call the center does not hold](fleet-calls.md#drill-into-a-call-the-center-does-not-hold) | Ask the members for a call |

**[Watch the traffic of a fleet](fleet-traffic.md)**

All calls: answer rates and quality.

| Section | What it is for |
|---|---|
| <a id="send-rollups-and-watch-the-fleets-traffic"></a><a id="send-rollups-and-watch-the-fleet-s-traffic"></a><a id="before-you-start-sending-rollups"></a><a id="steps-to-send-rollups"></a><a id="verify-the-rollups-arrive"></a><a id="what-rollups-cover-and-what-they-do-not"></a><a id="troubleshoot-rollups"></a>[Watch the traffic of a fleet](fleet-traffic.md#steps-to-send-rollups) | Answer rate, setup time and quality of all members |

**[Keep the history of a fleet](fleet-history.md)**

The past: what the center keeps, and for how long.

| Section | What it is for |
|---|---|
| <a id="keep-call-history-at-the-center"></a>[Keep call history at the center](fleet-history.md#keep-call-history-at-the-center) | Calls of the last 90 days |
| <a id="keep-heartbeat-history-at-the-center"></a>[Keep heartbeat history at the center](fleet-history.md#keep-heartbeat-history-at-the-center) | What a member ran last week |
| <a id="the-files-of-the-history-store"></a>[The files of the history store](fleet-history.md#the-files-of-the-history-store) | What is on the disk, and what the names tell |
| <a id="what-the-center-answers-while-it-starts"></a>[What the center answers while it starts](fleet-history.md#what-the-center-answers-while-it-starts) | Why it says 503 at first |
| <a id="what-waits-during-a-filing"></a>[What waits during a filing](fleet-history.md#what-waits-during-a-filing) | Which requests wait for the disk |

**[Encrypt, check and upgrade a fleet center](fleet-store.md)**

The disk: keys, checks after a restore, upgrades.

| Section | What it is for |
|---|---|
| <a id="encrypt-the-centers-store"></a><a id="encrypt-the-center-s-store"></a><a id="upgrade-a-center-that-stored-in-clear"></a>[Encrypt the center's store](fleet-store.md#encrypt-the-centers-store) | Keys, a new key, and what a changed file does |
| <a id="verify-the-history-store"></a>[Verify the history store](fleet-store.md#verify-the-history-store) | Check every file after a restore or a disk fault |
| <a id="upgrade-a-center-to-compressed-history-files"></a>[Upgrade a center to compressed history files](fleet-store.md#upgrade-a-center-to-compressed-history-files) | From a release before 0.5.254 |
| <a id="roll-a-center-back-to-an-earlier-release"></a>[Roll a center back to an earlier release](fleet-store.md#roll-a-center-back-to-an-earlier-release) | What the older release can still read |

## States and findings

**State of each instance:**

| State | Meaning |
|---|---|
| `ok` | It answered with an inventory. |
| `refused` | It answered with an HTTP status other than 200, such as `401` for a wrong, expired or narrower token, or `404` for a build without the inventory. |
| `unreachable` | No answer: no connection, a timeout, a TLS failure, a token file sipnab would not read, an answer cut short (the reason names the bytes read, as `the answer ended after 9 of its 40 bytes`), or an answer that is not JSON. |
| `incompatible` | Its inventory has a `schema_version` newer than this build reads, or none. Upgrade the controller's sipnab. |

**Findings across the fleet:**

| Finding | Meaning |
|---|---|
| `version_split` | The instances that answered do not all run the same build: version and commit, the rule a center's `version_split` alert uses. The finding names each build and the instances on it. |
| `unlisted_hep_sender` | A HEP collector in the list receives from an address that no listed instance's URL resolves to. |
| `hep_sender_refused` | A HEP collector in the list refused packets from a listed instance's address for authentication, and has not admitted a packet from it since. |

## Check a binary against its release

Every instance reports `signature.state` as `unverified`. A process cannot
prove which binary it is, and one that someone had tampered with would report
"verified" too.

`binary.sha256` is the hash of the `sipnab` program itself. `SHA256SUMS.txt`
does not list that hash: it lists the packages and tarballs that hold the
program. So hash the program from a package or tarball you verified.

- Download the file the instance installed from, out of the release the
  instance claims, and verify it:

  ```bash
  gh attestation verify sipnab-0.5.302-aarch64-unknown-linux-gnu.tar.gz --repo NormB/sipnab
  ```

- Hash the program inside it. For a tarball:

  ```bash
  tar -xzOf sipnab-0.5.302-aarch64-unknown-linux-gnu.tar.gz \
    sipnab-0.5.302-aarch64-unknown-linux-gnu/sipnab | sha256sum
  ```

  ```text
  975b587a9922ff489e2a63a94d486bb0c1a8b911ee993808ab4b70ca9883641a  -
  ```

  For a `.deb`:

  ```bash
  # Run all of these, in order.
  dpkg-deb -x sipnab_0.5.302_arm64.deb unpacked
  sha256sum unpacked/usr/bin/sipnab
  ```

  In 0.5.302 the `.deb` and the `-gnu` tarball of one CPU hold the same
  program, so both commands print the same hash.

- Compare that hash with the instance's `binary.sha256`. On Linux the instance
  hashes `/proc/self/exe`, so after an upgrade replaces the file the digest
  still names the binary that is running.

## What it cannot tell you

- Every field is the instance's own claim. An attacker who controls a host can make
  it report anything.
- For a secret held in a file, the digests cover its path only. Replacing the
  contents of such a file, for example rotating the key in
  `--api-signing-key-file`, changes no digest; it changes the file's `inode` or
  `mtime` in `config.secret_files` once the instance restarts. Two instances
  that hold different keys at the same path look the same: the answer holds
  nothing derived from a key. A secret given as a value, such as
  `--api-signing-key` or a `${NAME}` the configuration expands, changes
  `config.effective_sha256`.
- It reads only the instances in your hosts file. An instance nobody listed is
  invisible to it, unless it sends HEP to a listed collector.
- It changes nothing. Pushing a configuration, upgrading and restarting are not
  part of it.

## Where the output comes from

The output of "Try it on one machine" comes from the released 0.6.2. The other
output on this page comes from a run on 2026-11-03: four
instances in containers on the network `192.0.2.0/24`, and the controller on
the host. The instances ran a development build of 0.5.232 with this feature,
and one ran release 0.5.130. The output of
[A listed sender the collector refuses](#a-listed-sender-the-collector-refuses)
and [Check that a key rotation took effect](#check-that-a-key-rotation-took-effect)
comes from a run on 2026-11-07 on one host, with a development build of
0.5.236: the collector `hub` on `127.0.0.2` and the sender `edge-a` on
`127.0.0.1`.

## Next

- [Run a fleet center](fleet-center.md)
- [Commands: fleet, cert and g729](cli-commands.md)
